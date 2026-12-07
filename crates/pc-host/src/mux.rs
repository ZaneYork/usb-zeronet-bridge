use crate::{pty, remote_desktop};
use anyhow::Result;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};
use zeronet_proto::{
    flags, ControlMsg, DesktopEvent, E2eeCipher, E2eeKeypair, Frame, HttpProxyRequest,
    HttpProxyResponse, StreamType, MAX_PAYLOAD_LEN,
};

pub async fn run_mux_loop(
    device_id: String,
    stdio_bridge: bool,
    usb_tx: mpsc::Sender<Frame>,
    mut usb_rx: mpsc::Receiver<Frame>,
) -> Result<()> {
    let keypair = E2eeKeypair::generate();
    let mut active_cipher: Option<Arc<E2eeCipher>> = None;
    let mut pty_sessions: HashMap<u32, pty::PtySession> = HashMap::new();
    let mut desktop_tasks: HashMap<u32, JoinHandle<()>> = HashMap::new();

    let (internal_tx, mut internal_rx) = mpsc::channel::<Frame>(256);
    let (stdio_err_tx, mut stdio_err_rx) = mpsc::channel::<HttpProxyResponse>(64);

    // Optional anonymous stdin/stdout bridge for the controlled Electron browser
    let mut stdout_writer = if stdio_bridge {
        let stdin = tokio::io::stdin();
        let tx_clone = internal_tx.clone();
        let err_tx = stdio_err_tx.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(stdin).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                match serde_json::from_str::<HttpProxyRequest>(&line) {
                    Ok(req) => {
                        let req_id = req.request_id.clone();
                        match serde_json::to_vec(&req) {
                            Ok(payload) if payload.len() <= MAX_PAYLOAD_LEN => {
                                if tx_clone
                                    .send(Frame::new(1000, StreamType::HttpProxy, 0, payload))
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            Ok(_) => {
                                let _ = err_tx
                                    .send(HttpProxyResponse {
                                        request_id: req_id,
                                        status: 413,
                                        headers: vec![],
                                        body_b64: String::new(),
                                        error: Some("payload exceeds 16 MiB USB frame limit".into()),
                                    })
                                    .await;
                            }
                            Err(e) => {
                                let _ = err_tx
                                    .send(HttpProxyResponse {
                                        request_id: req_id,
                                        status: 400,
                                        headers: vec![],
                                        body_b64: String::new(),
                                        error: Some(format!("serialize error: {e}")),
                                    })
                                    .await;
                            }
                        }
                    }
                    Err(e) => warn!(?e, "invalid HttpProxyRequest JSON on stdin"),
                }
            }
        });
        Some(tokio::io::stdout())
    } else {
        None
    };

    // Announce device presence + real X25519 public key on Control channel 0
    let hello = serde_json::to_vec(&ControlMsg::Hello {
        device_id: device_id.clone(),
        pubkey_b64: keypair.public_key_b64(),
    })?;
    let _ = usb_tx
        .send(Frame::new(0, StreamType::Control, flags::SYN, hello))
        .await;

    loop {
        tokio::select! {
            outbound = internal_rx.recv() => {
                match outbound {
                    Some(frame) => {
                        if usb_tx.send(frame).await.is_err() {
                            warn!("USB outbound channel closed; shutting down mux");
                            break;
                        }
                    }
                    None => break,
                }
            }
            err_resp = stdio_err_rx.recv() => {
                if let (Some(resp), Some(ref mut out)) = (err_resp, stdout_writer.as_mut()) {
                    let mut line = serde_json::to_string(&resp)?;
                    line.push('\n');
                    let _ = out.write_all(line.as_bytes()).await;
                    let _ = out.flush().await;
                }
            }
            inbound = usb_rx.recv() => {
                let Some(frame) = inbound else {
                    info!("USB inbound channel closed; cleaning up active sessions");
                    break;
                };
                match frame.stream_type {
                    StreamType::Control => {
                        if let Ok(msg) = serde_json::from_slice::<ControlMsg>(&frame.payload) {
                            debug!(?msg, "received control message");
                            match msg {
                                ControlMsg::Hello { .. } => {
                                    // Controller initiated handshake; reply with HelloAck + our real X25519 pubkey
                                    if let ControlMsg::Hello { pubkey_b64, .. } = msg {
                                        match keypair.derive_cipher(&pubkey_b64) {
                                            Ok(cipher) => {
                                                active_cipher = Some(Arc::new(cipher));
                                                info!("E2EE X25519 session established (controller-initiated)");
                                                let ack = serde_json::to_vec(&ControlMsg::HelloAck {
                                                    accepted: true,
                                                    pubkey_b64: keypair.public_key_b64(),
                                                })?;
                                                let _ = usb_tx.send(Frame::new(0, StreamType::Control, flags::ACK, ack)).await;
                                            }
                                            Err(e) => {
                                                warn!(?e, "invalid controller X25519 pubkey");
                                            }
                                        }
                                    }
                                }
                                ControlMsg::HelloAck { accepted: true, pubkey_b64 } => {
                                    match keypair.derive_cipher(&pubkey_b64) {
                                        Ok(cipher) => {
                                            active_cipher = Some(Arc::new(cipher));
                                            info!("E2EE X25519 session established (host-initiated)");
                                        }
                                        Err(e) => warn!(?e, "invalid HelloAck X25519 pubkey"),
                                    }
                                }
                                ControlMsg::OpenChannel { channel_id, stream_type: StreamType::PtyTerminal, .. } => {
                                    let Some(ref cipher) = active_cipher else {
                                        warn!(channel_id, "rejected PTY OpenChannel before E2EE handshake");
                                        continue;
                                    };
                                    info!(channel_id, "spawning E2EE PTY session");
                                    if let Ok(sess) = pty::spawn_pty(channel_id, internal_tx.clone(), cipher.clone()) {
                                        pty_sessions.insert(channel_id, sess);
                                    }
                                }
                                ControlMsg::OpenChannel { channel_id, stream_type: StreamType::RemoteDesktop, .. } => {
                                    let Some(ref cipher) = active_cipher else {
                                        warn!(channel_id, "rejected RemoteDesktop OpenChannel before E2EE handshake");
                                        continue;
                                    };
                                    info!(channel_id, "starting E2EE RemoteDesktop 1fps stream");
                                    let handle = remote_desktop::spawn_desktop_stream(
                                        channel_id,
                                        internal_tx.clone(),
                                        cipher.clone(),
                                    );
                                    desktop_tasks.insert(channel_id, handle);
                                }
                                ControlMsg::PtyResize { channel_id, cols, rows } => {
                                    if let Some(sess) = pty_sessions.get(&channel_id) {
                                        let _ = sess.resize(cols, rows);
                                    }
                                }
                                ControlMsg::CloseChannel { channel_id } => {
                                    if let Some(sess) = pty_sessions.remove(&channel_id) {
                                        info!(channel_id, "closing and killing PTY session");
                                        sess.kill();
                                    }
                                    if let Some(handle) = desktop_tasks.remove(&channel_id) {
                                        info!(channel_id, "stopping RemoteDesktop stream");
                                        handle.abort();
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                    StreamType::PtyTerminal => {
                        let Some(ref cipher) = active_cipher else {
                            warn!("dropped unauthenticated PTY frame before E2EE");
                            continue;
                        };
                        if (frame.flags & flags::E2EE_ENCRYPTED) == 0 {
                            warn!("rejected plaintext PTY frame");
                            continue;
                        }
                        if let Ok(plain) = cipher.decrypt(&frame.payload) {
                            if let Some(sess) = pty_sessions.get(&frame.channel_id) {
                                let _ = sess.input_tx.send(plain).await;
                            }
                        } else {
                            warn!(channel_id = frame.channel_id, "PTY AEAD decrypt failed");
                        }
                    }
                    StreamType::RemoteDesktop => {
                        let Some(ref cipher) = active_cipher else {
                            warn!("dropped RemoteDesktop input before E2EE");
                            continue;
                        };
                        if (frame.flags & flags::E2EE_ENCRYPTED) == 0 {
                            warn!("rejected plaintext RemoteDesktop frame");
                            continue;
                        }
                        if let Ok(plain) = cipher.decrypt(&frame.payload) {
                            if let Ok(ev) = serde_json::from_slice::<DesktopEvent>(&plain) {
                                remote_desktop::handle_input_event(&ev);
                            }
                        }
                    }
                    StreamType::HttpProxy => {
                        if let Some(ref mut out) = stdout_writer {
                            if let Ok(resp) = serde_json::from_slice::<HttpProxyResponse>(&frame.payload) {
                                let mut line = serde_json::to_string(&resp)?;
                                line.push('\n');
                                out.write_all(line.as_bytes()).await?;
                                out.flush().await?;
                            }
                        }
                    }
                    StreamType::TunnelStream => {
                        warn!(channel_id = frame.channel_id, "tunnel stream packet received (requires explicit ACL)");
                    }
                }
            }
        }
    }

    // Explicit cleanup on exit (zero leaked PTY shells or desktop tasks)
    for (_, sess) in pty_sessions.drain() {
        sess.kill();
    }
    for (_, handle) in desktop_tasks.drain() {
        handle.abort();
    }
    Ok(())
}
