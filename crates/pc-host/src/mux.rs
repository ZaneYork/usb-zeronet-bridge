use crate::{pty, remote_desktop};
use anyhow::Result;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};
use zeronet_proto::{
    flags, verify_pinned_hello, ControlMsg, DesktopEvent, E2eeCipher, E2eeKeypair, E2eeRole,
    Frame, HttpProxyRequest, HttpProxyResponse, IdentityKeypair, StreamType, MAX_PAYLOAD_LEN,
};

pub async fn run_mux_loop(
    device_id: String,
    stdio_bridge: bool,
    pinned_controller_pubkey: Option<String>,
    allow_synthetic_screen: bool,
    usb_tx: mpsc::Sender<Frame>,
    mut usb_rx: mpsc::Receiver<Frame>,
) -> Result<()> {
    let host_identity = IdentityKeypair::generate();
    let keypair = E2eeKeypair::generate();
    let mut active_cipher: Option<Arc<E2eeCipher>> = None;
    let mut pty_sessions: HashMap<u32, pty::PtySession> = HashMap::new();
    let mut desktop_tasks: HashMap<u32, JoinHandle<()>> = HashMap::new();

    info!(
        host_identity_pubkey_b64 = %host_identity.public_key_b64(),
        "host Ed25519 identity ready"
    );

    let (internal_tx, mut internal_rx) = mpsc::channel::<Frame>(256);
    let (stdio_err_tx, mut stdio_err_rx) = mpsc::channel::<HttpProxyResponse>(64);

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
                                ControlMsg::Hello {
                                    device_id: peer_dev,
                                    pubkey_b64,
                                    identity_pubkey_b64,
                                    sig_b64,
                                } => {
                                    let Some(ref pinned) = pinned_controller_pubkey else {
                                        warn!("rejected controller Hello: --pinned-controller-pubkey not configured (fail-closed)");
                                        let reject = serde_json::to_vec(&ControlMsg::HelloAck {
                                            accepted: false,
                                            pubkey_b64: String::new(),
                                            identity_pubkey_b64: host_identity.public_key_b64(),
                                            sig_b64: String::new(),
                                        })?;
                                        let _ = usb_tx.send(Frame::new(0, StreamType::Control, flags::ACK, reject)).await;
                                        continue;
                                    };

                                    if peer_dev != device_id
                                        || verify_pinned_hello(
                                            pinned,
                                            &identity_pubkey_b64,
                                            &peer_dev,
                                            &pubkey_b64,
                                            &sig_b64,
                                        )
                                        .is_err()
                                    {
                                        warn!(peer_dev, "rejected unauthenticated or MITM-tampered controller Hello");
                                        let reject = serde_json::to_vec(&ControlMsg::HelloAck {
                                            accepted: false,
                                            pubkey_b64: String::new(),
                                            identity_pubkey_b64: host_identity.public_key_b64(),
                                            sig_b64: String::new(),
                                        })?;
                                        let _ = usb_tx.send(Frame::new(0, StreamType::Control, flags::ACK, reject)).await;
                                        continue;
                                    }

                                    match keypair.derive_cipher(&pubkey_b64, E2eeRole::Host) {
                                        Ok(cipher) => {
                                            active_cipher = Some(Arc::new(cipher));
                                            let host_x25519_pub = keypair.public_key_b64();
                                            let ack_sig = host_identity.sign_hello_ack(
                                                &device_id,
                                                &host_x25519_pub,
                                                &pubkey_b64,
                                            );
                                            info!("authenticated directional E2EE session established");
                                            let ack = serde_json::to_vec(&ControlMsg::HelloAck {
                                                accepted: true,
                                                pubkey_b64: host_x25519_pub,
                                                identity_pubkey_b64: host_identity.public_key_b64(),
                                                sig_b64: ack_sig,
                                            })?;
                                            let _ = usb_tx.send(Frame::new(0, StreamType::Control, flags::ACK, ack)).await;
                                        }
                                        Err(e) => {
                                            warn!(?e, "invalid controller X25519 pubkey");
                                        }
                                    }
                                }
                                ControlMsg::OpenChannel { channel_id, stream_type: StreamType::PtyTerminal, .. } => {
                                    let Some(ref cipher) = active_cipher else {
                                        warn!(channel_id, "rejected PTY OpenChannel before authenticated E2EE handshake");
                                        continue;
                                    };
                                    info!(channel_id, "spawning E2EE PTY session");
                                    if let Ok(sess) = pty::spawn_pty(channel_id, internal_tx.clone(), cipher.clone()) {
                                        pty_sessions.insert(channel_id, sess);
                                    }
                                }
                                ControlMsg::OpenChannel { channel_id, stream_type: StreamType::RemoteDesktop, .. } => {
                                    let Some(ref cipher) = active_cipher else {
                                        warn!(channel_id, "rejected RemoteDesktop OpenChannel before authenticated E2EE handshake");
                                        continue;
                                    };
                                    info!(channel_id, "starting E2EE RemoteDesktop 1fps stream");
                                    let handle = remote_desktop::spawn_desktop_stream(
                                        channel_id,
                                        internal_tx.clone(),
                                        cipher.clone(),
                                        allow_synthetic_screen,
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
                        match cipher.decrypt(&frame.payload) {
                            Ok(plain) => {
                                if let Some(sess) = pty_sessions.get(&frame.channel_id) {
                                    let _ = sess.input_tx.send(plain).await;
                                }
                            }
                            Err(e) => {
                                warn!(channel_id = frame.channel_id, ?e, "PTY decrypt/anti-replay rejected frame");
                            }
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
                        match cipher.decrypt(&frame.payload) {
                            Ok(plain) => {
                                if let Ok(ev) = serde_json::from_slice::<DesktopEvent>(&plain) {
                                    remote_desktop::handle_input_event(&ev);
                                }
                            }
                            Err(e) => {
                                warn!(channel_id = frame.channel_id, ?e, "RemoteDesktop decrypt/anti-replay rejected frame");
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

    for (_, sess) in pty_sessions.drain() {
        sess.kill();
    }
    for (_, handle) in desktop_tasks.drain() {
        handle.abort();
    }
    Ok(())
}
