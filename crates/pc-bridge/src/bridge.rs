use anyhow::Result;
use std::collections::{HashMap, HashSet};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio::time::MissedTickBehavior;
use tracing::{debug, info, warn};
use zeronet_proto::{
    flags, ControlMsg, Frame, HttpProxyRequest, HttpProxyResponse, StreamType, MAX_PAYLOAD_LEN,
};

pub async fn run_bridge_loop(
    allowed_targets: HashSet<String>,
    stdio_bridge: bool,
    usb_tx: mpsc::Sender<Frame>,
    mut usb_rx: mpsc::Receiver<Frame>,
    usb_connected: Arc<AtomicBool>,
    heartbeat_pending: Arc<AtomicBool>,
) -> Result<()> {
    let mut forwards: HashMap<u32, mpsc::Sender<Vec<u8>>> = HashMap::new();
    let (internal_tx, mut internal_rx) = mpsc::channel::<Frame>(256);
    let (stdio_err_tx, mut stdio_err_rx) = mpsc::channel::<HttpProxyResponse>(64);
    let (stdin_eof_tx, mut stdin_eof_rx) = oneshot::channel::<()>();

    let mut heartbeat_tick = tokio::time::interval(Duration::from_secs(3));
    heartbeat_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);

    let mut stdout_writer = if stdio_bridge {
        let stdin = tokio::io::stdin();
        let tx_clone = internal_tx.clone();
        let err_tx = stdio_err_tx.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(stdin).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if line.trim().is_empty() {
                    continue;
                }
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
            // Signal clean shutdown on stdin EOF so Electron/probe can exit without force-killing WinUSB
            let _ = stdin_eof_tx.send(());
        });
        Some(tokio::io::stdout())
    } else {
        // Keep sender alive when not in stdio_bridge mode so stdin_eof_rx never resolves
        std::mem::forget(stdin_eof_tx);
        None
    };

    loop {
        tokio::select! {
            _ = &mut stdin_eof_rx => {
                info!("stdio-bridge stdin closed (EOF); exiting cleanly to release USB AOA handle");
                break;
            }
            _ = heartbeat_tick.tick() => {
                if usb_connected.load(Ordering::Acquire) {
                    heartbeat_pending.store(true, Ordering::Release);
                }
            }
            outbound = internal_rx.recv() => {
                match outbound {
                    Some(frame) => {
                        if usb_tx.send(frame).await.is_err() {
                            warn!("USB outbound closed; shutting down pc-bridge");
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
                    info!("USB inbound closed; tearing down forwarded connections");
                    break;
                };
                match frame.stream_type {
                    StreamType::Control => {
                        if let Ok(msg) = serde_json::from_slice::<ControlMsg>(&frame.payload) {
                            debug!(?msg, "received control msg");
                            match msg {
                                ControlMsg::OpenForward { channel_id, target } => {
                                    if !allowed_targets.contains(&target) {
                                        warn!(channel_id, %target, "rejected non-whitelisted forward target");
                                        let ack = serde_json::to_vec(&ControlMsg::ForwardAck {
                                            channel_id,
                                            accepted: false,
                                            error: Some(format!("target '{target}' is not in whitelist")),
                                        })?;
                                        let _ = usb_tx.send(Frame::new(0, StreamType::Control, flags::ACK, ack)).await;
                                        continue;
                                    }

                                    match TcpStream::connect(&target).await {
                                        Ok(stream) => {
                                            info!(channel_id, %target, "opened whitelisted local forward");
                                            let (mut rd, mut wr) = stream.into_split();
                                            let (tx, mut rx) = mpsc::channel::<Vec<u8>>(128);
                                            forwards.insert(channel_id, tx);

                                            let out_tx = internal_tx.clone();
                                            tokio::spawn(async move {
                                                let mut buf = vec![0u8; 16384];
                                                loop {
                                                    match rd.read(&mut buf).await {
                                                        Ok(0) | Err(_) => {
                                                            if let Ok(close) = serde_json::to_vec(&ControlMsg::CloseChannel { channel_id }) {
                                                                let _ = out_tx.send(Frame::new(0, StreamType::Control, flags::FIN, close)).await;
                                                            }
                                                            break;
                                                        }
                                                        Ok(n) => {
                                                            let f = Frame::new(channel_id, StreamType::TcpForward, 0, buf[..n].to_vec());
                                                            if out_tx.send(f).await.is_err() {
                                                                break;
                                                            }
                                                        }
                                                    }
                                                }
                                            });

                                            tokio::spawn(async move {
                                                while let Some(data) = rx.recv().await {
                                                    if wr.write_all(&data).await.is_err() {
                                                        break;
                                                    }
                                                }
                                                let _ = wr.shutdown().await;
                                            });

                                            let ack = serde_json::to_vec(&ControlMsg::ForwardAck {
                                                channel_id,
                                                accepted: true,
                                                error: None,
                                            })?;
                                            let _ = usb_tx.send(Frame::new(0, StreamType::Control, flags::ACK, ack)).await;
                                        }
                                        Err(e) => {
                                            warn!(channel_id, %target, ?e, "failed to connect to local target");
                                            let ack = serde_json::to_vec(&ControlMsg::ForwardAck {
                                                channel_id,
                                                accepted: false,
                                                error: Some(format!("connect failed: {e}")),
                                            })?;
                                            let _ = usb_tx.send(Frame::new(0, StreamType::Control, flags::ACK, ack)).await;
                                        }
                                    }
                                }
                                ControlMsg::CloseChannel { channel_id } => {
                                    if forwards.remove(&channel_id).is_some() {
                                        info!(channel_id, "closed local forward channel");
                                    }
                                }
                                ControlMsg::Heartbeat { .. } => {
                                    if usb_connected.load(Ordering::Acquire) {
                                        heartbeat_pending.store(true, Ordering::Release);
                                    }
                                }
                                ControlMsg::ForwardAck { .. } => {}
                            }
                        }
                    }
                    StreamType::TcpForward => {
                        if let Some(tx) = forwards.get(&frame.channel_id) {
                            if tx.send(frame.payload.to_vec()).await.is_err() {
                                forwards.remove(&frame.channel_id);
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
                }
            }
        }
    }

    forwards.clear();
    Ok(())
}
