use crate::connect_proxy::OutboundMap;
use anyhow::Result;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde::{Deserialize, Serialize};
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

#[derive(Debug, Deserialize)]
#[serde(tag = "kind")]
enum StdioOutboundCmd {
    #[serde(rename = "open_outbound")]
    OpenOutbound {
        channel_id: u32,
        host: String,
        port: u16,
    },
    #[serde(rename = "outbound_data")]
    OutboundData { channel_id: u32, data_b64: String },
    #[serde(rename = "close_outbound")]
    CloseOutbound { channel_id: u32 },
}

#[derive(Debug, Serialize)]
#[serde(tag = "kind")]
enum StdioOutboundEvent {
    #[serde(rename = "outbound_ack")]
    OutboundAck {
        channel_id: u32,
        accepted: bool,
        error: Option<String>,
    },
    #[serde(rename = "outbound_data")]
    OutboundData { channel_id: u32, data_b64: String },
    #[serde(rename = "outbound_close")]
    OutboundClose { channel_id: u32 },
}

pub async fn run_bridge_loop(
    allowed_targets: HashSet<String>,
    stdio_bridge: bool,
    usb_tx: mpsc::Sender<Frame>,
    mut usb_rx: mpsc::Receiver<Frame>,
    usb_connected: Arc<AtomicBool>,
    heartbeat_pending: Arc<AtomicBool>,
    outbound_map: Option<OutboundMap>,
) -> Result<()> {
    let mut forwards: HashMap<u32, mpsc::Sender<Vec<u8>>> = HashMap::new();
    let (internal_tx, mut internal_rx) = mpsc::channel::<Frame>(512);
    let (stdio_line_tx, mut stdio_line_rx) = mpsc::channel::<String>(512);
    let (stdin_eof_tx, mut stdin_eof_rx) = oneshot::channel::<()>();

    let mut heartbeat_tick = tokio::time::interval(Duration::from_secs(3));
    heartbeat_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);

    let mut stdout_writer = if stdio_bridge {
        let stdin = tokio::io::stdin();
        let tx_clone = internal_tx.clone();
        let line_tx = stdio_line_tx.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(stdin).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(cmd) = serde_json::from_str::<StdioOutboundCmd>(trimmed) {
                    match cmd {
                        StdioOutboundCmd::OpenOutbound {
                            channel_id,
                            host,
                            port,
                        } => {
                            if let Ok(payload) =
                                serde_json::to_vec(&ControlMsg::OpenOutbound {
                                    channel_id,
                                    host,
                                    port,
                                })
                            {
                                let _ = tx_clone
                                    .send(Frame::new(0, StreamType::Control, flags::SYN, payload))
                                    .await;
                            }
                        }
                        StdioOutboundCmd::OutboundData {
                            channel_id,
                            data_b64,
                        } => {
                            if let Ok(raw) = B64.decode(data_b64.as_bytes()) {
                                if raw.len() <= MAX_PAYLOAD_LEN {
                                    let _ = tx_clone
                                        .send(Frame::new(channel_id, StreamType::OutboundTcp, 0, raw))
                                        .await;
                                }
                            }
                        }
                        StdioOutboundCmd::CloseOutbound { channel_id } => {
                            if let Ok(payload) =
                                serde_json::to_vec(&ControlMsg::CloseChannel { channel_id })
                            {
                                let _ = tx_clone
                                    .send(Frame::new(0, StreamType::Control, flags::FIN, payload))
                                    .await;
                            }
                        }
                    }
                    continue;
                }

                match serde_json::from_str::<HttpProxyRequest>(trimmed) {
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
                                if let Ok(s) = serde_json::to_string(&HttpProxyResponse {
                                    request_id: req_id,
                                    status: 413,
                                    headers: vec![],
                                    body_b64: String::new(),
                                    error: Some("payload exceeds 16 MiB USB frame limit".into()),
                                }) {
                                    let _ = line_tx.send(s).await;
                                }
                            }
                            Err(e) => {
                                if let Ok(s) = serde_json::to_string(&HttpProxyResponse {
                                    request_id: req_id,
                                    status: 400,
                                    headers: vec![],
                                    body_b64: String::new(),
                                    error: Some(format!("serialize error: {e}")),
                                }) {
                                    let _ = line_tx.send(s).await;
                                }
                            }
                        }
                    }
                    Err(e) => warn!(?e, "invalid JSON command on stdin"),
                }
            }
            let _ = stdin_eof_tx.send(());
        });
        Some(tokio::io::stdout())
    } else {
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
            out_line = stdio_line_rx.recv() => {
                if let (Some(mut line), Some(ref mut out)) = (out_line, stdout_writer.as_mut()) {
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
                                    if !is_target_allowed(&allowed_targets, &target) {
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
                                ControlMsg::OutboundAck { channel_id, accepted, error } => {
                                    if let Some(ref map) = outbound_map {
                                        if let Ok(mut g) = map.lock() {
                                            if let Some(peer) = g.get_mut(&channel_id) {
                                                if let Some(tx) = peer.ack_tx.take() {
                                                    let _ = tx.send((accepted, error));
                                                }
                                            }
                                        }
                                    } else if let Some(ref mut out) = stdout_writer {
                                        if let Ok(mut line) = serde_json::to_string(&StdioOutboundEvent::OutboundAck {
                                            channel_id,
                                            accepted,
                                            error,
                                        }) {
                                            line.push('\n');
                                            let _ = out.write_all(line.as_bytes()).await;
                                            let _ = out.flush().await;
                                        }
                                    }
                                }
                                ControlMsg::CloseChannel { channel_id } => {
                                    if forwards.remove(&channel_id).is_some() {
                                        info!(channel_id, "closed local forward channel");
                                    } else if let Some(ref map) = outbound_map {
                                        if let Ok(mut g) = map.lock() {
                                            g.remove(&channel_id);
                                        }
                                    } else if let Some(ref mut out) = stdout_writer {
                                        if let Ok(mut line) = serde_json::to_string(&StdioOutboundEvent::OutboundClose { channel_id }) {
                                            line.push('\n');
                                            let _ = out.write_all(line.as_bytes()).await;
                                            let _ = out.flush().await;
                                        }
                                    }
                                }
                                ControlMsg::Heartbeat { .. } => {
                                    if usb_connected.load(Ordering::Acquire) {
                                        heartbeat_pending.store(true, Ordering::Release);
                                    }
                                }
                                ControlMsg::ForwardAck { .. } | ControlMsg::OpenOutbound { .. } => {}
                            }
                        }
                    }
                    StreamType::TcpForward => {
                        if let Some(tx) = forwards.get(&frame.channel_id) {
                            if matches!(tx.try_send(frame.payload.to_vec()), Err(tokio::sync::mpsc::error::TrySendError::Closed(_))) {
                                forwards.remove(&frame.channel_id);
                            }
                        }
                    }
                    StreamType::OutboundTcp => {
                        if let Some(ref map) = outbound_map {
                            let peer_tx = map
                                .lock()
                                .ok()
                                .and_then(|g| g.get(&frame.channel_id).map(|p| p.tx.clone()));
                            if let Some(tx) = peer_tx {
                                if matches!(tx.try_send(frame.payload.to_vec()), Err(tokio::sync::mpsc::error::TrySendError::Closed(_))) {
                                    if let Ok(mut g) = map.lock() {
                                        g.remove(&frame.channel_id);
                                    }
                                }
                            }
                        } else if let Some(ref mut out) = stdout_writer {
                            if let Ok(mut line) = serde_json::to_string(&StdioOutboundEvent::OutboundData {
                                channel_id: frame.channel_id,
                                data_b64: B64.encode(&frame.payload),
                            }) {
                                line.push('\n');
                                let _ = out.write_all(line.as_bytes()).await;
                                let _ = out.flush().await;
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
    if let Some(ref map) = outbound_map {
        if let Ok(mut g) = map.lock() {
            g.clear();
        }
    }
    Ok(())
}

pub fn is_target_allowed(allowed_targets: &HashSet<String>, target: &str) -> bool {
    if allowed_targets.contains(target) {
        return true;
    }
    if allowed_targets.contains("127.0.0.1:*") {
        if let Ok(addr) = target.parse::<std::net::SocketAddr>() {
            return addr.ip().is_loopback() && addr.port() > 0;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::is_target_allowed;
    use std::collections::HashSet;

    #[test]
    fn exact_whitelist_rejects_unlisted_ports() {
        let allowed: HashSet<String> = ["127.0.0.1:21118".to_string()].into_iter().collect();
        assert!(is_target_allowed(&allowed, "127.0.0.1:21118"));
        assert!(!is_target_allowed(&allowed, "127.0.0.1:3389"));
    }

    #[test]
    fn loopback_wildcard_allows_any_loopback_port_only() {
        let allowed: HashSet<String> = ["127.0.0.1:*".to_string()].into_iter().collect();
        assert!(is_target_allowed(&allowed, "127.0.0.1:21118"));
        assert!(is_target_allowed(&allowed, "127.0.0.1:3389"));
        assert!(is_target_allowed(&allowed, "127.0.0.1:8080"));
        assert!(!is_target_allowed(&allowed, "127.0.0.1:0"));
        assert!(!is_target_allowed(&allowed, "192.168.1.10:80"));
        assert!(!is_target_allowed(&allowed, "0.0.0.0:22"));
    }
}
