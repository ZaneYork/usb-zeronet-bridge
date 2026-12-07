use crate::{pty, remote_desktop};
use anyhow::Result;
use bytes::Bytes;
use std::collections::HashMap;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};
use zeronet_proto::{flags, ControlMsg, DesktopEvent, Frame, HttpProxyRequest, HttpProxyResponse, StreamType};

pub async fn run_mux_loop(
    device_id: String,
    stdio_bridge: bool,
    usb_tx: mpsc::Sender<Frame>,
    mut usb_rx: mpsc::Receiver<Frame>,
) -> Result<()> {
    let mut pty_sessions: HashMap<u32, mpsc::Sender<Vec<u8>>> = HashMap::new();
    let (internal_tx, mut internal_rx) = mpsc::channel::<Frame>(256);

    // Optional anonymous stdin/stdout bridge for the controlled Electron browser
    let mut stdout_writer = if stdio_bridge {
        let stdin = tokio::io::stdin();
        let tx_clone = internal_tx.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(stdin).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if let Ok(req) = serde_json::from_str::<HttpProxyRequest>(&line) {
                    if let Ok(payload) = serde_json::to_vec(&req) {
                        let _ = tx_clone
                            .send(Frame::new(1000, StreamType::HttpProxy, 0, payload))
                            .await;
                    }
                }
            }
        });
        Some(tokio::io::stdout())
    } else {
        None
    };

    // Announce device presence over Control channel 0
    let hello = serde_json::to_vec(&ControlMsg::Hello {
        device_id,
        pubkey_b64: "ephemeral-x25519-placeholder".to_string(),
    })?;
    let _ = usb_tx.send(Frame::new(0, StreamType::Control, flags::SYN, hello)).await;

    loop {
        tokio::select! {
            Some(outbound) = internal_rx.recv() => {
                let _ = usb_tx.send(outbound).await;
            }
            Some(frame) = usb_rx.recv() => {
                match frame.stream_type {
                    StreamType::Control => {
                        if let Ok(msg) = serde_json::from_slice::<ControlMsg>(&frame.payload) {
                            debug!(?msg, "received control message");
                            match msg {
                                ControlMsg::OpenChannel { channel_id, stream_type: StreamType::PtyTerminal, .. } => {
                                    info!(channel_id, "spawning PTY session");
                                    let input_tx = pty::spawn_pty(channel_id, internal_tx.clone())?;
                                    pty_sessions.insert(channel_id, input_tx);
                                }
                                ControlMsg::CloseChannel { channel_id } => {
                                    pty_sessions.remove(&channel_id);
                                }
                                _ => {}
                            }
                        }
                    }
                    StreamType::PtyTerminal => {
                        if let Some(tx) = pty_sessions.get(&frame.channel_id) {
                            let _ = tx.send(frame.payload.to_vec()).await;
                        }
                    }
                    StreamType::RemoteDesktop => {
                        if let Ok(ev) = serde_json::from_slice::<DesktopEvent>(&frame.payload) {
                            remote_desktop::handle_input_event(&ev);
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
}
