use anyhow::Result;
use clap::Parser;
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, RwLock};
use tokio_tungstenite::{
    accept_async,
    tungstenite::{
        protocol::{frame::coding::CloseCode, CloseFrame},
        Message,
    },
};
use tracing::{info, warn};

#[derive(Parser, Debug)]
#[command(name = "relay-server", about = "Authenticated blind E2EE WebSocket relay")]
struct Args {
    #[arg(long, default_value = "0.0.0.0:8443")]
    listen: SocketAddr,

    /// Pre-shared authentication token required for both gateway and controller registration
    #[arg(long, env = "ZERONET_RELAY_TOKEN")]
    auth_token: String,

    /// Optional file path to dump raw forwarded binary payloads (for CI E2EE wire-tap verification)
    #[arg(long)]
    wire_tap_file: Option<PathBuf>,
}

#[derive(Debug, Deserialize, Serialize)]
struct RegisterMsg {
    role: String, // "gateway" | "controller"
    device_id: String,
    token: String,
}

type PeerTx = mpsc::UnboundedSender<Message>;

#[derive(Default)]
struct RelayState {
    gateways: HashMap<String, PeerTx>,
    controllers: HashMap<String, PeerTx>,
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "relay_server=info".into()),
        )
        .init();

    let args = Args::parse();
    if args.auth_token.len() < 8 {
        anyhow::bail!("--auth-token must be at least 8 characters");
    }

    let listener = TcpListener::bind(args.listen).await?;
    info!(addr = %args.listen, "ZeroNet authenticated blind E2EE relay listening");

    let state = Arc::new(RwLock::new(RelayState::default()));
    let expected_token = Arc::new(args.auth_token);
    let wire_tap = args.wire_tap_file.map(|p| {
        let f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(p)
            .expect("open wire_tap_file");
        Arc::new(Mutex::new(f))
    });

    while let Ok((stream, peer_addr)) = listener.accept().await {
        let state = state.clone();
        let expected_token = expected_token.clone();
        let wire_tap = wire_tap.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_conn(stream, peer_addr, state, expected_token, wire_tap).await {
                warn!(?peer_addr, ?e, "relay connection closed");
            }
        });
    }
    Ok(())
}

async fn handle_conn(
    stream: TcpStream,
    peer_addr: SocketAddr,
    state: Arc<RwLock<RelayState>>,
    expected_token: Arc<String>,
    wire_tap: Option<Arc<Mutex<std::fs::File>>>,
) -> Result<()> {
    let ws = accept_async(stream).await?;
    let (mut ws_tx, mut ws_rx) = ws.split();

    let first = ws_rx
        .next()
        .await
        .ok_or_else(|| anyhow::anyhow!("closed before registration"))??;
    let reg: RegisterMsg = match first.to_text().ok().and_then(|t| serde_json::from_str(t).ok()) {
        Some(r) => r,
        None => {
            let _ = ws_tx
                .send(Message::Close(Some(CloseFrame {
                    code: CloseCode::Library(4000),
                    reason: "invalid registration payload".into(),
                })))
                .await;
            anyhow::bail!("invalid registration payload");
        }
    };

    if !constant_time_eq(reg.token.as_bytes(), expected_token.as_bytes())
        || (reg.role != "gateway" && reg.role != "controller")
    {
        warn!(?peer_addr, role = %reg.role, device_id = %reg.device_id, "rejected unauthorized peer");
        let _ = ws_tx
            .send(Message::Text(r#"{"error":"unauthorized"}"#.to_string()))
            .await;
        let _ = ws_tx
            .send(Message::Close(Some(CloseFrame {
                code: CloseCode::Library(4001),
                reason: "unauthorized".into(),
            })))
            .await;
        anyhow::bail!("unauthorized peer");
    }

    info!(?peer_addr, role = %reg.role, device_id = %reg.device_id, "authenticated peer registered");
    let _ = ws_tx
        .send(Message::Text(r#"{"status":"authenticated"}"#.to_string()))
        .await;

    let (tx, mut rx) = mpsc::unbounded_channel::<Message>();
    {
        let mut guard = state.write().await;
        if reg.role == "gateway" {
            guard.gateways.insert(reg.device_id.clone(), tx);
        } else {
            guard.controllers.insert(reg.device_id.clone(), tx);
        }
    }

    let writer = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            if ws_tx.send(msg).await.is_err() {
                break;
            }
        }
    });

    while let Some(Ok(msg)) = ws_rx.next().await {
        if msg.is_binary() {
            if let Some(ref tap) = wire_tap {
                if let Ok(mut f) = tap.lock() {
                    let _ = f.write_all(&msg.clone().into_data());
                    let _ = f.flush();
                }
            }
            let guard = state.read().await;
            let target = if reg.role == "gateway" {
                guard.controllers.get(&reg.device_id)
            } else {
                guard.gateways.get(&reg.device_id)
            };
            if let Some(peer_tx) = target {
                let _ = peer_tx.send(msg);
            }
        }
    }

    {
        let mut guard = state.write().await;
        if reg.role == "gateway" {
            guard.gateways.remove(&reg.device_id);
        } else {
            guard.controllers.remove(&reg.device_id);
        }
    }
    writer.abort();
    Ok(())
}
