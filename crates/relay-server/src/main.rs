use anyhow::Result;
use clap::Parser;
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, RwLock};
use tokio_tungstenite::{accept_async, tungstenite::Message};
use tracing::{info, warn};

#[derive(Parser, Debug)]
#[command(name = "relay-server", about = "Blind E2EE WebSocket relay for Android <-> Controller")]
struct Args {
    #[arg(long, default_value = "0.0.0.0:8443")]
    listen: SocketAddr,
}

#[derive(Debug, Deserialize, Serialize)]
struct RegisterMsg {
    role: String, // "gateway" | "controller"
    device_id: String,
}

type PeerTx = mpsc::UnboundedSender<Message>;

#[derive(Default)]
struct RelayState {
    gateways: HashMap<String, PeerTx>,
    controllers: HashMap<String, PeerTx>,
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
    let listener = TcpListener::bind(args.listen).await?;
    info!(addr = %args.listen, "ZeroNet blind E2EE relay listening");

    let state = Arc::new(RwLock::new(RelayState::default()));

    while let Ok((stream, peer_addr)) = listener.accept().await {
        let state = state.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_conn(stream, peer_addr, state).await {
                warn!(?peer_addr, ?e, "relay connection closed with error");
            }
        });
    }
    Ok(())
}

async fn handle_conn(
    stream: TcpStream,
    peer_addr: SocketAddr,
    state: Arc<RwLock<RelayState>>,
) -> Result<()> {
    let ws = accept_async(stream).await?;
    let (mut ws_tx, mut ws_rx) = ws.split();

    let first = ws_rx
        .next()
        .await
        .ok_or_else(|| anyhow::anyhow!("closed before registration"))??;
    let reg: RegisterMsg = serde_json::from_str(first.to_text()?)?;
    info!(?peer_addr, role = %reg.role, device_id = %reg.device_id, "peer registered");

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
        if msg.is_binary() || msg.is_text() {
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
