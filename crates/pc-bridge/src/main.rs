mod bridge;
mod usb_aoa;

use anyhow::Result;
use clap::Parser;
use std::collections::HashSet;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use tracing::info;

#[derive(Parser, Debug)]
#[command(name = "pc-bridge", about = "Lean zero-NIC USB AOA bridge for offline PC (RustDesk/SSH + isolated browser)")]
struct Args {
    /// Whitelisted local loopback targets allowed for inbound TcpForward (repeatable)
    #[arg(long = "allow-target", default_values_t = vec!["127.0.0.1:21118".to_string(), "127.0.0.1:22".to_string()])]
    allow_targets: Vec<String>,

    /// Enable anonymous stdin/stdout bridge for the controlled Electron browser
    #[arg(long)]
    stdio_bridge: bool,

    /// Hardwareless E2E/CI mode: connect outbound raw TCP to a mock Android USB gateway (host:port)
    #[arg(long)]
    mock_usb: Option<String>,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "pc_bridge=info".into()),
        )
        .with_writer(std::io::stderr)
        .init();

    let args = Args::parse();
    let allowed: HashSet<String> = args.allow_targets.into_iter().collect();
    let shutdown = Arc::new(AtomicBool::new(false));
    let usb_connected = Arc::new(AtomicBool::new(false));
    let heartbeat_pending = Arc::new(AtomicBool::new(false));

    info!(
        ?allowed,
        stdio_bridge = args.stdio_bridge,
        mock_usb = args.mock_usb.is_some(),
        "starting pc-bridge v2.0.3 (zero virtual NICs, zero listening host ports)"
    );

    let (usb_tx, usb_rx, usb_thread) = if let Some(addr) = args.mock_usb {
        let (tx, rx) = usb_aoa::spawn_mock_usb_transport(addr, usb_connected.clone()).await?;
        (tx, rx, None)
    } else {
        let (tx, rx, handle) = usb_aoa::spawn_aoa_transport(
            shutdown.clone(),
            usb_connected.clone(),
            heartbeat_pending.clone(),
        )
        .await?;
        (tx, rx, Some(handle))
    };

    tokio::select! {
        res = bridge::run_bridge_loop(
            allowed,
            args.stdio_bridge,
            usb_tx,
            usb_rx,
            usb_connected,
            heartbeat_pending,
        ) => {
            shutdown.store(true, Ordering::SeqCst);
            if let Some(h) = usb_thread {
                let _ = h.join();
            }
            res
        }
        _ = tokio::signal::ctrl_c() => {
            info!("received Ctrl+C; releasing USB AOA interface cleanly before exit");
            shutdown.store(true, Ordering::SeqCst);
            if let Some(h) = usb_thread {
                let _ = h.join();
            }
            Ok(())
        }
    }
}
