mod bridge;
mod usb_aoa;

use anyhow::Result;
use clap::Parser;
use std::collections::HashSet;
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

    info!(
        ?allowed,
        stdio_bridge = args.stdio_bridge,
        mock_usb = args.mock_usb.is_some(),
        "starting pc-bridge (zero virtual NICs, zero listening host ports)"
    );

    let (usb_tx, usb_rx) = if let Some(addr) = args.mock_usb {
        usb_aoa::spawn_mock_usb_transport(addr).await?
    } else {
        usb_aoa::spawn_aoa_transport().await?
    };

    bridge::run_bridge_loop(allowed, args.stdio_bridge, usb_tx, usb_rx).await
}
