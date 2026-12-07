mod isolated_browser;
mod mux;
mod pty;
mod remote_desktop;
mod usb_aoa;

use anyhow::Result;
use clap::Parser;
use tracing::{info, warn};

#[derive(Parser, Debug)]
#[command(name = "pc-host", about = "Zero-IP USB AOA host daemon for offline PC")]
struct Args {
    /// Logical device identifier registered on the relay via Android
    #[arg(long, default_value = "offline-pc-01")]
    device_id: String,

    /// Run as an anonymous stdin/stdout bridge for the controlled Electron browser
    #[arg(long)]
    stdio_bridge: bool,

    /// Launch a browser binary inside an isolated Linux network namespace (CLONE_NEWNET)
    #[arg(long)]
    launch_isolated_browser: Option<String>,

    /// Hardwareless E2E/CI mode: mock USB AOA pipe connected directly to relay WS URL
    #[arg(long)]
    mock_usb: Option<String>,

    /// Auth token used in --mock-usb mode when registering as gateway on relay
    #[arg(long, env = "ZERONET_RELAY_TOKEN", default_value = "")]
    auth_token: String,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "pc_host=info".into()),
        )
        .with_writer(std::io::stderr)
        .init();

    let args = Args::parse();
    info!(
        device_id = %args.device_id,
        stdio_bridge = args.stdio_bridge,
        mock_usb = args.mock_usb.is_some(),
        "starting pc-host (zero listening host ports)"
    );

    let (usb_tx, usb_rx) = if let Some(relay_url) = args.mock_usb.clone() {
        usb_aoa::spawn_mock_usb_transport(relay_url, args.device_id.clone(), args.auth_token.clone())
            .await?
    } else {
        usb_aoa::spawn_aoa_transport().await?
    };

    if let Some(browser_bin) = args.launch_isolated_browser.as_deref() {
        #[cfg(target_os = "linux")]
        {
            info!(browser_bin, "launching browser inside isolated CLONE_NEWNET namespace");
            isolated_browser::launch_linux_isolated(browser_bin, usb_tx.clone())?;
        }
        #[cfg(not(target_os = "linux"))]
        {
            warn!(
                browser_bin,
                "CLONE_NEWNET isolation is Linux-only; use pc-isolated-browser (Electron --stdio-bridge) on Windows/macOS"
            );
        }
    }

    mux::run_mux_loop(args.device_id, args.stdio_bridge, usb_tx, usb_rx).await
}
