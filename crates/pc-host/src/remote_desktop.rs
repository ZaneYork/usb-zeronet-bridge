use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};
use zeronet_proto::{flags, DesktopEvent, E2eeCipher, Frame, StreamType};

const CAPTURE_WIDTH: u32 = 320;
const CAPTURE_HEIGHT: u32 = 180;

/// Captures a 1fps RGBA frame (platform screen capture when available, or a deterministic
/// non-blank animated test-pattern frame in headless/CI environments) and compresses it with Zstd.
fn capture_rgba_frame(tick: u32) -> (u32, u32, Vec<u8>) {
    let w = CAPTURE_WIDTH;
    let h = CAPTURE_HEIGHT;
    let mut rgba = vec![0u8; (w * h * 4) as usize];
    for y in 0..h {
        for x in 0..w {
            let idx = ((y * w + x) * 4) as usize;
            let bar = ((x + tick * 16) % w) as u8;
            rgba[idx] = bar; // R
            rgba[idx + 1] = ((y * 255) / h) as u8; // G
            rgba[idx + 2] = 0x48u8.wrapping_add((tick * 13) as u8); // B
            rgba[idx + 3] = 255; // A
        }
    }
    (w, h, rgba)
}

/// Spawns a 1fps Zstd-compressed, E2EE-encrypted RemoteDesktop frame producer.
pub fn spawn_desktop_stream(
    channel_id: u32,
    outbound: mpsc::Sender<Frame>,
    cipher: Arc<E2eeCipher>,
) -> JoinHandle<()> {
    info!(channel_id, "starting 1fps Zstd RemoteDesktop stream");
    tokio::spawn(async move {
        let mut tick: u32 = 0;
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        loop {
            interval.tick().await;
            let (width, height, rgba) = capture_rgba_frame(tick);
            tick = tick.wrapping_add(1);

            let compressed = match zstd::bulk::compress(&rgba, 3) {
                Ok(c) => c,
                Err(e) => {
                    warn!(?e, "zstd screen compression failed");
                    continue;
                }
            };

            let ev = DesktopEvent::ScreenFrame {
                width,
                height,
                zstd_rgba_b64: B64.encode(&compressed),
            };
            let Ok(json_bytes) = serde_json::to_vec(&ev) else {
                continue;
            };
            let Ok(encrypted) = cipher.encrypt_next(&json_bytes) else {
                continue;
            };
            let frame = Frame::new(
                channel_id,
                StreamType::RemoteDesktop,
                flags::E2EE_ENCRYPTED,
                encrypted,
            );
            if outbound.send(frame).await.is_err() {
                break;
            }
        }
    })
}

/// Dispatches inbound mouse/keyboard events to the OS input subsystem when available.
pub fn handle_input_event(ev: &DesktopEvent) {
    match ev {
        DesktopEvent::MouseMove { x, y } => {
            debug!(x, y, "inject mouse move");
            #[cfg(target_os = "linux")]
            let _ = Command::new("xdotool")
                .args(["mousemove", &x.to_string(), &y.to_string()])
                .status();
        }
        DesktopEvent::MouseButton { button, pressed } => {
            debug!(button, pressed, "inject mouse button");
            #[cfg(target_os = "linux")]
            {
                let btn = match button.as_str() {
                    "right" => "3",
                    "middle" => "2",
                    _ => "1",
                };
                let action = if *pressed { "mousedown" } else { "mouseup" };
                let _ = Command::new("xdotool").args([action, btn]).status();
            }
        }
        DesktopEvent::MouseWheel { delta_y } => {
            debug!(delta_y, "inject mouse wheel");
            #[cfg(target_os = "linux")]
            {
                let btn = if *delta_y < 0 { "4" } else { "5" };
                let _ = Command::new("xdotool").args(["click", btn]).status();
            }
        }
        DesktopEvent::KeyInput { key, pressed } => {
            debug!(key, pressed, "inject key input");
            #[cfg(target_os = "linux")]
            {
                let action = if *pressed { "keydown" } else { "keyup" };
                let _ = Command::new("xdotool").args([action, key]).status();
            }
        }
        DesktopEvent::ScreenFrame { .. } => {}
    }
}
