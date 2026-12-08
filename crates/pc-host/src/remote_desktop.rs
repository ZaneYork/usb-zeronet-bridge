use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};
use zeronet_proto::{flags, DesktopEvent, E2eeCipher, Frame, StreamType};

const TARGET_WIDTH: u32 = 320;
const TARGET_HEIGHT: u32 = 180;

#[cfg(target_os = "windows")]
fn capture_platform_rgba() -> Option<(u32, u32, Vec<u8>, &'static str)> {
    use windows_sys::Win32::Graphics::Gdi::{
        BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject, GetDC,
        GetDIBits, ReleaseDC, SelectObject, BITMAPINFO, BI_RGB, DIB_RGB_COLORS, SRCCOPY,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetSystemMetrics, SM_CXSCREEN, SM_CYSCREEN,
    };

    unsafe {
        let src_w = GetSystemMetrics(SM_CXSCREEN);
        let src_h = GetSystemMetrics(SM_CYSCREEN);
        if src_w <= 0 || src_h <= 0 {
            return None;
        }
        let hdc_screen = GetDC(0);
        if hdc_screen == 0 {
            return None;
        }
        let hdc_mem = CreateCompatibleDC(hdc_screen);
        if hdc_mem == 0 {
            ReleaseDC(0, hdc_screen);
            return None;
        }
        let hbm = CreateCompatibleBitmap(hdc_screen, src_w, src_h);
        if hbm == 0 {
            DeleteDC(hdc_mem);
            ReleaseDC(0, hdc_screen);
            return None;
        }
        let old = SelectObject(hdc_mem, hbm);
        let ok = BitBlt(hdc_mem, 0, 0, src_w, src_h, hdc_screen, 0, 0, SRCCOPY);
        if ok == 0 {
            SelectObject(hdc_mem, old);
            DeleteObject(hbm);
            DeleteDC(hdc_mem);
            ReleaseDC(0, hdc_screen);
            return None;
        }

        let mut bmi: BITMAPINFO = std::mem::zeroed();
        bmi.bmiHeader.biSize = std::mem::size_of::<windows_sys::Win32::Graphics::Gdi::BITMAPINFOHEADER>() as u32;
        bmi.bmiHeader.biWidth = src_w;
        bmi.bmiHeader.biHeight = -src_h; // top-down DIB
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;

        let mut bgra = vec![0u8; (src_w as usize) * (src_h as usize) * 4];
        let lines = GetDIBits(
            hdc_mem,
            hbm,
            0,
            src_h as u32,
            bgra.as_mut_ptr() as *mut _,
            &mut bmi,
            DIB_RGB_COLORS,
        );

        SelectObject(hdc_mem, old);
        DeleteObject(hbm);
        DeleteDC(hdc_mem);
        ReleaseDC(0, hdc_screen);

        if lines <= 0 {
            return None;
        }

        // Nearest-neighbor downsample to 320x180 and convert BGRA -> RGBA
        let dst_w = TARGET_WIDTH as usize;
        let dst_h = TARGET_HEIGHT as usize;
        let mut rgba = vec![0u8; dst_w * dst_h * 4];
        for y in 0..dst_h {
            let sy = (y * (src_h as usize)) / dst_h;
            for x in 0..dst_w {
                let sx = (x * (src_w as usize)) / dst_w;
                let s_idx = (sy * (src_w as usize) + sx) * 4;
                let d_idx = (y * dst_w + x) * 4;
                rgba[d_idx] = bgra[s_idx + 2];     // R
                rgba[d_idx + 1] = bgra[s_idx + 1]; // G
                rgba[d_idx + 2] = bgra[s_idx];     // B
                rgba[d_idx + 3] = 255;             // A
            }
        }
        Some((TARGET_WIDTH, TARGET_HEIGHT, rgba, "win32-gdi"))
    }
}

#[cfg(not(target_os = "windows"))]
fn capture_platform_rgba() -> Option<(u32, u32, Vec<u8>, &'static str)> {
    None
}

fn synthetic_rgba_frame(tick: u32) -> (u32, u32, Vec<u8>, &'static str) {
    let w = TARGET_WIDTH;
    let h = TARGET_HEIGHT;
    let mut rgba = vec![0u8; (w * h * 4) as usize];
    for y in 0..h {
        for x in 0..w {
            let idx = ((y * w + x) * 4) as usize;
            rgba[idx] = ((x + tick * 16) % w) as u8;
            rgba[idx + 1] = ((y * 255) / h) as u8;
            rgba[idx + 2] = 0x48u8.wrapping_add((tick * 13) as u8);
            rgba[idx + 3] = 255;
        }
    }
    (w, h, rgba, "synthetic-test-pattern")
}

/// Spawns a 1fps Zstd-compressed, E2EE-encrypted RemoteDesktop frame producer.
/// Uses real platform capture (Win32 GDI on Windows) and only falls back to a clearly-tagged
/// synthetic test pattern when `allow_synthetic` is explicitly enabled.
pub fn spawn_desktop_stream(
    channel_id: u32,
    outbound: mpsc::Sender<Frame>,
    cipher: Arc<E2eeCipher>,
    allow_synthetic: bool,
) -> JoinHandle<()> {
    info!(channel_id, allow_synthetic, "starting 1fps Zstd RemoteDesktop stream");
    tokio::spawn(async move {
        let mut tick: u32 = 0;
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        loop {
            interval.tick().await;
            let frame_opt = capture_platform_rgba().or_else(|| {
                if allow_synthetic {
                    Some(synthetic_rgba_frame(tick))
                } else {
                    None
                }
            });
            tick = tick.wrapping_add(1);

            let Some((width, height, rgba, source)) = frame_opt else {
                warn!("no display capture backend available and --allow-synthetic-screen is false");
                continue;
            };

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
                source: source.to_string(),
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

/// Dispatches inbound mouse/keyboard events to the OS input subsystem (Win32 SendInput / Linux xdotool).
pub fn handle_input_event(ev: &DesktopEvent) {
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
            SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT, KEYEVENTF_KEYUP,
            MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN,
            MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP,
            MOUSEEVENTF_WHEEL, MOUSEINPUT,
        };
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            GetSystemMetrics, SM_CXSCREEN, SM_CYSCREEN,
        };

        unsafe {
            match ev {
                DesktopEvent::MouseMove { x, y } => {
                    let sw = GetSystemMetrics(SM_CXSCREEN).max(1);
                    let sh = GetSystemMetrics(SM_CYSCREEN).max(1);
                    let abs_x = ((*x as i64) * 65535 / (sw as i64)) as i32;
                    let abs_y = ((*y as i64) * 65535 / (sh as i64)) as i32;
                    let input = INPUT {
                        r#type: INPUT_MOUSE,
                        Anonymous: INPUT_0 {
                            mi: MOUSEINPUT {
                                dx: abs_x,
                                dy: abs_y,
                                mouseData: 0,
                                dwFlags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE,
                                time: 0,
                                dwExtraInfo: 0,
                            },
                        },
                    };
                    SendInput(1, &input, std::mem::size_of::<INPUT>() as i32);
                }
                DesktopEvent::MouseButton { button, pressed } => {
                    let flag = match (button.as_str(), *pressed) {
                        ("right", true) => MOUSEEVENTF_RIGHTDOWN,
                        ("right", false) => MOUSEEVENTF_RIGHTUP,
                        ("middle", true) => MOUSEEVENTF_MIDDLEDOWN,
                        ("middle", false) => MOUSEEVENTF_MIDDLEUP,
                        (_, true) => MOUSEEVENTF_LEFTDOWN,
                        (_, false) => MOUSEEVENTF_LEFTUP,
                    };
                    let input = INPUT {
                        r#type: INPUT_MOUSE,
                        Anonymous: INPUT_0 {
                            mi: MOUSEINPUT {
                                dx: 0,
                                dy: 0,
                                mouseData: 0,
                                dwFlags: flag,
                                time: 0,
                                dwExtraInfo: 0,
                            },
                        },
                    };
                    SendInput(1, &input, std::mem::size_of::<INPUT>() as i32);
                }
                DesktopEvent::MouseWheel { delta_y } => {
                    let input = INPUT {
                        r#type: INPUT_MOUSE,
                        Anonymous: INPUT_0 {
                            mi: MOUSEINPUT {
                                dx: 0,
                                dy: 0,
                                mouseData: (*delta_y * 120) as u32,
                                dwFlags: MOUSEEVENTF_WHEEL,
                                time: 0,
                                dwExtraInfo: 0,
                            },
                        },
                    };
                    SendInput(1, &input, std::mem::size_of::<INPUT>() as i32);
                }
                DesktopEvent::KeyInput { key, pressed } => {
                    if let Some(ch) = key.chars().next() {
                        let vk = ch.to_ascii_uppercase() as u16;
                        let input = INPUT {
                            r#type: INPUT_KEYBOARD,
                            Anonymous: INPUT_0 {
                                ki: KEYBDINPUT {
                                    wVk: vk,
                                    wScan: 0,
                                    dwFlags: if *pressed { 0 } else { KEYEVENTF_KEYUP },
                                    time: 0,
                                    dwExtraInfo: 0,
                                },
                            },
                        };
                        SendInput(1, &input, std::mem::size_of::<INPUT>() as i32);
                    }
                }
                DesktopEvent::ScreenFrame { .. } => {}
            }
        }
        return;
    }

    #[cfg(target_os = "linux")]
    {
        use std::process::Command;
        match ev {
            DesktopEvent::MouseMove { x, y } => {
                debug!(x, y, "inject mouse move (xdotool)");
                let _ = Command::new("xdotool")
                    .args(["mousemove", &x.to_string(), &y.to_string()])
                    .status();
            }
            DesktopEvent::MouseButton { button, pressed } => {
                let btn = match button.as_str() {
                    "right" => "3",
                    "middle" => "2",
                    _ => "1",
                };
                let action = if *pressed { "mousedown" } else { "mouseup" };
                let _ = Command::new("xdotool").args([action, btn]).status();
            }
            DesktopEvent::MouseWheel { delta_y } => {
                let btn = if *delta_y < 0 { "4" } else { "5" };
                let _ = Command::new("xdotool").args(["click", btn]).status();
            }
            DesktopEvent::KeyInput { key, pressed } => {
                let action = if *pressed { "keydown" } else { "keyup" };
                let _ = Command::new("xdotool").args([action, key]).status();
            }
            DesktopEvent::ScreenFrame { .. } => {}
        }
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        debug!(?ev, "input injection not implemented on this OS");
    }
}
