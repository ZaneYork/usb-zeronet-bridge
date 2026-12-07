use tracing::debug;
use zeronet_proto::DesktopEvent;

/// Handles inbound remote mouse/keyboard events on the offline PC.
/// Production integration hooks into:
/// - Linux (UOS/Kylin/X11/Wayland): `/dev/uinput` or `libei` / `ydotool`
/// - Windows: `Win32 SendInput`
/// - macOS: `CGEventPost`
pub fn handle_input_event(ev: &DesktopEvent) {
    match ev {
        DesktopEvent::MouseMove { x, y } => {
            debug!(x, y, "inject mouse move");
        }
        DesktopEvent::MouseButton { button, pressed } => {
            debug!(button, pressed, "inject mouse button");
        }
        DesktopEvent::MouseWheel { delta_y } => {
            debug!(delta_y, "inject mouse wheel");
        }
        DesktopEvent::KeyInput { key, pressed } => {
            debug!(key, pressed, "inject key input");
        }
        DesktopEvent::ScreenFrame { .. } => {}
    }
}
