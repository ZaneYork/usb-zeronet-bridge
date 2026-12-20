#![cfg_attr(all(target_os = "windows", not(debug_assertions)), windows_subsystem = "windows")]

use pc_bridge::{
    bridge,
    connect_proxy::{self, BrowserAuthState, OutboundMap},
    usb_aoa,
};
use std::collections::{HashMap, HashSet};
use std::sync::{
    atomic::{AtomicBool, AtomicU16, Ordering},
    Arc, Mutex,
};

struct TrayRuntime {
    shutdown: Arc<AtomicBool>,
    usb_connected: Arc<AtomicBool>,
    proxy_port: Arc<AtomicU16>,
    auth: BrowserAuthState,
}

fn spawn_background_daemon() -> (TrayRuntime, std::thread::JoinHandle<()>) {
    let shutdown = Arc::new(AtomicBool::new(false));
    let usb_connected = Arc::new(AtomicBool::new(false));
    let heartbeat_pending = Arc::new(AtomicBool::new(false));
    let proxy_port = Arc::new(AtomicU16::new(0));
    let auth = BrowserAuthState::default();

    let rt_handle = TrayRuntime {
        shutdown: shutdown.clone(),
        usb_connected: usb_connected.clone(),
        proxy_port: proxy_port.clone(),
        auth: auth.clone(),
    };

    let bg_thread = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("build tokio runtime");

        rt.block_on(async move {
            // Allow any PC loopback (127.0.0.1:1..65535) target configured in Android's
            // Docker-style port mapping list while strictly blocking non-loopback pivots.
            let allowed: HashSet<String> = ["127.0.0.1:*".to_string()].into_iter().collect();

            let Ok((usb_tx, usb_rx, usb_thread)) = usb_aoa::spawn_aoa_transport(
                shutdown.clone(),
                usb_connected.clone(),
                heartbeat_pending.clone(),
            )
            .await
            else {
                return;
            };

            let outbound_map: OutboundMap = Arc::new(Mutex::new(HashMap::new()));
            if let Ok(port) =
                connect_proxy::start_connect_proxy(usb_tx.clone(), outbound_map.clone(), auth).await
            {
                proxy_port.store(port, Ordering::Release);
            }

            let shutdown_poll = shutdown.clone();
            tokio::select! {
                _ = bridge::run_bridge_loop(
                    allowed,
                    false,
                    usb_tx,
                    usb_rx,
                    usb_connected,
                    heartbeat_pending,
                    Some(outbound_map),
                ) => {}
                _ = async move {
                    while !shutdown_poll.load(Ordering::Acquire) {
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    }
                } => {}
            }

            shutdown.store(true, Ordering::SeqCst);
            let _ = usb_thread.join();
        });
    });

    (rt_handle, bg_thread)
}

#[cfg(target_os = "windows")]
mod win_tray {
    use super::*;
    use std::sync::OnceLock;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HWND, LPARAM, LRESULT, POINT, WPARAM,
    };
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY,
        HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_SZ,
    };
    use windows_sys::Win32::System::Threading::CreateMutexW;
    use windows_sys::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DestroyWindow,
        DispatchMessageW, GetCursorPos, GetMessageW, LoadIconW, PostQuitMessage, RegisterClassW,
        SetForegroundWindow, TrackPopupMenu, TranslateMessage, IDI_APPLICATION, MF_CHECKED,
        MF_GRAYED, MF_SEPARATOR, MF_STRING, MF_UNCHECKED, MSG, TPM_BOTTOMALIGN, TPM_LEFTALIGN,
        TPM_RIGHTBUTTON, WM_APP, WM_COMMAND, WM_DESTROY, WM_LBUTTONUP, WM_RBUTTONUP, WNDCLASSW,
    };

    const WM_TRAY_ICON: u32 = WM_APP + 1;
    const CMD_OPEN_BROWSER: u16 = 1001;
    const CMD_TOGGLE_AUTOSTART: u16 = 1002;
    const CMD_EXIT: u16 = 1003;

    static STATE: OnceLock<TrayRuntime> = OnceLock::new();

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn is_autostart_enabled() -> bool {
        unsafe {
            let subkey = wide(r"Software\Microsoft\Windows\CurrentVersion\Run");
            let val = wide("ZeroNetBridge");
            let mut hkey: HKEY = 0;
            if RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
                return false;
            }
            let exists = RegQueryValueExW(
                hkey,
                val.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            ) == 0;
            RegCloseKey(hkey);
            exists
        }
    }

    fn set_autostart(enable: bool) {
        unsafe {
            let subkey = wide(r"Software\Microsoft\Windows\CurrentVersion\Run");
            let val = wide("ZeroNetBridge");
            let mut hkey: HKEY = 0;
            if RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_WRITE, &mut hkey) != 0 {
                return;
            }
            if enable {
                if let Ok(exe) = std::env::current_exe() {
                    let cmd = format!("\"{}\"", exe.display());
                    let wcmd = wide(&cmd);
                    RegSetValueExW(
                        hkey,
                        val.as_ptr(),
                        0,
                        REG_SZ,
                        wcmd.as_ptr() as *const u8,
                        (wcmd.len() * 2) as u32,
                    );
                }
            } else {
                RegDeleteValueW(hkey, val.as_ptr());
            }
            RegCloseKey(hkey);
        }
    }

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_TRAY_ICON => {
                let ev = (lparam & 0xFFFF) as u32;
                if ev == WM_LBUTTONUP {
                    if let Some(st) = STATE.get() {
                        let port = st.proxy_port.load(Ordering::Acquire);
                        if port > 0 {
                            let _ = connect_proxy::launch_controlled_browser(port, &st.auth);
                        }
                    }
                } else if ev == WM_RBUTTONUP {
                    show_context_menu(hwnd);
                }
                0
            }
            WM_COMMAND => {
                let cmd = (wparam & 0xFFFF) as u16;
                if let Some(st) = STATE.get() {
                    match cmd {
                        CMD_OPEN_BROWSER => {
                            let port = st.proxy_port.load(Ordering::Acquire);
                            if port > 0 {
                                let _ = connect_proxy::launch_controlled_browser(port, &st.auth);
                            }
                        }
                        CMD_TOGGLE_AUTOSTART => {
                            set_autostart(!is_autostart_enabled());
                        }
                        CMD_EXIT => {
                            st.shutdown.store(true, Ordering::SeqCst);
                            DestroyWindow(hwnd);
                        }
                        _ => {}
                    }
                }
                0
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    unsafe fn show_context_menu(hwnd: HWND) {
        let hmenu = CreatePopupMenu();
        if hmenu == 0 {
            return;
        }
        let connected = STATE
            .get()
            .map(|s| s.usb_connected.load(Ordering::Acquire))
            .unwrap_or(false);
        let status_label = if connected {
            "状态：USB AOA 已连接（远控转发 + 浏览器隧道就绪）"
        } else {
            "状态：等待连接 Android USB AOA..."
        };

        let w_status = wide(status_label);
        let w_open = wide("打开受控浏览器（Edge / Chrome）");
        let w_auto = wide("开机自动启动");
        let w_exit = wide("彻底退出（释放 USB 句柄）");

        AppendMenuW(hmenu, MF_STRING | MF_GRAYED, 0, w_status.as_ptr());
        AppendMenuW(hmenu, MF_SEPARATOR, 0, std::ptr::null());
        AppendMenuW(hmenu, MF_STRING, CMD_OPEN_BROWSER as usize, w_open.as_ptr());
        let auto_flags = MF_STRING | if is_autostart_enabled() { MF_CHECKED } else { MF_UNCHECKED };
        AppendMenuW(hmenu, auto_flags, CMD_TOGGLE_AUTOSTART as usize, w_auto.as_ptr());
        AppendMenuW(hmenu, MF_SEPARATOR, 0, std::ptr::null());
        AppendMenuW(hmenu, MF_STRING, CMD_EXIT as usize, w_exit.as_ptr());

        let mut pt = POINT { x: 0, y: 0 };
        GetCursorPos(&mut pt);
        SetForegroundWindow(hwnd);
        TrackPopupMenu(
            hmenu,
            TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RIGHTBUTTON,
            pt.x,
            pt.y,
            0,
            hwnd,
            std::ptr::null(),
        );
        DestroyMenu(hmenu);
    }

    pub fn run() {
        unsafe {
            let mtx_name = wide("Global\\ZeroNetUsbBridgeTray");
            let mtx = CreateMutexW(std::ptr::null(), 0, mtx_name.as_ptr());
            if GetLastError() == ERROR_ALREADY_EXISTS {
                if mtx != 0 {
                    CloseHandle(mtx);
                }
                return;
            }

            let (rt, bg_thread) = spawn_background_daemon();
            let _ = STATE.set(rt);

            let hinstance = GetModuleHandleW(std::ptr::null());
            let embedded_icon = LoadIconW(hinstance, 1usize as *const u16);
            let tray_icon = if embedded_icon != 0 {
                embedded_icon
            } else {
                LoadIconW(0, IDI_APPLICATION)
            };

            let class_name = wide("ZeroNetTrayClass");
            let mut wc: WNDCLASSW = std::mem::zeroed();
            wc.lpfnWndProc = Some(wnd_proc);
            wc.hInstance = hinstance;
            wc.hIcon = tray_icon;
            wc.lpszClassName = class_name.as_ptr();
            RegisterClassW(&wc);

            let title = wide("ZeroNet USB Bridge");
            let hwnd = CreateWindowExW(
                0,
                class_name.as_ptr(),
                title.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                hinstance,
                std::ptr::null(),
            );

            let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
            nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
            nid.hWnd = hwnd;
            nid.uID = 1;
            nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
            nid.uCallbackMessage = WM_TRAY_ICON;
            nid.hIcon = tray_icon;
            let tip = wide("ZeroNet USB 托盘守护 — 左键打开受控 Edge/Chrome，右键菜单");
            let copy_len = tip.len().min(nid.szTip.len() - 1);
            nid.szTip[..copy_len].copy_from_slice(&tip[..copy_len]);

            Shell_NotifyIconW(NIM_ADD, &nid);

            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, 0, 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }

            Shell_NotifyIconW(NIM_DELETE, &nid);
            if let Some(st) = STATE.get() {
                st.shutdown.store(true, Ordering::SeqCst);
            }
            let _ = bg_thread.join();
            if mtx != 0 {
                CloseHandle(mtx);
            }
        }
    }
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "pc_bridge=info,zeronet_tray=info".into()),
        )
        .with_writer(std::io::stderr)
        .init();

    #[cfg(target_os = "windows")]
    {
        win_tray::run();
    }

    #[cfg(not(target_os = "windows"))]
    {
        tracing::info!("starting zeronet-tray daemon (Linux/macOS headless mode)");
        let (rt, bg_thread) = spawn_background_daemon();
        let ctrlc_rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build ctrlc runtime");
        let _ = ctrlc_rt.block_on(tokio::signal::ctrl_c());
        rt.shutdown.store(true, Ordering::SeqCst);
        let _ = bg_thread.join();
    }
}
