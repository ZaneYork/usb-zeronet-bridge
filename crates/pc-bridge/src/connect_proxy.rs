use anyhow::Result;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::process::Command;
use std::sync::{
    atomic::{AtomicU32, Ordering},
    Arc, Mutex,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tracing::{info, warn};
use zeronet_proto::{flags, ControlMsg, Frame, StreamType};

pub const PROFILE_DIR_NAME: &str = "controlled-browser-profile";

pub struct OutboundPeer {
    pub tx: mpsc::Sender<Vec<u8>>,
    pub ack_tx: Option<oneshot::Sender<(bool, Option<String>)>>,
}

pub type OutboundMap = Arc<Mutex<HashMap<u32, OutboundPeer>>>;

#[derive(Clone, Default)]
pub struct BrowserAuthState {
    pub root_pids: Arc<Mutex<HashSet<u32>>>,
    pub verified_pids: Arc<Mutex<HashSet<u32>>>,
}

impl BrowserAuthState {
    pub fn register_root_pid(&self, pid: u32) {
        if let Ok(mut g) = self.root_pids.lock() {
            g.insert(pid);
        }
    }

    pub fn is_authorized_port(&self, remote_port: u16) -> bool {
        let has_roots = self
            .root_pids
            .lock()
            .map(|g| !g.is_empty())
            .unwrap_or(false);
        if !has_roots {
            return false;
        }
        verify_peer_pid(remote_port, &self.root_pids, &self.verified_pids)
    }
}

#[cfg(target_os = "windows")]
fn verify_peer_pid(
    remote_port: u16,
    root_pids: &Arc<Mutex<HashSet<u32>>>,
    verified_pids: &Arc<Mutex<HashSet<u32>>>,
) -> bool {
    let ps = format!(
        "$c = Get-NetTCPConnection -LocalAddress 127.0.0.1 -LocalPort {remote_port} -State Established -ErrorAction SilentlyContinue | Select-Object -First 1; \
         if (-not $c) {{ exit 0 }}; \
         $p = Get-CimInstance Win32_Process -Filter \"ProcessId=$($c.OwningProcess)\" -ErrorAction SilentlyContinue; \
         if ($p) {{ Write-Output \"$($p.ProcessId)|$($p.ParentProcessId)|$($p.CommandLine)\" }}"
    );
    let Ok(out) = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", &ps])
        .output()
    else {
        return false;
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text.trim();
    if line.is_empty() {
        return false;
    }
    let mut parts = line.splitn(3, '|');
    let Some(pid) = parts.next().and_then(|s| s.parse::<u32>().ok()) else {
        return false;
    };
    let ppid = parts
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    let cmdline = parts.next().unwrap_or("");

    let is_verified = verified_pids
        .lock()
        .map(|g| g.contains(&pid))
        .unwrap_or(false);
    if is_verified {
        return true;
    }
    let matches_root = root_pids
        .lock()
        .map(|g| g.contains(&pid) || g.contains(&ppid))
        .unwrap_or(false);
    if matches_root || cmdline.contains(PROFILE_DIR_NAME) {
        if let Ok(mut g) = verified_pids.lock() {
            g.insert(pid);
        }
        return true;
    }
    warn!(pid, ppid, "blocked unauthorized local process from USB CONNECT proxy");
    false
}

#[cfg(not(target_os = "windows"))]
fn verify_peer_pid(
    remote_port: u16,
    root_pids: &Arc<Mutex<HashSet<u32>>>,
    verified_pids: &Arc<Mutex<HashSet<u32>>>,
) -> bool {
    let Ok(out) = Command::new("ss")
        .args(["-tnp", &format!("sport = :{remote_port}")])
        .output()
    else {
        return false;
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let Some(idx) = text.find("pid=") else {
        return false;
    };
    let pid_str: String = text[idx + 4..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    let Ok(pid) = pid_str.parse::<u32>() else {
        return false;
    };
    if verified_pids.lock().map(|g| g.contains(&pid)).unwrap_or(false)
        || root_pids.lock().map(|g| g.contains(&pid)).unwrap_or(false)
    {
        return true;
    }
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    let ppid = status
        .lines()
        .find_map(|l| l.strip_prefix("PPid:"))
        .and_then(|v| v.trim().parse::<u32>().ok())
        .unwrap_or(0);
    let cmdline = std::fs::read_to_string(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    if root_pids.lock().map(|g| g.contains(&ppid)).unwrap_or(false)
        || cmdline.contains(PROFILE_DIR_NAME)
    {
        if let Ok(mut g) = verified_pids.lock() {
            g.insert(pid);
        }
        return true;
    }
    false
}

pub fn find_system_browser() -> Option<(&'static str, PathBuf)> {
    #[cfg(target_os = "windows")]
    let candidates: Vec<(&'static str, PathBuf)> = {
        let mut v = vec![
            (
                "Microsoft Edge",
                PathBuf::from(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
            ),
            (
                "Microsoft Edge",
                PathBuf::from(r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"),
            ),
            (
                "Google Chrome",
                PathBuf::from(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
            ),
            (
                "Google Chrome",
                PathBuf::from(r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"),
            ),
        ];
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            v.push((
                "Google Chrome",
                PathBuf::from(local).join(r"Google\Chrome\Application\chrome.exe"),
            ));
        }
        v
    };

    #[cfg(not(target_os = "windows"))]
    let candidates: Vec<(&'static str, PathBuf)> = vec![
        ("Google Chrome", PathBuf::from("/usr/bin/google-chrome")),
        ("Chromium", PathBuf::from("/usr/bin/chromium")),
        ("Chromium", PathBuf::from("/usr/bin/chromium-browser")),
        ("Microsoft Edge", PathBuf::from("/usr/bin/microsoft-edge")),
        ("UOS Browser", PathBuf::from("/usr/bin/browser")),
    ];

    candidates.into_iter().find(|(_, p)| p.exists())
}

pub fn launch_controlled_browser(proxy_port: u16, auth: &BrowserAuthState) -> Result<String> {
    let Some((name, bin)) = find_system_browser() else {
        anyhow::bail!("未在本机找到 Microsoft Edge 或 Google Chrome");
    };

    let base_dir = std::env::var("LOCALAPPDATA")
        .or_else(|_| std::env::var("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir());
    let profile_dir = base_dir.join("ZeroNetBridge").join(PROFILE_DIR_NAME);
    let _ = std::fs::create_dir_all(&profile_dir);

    let child = Command::new(&bin)
        .arg(format!("--user-data-dir={}", profile_dir.display()))
        .arg(format!("--proxy-server=http://127.0.0.1:{proxy_port}"))
        .arg("--no-first-run")
        .arg("--no-default-browser-check")
        .arg("https://www.bing.com")
        .spawn()?;

    let pid = child.id();
    auth.register_root_pid(pid);
    info!(browser = name, pid, proxy_port, "launched controlled native browser");
    Ok(name.to_string())
}

/// Starts an in-process ephemeral `127.0.0.1:0` HTTP CONNECT proxy directly feeding raw TLS
/// bytes into USB AOA (`StreamType::OutboundTcp`) with zero JSON/Base64 overhead.
pub async fn start_connect_proxy(
    usb_tx: mpsc::Sender<Frame>,
    outbound_map: OutboundMap,
    auth: BrowserAuthState,
) -> Result<u16> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    info!(port, "in-process PID-verified CONNECT proxy listening on 127.0.0.1");

    let next_ch = Arc::new(AtomicU32::new(2000));

    tokio::spawn(async move {
        loop {
            let Ok((stream, peer)) = listener.accept().await else {
                continue;
            };
            let usb_tx = usb_tx.clone();
            let outbound_map = outbound_map.clone();
            let auth = auth.clone();
            let next_ch = next_ch.clone();

            tokio::spawn(async move {
                let peer_port = peer.port();
                let auth_check = auth.clone();
                let allowed = tokio::task::spawn_blocking(move || auth_check.is_authorized_port(peer_port))
                    .await
                    .unwrap_or(false);

                if !allowed {
                    let mut s = stream;
                    let _ = s
                        .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 9\r\n\r\nForbidden")
                        .await;
                    let _ = s.shutdown().await;
                    return;
                }

                let _ = handle_proxy_client(stream, usb_tx, outbound_map, next_ch).await;
            });
        }
    });

    Ok(port)
}

async fn handle_proxy_client(
    mut stream: TcpStream,
    usb_tx: mpsc::Sender<Frame>,
    outbound_map: OutboundMap,
    next_ch: Arc<AtomicU32>,
) -> Result<()> {
    let mut header_buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        header_buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = header_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if header_buf.len() > 32 * 1024 {
            return Ok(());
        }
    };

    let req_head = String::from_utf8_lossy(&header_buf[..header_end]);
    let first_line = req_head.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");

    let (host, port, is_connect, initial_payload) = if method.eq_ignore_ascii_case("CONNECT") {
        let (h, p) = match target.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.parse::<u16>().unwrap_or(443)),
            None => (target.to_string(), 443),
        };
        (h, p, true, header_buf[header_end..].to_vec())
    } else {
        // Plain HTTP proxy request: extract host/port and rewrite absolute URI to origin-form
        let stripped = target
            .strip_prefix("http://")
            .unwrap_or(target);
        let (host_port, path_q) = match stripped.find('/') {
            Some(i) => (&stripped[..i], &stripped[i..]),
            None => (stripped, "/"),
        };
        let (h, p) = match host_port.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.parse::<u16>().unwrap_or(80)),
            None => (host_port.to_string(), 80),
        };
        let mut rewritten = format!("{method} {path_q} HTTP/1.1\r\n");
        for line in req_head.lines().skip(1) {
            if line.is_empty() {
                break;
            }
            if line.to_ascii_lowercase().starts_with("proxy-") {
                continue;
            }
            rewritten.push_str(line);
            rewritten.push_str("\r\n");
        }
        rewritten.push_str("\r\n");
        let mut payload = rewritten.into_bytes();
        payload.extend_from_slice(&header_buf[header_end..]);
        (h, p, false, payload)
    };

    let ch_id = next_ch.fetch_add(1, Ordering::Relaxed);
    let (ack_tx, ack_rx) = oneshot::channel();
    let (data_tx, mut data_rx) = mpsc::channel::<Vec<u8>>(128);

    {
        let mut map = outbound_map.lock().unwrap();
        map.insert(
            ch_id,
            OutboundPeer {
                tx: data_tx,
                ack_tx: Some(ack_tx),
            },
        );
    }

    let open_payload = serde_json::to_vec(&ControlMsg::OpenOutbound {
        channel_id: ch_id,
        host,
        port,
    })?;
    if usb_tx
        .send(Frame::new(0, StreamType::Control, flags::SYN, open_payload))
        .await
        .is_err()
    {
        outbound_map.lock().unwrap().remove(&ch_id);
        return Ok(());
    }

    let ack = tokio::time::timeout(std::time::Duration::from_secs(15), ack_rx).await;
    match ack {
        Ok(Ok((true, _))) => {
            if is_connect {
                stream
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await?;
            }
        }
        _ => {
            outbound_map.lock().unwrap().remove(&ch_id);
            let _ = stream
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                .await;
            return Ok(());
        }
    }

    if !initial_payload.is_empty() {
        let _ = usb_tx
            .send(Frame::new(ch_id, StreamType::OutboundTcp, 0, initial_payload))
            .await;
    }

    let (mut rd, mut wr) = stream.into_split();
    let write_task = tokio::spawn(async move {
        while let Some(chunk) = data_rx.recv().await {
            if wr.write_all(&chunk).await.is_err() {
                break;
            }
        }
        let _ = wr.shutdown().await;
    });

    let mut rbuf = vec![0u8; 16384];
    loop {
        match rd.read(&mut rbuf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if usb_tx
                    .send(Frame::new(ch_id, StreamType::OutboundTcp, 0, rbuf[..n].to_vec()))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        }
    }

    outbound_map.lock().unwrap().remove(&ch_id);
    if let Ok(close) = serde_json::to_vec(&ControlMsg::CloseChannel { channel_id: ch_id }) {
        let _ = usb_tx
            .send(Frame::new(0, StreamType::Control, flags::FIN, close))
            .await;
    }
    write_task.abort();
    Ok(())
}
