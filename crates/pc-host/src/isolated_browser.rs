use anyhow::Result;
use tokio::sync::mpsc;
use zeronet_proto::Frame;

/// Launches a controlled browser inside an isolated Linux network namespace (`CLONE_NEWNET`)
/// connected to the host USB mux ONLY via an inherited `socketpair` file descriptor.
///
/// The host end of the socketpair is wired into an async UnixStream task forwarding
/// JSON-line `HttpProxyRequest` frames directly into `usb_tx` (zero host TCP ports).
#[cfg(target_os = "linux")]
pub fn launch_linux_isolated(browser_bin: &str, usb_tx: mpsc::Sender<Frame>) -> Result<()> {
    use nix::sched::{unshare, CloneFlags};
    use nix::sys::socket::{socketpair, AddressFamily, SockFlag, SockType};
    use std::os::unix::io::{AsRawFd, IntoRawFd};
    use std::os::unix::net::UnixStream as StdUnixStream;
    use std::os::unix::process::CommandExt;
    use std::process::Command;
    use tokio::io::{AsyncBufReadExt, BufReader};
    use tokio::net::UnixStream;
    use tracing::{info, warn};
    use zeronet_proto::{HttpProxyRequest, StreamType, MAX_PAYLOAD_LEN};

    let (host_sock, child_sock) = socketpair(
        AddressFamily::Unix,
        SockType::Stream,
        None,
        SockFlag::empty(),
    )?;

    let child_fd = child_sock.as_raw_fd();
    info!(browser_bin, child_fd, "spawning browser in CLONE_NEWNET namespace");

    let mut cmd = Command::new(browser_bin);
    cmd.env("ZERONET_BRIDGE_FD", child_fd.to_string());
    cmd.arg("--no-first-run");
    cmd.arg("--user-data-dir=/tmp/zeronet-isolated-profile");

    unsafe {
        cmd.pre_exec(move || {
            unshare(CloneFlags::CLONE_NEWNET)
                .map_err(|e| std::io::Error::from_raw_os_error(e as i32))?;
            Ok(())
        });
    }

    let _child = cmd.spawn()?;
    drop(child_sock);

    // Wire host end of socketpair into async UnixStream -> usb_tx bridge
    let std_stream = unsafe {
        use std::os::unix::io::FromRawFd;
        StdUnixStream::from_raw_fd(host_sock.into_raw_fd())
    };
    std_stream.set_nonblocking(true)?;
    let unix_stream = UnixStream::from_std(std_stream)?;

    tokio::spawn(async move {
        let mut lines = BufReader::new(unix_stream).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            if let Ok(req) = serde_json::from_str::<HttpProxyRequest>(&line) {
                if let Ok(payload) = serde_json::to_vec(&req) {
                    if payload.len() <= MAX_PAYLOAD_LEN {
                        if usb_tx
                            .send(Frame::new(1001, StreamType::HttpProxy, 0, payload))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    } else {
                        warn!(len = payload.len(), "isolated namespace request exceeds MAX_PAYLOAD_LEN");
                    }
                }
            }
        }
    });

    Ok(())
}
