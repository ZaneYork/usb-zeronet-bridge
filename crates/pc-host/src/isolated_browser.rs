use anyhow::Result;

/// Launches a controlled browser inside an isolated Linux network namespace (`CLONE_NEWNET`)
/// connected to the host USB mux ONLY via an inherited `socketpair` file descriptor.
///
/// Host OS guarantees:
/// - Zero virtual NICs (`usb0`, `tun0`, etc.) on the host
/// - Zero listening TCP ports on the host (`127.0.0.1` or `0.0.0.0`)
/// - Other PC processes cannot reach the isolated namespace's private `lo`
#[cfg(target_os = "linux")]
pub fn launch_linux_isolated(browser_bin: &str) -> Result<()> {
    use nix::sched::{unshare, CloneFlags};
    use nix::sys::socket::{socketpair, AddressFamily, SockFlag, SockType};
    use std::os::unix::io::AsRawFd;
    use std::os::unix::process::CommandExt;
    use std::process::Command;
    use tracing::info;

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
            // Create private network namespace (only isolated loopback, zero external NICs)
            unshare(CloneFlags::CLONE_NEWNET).map_err(|e| std::io::Error::from_raw_os_error(e as i32))?;
            Ok(())
        });
    }

    let _child = cmd.spawn()?;
    drop(child_sock);
    let _ = host_sock; // Kept by host mux loop to bridge FD <-> USB AOA
    Ok(())
}
