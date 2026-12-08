use anyhow::{anyhow, Context, Result};
use bytes::BytesMut;
use rusb::{Context as UsbContext, DeviceHandle, Direction, TransferType, UsbContext as _};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tracing::{debug, error, info, warn};
use zeronet_proto::{
    Frame, AOA_PID_ACCESSORY, AOA_PID_ACCESSORY_ADB, AOA_REQ_GET_PROTOCOL,
    AOA_REQ_SEND_STRING, AOA_REQ_START, AOA_VID_GOOGLE,
};

const AOA_MANUFACTURER: &str = "ZeroNetBridge";
const AOA_MODEL: &str = "OfflinePC-Gateway";
const AOA_DESCRIPTION: &str = "Zero-NIC USB AOA Bridge";
const AOA_VERSION: &str = "2.0";
const AOA_URI: &str = "https://github.com/ZaneYork/usb-zeronet-bridge";
const AOA_SERIAL: &str = "ZN-AOA-0002";

const BULK_TIMEOUT: Duration = Duration::from_millis(500);
const READ_BUF_SIZE: usize = 16 * 1024;

struct AoaEndpoints {
    handle: DeviceHandle<UsbContext>,
    iface: u8,
    ep_in: u8,
    ep_out: u8,
}

impl Drop for AoaEndpoints {
    fn drop(&mut self) {
        let _ = self.handle.release_interface(self.iface);
    }
}

/// Scans USB devices for an AOA accessory without aborting the entire scan if a single device
/// returns AccessDenied or cannot be opened. Rate-limits AccessDenied warnings.
fn find_accessory_device(ctx: &UsbContext, last_access_warn: &mut Option<Instant>) -> Option<AoaEndpoints> {
    let devices = match ctx.devices() {
        Ok(d) => d,
        Err(e) => {
            warn!(?e, "failed to list USB devices");
            return None;
        }
    };

    for device in devices.iter() {
        let Ok(desc) = device.device_descriptor() else {
            continue;
        };
        if desc.vendor_id() != AOA_VID_GOOGLE
            || (desc.product_id() != AOA_PID_ACCESSORY && desc.product_id() != AOA_PID_ACCESSORY_ADB)
        {
            continue;
        }

        let handle = match device.open() {
            Ok(h) => h,
            Err(rusb::Error::Access) => {
                let should_log = last_access_warn
                    .map(|t| t.elapsed() >= Duration::from_secs(5))
                    .unwrap_or(true);
                if should_log {
                    *last_access_warn = Some(Instant::now());
                    warn!(
                        vid = desc.vendor_id(),
                        pid = desc.product_id(),
                        "AccessDenied opening AOA device (on Windows WinUSB: ensure no other pc-bridge/adb holds the interface, or replug USB if previous process was force-killed)"
                    );
                }
                continue;
            }
            Err(e) => {
                debug!(?e, "skipping unreadable AOA device");
                continue;
            }
        };

        let Ok(config) = device.active_config_descriptor() else {
            continue;
        };

        for iface in config.interfaces() {
            for iface_desc in iface.descriptors() {
                let mut ep_in = None;
                let mut ep_out = None;
                for ep in iface_desc.endpoint_descriptors() {
                    if ep.transfer_type() == TransferType::Bulk {
                        match ep.direction() {
                            Direction::In => ep_in = Some(ep.address()),
                            Direction::Out => ep_out = Some(ep.address()),
                        }
                    }
                }
                if let (Some(i), Some(o)) = (ep_in, ep_out) {
                    let iface_num = iface_desc.interface_number();
                    let _ = handle.detach_kernel_driver(iface_num);
                    match handle.claim_interface(iface_num) {
                        Ok(()) => {
                            *last_access_warn = None;
                            return Some(AoaEndpoints {
                                handle,
                                iface: iface_num,
                                ep_in: i,
                                ep_out: o,
                            });
                        }
                        Err(rusb::Error::Access) | Err(rusb::Error::Busy) => {
                            warn!(
                                iface_num,
                                "AOA interface busy/access-denied; retrying"
                            );
                        }
                        Err(e) => {
                            debug!(iface_num, ?e, "failed to claim AOA interface");
                        }
                    }
                }
            }
        }
    }
    None
}

fn try_negotiate_aoa(ctx: &UsbContext) -> bool {
    let Ok(devices) = ctx.devices() else {
        return false;
    };
    for device in devices.iter() {
        let Ok(desc) = device.device_descriptor() else {
            continue;
        };
        if desc.class_code() == 0x09 {
            continue;
        }
        if desc.vendor_id() == AOA_VID_GOOGLE
            && (desc.product_id() == AOA_PID_ACCESSORY || desc.product_id() == AOA_PID_ACCESSORY_ADB)
        {
            return true;
        }
        let Ok(handle) = device.open() else {
            continue;
        };
        let mut ver_buf = [0u8; 2];
        let req_type_in = rusb::request_type(
            Direction::In,
            rusb::RequestType::Vendor,
            rusb::Recipient::Device,
        );
        if handle
            .read_control(req_type_in, AOA_REQ_GET_PROTOCOL, 0, 0, &mut ver_buf, BULK_TIMEOUT)
            .is_ok()
        {
            let version = u16::from_le_bytes(ver_buf);
            if version >= 1 {
                info!(
                    vid = desc.vendor_id(),
                    pid = desc.product_id(),
                    version,
                    "switching Android device to AOA mode"
                );
                let req_type_out = rusb::request_type(
                    Direction::Out,
                    rusb::RequestType::Vendor,
                    rusb::Recipient::Device,
                );
                let strings = [
                    AOA_MANUFACTURER,
                    AOA_MODEL,
                    AOA_DESCRIPTION,
                    AOA_VERSION,
                    AOA_URI,
                    AOA_SERIAL,
                ];
                let mut ok = true;
                for (idx, val) in strings.iter().enumerate() {
                    let mut payload = val.as_bytes().to_vec();
                    payload.push(0);
                    if handle
                        .write_control(
                            req_type_out,
                            AOA_REQ_SEND_STRING,
                            0,
                            idx as u16,
                            &payload,
                            BULK_TIMEOUT,
                        )
                        .is_err()
                    {
                        ok = false;
                        break;
                    }
                }
                if ok
                    && handle
                        .write_control(req_type_out, AOA_REQ_START, 0, 0, &[], BULK_TIMEOUT)
                        .is_ok()
                {
                    return true;
                }
            }
        }
    }
    false
}

pub async fn spawn_aoa_transport(
    shutdown: Arc<AtomicBool>,
) -> Result<(
    mpsc::Sender<Frame>,
    mpsc::Receiver<Frame>,
    std::thread::JoinHandle<()>,
)> {
    let (out_tx, mut out_rx) = mpsc::channel::<Frame>(256);
    let (in_tx, in_rx) = mpsc::channel::<Frame>(256);

    let join = std::thread::spawn(move || {
        let mut last_access_warn: Option<Instant> = None;

        while !shutdown.load(Ordering::Relaxed) {
            let ctx = match UsbContext::new() {
                Ok(c) => c,
                Err(e) => {
                    error!(?e, "failed to initialize libusb context; retrying in 1s");
                    std::thread::sleep(Duration::from_secs(1));
                    continue;
                }
            };

            match find_accessory_device(&ctx, &mut last_access_warn) {
                Some(ep) => {
                    info!(
                        iface = ep.iface,
                        ep_in = ep.ep_in,
                        ep_out = ep.ep_out,
                        "USB AOA accessory connected"
                    );
                    let mut read_acc = BytesMut::with_capacity(READ_BUF_SIZE * 2);
                    let mut tmp = vec![0u8; READ_BUF_SIZE];

                    'connected: loop {
                        if shutdown.load(Ordering::Relaxed) {
                            info!("USB thread stopping cleanly; releasing AOA interface");
                            break 'connected;
                        }

                        while let Ok(frame) = out_rx.try_recv() {
                            match frame.encode() {
                                Ok(raw) => {
                                    if let Err(e) = write_all_bulk(&ep.handle, ep.ep_out, &raw) {
                                        warn!(?e, "USB bulk write failed; dropping handle for reconnect");
                                        break 'connected;
                                    }
                                }
                                Err(e) => warn!(?e, "frame encode error"),
                            }
                        }

                        match ep.handle.read_bulk(ep.ep_in, &mut tmp, Duration::from_millis(50)) {
                            Ok(n) if n > 0 => {
                                read_acc.extend_from_slice(&tmp[..n]);
                                loop {
                                    match Frame::decode(&mut read_acc) {
                                        Ok(Some(frame)) => {
                                            if in_tx.blocking_send(frame).is_err() {
                                                break 'connected;
                                            }
                                        }
                                        Ok(None) => break,
                                        Err(e) => {
                                            warn!(?e, "corrupted USB frame header; resyncing stream");
                                            continue;
                                        }
                                    }
                                }
                            }
                            Ok(_) => {}
                            Err(rusb::Error::Timeout) => {}
                            Err(e) => {
                                warn!(?e, "USB bulk read disconnected; releasing handle for reconnect");
                                break 'connected;
                            }
                        }
                    }

                    // Explicitly release interface and close WinUSB handle before exit or rescan
                    drop(ep);
                    drop(ctx);
                    while out_rx.try_recv().is_ok() {}
                    if !shutdown.load(Ordering::Relaxed) {
                        std::thread::sleep(Duration::from_millis(500));
                    }
                }
                None => {
                    debug!("no AOA device yet, attempting negotiation");
                    let switched = try_negotiate_aoa(&ctx);
                    drop(ctx);
                    if !shutdown.load(Ordering::Relaxed) {
                        std::thread::sleep(if switched {
                            Duration::from_millis(600)
                        } else {
                            Duration::from_millis(800)
                        });
                    }
                }
            }
        }
    });

    Ok((out_tx, in_rx, join))
}

/// Hardwareless CI / dev mock USB transport:
/// Connects outbound raw TCP to a mock Android USB gateway and streams raw WireFrames.
/// Binds ZERO listening ports on pc-bridge.
pub async fn spawn_mock_usb_transport(
    addr: String,
) -> Result<(mpsc::Sender<Frame>, mpsc::Receiver<Frame>)> {
    let (out_tx, mut out_rx) = mpsc::channel::<Frame>(256);
    let (in_tx, in_rx) = mpsc::channel::<Frame>(256);

    let stream = TcpStream::connect(&addr)
        .await
        .with_context(|| format!("connect --mock-usb to {addr}"))?;
    let (mut rd, mut wr) = stream.into_split();

    tokio::spawn(async move {
        while let Some(frame) = out_rx.recv().await {
            if let Ok(raw) = frame.encode() {
                if wr.write_all(&raw).await.is_err() {
                    break;
                }
            }
        }
    });

    tokio::spawn(async move {
        let mut acc = BytesMut::with_capacity(READ_BUF_SIZE * 2);
        let mut tmp = vec![0u8; READ_BUF_SIZE];
        loop {
            match rd.read(&mut tmp).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    acc.extend_from_slice(&tmp[..n]);
                    loop {
                        match Frame::decode(&mut acc) {
                            Ok(Some(frame)) => {
                                if in_tx.send(frame).await.is_err() {
                                    return;
                                }
                            }
                            Ok(None) => break,
                            Err(e) => {
                                warn!(?e, "mock-usb resyncing frame");
                                continue;
                            }
                        }
                    }
                }
            }
        }
    });

    Ok((out_tx, in_rx))
}

fn write_all_bulk(handle: &DeviceHandle<UsbContext>, ep_out: u8, mut data: &[u8]) -> Result<()> {
    while !data.is_empty() {
        let written = handle
            .write_bulk(ep_out, data, BULK_TIMEOUT)
            .map_err(|e| anyhow!("bulk write error: {e}"))?;
        if written == 0 {
            return Err(anyhow!("bulk write returned 0 bytes"));
        }
        data = &data[written..];
    }
    Ok(())
}
