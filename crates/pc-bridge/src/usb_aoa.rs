use anyhow::{anyhow, Context, Result};
use bytes::BytesMut;
use rusb::{Context as UsbContext, DeviceHandle, Direction, TransferType, UsbContext as _};
use std::collections::VecDeque;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tracing::{debug, error, info, warn};
use zeronet_proto::{
    ControlMsg, Frame, StreamType, AOA_PID_ACCESSORY, AOA_PID_ACCESSORY_ADB,
    AOA_REQ_GET_PROTOCOL, AOA_REQ_SEND_STRING, AOA_REQ_START, AOA_VID_GOOGLE,
};

const AOA_MANUFACTURER: &str = "ZeroNetBridge";
const AOA_MODEL: &str = "OfflinePC-Gateway";
const AOA_DESCRIPTION: &str = "Zero-NIC USB AOA Bridge";
const AOA_VERSION: &str = "2.0";
const AOA_URI: &str = "https://github.com/ZaneYork/usb-zeronet-bridge";
const AOA_SERIAL: &str = "ZN-AOA-0002";

const BULK_TIMEOUT: Duration = Duration::from_millis(500);
const READ_BUF_SIZE: usize = 32 * 1024;
const MAX_CONSECUTIVE_STALLS: u32 = 3;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

struct AoaEndpoints {
    handle: Arc<DeviceHandle<UsbContext>>,
    iface: u8,
    ep_in: u8,
    ep_out: u8,
}

impl Drop for AoaEndpoints {
    fn drop(&mut self) {
        let _ = self.handle.release_interface(self.iface);
    }
}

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
                                handle: Arc::new(handle),
                                iface: iface_num,
                                ep_in: i,
                                ep_out: o,
                            });
                        }
                        Err(rusb::Error::Access) | Err(rusb::Error::Busy) => {
                            warn!(iface_num, "AOA interface busy/access-denied; retrying");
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

/// Full-duplex two-thread USB AOA transport (v2.3.2):
/// - Dedicated Bulk-IN reader thread never blocks on Bulk-OUT writes (eliminates deadlock).
/// - Dedicated Bulk-OUT writer thread prioritizes Control & TcpForward (RustDesk/SSH) ahead of
///   OutboundTcp (browser) traffic so heavy browsing never starves RustDesk/SSH.
pub async fn spawn_aoa_transport(
    shutdown: Arc<AtomicBool>,
    usb_connected: Arc<AtomicBool>,
    heartbeat_pending: Arc<AtomicBool>,
) -> Result<(
    mpsc::Sender<Frame>,
    mpsc::Receiver<Frame>,
    std::thread::JoinHandle<()>,
)> {
    let (out_tx, mut out_rx) = mpsc::channel::<Frame>(2048);
    let (in_tx, in_rx) = mpsc::channel::<Frame>(2048);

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
                        "USB AOA accessory connected (full-duplex + QoS priority)"
                    );
                    usb_connected.store(true, Ordering::Release);
                    heartbeat_pending.store(true, Ordering::Release);

                    let session_alive = Arc::new(AtomicBool::new(true));

                    // Spawn dedicated Bulk-IN reader thread so reads NEVER wait on Bulk-OUT writes
                    let rd_handle = ep.handle.clone();
                    let rd_ep_in = ep.ep_in;
                    let rd_alive = session_alive.clone();
                    let rd_shutdown = shutdown.clone();
                    let rd_in_tx = in_tx.clone();

                    let reader_thread = std::thread::spawn(move || {
                        let mut read_acc = BytesMut::with_capacity(READ_BUF_SIZE * 2);
                        let mut tmp = vec![0u8; READ_BUF_SIZE];
                        let mut consecutive_stalls: u32 = 0;

                        while rd_alive.load(Ordering::Acquire) && !rd_shutdown.load(Ordering::Relaxed) {
                            match rd_handle.read_bulk(rd_ep_in, &mut tmp, Duration::from_millis(50)) {
                                Ok(n) if n > 0 => {
                                    consecutive_stalls = 0;
                                    read_acc.extend_from_slice(&tmp[..n]);
                                    loop {
                                        match Frame::decode(&mut read_acc) {
                                            Ok(Some(frame)) => {
                                                if rd_in_tx.blocking_send(frame).is_err() {
                                                    rd_alive.store(false, Ordering::Release);
                                                    return;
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
                                Ok(_) | Err(rusb::Error::Timeout) => {
                                    consecutive_stalls = 0;
                                }
                                Err(rusb::Error::Pipe) => {
                                    consecutive_stalls += 1;
                                    warn!(consecutive_stalls, "USB Bulk-IN stalled (Pipe); invoking clear_halt");
                                    if rd_handle.clear_halt(rd_ep_in).is_err()
                                        || consecutive_stalls >= MAX_CONSECUTIVE_STALLS
                                    {
                                        rd_alive.store(false, Ordering::Release);
                                        return;
                                    }
                                }
                                Err(e) => {
                                    warn!(?e, "USB bulk read disconnected; signaling reconnect");
                                    rd_alive.store(false, Ordering::Release);
                                    return;
                                }
                            }
                        }
                    });

                    // Current thread runs Bulk-OUT writer with 2-level QoS priority queue
                    let mut hi_q: VecDeque<Frame> = VecDeque::with_capacity(256);
                    let mut lo_q: VecDeque<Frame> = VecDeque::with_capacity(512);

                    while session_alive.load(Ordering::Acquire) && !shutdown.load(Ordering::Relaxed) {
                        // Drain all ready frames from out_rx into priority queues
                        while let Ok(frame) = out_rx.try_recv() {
                            match frame.stream_type {
                                StreamType::Control | StreamType::TcpForward => hi_q.push_back(frame),
                                StreamType::OutboundTcp | StreamType::HttpProxy => {
                                    if lo_q.len() < 1024 {
                                        lo_q.push_back(frame);
                                    }
                                }
                            }
                        }

                        // 1. Single-slot coalesced heartbeat (highest priority)
                        if heartbeat_pending.swap(false, Ordering::AcqRel) {
                            if let Ok(hb) = serde_json::to_vec(&ControlMsg::Heartbeat { ts_ms: now_ms() }) {
                                if let Ok(raw) = Frame::new(0, StreamType::Control, 0, hb).encode() {
                                    if let Err(e) = write_all_bulk(&ep.handle, ep.ep_out, &raw) {
                                        warn!(?e, "USB bulk write failed on heartbeat");
                                        session_alive.store(false, Ordering::Release);
                                        break;
                                    }
                                }
                            }
                        }

                        // 2. Prioritize Control + RustDesk/SSH (hi_q) over browser traffic (lo_q)
                        let next_frame = hi_q.pop_front().or_else(|| lo_q.pop_front());
                        if let Some(frame) = next_frame {
                            match frame.encode() {
                                Ok(raw) => {
                                    if let Err(e) = write_all_bulk(&ep.handle, ep.ep_out, &raw) {
                                        warn!(?e, "USB bulk write failed; dropping handle for reconnect");
                                        session_alive.store(false, Ordering::Release);
                                        break;
                                    }
                                }
                                Err(e) => warn!(?e, "frame encode error"),
                            }
                        } else {
                            // Idle sleep (2ms keeps latency near-zero while avoiding 100% CPU spin)
                            std::thread::sleep(Duration::from_millis(2));
                        }
                    }

                    session_alive.store(false, Ordering::Release);
                    let _ = reader_thread.join();

                    usb_connected.store(false, Ordering::Release);
                    heartbeat_pending.store(false, Ordering::Release);
                    drop(ep);
                    drop(ctx);
                    while out_rx.try_recv().is_ok() {}
                    if !shutdown.load(Ordering::Relaxed) {
                        std::thread::sleep(Duration::from_millis(500));
                    }
                }
                None => {
                    usb_connected.store(false, Ordering::Release);
                    heartbeat_pending.store(false, Ordering::Release);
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

pub async fn spawn_mock_usb_transport(
    addr: String,
    usb_connected: Arc<AtomicBool>,
) -> Result<(mpsc::Sender<Frame>, mpsc::Receiver<Frame>)> {
    let (out_tx, mut out_rx) = mpsc::channel::<Frame>(256);
    let (in_tx, in_rx) = mpsc::channel::<Frame>(256);

    let stream = TcpStream::connect(&addr)
        .await
        .with_context(|| format!("connect --mock-usb to {addr}"))?;
    usb_connected.store(true, Ordering::Release);
    let (mut rd, mut wr) = stream.into_split();

    let conn_wr = usb_connected.clone();
    tokio::spawn(async move {
        while let Some(frame) = out_rx.recv().await {
            if let Ok(raw) = frame.encode() {
                if wr.write_all(&raw).await.is_err() {
                    break;
                }
            }
        }
        conn_wr.store(false, Ordering::Release);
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
        usb_connected.store(false, Ordering::Release);
    });

    Ok((out_tx, in_rx))
}

fn write_all_bulk(handle: &DeviceHandle<UsbContext>, ep_out: u8, mut data: &[u8]) -> Result<()> {
    let mut retried_stall = false;
    while !data.is_empty() {
        match handle.write_bulk(ep_out, data, BULK_TIMEOUT) {
            Ok(0) => return Err(anyhow!("bulk write returned 0 bytes")),
            Ok(written) => {
                retried_stall = false;
                data = &data[written..];
            }
            Err(rusb::Error::Pipe) if !retried_stall => {
                retried_stall = true;
                warn!("USB Bulk-OUT endpoint stalled (Pipe); invoking clear_halt and retrying once");
                handle
                    .clear_halt(ep_out)
                    .map_err(|e| anyhow!("clear_halt(ep_out) failed: {e}"))?;
            }
            Err(e) => return Err(anyhow!("bulk write error: {e}")),
        }
    }
    Ok(())
}
