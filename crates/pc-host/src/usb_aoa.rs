use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use bytes::BytesMut;
use futures_util::{SinkExt, StreamExt};
use rusb::{Context as UsbContext, DeviceHandle, Direction, TransferType, UsbContext as _};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio_tungstenite::{connect_async, tungstenite::Message};
use tracing::{debug, error, info, warn};
use zeronet_proto::{
    Frame, HttpProxyRequest, HttpProxyResponse, StreamType, AOA_PID_ACCESSORY,
    AOA_PID_ACCESSORY_ADB, AOA_REQ_GET_PROTOCOL, AOA_REQ_SEND_STRING, AOA_REQ_START,
    AOA_VID_GOOGLE,
};

const AOA_MANUFACTURER: &str = "ZeroNetBridge";
const AOA_MODEL: &str = "OfflinePC-Gateway";
const AOA_DESCRIPTION: &str = "Zero-IP Point-to-Point USB Tunnel";
const AOA_VERSION: &str = "1.0";
const AOA_URI: &str = "https://github.com/zeronet-bridge/usb-aoa";
const AOA_SERIAL: &str = "ZN-AOA-0001";

const BULK_TIMEOUT: Duration = Duration::from_millis(500);
const READ_BUF_SIZE: usize = 16 * 1024;

struct AoaEndpoints {
    handle: DeviceHandle<UsbContext>,
    iface: u8,
    ep_in: u8,
    ep_out: u8,
}

fn find_accessory_device(ctx: &UsbContext) -> Result<Option<AoaEndpoints>> {
    for device in ctx.devices()?.iter() {
        let desc = device.device_descriptor()?;
        if desc.vendor_id() == AOA_VID_GOOGLE
            && (desc.product_id() == AOA_PID_ACCESSORY || desc.product_id() == AOA_PID_ACCESSORY_ADB)
        {
            let handle = device.open().context("open AOA device")?;
            let config = device.active_config_descriptor()?;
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
                        handle.claim_interface(iface_num)?;
                        return Ok(Some(AoaEndpoints {
                            handle,
                            iface: iface_num,
                            ep_in: i,
                            ep_out: o,
                        }));
                    }
                }
            }
        }
    }
    Ok(None)
}

fn try_negotiate_aoa(ctx: &UsbContext) -> Result<bool> {
    for device in ctx.devices()?.iter() {
        let desc = device.device_descriptor()?;
        if desc.class_code() == 0x09 {
            continue;
        }
        if desc.vendor_id() == AOA_VID_GOOGLE
            && (desc.product_id() == AOA_PID_ACCESSORY || desc.product_id() == AOA_PID_ACCESSORY_ADB)
        {
            return Ok(true);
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
                info!(vid = desc.vendor_id(), pid = desc.product_id(), version, "switching Android device to AOA mode");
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
                for (idx, val) in strings.iter().enumerate() {
                    let mut payload = val.as_bytes().to_vec();
                    payload.push(0);
                    handle.write_control(
                        req_type_out,
                        AOA_REQ_SEND_STRING,
                        0,
                        idx as u16,
                        &payload,
                        BULK_TIMEOUT,
                    )?;
                }
                handle.write_control(req_type_out, AOA_REQ_START, 0, 0, &[], BULK_TIMEOUT)?;
                return Ok(true);
            }
        }
    }
    Ok(false)
}

pub async fn spawn_aoa_transport() -> Result<(mpsc::Sender<Frame>, mpsc::Receiver<Frame>)> {
    let (out_tx, mut out_rx) = mpsc::channel::<Frame>(256);
    let (in_tx, in_rx) = mpsc::channel::<Frame>(256);

    std::thread::spawn(move || {
        let ctx = match UsbContext::new() {
            Ok(c) => c,
            Err(e) => {
                error!(?e, "failed to initialize libusb context");
                return;
            }
        };

        loop {
            match find_accessory_device(&ctx) {
                Ok(Some(ep)) => {
                    info!(iface = ep.iface, ep_in = ep.ep_in, ep_out = ep.ep_out, "USB AOA accessory connected");
                    let mut read_acc = BytesMut::with_capacity(READ_BUF_SIZE * 2);
                    let mut tmp = vec![0u8; READ_BUF_SIZE];

                    loop {
                        while let Ok(frame) = out_rx.try_recv() {
                            match frame.encode() {
                                Ok(raw) => {
                                    if let Err(e) = write_all_bulk(&ep.handle, ep.ep_out, &raw) {
                                        warn!(?e, "USB bulk write failed");
                                        break;
                                    }
                                }
                                Err(e) => warn!(?e, "frame encode error"),
                            }
                        }

                        match ep.handle.read_bulk(ep.ep_in, &mut tmp, Duration::from_millis(50)) {
                            Ok(n) if n > 0 => {
                                read_acc.extend_from_slice(&tmp[..n]);
                                // Resync loop: never wedge on corrupted frame headers
                                loop {
                                    match Frame::decode(&mut read_acc) {
                                        Ok(Some(frame)) => {
                                            if in_tx.blocking_send(frame).is_err() {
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
                            Ok(_) => {}
                            Err(rusb::Error::Timeout) => {}
                            Err(e) => {
                                warn!(?e, "USB bulk read disconnected; waiting for reconnect");
                                break;
                            }
                        }
                    }
                    let _ = ep.handle.release_interface(ep.iface);
                }
                Ok(None) => {
                    debug!("no AOA device yet, attempting negotiation");
                    let _ = try_negotiate_aoa(&ctx);
                    std::thread::sleep(Duration::from_secs(1));
                }
                Err(e) => {
                    warn!(?e, "USB scan error");
                    std::thread::sleep(Duration::from_secs(2));
                }
            }
        }
    });

    Ok((out_tx, in_rx))
}

/// Hardwareless E2E / CI mock USB AOA transport:
/// - Simulates the Android gateway over an outbound WS connection to `relay_url`
/// - Handles `StreamType::HttpProxy` locally (simulating Android OkHttp) without touching relay
/// - Binds ZERO listening ports on pc-host
pub async fn spawn_mock_usb_transport(
    relay_url: String,
    device_id: String,
    auth_token: String,
) -> Result<(mpsc::Sender<Frame>, mpsc::Receiver<Frame>)> {
    let (out_tx, mut out_rx) = mpsc::channel::<Frame>(256);
    let (in_tx, in_rx) = mpsc::channel::<Frame>(256);

    let (ws_stream, _) = connect_async(&relay_url)
        .await
        .with_context(|| format!("connect mock-usb to relay {relay_url}"))?;
    let (mut ws_tx, mut ws_rx) = ws_stream.split();

    let reg = serde_json::json!({
        "role": "gateway",
        "device_id": device_id,
        "token": auth_token,
    })
    .to_string();
    ws_tx.send(Message::Text(reg)).await?;

    // Expect authentication confirmation text
    if let Some(Ok(Message::Text(resp))) = ws_rx.next().await {
        if resp.contains("unauthorized") {
            anyhow::bail!("mock-usb gateway authentication rejected by relay");
        }
    }

    let in_tx_http = in_tx.clone();
    tokio::spawn(async move {
        while let Some(frame) = out_rx.recv().await {
            if frame.stream_type == StreamType::HttpProxy {
                // Simulate Android HttpProxyExecutor returning HTTP 200 locally
                if let Ok(req) = serde_json::from_slice::<HttpProxyRequest>(&frame.payload) {
                    let body = format!(
                        "{{\"ok\":true,\"via\":\"mock-android-usb\",\"method\":\"{}\",\"url\":\"{}\"}}",
                        req.method, req.url
                    );
                    let resp = HttpProxyResponse {
                        request_id: req.request_id,
                        status: 200,
                        headers: vec![("content-type".into(), "application/json".into())],
                        body_b64: B64.encode(body.as_bytes()),
                        error: None,
                    };
                    if let Ok(raw) = serde_json::to_vec(&resp) {
                        let _ = in_tx_http
                            .send(Frame::new(frame.channel_id, StreamType::HttpProxy, 0, raw))
                            .await;
                    }
                }
                continue;
            }
            if let Ok(raw) = frame.encode() {
                if ws_tx.send(Message::Binary(raw.to_vec())).await.is_err() {
                    break;
                }
            }
        }
    });

    tokio::spawn(async move {
        let mut acc = BytesMut::new();
        while let Some(Ok(msg)) = ws_rx.next().await {
            if let Message::Binary(data) = msg {
                acc.extend_from_slice(&data);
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
