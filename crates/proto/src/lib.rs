use bytes::{Buf, BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Fixed 2-byte magic header: "ZN" (ZeroNet)
pub const FRAME_MAGIC: [u8; 2] = [0x5A, 0x4E];
pub const FRAME_HEADER_LEN: usize = 12;
pub const MAX_PAYLOAD_LEN: usize = 16 * 1024 * 1024; // 16 MiB

/// USB AOA 2.0 Vendor/Product IDs & Control Request Codes
pub const AOA_VID_GOOGLE: u16 = 0x18D1;
pub const AOA_PID_ACCESSORY: u16 = 0x2D00;
pub const AOA_PID_ACCESSORY_ADB: u16 = 0x2D01;

pub const AOA_REQ_GET_PROTOCOL: u8 = 51;
pub const AOA_REQ_SEND_STRING: u8 = 52;
pub const AOA_REQ_START: u8 = 53;

#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("unknown stream type: {0}")]
    UnknownStreamType(u8),
    #[error("payload exceeds max length: {0}")]
    PayloadTooLarge(usize),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StreamType {
    /// Control plane messages on channel_id = 0
    Control = 0x01,
    /// Bidirectional TCP-over-USB forwarding (RustDesk 127.0.0.1:21118, SSH 127.0.0.1:22, etc.)
    TcpForward = 0x02,
    /// Isolated browser HTTP-over-USB request/response
    HttpProxy = 0x04,
}

impl TryFrom<u8> for StreamType {
    type Error = ProtoError;
    fn try_from(v: u8) -> Result<Self, Self::Error> {
        match v {
            0x01 => Ok(Self::Control),
            0x02 => Ok(Self::TcpForward),
            0x04 => Ok(Self::HttpProxy),
            other => Err(ProtoError::UnknownStreamType(other)),
        }
    }
}

pub mod flags {
    pub const SYN: u8 = 0x01;
    pub const ACK: u8 = 0x02;
    pub const FIN: u8 = 0x04;
}

/// Wire frame:
/// [magic: 2B][channel_id: u32 BE][stream_type: u8][flags: u8][length: u32 BE][payload]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub channel_id: u32,
    pub stream_type: StreamType,
    pub flags: u8,
    pub payload: Bytes,
}

impl Frame {
    pub fn new(channel_id: u32, stream_type: StreamType, flags: u8, payload: impl Into<Bytes>) -> Self {
        Self {
            channel_id,
            stream_type,
            flags,
            payload: payload.into(),
        }
    }

    pub fn encode(&self) -> Result<Bytes, ProtoError> {
        if self.payload.len() > MAX_PAYLOAD_LEN {
            return Err(ProtoError::PayloadTooLarge(self.payload.len()));
        }
        let mut buf = BytesMut::with_capacity(FRAME_HEADER_LEN + self.payload.len());
        buf.put_slice(&FRAME_MAGIC);
        buf.put_u32(self.channel_id);
        buf.put_u8(self.stream_type as u8);
        buf.put_u8(self.flags);
        buf.put_u32(self.payload.len() as u32);
        buf.put_slice(&self.payload);
        Ok(buf.freeze())
    }

    /// Resyncing frame decoder:
    /// - Skips leading non-magic garbage bytes.
    /// - Consumes bad 2-byte magic before returning `Err` on unknown stream_type or >16 MiB length.
    pub fn decode(buf: &mut BytesMut) -> Result<Option<Self>, ProtoError> {
        if let Some(pos) = buf.windows(2).position(|w| w == FRAME_MAGIC) {
            if pos > 0 {
                buf.advance(pos);
            }
        } else {
            if buf.len() > 1 {
                let keep = if *buf.last().unwrap() == FRAME_MAGIC[0] { 1 } else { 0 };
                let drop_len = buf.len() - keep;
                buf.advance(drop_len);
            }
            return Ok(None);
        }

        if buf.len() < FRAME_HEADER_LEN {
            return Ok(None);
        }

        let stream_type_raw = buf[6];
        let stream_type = match StreamType::try_from(stream_type_raw) {
            Ok(st) => st,
            Err(e) => {
                buf.advance(2);
                return Err(e);
            }
        };

        let payload_len = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]) as usize;
        if payload_len > MAX_PAYLOAD_LEN {
            buf.advance(2);
            return Err(ProtoError::PayloadTooLarge(payload_len));
        }

        let total_len = FRAME_HEADER_LEN + payload_len;
        if buf.len() < total_len {
            return Ok(None);
        }

        buf.advance(2);
        let channel_id = buf.get_u32();
        let _ = buf.get_u8();
        let flags = buf.get_u8();
        buf.advance(4);
        let payload = buf.split_to(payload_len).freeze();

        Ok(Some(Self {
            channel_id,
            stream_type,
            flags,
            payload,
        }))
    }
}

/// Control plane messages (channel_id = 0)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum ControlMsg {
    /// Request pc-bridge to open a whitelisted local loopback TCP connection (e.g. "127.0.0.1:21118")
    OpenForward { channel_id: u32, target: String },
    /// Response from pc-bridge indicating whitelist approval & connection status
    ForwardAck {
        channel_id: u32,
        accepted: bool,
        #[serde(default)]
        error: Option<String>,
    },
    /// Gracefully close an active forwarded TCP stream
    CloseChannel { channel_id: u32 },
    Heartbeat { ts_ms: u64 },
}

/// HTTP-over-USB proxy messages for the isolated PC browser
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpProxyRequest {
    pub request_id: String,
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body_b64: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpProxyResponse {
    pub request_id: String,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body_b64: String,
    pub error: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_resyncs_after_bad_stream_type() {
        let mut buf = BytesMut::new();
        buf.extend_from_slice(&[0x5A, 0x4E, 0, 0, 0, 1, 0xFF, 0, 0, 0, 0, 0]);
        let good = Frame::new(7, StreamType::TcpForward, 0, b"ok".to_vec())
            .encode()
            .unwrap();
        buf.extend_from_slice(&good);

        assert!(matches!(
            Frame::decode(&mut buf),
            Err(ProtoError::UnknownStreamType(0xFF))
        ));
        let decoded = Frame::decode(&mut buf).unwrap().unwrap();
        assert_eq!(decoded.channel_id, 7);
        assert_eq!(&decoded.payload[..], b"ok");
    }
}
