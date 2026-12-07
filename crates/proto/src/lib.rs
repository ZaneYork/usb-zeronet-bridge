use bytes::{Buf, BufMut, Bytes, BytesMut};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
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
    #[error("incomplete frame: need at least {0} more bytes")]
    Incomplete(usize),
    #[error("invalid magic bytes: {0:?}")]
    InvalidMagic([u8; 2]),
    #[error("unknown stream type: {0}")]
    UnknownStreamType(u8),
    #[error("payload exceeds max length: {0}")]
    PayloadTooLarge(usize),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("aead crypto error")]
    Crypto,
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StreamType {
    Control = 0x01,
    RemoteDesktop = 0x02,
    PtyTerminal = 0x03,
    HttpProxy = 0x04,
    TunnelStream = 0x05,
}

impl TryFrom<u8> for StreamType {
    type Error = ProtoError;
    fn try_from(v: u8) -> Result<Self, Self::Error> {
        match v {
            0x01 => Ok(Self::Control),
            0x02 => Ok(Self::RemoteDesktop),
            0x03 => Ok(Self::PtyTerminal),
            0x04 => Ok(Self::HttpProxy),
            0x05 => Ok(Self::TunnelStream),
            other => Err(ProtoError::UnknownStreamType(other)),
        }
    }
}

pub mod flags {
    pub const SYN: u8 = 0x01;
    pub const ACK: u8 = 0x02;
    pub const FIN: u8 = 0x04;
    pub const E2EE_ENCRYPTED: u8 = 0x08;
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

    pub fn decode(buf: &mut BytesMut) -> Result<Option<Self>, ProtoError> {
        if buf.len() < FRAME_HEADER_LEN {
            return Ok(None);
        }
        if buf[0..2] != FRAME_MAGIC {
            return Err(ProtoError::InvalidMagic([buf[0], buf[1]]));
        }
        let payload_len = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]) as usize;
        if payload_len > MAX_PAYLOAD_LEN {
            return Err(ProtoError::PayloadTooLarge(payload_len));
        }
        let total_len = FRAME_HEADER_LEN + payload_len;
        if buf.len() < total_len {
            return Ok(None);
        }

        buf.advance(2); // magic
        let channel_id = buf.get_u32();
        let stream_type = StreamType::try_from(buf.get_u8())?;
        let flags = buf.get_u8();
        buf.advance(4); // length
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
    Hello { device_id: String, pubkey_b64: String },
    HelloAck { accepted: bool, pubkey_b64: String },
    OpenChannel { channel_id: u32, stream_type: StreamType, target: Option<String> },
    CloseChannel { channel_id: u32 },
    PtyResize { channel_id: u32, cols: u16, rows: u16 },
    Heartbeat { ts_ms: u64 },
}

/// Remote Desktop events
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum DesktopEvent {
    ScreenFrame { width: u32, height: u32, zstd_rgba_b64: String },
    MouseMove { x: i32, y: i32 },
    MouseButton { button: String, pressed: bool },
    MouseWheel { delta_y: i32 },
    KeyInput { key: String, pressed: bool },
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

/// E2EE session cipher using ChaCha20-Poly1305
pub struct E2eeCipher {
    cipher: ChaCha20Poly1305,
}

impl E2eeCipher {
    pub fn from_shared_secret(secret: &[u8; 32]) -> Self {
        Self {
            cipher: ChaCha20Poly1305::new(secret.into()),
        }
    }

    pub fn encrypt(&self, seq: u64, plaintext: &[u8]) -> Result<Vec<u8>, ProtoError> {
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[4..12].copy_from_slice(&seq.to_be_bytes());
        let nonce = Nonce::from_slice(&nonce_bytes);
        let mut out = Vec::with_capacity(8 + plaintext.len() + 16);
        out.extend_from_slice(&seq.to_be_bytes());
        let ct = self.cipher.encrypt(nonce, plaintext).map_err(|_| ProtoError::Crypto)?;
        out.extend_from_slice(&ct);
        Ok(out)
    }

    pub fn decrypt(&self, data: &[u8]) -> Result<Vec<u8>, ProtoError> {
        if data.len() < 8 {
            return Err(ProtoError::Crypto);
        }
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[4..12].copy_from_slice(&data[0..8]);
        let nonce = Nonce::from_slice(&nonce_bytes);
        self.cipher.decrypt(nonce, &data[8..]).map_err(|_| ProtoError::Crypto)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_frame_and_e2ee() {
        let secret = [42u8; 32];
        let cipher = E2eeCipher::from_shared_secret(&secret);
        let encrypted = cipher.encrypt(1, b"hello offline pc").unwrap();

        let frame = Frame::new(7, StreamType::PtyTerminal, flags::E2EE_ENCRYPTED, encrypted);
        let encoded = frame.encode().unwrap();

        let mut buf = BytesMut::from(&encoded[..]);
        let decoded = Frame::decode(&mut buf).unwrap().unwrap();
        assert_eq!(decoded.channel_id, 7);
        assert_eq!(decoded.stream_type, StreamType::PtyTerminal);
        let plain = cipher.decrypt(&decoded.payload).unwrap();
        assert_eq!(plain, b"hello offline pc");
    }
}
