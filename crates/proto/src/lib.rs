use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicU64, Ordering};
use thiserror::Error;
use x25519_dalek::{PublicKey, StaticSecret};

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
    #[error("invalid base64 or key length")]
    InvalidKey,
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

    /// Resyncing frame decoder:
    /// - Skips any leading non-magic garbage bytes.
    /// - On invalid `stream_type` or `payload_len > MAX_PAYLOAD_LEN`, consumes the 2-byte magic
    ///   before returning `Err(...)` so callers can log and continue decoding without deadlocking.
    pub fn decode(buf: &mut BytesMut) -> Result<Option<Self>, ProtoError> {
        // Resync to FRAME_MAGIC
        if let Some(pos) = buf.windows(2).position(|w| w == FRAME_MAGIC) {
            if pos > 0 {
                buf.advance(pos);
            }
        } else {
            // Keep at most 1 trailing byte in case it is the first byte of FRAME_MAGIC (0x5A)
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
                // Consume bad magic so stream can resync on next call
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

        buf.advance(2); // magic
        let channel_id = buf.get_u32();
        let _ = buf.get_u8(); // stream_type (already parsed)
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

/// X25519 ephemeral keypair for E2EE session establishment
pub struct E2eeKeypair {
    secret: StaticSecret,
    public: PublicKey,
}

impl E2eeKeypair {
    pub fn generate() -> Self {
        let secret = StaticSecret::random_from_rng(OsRng);
        let public = PublicKey::from(&secret);
        Self { secret, public }
    }

    pub fn public_key_b64(&self) -> String {
        B64.encode(self.public.as_bytes())
    }

    pub fn derive_cipher(&self, peer_pubkey_b64: &str) -> Result<E2eeCipher, ProtoError> {
        let raw = B64.decode(peer_pubkey_b64.trim()).map_err(|_| ProtoError::InvalidKey)?;
        if raw.len() != 32 {
            return Err(ProtoError::InvalidKey);
        }
        let mut peer_bytes = [0u8; 32];
        peer_bytes.copy_from_slice(&raw);
        let peer_pub = PublicKey::from(peer_bytes);
        let shared = self.secret.diffie_hellman(&peer_pub);

        // Domain-separated SHA-256 KDF: SHA256(shared_secret || "zeronet-e2ee-v1")
        let mut hasher = Sha256::new();
        hasher.update(shared.as_bytes());
        hasher.update(b"zeronet-e2ee-v1");
        let derived: [u8; 32] = hasher.finalize().into();

        Ok(E2eeCipher::from_shared_secret(&derived))
    }
}

/// E2EE session cipher using ChaCha20-Poly1305 with monotonic sequence nonce
pub struct E2eeCipher {
    cipher: ChaCha20Poly1305,
    tx_seq: AtomicU64,
}

impl E2eeCipher {
    pub fn from_shared_secret(secret: &[u8; 32]) -> Self {
        Self {
            cipher: ChaCha20Poly1305::new(secret.into()),
            tx_seq: AtomicU64::new(1),
        }
    }

    pub fn encrypt_next(&self, plaintext: &[u8]) -> Result<Vec<u8>, ProtoError> {
        let seq = self.tx_seq.fetch_add(1, Ordering::Relaxed);
        self.encrypt(seq, plaintext)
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
    fn x25519_e2ee_roundtrip() {
        let pc_kp = E2eeKeypair::generate();
        let ctrl_kp = E2eeKeypair::generate();
        let pc_cipher = pc_kp.derive_cipher(&ctrl_kp.public_key_b64()).unwrap();
        let ctrl_cipher = ctrl_kp.derive_cipher(&pc_kp.public_key_b64()).unwrap();

        let ct = ctrl_cipher.encrypt_next(b"secret pty command").unwrap();
        let pt = pc_cipher.decrypt(&ct).unwrap();
        assert_eq!(pt, b"secret pty command");
    }

    #[test]
    fn decode_resyncs_after_bad_stream_type() {
        let mut buf = BytesMut::new();
        // Bad stream type (0xFF) followed by a valid frame
        buf.extend_from_slice(&[0x5A, 0x4E, 0, 0, 0, 1, 0xFF, 0, 0, 0, 0, 0]);
        let good = Frame::new(5, StreamType::PtyTerminal, 0, b"ok".to_vec())
            .encode()
            .unwrap();
        buf.extend_from_slice(&good);

        assert!(matches!(Frame::decode(&mut buf), Err(ProtoError::UnknownStreamType(0xFF))));
        let decoded = Frame::decode(&mut buf).unwrap().unwrap();
        assert_eq!(decoded.channel_id, 5);
        assert_eq!(&decoded.payload[..], b"ok");
    }
}
