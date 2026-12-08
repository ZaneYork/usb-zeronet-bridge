use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use thiserror::Error;
use x25519_dalek::{PublicKey, StaticSecret};

/// Fixed 2-byte magic header: "ZN" (ZeroNet)
pub const FRAME_MAGIC: [u8; 2] = [0x5A, 0x4E];
pub const FRAME_HEADER_LEN: usize = 12;
pub const MAX_PAYLOAD_LEN: usize = 16 * 1024 * 1024; // 16 MiB

/// Direction-separated 4-byte nonce prefixes (belt-and-suspenders alongside separate TX/RX keys)
pub const NONCE_PREFIX_C2H: [u8; 4] = [0x43, 0x32, 0x48, 0x00]; // "C2H\0"
pub const NONCE_PREFIX_H2C: [u8; 4] = [0x48, 0x32, 0x43, 0x00]; // "H2C\0"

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
    #[error("peer identity authentication failed")]
    AuthFailed,
    #[error("replayed or out-of-window sequence number: {0}")]
    ReplayDetected(u64),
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

        buf.advance(2); // magic
        let channel_id = buf.get_u32();
        let _ = buf.get_u8(); // stream_type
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

/// Control plane messages (channel_id = 0) with Ed25519 peer authentication
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum ControlMsg {
    Hello {
        device_id: String,
        pubkey_b64: String,
        #[serde(default)]
        identity_pubkey_b64: String,
        #[serde(default)]
        sig_b64: String,
    },
    HelloAck {
        accepted: bool,
        pubkey_b64: String,
        #[serde(default)]
        identity_pubkey_b64: String,
        #[serde(default)]
        sig_b64: String,
    },
    OpenChannel { channel_id: u32, stream_type: StreamType, target: Option<String> },
    CloseChannel { channel_id: u32 },
    PtyResize { channel_id: u32, cols: u16, rows: u16 },
    Heartbeat { ts_ms: u64 },
}

/// Remote Desktop events
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum DesktopEvent {
    ScreenFrame {
        width: u32,
        height: u32,
        zstd_rgba_b64: String,
        /// Explicit capture provenance: "win32-gdi" | "synthetic-test-pattern"
        source: String,
    },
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum E2eeRole {
    Host,
    Controller,
}

/// Static Ed25519 identity keypair used to authenticate ephemeral X25519 handshakes (prevents relay MITM)
pub struct IdentityKeypair {
    signing: SigningKey,
}

impl IdentityKeypair {
    pub fn generate() -> Self {
        Self {
            signing: SigningKey::generate(&mut OsRng),
        }
    }

    pub fn from_seed_b64(seed_b64: &str) -> Result<Self, ProtoError> {
        let raw = B64.decode(seed_b64.trim()).map_err(|_| ProtoError::InvalidKey)?;
        if raw.len() != 32 {
            return Err(ProtoError::InvalidKey);
        }
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&raw);
        Ok(Self {
            signing: SigningKey::from_bytes(&seed),
        })
    }

    pub fn public_key_b64(&self) -> String {
        B64.encode(self.signing.verifying_key().to_bytes())
    }

    pub fn sign_hello(&self, device_id: &str, x25519_pub_b64: &str) -> String {
        let msg = hello_transcript(device_id, x25519_pub_b64);
        let sig: Signature = self.signing.sign(&msg);
        B64.encode(sig.to_bytes())
    }

    pub fn sign_hello_ack(
        &self,
        device_id: &str,
        host_x25519_pub_b64: &str,
        ctrl_x25519_pub_b64: &str,
    ) -> String {
        let msg = hello_ack_transcript(device_id, host_x25519_pub_b64, ctrl_x25519_pub_b64);
        let sig: Signature = self.signing.sign(&msg);
        B64.encode(sig.to_bytes())
    }
}

pub fn hello_transcript(device_id: &str, x25519_pub_b64: &str) -> Vec<u8> {
    format!("zeronet-handshake-v2-hello|{device_id}|{x25519_pub_b64}").into_bytes()
}

pub fn hello_ack_transcript(
    device_id: &str,
    host_x25519_pub_b64: &str,
    ctrl_x25519_pub_b64: &str,
) -> Vec<u8> {
    format!("zeronet-handshake-v2-ack|{device_id}|{host_x25519_pub_b64}|{ctrl_x25519_pub_b64}")
        .into_bytes()
}

pub fn verify_pinned_hello(
    pinned_identity_pub_b64: &str,
    presented_identity_pub_b64: &str,
    device_id: &str,
    x25519_pub_b64: &str,
    sig_b64: &str,
) -> Result<(), ProtoError> {
    let pinned_raw = B64
        .decode(pinned_identity_pub_b64.trim())
        .map_err(|_| ProtoError::AuthFailed)?;
    let presented_raw = B64
        .decode(presented_identity_pub_b64.trim())
        .map_err(|_| ProtoError::AuthFailed)?;
    if pinned_raw.len() != 32 || presented_raw.len() != 32 || pinned_raw != presented_raw {
        return Err(ProtoError::AuthFailed);
    }
    let mut vk_bytes = [0u8; 32];
    vk_bytes.copy_from_slice(&pinned_raw);
    let vk = VerifyingKey::from_bytes(&vk_bytes).map_err(|_| ProtoError::AuthFailed)?;

    let sig_raw = B64.decode(sig_b64.trim()).map_err(|_| ProtoError::AuthFailed)?;
    if sig_raw.len() != 64 {
        return Err(ProtoError::AuthFailed);
    }
    let mut sig_bytes = [0u8; 64];
    sig_bytes.copy_from_slice(&sig_raw);
    let sig = Signature::from_bytes(&sig_bytes);

    let msg = hello_transcript(device_id, x25519_pub_b64);
    vk.verify(&msg, &sig).map_err(|_| ProtoError::AuthFailed)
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

    /// Derives direction-separated ChaCha20-Poly1305 keys (c2h vs h2c) + distinct nonce prefixes.
    pub fn derive_cipher(&self, peer_pubkey_b64: &str, role: E2eeRole) -> Result<E2eeCipher, ProtoError> {
        let raw = B64.decode(peer_pubkey_b64.trim()).map_err(|_| ProtoError::InvalidKey)?;
        if raw.len() != 32 {
            return Err(ProtoError::InvalidKey);
        }
        let mut peer_bytes = [0u8; 32];
        peer_bytes.copy_from_slice(&raw);
        let peer_pub = PublicKey::from(peer_bytes);
        let shared = self.secret.diffie_hellman(&peer_pub);

        let key_c2h = derive_dir_key(shared.as_bytes(), b"zeronet-e2ee-v2-c2h");
        let key_h2c = derive_dir_key(shared.as_bytes(), b"zeronet-e2ee-v2-h2c");

        Ok(match role {
            E2eeRole::Host => E2eeCipher::new(
                &key_h2c,
                NONCE_PREFIX_H2C,
                &key_c2h,
                NONCE_PREFIX_C2H,
            ),
            E2eeRole::Controller => E2eeCipher::new(
                &key_c2h,
                NONCE_PREFIX_C2H,
                &key_h2c,
                NONCE_PREFIX_H2C,
            ),
        })
    }
}

fn derive_dir_key(shared: &[u8], label: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(shared);
    hasher.update(label);
    hasher.finalize().into()
}

/// 64-packet sliding anti-replay window
struct ReplayWindow {
    highest: u64,
    bitmap: u64,
}

impl ReplayWindow {
    fn new() -> Self {
        Self {
            highest: 0,
            bitmap: 0,
        }
    }

    fn check(&self, seq: u64) -> Result<(), ProtoError> {
        if seq == 0 {
            return Err(ProtoError::ReplayDetected(0));
        }
        if seq > self.highest {
            return Ok(());
        }
        let diff = self.highest - seq;
        if diff >= 64 || (self.bitmap & (1u64 << diff)) != 0 {
            return Err(ProtoError::ReplayDetected(seq));
        }
        Ok(())
    }

    fn accept(&mut self, seq: u64) {
        if seq > self.highest {
            let shift = seq - self.highest;
            self.bitmap = if shift >= 64 { 0 } else { self.bitmap << shift };
            self.bitmap |= 1;
            self.highest = seq;
        } else {
            let diff = self.highest - seq;
            if diff < 64 {
                self.bitmap |= 1u64 << diff;
            }
        }
    }
}

/// Direction-separated E2EE session cipher with anti-replay sliding window
pub struct E2eeCipher {
    tx_cipher: ChaCha20Poly1305,
    tx_prefix: [u8; 4],
    tx_seq: AtomicU64,
    rx_cipher: ChaCha20Poly1305,
    rx_prefix: [u8; 4],
    rx_window: Mutex<ReplayWindow>,
}

impl E2eeCipher {
    pub fn new(
        tx_key: &[u8; 32],
        tx_prefix: [u8; 4],
        rx_key: &[u8; 32],
        rx_prefix: [u8; 4],
    ) -> Self {
        Self {
            tx_cipher: ChaCha20Poly1305::new(tx_key.into()),
            tx_prefix,
            tx_seq: AtomicU64::new(1),
            rx_cipher: ChaCha20Poly1305::new(rx_key.into()),
            rx_prefix,
            rx_window: Mutex::new(ReplayWindow::new()),
        }
    }

    pub fn encrypt_next(&self, plaintext: &[u8]) -> Result<Vec<u8>, ProtoError> {
        let seq = self.tx_seq.fetch_add(1, Ordering::Relaxed);
        self.encrypt_with_seq(seq, plaintext)
    }

    pub fn encrypt_with_seq(&self, seq: u64, plaintext: &[u8]) -> Result<Vec<u8>, ProtoError> {
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[0..4].copy_from_slice(&self.tx_prefix);
        nonce_bytes[4..12].copy_from_slice(&seq.to_be_bytes());
        let nonce = Nonce::from_slice(&nonce_bytes);
        let mut out = Vec::with_capacity(8 + plaintext.len() + 16);
        out.extend_from_slice(&seq.to_be_bytes());
        let ct = self
            .tx_cipher
            .encrypt(nonce, plaintext)
            .map_err(|_| ProtoError::Crypto)?;
        out.extend_from_slice(&ct);
        Ok(out)
    }

    pub fn decrypt(&self, data: &[u8]) -> Result<Vec<u8>, ProtoError> {
        if data.len() < 8 + 16 {
            return Err(ProtoError::Crypto);
        }
        let seq = u64::from_be_bytes(data[0..8].try_into().unwrap());
        {
            let guard = self.rx_window.lock().unwrap();
            guard.check(seq)?;
        }

        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[0..4].copy_from_slice(&self.rx_prefix);
        nonce_bytes[4..12].copy_from_slice(&data[0..8]);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let pt = self
            .rx_cipher
            .decrypt(nonce, &data[8..])
            .map_err(|_| ProtoError::Crypto)?;

        // Commit seq into replay window ONLY after AEAD tag verification succeeds
        let mut guard = self.rx_window.lock().unwrap();
        guard.check(seq)?;
        guard.accept(seq);
        Ok(pt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directional_e2ee_anti_replay_and_anti_reflection() {
        let pc_kp = E2eeKeypair::generate();
        let ctrl_kp = E2eeKeypair::generate();
        let pc_cipher = pc_kp
            .derive_cipher(&ctrl_kp.public_key_b64(), E2eeRole::Host)
            .unwrap();
        let ctrl_cipher = ctrl_kp
            .derive_cipher(&pc_kp.public_key_b64(), E2eeRole::Controller)
            .unwrap();

        // Controller -> Host
        let ct_c2h = ctrl_cipher.encrypt_next(b"cmd from controller").unwrap();
        assert_eq!(pc_cipher.decrypt(&ct_c2h).unwrap(), b"cmd from controller");

        // Replay same ciphertext MUST fail
        assert!(matches!(
            pc_cipher.decrypt(&ct_c2h),
            Err(ProtoError::ReplayDetected(1))
        ));

        // Reflecting c2h ciphertext back to Controller MUST fail (direction separation!)
        assert!(matches!(
            ctrl_cipher.decrypt(&ct_c2h),
            Err(ProtoError::Crypto)
        ));

        // Host -> Controller with seq=1 uses distinct key + distinct nonce prefix
        let ct_h2c = pc_cipher.encrypt_next(b"echo from host").unwrap();
        assert_eq!(ctrl_cipher.decrypt(&ct_h2c).unwrap(), b"echo from host");
    }

    #[test]
    fn ed25519_pinned_handshake_blocks_mitm() {
        let ctrl_id = IdentityKeypair::generate();
        let ctrl_eph = E2eeKeypair::generate();
        let mitm_eph = E2eeKeypair::generate();

        let sig = ctrl_id.sign_hello("pc-01", &ctrl_eph.public_key_b64());
        // Legitimate hello passes
        assert!(verify_pinned_hello(
            &ctrl_id.public_key_b64(),
            &ctrl_id.public_key_b64(),
            "pc-01",
            &ctrl_eph.public_key_b64(),
            &sig
        )
        .is_ok());

        // Relay MITM swapping ephemeral X25519 pubkey MUST fail
        assert!(matches!(
            verify_pinned_hello(
                &ctrl_id.public_key_b64(),
                &ctrl_id.public_key_b64(),
                "pc-01",
                &mitm_eph.public_key_b64(),
                &sig
            ),
            Err(ProtoError::AuthFailed)
        ));
    }

    #[test]
    fn decode_resyncs_after_bad_stream_type() {
        let mut buf = BytesMut::new();
        buf.extend_from_slice(&[0x5A, 0x4E, 0, 0, 0, 1, 0xFF, 0, 0, 0, 0, 0]);
        let good = Frame::new(5, StreamType::PtyTerminal, 0, b"ok".to_vec())
            .encode()
            .unwrap();
        buf.extend_from_slice(&good);

        assert!(matches!(
            Frame::decode(&mut buf),
            Err(ProtoError::UnknownStreamType(0xFF))
        ));
        let decoded = Frame::decode(&mut buf).unwrap().unwrap();
        assert_eq!(decoded.channel_id, 5);
        assert_eq!(&decoded.payload[..], b"ok");
    }
}
