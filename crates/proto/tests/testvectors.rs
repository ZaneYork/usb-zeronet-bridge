use bytes::BytesMut;
use serde::Deserialize;
use std::path::PathBuf;
use zeronet_proto::{Frame, StreamType};

#[derive(Deserialize)]
struct TestVectors {
    valid_frames: Vec<ValidVec>,
    resync_after_garbage: ResyncVec,
    invalid_frames: Vec<InvalidVec>,
}

#[derive(Deserialize)]
struct ValidVec {
    name: String,
    channel_id: u32,
    stream_type: u8,
    flags: u8,
    payload_utf8: String,
    wire_hex: String,
}

#[derive(Deserialize)]
struct ResyncVec {
    expected_channel_id: u32,
    expected_stream_type: u8,
    expected_payload_utf8: String,
    wire_hex: String,
}

#[derive(Deserialize)]
struct InvalidVec {
    name: String,
    wire_hex: String,
}

#[test]
fn verify_shared_testvectors_json() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let tv_path = manifest_dir.join("../../testvectors/wire_frames.json");
    let raw = std::fs::read_to_string(&tv_path).expect("read testvectors/wire_frames.json");
    let tv: TestVectors = serde_json::from_str(&raw).expect("parse wire_frames.json");

    for v in &tv.valid_frames {
        let expected_wire = hex::decode(&v.wire_hex).unwrap();
        let frame = Frame::new(
            v.channel_id,
            StreamType::try_from(v.stream_type).unwrap(),
            v.flags,
            v.payload_utf8.as_bytes().to_vec(),
        );
        let encoded = frame.encode().unwrap();
        assert_eq!(&encoded[..], &expected_wire[..], "encode mismatch on {}", v.name);

        let mut buf = BytesMut::from(&expected_wire[..]);
        let decoded = Frame::decode(&mut buf).unwrap().unwrap();
        assert_eq!(decoded, frame, "decode mismatch on {}", v.name);
        assert!(buf.is_empty());
    }

    // Resync after leading garbage
    let mut gbuf = BytesMut::from(&hex::decode(&tv.resync_after_garbage.wire_hex).unwrap()[..]);
    let resynced = Frame::decode(&mut gbuf).unwrap().unwrap();
    assert_eq!(resynced.channel_id, tv.resync_after_garbage.expected_channel_id);
    assert_eq!(resynced.stream_type as u8, tv.resync_after_garbage.expected_stream_type);
    assert_eq!(
        String::from_utf8(resynced.payload.to_vec()).unwrap(),
        tv.resync_after_garbage.expected_payload_utf8
    );

    // Invalid frames must return Err and consume bad magic (not deadlock)
    for inv in &tv.invalid_frames {
        let mut ibuf = BytesMut::from(&hex::decode(&inv.wire_hex).unwrap()[..]);
        let before = ibuf.len();
        assert!(Frame::decode(&mut ibuf).is_err(), "expected error for {}", inv.name);
        assert!(ibuf.len() < before, "decoder failed to advance past bad header on {}", inv.name);
    }
}
