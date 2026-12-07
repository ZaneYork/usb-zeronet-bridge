import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const tvPath = path.resolve(__dirname, '../testvectors/wire_frames.json');
const tv = JSON.parse(fs.readFileSync(tvPath, 'utf8'));

const MAGIC_0 = 0x5A;
const MAGIC_1 = 0x4E;
const MAX_PAYLOAD_LEN = 16 * 1024 * 1024;

export function encodeFrame(channelId, streamType, flags, payloadBuf) {
  assert.ok(payloadBuf.length <= MAX_PAYLOAD_LEN, 'payload exceeds 16 MiB');
  const header = Buffer.allocUnsafe(12);
  header[0] = MAGIC_0;
  header[1] = MAGIC_1;
  header.writeUInt32BE(channelId >>> 0, 2);
  header[6] = streamType;
  header[7] = flags;
  header.writeUInt32BE(payloadBuf.length >>> 0, 8);
  return Buffer.concat([header, payloadBuf]);
}

export function decodeFrames(accBuf) {
  const frames = [];
  let offset = 0;
  while (accBuf.length - offset >= 2) {
    // Resync to magic 0x5A 0x4E
    let found = -1;
    for (let i = offset; i + 1 < accBuf.length; i++) {
      if (accBuf[i] === MAGIC_0 && accBuf[i + 1] === MAGIC_1) {
        found = i;
        break;
      }
    }
    if (found === -1) {
      offset = accBuf[accBuf.length - 1] === MAGIC_0 ? accBuf.length - 1 : accBuf.length;
      break;
    }
    offset = found;
    if (accBuf.length - offset < 12) break;

    const channelId = accBuf.readUInt32BE(offset + 2);
    const streamType = accBuf[offset + 6];
    const flags = accBuf[offset + 7];
    const len = accBuf.readUInt32BE(offset + 8);
    if (streamType < 1 || streamType > 5 || len > MAX_PAYLOAD_LEN) {
      // Consume bad magic and resync
      offset += 2;
      continue;
    }
    if (accBuf.length - offset < 12 + len) break;
    const payload = accBuf.subarray(offset + 12, offset + 12 + len);
    frames.push({ channelId, streamType, flags, payload });
    offset += 12 + len;
  }
  return { frames, remaining: accBuf.subarray(offset) };
}

// Run T1 cross-language fixture verification when invoked directly
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  // 1. Valid frames match canonical wire_hex byte-for-byte
  for (const v of tv.valid_frames) {
    const encoded = encodeFrame(v.channel_id, v.stream_type, v.flags, Buffer.from(v.payload_utf8, 'utf8'));
    assert.equal(encoded.toString('hex'), v.wire_hex, `encode mismatch on ${v.name}`);

    // Chunked 7-byte USB bulk reassembly
    let acc = Buffer.alloc(0);
    const out = [];
    for (let i = 0; i < encoded.length; i += 7) {
      acc = Buffer.concat([acc, encoded.subarray(i, i + 7)]);
      const res = decodeFrames(acc);
      out.push(...res.frames);
      acc = res.remaining;
    }
    assert.equal(acc.length, 0);
    assert.equal(out.length, 1);
    assert.equal(out[0].channelId, v.channel_id);
    assert.equal(out[0].streamType, v.stream_type);
    assert.equal(out[0].payload.toString('utf8'), v.payload_utf8);
  }

  // 2. Resync after leading garbage
  const gRes = decodeFrames(Buffer.from(tv.resync_after_garbage.wire_hex, 'hex'));
  assert.equal(gRes.frames.length, 1);
  assert.equal(gRes.frames[0].channelId, tv.resync_after_garbage.expected_channel_id);
  assert.equal(gRes.frames[0].payload.toString('utf8'), tv.resync_after_garbage.expected_payload_utf8);

  // 3. Invalid frames followed by valid frame must recover without wedging
  const goodBuf = Buffer.from(tv.valid_frames[0].wire_hex, 'hex');
  for (const inv of tv.invalid_frames) {
    const combined = Buffer.concat([Buffer.from(inv.wire_hex, 'hex'), goodBuf]);
    const res = decodeFrames(combined);
    assert.equal(res.frames.length, 1, `must recover after ${inv.name}`);
    assert.equal(res.frames[0].channelId, 0);
  }

  console.log('PASS [T1 JS]: Shared testvectors/wire_frames.json verified (encode, chunked decode, resync, invalid recovery).');
}
