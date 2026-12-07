import assert from 'node:assert/strict';

const MAGIC_0 = 0x5A;
const MAGIC_1 = 0x4E;

function encodeFrame(channelId, streamType, flags, payloadBuf) {
  const header = Buffer.allocUnsafe(12);
  header[0] = MAGIC_0;
  header[1] = MAGIC_1;
  header.writeUInt32BE(channelId, 2);
  header[6] = streamType;
  header[7] = flags;
  header.writeUInt32BE(payloadBuf.length, 8);
  return Buffer.concat([header, payloadBuf]);
}

function decodeFrames(accBuf) {
  const frames = [];
  let offset = 0;
  while (accBuf.length - offset >= 12) {
    assert.equal(accBuf[offset], MAGIC_0, 'invalid magic[0]');
    assert.equal(accBuf[offset + 1], MAGIC_1, 'invalid magic[1]');
    const channelId = accBuf.readUInt32BE(offset + 2);
    const streamType = accBuf[offset + 6];
    const flags = accBuf[offset + 7];
    const len = accBuf.readUInt32BE(offset + 8);
    if (accBuf.length - offset < 12 + len) break;
    const payload = accBuf.subarray(offset + 12, offset + 12 + len);
    frames.push({ channelId, streamType, flags, payload });
    offset += 12 + len;
  }
  return { frames, remaining: accBuf.subarray(offset) };
}

// 1. Test multi-channel frame encoding & chunked USB Bulk stream reassembly
const f1 = encodeFrame(0, 0x01, 0x01, Buffer.from(JSON.stringify({ type: 'Hello', device_id: 'offline-pc-01' })));
const f2 = encodeFrame(2, 0x03, 0x00, Buffer.from('uname -a\n'));
const f3 = encodeFrame(1000, 0x04, 0x00, Buffer.from(JSON.stringify({
  request_id: 'req-1',
  method: 'GET',
  url: 'https://example.com',
  headers: [['accept', 'text/html']],
  body_b64: null
})));

const wireStream = Buffer.concat([f1, f2, f3]);

// Simulate arbitrary USB bulk read chunk sizes (e.g., 7 bytes at a time)
let acc = Buffer.alloc(0);
const decodedAll = [];
for (let i = 0; i < wireStream.length; i += 7) {
  acc = Buffer.concat([acc, wireStream.subarray(i, i + 7)]);
  const res = decodeFrames(acc);
  decodedAll.push(...res.frames);
  acc = res.remaining;
}

assert.equal(acc.length, 0, 'all bytes should be consumed');
assert.equal(decodedAll.length, 3, 'should decode 3 multiplexed frames');
assert.equal(decodedAll[0].channelId, 0);
assert.equal(decodedAll[0].streamType, 0x01);
assert.equal(decodedAll[1].channelId, 2);
assert.equal(decodedAll[1].payload.toString(), 'uname -a\n');
assert.equal(decodedAll[2].channelId, 1000);
assert.equal(JSON.parse(decodedAll[2].payload.toString()).url, 'https://example.com');

console.log('PASS: ZeroNet binary wire framing, chunked USB reassembly, and Mux routing verified.');
