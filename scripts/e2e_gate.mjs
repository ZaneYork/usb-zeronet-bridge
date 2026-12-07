import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn, execFileSync } from 'node:child_process';
import { encodeFrame, decodeFrames } from './verify_protocol.mjs';

const RELAY_BIN = process.env.RELAY_BIN || './target/release/relay-server';
const PC_HOST_BIN = process.env.PC_HOST_BIN || './target/release/pc-host';
const PORT = 18443;
const TOKEN = 'ci-super-secret-token-2026';
const DEVICE_ID = 'e2e-offline-pc';
const WIRE_TAP = path.join(os.tmpdir(), `zeronet-wiretap-${Date.now()}.bin`);

// Minimal RFC 6455 WebSocket client using Node stdlib (zero external npm deps required in CI)
import net from 'node:net';

class MiniWsClient {
  constructor(host, port) {
    this.host = host;
    this.port = port;
    this.buf = Buffer.alloc(0);
    this.handlers = { text: [], binary: [], close: [] };
  }

  connect() {
    return new Promise((resolve, reject) => {
      const key = crypto.randomBytes(16).toString('base64');
      this.sock = net.createConnection({ host: this.host, port: this.port }, () => {
        this.sock.write(
          `GET / HTTP/1.1\r\nHost: ${this.host}:${this.port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ${key}\r\nSec-WebSocket-Version: 13\r\n\r\n`
        );
      });
      let upgraded = false;
      this.sock.on('error', reject);
      this.sock.on('data', (chunk) => {
        this.buf = Buffer.concat([this.buf, chunk]);
        if (!upgraded) {
          const idx = this.buf.indexOf('\r\n\r\n');
          if (idx === -1) return;
          const head = this.buf.subarray(0, idx).toString();
          this.buf = this.buf.subarray(idx + 4);
          if (!head.includes('101')) return reject(new Error('WS upgrade failed: ' + head));
          upgraded = true;
          resolve();
        }
        this._drainFrames();
      });
      this.sock.on('close', () => this.handlers.close.forEach((fn) => fn()));
    });
  }

  _drainFrames() {
    while (this.buf.length >= 2) {
      const b0 = this.buf[0];
      const b1 = this.buf[1];
      const opcode = b0 & 0x0f;
      let len = b1 & 0x7f;
      let offset = 2;
      if (len === 126) {
        if (this.buf.length < 4) return;
        len = this.buf.readUInt16BE(2);
        offset = 4;
      } else if (len === 127) {
        if (this.buf.length < 10) return;
        len = Number(this.buf.readBigUInt64BE(2));
        offset = 10;
      }
      if (this.buf.length < offset + len) return;
      const payload = this.buf.subarray(offset, offset + len);
      this.buf = this.buf.subarray(offset + len);
      if (opcode === 0x1) this.handlers.text.forEach((fn) => fn(payload.toString('utf8')));
      else if (opcode === 0x2) this.handlers.binary.forEach((fn) => fn(payload));
      else if (opcode === 0x8) this.handlers.close.forEach((fn) => fn());
    }
  }

  _send(opcode, payloadBuf) {
    const mask = crypto.randomBytes(4);
    const len = payloadBuf.length;
    let head;
    if (len < 126) {
      head = Buffer.from([0x80 | opcode, 0x80 | len]);
    } else if (len < 65536) {
      head = Buffer.alloc(4);
      head[0] = 0x80 | opcode;
      head[1] = 0x80 | 126;
      head.writeUInt16BE(len, 2);
    } else {
      head = Buffer.alloc(10);
      head[0] = 0x80 | opcode;
      head[1] = 0x80 | 127;
      head.writeBigUInt64BE(BigInt(len), 2);
    }
    const masked = Buffer.allocUnsafe(len);
    for (let i = 0; i < len; i++) masked[i] = payloadBuf[i] ^ mask[i & 3];
    this.sock.write(Buffer.concat([head, mask, masked]));
  }

  sendText(str) { this._send(0x1, Buffer.from(str, 'utf8')); }
  sendBinary(buf) { this._send(0x2, buf); }
  onText(fn) { this.handlers.text.push(fn); }
  onBinary(fn) { this.handlers.binary.push(fn); }
  onClose(fn) { this.handlers.close.push(fn); }
  close() { this.sock.destroy(); }
}

// X25519 + SHA256("zeronet-e2ee-v1") + ChaCha20-Poly1305 matching zeronet-proto
const X25519_SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');

function createControllerE2ee() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519');
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  const rawPub = spki.subarray(spki.length - 32);
  let seq = 1n;
  let key = null;

  return {
    pubkeyB64: rawPub.toString('base64'),
    derive(peerPubB64) {
      const peerRaw = Buffer.from(peerPubB64, 'base64');
      assert.equal(peerRaw.length, 32, 'peer X25519 pubkey must be 32 bytes');
      const peerKey = crypto.createPublicKey({
        key: Buffer.concat([X25519_SPKI_PREFIX, peerRaw]),
        format: 'der',
        type: 'spki'
      });
      const shared = crypto.diffieHellman({ privateKey, publicKey: peerKey });
      key = crypto.createHash('sha256').update(shared).update('zeronet-e2ee-v1').digest();
    },
    encryptNext(plaintextBuf) {
      const s = seq++;
      const seqBuf = Buffer.alloc(8);
      seqBuf.writeBigUInt64BE(s, 0);
      const nonce = Buffer.concat([Buffer.alloc(4), seqBuf]);
      const cipher = crypto.createCipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
      const ct = Buffer.concat([cipher.update(plaintextBuf), cipher.final()]);
      const tag = cipher.getAuthTag();
      return Buffer.concat([seqBuf, ct, tag]);
    },
    decrypt(data) {
      const seqBuf = data.subarray(0, 8);
      const nonce = Buffer.concat([Buffer.alloc(4), seqBuf]);
      const tag = data.subarray(data.length - 16);
      const ct = data.subarray(8, data.length - 16);
      const decipher = crypto.createDecipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
      decipher.setAuthTag(tag);
      return Buffer.concat([decipher.update(ct), decipher.final()]);
    }
  };
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function main() {
  const relay = spawn(RELAY_BIN, ['--listen', `127.0.0.1:${PORT}`, '--auth-token', TOKEN, '--wire-tap-file', WIRE_TAP], {
    stdio: 'inherit'
  });
  await sleep(700);

  const pcHost = spawn(PC_HOST_BIN, [
    '--device-id', DEVICE_ID,
    '--mock-usb', `ws://127.0.0.1:${PORT}`,
    '--auth-token', TOKEN,
    '--stdio-bridge'
  ], { stdio: ['pipe', 'pipe', 'inherit'] });

  let pcStdoutBuf = '';
  const httpResponses = [];
  pcHost.stdout.on('data', (chunk) => {
    pcStdoutBuf += chunk.toString('utf8');
    let nl;
    while ((nl = pcStdoutBuf.indexOf('\n')) !== -1) {
      const line = pcStdoutBuf.slice(0, nl).trim();
      pcStdoutBuf = pcStdoutBuf.slice(nl + 1);
      if (line) httpResponses.push(JSON.parse(line));
    }
  });

  try {
    await sleep(900);

    // === T2.1: Assert pc-host binds ZERO listening sockets ===
    if (process.platform === 'linux') {
      const ssOut = execFileSync('ss', ['-tulnp'], { encoding: 'utf8' });
      assert.ok(
        !ssOut.includes(`pid=${pcHost.pid},`),
        `pc-host (pid=${pcHost.pid}) must NOT bind any listening TCP/UDP port!\n${ssOut}`
      );
      console.log(`PASS [T2 Zero-Port]: pc-host (pid=${pcHost.pid}) has ZERO listening host sockets.`);
    }

    // === T3.1: Unauthorized controller MUST be rejected ===
    const badCtrl = new MiniWsClient('127.0.0.1', PORT);
    await badCtrl.connect();
    const badReject = new Promise((resolve) => {
      badCtrl.onText((t) => { if (t.includes('unauthorized')) resolve(true); });
      badCtrl.onClose(() => resolve(true));
    });
    badCtrl.sendText(JSON.stringify({ role: 'controller', device_id: DEVICE_ID, token: 'wrong-token' }));
    assert.equal(await badReject, true, 'unauthorized controller must be rejected');
    badCtrl.close();
    console.log('PASS [T3 Auth]: Unauthorized controller rejected by relay-server.');

    // === T3.2 + T2.2 + T4: Authorized E2EE Controller -> PTY + Desktop + HTTP 200 ===
    const ctrl = new MiniWsClient('127.0.0.1', PORT);
    await ctrl.connect();
    const e2ee = createControllerE2ee();

    let authed = false;
    let handshakeDone = false;
    let ptyOutput = '';
    let screenFrame = null;
    let rxAcc = Buffer.alloc(0);

    ctrl.onText((t) => {
      if (t.includes('"authenticated"')) authed = true;
    });
    ctrl.onBinary((b) => {
      rxAcc = Buffer.concat([rxAcc, b]);
      const { frames, remaining } = decodeFrames(rxAcc);
      rxAcc = remaining;
      for (const f of frames) {
        if (f.streamType === 0x01) {
          const msg = JSON.parse(f.payload.toString('utf8'));
          if (msg.type === 'HelloAck' && msg.accepted) {
            e2ee.derive(msg.pubkey_b64);
            handshakeDone = true;
          }
        } else if (f.streamType === 0x03 && (f.flags & 0x08)) {
          ptyOutput += e2ee.decrypt(f.payload).toString('utf8');
        } else if (f.streamType === 0x02 && (f.flags & 0x08)) {
          const ev = JSON.parse(e2ee.decrypt(f.payload).toString('utf8'));
          if (ev.kind === 'ScreenFrame') screenFrame = ev;
        }
      }
    });

    ctrl.sendText(JSON.stringify({ role: 'controller', device_id: DEVICE_ID, token: TOKEN }));
    for (let i = 0; i < 20 && !authed; i++) await sleep(100);
    assert.ok(authed, 'authorized controller should authenticate');

    // Send Controller Hello with real X25519 pubkey
    const helloPayload = Buffer.from(JSON.stringify({
      type: 'Hello',
      device_id: DEVICE_ID,
      pubkey_b64: e2ee.pubkeyB64
    }));
    ctrl.sendBinary(encodeFrame(0, 0x01, 0x01, helloPayload));
    for (let i = 0; i < 30 && !handshakeDone; i++) await sleep(100);
    assert.ok(handshakeDone, 'X25519 E2EE handshake must complete');

    // Open PTY channel + Resize + Encrypted echo command
    ctrl.sendBinary(encodeFrame(0, 0x01, 0x01, Buffer.from(JSON.stringify({
      type: 'OpenChannel', channel_id: 2, stream_type: 'PtyTerminal', target: null
    }))));
    await sleep(300);
    ctrl.sendBinary(encodeFrame(0, 0x01, 0, Buffer.from(JSON.stringify({
      type: 'PtyResize', channel_id: 2, cols: 100, rows: 30
    }))));
    const secretMarker = 'ZERONET_E2EE_SECRET_9942';
    const encCmd = e2ee.encryptNext(Buffer.from(`echo ${secretMarker}\n`));
    ctrl.sendBinary(encodeFrame(2, 0x03, 0x08, encCmd));

    for (let i = 0; i < 40 && !ptyOutput.includes(secretMarker); i++) await sleep(100);
    assert.ok(ptyOutput.includes(secretMarker), `PTY must echo secret marker; got: ${ptyOutput}`);

    // Close PTY channel (kills shell child)
    ctrl.sendBinary(encodeFrame(0, 0x01, 0x04, Buffer.from(JSON.stringify({
      type: 'CloseChannel', channel_id: 2
    }))));
    console.log('PASS [T2+T3 PTY E2EE]: Encrypted PTY echo, resize, and close succeeded.');

    // Assert relay wire-tap NEVER saw plaintext secretMarker
    const wireBytes = fs.readFileSync(WIRE_TAP);
    assert.ok(
      !wireBytes.includes(Buffer.from(secretMarker)),
      'CRITICAL: plaintext PTY secret appeared on relay wire tap!'
    );
    console.log('PASS [T3 Wire-Tap]: Relay never observed plaintext PTY traffic.');

    // === T4: Open RemoteDesktop channel and verify 1fps Zstd ScreenFrame non-blank pixels ===
    ctrl.sendBinary(encodeFrame(0, 0x01, 0x01, Buffer.from(JSON.stringify({
      type: 'OpenChannel', channel_id: 1, stream_type: 'RemoteDesktop', target: null
    }))));
    for (let i = 0; i < 40 && !screenFrame; i++) await sleep(100);
    assert.ok(screenFrame, 'must receive at least one encrypted ScreenFrame');
    const compressed = Buffer.from(screenFrame.zstd_rgba_b64, 'base64');
    const rawRgba = execFileSync('zstd', ['-d', '--stdout'], { input: compressed });
    assert.equal(rawRgba.length, screenFrame.width * screenFrame.height * 4, 'RGBA byte size mismatch');
    const nonZeroPixels = rawRgba.filter((b) => b !== 0).length;
    assert.ok(nonZeroPixels > 1000, 'ScreenFrame must contain non-blank pixels');
    ctrl.sendBinary(encodeFrame(0, 0x01, 0x04, Buffer.from(JSON.stringify({
      type: 'CloseChannel', channel_id: 1
    }))));
    console.log(`PASS [T4 RemoteDesktop]: Received E2EE Zstd ScreenFrame (${screenFrame.width}x${screenFrame.height}, ${nonZeroPixels} non-zero bytes).`);

    // === T2.3: HTTP-over-USB 200 via pc-host --stdio-bridge ===
    pcHost.stdin.write(JSON.stringify({
      request_id: 'e2e-http-1',
      method: 'GET',
      url: 'https://example.com',
      headers: [],
      body_b64: null
    }) + '\n');
    for (let i = 0; i < 30 && httpResponses.length === 0; i++) await sleep(100);
    assert.equal(httpResponses.length, 1, 'must receive HTTP proxy response on stdout');
    assert.equal(httpResponses[0].status, 200, 'HTTP proxy status must be 200');
    console.log('PASS [T2 HTTP-over-USB]: Controlled browser stdio-bridge returned HTTP 200.');

    ctrl.close();
  } finally {
    pcHost.kill('SIGTERM');
    relay.kill('SIGTERM');
    fs.rmSync(WIRE_TAP, { force: true });
  }
}

main().catch((err) => {
  console.error('E2E GATE FAILED:', err);
  process.exit(1);
});
