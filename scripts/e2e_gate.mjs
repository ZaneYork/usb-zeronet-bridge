import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { spawn, execFileSync } from 'node:child_process';
import { encodeFrame, decodeFrames } from './verify_protocol.mjs';

const isWin = process.platform === 'win32';
const RELAY_BIN = process.env.RELAY_BIN || (isWin ? './target/release/relay-server.exe' : './target/release/relay-server');
const PC_HOST_BIN = process.env.PC_HOST_BIN || (isWin ? './target/release/pc-host.exe' : './target/release/pc-host');
const PORT = 18443;
const TOKEN = 'ci-super-secret-token-2026';
const DEVICE_ID = 'e2e-offline-pc';
const WIRE_TAP = path.join(os.tmpdir(), `zeronet-wiretap-${Date.now()}.bin`);

const NONCE_PREFIX_C2H = Buffer.from([0x43, 0x32, 0x48, 0x00]); // "C2H\0"
const NONCE_PREFIX_H2C = Buffer.from([0x48, 0x32, 0x43, 0x00]); // "H2C\0"
const X25519_SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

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

function generateEd25519Identity() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  const rawPub = spki.subarray(spki.length - 32);
  return {
    pubkeyB64: rawPub.toString('base64'),
    sign(msgStr) {
      return crypto.sign(null, Buffer.from(msgStr, 'utf8'), privateKey).toString('base64');
    }
  };
}

function verifyEd25519(rawPubB64, msgStr, sigB64) {
  const pubRaw = Buffer.from(rawPubB64, 'base64');
  assert.equal(pubRaw.length, 32, 'Ed25519 pubkey must be 32 bytes');
  const pubKey = crypto.createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, pubRaw]),
    format: 'der',
    type: 'spki'
  });
  return crypto.verify(null, Buffer.from(msgStr, 'utf8'), pubKey, Buffer.from(sigB64, 'base64'));
}

function createControllerE2ee() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519');
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  const rawPub = spki.subarray(spki.length - 32);
  let txSeq = 1n;
  let keyC2H = null;
  let keyH2C = null;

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
      keyC2H = crypto.createHash('sha256').update(shared).update('zeronet-e2ee-v2-c2h').digest();
      keyH2C = crypto.createHash('sha256').update(shared).update('zeronet-e2ee-v2-h2c').digest();
      assert.notDeepEqual(keyC2H, keyH2C, 'directional keys MUST differ');
    },
    encryptNext(plaintextBuf) {
      const s = txSeq++;
      const seqBuf = Buffer.alloc(8);
      seqBuf.writeBigUInt64BE(s, 0);
      const nonce = Buffer.concat([NONCE_PREFIX_C2H, seqBuf]);
      const cipher = crypto.createCipheriv('chacha20-poly1305', keyC2H, nonce, { authTagLength: 16 });
      const ct = Buffer.concat([cipher.update(plaintextBuf), cipher.final()]);
      const tag = cipher.getAuthTag();
      return Buffer.concat([seqBuf, ct, tag]);
    },
    decrypt(data) {
      const seqBuf = data.subarray(0, 8);
      const nonce = Buffer.concat([NONCE_PREFIX_H2C, seqBuf]);
      const tag = data.subarray(data.length - 16);
      const ct = data.subarray(8, data.length - 16);
      const decipher = crypto.createDecipheriv('chacha20-poly1305', keyH2C, nonce, { authTagLength: 16 });
      decipher.setAuthTag(tag);
      return Buffer.concat([decipher.update(ct), decipher.final()]);
    }
  };
}

function assertZeroListeningPorts(pid) {
  if (process.platform === 'linux') {
    const ssOut = execFileSync('ss', ['-tulnp'], { encoding: 'utf8' });
    assert.ok(
      !ssOut.includes(`pid=${pid},`),
      `pc-host (pid=${pid}) must NOT bind any listening TCP/UDP port!\n${ssOut}`
    );
    console.log(`PASS [T2 Zero-Port Linux]: pc-host (pid=${pid}) has ZERO listening host sockets.`);
  } else if (process.platform === 'win32') {
    const netstatOut = execFileSync('netstat', ['-ano'], { encoding: 'utf8' });
    const listeningForPid = netstatOut
      .split(/\r?\n/)
      .filter((line) => {
        const trimmed = line.trim();
        if (!trimmed) return false;
        const parts = trimmed.split(/\s+/);
        const lastPid = parts[parts.length - 1];
        if (lastPid !== String(pid)) return false;
        return trimmed.includes('LISTENING') || trimmed.startsWith('UDP');
      });
    assert.equal(
      listeningForPid.length,
      0,
      `pc-host.exe (pid=${pid}) must NOT bind any listening TCP/UDP port!\n${listeningForPid.join('\n')}`
    );
    console.log(`PASS [T2 Zero-Port Windows]: pc-host.exe (pid=${pid}) has ZERO listening host sockets.`);
  }
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function main() {
  const ctrlIdentity = generateEd25519Identity();
  const attackerIdentity = generateEd25519Identity();

  const relay = spawn(RELAY_BIN, ['--listen', `127.0.0.1:${PORT}`, '--auth-token', TOKEN, '--wire-tap-file', WIRE_TAP], {
    stdio: 'inherit'
  });
  await sleep(700);

  const pcHost = spawn(PC_HOST_BIN, [
    '--device-id', DEVICE_ID,
    '--mock-usb', `ws://127.0.0.1:${PORT}`,
    '--auth-token', TOKEN,
    '--pinned-controller-pubkey', ctrlIdentity.pubkeyB64,
    '--allow-synthetic-screen',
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

    // === T2.1: Zero listening ports (Linux + Windows) ===
    assertZeroListeningPorts(pcHost.pid);

    // === T3.1: Unauthorized relay token MUST be rejected ===
    const badCtrl = new MiniWsClient('127.0.0.1', PORT);
    await badCtrl.connect();
    const badReject = new Promise((resolve) => {
      badCtrl.onText((t) => { if (t.includes('unauthorized')) resolve(true); });
      badCtrl.onClose(() => resolve(true));
    });
    badCtrl.sendText(JSON.stringify({ role: 'controller', device_id: DEVICE_ID, token: 'wrong-token' }));
    assert.equal(await badReject, true, 'unauthorized controller must be rejected');
    badCtrl.close();
    console.log('PASS [T3.1 Relay Auth]: Unauthorized controller rejected.');

    // === T3.2: Authenticated relay + MITM / unpinned Ed25519 Hello MUST be rejected by pc-host ===
    const ctrl = new MiniWsClient('127.0.0.1', PORT);
    await ctrl.connect();
    const e2ee = createControllerE2ee();

    let authed = false;
    let mitmRejected = false;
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
          if (msg.type === 'HelloAck') {
            if (!msg.accepted) {
              mitmRejected = true;
            } else {
              // Verify pc-host Ed25519 signature over HelloAck transcript
              const ackTranscript = `zeronet-handshake-v2-ack|${DEVICE_ID}|${msg.pubkey_b64}|${e2ee.pubkeyB64}`;
              assert.equal(
                verifyEd25519(msg.identity_pubkey_b64, ackTranscript, msg.sig_b64),
                true,
                'pc-host HelloAck Ed25519 signature must be valid'
              );
              e2ee.derive(msg.pubkey_b64);
              handshakeDone = true;
            }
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

    // Attempt MITM handshake with unpinned Ed25519 key
    const mitmSig = attackerIdentity.sign(`zeronet-handshake-v2-hello|${DEVICE_ID}|${e2ee.pubkeyB64}`);
    ctrl.sendBinary(encodeFrame(0, 0x01, 0x01, Buffer.from(JSON.stringify({
      type: 'Hello',
      device_id: DEVICE_ID,
      pubkey_b64: e2ee.pubkeyB64,
      identity_pubkey_b64: attackerIdentity.pubkeyB64,
      sig_b64: mitmSig
    }))));
    for (let i = 0; i < 20 && !mitmRejected; i++) await sleep(100);
    assert.ok(mitmRejected, 'MITM / unpinned controller Hello MUST be rejected by pc-host');
    console.log('PASS [T3.2 Anti-MITM]: Unpinned/tampered Ed25519 Hello rejected by pc-host.');

    // Now send legitimate pinned Ed25519-signed Hello
    const validSig = ctrlIdentity.sign(`zeronet-handshake-v2-hello|${DEVICE_ID}|${e2ee.pubkeyB64}`);
    ctrl.sendBinary(encodeFrame(0, 0x01, 0x01, Buffer.from(JSON.stringify({
      type: 'Hello',
      device_id: DEVICE_ID,
      pubkey_b64: e2ee.pubkeyB64,
      identity_pubkey_b64: ctrlIdentity.pubkeyB64,
      sig_b64: validSig
    }))));
    for (let i = 0; i < 30 && !handshakeDone; i++) await sleep(100);
    assert.ok(handshakeDone, 'Authenticated Ed25519+X25519 handshake must complete');
    console.log('PASS [T3.3 Peer Auth + Directional E2EE]: Handshake verified both ways.');

    // Open PTY + Resize + Encrypted echo + Anti-replay check
    ctrl.sendBinary(encodeFrame(0, 0x01, 0x01, Buffer.from(JSON.stringify({
      type: 'OpenChannel', channel_id: 2, stream_type: 'PtyTerminal', target: null
    }))));
    await sleep(400);
    ctrl.sendBinary(encodeFrame(0, 0x01, 0, Buffer.from(JSON.stringify({
      type: 'PtyResize', channel_id: 2, cols: 100, rows: 30
    }))));

    const secretMarker = 'ZERONET_V021_SECRET_8831';
    const cmdLine = isWin ? `Write-Output ${secretMarker}\r\n` : `echo ${secretMarker}\n`;
    const encCmd = e2ee.encryptNext(Buffer.from(cmdLine));
    const frameBuf = encodeFrame(2, 0x03, 0x08, encCmd);
    ctrl.sendBinary(frameBuf);

    for (let i = 0; i < 50 && !ptyOutput.includes(secretMarker); i++) await sleep(100);
    assert.ok(ptyOutput.includes(secretMarker), `PTY must echo secret marker; got: ${ptyOutput}`);

    // A terminal echoes the typed line *and* prints the command output, so the marker can
    // arrive twice (ConPTY/PowerShell reliably does). Wait for the PTY to go quiet before
    // taking the replay baseline, otherwise the second, still-in-flight echo is counted as
    // output of the replayed frame and the gate fails for the wrong reason.
    for (let prev = -1, stable = 0; stable < 3;) {
      await sleep(150);
      if (ptyOutput.length === prev) stable += 1;
      else { prev = ptyOutput.length; stable = 0; }
    }

    // Replay the exact same encrypted frame -> pc-host anti-replay window must reject it
    const lenBeforeReplay = ptyOutput.length;
    ctrl.sendBinary(frameBuf);
    await sleep(600);
    const replayedChunk = ptyOutput.slice(lenBeforeReplay);
    assert.ok(!replayedChunk.includes(secretMarker), 'replayed PTY frame must be rejected by rx_seq window');
    assert.equal(replayedChunk.length, 0, `replayed PTY frame must produce no PTY output; got: ${JSON.stringify(replayedChunk.slice(0, 200))}`);
    console.log('PASS [T3.4 Anti-Replay]: Replayed encrypted PTY frame rejected.');

    ctrl.sendBinary(encodeFrame(0, 0x01, 0x04, Buffer.from(JSON.stringify({
      type: 'CloseChannel', channel_id: 2
    }))));

    // Wire-tap check: no plaintext on relay
    const wireBytes = fs.readFileSync(WIRE_TAP);
    assert.ok(!wireBytes.includes(Buffer.from(secretMarker)), 'CRITICAL: plaintext PTY secret appeared on relay wire tap!');
    console.log('PASS [T3.5 Wire-Tap]: Relay never observed plaintext PTY traffic.');

    // === T4: Desktop Channel Smoke (honest source reporting + cross-platform zstd verify) ===
    ctrl.sendBinary(encodeFrame(0, 0x01, 0x01, Buffer.from(JSON.stringify({
      type: 'OpenChannel', channel_id: 1, stream_type: 'RemoteDesktop', target: null
    }))));
    for (let i = 0; i < 40 && !screenFrame; i++) await sleep(100);
    assert.ok(screenFrame, 'must receive at least one encrypted ScreenFrame');
    assert.ok(
      screenFrame.source === 'win32-gdi' || screenFrame.source === 'synthetic-test-pattern',
      `unexpected ScreenFrame source: ${screenFrame.source}`
    );
    const zstdStatRaw = execFileSync(PC_HOST_BIN, ['--verify-zstd'], {
      input: screenFrame.zstd_rgba_b64,
      encoding: 'utf8'
    });
    const zstdStat = JSON.parse(zstdStatRaw.trim());
    assert.equal(zstdStat.bytes, screenFrame.width * screenFrame.height * 4, 'RGBA byte size mismatch');
    assert.ok(zstdStat.non_zero > 1000, 'ScreenFrame must contain non-zero pixels');
    ctrl.sendBinary(encodeFrame(0, 0x01, 0x04, Buffer.from(JSON.stringify({
      type: 'CloseChannel', channel_id: 1
    }))));
    console.log(`PASS [T4 Desktop Channel]: source=${screenFrame.source} (${screenFrame.width}x${screenFrame.height}, ${zstdStat.non_zero} non-zero bytes).`);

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
    pcHost.kill();
    relay.kill();
    fs.rmSync(WIRE_TAP, { force: true });
  }
}

main().catch((err) => {
  console.error('E2E GATE FAILED:', err);
  process.exit(1);
});
