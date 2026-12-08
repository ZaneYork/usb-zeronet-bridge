import assert from 'node:assert/strict';
import net from 'node:net';
import { spawn, execFileSync } from 'node:child_process';
import { encodeFrame, decodeFrames } from './verify_protocol.mjs';

const isWin = process.platform === 'win32';
const PC_BRIDGE_BIN = process.env.PC_BRIDGE_BIN || (isWin ? './target/release/pc-bridge.exe' : './target/release/pc-bridge');

function assertZeroListeningPorts(pid) {
  if (process.platform === 'linux') {
    const ssOut = execFileSync('ss', ['-tulnp'], { encoding: 'utf8' });
    assert.ok(
      !ssOut.includes(`pid=${pid},`),
      `pc-bridge (pid=${pid}) must NOT bind any listening TCP/UDP port!\n${ssOut}`
    );
    console.log(`PASS [T2 Zero-Port Linux]: pc-bridge (pid=${pid}) has ZERO listening sockets.`);
  } else if (process.platform === 'win32') {
    const netstatOut = execFileSync('netstat', ['-ano'], { encoding: 'utf8' });
    const listeningForPid = netstatOut
      .split(/\r?\n/)
      .filter((line) => {
        const trimmed = line.trim();
        if (!trimmed) return false;
        const parts = trimmed.split(/\s+/);
        if (parts[parts.length - 1] !== String(pid)) return false;
        return trimmed.includes('LISTENING') || trimmed.startsWith('UDP');
      });
    assert.equal(
      listeningForPid.length,
      0,
      `pc-bridge.exe (pid=${pid}) must NOT bind any listening TCP/UDP port!\n${listeningForPid.join('\n')}`
    );
    console.log(`PASS [T2 Zero-Port Windows]: pc-bridge.exe (pid=${pid}) has ZERO listening sockets.`);
  }
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function main() {
  // 1. Mock local loopback service on offline PC (simulates RustDesk 21118 or OpenSSH 22)
  const localService = net.createServer((sock) => {
    // Teardown races (pc-bridge killed while the socket is open) surface as ECONNRESET;
    // an unhandled 'error' event would abort Node with exit code 1 after all gates passed.
    sock.on('error', () => {});
    sock.on('data', (chunk) => {
      sock.write(Buffer.concat([Buffer.from('LOOPBACK_ECHO:'), chunk]));
    });
  });
  await new Promise((r) => localService.listen(0, '127.0.0.1', r));
  const localServicePort = localService.address().port;
  const allowedTarget = `127.0.0.1:${localServicePort}`;

  // 2. Mock Android USB AOA Gateway (receives pc-bridge --mock-usb connection)
  let usbSock = null;
  let rxAcc = Buffer.alloc(0);
  const controlAcks = new Map();
  const forwardRx = new Map();

  const mockUsbServer = net.createServer((sock) => {
    usbSock = sock;
    sock.on('error', () => {});
    sock.on('data', (chunk) => {
      rxAcc = Buffer.concat([rxAcc, chunk]);
      const { frames, remaining } = decodeFrames(rxAcc);
      rxAcc = remaining;
      for (const f of frames) {
        if (f.streamType === 0x01) {
          const msg = JSON.parse(f.payload.toString('utf8'));
          if (msg.type === 'ForwardAck') {
            controlAcks.set(msg.channel_id, msg);
          }
        } else if (f.streamType === 0x02) {
          const prev = forwardRx.get(f.channelId) || Buffer.alloc(0);
          forwardRx.set(f.channelId, Buffer.concat([prev, f.payload]));
        } else if (f.streamType === 0x04) {
          // Simulate Android OkHttp HttpProxyExecutor returning HTTP 200
          const req = JSON.parse(f.payload.toString('utf8'));
          const resp = {
            request_id: req.request_id,
            status: 200,
            headers: [['content-type', 'application/json']],
            body_b64: Buffer.from(JSON.stringify({ ok: true, url: req.url })).toString('base64'),
            error: null
          };
          sock.write(encodeFrame(f.channelId, 0x04, 0, Buffer.from(JSON.stringify(resp))));
        }
      }
    });
  });
  await new Promise((r) => mockUsbServer.listen(0, '127.0.0.1', r));
  const mockUsbPort = mockUsbServer.address().port;

  // 3. Launch pc-bridge with whitelist + --mock-usb + --stdio-bridge
  const pcBridge = spawn(PC_BRIDGE_BIN, [
    '--allow-target', allowedTarget,
    '--mock-usb', `127.0.0.1:${mockUsbPort}`,
    '--stdio-bridge'
  ], { stdio: ['pipe', 'pipe', 'inherit'] });

  let stdoutBuf = '';
  const httpResponses = [];
  pcBridge.stdout.on('data', (chunk) => {
    stdoutBuf += chunk.toString('utf8');
    let nl;
    while ((nl = stdoutBuf.indexOf('\n')) !== -1) {
      const line = stdoutBuf.slice(0, nl).trim();
      stdoutBuf = stdoutBuf.slice(nl + 1);
      if (line) httpResponses.push(JSON.parse(line));
    }
  });

  try {
    for (let i = 0; i < 40 && !usbSock; i++) await sleep(100);
    assert.ok(usbSock, 'pc-bridge must connect to mock USB gateway');

    // === T2.1: Zero listening ports on pc-bridge (Linux + Windows) ===
    assertZeroListeningPorts(pcBridge.pid);

    // === T3: Whitelist enforcement (reject non-whitelisted target) ===
    usbSock.write(encodeFrame(0, 0x01, 0x01, Buffer.from(JSON.stringify({
      type: 'OpenForward', channel_id: 99, target: '127.0.0.1:9'
    }))));
    for (let i = 0; i < 30 && !controlAcks.has(99); i++) await sleep(50);
    assert.ok(controlAcks.has(99), 'must receive ForwardAck for rejected target');
    assert.equal(controlAcks.get(99).accepted, false, 'non-whitelisted target MUST be rejected');
    console.log('PASS [T3 Whitelist]: Non-whitelisted target rejected with accepted=false.');

    // === T2.2: Whitelisted TcpForward bidirectional echo (simulates RustDesk / SSH) ===
    usbSock.write(encodeFrame(0, 0x01, 0x01, Buffer.from(JSON.stringify({
      type: 'OpenForward', channel_id: 101, target: allowedTarget
    }))));
    for (let i = 0; i < 30 && !controlAcks.has(101); i++) await sleep(50);
    assert.equal(controlAcks.get(101)?.accepted, true, 'whitelisted target MUST be accepted');

    usbSock.write(encodeFrame(101, 0x02, 0, Buffer.from('RUSTDESK_SSH_PING')));
    for (let i = 0; i < 30 && !(forwardRx.get(101)?.toString().includes('LOOPBACK_ECHO:RUSTDESK_SSH_PING')); i++) {
      await sleep(50);
    }
    assert.equal(
      forwardRx.get(101)?.toString(),
      'LOOPBACK_ECHO:RUSTDESK_SSH_PING',
      'TcpForward must relay bidirectional bytes cleanly'
    );
    usbSock.write(encodeFrame(0, 0x01, 0x04, Buffer.from(JSON.stringify({
      type: 'CloseChannel', channel_id: 101
    }))));
    console.log('PASS [T2.2 TcpForward]: Whitelisted loopback forwarding (RustDesk/SSH path) verified.');

    // === T2.3: Isolated browser HTTP-over-USB 200 via --stdio-bridge ===
    pcBridge.stdin.write(JSON.stringify({
      request_id: 'e2e-http-v2',
      method: 'GET',
      url: 'https://example.com',
      headers: [],
      body_b64: null
    }) + '\n');
    for (let i = 0; i < 30 && httpResponses.length === 0; i++) await sleep(50);
    assert.equal(httpResponses.length, 1, 'must receive HTTP proxy response on stdout');
    assert.equal(httpResponses[0].status, 200, 'HTTP proxy status must be 200');
    console.log('PASS [T2.3 HTTP-over-USB]: Controlled browser stdio-bridge returned HTTP 200.');
  } finally {
    pcBridge.kill();
    mockUsbServer.close();
    localService.close();
  }
}

main().catch((err) => {
  console.error('E2E GATE FAILED:', err);
  process.exit(1);
});
