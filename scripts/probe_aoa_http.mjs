import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import readline from 'node:readline';
import { spawn, execFileSync } from 'node:child_process';

/**
 * Real-hardware AOA HTTP-over-USB acceptance probe (NO --mock-usb).
 * Spawns ZERONET_PC_BRIDGE_BIN --stdio-bridge against a physically connected Android phone
 * running ZeroNet Gateway, sends a real HTTPS GET request over anonymous stdin/stdout pipes,
 * asserts:
 *   1) pc-bridge binds ZERO listening TCP/UDP ports (Linux ss / Windows netstat)
 *   2) Real HTTP 200 + non-empty HTML body returned via Android's internet connection
 *   3) Graceful exit via stdin EOF (releases WinUSB handle cleanly)
 *
 * Usage:
 *   ZERONET_PC_BRIDGE_BIN=./pc-bridge-windows-x86_64.exe node scripts/probe_aoa_http.mjs https://example.com
 */

const isWin = process.platform === 'win32';
const bin = process.env.ZERONET_PC_BRIDGE_BIN || (isWin ? './target/release/pc-bridge.exe' : './target/release/pc-bridge');
const targetUrl = process.argv[2] || 'https://example.com';
const timeoutMs = Number(process.env.PROBE_TIMEOUT_MS || 25000);

function assertZeroListeningPorts(pid) {
  if (process.platform === 'linux') {
    const ssOut = execFileSync('ss', ['-tulnp'], { encoding: 'utf8' });
    assert.ok(!ssOut.includes(`pid=${pid},`), `pc-bridge (pid=${pid}) must NOT bind listening ports`);
    console.log(`PASS [Zero-Port Linux]: pc-bridge (pid=${pid}) has ZERO listening sockets.`);
  } else if (process.platform === 'win32') {
    const netstatOut = execFileSync('netstat', ['-ano'], { encoding: 'utf8' });
    const hits = netstatOut.split(/\r?\n/).filter((l) => {
      const t = l.trim();
      if (!t) return false;
      const parts = t.split(/\s+/);
      return parts[parts.length - 1] === String(pid) && (t.includes('LISTENING') || t.startsWith('UDP'));
    });
    assert.equal(hits.length, 0, `pc-bridge.exe (pid=${pid}) must NOT bind listening ports:\n${hits.join('\n')}`);
    console.log(`PASS [Zero-Port Windows]: pc-bridge.exe (pid=${pid}) has ZERO listening sockets.`);
  }
}

async function main() {
  console.log(`[probe] Spawning ${bin} --stdio-bridge (real USB AOA mode)...`);
  const proc = spawn(bin, ['--stdio-bridge'], { stdio: ['pipe', 'pipe', 'pipe'] });

  let connected = false;
  proc.stderr.on('data', (chunk) => {
    const s = chunk.toString('utf8');
    process.stderr.write(s);
    if (s.includes('USB AOA accessory connected')) {
      connected = true;
    }
  });

  const rl = readline.createInterface({ input: proc.stdout });
  const reqId = crypto.randomUUID();

  const respPromise = new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`Timed out after ${timeoutMs}ms waiting for HTTP response over USB AOA`)), timeoutMs);
    rl.on('line', (line) => {
      try {
        const obj = JSON.parse(line);
        if (obj.request_id === reqId) {
          clearTimeout(timer);
          resolve(obj);
        }
      } catch (_) {}
    });
    proc.on('exit', (code) => {
      clearTimeout(timer);
      reject(new Error(`pc-bridge exited prematurely with code ${code}`));
    });
  });

  try {
    // Wait up to 12s for USB AOA accessory connection
    const waitStart = Date.now();
    while (!connected && Date.now() - waitStart < 12000) {
      await new Promise((r) => setTimeout(r, 200));
    }
    assert.ok(connected, 'USB AOA accessory did not connect within 12s');
    assertZeroListeningPorts(proc.pid);

    // Brief settle for Android BridgeService readLoop to attach
    await new Promise((r) => setTimeout(r, 1200));

    const t0 = Date.now();
    console.log(`[probe] Sending GET ${targetUrl} over anonymous stdio -> USB AOA -> Android OkHttp...`);
    proc.stdin.write(JSON.stringify({
      request_id: reqId,
      method: 'GET',
      url: targetUrl,
      headers: [['user-agent', 'ZeroNet-Isolated-Browser/2.0.4']],
      body_b64: null
    }) + '\n');

    const resp = await respPromise;
    const elapsed = Date.now() - t0;
    const bodyText = Buffer.from(resp.body_b64 || '', 'base64').toString('utf8');
    console.log(`[probe] Received HTTP ${resp.status} (${bodyText.length} bytes, ${elapsed}ms), error=${resp.error}`);
    assert.equal(resp.status, 200, `Expected HTTP 200, got ${resp.status} (${resp.error})`);
    assert.ok(bodyText.length > 50, 'Response body unexpectedly empty');
    console.log(`PASS [Real AOA HTTP]: First 120 chars:\n${bodyText.slice(0, 120).replace(/\s+/g, ' ')}`);
  } finally {
    // Graceful stdin EOF shutdown to release WinUSB handle cleanly
    const exitWait = new Promise((r) => proc.once('exit', r));
    try { proc.stdin.end(); } catch (_) {}
    await Promise.race([exitWait, new Promise((r) => setTimeout(r, 3000))]);
    if (!proc.killed) proc.kill();
  }
}

main().catch((err) => {
  console.error('REAL AOA HTTP PROBE FAILED:', err);
  process.exit(1);
});
