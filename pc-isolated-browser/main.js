const { app, BrowserWindow, session } = require('electron');
const { spawn } = require('child_process');
const path = require('path');
const crypto = require('crypto');
const readline = require('readline');

let bridgeProc = null;
let bridgeError = null;
const pendingRequests = new Map();
const REQUEST_TIMEOUT_MS = 30000;

function resolveBridgeBinary() {
  if (process.env.ZERONET_PC_BRIDGE_BIN) {
    return process.env.ZERONET_PC_BRIDGE_BIN;
  }
  const binName = process.platform === 'win32' ? 'pc-bridge.exe' : 'pc-bridge';
  return path.resolve(__dirname, '../target/release', binName);
}

function rejectAllPending(reason) {
  for (const [, p] of pendingRequests) {
    clearTimeout(p.timer);
    p.reject(new Error(reason));
  }
  pendingRequests.clear();
}

function startUsbStdioBridge() {
  const hostBin = resolveBridgeBinary();
  bridgeError = null;

  // Communicate strictly via anonymous stdin/stdout pipes; ZERO host TCP ports!
  bridgeProc = spawn(hostBin, ['--stdio-bridge'], {
    stdio: ['pipe', 'pipe', 'inherit']
  });

  bridgeProc.on('error', (err) => {
    bridgeError = `无法启动 pc-bridge (${hostBin}): ${err.message}`;
    console.error(bridgeError);
    rejectAllPending(bridgeError);
  });

  const rl = readline.createInterface({ input: bridgeProc.stdout });
  rl.on('line', (line) => {
    try {
      const resp = JSON.parse(line);
      const pending = pendingRequests.get(resp.request_id);
      if (pending) {
        clearTimeout(pending.timer);
        pendingRequests.delete(resp.request_id);
        pending.resolve(resp);
      }
    } catch (e) {
      console.error('Failed to parse USB bridge response:', e);
    }
  });

  bridgeProc.on('exit', (code, signal) => {
    const msg = `pc-bridge exited (code=${code}, signal=${signal})`;
    console.warn(msg);
    bridgeError = msg;
    rejectAllPending(msg);
  });
}

function forwardHttpOverUsb(reqObj) {
  return new Promise((resolve, reject) => {
    if (!bridgeProc || bridgeProc.killed || bridgeError) {
      return reject(new Error(bridgeError || 'USB AOA bridge not running'));
    }
    const request_id = crypto.randomUUID();
    const timer = setTimeout(() => {
      if (pendingRequests.has(request_id)) {
        pendingRequests.delete(request_id);
        reject(new Error(`USB HTTP proxy timeout after ${REQUEST_TIMEOUT_MS}ms`));
      }
    }, REQUEST_TIMEOUT_MS);

    pendingRequests.set(request_id, { resolve, reject, timer });
    const payload = JSON.stringify({ request_id, ...reqObj }) + '\n';
    bridgeProc.stdin.write(payload, (err) => {
      if (err) {
        clearTimeout(timer);
        pendingRequests.delete(request_id);
        reject(err);
      }
    });
  });
}

function registerZeroIpProtocolInterception() {
  const handler = async (request) => {
    try {
      const headers = [];
      request.headers.forEach((value, key) => headers.push([key, value]));

      let body_b64 = null;
      if (request.body) {
        const buf = Buffer.from(await request.arrayBuffer());
        body_b64 = buf.toString('base64');
      }

      const resp = await forwardHttpOverUsb({
        method: request.method,
        url: request.url,
        headers,
        body_b64
      });

      const respHeaders = new Headers();
      for (const [k, v] of resp.headers || []) {
        if (k.toLowerCase() !== 'content-encoding' && k.toLowerCase() !== 'transfer-encoding') {
          respHeaders.append(k, v);
        }
      }

      if (resp.error && !resp.body_b64) {
        return new Response(`USB Proxy Error (${resp.status || 502}): ${resp.error}`, {
          status: resp.status || 502,
          headers: { 'content-type': 'text/plain; charset=utf-8' }
        });
      }

      const bodyBuf = resp.body_b64 ? Buffer.from(resp.body_b64, 'base64') : Buffer.alloc(0);
      return new Response(bodyBuf, {
        status: resp.status || 502,
        headers: respHeaders
      });
    } catch (err) {
      const status = String(err.message).includes('timeout') ? 504 : 502;
      return new Response(`ZeroNet Bridge Unavailable: ${err.message}`, {
        status,
        headers: { 'content-type': 'text/plain; charset=utf-8' }
      });
    }
  };

  session.defaultSession.protocol.handle('http', handler);
  session.defaultSession.protocol.handle('https', handler);
}

app.whenReady().then(() => {
  startUsbStdioBridge();
  registerZeroIpProtocolInterception();

  const win = new BrowserWindow({
    width: 1280,
    height: 820,
    title: 'ZeroNet 受控隔离浏览器 v2.0 (USB-AOA)',
    webPreferences: {
      nodeIntegration: false,
      contextIsolation: true
    }
  });
  win.loadFile('index.html');
});

app.on('window-all-closed', () => {
  if (bridgeProc && !bridgeProc.killed) bridgeProc.kill();
  app.quit();
});
