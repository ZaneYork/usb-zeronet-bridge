const { app, BrowserWindow, protocol, session } = require('electron');
const { spawn } = require('child_process');
const path = require('path');
const crypto = require('crypto');
const readline = require('readline');

let bridgeProc = null;
const pendingRequests = new Map();

function startUsbStdioBridge() {
  const hostBin = process.env.ZERONET_PC_HOST_BIN ||
    path.resolve(__dirname, '../target/release/pc-host');

  // Communicate strictly via anonymous stdin/stdout pipes; ZERO host TCP ports!
  bridgeProc = spawn(hostBin, ['--stdio-bridge'], {
    stdio: ['pipe', 'pipe', 'inherit']
  });

  const rl = readline.createInterface({ input: bridgeProc.stdout });
  rl.on('line', (line) => {
    try {
      const resp = JSON.parse(line);
      const pending = pendingRequests.get(resp.request_id);
      if (pending) {
        pendingRequests.delete(resp.request_id);
        pending.resolve(resp);
      }
    } catch (e) {
      console.error('Failed to parse USB bridge response:', e);
    }
  });

  bridgeProc.on('exit', (code) => {
    console.warn(`pc-host bridge exited (${code})`);
    for (const [, p] of pendingRequests) {
      p.reject(new Error('USB bridge closed'));
    }
    pendingRequests.clear();
  });
}

function forwardHttpOverUsb(reqObj) {
  return new Promise((resolve, reject) => {
    if (!bridgeProc || bridgeProc.killed) {
      return reject(new Error('USB AOA bridge not running'));
    }
    const request_id = crypto.randomUUID();
    pendingRequests.set(request_id, { resolve, reject });
    const payload = JSON.stringify({ request_id, ...reqObj }) + '\n';
    bridgeProc.stdin.write(payload);
  });
}

function registerZeroIpProtocolInterception() {
  const handler = async (request) => {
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

    const bodyBuf = resp.body_b64 ? Buffer.from(resp.body_b64, 'base64') : Buffer.alloc(0);
    return new Response(bodyBuf, {
      status: resp.status || 502,
      headers: respHeaders
    });
  };

  // Intercept HTTP & HTTPS inside the browser process; never touches OS network stack
  session.defaultSession.protocol.handle('http', handler);
  session.defaultSession.protocol.handle('https', handler);
}

app.whenReady().then(() => {
  startUsbStdioBridge();
  registerZeroIpProtocolInterception();

  const win = new BrowserWindow({
    width: 1280,
    height: 820,
    title: 'ZeroNet 受控隔离浏览器 (USB-AOA 零网络痕迹)',
    webPreferences: {
      nodeIntegration: false,
      contextIsolation: true
    }
  });
  win.loadFile('index.html');
});

app.on('window-all-closed', () => {
  if (bridgeProc) bridgeProc.kill();
  app.quit();
});
