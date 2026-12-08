const { app, BrowserWindow, Tray, Menu, nativeImage, session, ipcMain, dialog, shell } = require('electron');
const { spawn, execFile } = require('child_process');
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const readline = require('readline');

// Single-instance lock: prevents two pc-bridge instances from fighting over WinUSB
const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
  process.exit(0);
}

let mainWin = null;
let tray = null;
let bridgeProc = null;
let localProxyServer = null;
let localProxyPort = 0;
let isQuitting = false;
let watchdogTimer = null;
let bridgeStatus = { state: 'starting', message: '正在启动 USB AOA 守护进程...' };
const recentLogs = [];
const MAX_LOG_LINES = 120;
const BROWSER_PARTITION = 'persist:zeronet';
const PROFILE_DIR_NAME = 'controlled-browser-profile';
const startHidden = process.argv.includes('--hidden');

// Per-launch random 256-bit proxy credentials (used by Electron's built-in browser)
const PROXY_USER = 'zn_' + crypto.randomBytes(8).toString('hex');
const PROXY_PASS = crypto.randomBytes(24).toString('hex');
const EXPECTED_AUTH_HEADER = 'Basic ' + Buffer.from(`${PROXY_USER}:${PROXY_PASS}`).toString('base64');

// Authorized system browser process tree tracking (for popup-free controlled Edge/Chrome)
const authorizedBrowserRootPids = new Set();
const verifiedNetworkPids = new Set();

// Outbound raw-TCP tunnel multiplexing over anonymous stdin/stdout pipe to pc-bridge
let nextOutboundChannelId = 2000;
const outboundSockets = new Map(); // channelId -> { socket, onAck }

function appendLog(line) {
  const ts = new Date().toTimeString().slice(0, 8);
  recentLogs.push(`[${ts}] ${line}`);
  if (recentLogs.length > MAX_LOG_LINES) recentLogs.shift();
}

function getCleanChromeUserAgent() {
  const base = app.userAgentFallback || '';
  const cleaned = base
    .replace(/\s*Electron\/[^\s]+/g, '')
    .replace(/\s*zeronet-desktop\/[^\s]+/gi, '')
    .replace(/\s*ZeroNet Desktop\/[^\s]+/gi, '')
    .replace(/\s+/g, ' ')
    .trim();
  return cleaned || 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36';
}

function findSystemBrowser() {
  const candidates = process.platform === 'win32'
    ? [
        { name: 'Microsoft Edge', bin: 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe' },
        { name: 'Microsoft Edge', bin: 'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe' },
        { name: 'Google Chrome', bin: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe' },
        { name: 'Google Chrome', bin: 'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe' },
        { name: 'Google Chrome', bin: path.join(process.env.LOCALAPPDATA || '', 'Google\\Chrome\\Application\\chrome.exe') }
      ]
    : [
        { name: 'Google Chrome', bin: '/usr/bin/google-chrome' },
        { name: 'Chromium', bin: '/usr/bin/chromium' },
        { name: 'Chromium', bin: '/usr/bin/chromium-browser' },
        { name: 'Microsoft Edge', bin: '/usr/bin/microsoft-edge' },
        { name: 'UOS Browser', bin: '/usr/bin/browser' }
      ];
  for (const c of candidates) {
    if (c.bin && fs.existsSync(c.bin)) return c;
  }
  return null;
}

/**
 * Verifies that a loopback connection without Proxy-Authorization belongs to the
 * controlled Edge/Chrome process tree we spawned (never exposing the tunnel to other PC apps).
 */
function verifySystemBrowserPeer(remotePort) {
  return new Promise((resolve) => {
    if (authorizedBrowserRootPids.size === 0 || !remotePort) {
      return resolve(false);
    }

    if (process.platform === 'win32') {
      const psScript = [
        `$c = Get-NetTCPConnection -LocalAddress 127.0.0.1 -LocalPort ${Number(remotePort)} -State Established -ErrorAction SilentlyContinue | Select-Object -First 1;`,
        `if (-not $c) { exit 0 };`,
        `$p = Get-CimInstance Win32_Process -Filter "ProcessId=$($c.OwningProcess)" -ErrorAction SilentlyContinue;`,
        `if ($p) { Write-Output "$($p.ProcessId)|$($p.ParentProcessId)|$($p.Name)|$($p.CommandLine)" }`
      ].join(' ');
      execFile('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', psScript], { timeout: 2500 }, (err, stdout) => {
        if (err || !stdout) return resolve(false);
        const line = stdout.trim();
        const parts = line.split('|');
        const pid = Number(parts[0]);
        const ppid = Number(parts[1]);
        const cmdline = parts.slice(3).join('|');
        if (!pid) return resolve(false);

        const ok =
          verifiedNetworkPids.has(pid) ||
          authorizedBrowserRootPids.has(pid) ||
          authorizedBrowserRootPids.has(ppid) ||
          cmdline.includes(PROFILE_DIR_NAME);

        if (ok) {
          verifiedNetworkPids.add(pid);
          resolve(true);
        } else {
          appendLog(`Blocked unauthorized local process pid=${pid} (${parts[2] || 'unknown'}) from using USB tunnel`);
          resolve(false);
        }
      });
    } else if (process.platform === 'linux') {
      execFile('ss', ['-tnp', `sport = :${Number(remotePort)}`], { timeout: 1500 }, (err, stdout) => {
        if (err || !stdout) return resolve(false);
        const m = stdout.match(/pid=(\d+)/);
        if (!m) return resolve(false);
        const pid = Number(m[1]);
        if (verifiedNetworkPids.has(pid) || authorizedBrowserRootPids.has(pid)) {
          return resolve(true);
        }
        try {
          const status = fs.readFileSync(`/proc/${pid}/status`, 'utf8');
          const ppidMatch = status.match(/PPid:\s+(\d+)/);
          const ppid = ppidMatch ? Number(ppidMatch[1]) : 0;
          const cmdline = fs.readFileSync(`/proc/${pid}/cmdline`, 'utf8');
          if (authorizedBrowserRootPids.has(ppid) || cmdline.includes(PROFILE_DIR_NAME)) {
            verifiedNetworkPids.add(pid);
            return resolve(true);
          }
        } catch (_) {}
        resolve(false);
      });
    } else {
      resolve(false);
    }
  });
}

async function authorizeProxyRequest(req, socket) {
  // Fast path: Electron built-in browser presents per-launch 256-bit Proxy-Authorization
  if (req.headers['proxy-authorization'] === EXPECTED_AUTH_HEADER) {
    return true;
  }
  // Controlled Edge/Chrome path: OS-level peer PID verification (zero login popups, zero extensions)
  return verifySystemBrowserPeer(socket.remotePort);
}

function launchControlledSystemBrowser(startUrl) {
  const found = findSystemBrowser();
  if (!found) {
    dialog.showMessageBox({
      type: 'warning',
      title: '未检测到 Edge / Chrome',
      message: '未在本机找到 Microsoft Edge 或 Google Chrome，请使用内置受控浏览器。'
    });
    return { ok: false, error: 'not_found' };
  }
  if (!localProxyPort) {
    return { ok: false, error: 'proxy_not_ready' };
  }
  const profileDir = path.join(app.getPath('userData'), PROFILE_DIR_NAME);
  fs.mkdirSync(profileDir, { recursive: true });

  // Clean Chrome/Edge flags: NO --load-extension (blocked on stable Edge), NO --host-resolver-rules (triggers yellow warning bar)
  const args = [
    `--user-data-dir=${profileDir}`,
    `--proxy-server=http://127.0.0.1:${localProxyPort}`,
    '--no-first-run',
    '--no-default-browser-check'
  ];
  if (startUrl && /^https?:\/\//i.test(startUrl)) {
    args.push(startUrl);
  }
  appendLog(`Launching controlled ${found.name} via USB AOA native-TLS tunnel (port ${localProxyPort})`);
  const child = spawn(found.bin, args, { stdio: 'ignore' });
  if (child.pid) {
    authorizedBrowserRootPids.add(child.pid);
    child.once('exit', () => {
      authorizedBrowserRootPids.delete(child.pid);
      if (authorizedBrowserRootPids.size === 0) {
        verifiedNetworkPids.clear();
      }
    });
  }
  return { ok: true, name: found.name };
}

// Persistent Bookmarks & History storage
function readJsonStore(filename, fallback) {
  const p = path.join(app.getPath('userData'), filename);
  try {
    if (fs.existsSync(p)) return JSON.parse(fs.readFileSync(p, 'utf8'));
  } catch (_) {}
  return fallback;
}

function writeJsonStore(filename, data) {
  const p = path.join(app.getPath('userData'), filename);
  try {
    fs.writeFileSync(p, JSON.stringify(data, null, 2), 'utf8');
  } catch (_) {}
}

function getTrayIcon(state) {
  const file = state === 'connected'
    ? 'tray-connected.png'
    : state === 'error'
      ? 'tray-error.png'
      : 'tray-waiting.png';
  const img = nativeImage.createFromPath(path.join(__dirname, 'assets', file));
  return img.resize({ width: 16, height: 16 });
}

function updateTrayUI() {
  if (!tray) return;
  tray.setImage(getTrayIcon(bridgeStatus.state));
  tray.setToolTip(`ZeroNet 托盘守护 — ${bridgeStatus.message}`);

  const sysBrowser = findSystemBrowser();
  const autoLaunch = app.isPackaged ? app.getLoginItemSettings().openAtLogin : false;
  const items = [
    { label: `状态: ${bridgeStatus.message}`, enabled: false },
    { type: 'separator' }
  ];
  if (sysBrowser) {
    items.push({
      label: `打开受控 ${sysBrowser.name}（完整原生浏览器 · 推荐）`,
      click: () => launchControlledSystemBrowser('https://www.bing.com')
    });
  }
  items.push(
    { label: '打开内置受控浏览器（含书签/历史/下载）', click: () => showBrowserWindow() },
    { label: '重启 USB AOA 桥接', click: () => startUsbStdioBridge() },
    { label: '查看最近运行日志', click: () => showLogsDialog() },
    { type: 'separator' },
    {
      label: '开机自动启动（后台托盘守护）',
      type: 'checkbox',
      checked: autoLaunch,
      enabled: app.isPackaged,
      click: (item) => {
        app.setLoginItemSettings({ openAtLogin: item.checked, args: ['--hidden'] });
        updateTrayUI();
      }
    },
    { type: 'separator' },
    {
      label: '彻底退出（释放 USB 句柄）',
      click: () => {
        isQuitting = true;
        if (localProxyServer) {
          try { localProxyServer.close(); } catch (_) {}
        }
        stopBridgeGracefully(() => app.quit());
      }
    }
  );
  tray.setContextMenu(Menu.buildFromTemplate(items));
}

function showLogsDialog() {
  const content = recentLogs.length > 0 ? recentLogs.slice(-30).join('\n') : '暂无日志输出';
  dialog.showMessageBox(mainWin && !mainWin.isDestroyed() ? mainWin : undefined, {
    type: 'info',
    title: 'ZeroNet 守护进程最近日志',
    message: `当前状态：${bridgeStatus.message}`,
    detail: content,
    buttons: ['确定']
  });
}

function broadcastStatus(state, message) {
  bridgeStatus = { state, message };
  appendLog(`[STATUS:${state}] ${message}`);
  updateTrayUI();
  if (mainWin && !mainWin.isDestroyed()) {
    mainWin.webContents.send('bridge:status', bridgeStatus);
  }
}

function resolveBridgeBinary() {
  if (process.env.ZERONET_PC_BRIDGE_BIN) {
    return process.env.ZERONET_PC_BRIDGE_BIN;
  }
  const binName = process.platform === 'win32' ? 'pc-bridge.exe' : 'pc-bridge';
  const candidates = [
    path.join(process.resourcesPath || '', 'bin', binName),
    path.resolve(__dirname, 'resources/bin', binName),
    path.resolve(__dirname, '../target/release', binName),
    path.resolve(__dirname, '..', binName)
  ];
  for (const c of candidates) {
    if (c && fs.existsSync(c)) return c;
  }
  return candidates[0];
}

function sendBridgeJson(obj) {
  if (!bridgeProc || bridgeProc.killed || !bridgeProc.stdin.writable) return false;
  try {
    bridgeProc.stdin.write(JSON.stringify(obj) + '\n');
    return true;
  } catch (_) {
    return false;
  }
}

function closeAllOutboundSockets() {
  for (const [chId, entry] of outboundSockets) {
    if (entry.onAck) entry.onAck(false, 'USB bridge disconnected');
    try { entry.socket.destroy(); } catch (_) {}
    outboundSockets.delete(chId);
  }
}

function stopBridgeGracefully(onStopped) {
  if (watchdogTimer) {
    clearTimeout(watchdogTimer);
    watchdogTimer = null;
  }
  closeAllOutboundSockets();
  if (!bridgeProc || bridgeProc.killed) {
    if (onStopped) onStopped();
    return;
  }
  const proc = bridgeProc;
  bridgeProc = null;

  let finished = false;
  const finish = () => {
    if (finished) return;
    finished = true;
    if (onStopped) onStopped();
  };

  proc.once('exit', finish);
  try { proc.stdin.end(); } catch (_) {}

  setTimeout(() => {
    if (!proc.killed) {
      try { proc.kill(); } catch (_) {}
    }
    finish();
  }, 2000).unref();
}

function scheduleWatchdogRestart() {
  if (isQuitting || watchdogTimer) return;
  watchdogTimer = setTimeout(() => {
    watchdogTimer = null;
    if (!isQuitting && !bridgeProc) {
      appendLog('Watchdog restarting pc-bridge daemon...');
      startUsbStdioBridge();
    }
  }, 3000);
}

function startUsbStdioBridge() {
  stopBridgeGracefully();
  const hostBin = resolveBridgeBinary();
  broadcastStatus('connecting', `等待 Android USB AOA 连接 (${path.basename(hostBin)})...`);

  const proc = spawn(hostBin, ['--stdio-bridge'], {
    stdio: ['pipe', 'pipe', 'pipe']
  });
  bridgeProc = proc;

  proc.on('error', (err) => {
    const msg = `无法启动 pc-bridge (${hostBin}): ${err.message}`;
    appendLog(msg);
    broadcastStatus('error', msg);
    closeAllOutboundSockets();
    scheduleWatchdogRestart();
  });

  const rlOut = readline.createInterface({ input: proc.stdout });
  rlOut.on('line', (line) => {
    try {
      const msg = JSON.parse(line);
      if (msg.kind === 'outbound_ack') {
        const entry = outboundSockets.get(msg.channel_id);
        if (entry && entry.onAck) {
          const cb = entry.onAck;
          entry.onAck = null;
          cb(msg.accepted, msg.error);
        }
      } else if (msg.kind === 'outbound_data') {
        const entry = outboundSockets.get(msg.channel_id);
        if (entry && entry.socket && !entry.socket.destroyed) {
          entry.socket.write(Buffer.from(msg.data_b64, 'base64'));
        }
      } else if (msg.kind === 'outbound_close') {
        const entry = outboundSockets.get(msg.channel_id);
        if (entry) {
          outboundSockets.delete(msg.channel_id);
          try { entry.socket.end(); } catch (_) {}
        }
      }
    } catch (e) {
      appendLog(`Parse stdout error: ${e.message}`);
    }
  });

  const rlErr = readline.createInterface({ input: proc.stderr });
  rlErr.on('line', (line) => {
    appendLog(line);
    if (line.includes('USB AOA accessory connected')) {
      broadcastStatus('connected', 'USB AOA 已连接（远控转发 + 原生 TLS 浏览器隧道就绪）');
    } else if (line.includes('AccessDenied')) {
      broadcastStatus('error', 'USB 接口被占用（AccessDenied），请关闭其他 adb/bridge 或重插线');
    } else if (line.includes('USB bulk read disconnected') || line.includes('USB bulk write failed')) {
      broadcastStatus('connecting', 'USB 已断开，后台自动等待重连...');
      closeAllOutboundSockets();
    } else if (line.includes('switching Android device to AOA mode')) {
      broadcastStatus('connecting', '正在切换 Android 至 AOA 配件模式...');
    }
  });

  proc.on('exit', (code, signal) => {
    if (bridgeProc === proc) {
      bridgeProc = null;
      const msg = `pc-bridge 已退出 (code=${code}, signal=${signal})`;
      closeAllOutboundSockets();
      if (!isQuitting) {
        broadcastStatus('error', `${msg}，3 秒后自动重启...`);
        scheduleWatchdogRestart();
      }
    }
  });
}

function openOutboundTunnel(host, port, clientSocket, onReady) {
  const chId = nextOutboundChannelId++;
  const timer = setTimeout(() => {
    const entry = outboundSockets.get(chId);
    if (entry && entry.onAck) {
      outboundSockets.delete(chId);
      onReady(false, 'USB tunnel connect timeout');
    }
  }, 15000);

  outboundSockets.set(chId, {
    socket: clientSocket,
    onAck: (accepted, err) => {
      clearTimeout(timer);
      if (!accepted) {
        outboundSockets.delete(chId);
        onReady(false, err || 'connect failed');
        return;
      }
      onReady(true, null, chId);
    }
  });

  if (!sendBridgeJson({ kind: 'open_outbound', channel_id: chId, host, port })) {
    clearTimeout(timer);
    outboundSockets.delete(chId);
    onReady(false, 'pc-bridge not running');
  }
}

function pipeSocketToChannel(clientSocket, chId, initialHead) {
  if (initialHead && initialHead.length > 0) {
    sendBridgeJson({ kind: 'outbound_data', channel_id: chId, data_b64: initialHead.toString('base64') });
  }
  clientSocket.on('data', (chunk) => {
    sendBridgeJson({ kind: 'outbound_data', channel_id: chId, data_b64: chunk.toString('base64') });
  });
  const cleanup = () => {
    if (outboundSockets.delete(chId)) {
      sendBridgeJson({ kind: 'close_outbound', channel_id: chId });
    }
  };
  clientSocket.on('close', cleanup);
  clientSocket.on('error', cleanup);
}

/**
 * Ephemeral 127.0.0.1 HTTP CONNECT proxy enforcing either:
 *   1) Per-launch 256-bit Proxy-Authorization (Electron built-in browser), OR
 *   2) OS-level Peer-PID verification matching our spawned controlled Edge/Chrome process tree.
 * Other PC applications receive 403 Forbidden.
 */
function startLocalConnectProxy() {
  return new Promise((resolve, reject) => {
    const server = http.createServer(async (req, res) => {
      const allowed = await authorizeProxyRequest(req, req.socket);
      if (!allowed) {
        res.writeHead(403, { 'content-type': 'text/plain; charset=utf-8' });
        res.end('Forbidden: ZeroNet USB tunnel is restricted to controlled browser only.');
        return;
      }
      let targetUrl;
      try {
        targetUrl = new URL(req.url);
      } catch (_) {
        res.writeHead(400);
        res.end('Bad Proxy Request');
        return;
      }
      const host = targetUrl.hostname;
      const port = Number(targetUrl.port || 80);
      const sock = req.socket;

      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const bodyBuf = Buffer.concat(chunks);
        let rawReq = `${req.method} ${targetUrl.pathname}${targetUrl.search} HTTP/1.1\r\n`;
        for (const [k, v] of Object.entries(req.headers)) {
          if (k.toLowerCase().startsWith('proxy-')) continue;
          rawReq += `${k}: ${v}\r\n`;
        }
        rawReq += 'Connection: close\r\n\r\n';
        const initialBuf = Buffer.concat([Buffer.from(rawReq, 'utf8'), bodyBuf]);

        openOutboundTunnel(host, port, sock, (ok, err, chId) => {
          if (!ok) {
            res.writeHead(502);
            res.end(`ZeroNet USB Tunnel Error: ${err}`);
            return;
          }
          pipeSocketToChannel(sock, chId, initialBuf);
        });
      });
    });

    server.on('connect', async (req, clientSocket, head) => {
      const allowed = await authorizeProxyRequest(req, clientSocket);
      if (!allowed) {
        clientSocket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
        clientSocket.end();
        return;
      }
      const [host, portStr] = req.url.split(':');
      const port = Number(portStr || 443);
      openOutboundTunnel(host, port, clientSocket, (ok, err, chId) => {
        if (!ok) {
          clientSocket.write(`HTTP/1.1 502 Bad Gateway\r\n\r\n${err || ''}`);
          clientSocket.end();
          return;
        }
        clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        pipeSocketToChannel(clientSocket, chId, head);
      });
    });

    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      localProxyServer = server;
      localProxyPort = server.address().port;
      appendLog(`Isolated ephemeral CONNECT proxy listening on 127.0.0.1:${localProxyPort}`);
      resolve(localProxyPort);
    });
  });
}

function createBrowserWindow() {
  mainWin = new BrowserWindow({
    width: 1360,
    height: 880,
    minWidth: 920,
    minHeight: 620,
    show: !startHidden,
    icon: path.join(__dirname, 'assets', 'icon.png'),
    title: 'ZeroNet 受控隔离浏览器',
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      nodeIntegration: false,
      contextIsolation: true,
      webviewTag: true
    }
  });

  mainWin.on('close', (event) => {
    if (!isQuitting) {
      event.preventDefault();
      mainWin.hide();
    }
  });

  mainWin.loadFile('index.html');
}

function showBrowserWindow() {
  if (!mainWin || mainWin.isDestroyed()) {
    createBrowserWindow();
  } else {
    mainWin.show();
    mainWin.focus();
  }
}

app.on('second-instance', () => {
  showBrowserWindow();
});

app.on('login', (event, _webContents, _details, authInfo, callback) => {
  if (authInfo.isProxy && authInfo.host === '127.0.0.1') {
    event.preventDefault();
    callback(PROXY_USER, PROXY_PASS);
  }
});

app.on('web-contents-created', (_event, contents) => {
  if (contents.getType() === 'webview') {
    contents.setWindowOpenHandler(({ url }) => {
      if (mainWin && !mainWin.isDestroyed() && (url.startsWith('http://') || url.startsWith('https://'))) {
        mainWin.webContents.send('browser:open-new-tab', url);
      }
      return { action: 'deny' };
    });
  }
});

ipcMain.handle('bridge:get-status', () => bridgeStatus);
ipcMain.handle('bridge:restart', () => {
  startUsbStdioBridge();
  return bridgeStatus;
});
ipcMain.handle('browser:system-info', () => findSystemBrowser());
ipcMain.handle('browser:open-system', (_e, url) => launchControlledSystemBrowser(url));
ipcMain.handle('data:get-bookmarks', () => readJsonStore('bookmarks.json', [
  { title: 'Bing 搜索', url: 'https://www.bing.com' },
  { title: 'GitHub', url: 'https://github.com' },
  { title: 'Example', url: 'https://example.com' }
]));
ipcMain.handle('data:save-bookmarks', (_e, list) => {
  writeJsonStore('bookmarks.json', list);
  return true;
});
ipcMain.handle('data:get-history', () => readJsonStore('history.json', []));
ipcMain.handle('data:add-history', (_e, entry) => {
  const list = readJsonStore('history.json', []);
  list.unshift({ ...entry, ts: Date.now() });
  writeJsonStore('history.json', list.slice(0, 500));
  return true;
});
ipcMain.handle('data:clear-history', () => {
  writeJsonStore('history.json', []);
  return true;
});
ipcMain.handle('browser:open-downloads', () => {
  shell.openPath(app.getPath('downloads'));
  return true;
});

app.whenReady().then(async () => {
  const cleanUA = getCleanChromeUserAgent();
  app.userAgentFallback = cleanUA;

  if (app.isPackaged && !app.getLoginItemSettings().openAtLogin) {
    try {
      app.setLoginItemSettings({ openAtLogin: true, args: ['--hidden'] });
    } catch (_) {}
  }

  await startLocalConnectProxy();

  const browserSession = session.fromPartition(BROWSER_PARTITION);
  browserSession.setUserAgent(cleanUA);
  await browserSession.setProxy({
    proxyRules: `http://127.0.0.1:${localProxyPort}`,
    proxyBypassRules: '<local>'
  });
  browserSession.on('will-download', (_event, item) => {
    const filename = item.getFilename();
    const emit = (state) => {
      if (mainWin && !mainWin.isDestroyed()) {
        mainWin.webContents.send('browser:download-update', {
          filename,
          state,
          received: item.getReceivedBytes(),
          total: item.getTotalBytes()
        });
      }
    };
    item.on('updated', () => emit('progressing'));
    item.once('done', (_e, state) => emit(state));
  });

  tray = new Tray(getTrayIcon('starting'));
  tray.on('click', () => showBrowserWindow());
  updateTrayUI();

  startUsbStdioBridge();
  createBrowserWindow();
});

app.on('before-quit', () => {
  isQuitting = true;
});

app.on('window-all-closed', () => {
  // Stay resident in system tray until user clicks "彻底退出"
});
