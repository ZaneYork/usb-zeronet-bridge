const { app, BrowserWindow, Tray, Menu, nativeImage, session, ipcMain, dialog } = require('electron');
const { spawn } = require('child_process');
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
let isQuitting = false;
let watchdogTimer = null;
let bridgeStatus = { state: 'starting', message: '正在启动 USB AOA 守护进程...' };
const recentLogs = [];
const MAX_LOG_LINES = 120;
const pendingRequests = new Map();
const REQUEST_TIMEOUT_MS = 30000;
const NULL_BODY_STATUSES = new Set([204, 205, 304]);
const BROWSER_PARTITION = 'persist:zeronet';
const startHidden = process.argv.includes('--hidden');

function appendLog(line) {
  const ts = new Date().toTimeString().slice(0, 8);
  recentLogs.push(`[${ts}] ${line}`);
  if (recentLogs.length > MAX_LOG_LINES) recentLogs.shift();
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

  const autoLaunch = app.isPackaged ? app.getLoginItemSettings().openAtLogin : false;
  const menu = Menu.buildFromTemplate([
    { label: `状态: ${bridgeStatus.message}`, enabled: false },
    { type: 'separator' },
    {
      label: '打开受控隔离浏览器',
      click: () => showBrowserWindow()
    },
    {
      label: '重启 USB AOA 桥接',
      click: () => startUsbStdioBridge()
    },
    {
      label: '查看最近运行日志',
      click: () => showLogsDialog()
    },
    { type: 'separator' },
    {
      label: '开机自动启动（后台托盘守护）',
      type: 'checkbox',
      checked: autoLaunch,
      enabled: app.isPackaged,
      click: (item) => {
        app.setLoginItemSettings({
          openAtLogin: item.checked,
          args: ['--hidden']
        });
        updateTrayUI();
      }
    },
    { type: 'separator' },
    {
      label: '彻底退出（释放 USB 句柄）',
      click: () => {
        isQuitting = true;
        stopBridgeGracefully(() => app.quit());
      }
    }
  ]);
  tray.setContextMenu(menu);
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

function rejectAllPending(reason) {
  for (const [, p] of pendingRequests) {
    clearTimeout(p.timer);
    p.reject(new Error(reason));
  }
  pendingRequests.clear();
}

function stopBridgeGracefully(onStopped) {
  if (watchdogTimer) {
    clearTimeout(watchdogTimer);
    watchdogTimer = null;
  }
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
  try {
    proc.stdin.end();
  } catch (_) {}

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

  // One unified pc-bridge daemon handles BOTH RustDesk/SSH forwarding AND isolated browser HTTP
  const proc = spawn(hostBin, ['--stdio-bridge'], {
    stdio: ['pipe', 'pipe', 'pipe']
  });
  bridgeProc = proc;

  proc.on('error', (err) => {
    const msg = `无法启动 pc-bridge (${hostBin}): ${err.message}`;
    appendLog(msg);
    broadcastStatus('error', msg);
    rejectAllPending(msg);
    scheduleWatchdogRestart();
  });

  const rlOut = readline.createInterface({ input: proc.stdout });
  rlOut.on('line', (line) => {
    try {
      const resp = JSON.parse(line);
      const pending = pendingRequests.get(resp.request_id);
      if (pending) {
        clearTimeout(pending.timer);
        pendingRequests.delete(resp.request_id);
        pending.resolve(resp);
      }
    } catch (e) {
      appendLog(`Parse stdout error: ${e.message}`);
    }
  });

  const rlErr = readline.createInterface({ input: proc.stderr });
  rlErr.on('line', (line) => {
    appendLog(line);
    if (line.includes('USB AOA accessory connected')) {
      broadcastStatus('connected', 'USB AOA 已连接（远控转发 + 隔离上网就绪）');
    } else if (line.includes('AccessDenied')) {
      broadcastStatus('error', 'USB 接口被占用（AccessDenied），请关闭其他 adb/bridge 或重插线');
    } else if (line.includes('USB bulk read disconnected') || line.includes('USB bulk write failed')) {
      broadcastStatus('connecting', 'USB 已断开，后台自动等待重连...');
    } else if (line.includes('switching Android device to AOA mode')) {
      broadcastStatus('connecting', '正在切换 Android 至 AOA 配件模式...');
    }
  });

  proc.on('exit', (code, signal) => {
    if (bridgeProc === proc) {
      bridgeProc = null;
      const msg = `pc-bridge 已退出 (code=${code}, signal=${signal})`;
      rejectAllPending(msg);
      if (!isQuitting) {
        broadcastStatus('error', `${msg}，3 秒后自动重启...`);
        scheduleWatchdogRestart();
      }
    }
  });
}

function forwardHttpOverUsb(reqObj) {
  return new Promise((resolve, reject) => {
    if (!bridgeProc || bridgeProc.killed) {
      return reject(new Error(bridgeStatus.message || 'USB AOA 守护进程未运行'));
    }
    const request_id = crypto.randomUUID();
    const timer = setTimeout(() => {
      if (pendingRequests.has(request_id)) {
        pendingRequests.delete(request_id);
        reject(new Error(`USB 网页代理超时 (${REQUEST_TIMEOUT_MS / 1000}s)`));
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

function registerZeroIpProtocolOnSession(targetSession) {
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
        const lower = k.toLowerCase();
        if (lower !== 'content-encoding' && lower !== 'transfer-encoding' && lower !== 'content-length') {
          respHeaders.append(k, v);
        }
      }

      if (resp.error && !resp.body_b64) {
        return new Response(`USB Proxy Error (${resp.status || 502}): ${resp.error}`, {
          status: resp.status || 502,
          headers: { 'content-type': 'text/plain; charset=utf-8' }
        });
      }

      const status = resp.status || 502;
      if (NULL_BODY_STATUSES.has(status)) {
        return new Response(null, { status, headers: respHeaders });
      }
      const bodyBuf = resp.body_b64 ? Buffer.from(resp.body_b64, 'base64') : Buffer.alloc(0);
      return new Response(bodyBuf, { status, headers: respHeaders });
    } catch (err) {
      const status = String(err.message).includes('超时') ? 504 : 502;
      return new Response(`ZeroNet 隔离代理暂不可用: ${err.message}`, {
        status,
        headers: { 'content-type': 'text/plain; charset=utf-8' }
      });
    }
  };

  targetSession.protocol.handle('http', handler);
  targetSession.protocol.handle('https', handler);
}

function createBrowserWindow() {
  mainWin = new BrowserWindow({
    width: 1320,
    height: 860,
    minWidth: 900,
    minHeight: 600,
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

  // Closing the browser window hides to system tray instead of killing pc-bridge daemon!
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

app.whenReady().then(() => {
  // Enable auto-start at login by default when installed as a packaged Windows app
  if (app.isPackaged && !app.getLoginItemSettings().openAtLogin) {
    try {
      app.setLoginItemSettings({ openAtLogin: true, args: ['--hidden'] });
    } catch (_) {}
  }

  tray = new Tray(getTrayIcon('starting'));
  tray.on('click', () => showBrowserWindow());
  updateTrayUI();

  startUsbStdioBridge();
  registerZeroIpProtocolOnSession(session.defaultSession);
  registerZeroIpProtocolOnSession(session.fromPartition(BROWSER_PARTITION));
  createBrowserWindow();
});

app.on('before-quit', () => {
  isQuitting = true;
});

app.on('window-all-closed', () => {
  // Stay resident in system tray until user explicitly clicks "彻底退出"
});
