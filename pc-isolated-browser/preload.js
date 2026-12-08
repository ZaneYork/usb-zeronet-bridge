const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('zeronetBrowser', {
  getInitialStatus: () => ipcRenderer.invoke('bridge:get-status'),
  restartBridge: () => ipcRenderer.invoke('bridge:restart'),
  onBridgeStatus: (callback) => {
    const listener = (_event, status) => callback(status);
    ipcRenderer.on('bridge:status', listener);
    return () => ipcRenderer.removeListener('bridge:status', listener);
  },
  onOpenNewTab: (callback) => {
    const listener = (_event, url) => callback(url);
    ipcRenderer.on('browser:open-new-tab', listener);
    return () => ipcRenderer.removeListener('browser:open-new-tab', listener);
  }
});
