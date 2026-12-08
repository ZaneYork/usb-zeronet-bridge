const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('zeronetBrowser', {
  getInitialStatus: () => ipcRenderer.invoke('bridge:get-status'),
  restartBridge: () => ipcRenderer.invoke('bridge:restart'),
  getSystemBrowserInfo: () => ipcRenderer.invoke('browser:system-info'),
  openSystemBrowser: (url) => ipcRenderer.invoke('browser:open-system', url),

  getBookmarks: () => ipcRenderer.invoke('data:get-bookmarks'),
  saveBookmarks: (list) => ipcRenderer.invoke('data:save-bookmarks', list),
  getHistory: () => ipcRenderer.invoke('data:get-history'),
  addHistory: (entry) => ipcRenderer.invoke('data:add-history', entry),
  clearHistory: () => ipcRenderer.invoke('data:clear-history'),
  openDownloadsFolder: () => ipcRenderer.invoke('browser:open-downloads'),

  onBridgeStatus: (callback) => {
    const listener = (_event, status) => callback(status);
    ipcRenderer.on('bridge:status', listener);
    return () => ipcRenderer.removeListener('bridge:status', listener);
  },
  onOpenNewTab: (callback) => {
    const listener = (_event, url) => callback(url);
    ipcRenderer.on('browser:open-new-tab', listener);
    return () => ipcRenderer.removeListener('browser:open-new-tab', listener);
  },
  onDownloadUpdate: (callback) => {
    const listener = (_event, info) => callback(info);
    ipcRenderer.on('browser:download-update', listener);
    return () => ipcRenderer.removeListener('browser:download-update', listener);
  }
});
