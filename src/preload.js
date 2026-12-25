'use strict';

const { contextBridge, ipcRenderer, webUtils } = require('electron');

contextBridge.exposeInMainWorld('macvise', {
  getFilePath: (file) => {
    try { return webUtils.getPathForFile(file); } catch { return (file && file.path) || ''; }
  },
  getAppVersion: () => ipcRenderer.invoke('app:version'),
  getSettings: () => ipcRenderer.invoke('settings:get'),
  saveSettings: (partial) => ipcRenderer.invoke('settings:save', partial),
  getProfiles: () => ipcRenderer.invoke('profiles:list'),
  saveProfile: (profile) => ipcRenderer.invoke('profiles:save', profile),
  deleteProfile: (id) => ipcRenderer.invoke('profiles:delete', id),
  updateProfileBookmarks: (id, bookmarks) => ipcRenderer.invoke('profiles:updateBookmarks', { id, bookmarks }),
  exportVault: (passphrase) => ipcRenderer.invoke('vault:export', passphrase),
  importVault: (passphrase) => ipcRenderer.invoke('vault:import', passphrase),
  importSSHConfig: () => ipcRenderer.invoke('profiles:importSSHConfig'),
  importFileZilla: () => ipcRenderer.invoke('profiles:importFileZilla'),
  generateSSHKey: (name, algorithm) => ipcRenderer.invoke('keys:generate', { name, algorithm }),
  installPublicKey: (publicKey) => ipcRenderer.invoke('keys:install', publicKey),
  pickKeyFile: () => ipcRenderer.invoke('dialog:pickKey'),
  checkUpdate: () => ipcRenderer.invoke('app:checkUpdate'),
  installUpdate: (payload) => ipcRenderer.invoke('app:installUpdate', payload),
  openExternal: (url) => ipcRenderer.invoke('app:openExternal', url),

  getHomeDir: () => ipcRenderer.invoke('local:home'),
  listLocal: (dirPath) => ipcRenderer.invoke('local:list', dirPath),
  mkdirLocal: (dirPath) => ipcRenderer.invoke('local:mkdir', dirPath),
  compressLocal: (dir, names, archiveName) => ipcRenderer.invoke('local:compress', { dir, names, archiveName }),
  extractLocal: (dir, fileName) => ipcRenderer.invoke('local:extract', { dir, fileName }),

  connect: (profile) => ipcRenderer.invoke('ssh:connect', profile),
  disconnect: () => ipcRenderer.invoke('ssh:disconnect'),
  listRemote: (remotePath) => ipcRenderer.invoke('sftp:list', remotePath),
  uploadPath: (localPath, remoteDir) => ipcRenderer.invoke('sftp:upload', { localPath, remoteDir }),
  downloadPath: (remotePath, isDir, localDir) => ipcRenderer.invoke('sftp:download', { remotePath, isDir, localDir }),
  mkdirRemote: (remotePath) => ipcRenderer.invoke('sftp:mkdir', remotePath),
  renameRemote: (oldPath, newPath) => ipcRenderer.invoke('sftp:rename', { oldPath, newPath }),
  deleteRemote: (remotePath, isDir) => ipcRenderer.invoke('sftp:delete', { remotePath, isDir }),
  previewRemote: (remotePath) => ipcRenderer.invoke('sftp:preview', remotePath),
  editRemote: (remotePath) => ipcRenderer.invoke('sftp:edit', remotePath),
  readRemoteText: (remotePath) => ipcRenderer.invoke('sftp:readText', remotePath),
  writeRemoteText: (remotePath, content) => ipcRenderer.invoke('sftp:writeText', { remotePath, content }),
  compressRemote: (remoteDir, items, archiveName) => ipcRenderer.invoke('sftp:compress', { remoteDir, items, archiveName }),
  extractRemote: (remoteDir, item) => ipcRenderer.invoke('sftp:extract', { remoteDir, item }),
  fetchTelemetry: () => ipcRenderer.invoke('ssh:telemetry'),
  syncFolders: (opts) => ipcRenderer.invoke('sftp:sync', opts),
  execQuick: (cwd, command) => ipcRenderer.invoke('ssh:execQuick', { cwd, command }),

  openShell: (cols, rows) => ipcRenderer.invoke('term:open', { cols, rows }),
  writeShell: (data) => ipcRenderer.send('term:write', data),
  resizeShell: (cols, rows) => ipcRenderer.send('term:resize', { cols, rows }),

  startTunnel: (cfg) => ipcRenderer.invoke('tunnel:start', cfg),
  stopTunnel: (id) => ipcRenderer.invoke('tunnel:stop', id),
  listTunnels: () => ipcRenderer.invoke('tunnel:list'),

  sendChat: (payload) => ipcRenderer.invoke('chat:send', payload),
  createRoom: (payload) => ipcRenderer.invoke('chat:createRoom', payload),
  setChatEnabled: (enabled) => ipcRenderer.invoke('chat:setEnabled', enabled),
  listKnownHosts: () => ipcRenderer.invoke('knownHosts:list'),
  deleteKnownHost: (hostKey) => ipcRenderer.invoke('knownHosts:delete', hostKey),

  on: (channel, handler) => {
    const allowed = ['term:data', 'chat:update', 'transfer:progress', 'ssh:disconnected', 'ssh:error', 'edit:saved', 'update:progress', 'log:entry'];
    if (!allowed.includes(channel)) return () => {};
    const listener = (_event, data) => handler(data);
    ipcRenderer.on(channel, listener);
    return () => ipcRenderer.removeListener(channel, listener);
  }
});
