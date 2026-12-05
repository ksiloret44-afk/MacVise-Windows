'use strict';

const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('macvise', {
  // Paramètres & Profils
  getAppVersion: () => ipcRenderer.invoke('app:version'),
  getSettings: () => ipcRenderer.invoke('settings:get'),
  saveSettings: (partial) => ipcRenderer.invoke('settings:save', partial),
  getProfiles: () => ipcRenderer.invoke('profiles:list'),
  saveProfile: (profile) => ipcRenderer.invoke('profiles:save', profile),
  deleteProfile: (id) => ipcRenderer.invoke('profiles:delete', id),
  pickKeyFile: () => ipcRenderer.invoke('dialog:pickKey'),
  checkUpdate: () => ipcRenderer.invoke('app:checkUpdate'),
  openExternal: (url) => ipcRenderer.invoke('app:openExternal', url),

  // Système local Windows
  getHomeDir: () => ipcRenderer.invoke('local:home'),
  listLocal: (dirPath) => ipcRenderer.invoke('local:list', dirPath),
  mkdirLocal: (dirPath) => ipcRenderer.invoke('local:mkdir', dirPath),

  // SSH & SFTP
  connect: (profile) => ipcRenderer.invoke('ssh:connect', profile),
  disconnect: () => ipcRenderer.invoke('ssh:disconnect'),
  listRemote: (remotePath) => ipcRenderer.invoke('sftp:list', remotePath),
  uploadFile: (localPath, remotePath) => ipcRenderer.invoke('sftp:upload', { localPath, remotePath }),
  downloadFile: (remotePath, localPath) => ipcRenderer.invoke('sftp:download', { remotePath, localPath }),
  mkdirRemote: (remotePath) => ipcRenderer.invoke('sftp:mkdir', remotePath),
  renameRemote: (oldPath, newPath) => ipcRenderer.invoke('sftp:rename', { oldPath, newPath }),
  deleteRemote: (remotePath, isDir) => ipcRenderer.invoke('sftp:delete', { remotePath, isDir }),
  previewRemote: (remotePath) => ipcRenderer.invoke('sftp:preview', remotePath),

  // Terminal PTY
  openShell: (cols, rows) => ipcRenderer.invoke('term:open', { cols, rows }),
  writeShell: (data) => ipcRenderer.send('term:write', data),
  resizeShell: (cols, rows) => ipcRenderer.send('term:resize', { cols, rows }),

  // Tunnels
  startTunnel: (cfg) => ipcRenderer.invoke('tunnel:start', cfg),
  stopTunnel: (id) => ipcRenderer.invoke('tunnel:stop', id),
  listTunnels: () => ipcRenderer.invoke('tunnel:list'),

  // Chat Serveur
  sendChat: (payload) => ipcRenderer.invoke('chat:send', payload),
  createRoom: (payload) => ipcRenderer.invoke('chat:createRoom', payload),

  // Événements temps réel
  on: (channel, handler) => {
    const allowed = ['term:data', 'chat:update', 'transfer:progress', 'ssh:disconnected', 'ssh:error'];
    if (!allowed.includes(channel)) return () => {};
    const listener = (_event, data) => handler(data);
    ipcRenderer.on(channel, listener);
    return () => ipcRenderer.removeListener(channel, listener);
  }
});
