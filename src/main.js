'use strict';

const fs = require('fs');
const path = require('path');
const os = require('os');
const https = require('https');
const crypto = require('crypto');
const { app, BrowserWindow, ipcMain, dialog, shell } = require('electron');
const { MacViseStore } = require('./store');
const { SSHManager } = require('./ssh-manager');

let mainWindow = null;
let store = null;
let ssh = null;

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1280,
    height: 820,
    minWidth: 960,
    minHeight: 620,
    title: 'MacVise',
    icon: path.join(__dirname, '..', 'assets', 'icon.png'),
    backgroundColor: '#0b0e14',
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true
    }
  });

  mainWindow.loadFile(path.join(__dirname, 'renderer', 'index.html'));
}

function emitToRenderer(channel, payload) {
  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.webContents.send(channel, payload);
  }
}

function registerIPC() {
  ipcMain.handle('app:version', () => app.getVersion());
  ipcMain.handle('settings:get', () => store.getSettings());
  ipcMain.handle('settings:save', (_e, partial) => store.saveSettings(partial));
  ipcMain.handle('profiles:list', () => store.getProfiles());
  ipcMain.handle('profiles:save', (_e, p) => store.saveProfile(p));
  ipcMain.handle('profiles:delete', (_e, id) => store.deleteProfile(id));

  ipcMain.handle('dialog:pickKey', async () => {
    const res = await dialog.showOpenDialog(mainWindow, {
      title: 'Sélectionner une clé privée SSH',
      defaultPath: path.join(os.homedir(), '.ssh'),
      properties: ['openFile', 'showHiddenFiles']
    });
    return res.canceled ? '' : (res.filePaths[0] || '');
  });

  ipcMain.handle('app:openExternal', (_e, url) => {
    if (typeof url === 'string' && url.startsWith('https://')) {
      shell.openExternal(url);
    }
  });

  ipcMain.handle('app:checkUpdate', () => new Promise((resolve) => {
    const req = https.get('https://api.github.com/repos/ksiloret44-afk/MacVise-Windows/releases/latest', {
      headers: { 'User-Agent': `MacVise-Windows/${app.getVersion()}`, Accept: 'application/vnd.github+json' }
    }, (res) => {
      let data = '';
      res.on('data', chunk => { data += chunk; });
      res.on('end', () => {
        try {
          if (res.statusCode !== 200) return resolve({ available: false, current: app.getVersion() });
          const rel = JSON.parse(data);
          const remote = String(rel.tag_name || '').replace(/^v/i, '');
          const exeAsset = (rel.assets || []).find(a => a.name.toLowerCase().endsWith('.exe'));
          resolve({
            available: remote && remote !== app.getVersion(),
            current: app.getVersion(),
            latest: remote,
            notes: rel.body || '',
            url: exeAsset ? exeAsset.browser_download_url : rel.html_url
          });
        } catch {
          resolve({ available: false, current: app.getVersion() });
        }
      });
    });
    req.on('error', () => resolve({ available: false, current: app.getVersion() }));
  }));

  // Système de fichiers local Windows
  ipcMain.handle('local:home', () => os.homedir());
  ipcMain.handle('local:list', (_e, dirPath) => {
    const target = dirPath || os.homedir();
    const entries = fs.readdirSync(target, { withFileTypes: true });
    const items = [];
    for (const ent of entries) {
      const fullPath = path.join(target, ent.name);
      let size = 0;
      let mtime = 0;
      try {
        const st = fs.statSync(fullPath);
        size = st.size;
        mtime = st.mtimeMs;
      } catch {}
      items.push({
        name: ent.name,
        path: fullPath,
        isDir: ent.isDirectory(),
        size,
        mtime
      });
    }
    items.sort((a, b) => {
      if (a.isDir !== b.isDir) return a.isDir ? -1 : 1;
      return a.name.localeCompare(b.name, undefined, { sensitivity: 'base' });
    });
    return { currentPath: path.resolve(target), parentPath: path.dirname(path.resolve(target)), items };
  });

  ipcMain.handle('local:mkdir', (_e, dirPath) => {
    fs.mkdirSync(dirPath, { recursive: true });
    return true;
  });

  // SSH / SFTP / Terminal / Tunnels / Chat
  ipcMain.handle('ssh:connect', (_e, profile) => ssh.connect(profile));
  ipcMain.handle('ssh:disconnect', () => ssh.disconnect());
  ipcMain.handle('sftp:list', (_e, remotePath) => ssh.listRemote(remotePath));
  ipcMain.handle('sftp:upload', (_e, { localPath, remotePath }) => ssh.uploadFile(localPath, remotePath, crypto.randomUUID()));
  ipcMain.handle('sftp:download', (_e, { remotePath, localPath }) => ssh.downloadFile(remotePath, localPath, crypto.randomUUID()));
  ipcMain.handle('sftp:mkdir', (_e, remotePath) => ssh.mkdirRemote(remotePath));
  ipcMain.handle('sftp:rename', (_e, { oldPath, newPath }) => ssh.renameRemote(oldPath, newPath));
  ipcMain.handle('sftp:delete', (_e, { remotePath, isDir }) => ssh.deleteRemote(remotePath, isDir));
  ipcMain.handle('sftp:preview', (_e, remotePath) => ssh.readRemotePreview(remotePath));

  ipcMain.handle('term:open', (_e, { cols, rows }) => ssh.openShell(cols, rows));
  ipcMain.on('term:write', (_e, data) => ssh.writeShell(data));
  ipcMain.on('term:resize', (_e, { cols, rows }) => ssh.resizeShell(cols, rows));

  ipcMain.handle('tunnel:start', (_e, cfg) => ssh.startTunnel(cfg));
  ipcMain.handle('tunnel:stop', (_e, id) => ssh.stopTunnel(id));
  ipcMain.handle('tunnel:list', () => ssh.listTunnels());

  ipcMain.handle('chat:send', (_e, payload) => ssh.sendChatMessage(payload));
  ipcMain.handle('chat:createRoom', (_e, payload) => ssh.createChatRoom(payload));
}

app.whenReady().then(() => {
  store = new MacViseStore();
  ssh = new SSHManager(store, emitToRenderer);
  registerIPC();
  createWindow();

  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
  });
});

app.on('window-all-closed', async () => {
  if (ssh) await ssh.disconnect();
  app.quit();
});
