'use strict';

const fs = require('fs');
const path = require('path');
const os = require('os');
const https = require('https');
const crypto = require('crypto');
const { spawn, execFileSync } = require('child_process');
const { app, BrowserWindow, ipcMain, dialog, shell } = require('electron');
const { MacViseStore } = require('./store');
const { SSHManager } = require('./ssh-manager');

let mainWindow = null;
let store = null;
let ssh = null;
let pendingUpdateInfo = null;

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1320,
    height: 840,
    minWidth: 980,
    minHeight: 640,
    title: 'MacVise',
    icon: path.join(__dirname, '..', 'assets', 'icon.ico'),
    backgroundColor: '#12141a',
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true
    }
  });

  mainWindow.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  mainWindow.webContents.on('will-navigate', (event, url) => {
    if (!url.startsWith('file://')) event.preventDefault();
  });

  mainWindow.loadFile(path.join(__dirname, 'renderer', 'index.html'));
}

function confirmHostKeySync(title, message) {
  const res = dialog.showMessageBoxSync(mainWindow, {
    type: 'question',
    buttons: ['Accepter et mémoriser', 'Refuser'],
    defaultId: 1,
    cancelId: 1,
    title,
    message
  });
  return res === 0;
}

async function confirmDialogAsync(title, message) {
  const res = await dialog.showMessageBox(mainWindow, {
    type: 'warning',
    buttons: ['Accepter et mémoriser', 'Refuser'],
    defaultId: 1,
    cancelId: 1,
    title,
    message
  });
  return res.response === 0;
}

function emitToRenderer(channel, payload) {
  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.webContents.send(channel, payload);
  }
}

function isNewerVersion(remote, local) {
  const r = String(remote).replace(/^v/i, '').split('.').map(n => parseInt(n, 10) || 0);
  const l = String(local).replace(/^v/i, '').split('.').map(n => parseInt(n, 10) || 0);
  const max = Math.max(r.length, l.length);
  for (let i = 0; i < max; i++) {
    const rv = r[i] || 0;
    const lv = l[i] || 0;
    if (rv > lv) return true;
    if (rv < lv) return false;
  }
  return false;
}

function downloadWithRedirect(url, destFile, onProgress) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    if (u.protocol !== 'https:' || !/(^|\.)(github\.com|githubusercontent\.com)$/i.test(u.hostname)) {
      return reject(new Error('URL de mise à jour non autorisée.'));
    }
    https.get(url, { headers: { 'User-Agent': `MacVise-Windows/${app.getVersion()}` } }, (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        return downloadWithRedirect(res.headers.location, destFile, onProgress).then(resolve, reject);
      }
      if (res.statusCode !== 200) return reject(new Error(`HTTP ${res.statusCode}`));
      const total = Number(res.headers['content-length'] || 0);
      let got = 0;
      const hash = crypto.createHash('sha256');
      const ws = fs.createWriteStream(destFile);
      res.on('data', (chunk) => {
        got += chunk.length;
        hash.update(chunk);
        if (onProgress && total > 0) onProgress(Math.min(100, Math.round((got / total) * 100)));
      });
      res.pipe(ws);
      ws.on('finish', () => resolve(hash.digest('hex').toLowerCase()));
      ws.on('error', reject);
    }).on('error', reject);
  });
}

function registerIPC() {
  ipcMain.handle('app:version', () => app.getVersion());
  ipcMain.handle('settings:get', () => store.getSettings());
  ipcMain.handle('settings:save', (_e, partial) => store.saveSettings(partial));
  ipcMain.handle('profiles:list', () => store.getProfiles());
  ipcMain.handle('profiles:save', (_e, p) => store.saveProfile(p));
  ipcMain.handle('profiles:delete', (_e, id) => store.deleteProfile(id));
  ipcMain.handle('profiles:updateBookmarks', (_e, { id, bookmarks }) => store.updateProfileBookmarks(id, bookmarks));

  ipcMain.handle('vault:export', async (_e, passphrase) => {
    const data = store.exportEncryptedVault(passphrase);
    const res = await dialog.showSaveDialog(mainWindow, {
      title: 'Exporter le coffre-fort chiffré (.macvise)',
      defaultPath: 'macvise_vault.macvise',
      filters: [{ name: 'Coffre MacVise', extensions: ['macvise'] }]
    });
    if (res.canceled || !res.filePath) return { canceled: true };
    fs.writeFileSync(res.filePath, data, 'utf8');
    return { canceled: false, path: res.filePath };
  });

  ipcMain.handle('vault:import', async (_e, passphrase) => {
    const res = await dialog.showOpenDialog(mainWindow, {
      title: 'Importer un coffre-fort chiffré (.macvise)',
      filters: [{ name: 'Coffre MacVise', extensions: ['macvise'] }],
      properties: ['openFile']
    });
    if (res.canceled || !res.filePaths[0]) return { canceled: true };
    const raw = fs.readFileSync(res.filePaths[0], 'utf8');
    return { canceled: false, ...store.importEncryptedVault(raw, passphrase) };
  });

  ipcMain.handle('profiles:importSSHConfig', () => store.importFromSSHConfig());

  ipcMain.handle('profiles:importFileZilla', async () => {
    const defaultFZ = path.join(process.env.APPDATA || path.join(os.homedir(), 'AppData', 'Roaming'), 'FileZilla', 'sitemanager.xml');
    if (fs.existsSync(defaultFZ)) {
      const out = store.importFromFileZilla(defaultFZ);
      if (out.added > 0) return { canceled: false, source: defaultFZ, ...out };
    }
    const res = await dialog.showOpenDialog(mainWindow, {
      title: 'Importer depuis FileZilla (sitemanager.xml)',
      filters: [{ name: 'FileZilla XML', extensions: ['xml'] }],
      properties: ['openFile', 'showHiddenFiles']
    });
    if (res.canceled || !res.filePaths[0]) return { canceled: true };
    return { canceled: false, source: res.filePaths[0], ...store.importFromFileZilla(res.filePaths[0]) };
  });

  ipcMain.handle('keys:generate', (_e, { name, algorithm }) => store.generateSSHKey(name, algorithm));
  ipcMain.handle('keys:install', (_e, publicKey) => ssh.installPublicKey(publicKey));

  ipcMain.handle('dialog:pickKey', async () => {
    const res = await dialog.showOpenDialog(mainWindow, {
      title: 'Sélectionner une clé privée SSH',
      defaultPath: path.join(os.homedir(), '.ssh'),
      properties: ['openFile', 'showHiddenFiles']
    });
    return res.canceled ? '' : (res.filePaths[0] || '');
  });

  ipcMain.handle('app:openExternal', (_e, url) => {
    if (typeof url === 'string' && url.startsWith('https://')) shell.openExternal(url);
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
          const setupAsset = (rel.assets || []).find(a => /setup\.exe$/i.test(a.name))
            || (rel.assets || []).find(a => /\.exe$/i.test(a.name));
          const body = rel.body || '';
          let expectedSha = '';
          if (setupAsset) {
            const escaped = setupAsset.name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
            const re = new RegExp(`${escaped}[^\\n]*?sha256\\s*[:=]\\s*([a-f0-9]{64})`, 'i');
            const m = body.match(re) || body.match(/sha256\s*[:=]\s*([a-f0-9]{64})/i);
            if (m) expectedSha = m[1].toLowerCase();
          }
          const info = {
            available: isNewerVersion(remote, app.getVersion()),
            current: app.getVersion(),
            latest: remote,
            notes: body,
            url: setupAsset ? setupAsset.browser_download_url : rel.html_url,
            assetName: setupAsset ? setupAsset.name : '',
            expectedSha
          };
          pendingUpdateInfo = info.available && info.url && info.expectedSha ? info : null;
          resolve(info);
        } catch {
          resolve({ available: false, current: app.getVersion() });
        }
      });
    });
    req.on('error', () => resolve({ available: false, current: app.getVersion() }));
  }));

  ipcMain.handle('app:installUpdate', async () => {
    if (!pendingUpdateInfo || !pendingUpdateInfo.url || !pendingUpdateInfo.expectedSha) {
      throw new Error('Aucune mise à jour vérifiée disponible (vérifiez d’abord la mise à jour).');
    }
    const { url, assetName, expectedSha, latest } = pendingUpdateInfo;
    const confirm = await dialog.showMessageBox(mainWindow, {
      type: 'question',
      buttons: ['Télécharger et installer', 'Annuler'],
      defaultId: 1,
      cancelId: 1,
      title: `Installer MacVise v${latest}`,
      message: `Voulez-vous télécharger et exécuter l'installeur MacVise v${latest} ?\n\nSHA-256 vérifié : ${expectedSha}`
    });
    if (confirm.response !== 0) return false;

    const safeName = path.basename(assetName || 'MacVise-Update-Setup.exe');
    const dest = path.join(os.tmpdir(), safeName);
    const actualSha = await downloadWithRedirect(url, dest, (pct) => {
      emitToRenderer('update:progress', { pct });
    });
    if (actualSha !== expectedSha.toLowerCase()) {
      try { fs.unlinkSync(dest); } catch {}
      throw new Error('Échec de vérification SHA-256 : fichier de mise à jour rejeté par sécurité.');
    }
    spawn(dest, [], { detached: true, stdio: 'ignore' }).unref();
    app.quit();
    return true;
  });

  // Système de fichiers local Windows
  ipcMain.handle('local:home', () => os.homedir());
  ipcMain.handle('local:list', (_e, dirPath) => {
    const target = dirPath || os.homedir();
    const entries = fs.readdirSync(target, { withFileTypes: true });
    const items = [];
    for (const ent of entries) {
      const fullPath = path.join(target, ent.name);
      let size = 0; let mtime = 0;
      try { const st = fs.statSync(fullPath); size = st.size; mtime = st.mtimeMs; } catch {}
      items.push({ name: ent.name, path: fullPath, isDir: ent.isDirectory(), size, mtime });
    }
    items.sort((a, b) => (a.isDir !== b.isDir ? (a.isDir ? -1 : 1) : a.name.localeCompare(b.name, undefined, { sensitivity: 'base' })));
    return { currentPath: path.resolve(target), parentPath: path.dirname(path.resolve(target)), items };
  });

  ipcMain.handle('local:mkdir', (_e, dirPath) => { fs.mkdirSync(dirPath, { recursive: true }); return true; });
  ipcMain.handle('local:compress', (_e, { dir, names, archiveName }) => {
    let clean = String(archiveName || 'archive.zip').trim().replace(/[\\/:"*?<>|]/g, '');
    if (!clean.toLowerCase().endsWith('.zip')) clean += '.zip';
    const safeItems = (Array.isArray(names) ? names : []).map(n => `./${path.basename(String(n))}`);
    if (!safeItems.length) throw new Error('Aucun élément à compresser.');
    execFileSync('tar', ['-a', '-cf', `./${clean}`, '--', ...safeItems], { cwd: dir, stdio: 'pipe', windowsHide: true });
    return true;
  });
  ipcMain.handle('local:extract', (_e, { dir, fileName }) => {
    const safeFile = `./${path.basename(String(fileName || ''))}`;
    execFileSync('tar', ['-xf', safeFile], { cwd: dir, stdio: 'pipe', windowsHide: true });
    return true;
  });

  // SSH / SFTP / Terminal / Tunnels / Sync / Chat
  ipcMain.handle('ssh:connect', (_e, profile) => ssh.connect(profile));
  ipcMain.handle('ssh:disconnect', () => ssh.disconnect());
  ipcMain.handle('sftp:list', (_e, remotePath) => ssh.listRemote(remotePath));
  ipcMain.handle('sftp:upload', (_e, { localPath, remoteDir }) => ssh.uploadPathRecursive(localPath, remoteDir));
  ipcMain.handle('sftp:download', (_e, { remotePath, isDir, localDir }) => ssh.downloadPathRecursive(remotePath, isDir, localDir));
  ipcMain.handle('sftp:mkdir', (_e, remotePath) => ssh.mkdirRemote(remotePath));
  ipcMain.handle('sftp:rename', (_e, { oldPath, newPath }) => ssh.renameRemote(oldPath, newPath));
  ipcMain.handle('sftp:delete', (_e, { remotePath, isDir }) => ssh.deleteRemote(remotePath, isDir));
  ipcMain.handle('sftp:preview', (_e, remotePath) => ssh.readRemotePreview(remotePath));
  ipcMain.handle('sftp:edit', (_e, remotePath) => ssh.editRemoteFile(remotePath));
  ipcMain.handle('sftp:readText', (_e, remotePath) => ssh.readRemoteTextFile(remotePath));
  ipcMain.handle('sftp:writeText', (_e, { remotePath, content }) => ssh.writeRemoteTextFile(remotePath, content));
  ipcMain.handle('sftp:compress', (_e, { remoteDir, items, archiveName }) => ssh.compressRemote(remoteDir, items, archiveName));
  ipcMain.handle('sftp:extract', (_e, { remoteDir, item }) => ssh.extractRemote(remoteDir, item));
  ipcMain.handle('ssh:telemetry', () => ssh.fetchServerTelemetry());
  ipcMain.handle('sftp:sync', (_e, opts) => ssh.syncFolders(opts));
  ipcMain.handle('ssh:execQuick', (_e, { cwd, command }) => {
    const safeCwd = String(cwd || '/').replace(/'/g, "'\\''");
    return ssh.execCommand(`cd '${safeCwd}' && ${command}`);
  });

  ipcMain.handle('term:open', (_e, { cols, rows }) => ssh.openShell(cols, rows));
  ipcMain.on('term:write', (_e, data) => ssh.writeShell(data));
  ipcMain.on('term:resize', (_e, { cols, rows }) => ssh.resizeShell(cols, rows));

  ipcMain.handle('tunnel:start', (_e, cfg) => ssh.startTunnel(cfg));
  ipcMain.handle('tunnel:stop', (_e, id) => ssh.stopTunnel(id));
  ipcMain.handle('tunnel:list', () => ssh.listTunnels());

  ipcMain.handle('chat:send', (_e, payload) => ssh.sendChatMessage(payload));
  ipcMain.handle('chat:createRoom', (_e, payload) => ssh.createChatRoom(payload));
  ipcMain.handle('chat:setEnabled', (_e, enabled) => {
    store.saveSettings({ chatEnabled: Boolean(enabled) });
    if (enabled) ssh.startChatIfConnected();
    else ssh.stopChatPolling();
    return Boolean(enabled);
  });
  ipcMain.handle('knownHosts:list', () => store.listKnownHosts());
  ipcMain.handle('knownHosts:delete', (_e, hostKey) => store.deleteKnownHost(hostKey));
}

app.whenReady().then(() => {
  store = new MacViseStore();
  ssh = new SSHManager(store, emitToRenderer, { confirmHostKeySync, confirmDialogAsync });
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
