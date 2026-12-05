'use strict';

const fs = require('fs');
const path = require('path');
const net = require('net');
const os = require('os');
const crypto = require('crypto');
const { Client } = require('ssh2');
const { validateProfile, isSafeFileName, slugifyRoomName } = require('./security');

const CHAT_MSGS_DIR = '/tmp/.macvise_chat_msgs';
const CHAT_ROOMS_DIR = '/tmp/.macvise_chat_rooms';
const CHAT_PRESENCE_DIR = '/tmp/.macvise_presence';

const DEFAULT_ROOMS = [
  { id: 'general', name: 'Général', icon: 'chat', createdBy: 'système', isDefault: true },
  { id: 'dev', name: 'Développeurs', icon: 'code', createdBy: 'système', isDefault: true }
];

class SSHManager {
  constructor(store, emitToRenderer) {
    this.store = store;
    this.emit = emitToRenderer;
    this.conn = null;
    this.sftp = null;
    this.shell = null;
    this.activeProfile = null;
    this.tunnels = new Map();
    this.chatTimer = null;
    this.knownMsgIds = new Set();
    this.hasInitialChatLoad = false;
  }

  isConnected() {
    return Boolean(this.conn && this.sftp);
  }

  async connect(profileInput) {
    await this.disconnect();

    const errMsg = validateProfile(profileInput);
    if (errMsg) throw new Error(errMsg);

    let secret = profileInput.password || '';
    if (!secret && profileInput.id) {
      secret = this.store.getProfileSecret(profileInput.id);
    }

    const hostKeyId = `${profileInput.host}:${profileInput.port}`;
    const conn = new Client();

    const connectConfig = {
      host: profileInput.host.trim(),
      port: Number(profileInput.port) || 22,
      username: profileInput.username.trim(),
      readyTimeout: 20000,
      keepaliveInterval: 15000,
      hostHash: 'sha256',
      hostVerifier: (hashHex) => {
        const saved = this.store.getKnownHost(hostKeyId);
        if (!saved) {
          this.store.saveKnownHost(hostKeyId, hashHex);
          return true;
        }
        if (saved.fingerprint === hashHex) return true;
        this.emit('ssh:error', `ALERTE SÉCURITÉ : La clé d'hôte de ${hostKeyId} a changé ! Connexion bloquée.`);
        return false;
      }
    };

    if (profileInput.authMethod === 'key' && profileInput.keyPath) {
      const resolvedKey = profileInput.keyPath.replace(/^~/, os.homedir());
      connectConfig.privateKey = fs.readFileSync(resolvedKey);
      if (secret) connectConfig.passphrase = secret;
    } else {
      connectConfig.password = secret;
    }

    await new Promise((resolve, reject) => {
      conn.once('ready', () => resolve());
      conn.once('error', (err) => reject(err));
      conn.connect(connectConfig);
    });

    const sftp = await new Promise((resolve, reject) => {
      conn.sftp((err, s) => (err ? reject(err) : resolve(s)));
    });

    this.conn = conn;
    this.sftp = sftp;
    this.activeProfile = {
      id: profileInput.id || '',
      name: profileInput.name || `${profileInput.username}@${profileInput.host}`,
      host: profileInput.host,
      port: Number(profileInput.port) || 22,
      username: profileInput.username
    };

    conn.on('close', () => {
      this._cleanupRuntime();
      this.emit('ssh:disconnected');
    });

    // Récupérer le dossier home distant
    let homePath = '/';
    try {
      const pwdOut = await this.execCommand('pwd');
      if (pwdOut.stdout.trim().startsWith('/')) homePath = pwdOut.stdout.trim();
    } catch {}

    this._startChatPolling();

    return {
      profile: this.activeProfile,
      homePath
    };
  }

  async disconnect() {
    if (this.conn) {
      try {
        const settings = this.store.getSettings();
        await this.execCommand(`rm -f ${CHAT_PRESENCE_DIR}/${settings.clientId}.txt 2>/dev/null || true`);
      } catch {}
    }
    this._cleanupRuntime();
  }

  _cleanupRuntime() {
    if (this.chatTimer) {
      clearInterval(this.chatTimer);
      this.chatTimer = null;
    }
    for (const [, t] of this.tunnels) {
      try { t.server.close(); } catch {}
    }
    this.tunnels.clear();
    if (this.shell) {
      try { this.shell.end(); } catch {}
      this.shell = null;
    }
    if (this.conn) {
      try { this.conn.end(); } catch {}
      this.conn = null;
    }
    this.sftp = null;
    this.activeProfile = null;
    this.knownMsgIds.clear();
    this.hasInitialChatLoad = false;
  }

  execCommand(cmd) {
    return new Promise((resolve, reject) => {
      if (!this.conn) return reject(new Error('Non connecté'));
      this.conn.exec(cmd, (err, stream) => {
        if (err) return reject(err);
        let stdout = '';
        let stderr = '';
        stream.on('data', d => { stdout += d.toString('utf8'); });
        stream.stderr.on('data', d => { stderr += d.toString('utf8'); });
        stream.on('close', code => resolve({ stdout, stderr, code }));
      });
    });
  }

  // MARK: - SFTP

  listRemote(remotePath) {
    return new Promise((resolve, reject) => {
      if (!this.sftp) return reject(new Error('SFTP non connecté'));
      const target = remotePath || '/';
      this.sftp.readdir(target, (err, list) => {
        if (err) return reject(err);
        const items = [];
        for (const entry of list) {
          if (!isSafeFileName(entry.filename)) continue; // CVE-2026-59995 / 59996
          const isDir = entry.attrs.isDirectory();
          items.push({
            name: entry.filename,
            path: target === '/' ? `/${entry.filename}` : `${target.replace(/\/+$/, '')}/${entry.filename}`,
            isDir,
            size: entry.attrs.size || 0,
            mtime: (entry.attrs.mtime || 0) * 1000
          });
        }
        items.sort((a, b) => {
          if (a.isDir !== b.isDir) return a.isDir ? -1 : 1;
          return a.name.localeCompare(b.name, undefined, { sensitivity: 'base' });
        });
        resolve(items);
      });
    });
  }

  uploadFile(localPath, remotePath, transferId) {
    return new Promise((resolve, reject) => {
      if (!this.sftp) return reject(new Error('SFTP non connecté'));
      this.sftp.fastPut(localPath, remotePath, {
        step: (transferred, _chunk, total) => {
          const pct = total > 0 ? Math.min(100, Math.round((transferred / total) * 100)) : 100;
          this.emit('transfer:progress', { id: transferId, name: path.basename(localPath), direction: 'up', pct });
        }
      }, (err) => {
        if (err) return reject(err);
        this.emit('transfer:progress', { id: transferId, name: path.basename(localPath), direction: 'up', pct: 100, done: true });
        resolve(true);
      });
    });
  }

  downloadFile(remotePath, localPath, transferId) {
    return new Promise((resolve, reject) => {
      if (!this.sftp) return reject(new Error('SFTP non connecté'));
      const baseName = path.posix.basename(String(remotePath || ''));
      if (!isSafeFileName(baseName)) {
        return reject(new Error(`Nom de fichier distant refusé par sécurité (anti-Path Traversal) : ${baseName}`));
      }
      const resolvedDest = path.resolve(localPath);
      if (path.basename(resolvedDest) !== baseName) {
        return reject(new Error('Chemin de destination local incohérent avec le nom du fichier distant.'));
      }
      this.sftp.fastGet(remotePath, resolvedDest, {
        step: (transferred, _chunk, total) => {
          const pct = total > 0 ? Math.min(100, Math.round((transferred / total) * 100)) : 100;
          this.emit('transfer:progress', { id: transferId, name: baseName, direction: 'down', pct });
        }
      }, (err) => {
        if (err) return reject(err);
        this.emit('transfer:progress', { id: transferId, name: baseName, direction: 'down', pct: 100, done: true });
        resolve(true);
      });
    });
  }

  mkdirRemote(remotePath) {
    return new Promise((resolve, reject) => {
      if (!this.sftp) return reject(new Error('SFTP non connecté'));
      this.sftp.mkdir(remotePath, (err) => (err ? reject(err) : resolve(true)));
    });
  }

  renameRemote(oldPath, newPath) {
    return new Promise((resolve, reject) => {
      if (!this.sftp) return reject(new Error('SFTP non connecté'));
      this.sftp.rename(oldPath, newPath, (err) => (err ? reject(err) : resolve(true)));
    });
  }

  deleteRemote(remotePath, isDir) {
    return new Promise((resolve, reject) => {
      if (!this.sftp) return reject(new Error('SFTP non connecté'));
      if (isDir) {
        this.sftp.rmdir(remotePath, (err) => (err ? reject(err) : resolve(true)));
      } else {
        this.sftp.unlink(remotePath, (err) => (err ? reject(err) : resolve(true)));
      }
    });
  }

  readRemotePreview(remotePath) {
    return new Promise((resolve, reject) => {
      if (!this.sftp) return reject(new Error('SFTP non connecté'));
      const chunks = [];
      let total = 0;
      const MAX = 128 * 1024;
      const stream = this.sftp.createReadStream(remotePath, { start: 0, end: MAX });
      stream.on('data', (chunk) => {
        total += chunk.length;
        chunks.push(chunk);
      });
      stream.on('error', (err) => reject(err));
      stream.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        resolve({ text, truncated: total >= MAX });
      });
    });
  }

  // MARK: - Terminal PTY

  openShell(cols = 100, rows = 30) {
    return new Promise((resolve, reject) => {
      if (!this.conn) return reject(new Error('Non connecté'));
      if (this.shell) {
        try { this.shell.setWindow(rows, cols, 0, 0); } catch {}
        return resolve(true);
      }
      this.conn.shell({ term: 'xterm-256color', cols, rows }, (err, stream) => {
        if (err) return reject(err);
        this.shell = stream;
        stream.on('data', data => this.emit('term:data', data.toString('utf8')));
        stream.on('close', () => {
          this.shell = null;
          this.emit('term:data', '\r\n\x1b[33m[Session terminal fermée]\x1b[0m\r\n');
        });
        resolve(true);
      });
    });
  }

  writeShell(data) {
    if (this.shell) this.shell.write(data);
  }

  resizeShell(cols, rows) {
    if (this.shell) {
      try { this.shell.setWindow(rows, cols, 0, 0); } catch {}
    }
  }

  // MARK: - Tunnels locaux (-L)

  startTunnel({ id, name, localPort, remoteHost, remotePort }) {
    return new Promise((resolve, reject) => {
      if (!this.conn) return reject(new Error('Non connecté'));
      const tid = id || crypto.randomUUID();
      const server = net.createServer((socket) => {
        if (!this.conn) { socket.destroy(); return; }
        this.conn.forwardOut('127.0.0.1', Number(localPort), remoteHost, Number(remotePort), (err, stream) => {
          if (err) { socket.destroy(); return; }
          socket.pipe(stream).pipe(socket);
        });
      });
      server.once('error', (err) => reject(err));
      server.listen(Number(localPort), '127.0.0.1', () => {
        this.tunnels.set(tid, { id: tid, name, localPort: Number(localPort), remoteHost, remotePort: Number(remotePort), server });
        resolve(this.listTunnels());
      });
    });
  }

  stopTunnel(id) {
    const t = this.tunnels.get(id);
    if (t) {
      try { t.server.close(); } catch {}
      this.tunnels.delete(id);
    }
    return this.listTunnels();
  }

  listTunnels() {
    return Array.from(this.tunnels.values()).map(({ id, name, localPort, remoteHost, remotePort }) => ({
      id, name, localPort, remoteHost, remotePort, active: true
    }));
  }

  // MARK: - Chat Serveur (100 % protocole compatible avec MacVise macOS)

  _startChatPolling() {
    if (this.chatTimer) clearInterval(this.chatTimer);
    this.syncChatOnce().catch(() => {});
    this.chatTimer = setInterval(() => {
      this.syncChatOnce().catch(() => {});
    }, 2500);
  }

  async syncChatOnce() {
    if (!this.conn) return;
    const settings = this.store.getSettings();
    const cid = settings.clientId;
    const nick = (settings.chatNickname || os.userInfo().username || 'Utilisateur').trim();
    const nickB64 = Buffer.from(nick, 'utf8').toString('base64');

    const cmd = [
      `mkdir -p ${CHAT_PRESENCE_DIR} ${CHAT_MSGS_DIR} ${CHAT_ROOMS_DIR} 2>/dev/null;`,
      `chmod 1777 ${CHAT_PRESENCE_DIR} ${CHAT_MSGS_DIR} ${CHAT_ROOMS_DIR} 2>/dev/null || true;`,
      `now=$(date +%s);`,
      `printf '%s|%s|%s\\n' "${cid}" "$now" "${nickB64}" > ${CHAT_PRESENCE_DIR}/${cid}.txt 2>/dev/null;`,
      `chmod 644 ${CHAT_PRESENCE_DIR}/${cid}.txt 2>/dev/null || true;`,
      `echo "===ROOMS===";`,
      `for f in ${CHAT_ROOMS_DIR}/*.room; do [ -f "$f" ] && cat "$f"; done 2>/dev/null;`,
      `echo "===PEERS===";`,
      `for f in ${CHAT_PRESENCE_DIR}/*.txt; do [ -f "$f" ] && cat "$f"; done 2>/dev/null;`,
      `echo "===MSGS===";`,
      `ls -1 ${CHAT_MSGS_DIR}/*.msg 2>/dev/null | sort | tail -n 200 | while read -r mf; do [ -f "$mf" ] && cat "$mf"; done 2>/dev/null || true`
    ].join(' ');

    const { stdout, code } = await this.execCommand(cmd);
    if (code !== 0) return;

    const nowSec = Date.now() / 1000;
    const customRooms = [];
    const peers = [];
    const messages = [];
    let section = 'none';

    for (const raw of stdout.split(/\r?\n/)) {
      const line = raw.trim();
      if (line === '===ROOMS===') { section = 'rooms'; continue; }
      if (line === '===PEERS===') { section = 'peers'; continue; }
      if (line === '===MSGS===') { section = 'msgs'; continue; }
      if (!line) continue;

      if (section === 'rooms') {
        try {
          const r = JSON.parse(Buffer.from(line, 'base64').toString('utf8'));
          if (r && r.id && !DEFAULT_ROOMS.some(d => d.id === r.id)) customRooms.push(r);
        } catch {}
      } else if (section === 'peers') {
        const parts = line.split('|');
        if (parts.length >= 3) {
          const ts = Number(parts[1]);
          if (Math.abs(nowSec - ts) <= 30) {
            let name = parts[2];
            try { name = Buffer.from(parts[2], 'base64').toString('utf8'); } catch {}
            peers.push({ id: parts[0], name, lastSeen: ts });
          }
        }
      } else if (section === 'msgs') {
        try {
          const m = JSON.parse(Buffer.from(line, 'base64').toString('utf8'));
          if (m && m.id) {
            m.room = m.room || 'general';
            messages.push(m);
          }
        } catch {}
      }
    }

    customRooms.sort((a, b) => a.name.localeCompare(b.name));
    peers.sort((a, b) => a.name.localeCompare(b.name));

    let newFromOthers = 0;
    for (const m of messages) {
      if (!this.knownMsgIds.has(m.id)) {
        this.knownMsgIds.add(m.id);
        if (this.hasInitialChatLoad && m.senderId !== cid) newFromOthers++;
      }
    }
    this.hasInitialChatLoad = true;

    this.emit('chat:update', {
      rooms: [...DEFAULT_ROOMS, ...customRooms],
      peers,
      messages,
      newFromOthers
    });
  }

  async sendChatMessage({ text, room, sharedPath }) {
    if (!this.conn) throw new Error('Non connecté');
    const clean = String(text || '').trim();
    if (!clean && !sharedPath) return;

    const settings = this.store.getSettings();
    const msg = {
      id: crypto.randomUUID(),
      senderId: settings.clientId,
      senderName: (settings.chatNickname || os.userInfo().username || 'Utilisateur').trim(),
      text: clean || 'Dossier partagé :',
      timestamp: Date.now() / 1000,
      sharedPath: sharedPath || null,
      room: room || 'general'
    };

    const b64 = Buffer.from(JSON.stringify(msg), 'utf8').toString('base64');
    const stamp = Math.floor(msg.timestamp * 1000);
    const msgFile = `${CHAT_MSGS_DIR}/${stamp}_${settings.clientId}_${msg.id.slice(0, 6)}.msg`;

    const cmd = [
      `mkdir -p ${CHAT_PRESENCE_DIR} ${CHAT_MSGS_DIR} ${CHAT_ROOMS_DIR} 2>/dev/null;`,
      `chmod 1777 ${CHAT_PRESENCE_DIR} ${CHAT_MSGS_DIR} ${CHAT_ROOMS_DIR} 2>/dev/null || true;`,
      `printf '%s\\n' '${b64}' > '${msgFile}' && chmod 644 '${msgFile}' 2>/dev/null || true`
    ].join(' ');

    await this.execCommand(cmd);
    this.knownMsgIds.add(msg.id);
    await this.syncChatOnce();
  }

  async createChatRoom({ name, icon }) {
    if (!this.conn) throw new Error('Non connecté');
    const slug = slugifyRoomName(name);
    if (!slug) throw new Error('Nom de groupe invalide.');

    const settings = this.store.getSettings();
    const room = {
      id: slug,
      name: String(name).trim().slice(0, 28),
      icon: icon || 'number',
      createdBy: settings.chatNickname || 'Utilisateur',
      isDefault: false
    };
    const b64 = Buffer.from(JSON.stringify(room), 'utf8').toString('base64');
    const roomFile = `${CHAT_ROOMS_DIR}/${slug}.room`;

    const cmd = [
      `mkdir -p ${CHAT_ROOMS_DIR} 2>/dev/null;`,
      `chmod 1777 ${CHAT_ROOMS_DIR} 2>/dev/null || true;`,
      `printf '%s\\n' '${b64}' > '${roomFile}' && chmod 644 '${roomFile}' 2>/dev/null || true`
    ].join(' ');

    await this.execCommand(cmd);
    await this.syncChatOnce();
    return slug;
  }
}

module.exports = { SSHManager };
