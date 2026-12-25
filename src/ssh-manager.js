'use strict';

const fs = require('fs');
const path = require('path');
const net = require('net');
const os = require('os');
const crypto = require('crypto');
const { execFileSync } = require('child_process');
const { shell } = require('electron');
const { Client } = require('ssh2');
const ftp = require('basic-ftp');
const { validateProfile, isSafeFileName, slugifyRoomName } = require('./security');

const CHAT_MSGS_DIR = '/tmp/.macvise_chat_msgs';
const CHAT_ROOMS_DIR = '/tmp/.macvise_chat_rooms';
const CHAT_PRESENCE_DIR = '/tmp/.macvise_presence';

const DEFAULT_ROOMS = [
  { id: 'general', name: 'Général', icon: 'chat', createdBy: 'système', isDefault: true },
  { id: 'dev', name: 'Développeurs', icon: 'code', createdBy: 'système', isDefault: true }
];

const BLOCKED_EDIT_EXTS = new Set([
  '.exe', '.bat', '.cmd', '.com', '.msi', '.ps1', '.vbs', '.vbe', '.js', '.jse',
  '.wsf', '.wsh', '.scr', '.pif', '.sh', '.bash', '.zsh', '.command', '.app',
  '.run', '.bin', '.dll', '.so', '.dylib', '.jar', '.hta', '.cpl', '.lnk'
]);

class SSHManager {
  constructor(store, emitToRenderer, dialogs = {}) {
    this.store = store;
    this.emit = emitToRenderer;
    this.confirmHostKeySync = dialogs.confirmHostKeySync || null;
    this.confirmDialogAsync = dialogs.confirmDialogAsync || null;
    this.conn = null;
    this.jumpConn = null;
    this.sftp = null;
    this.ftpClient = null;
    this.protocol = 'sftp';
    this.shell = null;
    this.activeProfile = null;
    this.tunnels = new Map();
    this.remoteForwardHandlers = new Map();
    this.editWatchers = new Map();
    this.editTempDirs = new Set();
    this.chatTimer = null;
    this.knownMsgIds = new Set();
    this.hasInitialChatLoad = false;
  }

  isConnected() {
    return Boolean((this.conn && this.sftp) || this.ftpClient);
  }

  isFTP() {
    return this.protocol === 'ftp' || this.protocol === 'ftps';
  }

  log(tag, message) {
    this.emit('log:entry', { tag, message, time: new Date().toLocaleTimeString('fr-FR', { hour12: false }) });
  }

  _buildConnectConfig(host, port, username, authMethod, keyPath, secret, otpCode) {
    const hostKeyId = `${host}:${port}`;
    const cfg = {
      host: host.trim(),
      port: Number(port) || 22,
      username: username.trim(),
      readyTimeout: 20000,
      keepaliveInterval: 15000,
      tryKeyboard: true,
      hostHash: 'sha256',
      hostVerifier: (hashHex) => {
        const saved = this.store.getKnownHost(hostKeyId);
        if (!saved) {
          if (this.confirmHostKeySync) {
            const ok = this.confirmHostKeySync(
              'Vérifier l’identité du serveur SSH',
              `Première connexion à ${hostKeyId}.\n\nEmpreinte SHA-256 du serveur :\n${hashHex}\n\nAcceptez-vous de mémoriser cette clé d'hôte ?`
            );
            if (!ok) {
              this.emit('ssh:error', `Connexion à ${hostKeyId} annulée (clé d'hôte non approuvée).`);
              return false;
            }
          }
          this.store.saveKnownHost(hostKeyId, hashHex);
          return true;
        }
        if (saved.fingerprint === hashHex) return true;
        this.emit('ssh:error', `ALERTE SÉCURITÉ : La clé d'hôte de ${hostKeyId} a changé ! Connexion bloquée.`);
        return false;
      }
    };
    if (authMethod === 'key' && keyPath) {
      const resolvedKey = keyPath.replace(/^~/, os.homedir());
      cfg.privateKey = fs.readFileSync(resolvedKey);
      if (secret) cfg.passphrase = secret;
    } else {
      cfg.password = secret;
    }
    cfg._otpCode = otpCode || '';
    cfg._password = secret || '';
    return cfg;
  }

  _connectSingle(conn, cfg) {
    return new Promise((resolve, reject) => {
      conn.on('keyboard-interactive', (_name, _instr, _lang, prompts, finish) => {
        const answers = prompts.map(p => {
          const t = (p.prompt || '').toLowerCase();
          if (t.includes('otp') || t.includes('code') || t.includes('token') || t.includes('verification')) {
            return cfg._otpCode || cfg._password;
          }
          return cfg._password;
        });
        finish(answers);
      });
      conn.once('ready', () => resolve());
      conn.once('error', (err) => reject(err));
      conn.connect(cfg);
    });
  }

  async connect(profileInput) {
    await this.disconnect();

    const errMsg = validateProfile(profileInput);
    if (errMsg) throw new Error(errMsg);

    let secret = profileInput.password || '';
    if (!secret && profileInput.id) {
      secret = this.store.getProfileSecret(profileInput.id);
    }

    const proto = ['sftp', 'ftps', 'ftp'].includes(profileInput.protocol) ? profileInput.protocol : 'sftp';
    this.protocol = proto;

    if (proto === 'ftp' || proto === 'ftps') {
      const label = proto === 'ftps' ? 'FTPS (TLS)' : 'FTP';
      const host = profileInput.host.trim();
      const port = Number(profileInput.port) || 21;
      const ftpsKey = `ftps:${host}:${port}`;
      this.log(label, `Connexion à ${profileInput.username}@${host}:${port}…`);
      let client = new ftp.Client(20000);
      if (proto === 'ftps') {
        try {
          await client.access({
            host,
            port,
            user: profileInput.username.trim(),
            password: secret,
            secure: true,
            secureOptions: { rejectUnauthorized: true, servername: host }
          });
        } catch (tlsErr) {
          try { client.close(); } catch {}
          const msg = String(tlsErr && tlsErr.message ? tlsErr.message : tlsErr);
          const isCertErr = /cert|self.?signed|unable to verify|hostname|altnames|expired|depth zero/i.test(msg)
            || ['DEPTH_ZERO_SELF_SIGNED_CERT', 'SELF_SIGNED_CERT_IN_CHAIN', 'UNABLE_TO_VERIFY_LEAF_SIGNATURE', 'ERR_TLS_CERT_ALTNAME_INVALID', 'CERT_HAS_EXPIRED'].includes(tlsErr && tlsErr.code);
          if (!isCertErr) throw tlsErr;

          // Récupérer l'empreinte SHA-256 du certificat FTPS pour vérification/épinglage
          let peerFp = '';
          const probe = new ftp.Client(15000);
          try {
            await probe.access({
              host,
              port,
              user: 'anonymous',
              password: '',
              secure: true,
              secureOptions: {
                rejectUnauthorized: false,
                checkServerIdentity: (_h, cert) => {
                  if (cert && cert.fingerprint256) peerFp = String(cert.fingerprint256).toUpperCase();
                  return undefined;
                }
              }
            });
          } catch {}
          try {
            if (!peerFp && probe.ftp && probe.ftp.socket && typeof probe.ftp.socket.getPeerCertificate === 'function') {
              const cert = probe.ftp.socket.getPeerCertificate();
              if (cert && cert.fingerprint256) peerFp = String(cert.fingerprint256).toUpperCase();
            }
          } catch {}
          try { probe.close(); } catch {}

          if (!peerFp) {
            throw new Error(`Certificat FTPS invalide et impossible de lire son empreinte : ${msg}`);
          }

          const savedCert = this.store.getKnownHost(ftpsKey);
          if (savedCert && savedCert.fingerprint !== peerFp) {
            throw new Error(`ALERTE SÉCURITÉ FTPS : Le certificat de ${host}:${port} a changé !\nAttendu : ${savedCert.fingerprint}\nReçu : ${peerFp}`);
          }
          if (!savedCert) {
            if (!this.confirmDialogAsync) {
              throw new Error(`Certificat FTPS non fiable (${msg}).`);
            }
            const approved = await this.confirmDialogAsync(
              'Certificat FTPS non reconnu',
              `Le certificat TLS de ${host}:${port} n'est pas validé par une autorité (${msg}).\n\nEmpreinte SHA-256 :\n${peerFp}\n\nVoulez-vous faire confiance à ce certificat et mémoriser son empreinte ?`
            );
            if (!approved) {
              throw new Error('Connexion FTPS refusée : certificat non approuvé.');
            }
            this.store.saveKnownHost(ftpsKey, peerFp);
          }

          client = new ftp.Client(20000);
          await client.access({
            host,
            port,
            user: profileInput.username.trim(),
            password: secret,
            secure: true,
            secureOptions: {
              rejectUnauthorized: false,
              checkServerIdentity: (_h, cert) => {
                const fp = cert && cert.fingerprint256 ? String(cert.fingerprint256).toUpperCase() : '';
                if (!fp || fp !== peerFp) {
                  return new Error(`Empreinte certificat FTPS différente (attendu ${peerFp}, reçu ${fp || 'aucune'})`);
                }
                return undefined;
              }
            }
          });
        }
      } else {
        await client.access({
          host,
          port,
          user: profileInput.username.trim(),
          password: secret,
          secure: false
        });
      }
      this.ftpClient = client;
      this.activeProfile = {
        id: profileInput.id || '',
        name: profileInput.name || `${profileInput.username}@${host}`,
        host,
        port,
        username: profileInput.username,
        protocol: proto
      };
      let homePath = '/';
      try { homePath = await client.pwd() || '/'; } catch {}
      this.log(label, `Connecté ! Dossier initial : ${homePath}`);
      return { profile: this.activeProfile, homePath };
    }

    this.log('SSH', `Connexion à ${profileInput.username}@${profileInput.host}:${profileInput.port || 22}…`);

    const cfg = this._buildConnectConfig(
      profileInput.host,
      profileInput.port,
      profileInput.username,
      profileInput.authMethod,
      profileInput.keyPath,
      secret,
      profileInput.otpCode
    );

    // Support Jump Host / Bastion (-J) ex: "user@bastion.fr:22"
    const jumpSpec = (profileInput.jumpHost || '').trim();
    if (jumpSpec) {
      let jUser = profileInput.username;
      let jHostPort = jumpSpec;
      if (jumpSpec.includes('@')) {
        const parts = jumpSpec.split('@');
        jUser = parts[0];
        jHostPort = parts[1];
      }
      const [jHost, jPortStr] = jHostPort.split(':');
      const jPort = Number(jPortStr) || 22;

      const jConn = new Client();
      // Ne jamais transmettre automatiquement le mot de passe du serveur final au bastion (M3)
      const jumpAuthMethod = profileInput.jumpKeyPath ? 'key' : (profileInput.authMethod === 'key' ? 'key' : 'password');
      const jumpKeyPath = profileInput.jumpKeyPath || (jumpAuthMethod === 'key' ? profileInput.keyPath : '');
      const jumpSecret = profileInput.jumpPassword || '';
      if (jumpAuthMethod === 'password' && !jumpSecret) {
        throw new Error('Serveur rebond (Jump Host) : utilisez une clé SSH ou renseignez un mot de passe dédié au bastion.');
      }
      const jCfg = this._buildConnectConfig(jHost, jPort, jUser, jumpAuthMethod, jumpKeyPath, jumpSecret, '');
      await this._connectSingle(jConn, jCfg);
      this.jumpConn = jConn;

      const sock = await new Promise((resolve, reject) => {
        jConn.forwardOut('127.0.0.1', 0, cfg.host, cfg.port, (err, stream) => (err ? reject(err) : resolve(stream)));
      });
      cfg.sock = sock;
    }

    const conn = new Client();
    await this._connectSingle(conn, cfg);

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

    conn.on('tcp connection', (info, accept, reject) => {
      const handler = this.remoteForwardHandlers.get(info.destPort);
      if (!handler) return reject();
      const stream = accept();
      const localSock = net.connect(handler.localPort, handler.localHost || '127.0.0.1');
      localSock.on('error', () => { try { stream.close(); } catch {} });
      stream.pipe(localSock).pipe(stream);
    });

    conn.on('close', () => {
      this._cleanupRuntime();
      this.emit('ssh:disconnected');
    });

    let homePath = '/';
    try {
      const pwdOut = await this.execCommand('pwd');
      if (pwdOut.stdout.trim().startsWith('/')) homePath = pwdOut.stdout.trim();
    } catch {}

    if (this.store.getSettings().chatEnabled) {
      this._startChatPolling();
    }
    this.log('SSH', `Connecté ! Dossier initial : ${homePath}`);

    return { profile: this.activeProfile, homePath };
  }

  async disconnect() {
    this.log('SSH', 'Déconnecté.');
    if (this.conn) {
      try {
        const settings = this.store.getSettings();
        await this.execCommand(`rm -f ${CHAT_PRESENCE_DIR}/${settings.clientId}.txt 2>/dev/null || true`);
      } catch {}
    }
    this._cleanupRuntime();
  }

  _cleanupRuntime() {
    if (this.chatTimer) { clearInterval(this.chatTimer); this.chatTimer = null; }
    for (const [, w] of this.editWatchers) { try { w.close(); } catch {} }
    this.editWatchers.clear();
    for (const d of this.editTempDirs) { try { fs.rmSync(d, { recursive: true, force: true }); } catch {} }
    this.editTempDirs.clear();
    for (const [, t] of this.tunnels) {
      if (t.server) { try { t.server.close(); } catch {} }
      if (t.type === 'remote' && this.conn) { try { this.conn.unforwardIn('0.0.0.0', t.remotePort); } catch {} }
    }
    this.tunnels.clear();
    this.remoteForwardHandlers.clear();
    if (this.ftpClient) { try { this.ftpClient.close(); } catch {} this.ftpClient = null; }
    if (this.shell) { try { this.shell.end(); } catch {} this.shell = null; }
    if (this.conn) { try { this.conn.end(); } catch {} this.conn = null; }
    if (this.jumpConn) { try { this.jumpConn.end(); } catch {} this.jumpConn = null; }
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

  // MARK: - SFTP (fichiers + dossiers récursifs + reprise + parallèle)

  listRemote(remotePath) {
    if (this.ftpClient) {
      return (async () => {
        const target = remotePath || '/';
        const list = await this.ftpClient.list(target);
        const items = [];
        for (const entry of list) {
          if (!isSafeFileName(entry.name)) continue;
          const isDir = entry.isDirectory;
          items.push({
            name: entry.name,
            path: target === '/' ? `/${entry.name}` : `${target.replace(/\/+$/, '')}/${entry.name}`,
            isDir,
            size: entry.size || 0,
            mtime: entry.modifiedAt ? entry.modifiedAt.getTime() : 0
          });
        }
        items.sort((a, b) => (a.isDir !== b.isDir ? (a.isDir ? -1 : 1) : a.name.localeCompare(b.name, undefined, { sensitivity: 'base' })));
        return items;
      })();
    }
    return new Promise((resolve, reject) => {
      if (!this.sftp) return reject(new Error('SFTP non connecté'));
      const target = remotePath || '/';
      this.sftp.readdir(target, (err, list) => {
        if (err) return reject(err);
        const items = [];
        for (const entry of list) {
          if (!isSafeFileName(entry.filename)) continue;
          const isDir = entry.attrs.isDirectory();
          items.push({
            name: entry.filename,
            path: target === '/' ? `/${entry.filename}` : `${target.replace(/\/+$/, '')}/${entry.filename}`,
            isDir,
            size: entry.attrs.size || 0,
            mtime: (entry.attrs.mtime || 0) * 1000
          });
        }
        items.sort((a, b) => (a.isDir !== b.isDir ? (a.isDir ? -1 : 1) : a.name.localeCompare(b.name, undefined, { sensitivity: 'base' })));
        resolve(items);
      });
    });
  }

  _statRemote(remotePath) {
    return new Promise((resolve) => {
      if (!this.sftp) return resolve(null);
      this.sftp.stat(remotePath, (err, st) => resolve(err ? null : st));
    });
  }

  async _ensureRemoteDir(remoteDir) {
    const parts = remoteDir.split('/').filter(Boolean);
    let cur = '';
    for (const part of parts) {
      cur += '/' + part;
      const st = await this._statRemote(cur);
      if (!st) {
        await new Promise((res) => this.sftp.mkdir(cur, () => res()));
      }
    }
  }

  async uploadFile(localPath, remotePath, transferId) {
    if (this.ftpClient) {
      await this.ftpClient.ensureDir(path.posix.dirname(remotePath));
      await this.ftpClient.uploadFrom(localPath, remotePath);
      this.emit('transfer:progress', { id: transferId, name: path.basename(localPath), direction: 'up', pct: 100, done: true });
      return true;
    }
    if (!this.sftp) throw new Error('SFTP non connecté');
    const settings = this.store.getSettings();
    const policy = settings.conflictPolicy || 'overwrite';
    const localStat = fs.statSync(localPath);
    const remoteStat = await this._statRemote(remotePath);

    if (remoteStat && policy === 'skip') {
      this.emit('transfer:progress', { id: transferId, name: path.basename(localPath), direction: 'up', pct: 100, done: true });
      return true;
    }

    if (remoteStat && policy === 'resume' && remoteStat.size > 0 && remoteStat.size < localStat.size) {
      await new Promise((resolve, reject) => {
        const rs = fs.createReadStream(localPath, { start: remoteStat.size });
        const ws = this.sftp.createWriteStream(remotePath, { flags: 'a' });
        let sent = remoteStat.size;
        rs.on('data', (chunk) => {
          sent += chunk.length;
          const pct = Math.min(100, Math.round((sent / localStat.size) * 100));
          this.emit('transfer:progress', { id: transferId, name: path.basename(localPath), direction: 'up', pct });
        });
        ws.on('error', reject);
        rs.on('error', reject);
        ws.on('close', () => resolve());
        rs.pipe(ws);
      });
      this.emit('transfer:progress', { id: transferId, name: path.basename(localPath), direction: 'up', pct: 100, done: true });
      return true;
    }

    return new Promise((resolve, reject) => {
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

  async downloadFile(remotePath, localPath, transferId) {
    if (this.ftpClient) {
      const baseName = path.posix.basename(String(remotePath || ''));
      if (!isSafeFileName(baseName)) throw new Error(`Nom refusé par sécurité : ${baseName}`);
      const resolvedDest = path.resolve(localPath);
      if (path.basename(resolvedDest) !== baseName) throw new Error('Chemin local incohérent.');
      await this.ftpClient.downloadTo(resolvedDest, remotePath);
      this.emit('transfer:progress', { id: transferId, name: baseName, direction: 'down', pct: 100, done: true });
      return true;
    }
    if (!this.sftp) throw new Error('SFTP non connecté');
    const baseName = path.posix.basename(String(remotePath || ''));
    if (!isSafeFileName(baseName)) {
      throw new Error(`Nom de fichier distant refusé par sécurité (anti-Path Traversal) : ${baseName}`);
    }
    const resolvedDest = path.resolve(localPath);
    if (path.basename(resolvedDest) !== baseName) {
      throw new Error('Chemin de destination local incohérent avec le nom du fichier distant.');
    }

    const settings = this.store.getSettings();
    const policy = settings.conflictPolicy || 'overwrite';
    const localExists = fs.existsSync(resolvedDest);
    if (localExists && policy === 'skip') {
      this.emit('transfer:progress', { id: transferId, name: baseName, direction: 'down', pct: 100, done: true });
      return true;
    }

    const remoteStat = await this._statRemote(remotePath);
    if (localExists && policy === 'resume' && remoteStat) {
      const localSize = fs.statSync(resolvedDest).size;
      if (localSize > 0 && localSize < remoteStat.size) {
        await new Promise((resolve, reject) => {
          const rs = this.sftp.createReadStream(remotePath, { start: localSize });
          const ws = fs.createWriteStream(resolvedDest, { flags: 'a' });
          let got = localSize;
          rs.on('data', (chunk) => {
            got += chunk.length;
            const pct = Math.min(100, Math.round((got / remoteStat.size) * 100));
            this.emit('transfer:progress', { id: transferId, name: baseName, direction: 'down', pct });
          });
          rs.on('error', reject);
          ws.on('error', reject);
          ws.on('finish', () => resolve());
          rs.pipe(ws);
        });
        this.emit('transfer:progress', { id: transferId, name: baseName, direction: 'down', pct: 100, done: true });
        return true;
      }
    }

    return new Promise((resolve, reject) => {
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

  async _runPool(tasks, concurrency) {
    const limit = Math.max(1, Math.min(4, Number(concurrency) || 2));
    let idx = 0;
    const workers = Array.from({ length: Math.min(limit, tasks.length) }, async () => {
      while (idx < tasks.length) {
        const cur = idx++;
        await tasks[cur]();
      }
    });
    await Promise.all(workers);
  }

  async uploadPathRecursive(localPath, remoteDir) {
    const st = fs.lstatSync(localPath);
    if (st.isSymbolicLink()) return { count: 0 };
    const name = path.basename(localPath);
    const targetRemote = (remoteDir === '/' ? '' : remoteDir.replace(/\/+$/, '')) + '/' + name;

    if (!st.isDirectory()) {
      return this.uploadFile(localPath, targetRemote, crypto.randomUUID());
    }

    const jobs = [];
    const walk = async (loc, rem) => {
      if (this.ftpClient) await this.ftpClient.ensureDir(rem);
      else await this._ensureRemoteDir(rem);
      for (const ent of fs.readdirSync(loc, { withFileTypes: true })) {
        if (ent.isSymbolicLink()) continue;
        const lp = path.join(loc, ent.name);
        const rp = `${rem}/${ent.name}`;
        if (ent.isDirectory()) await walk(lp, rp);
        else if (ent.isFile()) jobs.push(() => this.uploadFile(lp, rp, crypto.randomUUID()));
      }
    };
    await walk(localPath, targetRemote);
    const conc = this.ftpClient ? 1 : (this.store.getSettings().concurrency || 2);
    await this._runPool(jobs, conc);
    return { count: jobs.length };
  }

  async downloadPathRecursive(remotePath, isDir, localDir) {
    const baseName = path.posix.basename(remotePath);
    if (!isSafeFileName(baseName)) throw new Error(`Nom refusé par sécurité : ${baseName}`);
    const targetLocal = path.join(localDir, baseName);

    if (!isDir) {
      return this.downloadFile(remotePath, targetLocal, crypto.randomUUID());
    }

    const jobs = [];
    const walk = async (rem, loc) => {
      fs.mkdirSync(loc, { recursive: true });
      const entries = await this.listRemote(rem);
      for (const ent of entries) {
        if (!isSafeFileName(ent.name)) continue;
        const lp = path.join(loc, ent.name);
        if (ent.isDir) await walk(ent.path, lp);
        else jobs.push(() => this.downloadFile(ent.path, lp, crypto.randomUUID()));
      }
    };
    await walk(remotePath, targetLocal);
    const conc = this.ftpClient ? 1 : (this.store.getSettings().concurrency || 2);
    await this._runPool(jobs, conc);
    return { count: jobs.length };
  }

  // MARK: - Édition de fichier distant avec auto-upload à la sauvegarde

  async editRemoteFile(remotePath) {
    if (!this.sftp && !this.ftpClient) throw new Error('Non connecté');
    const baseName = path.posix.basename(remotePath);
    if (!isSafeFileName(baseName)) throw new Error('Nom de fichier refusé par sécurité.');
    const ext = path.extname(baseName).toLowerCase();
    if (BLOCKED_EDIT_EXTS.has(ext)) {
      throw new Error(`Ouverture externe bloquée par sécurité pour les exécutables/scripts (${ext}). Utilisez l'éditeur de code intégré.`);
    }

    const editDir = fs.mkdtempSync(path.join(os.tmpdir(), 'macvise_edit_'));
    this.editTempDirs.add(editDir);
    const localFile = path.join(editDir, baseName);

    await this.downloadFile(remotePath, localFile, crypto.randomUUID());
    const resolvedLocal = path.resolve(localFile);
    if (resolvedLocal.includes('\0') || !resolvedLocal.startsWith(path.resolve(os.tmpdir()) + path.sep)) {
      throw new Error('Chemin de fichier temporaire invalide.');
    }
    await shell.openPath(resolvedLocal);

    let debounceTimer = null;
    // Surveiller le dossier parent pour supporter les sauvegardes atomiques par renommage (VS Code, Notepad++, Vim)
    const watcher = fs.watch(editDir, (_eventType, filename) => {
      if (filename && String(filename) !== baseName) return;
      if (debounceTimer) clearTimeout(debounceTimer);
      debounceTimer = setTimeout(async () => {
        if (!this.isConnected() || !fs.existsSync(localFile)) return;
        try {
          await this.uploadFile(localFile, remotePath, crypto.randomUUID());
          this.emit('edit:saved', { name: baseName, remotePath });
        } catch (err) {
          this.emit('ssh:error', `Échec auto-upload ${baseName} : ${err.message}`);
        }
      }, 450);
    });
    this.editWatchers.set(localFile, watcher);
    return { localFile, remotePath };
  }

  // MARK: - Synchronisation Miroir de dossiers (Dry-Run + Sync)

  async syncFolders({ localDir, remoteDir, direction = 'upload', deleteExtra = false, dryRun = true }) {
    if (!this.isConnected()) throw new Error('Non connecté');
    const cleanLocal = String(localDir || '').trim();
    const cleanRemote = String(remoteDir || '').trim();
    if (!cleanLocal || !cleanRemote) {
      throw new Error('Chemin local et chemin distant obligatoires pour la synchronisation.');
    }

    // C2 : vérifier que la source existe et est lisible — ne JAMAIS traiter une source introuvable comme vide
    if (direction === 'upload') {
      if (!fs.existsSync(cleanLocal) || !fs.lstatSync(cleanLocal).isDirectory()) {
        throw new Error(`Dossier source local introuvable ou invalide : ${cleanLocal}`);
      }
    } else {
      await this.listRemote(cleanRemote);
    }

    const localMap = new Map();
    const walkLocal = (dir, relBase) => {
      if (!fs.existsSync(dir)) return;
      for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
        if (ent.isSymbolicLink()) continue;
        const rel = relBase ? `${relBase}/${ent.name}` : ent.name;
        const full = path.join(dir, ent.name);
        if (ent.isDirectory()) walkLocal(full, rel);
        else if (ent.isFile()) {
          const st = fs.lstatSync(full);
          localMap.set(rel, { full, size: st.size, mtime: st.mtimeMs });
        }
      }
    };
    walkLocal(cleanLocal, '');

    const remoteMap = new Map();
    const walkRemote = async (dir, relBase, mustExist = false) => {
      let entries = [];
      try {
        entries = await this.listRemote(dir);
      } catch (err) {
        if (mustExist) throw new Error(`Impossible de lire le dossier distant ${dir} : ${err.message || err}`);
        return;
      }
      for (const ent of entries) {
        if (!isSafeFileName(ent.name)) continue;
        const rel = relBase ? `${relBase}/${ent.name}` : ent.name;
        if (ent.isDir) await walkRemote(ent.path, rel, false);
        else remoteMap.set(rel, { full: ent.path, size: ent.size, mtime: ent.mtime });
      }
    };
    await walkRemote(cleanRemote, '', direction === 'download');

    const isDifferent = (src, dst) => {
      if (!dst) return true;
      if (dst.size !== src.size) return true;
      if (src.mtime && dst.mtime && Math.abs(src.mtime - dst.mtime) > 2000) return true;
      return false;
    };

    const actions = [];
    if (direction === 'upload') {
      for (const [rel, loc] of localMap) {
        const rem = remoteMap.get(rel);
        const remFull = `${cleanRemote.replace(/\/+$/, '')}/${rel}`;
        if (isDifferent(loc, rem)) {
          actions.push({ op: rem ? 'update' : 'create', rel, local: loc.full, remote: remFull });
        }
      }
      if (deleteExtra) {
        for (const [rel, rem] of remoteMap) {
          if (!localMap.has(rel)) actions.push({ op: 'delete', rel, remote: rem.full });
        }
      }
    } else {
      for (const [rel, rem] of remoteMap) {
        const loc = localMap.get(rel);
        const locFull = path.join(cleanLocal, ...rel.split('/'));
        if (isDifferent(rem, loc)) {
          actions.push({ op: loc ? 'update' : 'create', rel, local: locFull, remote: rem.full });
        }
      }
      if (deleteExtra) {
        for (const [rel, loc] of localMap) {
          if (!remoteMap.has(rel)) actions.push({ op: 'delete', rel, local: loc.full });
        }
      }
    }

    if (dryRun) return { dryRun: true, actions };

    for (const act of actions) {
      if (act.op === 'delete') {
        if (direction === 'upload') await this.deleteRemote(act.remote, false);
        else if (fs.existsSync(act.local)) fs.unlinkSync(act.local);
      } else if (direction === 'upload') {
        await this._ensureRemoteDir(path.posix.dirname(act.remote));
        await this.uploadFile(act.local, act.remote, crypto.randomUUID());
      } else {
        fs.mkdirSync(path.dirname(act.local), { recursive: true });
        await this.downloadFile(act.remote, act.local, crypto.randomUUID());
      }
    }
    return { dryRun: false, actions, completed: actions.length };
  }

  mkdirRemote(remotePath) {
    if (this.ftpClient) return this.ftpClient.ensureDir(remotePath).then(() => true);
    return new Promise((resolve, reject) => {
      if (!this.sftp) return reject(new Error('SFTP non connecté'));
      this.sftp.mkdir(remotePath, (err) => (err ? reject(err) : resolve(true)));
    });
  }

  renameRemote(oldPath, newPath) {
    if (this.ftpClient) return this.ftpClient.rename(oldPath, newPath).then(() => true);
    return new Promise((resolve, reject) => {
      if (!this.sftp) return reject(new Error('SFTP non connecté'));
      this.sftp.rename(oldPath, newPath, (err) => (err ? reject(err) : resolve(true)));
    });
  }

  async deleteRemoteDirSFTPRecursive(remotePath, depth = 0) {
    if (depth > 20) throw new Error('Profondeur maximale atteinte');
    const entries = await new Promise((resolve, reject) => {
      this.sftp.readdir(remotePath, (err, list) => (err ? reject(err) : resolve(list || [])));
    });
    for (const entry of entries) {
      if (entry.filename === '.' || entry.filename === '..') continue;
      const childPath = remotePath.endsWith('/') ? `${remotePath}${entry.filename}` : `${remotePath}/${entry.filename}`;
      const isSubDir = Boolean(entry.attrs && (entry.attrs.mode & 0o40000));
      if (isSubDir) {
        await this.deleteRemoteDirSFTPRecursive(childPath, depth + 1);
      } else {
        await new Promise((resolve, reject) => {
          this.sftp.unlink(childPath, (err) => (err ? reject(err) : resolve()));
        });
      }
    }
    await new Promise((resolve, reject) => {
      this.sftp.rmdir(remotePath, (err) => (err ? reject(err) : resolve()));
    });
    return true;
  }

  deleteRemote(remotePath, isDir) {
    if (this.ftpClient) {
      return (isDir ? this.ftpClient.removeDir(remotePath) : this.ftpClient.remove(remotePath)).then(() => true);
    }
    return new Promise((resolve, reject) => {
      if (!this.sftp) return reject(new Error('SFTP non connecté'));
      if (isDir) {
        this.execCommand(`rm -rf -- '${String(remotePath).replace(/'/g, "'\\''")}'`)
          .then((res) => {
            if (res && res.code === 0) return resolve(true);
            return this.deleteRemoteDirSFTPRecursive(remotePath).then(resolve, reject);
          })
          .catch(() => this.deleteRemoteDirSFTPRecursive(remotePath).then(resolve, reject));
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
      stream.on('data', (chunk) => { total += chunk.length; chunks.push(chunk); });
      stream.on('error', reject);
      stream.on('end', () => resolve({ text: Buffer.concat(chunks).toString('utf8'), truncated: total >= MAX }));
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

  writeShell(data) { if (this.shell) this.shell.write(data); }
  resizeShell(cols, rows) { if (this.shell) { try { this.shell.setWindow(rows, cols, 0, 0); } catch {} } }

  // MARK: - Tunnels complets (-L Local, -R Remote, -D SOCKS5)

  startTunnel({ id, type = 'local', name, localPort, remoteHost, remotePort }) {
    return new Promise((resolve, reject) => {
      if (!this.conn) return reject(new Error('Non connecté'));
      const tid = id || crypto.randomUUID();
      const lPort = Number(localPort);
      const rPort = Number(remotePort);

      if (type === 'remote') {
        this.conn.forwardIn('127.0.0.1', rPort, (err) => {
          if (err) return reject(err);
          this.remoteForwardHandlers.set(rPort, { localHost: '127.0.0.1', localPort: lPort });
          this.tunnels.set(tid, { id: tid, type: 'remote', name, localPort: lPort, remoteHost: '127.0.0.1', remotePort: rPort, server: null });
          resolve(this.listTunnels());
        });
        return;
      }

      if (type === 'socks5') {
        const server = net.createServer((client) => {
          client.once('data', (greeting) => {
            if (greeting[0] !== 0x05) { client.destroy(); return; }
            client.write(Buffer.from([0x05, 0x00]));
            client.once('data', (req) => {
              if (req.length < 7 || req[0] !== 0x05 || req[1] !== 0x01) { client.destroy(); return; }
              let dstHost = '';
              let portOffset = 0;
              if (req[3] === 0x01) {
                if (req.length < 10) { client.destroy(); return; }
                dstHost = `${req[4]}.${req[5]}.${req[6]}.${req[7]}`;
                portOffset = 8;
              } else if (req[3] === 0x03) {
                const len = req[4];
                if (req.length < 5 + len + 2) { client.destroy(); return; }
                dstHost = req.slice(5, 5 + len).toString('utf8');
                portOffset = 5 + len;
              } else if (req[3] === 0x04) {
                if (req.length < 22) { client.destroy(); return; }
                const parts = [];
                for (let i = 0; i < 16; i += 2) parts.push(req.readUInt16BE(4 + i).toString(16));
                dstHost = parts.join(':');
                portOffset = 20;
              } else { client.destroy(); return; }
              if (portOffset + 2 > req.length) { client.destroy(); return; }
              const dstPort = req.readUInt16BE(portOffset);
              if (!this.conn) { client.destroy(); return; }
              this.conn.forwardOut('127.0.0.1', lPort, dstHost, dstPort, (err, stream) => {
                if (err) { client.end(Buffer.from([0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])); return; }
                client.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
                client.pipe(stream).pipe(client);
              });
            });
          });
          client.on('error', () => {});
        });
        server.once('error', reject);
        server.listen(lPort, '127.0.0.1', () => {
          this.tunnels.set(tid, { id: tid, type: 'socks5', name, localPort: lPort, remoteHost: 'SOCKS5', remotePort: 0, server });
          resolve(this.listTunnels());
        });
        return;
      }

      const server = net.createServer((socket) => {
        if (!this.conn) { socket.destroy(); return; }
        this.conn.forwardOut('127.0.0.1', lPort, remoteHost, rPort, (err, stream) => {
          if (err) { socket.destroy(); return; }
          socket.pipe(stream).pipe(socket);
        });
      });
      server.once('error', reject);
      server.listen(lPort, '127.0.0.1', () => {
        this.tunnels.set(tid, { id: tid, type: 'local', name, localPort: lPort, remoteHost, remotePort: rPort, server });
        resolve(this.listTunnels());
      });
    });
  }

  stopTunnel(id) {
    const t = this.tunnels.get(id);
    if (t) {
      if (t.server) { try { t.server.close(); } catch {} }
      if (t.type === 'remote' && this.conn) {
        try { this.conn.unforwardIn('127.0.0.1', t.remotePort); } catch {}
        this.remoteForwardHandlers.delete(t.remotePort);
      }
      this.tunnels.delete(id);
    }
    return this.listTunnels();
  }

  listTunnels() {
    return Array.from(this.tunnels.values()).map(({ id, type, name, localPort, remoteHost, remotePort }) => ({
      id, type, name, localPort, remoteHost, remotePort, active: true
    }));
  }

  // MARK: - Chat Serveur (100 % compatible MacVise macOS)

  startChatIfConnected() {
    if (this.conn && !this.isFTP()) this._startChatPolling();
  }

  stopChatPolling() {
    if (this.chatTimer) { clearInterval(this.chatTimer); this.chatTimer = null; }
  }

  _startChatPolling() {
    if (this.chatTimer) clearInterval(this.chatTimer);
    this.syncChatOnce().catch(() => {});
    this.chatTimer = setInterval(() => { this.syncChatOnce().catch(() => {}); }, 2500);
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
          if (m && m.id) { m.room = m.room || 'general'; messages.push(m); }
        } catch {}
      }
    }

    customRooms.sort((a, b) => String(a.name || '').localeCompare(String(b.name || '')));
    peers.sort((a, b) => String(a.name || '').localeCompare(String(b.name || '')));

    let newFromOthers = 0;
    for (const m of messages) {
      if (!this.knownMsgIds.has(m.id)) {
        this.knownMsgIds.add(m.id);
        if (this.hasInitialChatLoad && m.senderId !== cid) newFromOthers++;
      }
    }
    this.hasInitialChatLoad = true;

    this.emit('chat:update', { rooms: [...DEFAULT_ROOMS, ...customRooms], peers, messages, newFromOthers });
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

  async fetchServerTelemetry() {
    if (!this.conn || this.isFTP()) return null;
    try {
      const cmd = `H=$(hostname -s 2>/dev/null || hostname 2>/dev/null || echo server); L=$(cat /proc/loadavg 2>/dev/null | awk '{print $1}' || uptime | awk -F'load average:' '{print $2}' | awk -F',' '{print $1}' | tr -d ' '); R=$(free -m 2>/dev/null | awk 'NR==2{printf "%s/%s Mo|%.0f", $3, $2, ($2>0 ? ($3*100/$2) : 0)}' || echo "—|0"); D=$(df -h / 2>/dev/null | awk 'NR==2{gsub("%","",$5); printf "%s/%s|%s", $3, $2, $5}' || echo "—|0"); U=$(uptime -p 2>/dev/null | sed 's/^up //' || uptime | sed 's/.*up \\([^,]*\\),.*/\\1/'); printf '%s||%s||%s||%s||%s\\n' "$H" "$L" "$R" "$D" "$U"`;
      const res = await this.execCommand(cmd);
      const line = (res.stdout || '').split(/\r?\n/).find(l => l.includes('||'));
      if (!line) return null;
      const parts = line.split('||');
      if (parts.length < 5) return null;
      const [ramText, ramPct] = (parts[2] || '—|0').split('|');
      const [diskText, diskPct] = (parts[3] || '—|0').split('|');
      return {
        hostname: (parts[0] || '').trim(),
        cpuLoad: (parts[1] || '—').trim(),
        ramText: (ramText || '—').trim(),
        ramPercent: Number(ramPct) || 0,
        diskText: (diskText || '—').trim(),
        diskPercent: Number(diskPct) || 0,
        uptime: (parts[4] || '').trim()
      };
    } catch {
      return null;
    }
  }

  async readRemoteTextFile(remotePath) {
    if (!this.isConnected()) throw new Error('Non connecté');
    const tmp = path.join(os.tmpdir(), `macvise_code_${crypto.randomBytes(6).toString('hex')}_${path.basename(remotePath)}`);
    try {
      if (this.isFTP()) {
        await this.ftpClient.downloadTo(tmp, remotePath);
      } else {
        await new Promise((resolve, reject) => {
          this.sftp.fastGet(remotePath, tmp, (err) => (err ? reject(err) : resolve()));
        });
      }
      const rawBuf = fs.readFileSync(tmp);
      if (rawBuf.includes(0)) {
        throw new Error('Fichier binaire détecté : édition texte bloquée pour éviter toute corruption.');
      }
      const content = rawBuf.toString('utf8');
      return { content };
    } finally {
      try { fs.unlinkSync(tmp); } catch {}
    }
  }

  async writeRemoteTextFile(remotePath, content) {
    if (!this.isConnected()) throw new Error('Non connecté');
    const tmp = path.join(os.tmpdir(), `macvise_save_${crypto.randomBytes(6).toString('hex')}_${path.basename(remotePath)}`);
    try {
      fs.writeFileSync(tmp, String(content || ''), { encoding: 'utf8', mode: 0o600 });
      if (this.isFTP()) {
        await this.ftpClient.uploadFrom(tmp, remotePath);
      } else {
        await new Promise((resolve, reject) => {
          this.sftp.fastPut(tmp, remotePath, (err) => (err ? reject(err) : resolve()));
        });
      }
      this.log('ÉDITEUR', `Enregistré : ${remotePath}`);
      return { success: true };
    } finally {
      try { fs.unlinkSync(tmp); } catch {}
    }
  }

  async installPublicKey(publicKey) {
    if (!this.conn || this.isFTP()) throw new Error('Connectez-vous d’abord en SSH à un serveur.');
    const clean = String(publicKey || '').trim().replace(/'/g, "'\\''");
    if (!clean.startsWith('ssh-')) throw new Error('Clé publique invalide.');
    const cmd = `mkdir -p ~/.ssh && chmod 700 ~/.ssh && touch ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys && (grep -qxF '${clean}' ~/.ssh/authorized_keys || printf '\\n%s\\n' '${clean}' >> ~/.ssh/authorized_keys)`;
    await this.execCommand(cmd);
    this.log('SSH', 'Clé publique installée dans ~/.ssh/authorized_keys');
    return { success: true };
  }

  async compressRemote(remoteDir, items, archiveName) {
    if (!this.isConnected()) throw new Error('Non connecté');
    if (!Array.isArray(items) || !items.length) throw new Error('Aucun élément sélectionné.');
    let cleanName = String(archiveName || 'archive.zip').trim();
    if (!cleanName.toLowerCase().endsWith('.zip')) cleanName += '.zip';
    if (!isSafeFileName(cleanName)) throw new Error("Nom d'archive invalide.");

    const sq = (s) => "'" + String(s).replace(/'/g, "'\\''") + "'";
    const dir = remoteDir || '/';

    // 1. Essai SSH direct côté serveur
    if (!this.isFTP() && this.conn) {
      try {
        const names = items.map(i => sq('./' + path.posix.basename(String(i.name)))).join(' ');
        const safeArch = sq('./' + cleanName);
        const py = `python3 -c 'import os,sys,zipfile; zf=zipfile.ZipFile(sys.argv[1],"w",zipfile.ZIP_DEFLATED);\nfor x in sys.argv[2:]:\n if os.path.islink(x): continue\n if os.path.isdir(x):\n  for r,_,fs in os.walk(x):\n   for f in fs:\n    p=os.path.join(r,f)\n    if not os.path.islink(p): zf.write(p)\n elif os.path.exists(x): zf.write(x)\nzf.close()'`;
        const cmd = `cd ${sq(dir)} && (zip -r ${safeArch} -- ${names} >/dev/null 2>&1 || ${py} ${safeArch} ${names})`;
        const res = await this.execCommand(cmd);
        if (res.code === 0) {
          this.log('ARCHIVE', `✅ ${cleanName} créé directement sur le serveur.`);
          return { success: true };
        }
      } catch {}
    }

    // 2. Contournement auto FTP / FTPS / SFTP-only : téléchargement temp → zip local → ré-upload
    this.log('ARCHIVE', `Mode FTP/SFTP-only : création de ${cleanName} via dossier temporaire…`);
    const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'macvise_zip_'));
    try {
      for (const it of items) {
        await this.downloadPathRecursive(it.path, Boolean(it.isDir), workDir);
      }
      execFileSync('tar', ['-a', '-cf', `./${cleanName}`, '--', ...items.map(i => `./${path.basename(i.name)}`)], { cwd: workDir, stdio: 'pipe', windowsHide: true });
      await this.uploadPathRecursive(path.join(workDir, cleanName), dir);
      this.log('ARCHIVE', `✅ ${cleanName} créé et envoyé sur le serveur.`);
      return { success: true };
    } finally {
      try { fs.rmSync(workDir, { recursive: true, force: true }); } catch {}
    }
  }

  async extractRemote(remoteDir, item) {
    if (!this.isConnected()) throw new Error('Non connecté');
    if (!item || !item.name) throw new Error('Archive invalide.');
    const lower = item.name.toLowerCase();
    const isZip = lower.endsWith('.zip');
    const isTar = lower.endsWith('.tar.gz') || lower.endsWith('.tgz') || lower.endsWith('.tar') || lower.endsWith('.tar.bz2') || lower.endsWith('.tar.xz');
    if (!isZip && !isTar) throw new Error("Format d'archive non supporté.");

    const sq = (s) => "'" + String(s).replace(/'/g, "'\\''") + "'";
    const dir = remoteDir || '/';
    const safeArc = sq('./' + path.posix.basename(String(item.name)));

    // 1. Essai SSH direct côté serveur
    if (!this.isFTP() && this.conn) {
      try {
        const extractCmd = isZip
          ? `(unzip -o -- ${safeArc} >/dev/null 2>&1 || python3 -m zipfile -e ${safeArc} .)`
          : `tar -xf ${safeArc}`;
        const res = await this.execCommand(`cd ${sq(dir)} && ${extractCmd}`);
        if (res.code === 0) {
          this.log('ARCHIVE', `✅ ${item.name} décompressé directement sur le serveur.`);
          return { success: true };
        }
      } catch {}
    }

    // 2. Contournement auto FTP / FTPS / SFTP-only : téléchargement temp → extraction locale → ré-upload
    this.log('ARCHIVE', `Mode FTP/SFTP-only : décompression de ${item.name} via dossier temporaire…`);
    const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'macvise_unzip_'));
    const outDir = path.join(workDir, 'extracted');
    fs.mkdirSync(outDir, { recursive: true });
    try {
      await this.downloadPathRecursive(item.path, false, workDir);
      execFileSync('tar', ['-xf', path.join(workDir, path.basename(item.name)), '-C', outDir], { stdio: 'pipe', windowsHide: true });
      const entries = fs.readdirSync(outDir, { withFileTypes: true }).filter(e => !e.isSymbolicLink() && e.name !== '__MACOSX' && isSafeFileName(e.name));
      for (const entry of entries) {
        await this.uploadPathRecursive(path.join(outDir, entry.name), dir);
      }
      this.log('ARCHIVE', `✅ ${item.name} décompressé et envoyé sur le serveur.`);
      return { success: true };
    } finally {
      try { fs.rmSync(workDir, { recursive: true, force: true }); } catch {}
    }
  }
}

module.exports = { SSHManager };
