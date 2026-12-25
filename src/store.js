'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const os = require('os');
const { execFileSync } = require('child_process');
const { app, safeStorage } = require('electron');

class MacViseStore {
  constructor() {
    this.dir = path.join(app.getPath('userData'), 'MacViseData');
    fs.mkdirSync(this.dir, { recursive: true });
    this.profilesFile = path.join(this.dir, 'profiles.json');
    this.settingsFile = path.join(this.dir, 'settings.json');
    this.knownHostsFile = path.join(this.dir, 'known_hosts.json');
  }

  _readJSON(file, fallback) {
    try {
      if (!fs.existsSync(file)) return fallback;
      return JSON.parse(fs.readFileSync(file, 'utf8'));
    } catch {
      try {
        if (fs.existsSync(file)) {
          const bak = `${file}.corrupt-${Date.now()}`;
          if (!fs.existsSync(bak)) fs.copyFileSync(file, bak);
        }
      } catch {}
      return fallback;
    }
  }

  _writeJSON(file, data) {
    const tmp = `${file}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(data, null, 2), { encoding: 'utf8', mode: 0o600 });
    fs.renameSync(tmp, file);
  }

  encryptSecret(plain) {
    if (!plain) return '';
    if (!safeStorage || !safeStorage.isEncryptionAvailable()) {
      throw new Error('Chiffrement Windows DPAPI indisponible : sauvegarde du mot de passe refusée par sécurité.');
    }
    return 'dpapi:' + safeStorage.encryptString(plain).toString('base64');
  }

  decryptSecret(stored) {
    if (!stored) return '';
    try {
      if (stored.startsWith('dpapi:') && safeStorage && safeStorage.isEncryptionAvailable()) {
        return safeStorage.decryptString(Buffer.from(stored.slice(6), 'base64'));
      }
    } catch {}
    return '';
  }

  getSettings() {
    const defaults = {
      theme: 'obsidian',
      appearance: 'dark',
      language: 'fr',
      applyThemeToWholeApp: true,
      secretThemesUnlocked: false,
      hasCompletedOnboarding: false,
      autoUpdateEnabled: true,
      chatEnabled: false,
      concurrency: 2,
      conflictPolicy: 'overwrite',
      chatNickname: os.userInfo().username || 'Utilisateur',
      clientId: crypto.randomBytes(6).toString('hex'),
      snippets: [
        { name: 'Espace disque (df -h)', command: 'df -h' },
        { name: 'RAM & Uptime', command: 'free -h && uptime' },
        { name: 'Conteneurs Docker', command: 'docker ps -a' },
        { name: 'Ports ouverts', command: 'ss -tulnp' },
        { name: 'Services en erreur', command: 'systemctl --failed' },
        { name: 'Logs système', command: 'tail -n 50 /var/log/syslog 2>/dev/null || journalctl -n 50 --no-pager' }
      ]
    };
    const saved = this._readJSON(this.settingsFile, null);
    if (!saved) {
      this._writeJSON(this.settingsFile, defaults);
      return defaults;
    }
    const merged = { ...defaults, ...saved };
    if (!saved.clientId) {
      this._writeJSON(this.settingsFile, merged);
    }
    return merged;
  }

  saveSettings(partial) {
    const current = this.getSettings();
    const updated = { ...current, ...partial };
    this._writeJSON(this.settingsFile, updated);
    return updated;
  }

  getProfiles() {
    const list = this._readJSON(this.profilesFile, []);
    return list.map(p => ({
      ...p,
      hasSavedPassword: Boolean(p.encryptedPassword),
      encryptedPassword: undefined
    }));
  }

  getProfileSecret(id) {
    const list = this._readJSON(this.profilesFile, []);
    const found = list.find(p => p.id === id);
    if (!found) return '';
    return this.decryptSecret(found.encryptedPassword || '');
  }

  saveProfile(profile) {
    const list = this._readJSON(this.profilesFile, []);
    const id = profile.id || crypto.randomUUID();
    const existing = list.find(p => p.id === id);

    const newHost = (profile.host || '').trim();
    const newPort = Number(profile.port) || 22;
    const newUser = (profile.username || '').trim();
    const targetChanged = Boolean(
      existing && (existing.host !== newHost || Number(existing.port) !== newPort || existing.username !== newUser)
    );

    let encryptedPassword = (existing && !targetChanged) ? (existing.encryptedPassword || '') : '';
    if (profile.rememberPassword) {
      if (typeof profile.password === 'string' && profile.password.length > 0) {
        encryptedPassword = this.encryptSecret(profile.password);
      }
    } else {
      encryptedPassword = '';
    }

    const record = {
      id,
      name: (profile.name || '').trim() || `${profile.username}@${profile.host}`,
      host: (profile.host || '').trim(),
      port: Number(profile.port) || 22,
      username: (profile.username || '').trim(),
      protocol: ['sftp', 'ftps', 'ftp'].includes(profile.protocol) ? profile.protocol : 'sftp',
      authMethod: profile.authMethod === 'key' ? 'key' : 'password',
      keyPath: (profile.keyPath || '').trim(),
      jumpHost: (profile.jumpHost || '').trim(),
      rememberPassword: Boolean(profile.rememberPassword),
      encryptedPassword,
      colorTag: profile.colorTag || 'cyan',
      remoteBookmarks: Array.isArray(profile.remoteBookmarks) && profile.remoteBookmarks.length
        ? profile.remoteBookmarks
        : (existing && Array.isArray(existing.remoteBookmarks) ? existing.remoteBookmarks : ['/', '/home', '/var/www'])
    };

    const idx = list.findIndex(p => p.id === id);
    if (idx >= 0) list[idx] = record;
    else list.push(record);

    this._writeJSON(this.profilesFile, list);
    return this.getProfiles();
  }

  updateProfileBookmarks(id, bookmarks) {
    const list = this._readJSON(this.profilesFile, []);
    const idx = list.findIndex(p => p.id === id);
    if (idx >= 0) {
      list[idx].remoteBookmarks = Array.isArray(bookmarks) ? bookmarks : [];
      this._writeJSON(this.profilesFile, list);
    }
    return this.getProfiles();
  }

  deleteProfile(id) {
    const list = this._readJSON(this.profilesFile, []).filter(p => p.id !== id);
    this._writeJSON(this.profilesFile, list);
    return this.getProfiles();
  }

  // Export / Import Coffre-fort Chiffré (.macvise — 100% compatible macOS ↔ Windows)
  exportEncryptedVault(passphrase) {
    if (!passphrase || passphrase.length < 12) {
      throw new Error('Le mot de passe du coffre doit contenir au moins 12 caractères.');
    }
    const list = this._readJSON(this.profilesFile, []);
    const entries = list.map(p => ({
      name: p.name || `${p.username}@${p.host}`,
      host: p.host || '',
      port: Number(p.port) || 22,
      username: p.username || 'root',
      protocol: ['sftp', 'ftps', 'ftp'].includes(p.protocol) ? p.protocol : 'sftp',
      authMethod: p.authMethod === 'key' ? 'publicKey' : 'password',
      keyPath: p.keyPath || '~/.ssh/id_ed25519',
      initialRemoteDir: '/',
      jumpHost: p.jumpHost || '',
      remoteBookmarks: Array.isArray(p.remoteBookmarks) ? p.remoteBookmarks : ['/', '/home', '/var/www'],
      password: this.decryptSecret(p.encryptedPassword || '')
    }));

    const payload = JSON.stringify({
      version: 1,
      exportedAt: new Date().toISOString(),
      profiles: entries
    });

    const salt = crypto.randomBytes(16);
    const iterations = 600000;
    const key = crypto.pbkdf2Sync(passphrase, salt, iterations, 32, 'sha256');
    const nonce = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce);
    const ciphertext = Buffer.concat([cipher.update(payload, 'utf8'), cipher.final()]);
    const tag = cipher.getAuthTag();

    return JSON.stringify({
      format: 'macvise-vault-v1',
      kdf: 'pbkdf2-sha256',
      iterations,
      salt: salt.toString('base64'),
      nonce: nonce.toString('base64'),
      tag: tag.toString('base64'),
      ciphertext: ciphertext.toString('base64')
    }, null, 2);
  }

  importEncryptedVault(rawText, passphrase) {
    let env;
    try {
      env = JSON.parse(rawText);
    } catch {
      throw new Error('Fichier .macvise invalide.');
    }
    if (!env || env.format !== 'macvise-vault-v1') {
      throw new Error('Format de coffre-fort .macvise non reconnu.');
    }
    const salt = Buffer.from(env.salt, 'base64');
    const nonce = Buffer.from(env.nonce, 'base64');
    const tag = Buffer.from(env.tag, 'base64');
    const ciphertext = Buffer.from(env.ciphertext, 'base64');
    const iterations = Math.max(10000, Number(env.iterations) || 100000);
    const key = crypto.pbkdf2Sync(passphrase, salt, iterations, 32, 'sha256');

    let plain;
    try {
      const decipher = crypto.createDecipheriv('aes-256-gcm', key, nonce);
      decipher.setAuthTag(tag);
      plain = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
    } catch {
      throw new Error('Mot de passe incorrect ou fichier corrompu.');
    }

    const parsed = JSON.parse(plain);
    const incoming = Array.isArray(parsed.profiles) ? parsed.profiles : [];
    const existing = this._readJSON(this.profilesFile, []);
    let added = 0;

    for (const item of incoming) {
      if (!item.host) continue;
      const proto = ['sftp', 'ftps', 'ftp'].includes((item.protocol || '').toLowerCase()) ? item.protocol.toLowerCase() : 'sftp';
      const port = Number(item.port) || (proto === 'sftp' ? 22 : 21);
      const dup = existing.some(p => p.host === item.host && Number(p.port) === port && p.username === item.username && (p.protocol || 'sftp') === proto);
      if (!dup) {
        this.saveProfile({
          name: item.name,
          host: item.host,
          port,
          username: item.username || 'root',
          protocol: proto,
          authMethod: (item.authMethod || '').toLowerCase() === 'publickey' ? 'key' : 'password',
          keyPath: item.keyPath || '',
          jumpHost: item.jumpHost || '',
          remoteBookmarks: item.remoteBookmarks,
          rememberPassword: Boolean(item.password),
          password: item.password || ''
        });
        added += 1;
      }
    }
    return { added, profiles: this.getProfiles() };
  }

  importFromSSHConfig() {
    const cfgPath = path.join(os.homedir(), '.ssh', 'config');
    if (!fs.existsSync(cfgPath)) return { added: 0, profiles: this.getProfiles() };
    const text = fs.readFileSync(cfgPath, 'utf8');
    const existing = this._readJSON(this.profilesFile, []);
    let added = 0;
    let cur = null;

    const flush = () => {
      if (!cur || !cur.alias || cur.alias.includes('*') || cur.alias.includes('?')) return;
      const host = cur.hostName || cur.alias;
      if (!host) return;
      const port = Number(cur.port) || 22;
      const username = cur.user || 'root';
      const dup = existing.some(p => p.host === host && Number(p.port) === port && p.username === username);
      if (!dup) {
        this.saveProfile({
          name: cur.alias,
          host,
          port,
          username,
          protocol: 'sftp',
          authMethod: cur.identityFile ? 'key' : 'password',
          keyPath: cur.identityFile || '',
          jumpHost: cur.proxyJump || '',
          rememberPassword: false
        });
        added += 1;
      }
    };

    for (const raw of text.split(/\r?\n/)) {
      const line = raw.trim();
      if (!line || line.startsWith('#')) continue;
      const m = line.match(/^(\S+)[\s=]+(.+)$/);
      if (!m) continue;
      const k = m[1].toLowerCase();
      const v = m[2].trim();
      if (k === 'host') {
        flush();
        cur = { alias: v.split(/\s+/)[0] };
      } else if (cur) {
        if (k === 'hostname') cur.hostName = v;
        else if (k === 'user') cur.user = v;
        else if (k === 'port') cur.port = v;
        else if (k === 'identityfile') cur.identityFile = v;
        else if (k === 'proxyjump') cur.proxyJump = v;
      }
    }
    flush();
    return { added, profiles: this.getProfiles() };
  }

  importFromFileZilla(xmlFilePath) {
    if (!xmlFilePath || !fs.existsSync(xmlFilePath)) return { added: 0, profiles: this.getProfiles() };
    const xml = fs.readFileSync(xmlFilePath, 'utf8');
    const blocks = xml.match(/<Server>[\s\S]*?<\/Server>/gi) || [];
    const existing = this._readJSON(this.profilesFile, []);
    let added = 0;

    const tag = (blk, name) => {
      const m = blk.match(new RegExp(`<${name}(?:\\s[^>]*)?>([\\s\\S]*?)<\\/${name}>`, 'i'));
      return m ? m[1].replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').trim() : '';
    };

    for (const blk of blocks) {
      const host = tag(blk, 'Host');
      if (!host) continue;
      const protoCode = tag(blk, 'Protocol');
      const proto = protoCode === '1' ? 'sftp' : (protoCode === '3' || protoCode === '4' ? 'ftps' : 'ftp');
      const port = Number(tag(blk, 'Port')) || (proto === 'sftp' ? 22 : 21);
      const username = tag(blk, 'User') || 'anonymous';
      const name = tag(blk, 'Name') || `${username}@${host}`;
      let password = tag(blk, 'Pass');
      if (/encoding="base64"/i.test(blk) && password) {
        try { password = Buffer.from(password, 'base64').toString('utf8'); } catch {}
      }
      const dup = existing.some(p => p.host === host && Number(p.port) === port && p.username === username && (p.protocol || 'sftp') === proto);
      if (!dup) {
        this.saveProfile({
          name,
          host,
          port,
          username,
          protocol: proto,
          authMethod: 'password',
          rememberPassword: Boolean(password),
          password
        });
        added += 1;
      }
    }
    return { added, profiles: this.getProfiles() };
  }

  generateSSHKey(keyName, algorithm) {
    const sshDir = path.join(os.homedir(), '.ssh');
    fs.mkdirSync(sshDir, { recursive: true });
    const isRSA = String(algorithm || '').toLowerCase() === 'rsa';
    const cleanName = (keyName || '').trim().replace(/[\\/:"*?<>|]/g, '') || (isRSA ? 'id_rsa_macvise' : 'id_ed25519_macvise');
    const privPath = path.join(sshDir, cleanName);
    const pubPath = privPath + '.pub';

    if (fs.existsSync(privPath) && fs.existsSync(pubPath)) {
      return {
        success: true,
        privatePath: privPath,
        publicKey: fs.readFileSync(pubPath, 'utf8').trim(),
        message: `La clé existe déjà : ${privPath}`
      };
    }

    const args = isRSA
      ? ['-t', 'rsa', '-b', '4096', '-f', privPath, '-N', '', '-C', `macvise@${os.hostname()}`]
      : ['-t', 'ed25519', '-f', privPath, '-N', '', '-C', `macvise@${os.hostname()}`];

    try {
      execFileSync('ssh-keygen', args, { stdio: 'pipe', windowsHide: true });
      const pub = fs.existsSync(pubPath) ? fs.readFileSync(pubPath, 'utf8').trim() : '';
      return {
        success: true,
        privatePath: privPath,
        publicKey: pub,
        message: `Clé ${isRSA ? 'RSA 4096' : 'Ed25519'} générée avec succès !`
      };
    } catch (err) {
      return {
        success: false,
        privatePath: privPath,
        publicKey: '',
        message: `Erreur ssh-keygen : ${err.message}`
      };
    }
  }

  getKnownHost(hostKey) {
    const map = this._readJSON(this.knownHostsFile, {});
    return map[hostKey] || null;
  }

  saveKnownHost(hostKey, fingerprint) {
    const map = this._readJSON(this.knownHostsFile, {});
    map[hostKey] = { fingerprint, firstSeen: new Date().toISOString() };
    this._writeJSON(this.knownHostsFile, map);
  }

  listKnownHosts() {
    return this._readJSON(this.knownHostsFile, {});
  }

  deleteKnownHost(hostKey) {
    const map = this._readJSON(this.knownHostsFile, {});
    delete map[hostKey];
    this._writeJSON(this.knownHostsFile, map);
    return map;
  }
}

module.exports = { MacViseStore };
