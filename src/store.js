'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const os = require('os');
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
      return fallback;
    }
  }

  _writeJSON(file, data) {
    fs.writeFileSync(file, JSON.stringify(data, null, 2), { encoding: 'utf8', mode: 0o600 });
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

    let encryptedPassword = existing ? (existing.encryptedPassword || '') : '';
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
      colorTag: profile.colorTag || 'cyan'
    };

    const idx = list.findIndex(p => p.id === id);
    if (idx >= 0) list[idx] = record;
    else list.push(record);

    this._writeJSON(this.profilesFile, list);
    return this.getProfiles();
  }

  deleteProfile(id) {
    const list = this._readJSON(this.profilesFile, []).filter(p => p.id !== id);
    this._writeJSON(this.profilesFile, list);
    return this.getProfiles();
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
}

module.exports = { MacViseStore };
