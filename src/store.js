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
    try {
      if (safeStorage && safeStorage.isEncryptionAvailable()) {
        return 'dpapi:' + safeStorage.encryptString(plain).toString('base64');
      }
    } catch {}
    return 'b64:' + Buffer.from(plain, 'utf8').toString('base64');
  }

  decryptSecret(stored) {
    if (!stored) return '';
    try {
      if (stored.startsWith('dpapi:') && safeStorage && safeStorage.isEncryptionAvailable()) {
        return safeStorage.decryptString(Buffer.from(stored.slice(6), 'base64'));
      }
      if (stored.startsWith('b64:')) {
        return Buffer.from(stored.slice(4), 'base64').toString('utf8');
      }
    } catch {}
    return '';
  }

  getSettings() {
    const defaults = {
      theme: 'cyberpunk',
      language: 'fr',
      hasCompletedOnboarding: false,
      chatNickname: os.userInfo().username || 'Utilisateur',
      clientId: crypto.randomBytes(6).toString('hex')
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
      authMethod: profile.authMethod === 'key' ? 'key' : 'password',
      keyPath: (profile.keyPath || '').trim(),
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
