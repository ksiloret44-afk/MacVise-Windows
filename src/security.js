'use strict';

const FORBIDDEN_RE = /[\s;&|`$<>()\\'"\x00-\x1f\x7f]/;

function isValidHost(host) {
  if (typeof host !== 'string') return false;
  const h = host.trim();
  if (!h || h.length > 255 || h.startsWith('-')) return false;
  return !FORBIDDEN_RE.test(h);
}

function isValidUsername(user) {
  if (typeof user !== 'string') return false;
  const u = user.trim();
  if (!u || u.length > 128 || u.startsWith('-')) return false;
  return !FORBIDDEN_RE.test(u);
}

function isValidPort(port) {
  const n = Number(port);
  return Number.isInteger(n) && n >= 1 && n <= 65535;
}

/**
 * Protection anti Path Traversal SFTP (CVE-2026-59995 / CVE-2026-59996)
 */
function isSafeFileName(name) {
  if (typeof name !== 'string' || !name) return false;
  if (name === '.' || name === '..') return false;
  if (name.includes('/') || name.includes('\\') || name.includes('\0')) return false;
  if (/[\x00-\x1f\x7f]/.test(name)) return false;
  return true;
}

function slugifyRoomName(raw) {
  return String(raw || '')
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9\-_]+/g, '-')
    .replace(/^[-_]+|[-_]+$/g, '')
    .slice(0, 24);
}

function validateProfile(p) {
  if (!isValidHost(p.host)) return `Nom d'hôte invalide : ${p.host || '(vide)'}`;
  if (!isValidUsername(p.username)) return `Nom d'utilisateur invalide : ${p.username || '(vide)'}`;
  if (!isValidPort(p.port)) return `Port invalide : ${p.port}`;
  return null;
}

module.exports = {
  isValidHost,
  isValidUsername,
  isValidPort,
  isSafeFileName,
  slugifyRoomName,
  validateProfile
};
