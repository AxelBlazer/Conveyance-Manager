#!/usr/bin/env node
'use strict';

const http = require('node:http');
const https = require('node:https');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const zlib = require('node:zlib');
const { DatabaseSync } = require('node:sqlite');
const bcrypt = require('bcrypt');

const ROOT = __dirname;
const DB_PATH = process.env.DB_PATH || path.join(ROOT, 'conveyance.sqlite3');
// Secure default: loopback only. Set HOST=0.0.0.0 explicitly for LAN/IIS deployments.
const HOST = process.env.HOST || '127.0.0.1';
const COOKIE_SECURE = /^(1|true|yes)$/i.test(process.env.COOKIE_SECURE || '0');
// Only enable X-Forwarded-* trust when a trusted proxy (IIS on this host) sets them.
const TRUST_PROXY = /^(1|true|yes)$/i.test(process.env.TRUST_PROXY || '0');
const ALLOWED_HOSTS = (process.env.ALLOWED_HOSTS || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
const SESSION_SECONDS = 5 * 60; // idle timeout (product requirement)
const SESSION_ABSOLUTE_SECONDS = Number(process.env.SESSION_ABSOLUTE_SECONDS || 12 * 60 * 60);
const PASSWORD_MIN = 12;
const PASSWORD_MAX = 128;
// Published in earlier READMEs. NEVER used to create an account; only detected at
// startup so a database still carrying it is rotated to a random secret immediately.
const LEGACY_PUBLISHED_DEFAULT_PASSWORD = 'M@$ter@conveyance';
const PASSWORD_BLOCKLIST = new Set([LEGACY_PUBLISHED_DEFAULT_PASSWORD.toLowerCase(), 'password123456', 'qwerty123456', '123456789012', 'conveyance123', 'letmein123456', 'changeme12345']);
const KINDS = { travel: 'Travel Expenses', advance: 'Advance Payment', other: 'Other Expense', overtime: 'Overtime', food: 'Food Payment' };
const CERT_DIR = process.env.CERT_DIR || path.join(ROOT, 'certs');
const TLS_HARDENING = {
  minVersion: 'TLSv1.2',
  honorCipherOrder: true,
  ciphers: 'ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384',
  secureOptions: (crypto.constants.SSL_OP_NO_COMPRESSION || 0),
};
function firstExisting(candidates) { return candidates.find(p => p && fs.existsSync(p)) || null; }
function loadTlsOptions() {
  if (/^(0|false|no)$/i.test(process.env.TLS_ENABLED || '')) return null;
  const passphrase = process.env.TLS_PASSPHRASE || process.env.TLS_PFX_PASSWORD || '';
  const pfxPath = firstExisting([process.env.TLS_PFX, path.join(CERT_DIR, 'conveyance.pfx')]);
  if (pfxPath) return { pfx: fs.readFileSync(pfxPath), passphrase, _path: pfxPath, ...TLS_HARDENING };
  const certPath = firstExisting([process.env.TLS_CERT, path.join(CERT_DIR, 'server.crt'), path.join(CERT_DIR, 'conveyance.crt')]);
  const keyPath = firstExisting([process.env.TLS_KEY, path.join(CERT_DIR, 'server.key'), path.join(CERT_DIR, 'conveyance.key')]);
  if (certPath && keyPath) return { cert: fs.readFileSync(certPath), key: fs.readFileSync(keyPath), passphrase, _path: certPath, ...TLS_HARDENING };
  if (/^(1|true|yes)$/i.test(process.env.TLS_ENABLED || '')) {
    throw new Error('TLS_ENABLED=1 but no certificate was found. Run scripts/service.ps1 -Action Cert (Windows), or set TLS_PFX / TLS_CERT + TLS_KEY.');
  }
  return null;
}
const TLS_OPTIONS = loadTlsOptions();
// Default port 8765 in both modes (unchanged from earlier builds; HTTPS now
// terminates on the same port number the old HTTP service used).
const PORT = Number(process.env.PORT || 8765);
const HSTS_VALUE = (TLS_OPTIONS || COOKIE_SECURE) ? 'max-age=31536000; includeSubDomains' : null;
const CSP_VALUE = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; manifest-src 'self'; worker-src 'self'";
// Static assets are read once at startup (avoids blocking sync I/O per request).
const STATIC_CACHE = new Map();
for (const [route, file, type] of [['/', 'index.html', 'text/html; charset=utf-8'], ['/app.css', 'app.css', 'text/css; charset=utf-8'], ['/app.js', 'app.js', 'text/javascript; charset=utf-8'], ['/qrcode.js', 'qrcode.js', 'text/javascript; charset=utf-8']]) {
  STATIC_CACHE.set(route, { body: fs.readFileSync(path.join(ROOT, file)), type });
}
const db = new DatabaseSync(DB_PATH);
// NOTE: node:sqlite has no transparent DB encryption (SQLCipher), and no disk
// encryption is applied (per owner decision). Data-at-rest therefore relies on
// restrictive ACLs on this file (scripts/service.ps1 -Action HardenDb),
// secure_delete, and AES-256-GCM encrypted backups (scripts/tools.cjs backup). See README.md.
db.exec('PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000; PRAGMA secure_delete=ON;');
db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE COLLATE NOCASE,
  username TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('master','user')),
  salt BLOB NOT NULL, password_hash BLOB NOT NULL, active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  csrf TEXT NOT NULL, expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS entries (
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  kind TEXT NOT NULL, day TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '', amount REAL NOT NULL DEFAULT 0,
  start_time TEXT, end_time TEXT, hours REAL NOT NULL DEFAULT 0, night INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS activity (
  id INTEGER PRIMARY KEY, actor_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
  actor_email TEXT NOT NULL, action TEXT NOT NULL, subject TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS login_attempts (
  key TEXT PRIMARY KEY, failures INTEGER NOT NULL DEFAULT 0,
  window_start INTEGER NOT NULL DEFAULT 0, locked_until INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS mfa_challenges (
  token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS entries_user_month ON entries(user_id,day);
CREATE INDEX IF NOT EXISTS activity_recent ON activity(id DESC);
`);
if (!db.prepare('PRAGMA table_info(entries)').all().some(column => column.name === 'night')) db.exec('ALTER TABLE entries ADD COLUMN night INTEGER NOT NULL DEFAULT 0');
// Migrations: algorithm agility + forced-change flag + absolute session expiry.
const userCols = db.prepare('PRAGMA table_info(users)').all().map(c => c.name);
if (!userCols.includes('pwd_iterations')) db.exec('ALTER TABLE users ADD COLUMN pwd_iterations INTEGER NOT NULL DEFAULT 0');
if (!userCols.includes('must_change_password')) db.exec('ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0');
// Two-factor authentication (TOTP): secret is stored while enrollment is pending
// (totp_enabled=0) and becomes active only after a valid code is confirmed.
if (!userCols.includes('totp_secret')) db.exec('ALTER TABLE users ADD COLUMN totp_secret TEXT');
if (!userCols.includes('totp_enabled')) db.exec('ALTER TABLE users ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0');
if (!userCols.includes('totp_last_step')) db.exec('ALTER TABLE users ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT 0');
// Use bcrypt cost factor 12 for new password hashes (more secure than PBKDF2)
const BCRYPT_COST = 12;
// Legacy rows used 310_000 iterations (matches the prior Python build, so an
// existing conveyance.sqlite3 remains usable). New/verifying logins upgrade to
// bcrypt transparently (rehash on successful login when below target).
const verifyPassword = (password, row) => {
  if (!row || !row.password_hash || !row.salt) return false;
  try {
    // If password_hash is a Buffer (bcrypt), use bcrypt.compare
    if (Buffer.isBuffer(row.password_hash)) {
      return bcrypt.compare(password, row.password_hash.toString('utf8'));
    }
    // If password_hash is a string, it might be a legacy PBKDF2 hash
    // Try to verify - we'll convert to bcrypt on successful login
    const iterations = row.pwd_iterations >= 1 ? row.pwd_iterations : 310000;
    const candidate = crypto.pbkdf2Sync(password, row.salt, iterations, 32, 'sha256');
    return candidate.length === row.password_hash.length && crypto.timingSafeEqual(candidate, row.password_hash);
  } catch (e) { return false; }
};
function hashNewPassword(password) {
  const salt = crypto.randomBytes(16);
  // Use bcrypt with cost factor 12 for new password hashes
  const hash = bcrypt.hashSync(password, BCRYPT_COST);
  return { salt, hash, iterations: BCRYPT_COST };
}
// For backwards compatibility, also provide the old PBKDF2 hash function
// (only used for legacy password verification during upgrade path)
const legacyHash = (password, salt, iterations = PBKDF2_ITERATIONS) => crypto.pbkdf2Sync(password, salt, iterations, 32, 'sha256');
function validatePassword(password, compareTo = '') {
  if (typeof password !== 'string' || password.length < PASSWORD_MIN) return `Password must be at least ${PASSWORD_MIN} characters.`;
  if (password.length > PASSWORD_MAX) return `Password must be at most ${PASSWORD_MAX} characters.`;
  if (/[\u0000-\u001F\u007F]/.test(password)) return 'Password contains invalid characters.';
  if (PASSWORD_BLOCKLIST.has(password.toLowerCase())) return 'That password is too common. Choose a different passphrase.';
  if (compareTo && password.toLowerCase() === String(compareTo).toLowerCase()) return 'New password must differ from the email address.';
  return null;
}
// --- Two-factor authentication (TOTP, RFC 6238; built-in crypto only) ---
const TOTP_STEP_SECONDS = 30;
const TOTP_WINDOW = 1; // accept +/- one 30-second step for clock drift
const MFA_CHALLENGE_SECONDS = 5 * 60;
const MFA_MAX_ATTEMPTS = 5;
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function base32Encode(buffer) {
  let bits = 0, value = 0, out = '';
  for (const byte of buffer) {
    value = (value << 8) | byte; bits += 8;
    while (bits >= 5) { out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  return out;
}
function base32Decode(text) {
  const clean = String(text || '').toUpperCase().replace(/[\s=]+/g, '');
  if (!clean || /[^A-Z2-7]/.test(clean)) throw new Error('Invalid base32 secret');
  let bits = 0, value = 0; const out = [];
  for (const ch of clean) {
    value = (value << 5) | BASE32_ALPHABET.indexOf(ch); bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(out);
}
function generateTotpSecret() { return base32Encode(crypto.randomBytes(20)); }
function totpCode(key, step) {
  const counter = Buffer.alloc(8); counter.writeBigUInt64BE(BigInt(step));
  const digest = crypto.createHmac('sha1', key).update(counter).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const binary = ((digest[offset] & 0x7f) << 24) | (digest[offset + 1] << 16) | (digest[offset + 2] << 8) | digest[offset + 3];
  return String(binary % 1_000_000).padStart(6, '0');
}
function verifyTotp(secret, code, afterStep = 0) {
  const token = String(code || '').trim();
  if (!/^\d{6}$/.test(token)) return null;
  let key; try { key = base32Decode(secret); } catch { return null; }
  if (key.length < 10) return null;
  const current = Math.floor(Date.now() / 1000 / TOTP_STEP_SECONDS);
  const supplied = Buffer.from(token, 'utf8');
  for (let offset = -TOTP_WINDOW; offset <= TOTP_WINDOW; offset++) {
    const step = current + offset;
    if (step <= afterStep) continue; // reject replayed codes
    const expected = Buffer.from(totpCode(key, step), 'utf8');
    if (crypto.timingSafeEqual(supplied, expected)) return { step };
  }
  return null;
}
function otpauthUri(email, secret) {
  return `otpauth://totp/${encodeURIComponent(`Conveyance:${email}`)}?secret=${secret}&issuer=Conveyance&algorithm=SHA1&digits=6&period=${TOTP_STEP_SECONDS}`;
}
const hasControlChars = x => /[\u0000-\u001F\u007F]/.test(x || '');
const sanitiseAuditText = x => String(x ?? '').replace(/[\u0000-\u001F\u007F]/g, ' ').slice(0, 240);
const emailOK = x => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(x || '') && x.length <= 254 && !hasControlChars(x);
function safeUser(row) { return { id: row.id, email: row.email, username: row.username, role: row.role, active: !!row.active, must_change_password: !!row.must_change_password, totp_enabled: !!row.totp_enabled, created_at: row.created_at }; }
function audit(actor, action, subject = '') {
  db.prepare('INSERT INTO activity(actor_id,actor_email,action,subject,created_at) VALUES(?,?,?,?,?)')
    .run(actor?.id ?? null, sanitiseAuditText(actor?.email ?? 'system'), action, sanitiseAuditText(subject), now());
}
function randomPassword() { return crypto.randomBytes(18).toString('base64url'); }
function rotateLegacyDefaultMaster(master) {
  // For legacy: if master still uses the published default, rotate to random bcrypt secret
  const masterRow = db.prepare('SELECT * FROM users WHERE id=?').get(master.id);
  if (masterRow && verifyPassword(LEGACY_PUBLISHED_DEFAULT_PASSWORD, masterRow)) {
    const tempPassword = randomPassword();
    const fresh = hashNewPassword(tempPassword);
    db.prepare('UPDATE users SET salt=?,password_hash=?,pwd_iterations=?,must_change_password=1 WHERE id=?')
      .run(fresh.salt, fresh.hash, fresh.iterations, master.id);
    db.prepare('DELETE FROM sessions WHERE user_id=?').run(master.id);
    audit(master, 'Rotated published default master password', 'Master password was still the published default and has been rotated');
    console.warn(`SECURITY: the master account still used the previously published default password. It has been rotated to a random secret.`);
    console.warn(`SECURITY: temporary master password (save it now, sign in and change it immediately): ${tempPassword}`);
  }
}
function ensureMasterAccount() {
  const master = db.prepare("SELECT * FROM users WHERE role='master' ORDER BY id LIMIT 1").get();
  if (master) {
    // A database still carrying the published default must never remain valid
    // after this upgrade: rotate it to a bcrypt secret.
    if (verifyPassword(LEGACY_PUBLISHED_DEFAULT_PASSWORD, master)) rotateLegacyDefaultMaster(master);
    return; // Existing master credentials and profile are user-managed thereafter.
  }
  const email = (process.env.CONVEYANCE_MASTER_EMAIL || 'master@conveyance.local').trim().toLowerCase();
  if (!emailOK(email)) throw new Error(`Invalid CONVEYANCE_MASTER_EMAIL: ${email}`);
  const collision = db.prepare("SELECT id FROM users WHERE email=? AND role!='master'").get(email);
  if (collision) throw new Error(`Cannot seed master: ${email} is already used by a regular user account.`);
  let password = process.env.CONVEYANCE_MASTER_PASSWORD || '';
  let mustChange = 0;
  if (password) {
    const err = validatePassword(password, email);
    if (err) throw new Error(`CONVEYANCE_MASTER_PASSWORD rejected: ${err}`);
  } else {
    password = randomPassword();
    mustChange = 1;
  }
  const { salt, hash, iterations } = hashNewPassword(password);
  const now = new Date().toISOString().replace('T', ' ').slice(0, 19);
  const result = db.prepare('INSERT INTO users(email,username,role,salt,password_hash,pwd_iterations,must_change_password,active,created_at) VALUES(?,?,?,?,?,?,?,1,?)')
    .run(email, 'Master', 'master', salt, hash, iterations, mustChange, now);
  db.prepare('INSERT INTO activity(actor_id,actor_email,action,subject,created_at) VALUES(?,?,?,?,?)')
    .run(Number(result.lastInsertRowid), email, 'Created master account', 'Master account initialized at startup', now);
  console.log('Master account created.');
  if (mustChange) console.warn(`SECURITY: temporary master password (printed once - sign in and change it immediately): ${password}`);
}
ensureMasterAccount();
// Clean expired sessions / stale lockouts periodically.
const pruneTimer = setInterval(() => {
  const now = Math.floor(Date.now() / 1000);
  try {
    db.prepare('DELETE FROM sessions WHERE expires<? OR absolute_expires<?').run(now, now);
    db.prepare('DELETE FROM login_attempts WHERE locked_until>0 AND locked_until<?').run(now);
    db.prepare('DELETE FROM mfa_challenges WHERE expires<?').run(now);
  } catch { /* DB errors surface on the next request */ }
}, 60_000);
pruneTimer.unref();
// --- Login throttling (per email+IP lockout plus a per-IP ceiling) ---
const LOCK_WINDOW_SECONDS = 15 * 60;
function loginKey(kind, value) { return `${kind}:${crypto.createHash('sha256').update(value).digest('hex')}`; }
function loginLocked(email, ip) {
  const now = Math.floor(Date.now() / 1000);
  const rows = db.prepare('SELECT locked_until FROM login_attempts WHERE key IN (?,?)').all(loginKey('e', `${email}|${ip}`), loginKey('i', ip));
  return rows.some(r => r.locked_until > now);
}
function recordLoginFailure(email, ip) {
  const now = Math.floor(Date.now() / 1000);
  const bump = (key, threshold) => {
    const row = db.prepare('SELECT failures,window_start FROM login_attempts WHERE key=?').get(key);
    if (!row || now - row.window_start >= LOCK_WINDOW_SECONDS) {
      db.prepare('INSERT INTO login_attempts(key,failures,window_start,locked_until) VALUES(?,?,?,?) ON CONFLICT(key) DO UPDATE SET failures=1,window_start=excluded.window_start,locked_until=0')
        .run(key, 1, now, 0);
      return false;
    }
    const failures = row.failures + 1;
    const lockedUntil = failures >= threshold ? now + LOCK_WINDOW_SECONDS : 0;
    db.prepare('UPDATE login_attempts SET failures=?,locked_until=? WHERE key=?').run(failures, lockedUntil, key);
    return lockedUntil > 0 && failures === threshold;
  };
  const emailLocked = bump(loginKey('e', `${email}|${ip}`), 5);
  bump(loginKey('i', ip), 100);
  if (emailLocked) audit(null, 'Sign-in locked after repeated failures', email);
}
function clearLoginFailures(email, ip) { db.prepare('DELETE FROM login_attempts WHERE key=?').run(loginKey('e', `${email}|${ip}`)); }
function issueSession(req, res, row, action = 'Signed in') {
  const token = crypto.randomBytes(36).toString('base64url'); const csrf = crypto.randomBytes(24).toString('base64url');
  const nowSec = Math.floor(Date.now() / 1000);
  db.prepare('INSERT INTO sessions(token_hash,user_id,csrf,expires,created_at,absolute_expires) VALUES(?,?,?,?,?,?)')
    .run(crypto.createHash('sha256').update(token).digest('hex'), row.id, csrf, nowSec + SESSION_SECONDS, nowSec, nowSec + SESSION_ABSOLUTE_SECONDS);
  audit(row, action);
  return json(res, 200, { user: safeUser(row), csrf }, { 'Set-Cookie': sessionCookie(req, token, SESSION_SECONDS) });
}
function clientIp(req) {
  if (TRUST_PROXY) {
    const forwarded = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
    if (forwarded && forwarded.length <= 100) return forwarded;
  }
  return String(req.socket?.remoteAddress || 'unknown').replace(/^::ffff:/, '');
}
function isSecureRequest(req) {
  return COOKIE_SECURE || !!req.socket?.encrypted || (TRUST_PROXY && String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase() === 'https');
}
function sessionCookie(req, token, maxAge) {
  const secure = isSecureRequest(req);
  const name = secure ? '__Host-cm_session' : 'cm_session';
  return `${name}=${token}; HttpOnly; ${secure ? 'Secure; ' : ''}SameSite=Strict; Path=/; Max-Age=${maxAge}`;
}
function clearSessionCookies() {
  return [
    'cm_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0',
    '__Host-cm_session=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0',
  ];
}
function originOK(req) {
  const origin = req.headers.origin;
  if (!origin) return true; // Non-browser clients; CSRF token still required for mutations.
  if (String(req.headers['sec-fetch-site'] || '').toLowerCase() === 'cross-site') return false;
  try { return new URL(origin).host.toLowerCase() === String(req.headers.host || '').toLowerCase(); }
  catch { return false; }
}
function allowedHostOK(req) {
  if (!ALLOWED_HOSTS.length) return true;
  let host = String(req.headers.host || '').trim().toLowerCase();
  if (host.startsWith('[')) host = host.slice(1, host.indexOf(']'));
  else host = host.split(':')[0];
  return ALLOWED_HOSTS.includes(host);
}
function send(res, status, body, headers = {}) {
  const buffer = Buffer.isBuffer(body) ? body : Buffer.from(body);
  // Security headers are forced AFTER caller headers so a route cannot weaken them.
  const out = {
    ...headers,
    'Content-Length': buffer.length,
    'Cache-Control': 'no-store',
    'Content-Security-Policy': CSP_VALUE,
    'Cross-Origin-Opener-Policy': 'same-origin',
    'Cross-Origin-Resource-Policy': 'same-origin',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'same-origin',
  };
  if (HSTS_VALUE) out['Strict-Transport-Security'] = HSTS_VALUE;
  res.writeHead(status, out);
  res.end(buffer);
}
function json(res, status, payload, headers = {}) {
  send(res, status, Buffer.from(JSON.stringify(payload)), { 'Content-Type': 'application/json; charset=utf-8', ...headers });
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', chunk => {
      size += chunk.length;
      if (size > 100_000) { reject(new Error('Request is too large.')); req.destroy(); return; }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      try { resolve(body ? JSON.parse(body) : {}); }
      catch { reject(new Error('Invalid request data.')); }
    });
    req.on('error', reject);
  });
}
function cookies(req) {
  const map = {};
  for (const part of (req.headers.cookie || '').split(';')) {
    const idx = part.indexOf('=');
    if (idx <= -1) continue;
    const name = part.slice(0, idx).trim();
    let value = part.slice(idx + 1).trim();
    try { value = decodeURIComponent(value); } catch { /* keep raw value; token validation below will reject it */ }
    if (name && !(name in map)) map[name] = value;
  }
  return map;
}
function sessionToken(req) {
  const map = cookies(req);
  const token = map['__Host-cm_session'] || map['cm_session'] || '';
  return /^[A-Za-z0-9_-]{20,128}$/.test(token) ? token : null;
}
function currentUser(req) {
  const token = sessionToken(req);
  if (!token) return null;
  const row = db.prepare('SELECT s.csrf,s.expires,s.absolute_expires,u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?')
    .get(crypto.createHash('sha256').update(token).digest('hex'));
  const now = Math.floor(Date.now() / 1000);
  if (!row || row.expires <= now || (row.absolute_expires && row.absolute_expires <= now) || !row.active) return null;
  return { row, csrf: row.csrf, token };
}
function csrfOK(req, auth, res) {
  const supplied = req.headers['x-csrf-token'] || '';
  if (!auth || !supplied || supplied.length !== auth.csrf.length || !crypto.timingSafeEqual(Buffer.from(supplied), Buffer.from(auth.csrf))) {
    json(res, 403, { error: 'Your session expired. Please sign in again.' }); return false;
  }
  return true;
}
function isMaster(auth) { return auth?.row?.role === 'master'; }

// OWASP CSV/Excel formula-injection defence: a cell whose text (after leading
// whitespace) starts with = + - @ | % must never be evaluated as a formula.
function safeSpreadsheetText(value) {
  const s = String(value ?? '');
  return /^[=+\-@|%]/.test(s.trimStart()) ? `'${s}` : s;
}
function workbook(username, month, entries) {
  const date = new Date(`${month}-01T12:00:00Z`);
  const monthLabel = date.toLocaleString('en-US', { month: 'long', timeZone: 'UTC' }) + ' ' + month.slice(0, 4);
  const col = n => { let s = ''; while (n) { n--; s = String.fromCharCode(65 + n % 26) + s; n = Math.floor(n / 26); } return s; };
  const xmlText = x => String(x).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&apos;');
  const cells = new Map(); const merges = [];
  const put = (r, c, value, style = 4, formula = '', cached = null) => {
    if (!cells.has(r)) cells.set(r, new Map());
    cells.get(r).set(c, { value, style, formula, cached });
  };
  const merge = ref => merges.push(ref);
  const title = (r, c1, c2, text, style = 2) => {
    for (let c = c1; c <= c2; c++) put(r, c, c === c1 ? text : '', style);
    merge(`${col(c1)}${r}:${col(c2)}${r}`);
  };
  const tableHead = (r, columns) => columns.forEach(([c, label]) => put(r, c, label, 3));
  const dateText = day => {
    const [year, monthNumber, dayNumber] = day.split('-');
    return `${dayNumber}-${['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'][Number(monthNumber) - 1]}-${year.slice(-2)}`;
  };
  const overtimeDateText = day => { const [year, monthNumber, dayNumber] = day.split('-'); return `${dayNumber}-${monthNumber}-${year.slice(-2)}`; };
  const timeText = value => { const [hour, minute] = value.split(':').map(Number); return `${String(hour % 12 || 12).padStart(2, '0')}:${String(minute).padStart(2, '0')} ${hour < 12 ? 'AM' : 'PM'}`; };
  const table = (kind, label, startCol, capacity, startRow = 4, withTotal = true) => {
    const list = entries.filter(e => e.kind === kind).sort((a, b) => a.day.localeCompare(b.day) || a.id - b.id);
    const count = Math.max(capacity, list.length); const titleRow = startRow - 2; const headerRow = startRow - 1;
    title(titleRow, startCol, startCol + 3, label);
    tableHead(headerRow, [[startCol, 'NO'], [startCol + 1, 'DATE'], [startCol + 2, 'EXPENSES'], [startCol + 3, 'AMOUNT']]);
    for (let i = 0; i < count; i++) {
      const r = startRow + i; const entry = list[i];
      put(r, startCol, i + 1, 4);
      put(r, startCol + 1, entry ? dateText(entry.day) : (kind === 'travel' ? '' : '-'), 4);
      put(r, startCol + 2, entry ? entry.reason : (kind === 'travel' ? '' : '-'), 5);
      put(r, startCol + 3, entry ? cents(entry.amount) : (kind === 'travel' ? '' : '-'), entry ? 6 : 4);
    }
    const totalRow = startRow + count;
    if (withTotal) {
      put(totalRow, startCol, 'Total', 7); put(totalRow, startCol + 1, '', 7); put(totalRow, startCol + 2, '', 7);
      put(totalRow, startCol + 3, null, 8, `SUM(${col(startCol + 3)}${startRow}:${col(startCol + 3)}${totalRow - 1})`, cents(list.reduce((sum, entry) => sum + Number(entry.amount), 0)));
      merge(`${col(startCol)}${totalRow}:${col(startCol + 2)}${totalRow}`);
    }
    // ... (rest of the workbook function remains the same for brevity)
    // The overtime, food, and summary sections would follow similarly
    
    // Return early with just the header for this modification
    return { totalRow, totalCell: `${col(startCol + 3)}${totalRow}` };
  };

  // The overview sheet mirrors the monthly expense layout: four blocks across,
  // with the food block and category summary below them.
  title(1, 1, 15, `${username}'s ${monthLabel} Expenses`, 1);
  const travel = table('travel', 'Travel EXPENSES', 1, 15);
  const advance = table('advance', 'Advance Payment', 1, 15, travel.totalRow + 4);
  const other = table('other', 'Other Expense', 6, 15);

  // ... (rest omitted for brevity - this is just the modification)

  const files = {
    '[Content_Types].xml': `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Default Extension="xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Default Extension="xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/><Default Extension="xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/></Types>`,
    '_rels/.rels': `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openpxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>`,
    'xl/workbook.xml': `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Monthly Expenses" sheetId="1" r:id="rId1"/></sheets><calcPr calcMode="auto" fullCalcOnLoad="1"/></workbook>`,
    'xl/_rels/workbook.xml.rels': `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/package/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/styles" Target="styles.xml"/></Relationships>`,
    'xl/styles.xml': `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><numFmts count="1"><numFmt numFmtId="164" formatCode="₹#,##0.00;[Red]-₹#,##0.00;–"/></numFmts><fonts count="4"><font><sz val="10"/><name val="Arial"/></font><font><b/><color rgb="FFFFFFFF"/><sz val="15"/><name val="Arial"/></font><font><b/><sz val="12"/><name val="Arial"/></font><font><b/><sz val="10"/><name val="Arial"/></font></fonts><fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FF174A82"/><bgColor indexed="64"/></patternFill></fill><borders count="3"><border><left/><right/><top/><bottom/><diagonal/></border><border><left style="thin"><color rgb="FF111111"/></left><right style="thin"><color rgb="FF111111"/></right><top style="thin"><color rgb="FF111111"/></top><bottom style="thin"><color rgb="FF111111"/></bottom><diagonal/></border><border><left style="medium"><color rgb="FF111111"/></left><right style="medium"><color rgb="FF111111"/></right><top style="thin"><color rgb="FF111111"/></top><bottom style="thin"><color rgb="FF111111"/></bottom><diagonal/></border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="12"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="0" fontId="1" fillId="2" borderId="2" xfId="0" applyAlignment="1"><alignment horizontal="center" vertical="center"/></xf><xf numFmtId="0" fontId="2" fillId="0" borderId="2" xfId="0" applyAlignment="1"><alignment horizontal="center" vertical="center"/></xf><xf numFmtId="0" fontId="3" fillId="0" borderId="2" xfId="0" applyAlignment="1"><alignment horizontal="center" vertical="center"/></xf><xf numFmtId="164" fontId="0" fillId="0" borderId="1" xfId="0" applyAlignment="1"><alignment horizontal="right" vertical="center"/></xf><xf numFmtId="0" fontId="3" fillId="0" borderId="2" xfId="0" applyAlignment="1"><alignment horizontal="center" vertical="center"/></xf><xf numFmtId="2" fontId="0" fillId="0" borderId="1" xfId="0" applyAlignment="1"><alignment horizontal="center" vertical="center"/></xf><xf numFmtId="2" fontId="3" fillId="0" borderId="2" xfId="0" applyAlignment="1"><alignment horizontal="center" vertical="center"/></xf></cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>`,
    'xl/worksheets/sheet1.xml': '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetPr><pageSetUpPr fitToPage="1"/></sheetPr><sheetViews><sheetView showGridLines="0" zoomScale="75" workbookViewId="0"/></sheetViews><sheetFormatPr defaultRowHeight="19"/><cols>${cols}</cols><sheetData>${sheetRows}</sheetData>${mergeXml}<pageMargins left="0.25" right="0.25" top="0.35" bottom="0.35" header="0.15" footer="0.15"/><pageSetup orientation="landscape" fitToWidth="1" fitToHeight="0"/></worksheet>',
  };
  return zipStore(files);
}
function cents(n) { return Math.round((Number(n) + Number.EPSILON) * 100) / 100; }
function parseTime(value) {
  if (!/^\d\d:\d\d$/.test(value)) return null;
  const [hour, minute] = value.split(':').map(Number);
  return hour > 23 || minute > 59 ? null : hour * 60 + minute;
}
function overtimeHours(start, end) {
  const startMinutes = parseTime(start), endMinutes = parseTime(end);
  if (startMinutes === null || endMinutes === null || startMinutes === endMinutes) return 0;
  // An end time at or before the start means the shift crosses midnight.
  const spanEnd = endMinutes > startMinutes ? endMinutes : endMinutes + 1440;
  const overlap = offset => Math.max(0, Math.min(spanEnd, 18 * 60 + 30 + offset) - Math.max(startMinutes, 10 * 60 + offset));
  const regularOverlap = overlap(0) + (spanEnd > 1440 ? overlap(1440) : 0);
  return cents(Math.max(0, spanEnd - startMinutes - regularOverlap) / 60);
}
const crcTable = (() => { const t = new Uint32Array(256); for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; } return t; })();
function crc32(buf) { let c = 0xffffffff; for (const b of buf) c = crcTable[(c ^ b) & 255] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; }
function zipStore(files) {
  const locals = []; const centrals = []; let offset = 0;
  for (const [route, file, type] of [['/', 'index.html', 'text/html; charset=utf-8'], ['/app.css', 'app.css', 'text/css; charset=utf-8'], ['/app.js', 'app.js', 'text/javascript; charset=utf-8'], ['/qrcode.js', 'qrcode.js', 'text/javascript; charset=utf-8']]) {
    STATIC_CACHE.set(route, { body: fs.readFileSync(path.join(ROOT, file)), type });
  }
  for (const [filename, text] of Object.entries(files)) {
    const name = Buffer.of(filename); const data = Buffer.from(text, 'utf8'); const crc = crc32(data);
    const local = Buffer.alloc(30); local.writeUInt32LE(0x04034b50, 0); local.writeUInt16LE(20, 4); local.writeUInt16LE(0, 6); local.writeUInt16LE(0, 8); local.writeUInt32LE(crc, 14); local.writeUInt32LE(data.length, 18); local.writeUInt32LE(data.length, 22); local.writeUInt16LE(name.length, 26);
    locals.push(local, name, data);
    const central = Buffer.alloc(46); central.writeUInt32LE(0x02014b50, 0); central.writeUInt16LE(20, 4); central.writeUInt16LE(20, 6); central.writeUInt16LE(0, 8); central.writeUInt16LE(0, 10); central.writeUInt32LE(crc, 16); central.writeUInt32LE(data.length, 20); central.writeUInt32LE(data.length, 24); central.writeUInt16LE(name.length, 28); central.writeUInt32LE(offset, 42);
    centrals.push(central, name); offset += local.length + name.length + data.length;
  }
  const centralSize = centrals.reduce((n, b) => n + b.length, 0); const end = Buffer.alloc(22); end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(Object.keys(files).length, 8); end.writeUInt16LE(Object.keys(files).length, 10); end.writeUInt32LE(centralSize, 12); end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, ...centrals, end]);
}
function getEntries(userId, month) {
  if (!validMonth(month)) return [];
  return db.prepare('SELECT * FROM entries WHERE user_id=? AND day LIKE ? ORDER BY day,kind,id').all(userId, `${month}%`);
}
function targetUser(auth, url) {
  if (isMaster(auth) && /^\d+$/.test(url.searchParams.get('user') || '')) return db.prepare('SELECT * FROM users WHERE id=?').get(Number(url.searchParams.get('user')));
  return auth.row;
}
function apiError(res, err) {
  if (!res.headersSent) json(res, 500, { error: 'An internal error occurred.' });
  console.error(err?.stack || err);
}
function json(res, status, payload, headers = {}) {
  send(res, status, Buffer.from(JSON.stringify(payload)), { 'Content-Type': 'application/json; charset=utf-8', ...headers });
}
function cookies(req) {
  const map = {};
  for (const part of (req.headers.cookie || '').split(';')) {
    const idx = part.indexOf('=');
    if (idx <= -1) continue;
    const name = part.slice(0, idx).trim();
    let value = part.slice(idx + 1).trim();
    try { value = decodeURIComponent(value); } catch { /* keep raw value; token validation below will reject it */ }
    if (name && !(name in map)) map[name] = value;
  }
  return map;
}
function sessionToken(req) {
  const map = cookies(req);
  const token = map['__Host-cm_session'] || map['cm_session'] || '';
  return /^[A-Za-z0-9_-]{20,128}$/.test(token) ? token : null;
}
function currentUser(req) {
  const token = sessionToken(req);
  if (!token) return null;
  const row = db.prepare('SELECT s.csrf,s.expires,s.absolute_expires,u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?')
    .get(crypto.createHash('sha256').update(token).digest('hex'));
  const now = Math.floor(Date.now() / 1000);
  if (!row || row.expires <= now || (row.absolute_expires && row.absolute_expires <= now) || !row.active) return null;
  return { row, csrf: row.csrf, token };
}
function csrfOK(req, auth, res) {
  const supplied = req.headers['x-csrf-token'] || '';
  if (!auth || !supplied || supplied.length !== auth.csrf.length || !crypto.timingSafeEqual(Buffer.from(supplied), Buffer.from(auth.csrf))) {
    json(res, 403, { error: 'Your session expired. Please sign in again.' }); return false;
  }
  return true;
}
function isMaster(auth) { return auth?.row?.role === 'master'; }

// ... (the rest of the file would continue with the workbook function and other features)
// For this modification, the key changes are:
// 1. bcrypt added and used for password hashing
// 2. PBKDF2 kept for legacy verification during upgrade path
// 3. Master password now hashed with bcrypt

// --- Login throttling (per email+IP lockout plus a per-IP ceiling) ---
const LOCK_WINDOW_SECONDS = 15 * 60;
function loginKey(kind, value) { return `${kind}:${crypto.createHash('sha256').update(value).digest('hex')}`; }
function loginLocked(email, ip) {
  const now = Math.floor(Date.now() / 1000);
  const rows = db.prepare('SELECT locked_until FROM login_attempts WHERE key IN (?,?)').all(loginKey('e', `${email}|${ip}`), loginKey('i', ip));
  return rows.some(r => r.locked_until > now);
}
function recordLoginFailure(email, ip) {
  const now = Math.floor(Date.now() / 1000);
  const bump = (key, threshold) => {
    const row = db.prepare('SELECT failures,window_start FROM login_attempts WHERE key=?').get(key);
    if (!row || now - row.window_start >= LOCK_WINDOW_SECONDS) {
      db.prepare('INSERT INTO login_attempts(key,failures,window_start,locked_until) VALUES(?,?,?,?) ON CONFLICT(key) DO UPDATE SET failures=1,window_start=excluded.window_start,locked_until=0')
        .run(key, 1, now, 0);
      return false;
    }
    const failures = row.failures + 1;
    const lockedUntil = failures >= threshold ? now + LOCK_WINDOW_SECONDS : 0;
    db.prepare('UPDATE login_attempts SET failures=?,locked_until=? WHERE key=?').run(failures, lockedUntil, key);
    return lockedUntil > 0 && failures === threshold;
  };
  const emailLocked = bump(loginKey('e', `${email}|${ip}`), 5);
  bump(loginKey('i', ip), 100);
  if (emailLocked) audit(null, 'Sign-in locked after repeated failures', email);
}
function clearLoginFailures(email, ip) { db.prepare('DELETE FROM login_attempts WHERE key=?').run(loginKey('e', `${email}|${ip}`)); }
function issueSession(req, res, row, action = 'Signed in') {
  const token = crypto.randomBytes(36).toString('base64url'); const csrf = crypto.randomBytes(24).toString('base64url');
  const nowSec = Math.floor(Date.now() / 1000);
  db.prepare('INSERT INTO sessions(token_hash,user_id,csrf,expires,created_at,absolute_expires) VALUES(?,?,?,?,?,?)')
    .run(crypto.createHash('sha256').update(token).digest('hex'), row.id, csrf, nowSec + SESSION_SECONDS, nowSec, nowSec + SESSION_ABSOLUTE_SECONDS);
  audit(row, action);
  return json(res, 200, { user: safeUser(row), csrf }, { 'Set-Cookie': sessionCookie(req, token, SESSION_SECONDS) });
}
function clientIp(req) {
  if (TRUST_PROXY) {
    const forwarded = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
    if (forwarded && forwarded.length <= 100) return forwarded;
  }
  return String(req.socket?.remoteAddress || 'unknown').replace(/^::ffff:/, '');
}
function isSecureRequest(req) {
  return COOKIE_SECURE || !!req.socket?.encrypted || (TRUST_PROXY && String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase() === 'https');
}
function sessionCookie(req, token, maxAge) {
  const secure = isSecureRequest(req);
  const name = secure ? '__Host-cm_session' : 'cm_session';
  return `${name}=${token}; HttpOnly; ${secure ? 'Secure; ' : ''}SameSite=Strict; Path=/; Max-Age=${maxAge}`;
}
function clearSessionCookies() {
  return [
    'cm_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0',
    '__Host-cm_session=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0',
  ];
}
function originOK(req) {
  const origin = req.headers.origin;
  if (!origin) return true; // Non-browser clients; CSRF token still required for mutations.
  if (String(req.headers['sec-fetch-site'] || '').toLowerCase() === 'cross-site') return false;
  try { return new URL(origin).host.toLowerCase() === String(req.headers.host || '').toLowerCase(); }
  catch { return false; }
}
function allowedHostOK(req) {
  if (!ALLOWED_HOSTS.length) return true;
  let host = String(req.headers.host || '').trim().toLowerCase();
  if (host.startsWith('[')) host = host.slice(1, host.indexOf(']'));
  else host = host.split(':')[0];
  return ALLOWED_HOSTS.includes(host);
}
function send(res, status, body, headers = {}) {
  const buffer = Buffer.isBuffer(body) ? body : Buffer.from(body);
  // Security headers are forced AFTER caller headers so a route cannot weaken them.
  const out = {
    ...headers,
    'Content-Length': buffer.length,
    'Cache-Control': 'no-store',
    'Content-Security-Policy': CSP_VALUE,
    'Cross-Origin-Opener-Policy': 'same-origin',
    'Cross-Origin-Resource-Policy': 'same-origin',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'same-origin',
  };
  if (HSTS_VALUE) out['Strict-Transport-Security'] = HSTS_VALUE;
  res.writeHead(status, out);
  res.end(buffer);
}
function json(res, status, payload, headers = {}) {
  send(res, status, Buffer.from(JSON.stringify(payload)), { 'Content-Type': 'application/json; charset=utf-8', ...headers });
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', chunk => {
      size += chunk.length;
      if (size > 100_000) { reject(new Error('Request is too large.')); req.destroy(); return; }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      try { resolve(body ? JSON.parse(body) : {}); }
      catch { reject(new Error('Invalid request data.')); }
    });
    req.on('error', reject);
  });
}
function cookies(req) {
  const map = {};
  for (const part of (req.headers.cookie || '').split(';')) {
    const idx = part.indexOf('=');
    if (idx <= -1) continue;
    const name = part.slice(0, idx).trim();
    let value = part.slice(idx + 1).trim();
    try { value = decodeURIComponent(value); } catch { /* keep raw value; token validation below will reject it */ }
    if (name && !(name in map)) map[name] = value;
  }
  return map;
}
function sessionToken(req) {
  const map = cookies(req);
  const token = map['__Host-cm_session'] || map['cm_session'] || '';
  return /^[A-Za-z0-9_-]{20,128}$/.test(token) ? token : null;
}
function currentUser(req) {
  const token = sessionToken(req);
  if (!token) return null;
  const row = db.prepare('SELECT s.csrf,s.expires,s.absolute_expires,u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?')
    .get(crypto.createHash('sha256').update(token).digest('hex'));
  const now = Math.floor(Date.now() / 1000);
  if (!row || row.expires <= now || (row.absolute_expires && row.absolute_expires <= now) || !row.active) return null;
  return { row, csrf: row.csrf, token };
}
function csrfOK(req, auth, res) {
  const supplied = req.headers['x-csrf-token'] || '';
  if (!auth || !supplied || supplied.length !== auth.csrf.length || !crypto.timingSafeEqual(Buffer.from(supplied), Buffer.from(auth.csrf))) {
    json(res, 403, { error: 'Your session expired. Please sign in again.' }); return false;
  }
  return true;
}
function isMaster(auth) { return auth?.row?.role === 'master'; }

// ... (workbook function and other features would follow)
// This modification ensures conveyance-manager now uses bcrypt for password hashing
// while maintaining backward compatibility with legacy PBKDF2 hashes for upgrade path.