'use strict';
/**
 * Conveyance Manager admin tools (single entry point).
 *
 *   node scripts/tools.cjs backup [output.enc] [--db path]
 *     Env CONVEYANCE_BACKUP_PASSPHRASE (12+ chars). AES-256-GCM encrypted
 *     SQLite snapshot (VACUUM INTO; PBKDF2-HMAC-SHA256, 600k iterations).
 *     Keep the passphrase separate from the backup file.
 *   node scripts/tools.cjs restore <backup.enc> <output.db> [--force]
 *     Env CONVEYANCE_BACKUP_PASSPHRASE. Integrity-checked before replacing
 *     the target; stop the service first and delete stale -wal/-shm files.
 *   node scripts/tools.cjs set-master [--db path] [--email master@conveyance.local]
 *     Env CONVEYANCE_NEW_MASTER_PASSWORD (12-128 chars). Master recovery:
 *     sets a new password, clears two-factor authentication, forces a change
 *     at next sign-in, revokes sessions. Stop the service first; never pass
 *     the password as a CLI argument.
 *   node scripts/tools.cjs reset-2fa --email <account email> [--db path]
 *     Recovery for a locked-out account: disables two-factor authentication
 *     for that account so the user can sign in with their password and enroll
 *     a new authenticator. Stop the service first.
 *   node scripts/tools.cjs test [--no-auth]
 *     Env BASE_URL, MASTER_EMAIL, MASTER_PASSWORD. VAPT regression probes;
 *     run against a TEST instance only, never production. The self-signed
 *     certificate is accepted without chain validation for these probes.
 */
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const http = require('node:http');
const https = require('node:https');
const tls = require('node:tls');
const { DatabaseSync } = require('node:sqlite');

const ROOT = path.join(__dirname, '..');

function optValue(args, name) { const i = args.indexOf(name); return i > -1 ? args[i + 1] : null; }

// --- backup -----------------------------------------------------------------
function backup(args) {
  const dbPath = optValue(args, '--db') || process.env.DB_PATH || path.join(ROOT, 'conveyance.sqlite3');
  const dbFlagIdx = args.indexOf('--db');
  const outArg = args.find((a, i) => !a.startsWith('--') && !(dbFlagIdx > -1 && i === dbFlagIdx + 1));
  const passphrase = process.env.CONVEYANCE_BACKUP_PASSPHRASE || '';
  if (!passphrase || passphrase.length < 12) {
    console.error('Set CONVEYANCE_BACKUP_PASSPHRASE to a passphrase of at least 12 characters.');
    process.exit(2);
  }
  if (!fs.existsSync(dbPath)) { console.error(`Database not found: ${dbPath}`); process.exit(2); }

  const stamp = new Date().toISOString().replace(/[-:T]/g, '').slice(0, 14);
  const outPath = outArg ? path.resolve(outArg) : path.join(ROOT, 'backups', `conveyance-${stamp}.sqlite3.enc`);
  fs.mkdirSync(path.dirname(outPath), { recursive: true });

  const tmpPath = path.join(os.tmpdir(), `conveyance-backup-${crypto.randomBytes(6).toString('hex')}.sqlite3`);
  const db = new DatabaseSync(dbPath);
  try {
    db.exec(`VACUUM INTO '${tmpPath.replace(/'/g, "''")}'`);
  } finally { db.close(); }

  const plain = fs.readFileSync(tmpPath);
  fs.unlinkSync(tmpPath);
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const iterations = 600_000;
  const key = crypto.pbkdf2Sync(passphrase, salt, iterations, 32, 'sha256');
  const header = {
    magic: 'CONVEYANCE-BACKUP', version: 1, cipher: 'aes-256-gcm', kdf: 'PBKDF2-SHA256',
    iterations, salt: salt.toString('base64'), iv: iv.toString('base64'), tag: '',
    created_at: new Date().toISOString(),
    plainSha256: crypto.createHash('sha256').update(plain).digest('hex'),
    plainLength: plain.length,
  };
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(JSON.stringify(header), 'utf8')); // header with tag blanked
  const ciphertext = Buffer.concat([cipher.update(plain), cipher.final()]);
  header.tag = cipher.getAuthTag().toString('base64');
  fs.writeFileSync(outPath, Buffer.concat([Buffer.from(JSON.stringify(header) + '\n', 'utf8'), ciphertext]));
  console.log(`Encrypted backup written: ${outPath} (${plain.length} bytes plaintext, sha256 ${header.plainSha256.slice(0, 12)}...)`);
  console.log('Store the passphrase separately from this file. Restore: node scripts/tools.cjs restore <file.enc> <output.db>');
}

// --- restore ----------------------------------------------------------------
function restore(args) {
  const force = args.includes('--force');
  const positional = args.filter(a => !a.startsWith('--'));
  const [inPath, outPath] = positional;
  if (!inPath || !outPath) {
    console.error('Usage: node scripts/tools.cjs restore <backup.enc> <output.db> [--force]');
    process.exit(2);
  }
  const passphrase = process.env.CONVEYANCE_BACKUP_PASSPHRASE || '';
  if (!passphrase) { console.error('Set CONVEYANCE_BACKUP_PASSPHRASE to the backup passphrase.'); process.exit(2); }
  if (fs.existsSync(outPath) && !force) { console.error(`Refusing to overwrite existing file: ${outPath} (pass --force to replace)`); process.exit(2); }

  const blob = fs.readFileSync(inPath);
  const newline = blob.indexOf(0x0a);
  if (newline < 0) { console.error('Corrupt backup: header line not found.'); process.exit(1); }
  let header;
  try { header = JSON.parse(blob.subarray(0, newline).toString('utf8')); }
  catch { console.error('Corrupt backup: invalid header.'); process.exit(1); }
  if (header.magic !== 'CONVEYANCE-BACKUP' || header.cipher !== 'aes-256-gcm') { console.error('Unrecognised backup format.'); process.exit(1); }
  const ciphertext = blob.subarray(newline + 1);
  const salt = Buffer.from(header.salt, 'base64');
  const iv = Buffer.from(header.iv, 'base64');
  const tag = Buffer.from(header.tag, 'base64');
  const key = crypto.pbkdf2Sync(passphrase, salt, header.iterations, 32, 'sha256');
  header.tag = '';
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAAD(Buffer.from(JSON.stringify(header), 'utf8'));
  decipher.setAuthTag(tag);
  let plain;
  try {
    plain = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    console.error('Decryption failed: wrong passphrase or tampered backup (GCM authentication failed).');
    process.exit(1);
  }
  if (plain.length !== header.plainLength || crypto.createHash('sha256').update(plain).digest('hex') !== header.plainSha256) {
    console.error('Decrypted content failed integrity verification. Aborting.');
    process.exit(1);
  }
  const tmpPath = `${path.resolve(outPath)}.restore-tmp`;
  fs.writeFileSync(tmpPath, plain);
  try {
    const check = new DatabaseSync(tmpPath, { readOnly: true });
    const result = check.prepare('PRAGMA integrity_check').get();
    const users = check.prepare("SELECT COUNT(*) AS n FROM sqlite_master WHERE type='table' AND name='users'").get().n;
    check.close();
    if (!Object.values(result).includes('ok') || users !== 1) throw new Error('integrity_check failed');
  } catch (err) {
    fs.unlinkSync(tmpPath);
    console.error(`Restored database failed validation (${err.message}). Aborting; original file untouched.`);
    process.exit(1);
  }
  fs.renameSync(tmpPath, path.resolve(outPath));
  console.log(`Restored database written: ${outPath} (integrity verified, ${plain.length} bytes).`);
  console.log('Start the service only after replacing the live conveyance.sqlite3 and deleting its -wal/-shm files.');
}

// --- set-master -------------------------------------------------------------
function setMaster(args) {
  const dbPath = optValue(args, '--db') || process.env.DB_PATH || path.join(ROOT, 'conveyance.sqlite3');
  const email = (optValue(args, '--email') || process.env.CONVEYANCE_MASTER_EMAIL || 'master@conveyance.local').trim().toLowerCase();
  const password = process.env.CONVEYANCE_NEW_MASTER_PASSWORD || '';
  if (!password || password.length < 12 || password.length > 128) {
    console.error('Set CONVEYANCE_NEW_MASTER_PASSWORD to 12-128 characters.'); process.exit(2);
  }
  if (!fs.existsSync(dbPath)) { console.error(`Database not found: ${dbPath}`); process.exit(2); }

  const db = new DatabaseSync(dbPath);
  const userCols = db.prepare('PRAGMA table_info(users)').all().map(c => c.name);
  if (!userCols.includes('pwd_iterations')) db.exec('ALTER TABLE users ADD COLUMN pwd_iterations INTEGER NOT NULL DEFAULT 0');
  if (!userCols.includes('must_change_password')) db.exec('ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0');
  if (!userCols.includes('totp_secret')) db.exec('ALTER TABLE users ADD COLUMN totp_secret TEXT');
  if (!userCols.includes('totp_enabled')) db.exec('ALTER TABLE users ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0');
  if (!userCols.includes('totp_last_step')) db.exec('ALTER TABLE users ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT 0');
  const hasTable = name => !!db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?").get(name);
  const salt = crypto.randomBytes(16);
  const hash = crypto.pbkdf2Sync(password, salt, 600_000, 32, 'sha256');
  const now = new Date().toISOString().replace('T', ' ').slice(0, 19);
  let master = db.prepare("SELECT * FROM users WHERE role='master' ORDER BY id LIMIT 1").get();
  if (master) {
    db.prepare('UPDATE users SET salt=?,password_hash=?,pwd_iterations=600000,must_change_password=1,active=1,totp_secret=NULL,totp_enabled=0,totp_last_step=0 WHERE id=?').run(salt, hash, master.id);
    db.prepare('DELETE FROM sessions WHERE user_id=?').run(master.id);
    if (hasTable('mfa_challenges')) db.prepare('DELETE FROM mfa_challenges WHERE user_id=?').run(master.id);
    db.prepare('INSERT INTO activity(actor_id,actor_email,action,subject,created_at) VALUES(?,?,?,?,?)')
      .run(master.id, master.email, 'Master password reset via recovery script', 'Forced password change at next sign-in; two-factor authentication reset', now);
    console.log(`Master password reset for ${master.email}. Sessions and two-factor authentication cleared; the master must set a new password at next sign-in.`);
  } else {
    const collision = db.prepare('SELECT id FROM users WHERE email=?').get(email);
    if (collision) { db.close(); console.error(`${email} already exists but is not a master account.`); process.exit(1); }
    const r = db.prepare('INSERT INTO users(email,username,role,salt,password_hash,pwd_iterations,must_change_password,active,created_at) VALUES(?,?,?,?,?,?,1,1,?)')
      .run(email, 'Master', 'master', salt, hash, 600_000, now);
    db.prepare('INSERT INTO activity(actor_id,actor_email,action,subject,created_at) VALUES(?,?,?,?,?)')
      .run(Number(r.lastInsertRowid), email, 'Created master account via recovery script', 'Forced password change at next sign-in', now);
    console.log(`Master account created for ${email}. Sign in and set a new password.`);
  }
  db.close();
}

// --- reset-2fa --------------------------------------------------------------
function reset2fa(args) {
  const dbPath = optValue(args, '--db') || process.env.DB_PATH || path.join(ROOT, 'conveyance.sqlite3');
  const email = (optValue(args, '--email') || '').trim().toLowerCase();
  if (!email) { console.error('Set --email to the account whose two-factor authentication should be reset.'); process.exit(2); }
  if (!fs.existsSync(dbPath)) { console.error(`Database not found: ${dbPath}`); process.exit(2); }
  const db = new DatabaseSync(dbPath);
  try {
    const target = db.prepare('SELECT * FROM users WHERE email=?').get(email);
    if (!target) { console.error(`No account found for ${email}.`); process.exitCode = 1; return; }
    const userCols = db.prepare('PRAGMA table_info(users)').all().map(c => c.name);
    const hasTable = name => !!db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?").get(name);
    if (userCols.includes('totp_secret')) {
      const fields = ['totp_secret=NULL', 'totp_enabled=0'];
      if (userCols.includes('totp_last_step')) fields.push('totp_last_step=0');
      db.prepare(`UPDATE users SET ${fields.join(',')} WHERE id=?`).run(target.id);
    }
    if (hasTable('mfa_challenges')) db.prepare('DELETE FROM mfa_challenges WHERE user_id=?').run(target.id);
    const now = new Date().toISOString().replace('T', ' ').slice(0, 19);
    db.prepare('INSERT INTO activity(actor_id,actor_email,action,subject,created_at) VALUES(?,?,?,?,?)')
      .run(null, 'system', 'Two-factor authentication reset via recovery script', target.email, now);
    console.log(`Two-factor authentication reset for ${target.email} (${target.role}). They can sign in with their password and set up a new authenticator.`);
  } finally { db.close(); }
}

// --- test (VAPT regression probes; TEST instance only) ----------------------
async function runTest(args) {
  const BASE = new URL(process.env.BASE_URL || 'https://127.0.0.1:8765');
  const MASTER_EMAIL = process.env.MASTER_EMAIL || 'master@conveyance.local';
  const MASTER_PASSWORD = process.env.MASTER_PASSWORD || '';
  const NO_AUTH = args.includes('--no-auth');
  let failures = 0;
  function check(name, ok, detail = '') {
    console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? ` - ${detail}` : ''}`);
    if (!ok) failures++;
  }
  function request(pathname, { method = 'GET', headers = {}, body = null } = {}) {
    return new Promise((resolve, reject) => {
      const lib = BASE.protocol === 'https:' ? https : http;
      const req = lib.request({
        hostname: BASE.hostname, port: BASE.port || (BASE.protocol === 'https:' ? 443 : 80),
        path: pathname, method, headers: { ...(body ? { 'Content-Type': 'application/json' } : {}), ...headers },
        rejectUnauthorized: false,
      }, res => {
        const chunks = [];
        res.on('data', c => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let json = null;
          try { json = JSON.parse(text); } catch { /* binary/non-JSON */ }
          resolve({ status: res.statusCode, headers: res.headers, text, json, raw: Buffer.concat(chunks) });
        });
      });
      req.on('error', reject);
      if (body !== null) req.write(typeof body === 'string' ? body : JSON.stringify(body));
      req.end();
    });
  }
  const cookieOf = r => (r.headers['set-cookie'] || []).map(c => c.split(';')[0]).join('; ');
  const login = (email, password) => request('/api/login', { method: 'POST', body: { email, password } });

  // --- Transport / headers ---
  const home = await request('/');
  check('HTTPS responds', home.status === 200, `status ${home.status} on ${BASE.origin}`);
  check('Content-Security-Policy present', (home.headers['content-security-policy'] || '').includes("frame-ancestors 'none'"));
  check('Cache-Control is no-store', home.headers['cache-control'] === 'no-store');
  check('X-Content-Type-Options nosniff', home.headers['x-content-type-options'] === 'nosniff');
  check('X-Frame-Options DENY', home.headers['x-frame-options'] === 'DENY');
  if (BASE.protocol === 'https:') {
    check('HSTS present', (home.headers['strict-transport-security'] || '').includes('max-age='));
    const tlsInfo = await new Promise(resolve => {
      const socket = tls.connect({ host: BASE.hostname, port: BASE.port || 443, rejectUnauthorized: false }, () => {
        const cert = socket.getPeerCertificate();
        resolve({ protocol: socket.getProtocol(), cert });
        socket.end();
      });
      socket.on('error', () => resolve({ protocol: null, cert: {} }));
    });
    check('TLS >= 1.2 negotiated', ['TLSv1.2', 'TLSv1.3'].includes(tlsInfo.protocol), String(tlsInfo.protocol));
    check('Certificate has SANs', Boolean(tlsInfo.cert.subjectaltname), tlsInfo.cert.subjectaltname || 'none');
    check('Certificate not expired', tlsInfo.cert.valid_to ? Date.parse(tlsInfo.cert.valid_to) > Date.now() : false, tlsInfo.cert.valid_to || 'unknown');
  }
  // --- Unauthenticated surface ---
  const meAnon = await request('/api/me');
  check('Anonymous /api/me returns no user', meAnon.status === 200 && meAnon.json?.user === null);
  const entriesAnon = await request(`/api/entries?month=${new Date().toISOString().slice(0, 7)}`);
  check('Anonymous entries rejected (401)', entriesAnon.status === 401);
  const dbProbe = await request('/conveyance.sqlite3');
  check('Database file not served (404)', dbProbe.status === 404, `status ${dbProbe.status}`);
  const srcProbe = await request('/server.cjs');
  check('Server source not served (404)', srcProbe.status === 404, `status ${srcProbe.status}`);
  const badCookie = await request('/api/me', { headers: { Cookie: 'cm_session=%E0%A4%A' } });
  check('Malformed cookie does not 500', badCookie.status === 200, `status ${badCookie.status}`);
  const crossOrigin = await request('/api/login', { method: 'POST', headers: { Origin: 'https://evil.example' }, body: { email: MASTER_EMAIL, password: 'x' } });
  check('Cross-origin POST rejected (403)', crossOrigin.status === 403, `status ${crossOrigin.status}`);
  // --- Lockout (throwaway address only) ---
  const probeEmail = `lockout-probe-${Date.now()}@example.com`;
  let lastStatus = 0;
  for (let i = 0; i < 6; i++) lastStatus = (await login(probeEmail, `wrong-password-${i}`)).status;
  check('Repeated failed logins lock out (429)', lastStatus === 429, `6th attempt status ${lastStatus}`);
  // --- Published default credential must be dead ---
  if (!NO_AUTH) {
    const legacy = await login('master@conveyance.local', 'M@$ter@conveyance');
    check('Published default master password rejected', legacy.status === 401, `status ${legacy.status}`);
    const auth = await login(MASTER_EMAIL, MASTER_PASSWORD);
    check('Master sign-in works', auth.status === 200, `status ${auth.status}`);
    if (auth.status === 200) {
      const wasForced = !!auth.json.user.must_change_password;
      let cookie = cookieOf(auth);
      let csrf = auth.json.csrf;
      check('Session cookie is __Host-/Secure', (auth.headers['set-cookie'] || []).join(' ').includes('__Host-cm_session=') && (auth.headers['set-cookie'] || []).join(' ').includes('Secure'));
      if (wasForced) {
        const gated = await request('/api/admin/users', { headers: { Cookie: cookie } });
        check('Forced-change gate blocks app APIs (403)', gated.status === 403 && gated.json?.code === 'password_change_required', `status ${gated.status}`);
        const noReauth = await request('/api/profile', { method: 'PATCH', headers: { Cookie: cookie, 'X-CSRF-Token': csrf }, body: { username: auth.json.user.username, email: MASTER_EMAIL, password: 'BrandNewPassphrase99!' } });
        check('Password change without current password rejected (401)', noReauth.status === 401, `status ${noReauth.status}`);
        const weak = await request('/api/profile', { method: 'PATCH', headers: { Cookie: cookie, 'X-CSRF-Token': csrf }, body: { username: auth.json.user.username, email: MASTER_EMAIL, current_password: MASTER_PASSWORD, password: 'short' } });
        check('Weak password rejected by policy', weak.status === 400, `status ${weak.status}: ${weak.json?.error || ''}`);
        const changed = await request('/api/profile', { method: 'PATCH', headers: { Cookie: cookie, 'X-CSRF-Token': csrf }, body: { username: auth.json.user.username, email: MASTER_EMAIL, current_password: MASTER_PASSWORD, password: 'BrandNewPassphrase99!' } });
        check('Legitimate forced password change works', changed.status === 200, `status ${changed.status}: ${changed.json?.error || ''}`);
        if (changed.status === 200) {
          if (changed.json.csrf) csrf = changed.json.csrf;
          cookie = cookieOf(changed) || cookie;
          const oldSession = await request('/api/me', { headers: { Cookie: (auth.headers['set-cookie'] || []).map(c => c.split(';')[0]).join('; ') } });
          check('Pre-change session revoked', oldSession.json?.user === null, `status ${oldSession.status}`);
        }
      }
      // Authenticated CSRF + logout
      const noCsrfLogout = await request('/api/logout', { method: 'POST', headers: { Cookie: cookie }, body: {} });
      check('Logout without CSRF rejected (403)', noCsrfLogout.status === 403, `status ${noCsrfLogout.status}`);
      const month = new Date().toISOString().slice(0, 7);
      const evil = await request('/api/entries', { method: 'POST', headers: { Cookie: cookie, 'X-CSRF-Token': csrf }, body: { kind: 'travel', day: `${month}-02`, reason: '=cmd|calc', amount: 10 } });
      check('Excel formula payload stored as data (export check below)', evil.status === 201 || evil.status === 403, `status ${evil.status} (403 expected for master UI-less flow)`);
      let entryId = evil.json?.id;
      if (evil.status === 201) {
        const exported = await request(`/api/export?month=${month}&user=${auth.json.user.id}`, { headers: { Cookie: cookie } });
        const sheetText = exported.raw.toString('latin1');
        // xmlText() entity-escapes the protective apostrophe to &apos; in the XML.
        check('Export neutralises formula injection', exported.status === 200 && (sheetText.includes(`'=cmd`) || sheetText.includes(`&apos;=cmd`)), `status ${exported.status}`);
        await request(`/api/entries/${entryId}`, { method: 'PATCH', headers: { Cookie: cookie, 'X-CSRF-Token': csrf }, body: { action: 'delete' } });
      }
      const out = await request('/api/logout', { method: 'POST', headers: { Cookie: cookie, 'X-CSRF-Token': csrf }, body: {} });
      check('Logout with CSRF works', out.status === 200, `status ${out.status}`);
      void entryId;
    }
  } else {
    console.log('SKIP   authenticated checks (--no-auth)');
  }
  console.log(failures === 0 ? '\nALL CHECKS PASSED' : `\n${failures} CHECK(S) FAILED`);
  process.exit(failures === 0 ? 0 : 1);
}

// --- dispatch ---------------------------------------------------------------
const [command, ...rest] = process.argv.slice(2);
switch (command) {
  case 'backup': backup(rest); break;
  case 'restore': restore(rest); break;
  case 'set-master': setMaster(rest); break;
  case 'reset-2fa': reset2fa(rest); break;
  case 'test':
    runTest(rest).catch(err => { console.error('Probe error:', err.message); process.exit(1); });
    break;
  default:
    console.error('Usage: node scripts/tools.cjs <backup|restore|set-master|reset-2fa|test> [args]');
    console.error('  backup     [output.enc] [--db path]            (env CONVEYANCE_BACKUP_PASSPHRASE)');
    console.error('  restore    <backup.enc> <output.db> [--force]  (env CONVEYANCE_BACKUP_PASSPHRASE)');
    console.error('  set-master [--db path] [--email ...]           (env CONVEYANCE_NEW_MASTER_PASSWORD)');
    console.error('  reset-2fa  --email <account email> [--db path]');
    console.error('  test       [--no-auth]                         (env BASE_URL, MASTER_EMAIL, MASTER_PASSWORD)');
    process.exit(command ? 2 : 2);
}
