const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const crypto = require('node:crypto');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');

const ROLES = ['Admin', 'Auditor', 'User'];
const PURPOSES = ['support', 'billing', 'analytics'];
const MAX_FAILS = 5;
const LOCK_MS = 15 * 60 * 1000;

function createApp({
  dbFile = 'accessguard.db',
  secret = crypto.randomBytes(32).toString('hex'),
  dataKey = process.env.DATA_KEY || 'accessguard-dev-data-key-change-me',
  adminPassword,
} = {}) {
  const db = new DatabaseSync(dbFile);
  const encKey = crypto.createHash('sha256').update(dataKey).digest();

  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      hash TEXT NOT NULL,
      role TEXT NOT NULL,
      email_enc TEXT,
      phone_enc TEXT,
      consent_support INTEGER DEFAULT 0,
      consent_billing INTEGER DEFAULT 0,
      consent_analytics INTEGER DEFAULT 0,
      fails INTEGER DEFAULT 0,
      locked_until INTEGER DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS audit (
      id INTEGER PRIMARY KEY,
      time TEXT,
      username TEXT,
      event TEXT
    );
    CREATE TABLE IF NOT EXISTS privacy_requests (
      id INTEGER PRIMARY KEY,
      username TEXT NOT NULL,
      type TEXT NOT NULL,
      reason TEXT,
      status TEXT DEFAULT 'PENDING',
      created_at TEXT NOT NULL,
      resolved_by TEXT,
      resolved_at TEXT
    );
  `);

  const encrypt = (text) => {
    if (!text) return null;
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', encKey, iv);
    const enc = Buffer.concat([cipher.update(String(text), 'utf8'), cipher.final()]);
    return `${iv.toString('hex')}:${cipher.getAuthTag().toString('hex')}:${enc.toString('hex')}`;
  };

  const decrypt = (payload) => {
    if (!payload) return '';
    try {
      const [ivHex, tagHex, encHex] = payload.split(':');
      const decipher = crypto.createDecipheriv('aes-256-gcm', encKey, Buffer.from(ivHex, 'hex'));
      decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
      return Buffer.concat([decipher.update(Buffer.from(encHex, 'hex')), decipher.final()]).toString('utf8');
    } catch {
      return '[ERASED]';
    }
  };

  const maskEmail = (email) => {
    if (!email || email === '[ERASED]') return email || '—';
    const [u, d] = email.split('@');
    return d ? `${u.slice(0, 2)}***@${d}` : '***';
  };

  const maskPhone = (phone) => {
    if (!phone || phone === '[ERASED]') return phone || '—';
    return phone.length > 4 ? `${'*'.repeat(phone.length - 4)}${phone.slice(-4)}` : '****';
  };

  const find = (name) => db.prepare('SELECT * FROM users WHERE username = ?').get(name);
  const log = (user, event) =>
    db.prepare('INSERT INTO audit (time, username, event) VALUES (?, ?, ?)').run(new Date().toISOString(), user, event);
  const addUser = (name, password, role, email = '', phone = '') =>
    db.prepare('INSERT INTO users (username, hash, role, email_enc, phone_enc) VALUES (?, ?, ?, ?, ?)')
      .run(name, bcrypt.hashSync(password, 10), role, encrypt(email), encrypt(phone));

  // First admin comes from an environment variable, never hardcoded
  if (adminPassword && !find('admin')) addUser('admin', adminPassword, 'Admin', 'admin@accessguard.local', '9000000000');

  const app = express();
  app.use(express.json());
  app.use(express.static(path.join(__dirname, 'public')));

  const valid = (u, p) => typeof u === 'string' && typeof p === 'string' && u.length >= 3 && p.length >= 8 && p.length <= 72;

  app.post('/register', (req, res) => {
    const { username, password, email = '', phone = '' } = req.body || {};
    if (!valid(username, password)) return res.status(400).json({ error: 'Username 3+ and password 8-72 characters' });
    if (find(username)) return res.status(409).json({ error: 'Username taken' });
    addUser(username, password, 'User', email, phone);
    log(username, 'REGISTERED');
    res.status(201).json({ message: 'Registered' });
  });

  app.post('/login', (req, res) => {
    const { username, password } = req.body || {};
    if (typeof username !== 'string' || typeof password !== 'string') return res.status(400).json({ error: 'Missing fields' });
    const user = find(username);
    if (user && user.locked_until > Date.now()) {
      log(username, 'LOGIN_BLOCKED_LOCKED');
      return res.status(423).json({ error: 'Account locked. Try later.' });
    }
    if (!user || !bcrypt.compareSync(password, user.hash)) {
      if (user) {
        const fails = user.fails + 1;
        const lock = fails >= MAX_FAILS;
        db.prepare('UPDATE users SET fails = ?, locked_until = ? WHERE id = ?')
          .run(lock ? 0 : fails, lock ? Date.now() + LOCK_MS : 0, user.id);
        if (lock) log(username, 'ACCOUNT_LOCKED');
      }
      log(username, 'LOGIN_FAILED');
      return res.status(401).json({ error: 'Invalid username or password' });
    }
    db.prepare('UPDATE users SET fails = 0, locked_until = 0 WHERE id = ?').run(user.id);
    log(username, 'LOGIN_SUCCESS');
    res.json({ token: jwt.sign({ sub: username }, secret, { expiresIn: '1h' }), role: user.role });
  });

  const allow = (...roles) => (req, res, next) => {
    let name;
    try {
      name = jwt.verify((req.headers.authorization || '').replace('Bearer ', ''), secret, { algorithms: ['HS256'] }).sub;
    } catch {
      return res.status(401).json({ error: 'Login required' });
    }
    const user = find(name);
    if (!user || !roles.includes(user.role)) {
      log(name, `ACCESS_DENIED ${req.method} ${req.path}`);
      return res.status(403).json({ error: 'Access denied' });
    }
    req.user = user;
    next();
  };

  app.get('/profile', allow(...ROLES), (req, res) => {
    const u = req.user;
    res.json({
      username: u.username,
      role: u.role,
      email: decrypt(u.email_enc),
      phone: decrypt(u.phone_enc),
      consent: {
        support: Boolean(u.consent_support),
        billing: Boolean(u.consent_billing),
        analytics: Boolean(u.consent_analytics),
      },
    });
  });

  app.put('/privacy/consent', allow(...ROLES), (req, res) => {
    const { support, billing, analytics } = req.body || {};
    db.prepare('UPDATE users SET consent_support = ?, consent_billing = ?, consent_analytics = ? WHERE id = ?')
      .run(support ? 1 : 0, billing ? 1 : 0, analytics ? 1 : 0, req.user.id);
    log(req.user.username, `CONSENT_UPDATED support=${!!support} billing=${!!billing} analytics=${!!analytics}`);
    res.json({ message: 'Consent preferences updated' });
  });

  // Purpose-aware directory: returns masked data unless role + consent allow full view
  app.get('/users', allow('Admin', 'Auditor'), (req, res) => {
    const purpose = req.query.purpose || 'support';
    if (!PURPOSES.includes(purpose)) return res.status(400).json({ error: 'Invalid purpose' });
    const rows = db.prepare('SELECT * FROM users ORDER BY id ASC').all();
    log(req.user.username, `VIEWED_DIRECTORY purpose=${purpose}`);
    res.json(rows.map((u) => {
      const hasConsent = Boolean(u[`consent_${purpose}`]);
      const showRaw = req.user.role === 'Admin' && hasConsent;
      const email = decrypt(u.email_enc);
      const phone = decrypt(u.phone_enc);
      return {
        username: u.username,
        role: u.role,
        email: showRaw ? email : maskEmail(email),
        phone: showRaw ? phone : maskPhone(phone),
        consent: hasConsent,
        locked: u.locked_until > Date.now(),
      };
    }));
  });

  app.post('/privacy/requests', allow(...ROLES), (req, res) => {
    const { type, reason = '' } = req.body || {};
    if (!['ACCESS', 'ERASURE'].includes(type)) return res.status(400).json({ error: 'Type must be ACCESS or ERASURE' });
    db.prepare('INSERT INTO privacy_requests (username, type, reason, created_at) VALUES (?, ?, ?, ?)')
      .run(req.user.username, type, String(reason).slice(0, 200), new Date().toISOString());
    log(req.user.username, `PRIVACY_REQUEST_SUBMITTED ${type}`);
    res.status(201).json({ message: `${type} request submitted` });
  });

  app.get('/privacy/requests', allow(...ROLES), (req, res) => {
    const rows = req.user.role === 'Admin' || req.user.role === 'Auditor'
      ? db.prepare('SELECT * FROM privacy_requests ORDER BY id DESC LIMIT 100').all()
      : db.prepare('SELECT * FROM privacy_requests WHERE username = ? ORDER BY id DESC').all(req.user.username);
    res.json(rows);
  });

  app.patch('/privacy/requests/:id', allow('Admin'), (req, res) => {
    const { status } = req.body || {};
    if (!['APPROVED', 'REJECTED'].includes(status)) return res.status(400).json({ error: 'Invalid status' });
    const pr = db.prepare('SELECT * FROM privacy_requests WHERE id = ?').get(Number(req.params.id));
    if (!pr) return res.status(404).json({ error: 'Request not found' });
    db.prepare('UPDATE privacy_requests SET status = ?, resolved_by = ?, resolved_at = ? WHERE id = ?')
      .run(status, req.user.username, new Date().toISOString(), pr.id);
    if (status === 'APPROVED' && pr.type === 'ERASURE') {
      db.prepare('UPDATE users SET email_enc = ?, phone_enc = ?, consent_support = 0, consent_billing = 0, consent_analytics = 0 WHERE username = ?')
        .run(encrypt('[ERASED]'), encrypt('[ERASED]'), pr.username);
      log(req.user.username, `ERASURE_EXECUTED ${pr.username}`);
    } else {
      log(req.user.username, `PRIVACY_REQUEST_${status} #${pr.id} (${pr.type})`);
    }
    res.json({ message: `Request ${status.toLowerCase()}` });
  });

  app.get('/audit', allow('Admin', 'Auditor'), (req, res) =>
    res.json(db.prepare('SELECT * FROM audit ORDER BY id DESC LIMIT 100').all()));

  app.put('/users/:username/role', allow('Admin'), (req, res) => {
    const { role } = req.body || {};
    if (!ROLES.includes(role)) return res.status(400).json({ error: 'Unknown role' });
    const r = db.prepare('UPDATE users SET role = ? WHERE username = ?').run(role, req.params.username);
    if (!r.changes) return res.status(404).json({ error: 'No such user' });
    log(req.user.username, `ROLE_CHANGED ${req.params.username} -> ${role}`);
    res.json({ message: 'Role updated' });
  });

  app.post('/users/:username/unlock', allow('Admin'), (req, res) => {
    const r = db.prepare('UPDATE users SET fails = 0, locked_until = 0 WHERE username = ?').run(req.params.username);
    if (!r.changes) return res.status(404).json({ error: 'No such user' });
    log(req.user.username, `ACCOUNT_UNLOCKED ${req.params.username}`);
    res.json({ message: 'Account unlocked' });
  });

  return app;
}

module.exports = { createApp };