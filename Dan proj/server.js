// NOTE: Deprecated. This project now uses Netlify Functions + Google Sheets for auth/logging.
// Keep this file only for reference. Deploy functions under netlify/functions/ and set
// required environment variables in Netlify Site settings (GOOGLE_SHEETS_ID, GOOGLE_SERVICE_ACCOUNT, MASTER_UNLOCK_CODE, ADMIN_TOKEN).

console.log("server.js is deprecated. Use Netlify Functions in netlify/functions/ instead.");

const express = require('express');
const bodyParser = require('body-parser');
const sqlite3 = require('sqlite3').verbose();
const crypto = require('crypto');
const path = require('path');

const app = express();
app.use(bodyParser.json());

// Basic CORS (adjust for production)
app.use((req, res, next) => {
  res.header("Access-Control-Allow-Origin", req.headers.origin || '*');
  res.header("Access-Control-Allow-Headers", "Origin, X-Requested-With, Content-Type, Accept, x-admin-token");
  res.header("Access-Control-Allow-Methods", "GET,POST,OPTIONS");
  if (req.method === 'OPTIONS') return res.sendStatus(200);
  next();
});

const DB_PATH = path.join(__dirname, 'data.db');
const db = new sqlite3.Database(DB_PATH);

// Initialize DB tables
db.serialize(() => {
  db.run(`CREATE TABLE IF NOT EXISTS attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT,
    contact TEXT,
    ip TEXT,
    code_hash TEXT,
    result TEXT
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS buyer_codes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    contact TEXT,
    code_hash TEXT,
    created_at TEXT
  )`);
});

function sha256(input) {
  return crypto.createHash('sha256').update(input || '').digest('hex');
}

function getSetting(key) {
  return new Promise((resolve, reject) => {
    db.get("SELECT value FROM settings WHERE key = ?", [key], (err, row) => {
      if (err) return reject(err);
      resolve(row ? row.value : null);
    });
  });
}

function setSetting(key, value) {
  return new Promise((resolve, reject) => {
    db.run("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", [key, value], function(err) {
      if (err) return reject(err);
      resolve(true);
    });
  });
}

// Helper middleware for admin token
function requireAdmin(req, res, next) {
  const token = req.headers['x-admin-token'];
  if (!process.env.ADMIN_TOKEN) {
    return res.status(403).json({ success:false, message:'ADMIN_TOKEN not configured on server.' });
  }
  if (!token || token !== process.env.ADMIN_TOKEN) return res.status(401).json({ success:false, message:'Unauthorized.' });
  next();
}

// POST /check-code
// body: { code: string, contact: string(optional) }
// Response: { success: boolean, message: string }
app.post('/check-code', async (req, res) => {
  try {
    const { code, contact } = req.body || {};
    if (!code) return res.status(400).json({ success:false, message:'Missing code.' });

    const clientIp = (req.headers['x-forwarded-for'] || req.connection.remoteAddress || '').split(',')[0].trim();
    const submittedHash = sha256(code);

    let ok = false;

    // 1) If MASTER_UNLOCK_CODE env exists compare plaintext (admin places master code in env)
    if (process.env.MASTER_UNLOCK_CODE && code === process.env.MASTER_UNLOCK_CODE) {
      ok = true;
    } else {
      // 2) Check override hash in settings
      const overrideHash = await getSetting('override_code_hash');
      if (overrideHash && submittedHash === overrideHash) ok = true;

      // 3) Check per-buyer codes table (match hash, optional match on contact)
      if (!ok) {
        await new Promise((resolve, reject) => {
          const sql = "SELECT id, contact FROM buyer_codes WHERE code_hash = ? LIMIT 1";
          db.get(sql, [submittedHash], (err, row) => {
            if (err) return reject(err);
            if (row) {
              // If contact is provided, optionally enforce match (if desired uncomment next lines)
              // if (contact && contact !== row.contact) { ok = false; } else { ok = true; }
              ok = true; // allow matching code regardless of contact
            }
            resolve();
          });
        });
      }
    }

    // Log attempt (store only hash)
    const ts = new Date().toISOString();
    db.run("INSERT INTO attempts(ts, contact, ip, code_hash, result) VALUES(?,?,?,?,?)",
      [ts, contact||'', clientIp||'', submittedHash, ok ? 'approved' : 'rejected']);

    if (ok) return res.json({ success:true, message:'Code validated.' });
    return res.json({ success:false, message:'Invalid code.' });
  } catch (err) {
    console.error('check-code error', err);
    return res.status(500).json({ success:false, message:'Server error.' });
  }
});

// POST /admin/change-code
// headers: x-admin-token
// body: { newCode: string }
// Stores override code hash so master can be rotated quickly
app.post('/admin/change-code', requireAdmin, async (req, res) => {
  try {
    const { newCode } = req.body || {};
    if (!newCode) return res.status(400).json({ success:false, message:'Missing newCode.' });

    const newHash = sha256(newCode);
    await setSetting('override_code_hash', newHash);
    await setSetting('override_rotated_at', new Date().toISOString());

    // Log rotation event
    db.run("INSERT INTO attempts(ts, contact, ip, code_hash, result) VALUES(?,?,?,?,?)",
      [new Date().toISOString(), 'admin-rotation', req.ip || '', newHash, 'rotation']);

    return res.json({ success:true, message:'Override code updated (stored hashed).' });
  } catch (err) {
    console.error('change-code error', err);
    return res.status(500).json({ success:false, message:'Server error.' });
  }
});

// POST /admin/generate-buyer-code
// headers: x-admin-token
// body: { contact: string, length: number (optional) }
// Generates a unique code for a buyer, stores only its hash, returns the plaintext code to admin.
app.post('/admin/generate-buyer-code', requireAdmin, async (req, res) => {
  try {
    const { contact } = req.body || {};
    const length = parseInt(req.body.length) || 8;
    // generate random alphanumeric code
    const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let code = "";
    for (let i = 0; i < length; i++) code += chars.charAt(Math.floor(Math.random() * chars.length));
    const codeHash = sha256(code);
    const createdAt = new Date().toISOString();

    db.run("INSERT INTO buyer_codes(contact, code_hash, created_at) VALUES(?,?,?)", [contact||'', codeHash, createdAt], function(err){
      if (err) {
        console.error('create buyer code err', err);
        return res.status(500).json({ success:false, message:'DB error.' });
      }
      // return plaintext code to admin only
      return res.json({ success:true, code, id: this.lastID, contact: contact||'' });
    });
  } catch (err) {
    console.error('generate-buyer-code error', err);
    return res.status(500).json({ success:false, message:'Server error.' });
  }
});

// GET /admin/logs
// headers: x-admin-token
// returns recent verification attempts (no plaintext codes)
app.get('/admin/logs', requireAdmin, (req, res) => {
  db.all("SELECT id, ts, contact, ip, code_hash, result FROM attempts ORDER BY id DESC LIMIT 500", [], (err, rows) => {
    if (err) { console.error(err); return res.status(500).json({ success:false, message:'DB error.' }); }
    return res.json({ success:true, logs: rows });
  });
});

// GET /admin/buyer-codes
// headers: x-admin-token
// lists buyer codes (only contact, id, created_at — no code)
app.get('/admin/buyer-codes', requireAdmin, (req, res) => {
  db.all("SELECT id, contact, created_at FROM buyer_codes ORDER BY id DESC LIMIT 500", [], (err, rows) => {
    if (err) { console.error(err); return res.status(500).json({ success:false, message:'DB error.' }); }
    return res.json({ success:true, buyer_codes: rows });
  });
});

// Serve static files (optionally serve your frontend from same project)
app.use('/', express.static(path.join(__dirname)));

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Auth server running on port ${PORT}`));
