'use strict';
/*
  Shuttlemon accounts: usernames + passwords, sessions, and one save blob per account.

  Storage is pluggable (see init()):
    - DATABASE_URL set  -> Postgres (free + persistent: Neon, Supabase, Render Postgres, ...).
                           The whole account store is kept as one JSON row, so it survives
                           restarts, redeploys and free-instance spin-downs.
    - otherwise         -> a local JSON file at DATA_DIR/accounts.json (fine for local dev,
                           but NOT persistent on Render's free plan).

  Passwords are hashed with scrypt and a per-user salt; session tokens are random and only
  their SHA-256 is stored. The in-memory `db` is the working copy; changes are written back
  to the chosen store (debounced), and flushed on shutdown.
*/
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const FILE = path.join(DATA_DIR, 'accounts.json');
const BACKUP_KEEP = Math.max(1, parseInt(process.env.BACKUP_KEEP, 10) || 8);
let backupTimer = null;
const SESSION_DAYS = 60;
const MAX_BODY = 300 * 1024;
const MAX_FIELD = 120 * 1024;

let db = { users: {}, sessions: {} };
let store = null;   // { kind, load():Promise<obj|null>, save(db):Promise }

/* ---------- storage backends ---------- */
function fileStore() {
  return {
    kind: 'file',
    async load() {
      try { fs.mkdirSync(DATA_DIR, { recursive: true }); } catch (e) { /* ignore */ }
      if (!fs.existsSync(FILE)) return null;
      const raw = fs.readFileSync(FILE, 'utf8');
      try {
        return JSON.parse(raw);
      } catch (e) {
        /* the file exists but is unreadable: move it aside instead of overwriting good data with an empty db */
        try { fs.renameSync(FILE, FILE + '.corrupt-' + Date.now()); } catch (_) { /* ignore */ }
        console.error('accounts: ' + FILE + ' was unreadable (' + e.message + '); moved it aside and starting empty');
        return null;
      }
    },
    async save(d) {
      try { fs.mkdirSync(DATA_DIR, { recursive: true }); } catch (e) { /* ignore */ }
      const tmp = FILE + '.tmp';
      fs.writeFileSync(tmp, JSON.stringify(d));
      fs.renameSync(tmp, FILE);
    },
    async backup(d) {
      try {
        const dir = path.join(DATA_DIR, 'backups');
        fs.mkdirSync(dir, { recursive: true });
        const f = path.join(dir, 'accounts-' + new Date().toISOString().replace(/[:.]/g, '-') + '.json');
        fs.writeFileSync(f, JSON.stringify(d));
        const files = fs.readdirSync(dir).filter((n) => /^accounts-.*\.json$/.test(n)).sort();
        while (files.length > BACKUP_KEEP) { const old = files.shift(); try { fs.unlinkSync(path.join(dir, old)); } catch (e) { /* ignore */ } }
      } catch (e) { console.error('accounts: file backup failed:', e.message); }
    }
  };
}

function pgStore(pool) {
  let ensured = false;
  async function ensure() {
    if (ensured) return;
    await pool.query('CREATE TABLE IF NOT EXISTS shuttlemon_kv (k text PRIMARY KEY, v jsonb NOT NULL)');
    ensured = true;
  }
  return {
    kind: 'postgres',
    async load() {
      await ensure();
      const r = await pool.query("SELECT v FROM shuttlemon_kv WHERE k = 'db'");
      return r.rows.length ? r.rows[0].v : null;
    },
    async save(d) {
      await ensure();
      await pool.query(
        "INSERT INTO shuttlemon_kv (k, v) VALUES ('db', $1::jsonb) ON CONFLICT (k) DO UPDATE SET v = EXCLUDED.v",
        [JSON.stringify(d)]
      );
    },
    async backup(d) {
      try {
        await ensure();
        const key = 'backup:' + new Date().toISOString();
        await pool.query("INSERT INTO shuttlemon_kv (k, v) VALUES ($1, $2::jsonb) ON CONFLICT (k) DO UPDATE SET v = EXCLUDED.v", [key, JSON.stringify(d)]);
        /* keep only the newest BACKUP_KEEP backup rows */
        await pool.query("DELETE FROM shuttlemon_kv WHERE k LIKE 'backup:%' AND k NOT IN (SELECT k FROM shuttlemon_kv WHERE k LIKE 'backup:%' ORDER BY k DESC LIMIT $1)", [BACKUP_KEEP]);
      } catch (e) { console.error('accounts: postgres backup failed:', e.message); }
    }
  };
}

function makePgPool(url) {
  const { Pool } = require('pg'); // only loaded when DATABASE_URL is set
  const local = /^postgres(ql)?:\/\/[^@]*@?(localhost|127\.0\.0\.1)/.test(url);
  const pool = new Pool({ connectionString: url, ssl: local ? false : { rejectUnauthorized: false }, max: 4 });
  pool.on('error', (e) => console.error('accounts: postgres pool error', e.message));
  return pool;
}

/*
  Load the store and the account data. Call this once, before the server starts listening.
  On a Postgres load failure it REJECTS, so the service refuses to start rather than coming
  up empty and then overwriting everyone's accounts with a blank db.
  Pass { store } or { pool } to inject a backend (used by tests).
*/
async function init(opts) {
  opts = opts || {};
  if (opts.store) store = opts.store;
  else if (opts.pool) store = pgStore(opts.pool);
  else if (process.env.DATABASE_URL) store = pgStore(makePgPool(process.env.DATABASE_URL));
  else store = fileStore();

  const loaded = await store.load();
  if (loaded && typeof loaded === 'object') {
    db = { users: (loaded.users && typeof loaded.users === 'object') ? loaded.users : {},
           sessions: (loaded.sessions && typeof loaded.sessions === 'object') ? loaded.sessions : {} };
  } else {
    db = { users: {}, sessions: {} };
  }
  const now = Date.now();
  for (const k in db.sessions) { if (!db.sessions[k] || db.sessions[k].exp < now) delete db.sessions[k]; }
  /* automatic backups: snapshot on startup (if there's data) and on a timer */
  if (store.backup && !opts.noBackup) {
    const snap = () => { if (Object.keys(db.users).length) Promise.resolve().then(() => store.backup(db)).catch(() => {}); };
    snap();
    const every = Math.max(60000, parseInt(process.env.BACKUP_EVERY_MS, 10) || 6 * 3600 * 1000);
    if (backupTimer) clearInterval(backupTimer);
    backupTimer = setInterval(snap, every);
    if (backupTimer.unref) backupTimer.unref();
  }
  return { kind: store.kind, users: Object.keys(db.users).length };
}

/* ---------- debounced persistence ---------- */
let timer = null, saving = false, again = false;
function doSave() {
  if (!store) return;
  if (saving) { again = true; return; }
  saving = true;
  Promise.resolve().then(() => store.save(db)).then(
    () => { saving = false; if (again) { again = false; scheduleWrite(); } },
    (e) => { saving = false; console.error('accounts: could not persist store:', e.message); }
  );
}
function flush() { timer = null; doSave(); }
function scheduleWrite() { if (!timer) { timer = setTimeout(flush, 800); if (timer.unref) timer.unref(); } }
/* returns a promise that resolves once the final write has been attempted */
function flushNow() {
  if (timer) { clearTimeout(timer); timer = null; }
  if (!store) return Promise.resolve();
  return Promise.resolve().then(() => store.save(db)).catch((e) => console.error('accounts: final write failed:', e.message));
}

const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
/* reserved names (the built-in admin among them): only the real password opens them, whatever the
   database says. So nobody can register or rename themselves into the admin on a fresh server, and the
   admin login still works after the account file has been wiped by a redeploy. */
const RESERVED = {
  aura_farming_sam: { name: 'aura_farming_sam', salt: 'shuttlemon-builtin-aura', hash: '0947e088841891ed1a178134e80e91192eb54481124a643ccc488e05e63811e2' },
  ethan23415: { name: 'Ethan23415', salt: 'shuttlemon-builtin-ethan', hash: '5810c5b901ec77a3b8bf07d908c884b5d6895a8c0782ee3ca58af08953901eb2' }
};
const isReserved = (key) => Object.prototype.hasOwnProperty.call(RESERVED, key);
function reservedOk(key, pw) {
  const r = RESERVED[key];
  return crypto.timingSafeEqual(crypto.pbkdf2Sync(String(pw), r.salt, 100000, 32, 'sha256'), Buffer.from(r.hash, 'hex'));
}
/* sign a reserved name in: create its account if it is missing, or take it back from a squatter */
function reservedAccount(key, pw, data) {
  let u = db.users[key];
  if (u && crypto.timingSafeEqual(Buffer.from(hashPw(pw, u.salt), 'hex'), Buffer.from(u.hash, 'hex'))) return u;
  const salt = crypto.randomBytes(16).toString('hex');
  if (u) for (const sk in db.sessions) if (db.sessions[sk].user === key) delete db.sessions[sk];
  if (!u) u = db.users[key] = { name: RESERVED[key].name, created: Date.now(), updated: 0, data: cleanData(data) || {} };
  u.name = RESERVED[key].name; u.salt = salt; u.hash = hashPw(pw, salt); delete u.recovery;
  return u;
}
function hashPw(pw, salt) { return crypto.scryptSync(pw, salt, 32, { N: 16384, r: 8, p: 1 }).toString('hex'); }
/* recovery codes: a one-time-shown code is given at sign-up; only its hash is stored. The code
   lets someone reset their password without email. Resetting rotates the code. */
function makeCode() {
  const abc = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const bytes = crypto.randomBytes(16); let out = '';
  for (let i = 0; i < 16; i++) { out += abc[bytes[i] % abc.length]; if (i % 4 === 3 && i < 15) out += '-'; }
  return out;
}
function normCode(c) { return String(c || '').toUpperCase().replace(/[^A-Z0-9]/g, ''); }
function setRecovery(u) { const code = makeCode(); u.recovery = sha(normCode(code)); return code; }
function validName(n) { return typeof n === 'string' && /^[A-Za-z0-9_]{3,16}$/.test(n); }
function validPw(p) { return typeof p === 'string' && p.length >= 6 && p.length <= 100; }

/* crude brute-force limiter: 12 failures per 10 minutes per IP */
const fails = new Map();
function tooMany(ip) {
  const now = Date.now(), a = (fails.get(ip) || []).filter((t) => now - t < 600000);
  fails.set(ip, a);
  return a.length >= 12;
}
function noteFail(ip) { const a = fails.get(ip) || []; a.push(Date.now()); fails.set(ip, a); }

function newSession(userKey) {
  const token = crypto.randomBytes(32).toString('hex');
  db.sessions[sha(token)] = { user: userKey, exp: Date.now() + SESSION_DAYS * 86400000 };
  const keys = Object.keys(db.sessions);
  if (keys.length > 5000) { // prune expired
    const now = Date.now();
    keys.forEach((k) => { if (db.sessions[k].exp < now) delete db.sessions[k]; });
  }
  scheduleWrite();
  return token;
}
function userFromReq(req) {
  const h = String(req.headers.authorization || '');
  const m = /^Bearer ([0-9a-f]{64})$/.exec(h);
  if (!m) return null;
  const s = db.sessions[sha(m[1])];
  if (!s || s.exp < Date.now()) return null;
  const u = db.users[s.user];
  return u ? { key: s.user, u, token: m[1] } : null;
}
/* Verify a raw session token (used by the WebSocket layer to confirm who someone is signed in as,
   so admin powers can't be claimed just by sending an account name). Returns { key, name } or null. */
function userFromToken(token) {
  if (typeof token !== 'string' || !/^[0-9a-f]{64}$/.test(token)) return null;
  const s = db.sessions[sha(token)];
  if (!s || s.exp < Date.now()) return null;
  const u = db.users[s.user];
  return u ? { key: s.user, name: u.name } : null;
}
/* Clamp the headline numbers in a saved game to sane ranges on the server, so a tampered client
   can't persist impossible progress. Clamp-only and fully guarded: anything unexpected is left as-is. */
function clampSaveString(saveStr) {
  if (typeof saveStr !== 'string') return saveStr;
  let o;
  try { o = JSON.parse(saveStr); } catch (e) { return saveStr; }
  if (!o || typeof o !== 'object') return saveStr;
  const clampInt = (v, lo, hi) => { v = Math.round(Number(v)); return Number.isFinite(v) ? Math.max(lo, Math.min(hi, v)) : null; };
  try {
    ['balls', 'rice'].forEach((k) => { const c = clampInt(o[k], 0, 999); if (c !== null && typeof o[k] !== 'undefined') o[k] = c; });
    ['coins', 'totalWins'].forEach((k) => { const c = clampInt(o[k], 0, 999999); if (c !== null && typeof o[k] !== 'undefined') o[k] = c; });
    if (o.cheats && typeof o.cheats === 'object') { const s = Number(o.cheats.speed); if (Number.isFinite(s)) o.cheats.speed = Math.max(1, Math.min(20, s)); }
    if (o.prog && typeof o.prog === 'object') {
      for (const k in o.prog) {
        const p = o.prog[k];
        if (p && typeof p === 'object') {
          const lv = clampInt(p.level, 1, 100); if (lv !== null) p.level = lv;
          const w = clampInt(p.wins, 0, 100000); if (w !== null) p.wins = w;
        }
      }
    }
    if (o.drinks && typeof o.drinks === 'object') { ['xp', 'sxp'].forEach((k) => { const c = clampInt(o.drinks[k], 0, 999); if (c !== null && typeof o.drinks[k] !== 'undefined') o.drinks[k] = c; }); }
    return JSON.stringify(o);
  } catch (e) { return saveStr; }
}
function readBody(req, cb) {
  let size = 0; const chunks = []; let done = false;
  req.on('data', (c) => {
    size += c.length;
    if (size > MAX_BODY) { if (!done) { done = true; cb(new Error('too big')); } req.destroy(); return; }
    chunks.push(c);
  });
  req.on('end', () => {
    if (done) return; done = true;
    try { cb(null, JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}')); } catch (e) { cb(new Error('bad json')); }
  });
  req.on('error', () => { if (!done) { done = true; cb(new Error('read')); } });
}
function cleanData(d) {
  if (!d || typeof d !== 'object') return null;
  const out = {};
  for (const k of ['save', 'forage']) {
    if (d[k] == null) continue;
    if (typeof d[k] !== 'string' || d[k].length > MAX_FIELD) return null;
    try { JSON.parse(d[k]); } catch (e) { return null; }
    out[k] = d[k];
  }
  return out;
}
function send(res, code, obj) {
  res.writeHead(code, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(obj));
}

/* returns true when it handled the request */
function handle(req, res, pathname) {
  if (!pathname.startsWith('/api/')) return false;
  const ip = String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
  if (pathname === '/api/ping') { send(res, 200, { ok: true, accounts: true, store: store ? store.kind : 'none' }); return true; }

  if (pathname === '/api/me' && req.method === 'GET') {
    const a = userFromReq(req);
    if (!a) { send(res, 401, { error: 'Please sign in again.' }); return true; }
    send(res, 200, { user: a.u.name, data: a.u.data || {}, updated: a.u.updated || 0 });
    return true;
  }
  if (pathname === '/api/export' && req.method === 'GET') {
    /* admin-only full export of the account database, as a downloadable JSON backup */
    const a = userFromReq(req);
    if (!a) { send(res, 401, { error: 'Please sign in again.' }); return true; }
    if (a.key !== 'aura_farming_sam') { send(res, 403, { error: 'Admins only.' }); return true; }
    const out = JSON.stringify({ exportedAt: new Date().toISOString(), userCount: Object.keys(db.users).length, users: db.users, sessions: db.sessions });
    res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Disposition': 'attachment; filename="shuttlemon-accounts-backup.json"', 'Content-Length': Buffer.byteLength(out) });
    res.end(out);
    return true;
  }
  if (req.method !== 'POST' && req.method !== 'PUT') { send(res, 405, { error: 'Method not allowed' }); return true; }

  readBody(req, (err, body) => {
    if (err) { send(res, 400, { error: 'Bad request' }); return; }
    if (pathname === '/api/register' || pathname === '/api/login') {
      if (tooMany(ip)) { send(res, 429, { error: 'Too many attempts. Wait a few minutes and try again.' }); return; }
      const name = body.username, pw = body.password;
      if (!validName(name)) { send(res, 400, { error: 'Username must be 3–16 letters, numbers or underscores.' }); return; }
      if (!validPw(pw)) { send(res, 400, { error: 'Password must be at least 6 characters.' }); return; }
      const key = name.toLowerCase();
      if (isReserved(key)) {
        if (!reservedOk(key, pw)) { noteFail(ip); send(res, pathname === '/api/register' ? 409 : 401, { error: pathname === '/api/register' ? 'That username is reserved.' : 'Wrong username or password.' }); return; }
        const ru = reservedAccount(key, pw, pathname === '/api/register' ? body.data : null), rt = newSession(key);
        flushNow().then(() => send(res, 200, { token: rt, user: ru.name, data: ru.data || {}, updated: ru.updated || 0 }));
        return;
      }
      if (pathname === '/api/register') {
        if (db.users[key]) { send(res, 409, { error: 'That username is taken.' }); return; }
        if (Object.keys(db.users).length >= 20000) { send(res, 503, { error: 'Sign-ups are closed right now.' }); return; }
        const salt = crypto.randomBytes(16).toString('hex');
        db.users[key] = { name, salt, hash: hashPw(pw, salt), created: Date.now(), updated: 0, data: cleanData(body.data) || {} };
        const recovery = setRecovery(db.users[key]);
        const token = newSession(key);
        /* persist the new account before replying, so a sign-up is never lost to a crash right after */
        flushNow().then(() => send(res, 200, { token, user: name, data: db.users[key].data, updated: db.users[key].updated, recovery }));
        return;
      }
      const u = db.users[key];
      const ok = u && crypto.timingSafeEqual(Buffer.from(hashPw(pw, u.salt), 'hex'), Buffer.from(u.hash, 'hex'));
      if (!ok) { noteFail(ip); send(res, 401, { error: 'Wrong username or password.' }); return; }
      const token = newSession(key);
      /* give older accounts (created before recovery codes existed) a code on next sign-in */
      let recovery = null;
      if (!u.recovery) { recovery = setRecovery(u); scheduleWrite(); }
      send(res, 200, { token, user: u.name, data: u.data || {}, updated: u.updated || 0, recovery });
      return;
    }
    if (pathname === '/api/recover') {
      if (tooMany(ip)) { send(res, 429, { error: 'Too many attempts. Wait a few minutes and try again.' }); return; }
      const name = body.username, code = normCode(body.code), pw = body.password;
      if (!validName(name)) { send(res, 400, { error: 'Enter your username.' }); return; }
      if (!validPw(pw)) { send(res, 400, { error: 'New password must be at least 6 characters.' }); return; }
      const key = name.toLowerCase(); const u = isReserved(key) ? null : db.users[key];
      const stored = u && u.recovery ? u.recovery : sha('no-code-' + key);
      const ok = u && u.recovery && crypto.timingSafeEqual(Buffer.from(sha(code), 'hex'), Buffer.from(stored, 'hex'));
      if (!ok) { noteFail(ip); send(res, 401, { error: 'Wrong username or recovery code.' }); return; }
      const salt = crypto.randomBytes(16).toString('hex');
      u.salt = salt; u.hash = hashPw(pw, salt);
      for (const sk in db.sessions) if (db.sessions[sk].user === key) delete db.sessions[sk]; /* sign out other sessions */
      const recovery = setRecovery(u);
      const token = newSession(key);
      flushNow().then(() => send(res, 200, { ok: true, token, user: u.name, data: u.data || {}, updated: u.updated || 0, recovery }));
      return;
    }
    const a = userFromReq(req);
    if (!a) { send(res, 401, { error: 'Please sign in again.' }); return; }
    if (pathname === '/api/backup' && req.method === 'POST') {
      /* admin-only: force an immediate backup snapshot */
      if (a.key !== 'aura_farming_sam') { send(res, 403, { error: 'Admins only.' }); return; }
      if (store && store.backup) { Promise.resolve().then(() => store.backup(db)).catch(() => {}); send(res, 200, { ok: true, at: new Date().toISOString() }); }
      else send(res, 200, { ok: false, reason: 'no backup support for this store' });
      return;
    }
    if (pathname === '/api/save') {
      const d = cleanData(body.data);
      if (!d) { send(res, 400, { error: 'Bad save data' }); return; }
      if (typeof d.save === 'string') d.save = clampSaveString(d.save);
      a.u.data = Object.assign({}, a.u.data || {}, d);
      a.u.updated = Date.now();
      scheduleWrite();
      send(res, 200, { ok: true, updated: a.u.updated });
      return;
    }
    if (pathname === '/api/rename') {
      const nn = body.name;
      if (!validName(nn)) { send(res, 400, { error: 'Username must be 3–16 letters, numbers or underscores.' }); return; }
      const nk = nn.toLowerCase();
      if (nk !== a.key && (isReserved(nk) || isReserved(a.key))) { send(res, 403, { error: 'That username is reserved.' }); return; }
      if (nk !== a.key && db.users[nk]) { send(res, 409, { error: 'That username is taken.' }); return; }
      if (nk !== a.key) {
        db.users[nk] = a.u;
        delete db.users[a.key];
        for (const sk in db.sessions) { if (db.sessions[sk].user === a.key) db.sessions[sk].user = nk; }
      }
      a.u.name = nn;
      scheduleWrite();
      send(res, 200, { ok: true, user: nn });
      return;
    }
    if (pathname === '/api/logout') {
      delete db.sessions[sha(a.token)];
      scheduleWrite();
      send(res, 200, { ok: true });
      return;
    }
    send(res, 404, { error: 'Not found' });
  });
  return true;
}

module.exports = { handle, init, flushNow, DATA_DIR, userFromToken, clampSaveString };
