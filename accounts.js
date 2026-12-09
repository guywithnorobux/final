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
function hashPw(pw, salt) { return crypto.scryptSync(pw, salt, 32, { N: 16384, r: 8, p: 1 }).toString('hex'); }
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
  if (req.method !== 'POST' && req.method !== 'PUT') { send(res, 405, { error: 'Method not allowed' }); return true; }

  readBody(req, (err, body) => {
    if (err) { send(res, 400, { error: 'Bad request' }); return; }
    if (pathname === '/api/register' || pathname === '/api/login') {
      if (tooMany(ip)) { send(res, 429, { error: 'Too many attempts. Wait a few minutes and try again.' }); return; }
      const name = body.username, pw = body.password;
      if (!validName(name)) { send(res, 400, { error: 'Username must be 3–16 letters, numbers or underscores.' }); return; }
      if (!validPw(pw)) { send(res, 400, { error: 'Password must be at least 6 characters.' }); return; }
      const key = name.toLowerCase();
      if (pathname === '/api/register') {
        if (db.users[key]) { send(res, 409, { error: 'That username is taken.' }); return; }
        if (Object.keys(db.users).length >= 20000) { send(res, 503, { error: 'Sign-ups are closed right now.' }); return; }
        const salt = crypto.randomBytes(16).toString('hex');
        db.users[key] = { name, salt, hash: hashPw(pw, salt), created: Date.now(), updated: 0, data: cleanData(body.data) || {} };
        const token = newSession(key);
        /* persist the new account before replying, so a sign-up is never lost to a crash right after */
        flushNow().then(() => send(res, 200, { token, user: name, data: db.users[key].data, updated: db.users[key].updated }));
        return;
      }
      const u = db.users[key];
      const ok = u && crypto.timingSafeEqual(Buffer.from(hashPw(pw, u.salt), 'hex'), Buffer.from(u.hash, 'hex'));
      if (!ok) { noteFail(ip); send(res, 401, { error: 'Wrong username or password.' }); return; }
      const token = newSession(key);
      send(res, 200, { token, user: u.name, data: u.data || {}, updated: u.updated || 0 });
      return;
    }
    const a = userFromReq(req);
    if (!a) { send(res, 401, { error: 'Please sign in again.' }); return; }
    if (pathname === '/api/save') {
      const d = cleanData(body.data);
      if (!d) { send(res, 400, { error: 'Bad save data' }); return; }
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

module.exports = { handle, init, flushNow, DATA_DIR };
