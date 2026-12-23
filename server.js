'use strict';
/*
  Shuttlemon multiplayer server.
  No dependencies: plain Node (18+). Serves the game page and a WebSocket endpoint at /ws.
  Players join a room with /?room=NAME (default "public"). Each room holds up to MAX_PLAYERS.
  The server relays presence (position, facing, name), which doors are open, arena (PvP) battle messages between two players, chat lines to the room, and admin commands from the built-in admin to other players.
  The world itself is generated in each browser from a fixed seed, so it is identical for everyone.
*/
const http = require('http');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const accounts = require('./accounts');

const PORT = parseInt(process.env.PORT, 10) || 3000;
const MAX_PLAYERS = parseInt(process.env.MAX_PLAYERS, 10) || 16;
const MAX_ROOMS = parseInt(process.env.MAX_ROOMS, 10) || 200;
const TICK_MS = 100;
const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const WORLD_LIMIT = 700;
const MAX_DOOR_INDEX = 4000;

/* the page normally lives in public/index.html; also accept index.html next to server.js in case the public folder was lost when uploading */
const INDEX_PATH = [path.join(__dirname, 'public', 'index.html'), path.join(__dirname, 'index.html')].find(f => fs.existsSync(f)) || path.join(__dirname, 'public', 'index.html');
const THREE_PATHS = [
  path.join(__dirname, 'public', 'three.min.js'),
  path.join(__dirname, 'node_modules', 'three', 'build', 'three.min.js'),
];
let indexCache = null;
function loadIndex() {
  if (!indexCache) indexCache = fs.readFileSync(INDEX_PATH);
  return indexCache;
}

/* ---------- rooms ---------- */
const rooms = new Map();
let nextId = 1;

function cleanRoomName(raw) {
  const n = String(raw || 'public').replace(/[^\w-]/g, '').slice(0, 24);
  return n || 'public';
}
function cleanName(raw, id) {
  const n = String(raw || '').replace(/[\u0000-\u001f\u007f<>]/g, '').trim().slice(0, 16);
  return n || 'Walker ' + id;
}
function getRoom(name) {
  let r = rooms.get(name);
  if (!r) {
    if (rooms.size >= MAX_ROOMS) return null;
    r = { name, players: new Map(), doors: new Set(), dirty: false, raid: null };
    rooms.set(name, r);
  }
  return r;
}
function num(v, lim) {
  v = Number(v);
  if (!Number.isFinite(v)) return null;
  return Math.max(-lim, Math.min(lim, v));
}
function r2(v) { return Math.round(v * 100) / 100; }

/* ---------- minimal WebSocket (RFC 6455) ---------- */
function encodeFrame(opcode, payload) {
  const len = payload.length;
  let head;
  if (len < 126) {
    head = Buffer.from([0x80 | opcode, len]);
  } else if (len < 65536) {
    head = Buffer.alloc(4);
    head[0] = 0x80 | opcode; head[1] = 126; head.writeUInt16BE(len, 2);
  } else {
    head = Buffer.alloc(10);
    head[0] = 0x80 | opcode; head[1] = 127; head.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([head, payload]);
}

class Client {
  constructor(socket, room, name, account) {
    this.socket = socket;
    this.room = room;
    this.id = nextId++;
    this.name = cleanName(name, this.id);
    /* the logged-in account key, used only to gate admin commands. This is set from a session
       token that the server verifies against its own session store (see the upgrade handler),
       so it cannot be forged just by sending an account name. */
    this.account = (typeof account === 'string' ? account : '').toLowerCase().replace(/[^a-z0-9_]/g, '').slice(0, 24);
    this.hue = (this.id * 67) % 360;
    this.av = null;
    this.pet = null;
    this.x = 0; this.y = 0; this.z = 6; this.yaw = 0;
    this.buf = Buffer.alloc(0);
    this.frag = null;
    this.alive = true;
    this.lastPong = Date.now();
    this.lastPos = 0;
    this.closed = false;

    socket.on('data', (d) => this.onData(d));
    socket.on('close', () => this.cleanup());
    socket.on('error', () => this.cleanup());
    socket.setTimeout(0);
  }

  sendRaw(buf) {
    if (this.closed || this.socket.destroyed) return;
    if (this.socket.writableLength > 1e6) { this.close(1013); return; }
    this.socket.write(buf);
  }
  send(obj) { this.sendRaw(encodeFrame(0x1, Buffer.from(JSON.stringify(obj)))); }
  ping() { this.sendRaw(encodeFrame(0x9, Buffer.alloc(0))); }
  close(code) {
    if (this.closed) return;
    const p = Buffer.alloc(2); p.writeUInt16BE(code || 1000, 0);
    try { this.socket.write(encodeFrame(0x8, p)); } catch (e) { /* socket already gone */ }
    this.socket.end();
    setTimeout(() => { if (!this.socket.destroyed) this.socket.destroy(); }, 1000).unref();
    this.cleanup();
  }

  onData(chunk) {
    this.buf = Buffer.concat([this.buf, chunk]);
    if (this.buf.length > 70000) { this.close(1009); return; }
    for (;;) {
      const b = this.buf;
      if (b.length < 2) return;
      const fin = (b[0] & 0x80) !== 0;
      const op = b[0] & 0x0f;
      const masked = (b[1] & 0x80) !== 0;
      let len = b[1] & 0x7f;
      let off = 2;
      if (len === 126) {
        if (b.length < 4) return;
        len = b.readUInt16BE(2); off = 4;
      } else if (len === 127) {
        if (b.length < 10) return;
        const big = b.readBigUInt64BE(2);
        if (big > 65536n) { this.close(1009); return; }
        len = Number(big); off = 10;
      }
      if (!masked) { this.close(1002); return; }
      if (b.length < off + 4 + len) return;
      const mask = b.subarray(off, off + 4);
      const data = Buffer.from(b.subarray(off + 4, off + 4 + len));
      for (let i = 0; i < data.length; i++) data[i] ^= mask[i & 3];
      this.buf = b.subarray(off + 4 + len);
      this.onFrame(fin, op, data);
      if (this.closed) return;
    }
  }

  onFrame(fin, op, data) {
    if (op === 0x8) { this.close(1000); return; }
    if (op === 0x9) { this.sendRaw(encodeFrame(0xA, data)); return; }
    if (op === 0xA) { this.lastPong = Date.now(); return; }
    if (op === 0x1 || op === 0x0) {
      if (op === 0x1) this.frag = [];
      if (!this.frag) { this.close(1002); return; }
      this.frag.push(data);
      if (!fin) return;
      const msg = Buffer.concat(this.frag).toString('utf8');
      this.frag = null;
      if (msg.length > 60000) { this.close(1009); return; }
      this.onMessage(msg);
      return;
    }
    if (op !== 0x2) this.close(1002);
  }

  onMessage(text) {
    let m;
    try { m = JSON.parse(text); } catch (e) { return; }
    if (!m || typeof m !== 'object') return;
    const room = this.room;
    if (m.t === 'pos') {
      const now = Date.now();
      if (now - this.lastPos < 20) return;
      this.lastPos = now;
      const x = num(m.x, WORLD_LIMIT), y = num(m.y, 200), z = num(m.z, WORLD_LIMIT), yaw = num(m.yaw, 1000);
      if (x === null || y === null || z === null || yaw === null) return;
      this.x = r2(x); this.y = r2(y); this.z = r2(z); this.yaw = r2(yaw);
      room.dirty = true;
    } else if (m.t === 'door') {
      const i = m.i;
      if (!Number.isInteger(i) || i < 0 || i > MAX_DOOR_INDEX) return;
      const open = m.o ? 1 : 0;
      if (open) room.doors.add(i); else room.doors.delete(i);
      broadcast(room, { t: 'door', i, o: open }, this);
    } else if (m.t === 'pvp') {
      /* arena battles: pass the message to one other player in the same room */
      const to = room.players.get(m.to);
      if (!to || to === this || !m.d || typeof m.d !== 'object') return;
      const now = Date.now();
      if (now - (this.pvpT || 0) > 1000) { this.pvpT = now; this.pvpN = 0; }
      if (++this.pvpN > 20) return;
      to.send({ t: 'pvp', from: this.id, name: this.name, d: m.d, lc: levelCap(this) });
    } else if (m.t === 'chat') {
      /* player chat: broadcast a short text line to everyone in the room */
      let text = typeof m.text === 'string' ? m.text.replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, 200) : '';
      if (!text) return;
      const now = Date.now();
      if (now - (this.chatT || 0) > 1000) { this.chatT = now; this.chatN = 0; }
      if (++this.chatN > 4) return; /* at most ~4 messages a second */
      broadcast(room, { t: 'chat', id: this.id, name: this.name, text }, null);
    } else if (m.t === 'admin') {
      /* admin commands acting on other players: only relayed from the built-in admin account.
         this.account is set from a session token the server verified against its store (see the
         upgrade handler), so it cannot be spoofed by sending an account name over the socket. */
      if (!isAdminAccount(this.account) || !m.a || typeof m.a !== 'object') return;
      const now = Date.now();
      if (now - (this.admT || 0) > 1000) { this.admT = now; this.admN = 0; }
      if (++this.admN > 30) return;
      if (m.all) { broadcast(room, { t: 'admin', from: this.id, name: this.name, a: m.a }, this); }
      else { const to = room.players.get(m.to); if (to && to !== this) to.send({ t: 'admin', from: this.id, name: this.name, a: m.a }); }
    } else if (m.t === 'av') {
      /* player's chosen avatar appearance: store it and relay to everyone else */
      const now = Date.now();
      if (now - (this.avT || 0) > 1000) { this.avT = now; this.avN = 0; }
      if (++this.avN > 6) return; /* limit how often appearance can change */
      this.av = sanitizeAv(m.av);
      broadcast(room, { t: 'av', id: this.id, av: this.av }, this);
    } else if (m.t === 'pet') {
      /* the party creature walking beside this player: store it and relay to everyone else */
      const now = Date.now();
      if (now - (this.ptT || 0) > 1000) { this.ptT = now; this.ptN = 0; }
      if (++this.ptN > 6) return;
      this.pet = sanitizePet(m.pet);
      broadcast(room, { t: 'pet', id: this.id, pet: this.pet }, this);
    } else if (m.t === 'emote') {
      /* player emote/gesture: relay a short emote id to everyone else in the room */
      const e = typeof m.e === 'string' ? m.e.replace(/[^a-z]/g, '').slice(0, 12) : '';
      if (!e) return;
      const now = Date.now();
      if (now - (this.emT || 0) > 1000) { this.emT = now; this.emN = 0; }
      if (++this.emN > 5) return; /* at most ~5 emotes a second */
      broadcast(room, { t: 'emote', id: this.id, e }, this);
    } else if (m.t === 'trade') {
      /* player-to-player trade: relay offer/confirm messages to one target player.
         The server only passes messages along (rate-limited); each client validates what it
         receives, matching the game's existing client-trusted multiplayer model. */
      const now = Date.now();
      if (now - (this.trT || 0) > 1000) { this.trT = now; this.trN = 0; }
      if (++this.trN > 30) return;
      const k = typeof m.k === 'string' ? m.k.replace(/[^a-z]/g, '').slice(0, 10) : '';
      if (!k) return;
      const to = room.players.get(m.to);
      if (to && to !== this) to.send({ t: 'trade', from: this.id, name: this.name, k, d: (m.d && typeof m.d === 'object') ? m.d : {} });
    } else if (m.t === 'sleep') {
      const now = Date.now();
      if (now - (this.slT || 0) > 1000) { this.slT = now; this.slN = 0; }
      if (++this.slN > 4) return;
      if (m.on && !sleepOk(room)) { this.asleep = false; this.send({ t: 'sleep', k: 'no' }); return; }
      if (this.asleep === !!m.on) return;
      this.asleep = !!m.on;
      sleepSend(room);
    } else if (m.t === 'event') {
      handleEvent(this, m);
    } else if (m.t === 'raid') {
      /* co-op raid: a real-time boss fight run entirely on the server. Players pick moves on
         cooldowns; the server works out every hit, runs the boss's attacks, and streams the
         shared state (boss HP and every fighter's HP) to the whole room. */
      const k = typeof m.k === 'string' ? m.k.replace(/[^a-z]/g, '').slice(0, 10) : '';
      const now = Date.now();
      if (now - (this.rdT || 0) > 1000) { this.rdT = now; this.rdN = 0; }
      if (++this.rdN > 25) return;
      if (k === 'start') {
        if (!room.raid) raidSpawn(room);
        raidAddFighter(room, this, m);
      } else if (k === 'join') {
        if (room.raid) this.send({ t: 'raid', k: 'spawn', boss: pubBoss(room.raid) });
        else this.send({ t: 'raid', k: 'none' });
      } else if (k === 'act') {
        if (!room.raid) { this.send({ t: 'raid', k: 'none' }); return; }
        raidAct(room, this, typeof m.move === 'string' ? m.move : '');
      } else if (k === 'leave') {
        raidRemoveFighter(room, this.id);
      }
    }
  }

  cleanup() {
    if (this.closed) return;
    this.closed = true;
    const room = this.room;
    if (room.players.get(this.id) === this) {
      room.players.delete(this.id);
      broadcast(room, { t: 'leave', id: this.id }, null);
      raidRemoveFighter(room, this.id);
      if (room.players.size === 0) { raidEnd(room); clearTimeout(room.sleepT); rooms.delete(room.name); }
      else sleepSend(room);
    }
  }
}

/* ---------- day/night clock and sleeping ----------
   A day is 24 real minutes from the real clock, plus a per-room offset that grows whenever a room sleeps
   through a night. When at least half the players in a room are asleep, its clock jumps to morning. */
const SLEEP_WAKE = 6.25, SLEEP_MS = 4000;
const roomSkew = new Map(); /* room name -> hours; kept after a room empties, until the server restarts */
function roomHour(room) { return (Date.now() / 60000 + (roomSkew.get(room.name) || 0)) % 24; }
function sleepOk(room) { const h = roomHour(room); return (h >= 18.5 || h < 5.7) && !eventOn('night') && !eventOn('day'); }
function sleepCount(room) {
  const ids = [...room.players.values()].filter((p) => p.asleep).map((p) => p.id), total = room.players.size;
  return { ids, n: ids.length, total, need: Math.max(1, Math.ceil(total / 2)) };
}
function sleepSend(room, quietFor) {
  const c = sleepCount(room);
  /* a newcomer only needs the news if somebody is asleep */
  if (!c.n && quietFor) return;
  broadcast(room, { t: 'sleep', k: 'n', ids: c.ids, n: c.n, need: c.need, total: c.total }, null);
  if (c.n >= c.need && !room.sleepT) room.sleepT = setTimeout(() => sleepDone(room), SLEEP_MS);
  else if (c.n < c.need && room.sleepT) { clearTimeout(room.sleepT); room.sleepT = null; }
}
function sleepDone(room) {
  room.sleepT = null;
  const c = sleepCount(room);
  if (!c.n || c.n < c.need || !sleepOk(room)) return;
  if (!roomSkew.has(room.name) && roomSkew.size > 500) roomSkew.delete(roomSkew.keys().next().value);
  const add = ((SLEEP_WAKE - roomHour(room)) % 24 + 24) % 24;
  roomSkew.set(room.name, ((roomSkew.get(room.name) || 0) + add) % 24);
  for (const p of room.players.values()) p.asleep = false;
  broadcast(room, { t: 'sleep', k: 'dawn', h: roomHour(room) }, null);
}

/* ---------- admins ---------- */
/* verified account keys (lowercase) that count as admins. To add another admin, add their account
   name here. The account comes from a session token the server checks, so typing a name can't fake it. */
const ADMIN_ACCOUNTS = ['aura_farming_sam'];
/* bumped when the client needs newer server features; the game warns an admin if the deployed server is older */
const SERVER_VER = 6;
/* the highest creature level the server accepts from a player: 10 normally, 100 for a verified admin */
const levelCap = (cl) => isAdminAccount(cl.account) ? 100 : 10;
const isAdminAccount = (acc) => !!acc && ADMIN_ACCOUNTS.includes(String(acc).toLowerCase());
/* one entrance announcement per admin per 20 s, so a flaky connection doesn't spam everyone */
const adminAnnounced = new Map();
function announceAdmin(room, client) {
  if (!isAdminAccount(client.account)) return;
  const now = Date.now(), last = adminAnnounced.get(client.account) || 0;
  if (now - last < 20000) { client.send({ t: 'announce', kind: 'adminSelf', n: -1 }); return; }
  adminAnnounced.set(client.account, now);
  broadcast(room, { t: 'announce', kind: 'admin', id: client.id, name: client.name }, client);
  /* tell the admin it went out, and to how many players */
  client.send({ t: 'announce', kind: 'adminSelf', n: room.players.size - 1 });
}

/* ---------- server-wide events (the admin's "ADMIN ABUSE" panel) ----------
   Timed events are stored here with their end time and sent to every room. Players who join while an event
   is running get it in their welcome message. One-shot events (dance party, raid boss) just fire once. */
const EVENT_TIMED = ['coinrain', 'xp2', 'luck2', 'coins2', 'night', 'day', 'frenzy'];
const EVENT_ONESHOT = ['dance', 'raid'];
const activeEvents = new Map(); /* id -> { until, by } */
function eventsPublic() {
  const now = Date.now(), out = [];
  for (const [id, e] of activeEvents) { if (e.until > now) out.push({ id, ms: e.until - now, by: e.by }); else activeEvents.delete(id); }
  return out;
}
function eventOn(id) { const e = activeEvents.get(id); return !!e && e.until > Date.now(); }
function broadcastAll(obj) { for (const room of rooms.values()) broadcast(room, obj, null); }
function handleEvent(cl, m) {
  /* say so instead of staying silent, so the panel can ask for the admin password */
  if (!isAdminAccount(cl.account)) { if (!cl.evD || Date.now() - cl.evD > 1000) { cl.evD = Date.now(); cl.send({ t: 'event', k: 'denied' }); } return; }
  const now = Date.now();
  if (now - (cl.evT || 0) > 1000) { cl.evT = now; cl.evN = 0; }
  if (++cl.evN > 6) return;
  const id = typeof m.id === 'string' ? m.id : '';
  if (m.k === 'stop') {
    const ids = id === 'all' ? [...activeEvents.keys()] : (activeEvents.has(id) ? [id] : []);
    ids.forEach((x) => { activeEvents.delete(x); broadcastAll({ t: 'event', k: 'end', id: x, by: cl.name }); });
    return;
  }
  if (m.k !== 'start') return;
  if (EVENT_ONESHOT.includes(id)) {
    if (id === 'raid') { for (const room of rooms.values()) if (room.players.size && !room.raid) raidSpawn(room); }
    broadcastAll({ t: 'event', k: 'flash', id, ms: id === 'dance' ? 15000 : 0, by: cl.name });
    return;
  }
  if (!EVENT_TIMED.includes(id)) return;
  const mins = Math.max(1, Math.min(60, Math.round(Number(m.mins)) || 5));
  const ms = id === 'coinrain' ? Math.min(mins, 5) * 60000 : mins * 60000; /* coin rain lasts 5 minutes at most */
  if (id === 'night' && activeEvents.has('day')) { activeEvents.delete('day'); broadcastAll({ t: 'event', k: 'end', id: 'day' }); }
  if (id === 'day' && activeEvents.has('night')) { activeEvents.delete('night'); broadcastAll({ t: 'event', k: 'end', id: 'night' }); }
  activeEvents.set(id, { until: now + ms, by: cl.name });
  broadcastAll({ t: 'event', k: 'start', id, ms, by: cl.name });
}

/* ---------- real-time co-op raid ---------- */
const RAID_BOSSES = [
  { name: 'Voidsoar Alpha', look: 'gloamite', bite: 'Void Rend', slam: 'Eclipse Crash' },
  { name: 'Ancient Pyrewyrm', look: 'inferno', bite: 'Molten Fang', slam: 'Magma Eruption' },
  { name: 'Stormcrown Titan', look: 'voltkit', bite: 'Thunder Maul', slam: 'Storm Cataclysm' },
  { name: 'Gloamking', look: 'shadow', bite: 'Shadow Claw', slam: 'Abyssal Quake' },
  { name: 'Tidal Behemoth', look: 'breezie', bite: 'Riptide Crush', slam: 'Tsunami Slam' },
  { name: 'Ironhide Colossus', look: 'ferrit', bite: 'Iron Crunch', slam: 'Earthsplitter' }
];
/* player moves: cooldowns in ms (the server allows a little slack for network lag) */
const RAID_MOVES = {
  strike: { cd: 900, mult: 1 },
  power: { cd: 3800, mult: 2.6 },
  guard: { cd: 5500, dur: 1700 },
  rally: { cd: 20000, heal: 0.3, revive: 0.35 }
};
const RAID_SLACK = 150, RAID_TIME = 240000, RAID_TICK = 100;
const raidHpFor = (lv) => lv >= 10 ? 200 * (lv - 1) : 100 * lv;          /* same as the game's max HP */
const raidBase = (lv) => (40 + lv * 12) * (lv >= 10 ? 2 : 1);            /* Lv 10 doubles attack */
const rnd = (a, b) => a + Math.random() * (b - a);

function pubBoss(r) {
  const now = Date.now();
  return {
    name: r.name, look: r.look, level: r.level, hp: r.hp, maxHp: r.maxHp, enraged: r.enraged,
    fighters: [...r.fighters.values()].map((f) => ({
      id: f.id, name: f.name, line: f.line, sp: f.sp, level: f.level, mv: f.mv, hp: f.hp, maxHp: f.maxHp,
      down: f.down, guard: Math.max(0, f.guardUntil - now), dmg: f.dmg
    }))
  };
}
function raidSpawn(room) {
  const b = RAID_BOSSES[Math.floor(Math.random() * RAID_BOSSES.length)];
  const lvl = 20 + Math.floor(Math.random() * 30);
  const r = {
    name: b.name, look: b.look, biteName: b.bite, slamName: b.slam, level: lvl,
    hp: 3000, maxHp: 3000, enraged: false, fighters: new Map(),
    windup: null, nextAt: Date.now() + 3500, count: 0, started: Date.now(), tick: null, over: false
  };
  room.raid = r;
  r.tick = setInterval(() => raidTick(room), RAID_TICK);
  broadcast(room, { t: 'raid', k: 'spawn', boss: pubBoss(r) }, null);
}
function raidEnd(room) {
  const r = room.raid;
  if (!r) return;
  r.over = true;
  if (r.tick) clearInterval(r.tick);
  room.raid = null;
}
function raidState(room, extra) {
  const o = Object.assign({ t: 'raid', k: 'state', boss: pubBoss(room.raid) }, extra || {});
  broadcast(room, o, null);
}
function raidAddFighter(room, cl, m) {
  const r = room.raid;
  const clean = (v, n) => (typeof v === 'string' ? v : '').replace(/[^a-z0-9 '\-]/gi, '').slice(0, n);
  const lv = Math.max(1, Math.min(levelCap(cl), Math.round(Number(m.level)) || 1));
  let f = r.fighters.get(cl.id);
  if (!f) {
    const maxHp = raidHpFor(lv);
    f = {
      id: cl.id, name: cl.name, line: clean(m.line, 24).toLowerCase(), sp: clean(m.sp, 24).toLowerCase(),
      level: lv, mv: clean(m.mv, 20) || 'Power Move', hp: maxHp, maxHp, down: false, guardUntil: 0, cd: {}, dmg: 0, heal: 0
    };
    r.fighters.set(cl.id, f);
    /* each fighter makes the boss tougher, scaled to how hard they hit */
    /* admin levels above 10 don't make the boss any tougher, so their extra attack really counts */
    const add = Math.round(90 * raidBase(Math.min(lv, 10)));
    r.maxHp += add; r.hp += add;
    broadcast(room, { t: 'raid', k: 'joined', id: cl.id, name: cl.name }, null);
  }
  raidState(room);
}
function raidRemoveFighter(room, id) {
  const r = room.raid;
  if (!r || !r.fighters.has(id)) return;
  r.fighters.delete(id);
  if (r.fighters.size === 0) { broadcast(room, { t: 'raid', k: 'flee' }, null); raidEnd(room); return; }
  raidState(room, { left: id });
}
function raidAct(room, cl, move) {
  const r = room.raid, f = r.fighters.get(cl.id), mv = RAID_MOVES[move];
  if (!f || !mv || r.over) return;
  const now = Date.now();
  if (f.down) return;
  if (now - (f.cd[move] || 0) < mv.cd - RAID_SLACK) return;
  f.cd[move] = now;
  if (move === 'strike' || move === 'power') {
    const crit = Math.random() < (eventOn('luck2') ? 0.24 : 0.12); /* Better Luck doubles raid crits */
    const dmg = Math.round(raidBase(f.level) * mv.mult * rnd(0.85, 1.15) * (crit ? 1.5 : 1));
    r.hp = Math.max(0, r.hp - dmg);
    f.dmg += dmg;
    raidState(room, { ev: { kind: 'hit', by: f.id, name: f.name, move: move === 'power' ? f.mv : 'Strike', power: move === 'power', dmg, crit } });
    if (!r.enraged && r.hp > 0 && r.hp < r.maxHp * 0.35) {
      r.enraged = true;
      raidState(room, { ev: { kind: 'enrage' } });
    }
    if (r.hp <= 0) {
      const parts = [...r.fighters.values()].filter((x) => x.dmg > 0 || x.heal > 0).map((x) => x.id);
      const mvp = [...r.fighters.values()].sort((a, b) => b.dmg - a.dmg)[0];
      broadcast(room, { t: 'raid', k: 'down', boss: pubBoss(r), parts, mvp: mvp ? { id: mvp.id, name: mvp.name, dmg: mvp.dmg } : null }, null);
      raidEnd(room);
    }
  } else if (move === 'guard') {
    f.guardUntil = now + mv.dur;
    raidState(room, { ev: { kind: 'guard', by: f.id, name: f.name } });
  } else if (move === 'rally') {
    const healed = [];
    for (const a of r.fighters.values()) {
      if (a.down) { a.down = false; a.hp = Math.round(a.maxHp * mv.revive); healed.push({ id: a.id, amt: a.hp, revived: true }); }
      else { const amt = Math.min(a.maxHp - a.hp, Math.round(a.maxHp * mv.heal)); a.hp += amt; if (amt > 0) healed.push({ id: a.id, amt }); }
    }
    f.heal += 1;
    raidState(room, { ev: { kind: 'rally', by: f.id, name: f.name, healed } });
  }
}
function raidTick(room) {
  const r = room.raid;
  if (!r || r.over) return;
  const now = Date.now();
  if (now - r.started > RAID_TIME) { broadcast(room, { t: 'raid', k: 'flee' }, null); raidEnd(room); return; }
  const alive = [...r.fighters.values()].filter((f) => !f.down);
  if (r.fighters.size && !alive.length) { broadcast(room, { t: 'raid', k: 'wipe', boss: pubBoss(r) }, null); raidEnd(room); return; }
  const fury = r.enraged ? 1.3 : 1;
  if (r.windup) {
    if (now < r.windup.at) return;
    const w = r.windup, hits = [];
    r.windup = null;
    let targets = w.kind === 'slam' ? alive : alive.filter((f) => f.id === w.target);
    if (!targets.length && w.kind === 'bite' && alive.length) targets = [alive[Math.floor(Math.random() * alive.length)]];
    for (const f of targets) {
      const guarded = f.guardUntil >= now;
      /* hits are sized for a creature of at most Lv 10, so admin HP soaks up far more of them */
      const pct = w.kind === 'slam' ? rnd(0.15, 0.2) : rnd(0.26, 0.34);
      const dmg = Math.max(1, Math.round(raidHpFor(Math.min(f.level, 10)) * pct * fury * (guarded ? 0.25 : 1)));
      f.hp = Math.max(0, f.hp - dmg);
      if (f.hp <= 0) f.down = true;
      hits.push({ id: f.id, name: f.name, dmg, guarded, down: f.down });
    }
    r.nextAt = now + (r.enraged ? 1700 : 2500) + Math.random() * 600;
    raidState(room, { ev: { kind: 'bhit', atk: w.kind, move: w.move, hits } });
    return;
  }
  if (now >= r.nextAt && alive.length) {
    r.count++;
    const slam = r.count % 3 === 0;
    const target = slam ? null : alive[Math.floor(Math.random() * alive.length)];
    const ms = slam ? (r.enraged ? 1500 : 1800) : (r.enraged ? 950 : 1200);
    r.windup = { kind: slam ? 'slam' : 'bite', target: target ? target.id : null, at: now + ms, move: slam ? r.slamName : r.biteName };
    broadcast(room, { t: 'raid', k: 'windup', kind: r.windup.kind, move: r.windup.move, target: r.windup.target, targetName: target ? target.name : '', ms }, null);
  }
}
function broadcast(room, obj, except) {
  const buf = encodeFrame(0x1, Buffer.from(JSON.stringify(obj)));
  for (const p of room.players.values()) if (p !== except) p.sendRaw(buf);
}
function sanitizeAv(a) {
  if (!a || typeof a !== 'object') return null;
  const clamp = (v, lo, hi, d) => { v = Math.round(Number(v)); return (Number.isFinite(v) && v >= lo && v <= hi) ? v : d; };
  return {
    body: clamp(a.body, 0, 359, 210),
    skin: clamp(a.skin, 0, 5, 1),
    shape: clamp(a.shape, 0, 2, 1),
    hat: clamp(a.hat, 0, 5, 0),
    hatHue: clamp(a.hatHue, 0, 359, 40),
    face: clamp(a.face, 0, 2, 0),
    accent: clamp(a.accent, 0, 359, 40)
  };
}
function sanitizePet(p) {
  if (!p || typeof p !== 'object') return null;
  const c = (v) => (typeof v === 'string' ? v.toLowerCase().replace(/[^a-z0-9_]/g, '').slice(0, 24) : '');
  const line = c(p.line), sp = c(p.sp);
  return line && sp ? { line, sp } : null;
}
function publicPlayer(p) {
  return { id: p.id, name: p.name, hue: p.hue, av: p.av, pet: p.pet, x: p.x, y: p.y, z: p.z, yaw: p.yaw };
}

/* ---------- HTTP ---------- */
const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://localhost');
  if (accounts.handle(req, res, url.pathname)) return;
  if (url.pathname === '/health') {
    let players = 0;
    for (const r of rooms.values()) players += r.players.size;
    res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
    res.end(JSON.stringify({ ok: true, rooms: rooms.size, players }));
    return;
  }
  if (url.pathname === '/' || url.pathname === '/index.html') {
    try {
      const html = loadIndex();
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache' });
      res.end(html);
    } catch (e) {
      res.writeHead(500, { 'Content-Type': 'text/plain' });
      res.end('public/index.html is missing');
    }
    return;
  }
  if (url.pathname === '/three.min.js') {
    /* three.js r128 is served from this server: public/three.min.js if you committed it, otherwise the npm package */
    const found = THREE_PATHS.find((p) => fs.existsSync(p));
    if (found) {
      res.writeHead(200, { 'Content-Type': 'application/javascript; charset=utf-8', 'Cache-Control': 'public, max-age=86400' });
      fs.createReadStream(found).pipe(res);
      return;
    }
  }
  res.writeHead(404, { 'Content-Type': 'text/plain' });
  res.end('Not found');
});

server.on('upgrade', (req, socket) => {
  const url = new URL(req.url, 'http://localhost');
  const key = req.headers['sec-websocket-key'];
  if (url.pathname !== '/ws' || !key || String(req.headers.upgrade).toLowerCase() !== 'websocket') {
    socket.destroy();
    return;
  }
  const accept = crypto.createHash('sha1').update(key + GUID).digest('base64');
  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\n' +
    'Upgrade: websocket\r\nConnection: Upgrade\r\n' +
    'Sec-WebSocket-Accept: ' + accept + '\r\n\r\n'
  );
  socket.setNoDelay(true);

  const roomName = cleanRoomName(url.searchParams.get('room'));
  const room = getRoom(roomName);
  /* verify the session token against the account store; only a real, current token grants an account
     (and therefore any admin powers). An unverified or missing token means no account. */
  let verifiedAccount = '';
  try {
    const tok = url.searchParams.get('token');
    if (tok && typeof accounts.userFromToken === 'function') {
      const vu = accounts.userFromToken(tok);
      if (vu) verifiedAccount = vu.key;
    }
  } catch (e) { /* treat any lookup failure as not-signed-in */ }
  const client = room ? new Client(socket, room, url.searchParams.get('name'), verifiedAccount) : null;
  if (!room) {
    socket.write(encodeFrame(0x1, Buffer.from(JSON.stringify({ t: 'full', why: 'rooms' }))));
    socket.end();
    return;
  }
  if (room.players.size >= MAX_PLAYERS) {
    client.send({ t: 'full', why: 'room', max: MAX_PLAYERS });
    client.closed = true;
    socket.end();
    return;
  }
  room.players.set(client.id, client);
  client.send({
    t: 'welcome',
    id: client.id,
    name: client.name,
    hue: client.hue,
    room: room.name,
    max: MAX_PLAYERS,
    players: [...room.players.values()].filter((p) => p !== client).map(publicPlayer),
    doors: [...room.doors],
    ver: SERVER_VER,
    events: eventsPublic(),
    clock: roomHour(room),
    admin: isAdminAccount(client.account)
  });
  broadcast(room, { t: 'join', p: publicPlayer(client) }, client);
  sleepSend(room, client.id);
  announceAdmin(room, client);
});

/* ---------- loops ---------- */
setInterval(() => {
  for (const room of rooms.values()) {
    if (!room.dirty) continue;
    room.dirty = false;
    const s = [];
    for (const p of room.players.values()) s.push([p.id, p.x, p.y, p.z, p.yaw]);
    broadcast(room, { t: 'state', s }, null);
  }
}, TICK_MS);

/* keep idle connections alive through Render's proxy and drop dead ones */
setInterval(() => {
  const now = Date.now();
  for (const room of rooms.values()) {
    for (const p of [...room.players.values()]) {
      if (now - p.lastPong > 70000) { p.close(1001); continue; }
      p.ping();
    }
  }
}, 20000);

let shuttingDown = false;
function shutdown() {
  if (shuttingDown) return;
  shuttingDown = true;
  /* write the latest account data out before we stop, so restarts/deploys never lose progress */
  Promise.resolve(accounts.flushNow()).finally(() => {
    for (const room of rooms.values()) for (const p of room.players.values()) p.close(1001);
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 3000).unref();
  });
}
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
process.on('uncaughtException', (e) => console.error('uncaught', e));

if (require.main === module) {
  /* load the account store first; if it can't load (e.g. the database is unreachable) we refuse
     to start rather than come up empty and overwrite everyone's accounts */
  accounts.init()
    .then((info) => {
      console.log('Shuttlemon accounts store: ' + info.kind + ' (' + info.users + ' users loaded)');
      if (info.kind === 'file' && !process.env.DATA_DIR_OK) {
        console.warn('WARNING: accounts are stored in a local file. On Render\'s free plan this is wiped on every ' +
          'restart/spin-down. Set DATABASE_URL to a free Postgres (Neon/Supabase) so accounts persist.');
      }
      server.listen(PORT, '0.0.0.0', () => console.log('Shuttlemon server listening on ' + PORT));
    })
    .catch((e) => {
      console.error('Could not load the accounts store, so the server will not start (this prevents wiping ' +
        'existing accounts). Check DATABASE_URL. Details:', e.message);
      process.exit(1);
    });
}
module.exports = { server, rooms };
