/* PvZ: DOOM 멀티플레이 + 계정 서버
 * - 방 번호로 접속하는 WebSocket 중계 서버 (최대 4명)
 * - 회원가입/로그인/진행 상황 저장 (salt+scrypt 해시, 서명된 토큰)
 * - 저장소: UPSTASH_REDIS_REST_URL / UPSTASH_REDIS_REST_TOKEN 이 있으면 Upstash Redis(유지됨),
 *           없으면 DATA_DIR(기본 ./data)/accounts.json 파일 (Render 무료 플랜은 재시작 시 초기화됨)
 * - TOKEN_SECRET 환경변수를 지정하면 재시작해도 로그인 토큰이 유지됩니다(권장). */
const http = require('http'), crypto = require('crypto'), fs = require('fs'), path = require('path');
const { WebSocketServer, WebSocket } = require('ws');
process.on('uncaughtException', e => console.error('uncaughtException:', e && e.stack || e));
process.on('unhandledRejection', e => console.error('unhandledRejection:', e && e.stack || e));
const server = http.createServer((req, res) => { res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' }); res.end('PvZ DOOM multiplayer server is running.'); });
const wss = new WebSocketServer({ server, maxPayload: 65536, perMessageDeflate: false });
const send = (ws, o) => { if (ws && ws.readyState === WebSocket.OPEN) { try { ws.send(typeof o === 'string' ? o : JSON.stringify(o)); } catch (e) { /* 연결이 닫히는 중 */ } } };

/* ====== 저장소 / 계정 ====== */
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data'), FILE = path.join(DATA_DIR, 'accounts.json');
const REDIS_URL = process.env.UPSTASH_REDIS_REST_URL, REDIS_TOK = process.env.UPSTASH_REDIS_REST_TOKEN;
let accounts = {}; try { accounts = JSON.parse(fs.readFileSync(FILE, 'utf8')); } catch {}
let fileTimer = null;
function persistFile() { clearTimeout(fileTimer); fileTimer = setTimeout(() => { try { fs.mkdirSync(DATA_DIR, { recursive: true }); fs.writeFileSync(FILE + '.tmp', JSON.stringify(accounts)); fs.renameSync(FILE + '.tmp', FILE); } catch (e) { console.error('계정 파일 저장 실패:', e.message); } }, 500); }
async function rcmd(cmd) { const r = await fetch(REDIS_URL, { method: 'POST', headers: { Authorization: 'Bearer ' + REDIS_TOK, 'content-type': 'application/json' }, body: JSON.stringify(cmd) }); const j = await r.json(); if (j.error) throw new Error(j.error); return j.result; }
const dbGet = async k => REDIS_URL ? JSON.parse((await rcmd(['GET', 'pvzd:acct:' + k])) || 'null') : (accounts[k] || null);
const dbSet = async (k, v) => { if (REDIS_URL) await rcmd(['SET', 'pvzd:acct:' + k, JSON.stringify(v)]); else { accounts[k] = v; persistFile(); } };
const scrypt = (pw, salt) => new Promise((res, rej) => crypto.scrypt(pw, salt, 32, (e, k) => e ? rej(e) : res(k.toString('hex'))));
/* 서명된 로그인 토큰 (서버가 재시작해도 TOKEN_SECRET/저장소가 유지되면 계속 유효) */
let SECRET = process.env.TOKEN_SECRET || null;
const secretReady = (async () => {
  if (SECRET) return;
  try {
    if (REDIS_URL) { let s = await rcmd(['GET', 'pvzd:secret']); if (!s) { s = crypto.randomBytes(32).toString('hex'); await rcmd(['SET', 'pvzd:secret', s]); } SECRET = s; }
    else { const f = path.join(DATA_DIR, 'secret.txt'); try { SECRET = fs.readFileSync(f, 'utf8').trim(); } catch {} if (!SECRET) { SECRET = crypto.randomBytes(32).toString('hex'); try { fs.mkdirSync(DATA_DIR, { recursive: true }); fs.writeFileSync(f, SECRET); } catch {} } }
  } catch (e) { console.error('secret 초기화 실패:', e.message); }
  if (!SECRET) SECRET = crypto.randomBytes(32).toString('hex');
})();
const sign = s => crypto.createHmac('sha256', SECRET).update(s).digest('hex').slice(0, 32);
const mkTok = key => { const b = key + '.' + (Date.now() + 30 * 864e5); return b + '.' + sign(b); };
function verTok(t) {
  t = String(t || ''); const i = t.lastIndexOf('.'); if (i < 0) return null;
  const b = t.slice(0, i), sg = t.slice(i + 1); let ok = false;
  try { ok = crypto.timingSafeEqual(Buffer.from(sign(b)), Buffer.from(sg)); } catch {}
  if (!ok) return null; const j = b.lastIndexOf('.'); if (!(+b.slice(j + 1) > Date.now())) return null; return b.slice(0, j);
}
const fails = new Map(), NICK = /^[0-9A-Za-z\uAC00-\uD7A3_-]{2,12}$/;
const VALID_IDS = new Set([...Array(22).keys(), 100, 101, 102, 200, 201, 202, 300]);
const tooMany = ip => { const f = fails.get(ip); return f && f.n >= 8 && Date.now() - f.t < 600000; };
const noteFail = ip => { const f = fails.get(ip); if (!f || Date.now() - f.t > 600000) fails.set(ip, { n: 1, t: Date.now() }); else { f.n++; f.t = Date.now(); } };
function cleanSave(s) {
  s = s && typeof s === 'object' ? s : {};
  const own = [...new Set((Array.isArray(s.own) ? s.own : []).map(Number).filter(i => VALID_IDS.has(i)))];
  for (const d of [0, 1, 2, 3, 4, 100, 200]) if (!own.includes(d)) own.push(d);
  const lo = s.lo && typeof s.lo === 'object' ? s.lo : {};
  const g = (Array.isArray(lo.g) ? lo.g : [0, 1, 2, 3, 4]).slice(0, 5).map(x => Number(x) | 0); while (g.length < 5) g.push(g.length);
  return { tok: Math.max(0, Math.min(10000000, Number(s.tok) | 0)), own, lo: { g, m: Number(lo.m) || 100, z: Number(lo.z) || 200, d: lo.d === 300 ? 300 : -1 } };
}
async function handleAuth(ws, m) {
  const reply = o => send(ws, o);
  try {
    await secretReady;
    if (m.t === 'save') {
      const k = verTok(m.tok); const a = k && await dbGet(k);
      if (!a) return reply({ t: 'saved', ok: false, expired: true });
      a.save = cleanSave(m.save); await dbSet(k, a); return reply({ t: 'saved', ok: true });
    }
    const nick = String(m.nick || '').trim(), pw = String(m.pw || '');
    if (!NICK.test(nick)) return reply({ t: 'auth', ok: false, err: '닉네임은 2~12자의 한글/영문/숫자/_/- 만 사용할 수 있습니다.' });
    if (pw.length < 4 || pw.length > 32) return reply({ t: 'auth', ok: false, err: '비밀번호는 4~32자여야 합니다.' });
    if (tooMany(ws.ip)) return reply({ t: 'auth', ok: false, err: '시도 횟수가 너무 많습니다. 10분 뒤에 다시 시도해 주세요.' });
    const key = nick.toLowerCase(), acc = await dbGet(key);
    if (m.t === 'register') {
      if (acc) return reply({ t: 'auth', ok: false, err: '이미 사용 중인 닉네임입니다.' });
      const salt = crypto.randomBytes(16).toString('hex'), rec = { nick, salt, hash: await scrypt(pw, salt), save: cleanSave(m.save), created: Date.now() };
      await dbSet(key, rec); return reply({ t: 'auth', ok: true, tok: mkTok(key), nick: rec.nick, save: rec.save });
    }
    const bad = () => { noteFail(ws.ip); return reply({ t: 'auth', ok: false, err: '닉네임 또는 비밀번호가 올바르지 않습니다.' }); };
    if (!acc) return bad();
    const h = Buffer.from(await scrypt(pw, acc.salt), 'hex'), want = Buffer.from(acc.hash, 'hex');
    if (h.length !== want.length || !crypto.timingSafeEqual(h, want)) return bad();
    return reply({ t: 'auth', ok: true, tok: mkTok(key), nick: acc.nick, save: cleanSave(acc.save) });
  } catch (e) { console.error('auth 오류:', e.message); reply({ t: 'auth', ok: false, err: '서버 오류가 발생했습니다. 잠시 후 다시 시도해 주세요.' }); }
}

/* ====== 방 ====== */
const rooms = new Map(), MAX_PLAYERS = 4, GRACE = 25000, SEL_SECONDS = 40;
const roster = room => [...room.peers.values()].map(p => ({ peer: p.id, presence: p.presence, off: p.ws ? 0 : 1 }));
function flush(room) { room.flushT = null; const s = JSON.stringify({ t: 'peers', peers: roster(room) }); for (const p of room.peers.values()) send(p.ws, s); }
function schedule(room, now) { if (now) { clearTimeout(room.flushT); flush(room); return; } if (!room.flushT) room.flushT = setTimeout(() => flush(room), 70); }
function relay(room, id, type, data) {
  const s = JSON.stringify({ t: 'event', peer: id, type, data });
  if (type === 'hit') { const h = room.peers.get(room.hostId); if (h) send(h.ws, s); return; }
  for (const p of room.peers.values()) { if (type === 'zs' && p.id === id) continue; send(p.ws, s); }
}
function destroyRoom(room) { clearTimeout(room.flushT); if (room.sel) clearTimeout(room.sel.timer); rooms.delete(room.code); }
function closeRoom(room) {
  for (const p of room.peers.values()) { clearTimeout(p.rm); send(p.ws, { t: 'room-closed', peer: room.hostId }); send(p.ws, { t: 'peers', peers: [] }); if (p.ws) { p.ws.room = null; p.ws.peerId = null; } }
  room.peers.clear(); destroyRoom(room);
}
function dropPeer(room, id) {
  const p = room.peers.get(id); if (!p) return; clearTimeout(p.rm);
  if (id === room.hostId) return closeRoom(room);
  room.peers.delete(id); if (p.ws) { p.ws.room = null; p.ws.peerId = null; }
  if (room.peers.size === 0) return destroyRoom(room);
  schedule(room, true); checkSel(room);
}
function checkSel(room) { const s = room.sel; if (!s || room.status !== 'sel') return; const live = [...room.peers.values()].filter(p => p.ws); if (live.length && live.every(p => s.ready.has(p.id))) startRoom(room); }
function startRoom(room) { const s = room.sel; if (!s) return; clearTimeout(s.timer); room.sel = null; room.status = 'game'; relay(room, room.hostId, 'evt', { k: 'start', dif: s.dif, dbg: s.dbg, map: s.map }); }
const newCode = () => { let c; do { c = String(Math.floor(100000 + Math.random() * 900000)); } while (rooms.has(c)); return c; };
const okVal = v => typeof v === 'number' || typeof v === 'boolean' || v === null || (typeof v === 'string' && v.length <= 24);
const GUEST_KEYS = ['jt', 'x', 'z', 'jy', 'ya', 'pt', 'hp', 'mh', 'an', 'w', 'fc', 'rl', 'kn', 'gn', 'g', 'pr', 'rd', 'sh'], HOST_KEYS = ['cd', 'cv', 'mp'];
const intIn = (v, lo, hi, d) => { v = Number(v); return Number.isFinite(v) ? Math.max(lo, Math.min(hi, v | 0)) : d; };

async function enterRoom(ws, m) {
  await secretReady;
  const key = verTok(m.tok); if (!key) return send(ws, { t: 'error', code: 'auth', message: '로그인 정보가 만료되었습니다. 로그아웃 후 다시 로그인해 주세요.' });
  const acc = await dbGet(key); if (!acc) return send(ws, { t: 'error', code: 'auth', message: '계정을 찾을 수 없습니다. 다시 로그인해 주세요.' });
  if (ws.room) return send(ws, { t: 'error', message: '이미 방에 접속해 있습니다.' });
  let room;
  if (m.t === 'create') { room = { code: newCode(), status: 'lobby', hostId: null, peers: new Map(), banned: new Set(), flushT: null, sel: null }; rooms.set(room.code, room); }
  else {
    room = rooms.get(String(m.code || '')); if (!room) return send(ws, { t: 'error', message: '그 방은 현재 존재하지 않습니다!' });
    if (room.banned.has(key)) return send(ws, { t: 'error', message: '이 방에서 강퇴되어 다시 들어갈 수 없습니다.' });
    if (room.status !== 'lobby') return send(ws, { t: 'error', message: '이미 게임이 진행 중인 방입니다!' });
    if (room.peers.size >= MAX_PLAYERS) return send(ws, { t: 'error', message: '방이 가득 찼습니다! (최대 4명)' });
    for (const p of room.peers.values()) if (p.key === key) return send(ws, { t: 'error', message: '이미 이 방에 접속해 있는 계정입니다.' });
  }
  const id = crypto.randomUUID(), host = m.t === 'create'; if (host) room.hostId = id;
  const peer = { id, ws, key, nick: acc.nick, rm: null, presence: { n: acc.nick, jt: Date.now(), host: host ? 1 : 0 } };
  room.peers.set(id, peer); ws.room = room; ws.peerId = id;
  send(ws, { t: 'joined', peer: id, code: room.code, host, peers: roster(room) }); schedule(room, true);
}
async function rejoin(ws, m) {
  await secretReady;
  const key = verTok(m.tok), room = rooms.get(String(m.code || '')), p = room && room.peers.get(String(m.peer || ''));
  if (!key || !room || !p || p.key !== key || room.banned.has(key)) return send(ws, { t: 'error', code: 'gone', message: '방이 이미 사라졌거나 다시 들어갈 수 없습니다.' });
  if (p.ws && p.ws !== ws) { send(p.ws, { t: 'replaced' }); p.ws.room = null; p.ws.peerId = null; try { p.ws.terminate(); } catch {} }
  clearTimeout(p.rm); p.ws = ws; ws.room = room; ws.peerId = p.id;
  send(ws, { t: 'rejoined', peer: p.id, code: room.code, host: p.id === room.hostId, status: room.status, peers: roster(room) }); schedule(room, true);
}

wss.on('connection', (ws, req) => {
  ws.ip = String((req.headers['x-forwarded-for'] || req.socket.remoteAddress || '')).split(',')[0].trim();
  ws.lastSeen = Date.now(); ws.bk = { n: 240, t: Date.now() };
  ws.on('pong', () => { ws.lastSeen = Date.now(); });
  ws.on('message', raw => {
    ws.lastSeen = Date.now();
    const now = Date.now(); ws.bk.n = Math.min(240, ws.bk.n + (now - ws.bk.t) * 0.12); ws.bk.t = now; if (ws.bk.n < 1) return; ws.bk.n--;   // 초당 약 120개까지 허용
    let m; try { m = JSON.parse(raw.toString()); } catch { return; }
    if (!m || typeof m !== 'object') return;
    if (m.t === 'ping') return send(ws, { t: 'pong' });
    if (m.t === 'register' || m.t === 'login' || m.t === 'save') return handleAuth(ws, m);
    if (m.t === 'create' || m.t === 'join') return enterRoom(ws, m).catch(e => console.error('enterRoom:', e.message));
    if (m.t === 'rejoin') return rejoin(ws, m).catch(e => console.error('rejoin:', e.message));
    const room = ws.room, id = ws.peerId, peer = room && room.peers.get(id); if (!room || !peer) return;
    const isHost = id === room.hostId;
    if (m.t === 'leave') { dropPeer(room, id); return; }
    if (m.t === 'presence' && m.patch && typeof m.patch === 'object') {
      const safe = {};
      for (const k of GUEST_KEYS) if (m.patch[k] !== undefined && okVal(m.patch[k])) safe[k] = m.patch[k];
      if (isHost) for (const k of HOST_KEYS) if (m.patch[k] !== undefined && okVal(m.patch[k])) safe[k] = m.patch[k];
      peer.presence = { ...peer.presence, ...safe }; schedule(room); return;
    }
    if (m.t === 'ready') { if (room.status === 'sel' && room.sel) { room.sel.ready.add(id); peer.presence.rd = 1; schedule(room); checkSel(room); } return; }
    if (m.t === 'kick') {
      if (!isHost) return; const t = room.peers.get(String(m.peer || '')); if (!t || t.id === room.hostId) return;
      room.banned.add(t.key); send(t.ws, { t: 'kicked' }); const tw = t.ws; dropPeer(room, t.id); if (tw) setTimeout(() => { try { tw.close(); } catch {} }, 300); return;
    }
    if (m.t === 'emit' && typeof m.type === 'string' && m.type.length <= 24) {
      const type = m.type; let data = m.data;
      try { if (JSON.stringify(data === undefined ? null : data).length > 12000) return; } catch { return; }
      if (type === 'evt') {
        if (!isHost || !data || typeof data.k !== 'string') return;
        if (data.k === 'start') return;                                   // 시작 신호는 서버만 보냅니다
        if (data.k === 'sel') {
          if (room.status !== 'lobby') return;
          const s = { dif: intIn(data.dif, 0, 4, 1), dbg: data.dbg ? 1 : 0, map: intIn(data.map, 0, 3, 0), ready: new Set(), timer: null };
          room.status = 'sel'; room.sel = s; s.timer = setTimeout(() => startRoom(room), (SEL_SECONDS + 2) * 1000);
          for (const p of room.peers.values()) { if (p.presence.rd) { p.presence.rd = 0; } }
          return relay(room, id, 'evt', { k: 'sel', dif: s.dif, dbg: s.dbg, map: s.map, t: SEL_SECONDS });
        }
        return relay(room, id, 'evt', data);
      }
      if ((type === 'zs' || type === 'hurt') && !isHost) return;
      if (type === 'chat') { const t = String(data && data.m || '').slice(0, 80); if (!t) return; data = { m: t }; }
      return relay(room, id, type, data);
    }
  });
  ws.on('close', (code, reason) => {
    const room = ws.room, id = ws.peerId; ws.room = null; ws.peerId = null;
    console.log('[close]', code, String(reason || '').slice(0, 40), 'ip=' + ws.ip, room ? 'room=' + room.code : '');
    if (!room || !id) return; const p = room.peers.get(id); if (!p || p.ws !== ws) return;
    p.ws = null; schedule(room); p.rm = setTimeout(() => dropPeer(room, id), GRACE); checkSel(room);   // 25초 동안은 재접속 가능
  });
  ws.on('error', e => console.log('[ws error]', e && e.message));
});
const interval = setInterval(() => { const now = Date.now(); for (const ws of wss.clients) { if (now - ws.lastSeen > 70000) { try { ws.terminate(); } catch {} continue; } try { ws.ping(); } catch {} } }, 20000);
wss.on('close', () => clearInterval(interval));
const port = process.env.PORT || 3000;
server.listen(port, () => console.log(`PvZ DOOM WebSocket server listening on ${port}`));
