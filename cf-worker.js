// 서클 파이터 서버 (Cloudflare Worker)
//  - /turn   : 학교 와이파이용 중계 서버(TURN) 접속 정보 발급
//  - /signup /login /me /save /logout : 계정
// 필요한 설정
//  1) D1 데이터베이스 바인딩 이름: DB
//  2) 비밀 변수(Secret): TURN_KEY_ID, TURN_KEY_API_TOKEN

const H = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type',
  'Cache-Control': 'no-store',
};
const J = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { ...H, 'Content-Type': 'application/json' } });
const enc = new TextEncoder();
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
const rnd = n => hex(crypto.getRandomValues(new Uint8Array(n)));

async function hashPw(pw, salt) {
  const k = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: enc.encode(salt), iterations: 10000 }, k, 256);
  return hex(bits);
}
let ready = false;
async function init(db) {
  if (ready) return;
  await db.batch([
    db.prepare('CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, salt TEXT, hash TEXT, data TEXT, updated INTEGER)'),
    db.prepare('CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, uid TEXT, created INTEGER)'),
  ]);
  ready = true;
}
const cleanId = s => String(s || '').normalize('NFC').trim();
const okId = s => s.length >= 1 && s.length <= 12 && !/[\u0000-\u001f\u007f]/.test(s);
async function who(db, token) {
  if (!token) return null;
  const r = await db.prepare('SELECT uid FROM sessions WHERE token=?').bind(String(token)).first();
  return r ? r.uid : null;
}

async function turn(env) {
  const r = await fetch(`https://rtc.live.cloudflare.com/v1/turn/keys/${env.TURN_KEY_ID}/credentials/generate-ice-servers`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${env.TURN_KEY_API_TOKEN}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ ttl: 21600 }),
  });
  if (!r.ok) return J({ error: 'turn ' + r.status }, 502);
  const d = await r.json();
  const list = (Array.isArray(d.iceServers) ? d.iceServers : [d.iceServers]).map(s => ({
    ...s, urls: (Array.isArray(s.urls) ? s.urls : [s.urls]).filter(u => !/:53(\?|$)/.test(u)),
  }));
  return J({ iceServers: list });
}

export default {
  async fetch(req, env) {
    if (req.method === 'OPTIONS') return new Response(null, { headers: H });
    const path = new URL(req.url).pathname;
    try {
      if (path === '/turn') return await turn(env);
      if (req.method !== 'POST') return J({ ok: true, name: 'circlefighter' });
      const db = env.DB; await init(db);
      let b = {}; try { b = JSON.parse(await req.text() || '{}'); } catch (_) {}

      if (path === '/signup') {
        const id = cleanId(b.id), pw = String(b.pw || '');
        if (!okId(id)) return J({ error: '아이디는 1~12자로 해 주세요' }, 400);
        if (pw.length < 1 || pw.length > 64) return J({ error: '비밀번호를 입력해 주세요' }, 400);
        if (await db.prepare('SELECT id FROM users WHERE id=?').bind(id).first()) return J({ error: '이미 있는 아이디예요' }, 409);
        const salt = rnd(16), hash = await hashPw(pw, salt);
        const data = JSON.stringify(b.data || {}).slice(0, 40000);
        const token = rnd(24), now = Date.now();
        await db.batch([
          db.prepare('INSERT INTO users (id,salt,hash,data,updated) VALUES (?,?,?,?,?)').bind(id, salt, hash, data, now),
          db.prepare('INSERT INTO sessions (token,uid,created) VALUES (?,?,?)').bind(token, id, now),
        ]);
        return J({ ok: true, id, token, data: JSON.parse(data) });
      }
      if (path === '/login') {
        const id = cleanId(b.id), pw = String(b.pw || '');
        const u = await db.prepare('SELECT * FROM users WHERE id=?').bind(id).first();
        if (!u || (await hashPw(pw, u.salt)) !== u.hash) return J({ error: '아이디 또는 비밀번호가 맞지 않아요' }, 401);
        const token = rnd(24);
        await db.prepare('INSERT INTO sessions (token,uid,created) VALUES (?,?,?)').bind(token, id, Date.now()).run();
        return J({ ok: true, id, token, data: JSON.parse(u.data || '{}') });
      }
      if (path === '/me') {
        const id = await who(db, b.token);
        if (!id) return J({ error: 'session' }, 401);
        const u = await db.prepare('SELECT data FROM users WHERE id=?').bind(id).first();
        return J({ ok: true, id, data: JSON.parse((u && u.data) || '{}') });
      }
      if (path === '/save') {
        const id = await who(db, b.token);
        if (!id) return J({ error: 'session' }, 401);
        const data = JSON.stringify(b.data || {});
        if (data.length > 40000) return J({ error: 'too big' }, 413);
        await db.prepare('UPDATE users SET data=?, updated=? WHERE id=?').bind(data, Date.now(), id).run();
        return J({ ok: true });
      }
      if (path === '/logout') {
        await db.prepare('DELETE FROM sessions WHERE token=?').bind(String(b.token || '')).run();
        return J({ ok: true });
      }
      return J({ error: 'not found' }, 404);
    } catch (e) {
      return J({ error: 'server', detail: String(e && e.message || e) }, 500);
    }
  },
};
