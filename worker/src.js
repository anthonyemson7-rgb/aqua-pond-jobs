// Aqua Pond Jobs on Cloudflare Workers + D1 + static assets (public/). Same API as the Render server.

const COLS = new Set(['clients', 'jobs', 'plans']);
const ID_RE = /^[A-Za-z0-9_-]{1,80}$/;
const SESSION_DAYS = 90;
const ITER = 100000;
const enc = new TextEncoder();

const json = (obj, status = 200, headers = {}) => new Response(JSON.stringify(obj), {
  status, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...headers },
});
const err = (status, msg) => json({ error: msg }, status);
const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
const unhex = s => new Uint8Array(s.match(/../g).map(h => parseInt(h, 16)));

async function pbkdf2(pw, salt) {
  const key = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveBits']);
  return crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: ITER }, key, 256);
}
async function hash(pw) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  return 'pbkdf2$' + ITER + '$' + hex(salt) + '$' + hex(await pbkdf2(pw, salt));
}
async function verify(pw, stored) {
  const p = String(stored || '').split('$');
  if (p[0] !== 'pbkdf2' || p.length !== 4) return false;
  const a = new Uint8Array(await pbkdf2(pw, unhex(p[2]))), b = unhex(p[3]);
  if (a.length !== b.length) return false;
  let d = 0; for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}
const token = () => hex(crypto.getRandomValues(new Uint8Array(32)));
const cookies = req => Object.fromEntries((req.headers.get('Cookie') || '').split(';').map(c => c.trim().split('=')).filter(p => p[0]));
const cookie = (t, maxAge) => `sid=${t}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;
const pub = u => ({ id: u.id, email: u.email, name: u.name, role: u.role });
const now = () => Date.now();

async function newSession(env, userId) {
  const t = token();
  await env.DB.prepare('insert into sessions(token,user_id,expires) values(?,?,?)').bind(t, userId, now() + SESSION_DAYS * 864e5).run();
  return cookie(t, SESSION_DAYS * 86400);
}
async function currentUser(req, env) {
  const t = cookies(req).sid;
  if (!t) return null;
  return env.DB.prepare('select u.* from sessions s join users u on u.id=s.user_id where s.token=? and s.expires>?').bind(t, now()).first();
}
async function body(req) { try { return await req.json(); } catch { return null; } }

// login throttle: 10 failures per email per 15 minutes, kept in D1 so it survives isolates
async function tooMany(env, key) {
  const r = await env.DB.prepare('select n,t from fails where k=?').bind(key).first();
  return r && r.n >= 10 && now() - r.t < 9e5;
}
async function noteFail(env, key) {
  await env.DB.prepare(`insert into fails(k,n,t) values(?,1,?) on conflict(k) do update set
    n=case when ?-fails.t<900000 then fails.n+1 else 1 end, t=case when ?-fails.t<900000 then fails.t else ? end`)
    .bind(key, now(), now(), now(), now()).run();
}

async function api(req, env, url) {
  const p = url.pathname, m = req.method, DB = env.DB;
  if (m !== 'GET') {
    const o = req.headers.get('Origin');
    if (o && new URL(o).host !== url.host) return err(403, 'Bad origin');
  }
  if (p === '/api/state' && m === 'GET') {
    const r = await DB.prepare('select count(*) n from users').first();
    return json({ needsSetup: r.n === 0 });
  }
  if (p === '/api/setup' && m === 'POST') {
    const b = await body(req) || {};
    if (!b.email || !b.name || !b.password || b.password.length < 8) return err(400, 'Name, email and a password of 8+ characters are needed');
    const id = crypto.randomUUID();
    // insert only if there are no users yet (single statement, so two first visitors cannot both win)
    const r = await DB.prepare("insert into users(id,email,name,pass,role,created) select ?,?,?,?,'owner',? where not exists (select 1 from users)")
      .bind(id, String(b.email).trim().toLowerCase(), String(b.name).trim(), await hash(b.password), now()).run();
    if (!r.meta.changes) return err(409, 'Already set up. Please sign in.');
    return json({ ok: true }, 200, { 'Set-Cookie': await newSession(env, id) });
  }
  if (p === '/api/login' && m === 'POST') {
    const b = await body(req) || {};
    const email = String(b.email || '').trim().toLowerCase();
    if (await tooMany(env, email)) return err(429, 'Too many tries. Wait 15 minutes.');
    const u = await DB.prepare('select * from users where email=?').bind(email).first();
    if (!u || !(await verify(String(b.password || ''), u.pass))) { await noteFail(env, email); return err(401, 'Email or password is wrong'); }
    await DB.prepare('delete from fails where k=?').bind(email).run();
    return json({ ok: true }, 200, { 'Set-Cookie': await newSession(env, u.id) });
  }
  if (p === '/api/logout' && m === 'POST') {
    const t = cookies(req).sid;
    if (t) await DB.prepare('delete from sessions where token=?').bind(t).run();
    return json({ ok: true }, 200, { 'Set-Cookie': cookie('', 0) });
  }

  const user = await currentUser(req, env);
  if (!user) return err(401, 'Please sign in');
  const isOwner = user.role === 'owner';

  if (p === '/api/me' && m === 'GET') return json(pub(user));
  if (p === '/api/me/password' && m === 'POST') {
    const b = await body(req) || {};
    if (!b.password || b.password.length < 8) return err(400, 'New password needs 8+ characters');
    if (!(await verify(String(b.current || ''), user.pass))) return err(401, 'Current password is wrong');
    await DB.prepare('update users set pass=? where id=?').bind(await hash(b.password), user.id).run();
    return json({ ok: true });
  }
  if (p === '/api/users' && m === 'GET') {
    const { results } = await DB.prepare('select * from users order by created').all();
    return json(results.map(pub));
  }
  if (p === '/api/users' && m === 'POST') {
    if (!isOwner) return err(403, 'Only the owner can do that');
    const b = await body(req) || {};
    if (!b.email || !b.name || !b.password || b.password.length < 8) return err(400, 'Name, email and a password of 8+ characters are needed');
    try {
      await DB.prepare("insert into users(id,email,name,pass,role,created) values(?,?,?,?,'member',?)")
        .bind(crypto.randomUUID(), String(b.email).trim().toLowerCase(), String(b.name).trim(), await hash(b.password), now()).run();
    } catch (e) { if (/UNIQUE/i.test(String(e))) return err(409, 'That email already has an account'); throw e; }
    return json({ ok: true });
  }
  let mm;
  if ((mm = p.match(/^\/api\/users\/([^/]+)$/)) && m === 'DELETE') {
    if (!isOwner) return err(403, 'Only the owner can do that');
    const id = decodeURIComponent(mm[1]);
    if (id === user.id) return err(400, 'You cannot remove yourself');
    await DB.batch([
      DB.prepare('delete from sessions where user_id=?').bind(id),
      DB.prepare("delete from users where id=? and role<>'owner'").bind(id),
    ]);
    return json({ ok: true });
  }
  if (p === '/api/docs' && m === 'GET') {
    const { results } = await DB.prepare('select col,id,data from docs').all();
    const out = { clients: {}, jobs: {}, plans: {} };
    for (const r of results) if (out[r.col]) out[r.col][r.id] = JSON.parse(r.data);
    return json(out);
  }
  if (p === '/api/stamp' && m === 'GET') {
    const r = await DB.prepare('select coalesce(max(updated_at),0) s, count(*) n from docs').first();
    return json({ stamp: r.s + ':' + r.n });
  }
  if ((mm = p.match(/^\/api\/docs\/([a-z]+)\/([^/]+)$/))) {
    const col = mm[1], id = decodeURIComponent(mm[2]);
    if (!COLS.has(col) || !ID_RE.test(id)) return err(400, 'Bad path');
    if (m === 'PUT') {
      const b = await body(req) || {};
      const data = b.data;
      if (!data || typeof data !== 'object' || Array.isArray(data)) return err(400, 'Bad data');
      delete data.id;
      const s = JSON.stringify(data);
      const sql = b.merge
        ? 'insert into docs(col,id,data,updated_at,updated_by) values(?,?,?,?,?) on conflict(col,id) do update set data=json_patch(docs.data,excluded.data), updated_at=excluded.updated_at, updated_by=excluded.updated_by'
        : 'insert into docs(col,id,data,updated_at,updated_by) values(?,?,?,?,?) on conflict(col,id) do update set data=excluded.data, updated_at=excluded.updated_at, updated_by=excluded.updated_by';
      await DB.prepare(sql).bind(col, id, s, now(), user.id).run();
      return json({ ok: true });
    }
    if (m === 'DELETE') {
      await DB.prepare('delete from docs where col=? and id=?').bind(col, id).run();
      return json({ ok: true });
    }
  }
  if (p === '/api/import' && m === 'POST') {
    if (!isOwner) return err(403, 'Only the owner can do that');
    const b = await body(req);
    const ops = Array.isArray(b) ? b : b?.ops;
    if (!Array.isArray(ops)) return err(400, 'File is not an import file');
    const st = DB.prepare('insert into docs(col,id,data,updated_at,updated_by) values(?,?,?,?,?) on conflict(col,id) do update set data=excluded.data, updated_at=excluded.updated_at');
    const batch = [];
    for (const o of ops) {
      const [col, id] = String(o?.path || '').split('/');
      if (o.op !== 'set' || !COLS.has(col) || !ID_RE.test(id || '') || !o.data || typeof o.data !== 'object') continue;
      batch.push(st.bind(col, id, JSON.stringify(o.data), now(), user.id));
    }
    for (let i = 0; i < batch.length; i += 100) await DB.batch(batch.slice(i, i + 100));
    return json({ ok: true, imported: batch.length });
  }
  if (p === '/api/export' && m === 'GET') {
    if (!isOwner) return err(403, 'Only the owner can do that');
    const { results } = await DB.prepare('select col,id,data from docs order by col,id').all();
    const d = new Date().toISOString().slice(0, 10);
    return json(results.map(r => ({ op: 'set', path: r.col + '/' + r.id, data: JSON.parse(r.data) })), 200,
      { 'Content-Disposition': `attachment; filename="aqua-pond-jobs-backup-${d}.json"` });
  }
  return err(404, 'Not found');
}

const SEC = {
  'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'same-origin', 'X-Frame-Options': 'DENY',
  'Strict-Transport-Security': 'max-age=31536000', 'X-Robots-Tag': 'noindex, nofollow',
};

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    let res;
    try {
      if (url.pathname.startsWith('/api/')) res = await api(req, env, url);
      else if (url.pathname === '/healthz') res = new Response('ok');
      else if (url.pathname === '/robots.txt') res = new Response('User-agent: *\nDisallow: /\n', { headers: { 'Content-Type': 'text/plain' } });
      else if (env.ASSETS) res = await env.ASSETS.fetch(req);
      else res = new Response('Not found', { status: 404 });
    } catch (e) {
      console.error(e && e.stack || e);
      res = err(500, 'Server error');
    }
    const h = new Headers(res.headers);
    for (const [k, v] of Object.entries(SEC)) h.set(k, v);
    return new Response(res.body, { status: res.status, headers: h });
  },
  async scheduled(evt, env) {
    await env.DB.prepare('delete from sessions where expires<?').bind(now()).run();
    await env.DB.prepare('delete from fails where t<?').bind(now() - 9e5).run();
  },
};
