// Aqua Pond Jobs: small job book server for Render (Node 18+, Postgres)
const express = require('express');
const { Pool } = require('pg');
const crypto = require('crypto');
const path = require('path');

const PORT = process.env.PORT || 3000;
const COLS = new Set(['clients', 'jobs', 'plans']);
const ID_RE = /^[A-Za-z0-9_-]{1,80}$/;
const SESSION_DAYS = 90;

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL && !/localhost|127\.0\.0\.1/.test(process.env.DATABASE_URL) && !process.env.DATABASE_URL.includes('-a/') && process.env.PGSSL !== 'off'
    ? { rejectUnauthorized: false } : false,
});

async function migrate() {
  await pool.query(`
    create table if not exists users(
      id text primary key, email text unique not null, name text not null,
      pass text not null, role text not null default 'member', created timestamptz default now());
    create table if not exists sessions(
      token text primary key, user_id text not null references users(id) on delete cascade,
      expires timestamptz not null);
    create table if not exists docs(
      col text not null, id text not null, data jsonb not null,
      updated_at timestamptz not null default now(), updated_by text,
      primary key(col, id));
  `);
}

// ---------- password + session helpers ----------
const hash = pw => new Promise((res, rej) => {
  const salt = crypto.randomBytes(16);
  crypto.scrypt(pw, salt, 64, (e, k) => e ? rej(e) : res(salt.toString('hex') + ':' + k.toString('hex')));
});
const verify = (pw, stored) => new Promise(res => {
  const [s, k] = String(stored).split(':');
  if (!s || !k) return res(false);
  crypto.scrypt(pw, Buffer.from(s, 'hex'), 64, (e, d) => res(!e && crypto.timingSafeEqual(d, Buffer.from(k, 'hex'))));
});
const cookies = req => Object.fromEntries((req.headers.cookie || '').split(';').map(c => c.trim().split('=').map(decodeURIComponent)).filter(p => p[0]));
function setSession(res, token, maxAgeS) {
  res.setHeader('Set-Cookie', `sid=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAgeS}` + (process.env.NODE_ENV === 'production' ? '; Secure' : ''));
}
async function newSession(res, userId) {
  const token = crypto.randomBytes(32).toString('hex');
  await pool.query(`insert into sessions(token,user_id,expires) values($1,$2,now()+interval '${SESSION_DAYS} days')`, [token, userId]);
  setSession(res, token, SESSION_DAYS * 86400);
}
const pub = u => ({ id: u.id, email: u.email, name: u.name, role: u.role });

// login throttle: 10 failed tries per email+ip per 15 minutes
const fails = new Map();
const tooMany = key => { const f = fails.get(key); return f && f.n >= 10 && Date.now() - f.t < 9e5; };
const noteFail = key => { const f = fails.get(key); fails.set(key, f && Date.now() - f.t < 9e5 ? { n: f.n + 1, t: f.t } : { n: 1, t: Date.now() }); };

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '5mb' }));
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'same-origin');
  res.setHeader('X-Frame-Options', 'DENY');
  next();
});
const wrap = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

async function auth(req, res, next) {
  const t = cookies(req).sid;
  if (t) {
    const { rows } = await pool.query('select u.* from sessions s join users u on u.id=s.user_id where s.token=$1 and s.expires>now()', [t]);
    if (rows[0]) { req.user = rows[0]; return next(); }
  }
  res.status(401).json({ error: 'Please sign in' });
}
const owner = (req, res, next) => req.user.role === 'owner' ? next() : res.status(403).json({ error: 'Only the owner can do that' });
// Same-origin check for state-changing requests (cookie CSRF protection)
app.use('/api', (req, res, next) => {
  if (req.method === 'GET') return next();
  const o = req.headers.origin;
  if (o && new URL(o).host !== req.headers.host) return res.status(403).json({ error: 'Bad origin' });
  next();
});

// ---------- auth routes ----------
app.get('/api/state', wrap(async (req, res) => {
  const { rows } = await pool.query('select count(*)::int n from users');
  res.json({ needsSetup: rows[0].n === 0 });
}));
app.post('/api/setup', wrap(async (req, res) => {
  const { email, name, password } = req.body || {};
  if (!email || !name || !password || password.length < 8) return res.status(400).json({ error: 'Name, email and a password of 8+ characters are needed' });
  const client = await pool.connect();
  try {
    await client.query('begin');
    await client.query('lock table users in exclusive mode');
    const { rows } = await client.query('select count(*)::int n from users');
    if (rows[0].n > 0) { await client.query('rollback'); return res.status(409).json({ error: 'Already set up. Please sign in.' }); }
    const id = crypto.randomUUID();
    await client.query('insert into users(id,email,name,pass,role) values($1,$2,$3,$4,$5)', [id, email.trim().toLowerCase(), name.trim(), await hash(password), 'owner']);
    await client.query('commit');
    await newSession(res, id);
    res.json({ ok: true });
  } catch (e) { await client.query('rollback').catch(() => {}); throw e; } finally { client.release(); }
}));
app.post('/api/login', wrap(async (req, res) => {
  const email = String(req.body?.email || '').trim().toLowerCase(), key = email + '|' + req.ip;
  if (tooMany(key)) return res.status(429).json({ error: 'Too many tries. Wait 15 minutes.' });
  const { rows } = await pool.query('select * from users where email=$1', [email]);
  if (!rows[0] || !(await verify(String(req.body?.password || ''), rows[0].pass))) { noteFail(key); return res.status(401).json({ error: 'Email or password is wrong' }); }
  fails.delete(key);
  await newSession(res, rows[0].id);
  res.json({ ok: true });
}));
app.post('/api/logout', wrap(async (req, res) => {
  const t = cookies(req).sid;
  if (t) await pool.query('delete from sessions where token=$1', [t]);
  setSession(res, '', 0);
  res.json({ ok: true });
}));
app.get('/api/me', wrap(auth), (req, res) => res.json(pub(req.user)));
app.post('/api/me/password', wrap(auth), wrap(async (req, res) => {
  const { current, password } = req.body || {};
  if (!password || password.length < 8) return res.status(400).json({ error: 'New password needs 8+ characters' });
  if (!(await verify(String(current || ''), req.user.pass))) return res.status(401).json({ error: 'Current password is wrong' });
  await pool.query('update users set pass=$1 where id=$2', [await hash(password), req.user.id]);
  res.json({ ok: true });
}));

// ---------- team ----------
app.get('/api/users', wrap(auth), wrap(async (req, res) => {
  const { rows } = await pool.query('select * from users order by created');
  res.json(rows.map(pub));
}));
app.post('/api/users', wrap(auth), owner, wrap(async (req, res) => {
  const { email, name, password } = req.body || {};
  if (!email || !name || !password || password.length < 8) return res.status(400).json({ error: 'Name, email and a password of 8+ characters are needed' });
  try {
    await pool.query('insert into users(id,email,name,pass,role) values($1,$2,$3,$4,$5)', [crypto.randomUUID(), email.trim().toLowerCase(), name.trim(), await hash(password), 'member']);
  } catch (e) { if (e.code === '23505') return res.status(409).json({ error: 'That email already has an account' }); throw e; }
  res.json({ ok: true });
}));
app.delete('/api/users/:id', wrap(auth), owner, wrap(async (req, res) => {
  if (req.params.id === req.user.id) return res.status(400).json({ error: 'You cannot remove yourself' });
  await pool.query("delete from users where id=$1 and role<>'owner'", [req.params.id]);
  res.json({ ok: true });
}));

// ---------- documents ----------
const colOk = (req, res, next) => COLS.has(req.params.col) && (!req.params.id || ID_RE.test(req.params.id)) ? next() : res.status(400).json({ error: 'Bad path' });
app.get('/api/docs', wrap(auth), wrap(async (req, res) => {
  const { rows } = await pool.query('select col,id,data,updated_at from docs');
  const out = { clients: {}, jobs: {}, plans: {} }; let latest = 0;
  for (const r of rows) { out[r.col][r.id] = r.data; latest = Math.max(latest, +r.updated_at); }
  res.json({ ...out, stamp: latest });
}));
app.get('/api/stamp', wrap(auth), wrap(async (req, res) => {
  const { rows } = await pool.query('select coalesce(extract(epoch from max(updated_at))*1000,0)::float8 s, count(*)::int n from docs');
  res.json({ stamp: rows[0].s + ':' + rows[0].n });
}));
app.put('/api/docs/:col/:id', wrap(auth), colOk, wrap(async (req, res) => {
  const { data, merge } = req.body || {};
  if (!data || typeof data !== 'object' || Array.isArray(data)) return res.status(400).json({ error: 'Bad data' });
  delete data.id;
  const sql = merge
    ? 'insert into docs(col,id,data,updated_by) values($1,$2,$3,$4) on conflict(col,id) do update set data=docs.data||excluded.data, updated_at=now(), updated_by=excluded.updated_by'
    : 'insert into docs(col,id,data,updated_by) values($1,$2,$3,$4) on conflict(col,id) do update set data=excluded.data, updated_at=now(), updated_by=excluded.updated_by';
  await pool.query(sql, [req.params.col, req.params.id, data, req.user.id]);
  res.json({ ok: true });
}));
app.delete('/api/docs/:col/:id', wrap(auth), colOk, wrap(async (req, res) => {
  await pool.query('delete from docs where col=$1 and id=$2', [req.params.col, req.params.id]);
  // touch nothing else; polling sees count change
  res.json({ ok: true });
}));

// ---------- import / export (owner) ----------
app.post('/api/import', wrap(auth), owner, wrap(async (req, res) => {
  const ops = Array.isArray(req.body) ? req.body : req.body?.ops;
  if (!Array.isArray(ops)) return res.status(400).json({ error: 'File is not an import file' });
  const client = await pool.connect(); let n = 0;
  try {
    await client.query('begin');
    for (const o of ops) {
      const [col, id] = String(o.path || '').split('/');
      if (o.op !== 'set' || !COLS.has(col) || !ID_RE.test(id || '') || !o.data || typeof o.data !== 'object') continue;
      await client.query('insert into docs(col,id,data,updated_by) values($1,$2,$3,$4) on conflict(col,id) do update set data=excluded.data, updated_at=now()', [col, id, o.data, req.user.id]);
      n++;
    }
    await client.query('commit');
  } catch (e) { await client.query('rollback').catch(() => {}); throw e; } finally { client.release(); }
  res.json({ ok: true, imported: n });
}));
app.get('/api/export', wrap(auth), owner, wrap(async (req, res) => {
  const { rows } = await pool.query('select col,id,data from docs order by col,id');
  const d = new Date().toISOString().slice(0, 10);
  res.setHeader('Content-Disposition', `attachment; filename="aqua-pond-jobs-backup-${d}.json"`);
  res.json(rows.map(r => ({ op: 'set', path: r.col + '/' + r.id, data: r.data })));
}));

app.get('/healthz', (req, res) => res.send('ok'));
app.use(express.static(path.join(__dirname, 'public'), { maxAge: '1h', index: 'index.html' }));
app.use((err, req, res, next) => { console.error(err); res.status(500).json({ error: 'Server error' }); });

migrate()
  .then(() => setInterval(() => pool.query('delete from sessions where expires<now()').catch(() => {}), 864e5))
  .then(() => app.listen(PORT, () => console.log('Aqua Pond Jobs on ' + PORT)))
  .catch(e => { console.error('Startup failed', e); process.exit(1); });
