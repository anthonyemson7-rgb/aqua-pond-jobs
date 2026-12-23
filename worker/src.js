// Aqua Pond Jobs on Cloudflare Workers + D1 + R2 photos + static assets (public/).
import { WorkerEntrypoint } from 'cloudflare:workers';

const COLS = new Set(['clients', 'jobs', 'plans', 'enquiries', 'templates']);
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

// ---------- settings ----------
const SETTINGS_DEFAULT = { reminders: false, sms: false, confirmOnBook: false, phone: '', home: 'LU7 9NN' };
const SETTINGS_KEYS = Object.keys(SETTINGS_DEFAULT);
async function getSettings(env) {
  const r = await env.DB.prepare("select data from docs where col='settings' and id='main'").first();
  return { ...SETTINGS_DEFAULT, ...(r ? JSON.parse(r.data) : {}), from: env.FROM_EMAIL || '' };
}
async function getDoc(env, col, id) {
  const r = await env.DB.prepare('select data from docs where col=? and id=?').bind(col, id).first();
  return r ? JSON.parse(r.data) : null;
}
async function putDoc(env, col, id, data, by) {
  await env.DB.prepare('insert into docs(col,id,data,updated_at,updated_by) values(?,?,?,?,?) on conflict(col,id) do update set data=excluded.data, updated_at=excluded.updated_at, updated_by=excluded.updated_by')
    .bind(col, id, JSON.stringify(data), now(), by || 'system').run();
}
const londonDate = ms => new Intl.DateTimeFormat('en-CA', { timeZone: 'Europe/London' }).format(new Date(ms));

// ---------- customer messages (Brevo) ----------
const SERVICE_WORDS = { 'Full Pond Clean': 'full pond clean', 'Clean - Filter and Pump': 'pond maintenance visit', 'Other': 'pond visit' };
function ukMobile(v) {
  let d = String(v || '').replace(/[^\d+]/g, '');
  if (d.startsWith('+')) d = d.slice(1);
  if (d.startsWith('0044')) d = d.slice(2);
  if (d.startsWith('07')) d = '44' + d.slice(1);
  return /^447\d{9}$/.test(d) ? d : '';
}
function buildMessages(job, client, kind, settings) {
  const first = (String(client?.name || '').trim().split(/\s+/).find(w => !/^(mr|mrs|ms|miss|dr)\.?$/i.test(w)) || 'there');
  const day = new Date(job.date + 'T12:00:00Z').toLocaleDateString('en-GB', { weekday: 'long', day: 'numeric', month: 'long', timeZone: 'Europe/London' });
  const at = job.start ? ` at ${job.start}` : '';
  const what = SERVICE_WORDS[job.type] || 'pond visit';
  const lead = kind === 'reminder' ? `a reminder that Aqua Pond is coming tomorrow, ${day}${at}, for your ${what}.` : `your ${what} with Aqua Pond is booked for ${day}${at}.`;
  const shortDay = new Date(job.date + 'T12:00:00Z').toLocaleDateString('en-GB', { weekday: 'short', day: 'numeric', month: 'short', timeZone: 'Europe/London' });
  const sms = (kind === 'reminder' ? `Hi ${first}, Aqua Pond is due tomorrow (${shortDay}${at}) for your ${what}.` : `Hi ${first}, your Aqua Pond ${what} is booked for ${shortDay}${at}.`) + ` To change, ${settings.phone ? 'call ' + settings.phone : 'email ' + settings.from}.` + ' Anthony';
  const subject = kind === 'reminder' ? `Reminder: Aqua Pond visit tomorrow, ${day}` : `Your Aqua Pond booking: ${day}`;
  const text = `Hi ${first},\n\n${kind === 'reminder' ? 'Just a reminder that' : 'Thank you for booking with Aqua Pond. Your'} ${kind === 'reminder' ? `Aqua Pond is coming tomorrow, ${day}${at}, for your ${what}.` : `${what} is booked for ${day}${at}.`}\n\nIf you need to change the date, just reply to this email${settings.phone ? ` or call ${settings.phone}` : ''}.\n\nThanks,\nAnthony\nAqua Pond\n${settings.from}`;
  return { sms, subject, text, email: client?.email || '', mobile: ukMobile(client?.mobile) || ukMobile(client?.phone) };
}
async function brevo(env, path, body) {
  const r = await fetch('https://api.brevo.com/v3' + path, { method: 'POST', headers: { 'api-key': env.BREVO_KEY, 'content-type': 'application/json', accept: 'application/json' }, body: JSON.stringify(body) });
  if (!r.ok) throw new Error('Brevo ' + r.status + ' ' + (await r.text()).slice(0, 200));
  return r.json().catch(() => ({}));
}
const escHtml = v => String(v).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
async function notify(env, jobId, kind, by) {
  if (!env.BREVO_KEY || !env.FROM_EMAIL) throw new Error('Brevo is not connected yet');
  const settings = await getSettings(env);
  const job = await getDoc(env, 'jobs', jobId);
  if (!job || job.status !== 'open' || !job.date) throw new Error('Job is not booked');
  const client = job.clientId ? await getDoc(env, 'clients', job.clientId) : null;
  const m = buildMessages(job, client, kind, settings);
  const out = { kind, at: new Date().toISOString(), by: by || 'auto' };
  if (m.email) {
    try {
      await brevo(env, '/smtp/email', { sender: { name: 'Aqua Pond', email: settings.from }, replyTo: { email: settings.from, name: 'Aqua Pond' },
        to: [{ email: m.email, name: client?.name || undefined }], subject: m.subject, textContent: m.text,
        htmlContent: '<div style="font:15px/1.5 Arial,sans-serif;color:#0d2229">' + escHtml(m.text).replace(/\n/g, '<br>') + '</div>', tags: ['aqua-pond-jobs', kind] });
      out.email = 'sent';
    } catch (e) { out.email = 'failed: ' + String(e.message || e).slice(0, 120); }
  } else out.email = 'no email';
  if (settings.sms && m.mobile) {
    try { await brevo(env, '/transactionalSMS/send', { sender: 'AquaPond', recipient: m.mobile, content: m.sms, type: 'transactional', tag: kind }); out.sms = 'sent'; }
    catch (e) { out.sms = 'failed: ' + String(e.message || e).slice(0, 120); }
  } else out.sms = settings.sms ? 'no mobile' : 'off';
  const fresh = await getDoc(env, 'jobs', jobId) || job;
  fresh.sent = [...(fresh.sent || []), out].slice(-20);
  if (kind === 'reminder' && (out.email === 'sent' || out.sms === 'sent')) fresh.reminderSentFor = job.date;
  if (kind === 'confirm' && (out.email === 'sent' || out.sms === 'sent')) fresh.confirmSentFor = job.date;
  await putDoc(env, 'jobs', jobId, fresh, by);
  return out;
}
async function sendDayBefore(env) {
  const settings = await getSettings(env);
  if (!settings.reminders || !env.BREVO_KEY) return { skipped: true };
  const tomorrow = londonDate(Date.now() + 864e5);
  const { results } = await env.DB.prepare("select id,data from docs where col='jobs' and json_extract(data,'$.status')='open' and json_extract(data,'$.date')=?").bind(tomorrow).all();
  const done = [];
  for (const r of results) {
    const j = JSON.parse(r.data);
    if (j.remind === false || j.reminderSentFor === tomorrow) continue;
    try { done.push(await notify(env, r.id, 'reminder', 'auto')); } catch (e) { console.error('reminder', r.id, e.message); }
  }
  return { tomorrow, sent: done.length };
}

// ---------- website enquiries ----------
async function nextJobNo(env) {
  const r = await env.DB.prepare("select coalesce(max(cast(json_extract(data,'$.no') as integer)),0) n from docs where col='jobs'").first();
  return (r?.n || 0) + 1;
}
// ---------- phone notifications (Web Push, empty payload, VAPID signed) ----------
const b64u = buf => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
async function getVapid(env) {
  const r = await env.DB.prepare("select data from docs where col='settings' and id='vapid'").first();
  if (r) { const v = JSON.parse(r.data); return { pub: v.pub, key: await crypto.subtle.importKey('jwk', v.jwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']) }; }
  const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const pub = b64u(await crypto.subtle.exportKey('raw', kp.publicKey)), jwk = await crypto.subtle.exportKey('jwk', kp.privateKey);
  await env.DB.prepare("insert into docs(col,id,data,updated_at,updated_by) values('settings','vapid',?,?, 'system') on conflict(col,id) do nothing").bind(JSON.stringify({ pub, jwk }), now()).run();
  return getVapid(env);
}
async function sendPush(env, onlyUser) {
  const { results } = await env.DB.prepare("select id,data from docs where col='settings' and id like 'push:%'").all();
  if (!results.length) return { sent: 0 };
  const v = await getVapid(env);
  let sent = 0;
  for (const r of results) {
    const sub = JSON.parse(r.data);
    if (onlyUser && sub.user !== onlyUser) continue;
    try {
      const aud = new URL(sub.endpoint).origin;
      const enc = o => b64u(new TextEncoder().encode(JSON.stringify(o)));
      const unsigned = enc({ typ: 'JWT', alg: 'ES256' }) + '.' + enc({ aud, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: 'https://jobs.aquapond.co.uk' });
      const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, v.key, new TextEncoder().encode(unsigned));
      const res = await fetch(sub.endpoint, { method: 'POST', headers: { Authorization: 'vapid t=' + unsigned + '.' + b64u(sig) + ', k=' + v.pub, TTL: '86400', Urgency: 'high', 'Content-Length': '0' } });
      if (res.status === 404 || res.status === 410) await env.DB.prepare("delete from docs where col='settings' and id=?").bind(r.id).run();
      else if (res.ok) sent++;
      else console.error('push', res.status, (await res.text()).slice(0, 200));
    } catch (e) { console.error('push', e.message); }
  }
  return { sent };
}

// A website enquiry is kept in the Inbox (col 'enquiries'); it only becomes a client and job when someone presses "Make job".
async function storeEnquiry(env, p) {
  const fields = Array.isArray(p?.fields) ? p.fields.filter(f => Array.isArray(f) && f.length === 2).map(([k, v]) => [String(k).slice(0, 80), String(v).slice(0, 4000)]).slice(0, 40) : [];
  if (!fields.length) return { ok: false };
  const pick = re => (fields.find(([k]) => re.test(k)) || [])[1] || '';
  const doc = {
    at: new Date().toISOString(), status: 'new', formName: String(p.formName || 'Website enquiry').slice(0, 100), page: String(p.page || '').slice(0, 300),
    name: pick(/name/i).trim().slice(0, 120),
    email: (fields.map(f => f[1]).find(v => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v.trim())) || '').trim().toLowerCase(),
    phone: pick(/phone|tel|mobile/i).trim().slice(0, 40),
    address: [pick(/address|street/i), pick(/town|city/i), pick(/post ?code/i)].map(v => v.trim()).filter(Boolean).join(', ').slice(0, 300),
    fields, replies: [],
  };
  await putDoc(env, 'enquiries', crypto.randomUUID(), doc, 'website');
  try { await sendPush(env); } catch (e) { console.error('push', e.message); }
  return { ok: true };
}
const DEFAULT_TEMPLATES = [
  { name: 'Thanks, quote to follow', subject: 'Your pond enquiry', body: 'Hi {first},\n\nThank you for getting in touch with Aqua Pond. I have your details and will get back to you with a price shortly.\n\nIf you have any photos of the pond and filter, just reply to this email with them, as they help me give you an accurate quote.\n\nThanks,\nAnthony\nAqua Pond' },
  { name: 'Ask for photos and size', subject: 'Your pond enquiry', body: 'Hi {first},\n\nThanks for your enquiry. So I can give you a price, could you reply with:\n\n- a few photos of the pond and the filter\n- roughly how big the pond is (length, width and depth)\n- how many fish you have\n\nThanks,\nAnthony\nAqua Pond' },
  { name: 'Offer a visit', subject: 'Booking your pond visit', body: 'Hi {first},\n\nThanks for getting in touch. I can come out on [day and date] at [time]. Does that suit you? Just reply to confirm, or let me know a better day.\n\nThanks,\nAnthony\nAqua Pond' },
  { name: 'Outside our area', subject: 'Your pond enquiry', body: 'Hi {first},\n\nThank you for contacting Aqua Pond. Unfortunately you are outside the area I cover, so I am not able to help on this occasion. I am sorry I can\'t be more help.\n\nAll the best,\nAnthony\nAqua Pond' },
];
async function ensureTemplates(env) {
  const r = await env.DB.prepare("select count(*) n from docs where col='templates'").first();
  if (r.n) return;
  for (const t of DEFAULT_TEMPLATES) await putDoc(env, 'templates', crypto.randomUUID(), t, 'system');
}
async function replyEnquiry(env, id, subject, text, by) {
  if (!env.BREVO_KEY || !env.FROM_EMAIL) throw new Error('Brevo is not connected yet');
  const q = await getDoc(env, 'enquiries', id);
  if (!q) throw new Error('Enquiry not found');
  if (!q.email) throw new Error('This enquiry has no email address');
  subject = String(subject || '').trim().slice(0, 200); text = String(text || '').trim().slice(0, 20000);
  if (!subject || !text) throw new Error('Add a subject and a message');
  const from = env.FROM_EMAIL;
  await brevo(env, '/smtp/email', { sender: { name: 'Aqua Pond', email: from }, replyTo: { email: from, name: 'Aqua Pond' }, to: [{ email: q.email, name: q.name || undefined }], bcc: [{ email: from }],
    subject, textContent: text, htmlContent: '<div style="font:15px/1.5 Arial,sans-serif;color:#0d2229">' + escHtml(text).replace(/\n/g, '<br>') + '</div>', tags: ['aqua-pond-jobs', 'enquiry-reply'] });
  const fresh = await getDoc(env, 'enquiries', id) || q;
  fresh.replies = [...(fresh.replies || []), { at: new Date().toISOString(), by, subject, text }].slice(-30);
  if (fresh.status === 'new') fresh.status = 'replied';
  await putDoc(env, 'enquiries', id, fresh, by);
  return { ok: true };
}
async function convertEnquiry(env, id, by) {
  const q = await getDoc(env, 'enquiries', id);
  if (!q) throw new Error('Enquiry not found');
  if (q.jobId) { const j = await getDoc(env, 'jobs', q.jobId); if (j) return { ok: true, jobId: q.jobId, no: j.no }; }
  const r = await createEnquiry(env, { formName: q.formName, fields: q.fields, page: q.page });
  q.jobId = r.jobId; q.status = 'job';
  await putDoc(env, 'enquiries', id, q, by);
  return r;
}
async function createEnquiry(env, p) {
  const fields = Array.isArray(p?.fields) ? p.fields.filter(f => Array.isArray(f) && f.length === 2).map(([k, v]) => [String(k).slice(0, 80), String(v).slice(0, 4000)]).slice(0, 40) : [];
  if (!fields.length) return { ok: false };
  const pick = re => (fields.find(([k]) => re.test(k)) || [])[1] || '';
  const name = pick(/name/i).trim().slice(0, 120);
  const email = (fields.map(f => f[1]).find(v => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v.trim())) || '').trim().toLowerCase();
  const phone = pick(/phone|tel|mobile/i).trim().slice(0, 40);
  const address = [pick(/address|street/i), pick(/town|city/i), pick(/post ?code/i)].map(v => v.trim()).filter(Boolean).join(', ').slice(0, 300);
  const all = fields.map(([k, v]) => `${k.replace(/[_-]+/g, ' ')}: ${v}`).join('\n');
  // reuse an existing client with the same email or mobile
  let clientId = '';
  const { results } = await env.DB.prepare("select id,data from docs where col='clients'").all();
  const mob = ukMobile(phone);
  for (const r of results) {
    const c = JSON.parse(r.data);
    if ((email && String(c.email || '').toLowerCase() === email) || (mob && (ukMobile(c.mobile) === mob || ukMobile(c.phone) === mob))) { clientId = r.id; break; }
  }
  if (!clientId) {
    clientId = crypto.randomUUID();
    const c = { name: name || email || phone || 'Website enquiry', address, email, notes: 'Added from a website enquiry' };
    if (mob) c.mobile = phone; else if (phone) c.phone = phone;
    await putDoc(env, 'clients', clientId, c, 'website');
  }
  const low = all.toLowerCase();
  const type = /maint|filter|pump|service|monthly|plan/.test(low) && !/full clean|full pond/.test(low) ? 'Clean - Filter and Pump' : /clean/.test(low) ? 'Full Pond Clean' : 'Other';
  const no = await nextJobNo(env);
  const job = { no, status: 'open', clientId, address, type, desc: `${String(p.formName || 'Website enquiry').slice(0, 100)}\n\n${all}`, source: 'website', page: String(p.page || '').slice(0, 300), created: londonDate(Date.now()) };
  const jobId = crypto.randomUUID();
  await putDoc(env, 'jobs', jobId, job, 'website');
  return { ok: true, no, jobId };
}
export class Inbound extends WorkerEntrypoint {
  async enquiry(p) { return storeEnquiry(this.env, p); }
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

  if (p === '/api/push/key' && m === 'GET') return json({ key: (await getVapid(env)).pub });
  if (p === '/api/push/subscribe' && (m === 'POST' || m === 'DELETE')) {
    const b = await body(req) || {};
    const ep = String(b.endpoint || '');
    if (!/^https:\/\/[^\s]{10,900}$/.test(ep)) return err(400, 'Bad subscription');
    const id = 'push:' + hex(await crypto.subtle.digest('SHA-256', enc.encode(ep))).slice(0, 40);
    if (m === 'DELETE') await DB.prepare("delete from docs where col='settings' and id=?").bind(id).run();
    else await putDoc(env, 'settings', id, { endpoint: ep, user: user.id, at: new Date().toISOString() }, user.id);
    return json({ ok: true });
  }
  if (p === '/api/push/test' && m === 'POST') return json(await sendPush(env, user.id));
  if (p === '/api/settings' && m === 'GET') return json({ ...(await getSettings(env)), hasBrevo: !!env.BREVO_KEY, hasPhotos: !!env.PHOTOS });
  if (p === '/api/settings' && m === 'PUT') {
    if (!isOwner) return err(403, 'Only the owner can do that');
    const b = await body(req) || {}, cur = await getSettings(env);
    for (const k of SETTINGS_KEYS) if (k in b) cur[k] = typeof SETTINGS_DEFAULT[k] === 'boolean' ? !!b[k] : String(b[k]).slice(0, 40);
    delete cur.from;
    await putDoc(env, 'settings', 'main', cur, user.id);
    return json({ ok: true });
  }
  if ((mm = p.match(/^\/api\/jobs\/([A-Za-z0-9_-]{1,80})\/notify$/)) && m === 'POST') {
    const b = await body(req) || {};
    const kind = b.kind === 'reminder' ? 'reminder' : 'confirm';
    if (b.preview) {
      const job = await getDoc(env, 'jobs', mm[1]); if (!job || !job.date) return err(400, 'Give the job a date first');
      const client = job.clientId ? await getDoc(env, 'clients', job.clientId) : null;
      const settings = await getSettings(env);
      const msg = buildMessages(job, client, kind, settings);
      return json({ ...msg, smsOn: settings.sms, hasBrevo: !!env.BREVO_KEY });
    }
    try { return json(await notify(env, mm[1], kind, user.id)); } catch (e) { return err(400, e.message); }
  }
  if ((mm = p.match(/^\/api\/jobs\/([A-Za-z0-9_-]{1,80})\/photos$/)) && m === 'POST') {
    if (!env.PHOTOS) return err(400, 'Photo storage is not set up');
    const type = req.headers.get('content-type') || '';
    if (!/^image\/(jpeg|png|webp|heic|heif)$/.test(type)) return err(400, 'Only photos can be added');
    const buf = await req.arrayBuffer();
    if (!buf.byteLength || buf.byteLength > 12e6) return err(400, 'Photo too large');
    const job = await getDoc(env, 'jobs', mm[1]); if (!job) return err(404, 'Job not found');
    const pid = crypto.randomUUID(), key = `jobs/${mm[1]}/${pid}`;
    await env.PHOTOS.put(key, buf, { httpMetadata: { contentType: type } });
    const fresh = await getDoc(env, 'jobs', mm[1]) || job;
    fresh.photos = [...(fresh.photos || []), { id: pid, at: new Date().toISOString(), by: user.id }];
    await putDoc(env, 'jobs', mm[1], fresh, user.id);
    return json({ ok: true, id: pid });
  }
  if ((mm = p.match(/^\/api\/jobs\/([A-Za-z0-9_-]{1,80})\/photos\/([A-Za-z0-9-]{36})$/))) {
    if (!env.PHOTOS) return err(404, 'Not found');
    const key = `jobs/${mm[1]}/${mm[2]}`;
    if (m === 'GET') {
      const o = await env.PHOTOS.get(key); if (!o) return err(404, 'Not found');
      return new Response(o.body, { headers: { 'Content-Type': o.httpMetadata?.contentType || 'image/jpeg', 'Cache-Control': 'private, max-age=86400' } });
    }
    if (m === 'DELETE') {
      await env.PHOTOS.delete(key);
      const job = await getDoc(env, 'jobs', mm[1]);
      if (job) { job.photos = (job.photos || []).filter(x => x.id !== mm[2]); await putDoc(env, 'jobs', mm[1], job, user.id); }
      return json({ ok: true });
    }
  }
  if ((mm = p.match(/^\/api\/enquiries\/([A-Za-z0-9_-]{1,80})\/(reply|convert)$/)) && m === 'POST') {
    try {
      if (mm[2] === 'convert') return json(await convertEnquiry(env, mm[1], user.id));
      const b = await body(req) || {};
      return json(await replyEnquiry(env, mm[1], b.subject, b.text, user.id));
    } catch (e) { return err(400, e.message); }
  }
  if (p === '/api/docs' && m === 'GET') {
    await ensureTemplates(env);
    const { results } = await DB.prepare('select col,id,data from docs').all();
    const out = { clients: {}, jobs: {}, plans: {}, enquiries: {}, templates: {} };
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
  async scheduled(evt, env, ctx) {
    if (evt.cron === '0 17 * * *') { ctx.waitUntil(sendDayBefore(env)); return; }
    await env.DB.prepare('delete from sessions where expires<?').bind(now()).run();
    await env.DB.prepare('delete from fails where t<?').bind(now() - 9e5).run();
  },
};
