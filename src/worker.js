/* =====================================================================
   ثقة ستور — Cloudflare Worker (API + مصادقة) فوق قاعدة بيانات D1
   الواجهة تُخدم من مجلد public عبر Static Assets، والـ Worker يعالج /api/*
   ===================================================================== */

const SESSION_COOKIE = '__Host-thiqa_session';
const SESSION_TTL = 30 * 24 * 3600;          // 30 يوماً
const PBKDF2_ITERATIONS = 100000;            // الحد الأقصى في Workers
const LOCK_SECONDS = 5 * 60;                 // قفل 5 دقائق
const MAX_FAILS_PER_IP = 5;                  // 5 محاولات خاطئة من نفس العنوان
const MAX_FAILS_PER_USER = 20;               // حد إضافي لكل اسم مستخدم (ضد التخمين الموزّع)
const MAX_BODY = 5 * 1024 * 1024;
const MAX_IMPORT = 5000;

class HttpError extends Error {
  constructor(status, message, extra) { super(message); this.status = status; this.extra = extra; }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (!url.pathname.startsWith('/api/')) return env.ASSETS.fetch(request);
    try {
      return await route(request, env, url);
    } catch (e) {
      if (e instanceof HttpError) return json({ error: e.message, ...(e.extra || {}) }, e.status, e.extra?.retryAfter ? { 'Retry-After': String(e.extra.retryAfter) } : {});
      console.error(e);
      return json({ error: 'حدث خطأ داخلي في الخادم' }, 500);
    }
  }
};

/* ------------------------------------------------------------------ */
/*  التوجيه                                                            */
/* ------------------------------------------------------------------ */
async function route(req, env, url) {
  const { pathname: path } = url;
  const method = req.method;

  // حماية CSRF: الطلبات المغيّرة يجب أن تأتي من نفس الأصل (إضافة لـ SameSite=Strict)
  if (!['GET', 'HEAD', 'OPTIONS'].includes(method)) {
    const origin = req.headers.get('Origin');
    if (origin && origin !== url.origin) throw new HttpError(403, 'طلب مرفوض (مصدر غير موثوق)');
    if (!(req.headers.get('Content-Type') || '').includes('application/json') && method !== 'DELETE' && path !== '/api/logout')
      throw new HttpError(415, 'نوع المحتوى يجب أن يكون JSON');
  }

  // مسارات عامة
  if (path === '/api/login' && method === 'POST') return login(req, env);
  if (path === '/api/logout' && method === 'POST') return logout(req, env);

  // كل ما بعد هذا يتطلب جلسة صالحة
  const session = await getSession(req, env);
  if (!session) throw new HttpError(401, 'غير مصرّح — يرجى تسجيل الدخول');

  if (path === '/api/me' && method === 'GET') return json({ username: session.username, mustChange: !!session.must_change });
  if (path === '/api/password' && method === 'POST') return changePassword(req, env, session);

  if (path === '/api/subscribers') {
    if (method === 'GET') return listSubscribers(env, url);
    if (method === 'POST') return createSubscriber(req, env);
    if (method === 'DELETE') return wipeSubscribers(env);
  }
  let m = path.match(/^\/api\/subscribers\/([A-Za-z0-9_-]{1,64})$/);
  if (m) {
    if (method === 'PUT') return updateSubscriber(req, env, m[1]);
    if (method === 'DELETE') return deleteSubscriber(env, m[1]);
  }

  if (path === '/api/categories') {
    if (method === 'GET') return listCategories(env);
    if (method === 'POST') return createCategory(req, env);
  }
  m = path.match(/^\/api\/categories\/(\d{1,10})$/);
  if (m && method === 'DELETE') return deleteCategory(env, Number(m[1]));

  if (path === '/api/import' && method === 'POST') return importData(req, env);

  throw new HttpError(404, 'المسار غير موجود');
}

/* ------------------------------------------------------------------ */
/*  أدوات                                                              */
/* ------------------------------------------------------------------ */
function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      ...headers
    }
  });
}
async function readJson(req) {
  const len = Number(req.headers.get('Content-Length') || 0);
  if (len > MAX_BODY) throw new HttpError(413, 'حجم البيانات كبير جداً');
  const text = await req.text();
  if (text.length > MAX_BODY) throw new HttpError(413, 'حجم البيانات كبير جداً');
  try { return JSON.parse(text || '{}'); } catch { throw new HttpError(400, 'صيغة JSON غير صالحة'); }
}
const nowSec = () => Math.floor(Date.now() / 1000);
const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
const fromHex = h => new Uint8Array((h.match(/../g) || []).map(x => parseInt(x, 16)));
async function sha256Hex(text) { return hex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text))); }
async function pbkdf2Hex(password, saltBytes, iterations) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
  return hex(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: saltBytes, iterations }, key, 256));
}
function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}
function getCookie(req, name) {
  const c = req.headers.get('Cookie') || '';
  for (const part of c.split(/;\s*/)) {
    const i = part.indexOf('=');
    if (i > 0 && part.slice(0, i) === name) return part.slice(i + 1);
  }
  return null;
}
const sessionCookie = (value, maxAge) =>
  `${SESSION_COOKIE}=${value}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;
const clientIp = req => req.headers.get('CF-Connecting-IP') || '0.0.0.0';
const str = (v, max) => String(v ?? '').trim().slice(0, max);
const isISO = s => /^\d{4}-\d{2}-\d{2}$/.test(s) && !isNaN(Date.parse(s + 'T00:00:00Z'));
const cleanInsta = v => String(v || '').trim()
  .replace(/^https?:\/\/(www\.)?instagram\.com\//i, '').replace(/[/?#].*$/, '')
  .replace(/^@+/, '').replace(/[^A-Za-z0-9._]/g, '').slice(0, 30);
const newId = () => hex(crypto.getRandomValues(new Uint8Array(9)));

/* ------------------------------------------------------------------ */
/*  المصادقة                                                           */
/* ------------------------------------------------------------------ */
async function getSession(req, env) {
  const token = getCookie(req, SESSION_COOKIE);
  if (!token || !/^[a-f0-9]{64}$/.test(token)) return null;
  const tokenHash = await sha256Hex(token);
  return env.DB.prepare(
    `SELECT s.token_hash, s.user_id, u.username, u.must_change
       FROM sessions s JOIN users u ON u.id = s.user_id
      WHERE s.token_hash = ? AND s.expires_at > ?`
  ).bind(tokenHash, nowSec()).first();
}

async function lockStatus(env, ip, username) {
  const since = nowSec() - LOCK_SECONDS;
  const lastOk = await env.DB.prepare(
    'SELECT MAX(created_at) AS t FROM login_attempts WHERE ip = ? AND success = 1'
  ).bind(ip).first();
  const from = Math.max(since, lastOk?.t || 0);
  const byIp = await env.DB.prepare(
    'SELECT COUNT(*) AS n, MAX(created_at) AS last FROM login_attempts WHERE ip = ? AND success = 0 AND created_at > ?'
  ).bind(ip, from).first();
  if (byIp.n >= MAX_FAILS_PER_IP) return byIp.last + LOCK_SECONDS - nowSec();
  const byUser = await env.DB.prepare(
    'SELECT COUNT(*) AS n, MAX(created_at) AS last FROM login_attempts WHERE username = ? AND success = 0 AND created_at > ?'
  ).bind(username, since).first();
  if (byUser.n >= MAX_FAILS_PER_USER) return byUser.last + LOCK_SECONDS - nowSec();
  return 0;
}

async function login(req, env) {
  const body = await readJson(req);
  const username = str(body.username, 64).toLowerCase();
  const password = String(body.password ?? '').slice(0, 256);
  const ip = clientIp(req);
  const ua = str(req.headers.get('User-Agent'), 200);

  const wait = await lockStatus(env, ip, username);
  if (wait > 0) {
    const mins = Math.ceil(wait / 60);
    throw new HttpError(429, `تم قفل تسجيل الدخول مؤقتاً بسبب محاولات خاطئة متكررة. حاول بعد ${mins} ${mins === 1 ? 'دقيقة' : 'دقائق'}.`, { retryAfter: wait });
  }

  const user = username
    ? await env.DB.prepare('SELECT id, username, pass_hash, salt, iterations, must_change FROM users WHERE username = ?').bind(username).first()
    : null;
  // نحسب الـ Hash دائماً حتى لو لم يوجد المستخدم (لمنع كشف الأسماء عبر التوقيت)
  const salt = user ? fromHex(user.salt) : new Uint8Array(16);
  const computed = await pbkdf2Hex(password, salt, user ? user.iterations : PBKDF2_ITERATIONS);
  const ok = !!user && !!password && safeEqual(computed, user.pass_hash);

  await env.DB.prepare('INSERT INTO login_attempts (ip, username, success, created_at, user_agent) VALUES (?, ?, ?, ?, ?)')
    .bind(ip, username, ok ? 1 : 0, nowSec(), ua).run();

  if (!ok) {
    const left = MAX_FAILS_PER_IP - (await failsSince(env, ip));
    throw new HttpError(401, left > 0
      ? `اسم المستخدم أو كلمة المرور غير صحيحة (متبقي ${left} ${left === 1 ? 'محاولة' : 'محاولات'})`
      : 'اسم المستخدم أو كلمة المرور غير صحيحة. تم قفل الدخول لمدة 5 دقائق.', { attemptsLeft: Math.max(0, left) });
  }

  const token = hex(crypto.getRandomValues(new Uint8Array(32)));
  const now = nowSec();
  await env.DB.batch([
    env.DB.prepare('INSERT INTO sessions (token_hash, user_id, created_at, expires_at, ip, user_agent) VALUES (?, ?, ?, ?, ?, ?)')
      .bind(await sha256Hex(token), user.id, now, now + SESSION_TTL, ip, ua),
    // تنظيف دوري
    env.DB.prepare('DELETE FROM sessions WHERE expires_at < ?').bind(now),
    env.DB.prepare('DELETE FROM login_attempts WHERE created_at < ?').bind(now - 90 * 24 * 3600)
  ]);
  return json({ username: user.username, mustChange: !!user.must_change }, 200, { 'Set-Cookie': sessionCookie(token, SESSION_TTL) });
}

async function failsSince(env, ip) {
  const lastOk = await env.DB.prepare('SELECT MAX(created_at) AS t FROM login_attempts WHERE ip = ? AND success = 1').bind(ip).first();
  const from = Math.max(nowSec() - LOCK_SECONDS, lastOk?.t || 0);
  const r = await env.DB.prepare('SELECT COUNT(*) AS n FROM login_attempts WHERE ip = ? AND success = 0 AND created_at > ?').bind(ip, from).first();
  return r.n;
}

async function logout(req, env) {
  const token = getCookie(req, SESSION_COOKIE);
  if (token && /^[a-f0-9]{64}$/.test(token)) {
    await env.DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(await sha256Hex(token)).run();
  }
  return json({ ok: true }, 200, { 'Set-Cookie': sessionCookie('', 0) });
}

async function changePassword(req, env, session) {
  const body = await readJson(req);
  const current = String(body.currentPassword ?? '');
  const next = String(body.newPassword ?? '');
  if (next.length < 6) throw new HttpError(400, 'كلمة المرور الجديدة يجب أن تكون 6 أحرف على الأقل');
  if (next.length > 128) throw new HttpError(400, 'كلمة المرور طويلة جداً');
  const user = await env.DB.prepare('SELECT id, pass_hash, salt, iterations FROM users WHERE id = ?').bind(session.user_id).first();
  const computed = await pbkdf2Hex(current, fromHex(user.salt), user.iterations);
  if (!safeEqual(computed, user.pass_hash)) throw new HttpError(400, 'كلمة المرور الحالية غير صحيحة');
  if (current === next) throw new HttpError(400, 'كلمة المرور الجديدة مطابقة للحالية');

  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await pbkdf2Hex(next, salt, PBKDF2_ITERATIONS);
  await env.DB.batch([
    env.DB.prepare('UPDATE users SET pass_hash = ?, salt = ?, iterations = ?, must_change = 0, updated_at = ? WHERE id = ?')
      .bind(hash, hex(salt), PBKDF2_ITERATIONS, Date.now(), user.id),
    // تسجيل الخروج من كل الأجهزة الأخرى
    env.DB.prepare('DELETE FROM sessions WHERE user_id = ? AND token_hash != ?').bind(user.id, session.token_hash)
  ]);
  return json({ ok: true });
}

/* ------------------------------------------------------------------ */
/*  المشتركون                                                          */
/* ------------------------------------------------------------------ */
const SUB_COLS = 'id, serial, name, email, instagram, category, start_date, end_date, price, currency, notes, created_at, updated_at';
const toClient = r => ({
  id: r.id, serial: r.serial, name: r.name, email: r.email, instagram: r.instagram, category: r.category,
  startDate: r.start_date, endDate: r.end_date, price: r.price ?? '', currency: r.currency, notes: r.notes,
  createdAt: r.created_at, updatedAt: r.updated_at
});

function validateSub(b) {
  const s = {
    name: str(b.name, 120),
    email: str(b.email, 200),
    instagram: cleanInsta(b.instagram),
    category: str(b.category, 60),
    startDate: str(b.startDate, 10),
    endDate: str(b.endDate, 10),
    price: b.price === '' || b.price == null ? null : Number(b.price),
    currency: b.currency === 'USD' ? 'USD' : 'IQD',
    notes: str(b.notes, 1000)
  };
  if (!s.name) throw new HttpError(400, 'اسم المشترك مطلوب');
  if (!s.category) throw new HttpError(400, 'نوع الاشتراك مطلوب');
  if (!isISO(s.startDate) || !isISO(s.endDate)) throw new HttpError(400, 'التواريخ غير صالحة');
  if (s.endDate < s.startDate) throw new HttpError(400, 'تاريخ الانتهاء يجب أن يكون بعد تاريخ التفعيل');
  if (s.price !== null && (!Number.isFinite(s.price) || s.price < 0 || s.price > 1e12)) throw new HttpError(400, 'السعر غير صالح');
  return s;
}

async function nextSerial(env) {
  const year = new Date().getUTCFullYear();
  for (let i = 0; i < 20; i++) {
    const row = await env.DB.prepare(
      "UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'serial_counter' RETURNING value"
    ).first();
    const serial = `THQ-${year}-${String(row.value).padStart(4, '0')}`;
    const exists = await env.DB.prepare('SELECT 1 FROM subscribers WHERE serial = ?').bind(serial).first();
    if (!exists) return serial;
  }
  throw new HttpError(500, 'تعذّر توليد رقم ضمان فريد');
}

async function listSubscribers(env, url) {
  const q = str(url.searchParams.get('q'), 100).replace(/^@/, '');
  let stmt;
  if (q) {
    const like = '%' + q.replace(/[\\%_]/g, c => '\\' + c) + '%';
    stmt = env.DB.prepare(
      `SELECT ${SUB_COLS} FROM subscribers
        WHERE name LIKE ?1 ESCAPE '\\' OR email LIKE ?1 ESCAPE '\\' OR instagram LIKE ?1 ESCAPE '\\'
           OR serial LIKE ?1 ESCAPE '\\' OR notes LIKE ?1 ESCAPE '\\'
        ORDER BY end_date`
    ).bind(like);
  } else {
    stmt = env.DB.prepare(`SELECT ${SUB_COLS} FROM subscribers ORDER BY end_date`);
  }
  const { results } = await stmt.all();
  return json({ subscribers: results.map(toClient) });
}

async function createSubscriber(req, env) {
  const s = validateSub(await readJson(req));
  const id = newId(), serial = await nextSerial(env), now = Date.now();
  const row = await env.DB.prepare(
    `INSERT INTO subscribers (${SUB_COLS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING ${SUB_COLS}`
  ).bind(id, serial, s.name, s.email, s.instagram, s.category, s.startDate, s.endDate, s.price, s.currency, s.notes, now, now).first();
  return json({ subscriber: toClient(row) }, 201);
}

async function updateSubscriber(req, env, id) {
  const s = validateSub(await readJson(req));
  const row = await env.DB.prepare(
    `UPDATE subscribers SET name = ?, email = ?, instagram = ?, category = ?, start_date = ?, end_date = ?,
            price = ?, currency = ?, notes = ?, updated_at = ?
      WHERE id = ? RETURNING ${SUB_COLS}`
  ).bind(s.name, s.email, s.instagram, s.category, s.startDate, s.endDate, s.price, s.currency, s.notes, Date.now(), id).first();
  if (!row) throw new HttpError(404, 'المشترك غير موجود');
  return json({ subscriber: toClient(row) });
}

async function deleteSubscriber(env, id) {
  const r = await env.DB.prepare('DELETE FROM subscribers WHERE id = ?').bind(id).run();
  if (!r.meta.changes) throw new HttpError(404, 'المشترك غير موجود');
  return json({ ok: true });
}

async function wipeSubscribers(env) {
  await env.DB.prepare('DELETE FROM subscribers').run();
  return json({ ok: true });
}

/* ------------------------------------------------------------------ */
/*  الأصناف                                                            */
/* ------------------------------------------------------------------ */
async function listCategories(env) {
  const { results } = await env.DB.prepare('SELECT id, name FROM categories ORDER BY id').all();
  return json({ categories: results });
}
async function createCategory(req, env) {
  const name = str((await readJson(req)).name, 60).replace(/\s+/g, ' ');
  if (!name) throw new HttpError(400, 'اسم الصنف مطلوب');
  await env.DB.prepare('INSERT OR IGNORE INTO categories (name, created_at) VALUES (?, ?)').bind(name, Date.now()).run();
  const row = await env.DB.prepare('SELECT id, name FROM categories WHERE name = ?').bind(name).first();
  return json({ category: row }, 201);
}
async function deleteCategory(env, id) {
  await env.DB.prepare('DELETE FROM categories WHERE id = ?').bind(id).run();
  return json({ ok: true });
}

/* ------------------------------------------------------------------ */
/*  الاستيراد (استبدال كامل من نسخة احتياطية)                          */
/* ------------------------------------------------------------------ */
async function importData(req, env) {
  const body = await readJson(req);
  const list = Array.isArray(body.subscribers) ? body.subscribers : null;
  if (!list) throw new HttpError(400, 'الملف لا يحتوي على قائمة مشتركين');
  if (list.length > MAX_IMPORT) throw new HttpError(400, `الحد الأقصى ${MAX_IMPORT} مشترك في الاستيراد الواحد`);

  const counterRow = await env.DB.prepare("SELECT value FROM meta WHERE key = 'serial_counter'").first();
  let counter = Number(counterRow?.value || 0);
  const year = new Date().getUTCFullYear();
  const serials = new Set(), ids = new Set(), rows = [];
  for (const raw of list) {
    let s;
    try { s = validateSub(raw || {}); } catch { continue; }
    let id = /^[A-Za-z0-9_-]{1,64}$/.test(raw.id || '') && !ids.has(raw.id) ? raw.id : newId();
    let serial = /^[A-Z]{2,5}-\d{4}-\d{1,8}$/.test(raw.serial || '') && !serials.has(raw.serial) ? raw.serial : null;
    if (serial) { const n = Number(serial.split('-')[2]); if (n > counter) counter = n; }
    ids.add(id);
    rows.push({ id, serial, s, createdAt: Number(raw.createdAt) || Date.now() });
    if (serial) serials.add(serial);
  }
  for (const r of rows) {
    if (!r.serial) {
      do { counter++; r.serial = `THQ-${year}-${String(counter).padStart(4, '0')}`; } while (serials.has(r.serial));
      serials.add(r.serial);
    }
  }

  const now = Date.now();
  const stmts = [env.DB.prepare('DELETE FROM subscribers')];
  for (const r of rows) {
    stmts.push(env.DB.prepare(`INSERT INTO subscribers (${SUB_COLS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
      .bind(r.id, r.serial, r.s.name, r.s.email, r.s.instagram, r.s.category, r.s.startDate, r.s.endDate, r.s.price, r.s.currency, r.s.notes, r.createdAt, now));
  }
  const cats = Array.isArray(body.categories) ? body.categories : [];
  for (const c of cats.slice(0, 500)) {
    const name = str(typeof c === 'string' ? c : c?.name, 60);
    if (name) stmts.push(env.DB.prepare('INSERT OR IGNORE INTO categories (name, created_at) VALUES (?, ?)').bind(name, now));
  }
  stmts.push(env.DB.prepare("UPDATE meta SET value = ? WHERE key = 'serial_counter' AND CAST(value AS INTEGER) < ?").bind(String(counter), counter));
  await env.DB.batch(stmts); // معاملة واحدة: إما كل شيء أو لا شيء
  return json({ imported: rows.length, skipped: list.length - rows.length });
}
