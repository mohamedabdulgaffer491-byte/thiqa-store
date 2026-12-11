// يولّد seed.sql لإنشاء المستخدم الافتراضي بكلمة مرور مشفّرة (PBKDF2-SHA256).
// الاستخدام:
//   node scripts/make-seed.mjs                      -> المستخدم store / store (لا يغيّر مستخدماً موجوداً)
//   node scripts/make-seed.mjs --reset USER PASS    -> إعادة تعيين كلمة مرور مستخدم (يستبدل الموجود)
// ثم: npx wrangler d1 execute thiqa-store-db --remote --file=seed.sql
// ملاحظة: seed.sql مستثنى في .gitignore.
import { webcrypto as crypto } from 'node:crypto';
import { writeFileSync } from 'node:fs';

const ITERATIONS = 100000; // الحد الأقصى المسموح لـ PBKDF2 في Cloudflare Workers
const args = process.argv.slice(2);
const reset = args[0] === '--reset';
const username = reset ? args[1] : 'store';
const password = reset ? args[2] : 'store';
if (!username || !password) { console.error('Usage: node scripts/make-seed.mjs --reset USER PASS'); process.exit(1); }

const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
const salt = crypto.getRandomValues(new Uint8Array(16));
const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: ITERATIONS }, key, 256);
const now = Date.now();
const q = s => `'${String(s).replace(/'/g, "''")}'`;
const values = `(${q(username)}, ${q(hex(bits))}, ${q(hex(salt))}, ${ITERATIONS}, ${reset ? 0 : 1}, ${now}, ${now})`;
const sql = reset
  ? `INSERT INTO users (username, pass_hash, salt, iterations, must_change, created_at, updated_at) VALUES ${values}
ON CONFLICT(username) DO UPDATE SET pass_hash = excluded.pass_hash, salt = excluded.salt, iterations = excluded.iterations, must_change = 0, updated_at = excluded.updated_at;
DELETE FROM sessions WHERE user_id = (SELECT id FROM users WHERE username = ${q(username)});
DELETE FROM login_attempts WHERE username = ${q(username.toLowerCase())};
`
  : `INSERT OR IGNORE INTO users (username, pass_hash, salt, iterations, must_change, created_at, updated_at) VALUES ${values};\n`;
writeFileSync(new URL('../seed.sql', import.meta.url), sql);
console.log(`seed.sql written for user "${username}"${reset ? ' (reset)' : ''}`);
