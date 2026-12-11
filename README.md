# ثقة ستور — Thiqa Store

نظام إدارة المشتركين وشهادات الضمان، يعمل على **Cloudflare Workers** مع قاعدة بيانات **Cloudflare D1**.

- الواجهة: `public/index.html` (Tailwind + Vanilla JS + html2canvas)
- الخادم والـ API والمصادقة: `src/worker.js`
- قاعدة البيانات: `schema.sql`
- الإعدادات: `wrangler.toml`

## الحماية
- تسجيل دخول من جهة الخادم (`/api/login`, `/api/logout`, `/api/me`)، وكلمة المرور مخزنة بـ PBKDF2-SHA256 مع Salt عشوائي.
- جلسة عبر Cookie من نوع `HttpOnly; Secure; SameSite=Strict`، ويُخزَّن في القاعدة SHA-256 للتوكن فقط.
- كل مسارات `/api/*` (عدا الدخول والخروج) ترفض الطلب بـ 401 بدون جلسة صالحة.
- قفل مؤقت لمدة 5 دقائق بعد 5 محاولات دخول خاطئة.
- لا توجد أي كلمة مرور أو مفتاح داخل كود الواجهة أو المستودع.

## التشغيل محلياً
```bash
npm install
npm run db:init:local   # الجداول + المستخدم الافتراضي store / store
npm run dev             # http://localhost:8787
```

## النشر (حساب Cloudflare المخصص للمتجر)
ضع مفاتيح الحساب في ملف `.env` (غير مرفوع إلى GitHub):
```
CLOUDFLARE_ACCOUNT_ID=...
CLOUDFLARE_API_TOKEN=...
```
ثم:
```bash
npx wrangler deploy
```

## إعادة تعيين كلمة المرور (إذا نُسيت)
```bash
node scripts/make-seed.mjs --reset store NEW_PASSWORD
npx wrangler d1 execute thiqa-store-db --remote --file=seed.sql
```
