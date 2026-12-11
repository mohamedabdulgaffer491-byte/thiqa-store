-- =====================================================================
--  ثقة ستور — مخطط قاعدة بيانات Cloudflare D1
--  التطبيق:  npx wrangler d1 execute thiqa-store-db --remote --file=schema.sql
-- =====================================================================
PRAGMA foreign_keys = ON;

-- المشتركون
CREATE TABLE IF NOT EXISTS subscribers (
  id          TEXT PRIMARY KEY,
  serial      TEXT NOT NULL UNIQUE,              -- THQ-2026-0001
  name        TEXT NOT NULL,
  email       TEXT NOT NULL DEFAULT '',
  instagram   TEXT NOT NULL DEFAULT '',
  category    TEXT NOT NULL,
  start_date  TEXT NOT NULL,                     -- YYYY-MM-DD
  end_date    TEXT NOT NULL,                     -- YYYY-MM-DD
  price       REAL,
  currency    TEXT NOT NULL DEFAULT 'IQD' CHECK (currency IN ('IQD', 'USD')),
  notes       TEXT NOT NULL DEFAULT '',
  created_at  INTEGER NOT NULL,                  -- ms
  updated_at  INTEGER NOT NULL                   -- ms
);
CREATE INDEX IF NOT EXISTS idx_subscribers_end ON subscribers(end_date);
CREATE INDEX IF NOT EXISTS idx_subscribers_category ON subscribers(category);

-- الأصناف المخصصة (الأصناف الافتراضية مدمجة في الواجهة)
CREATE TABLE IF NOT EXISTS categories (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  name        TEXT NOT NULL UNIQUE COLLATE NOCASE,
  created_at  INTEGER NOT NULL
);

-- المستخدمون (كلمة المرور مخزنة كـ PBKDF2-SHA256 مع Salt عشوائي)
CREATE TABLE IF NOT EXISTS users (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  username     TEXT NOT NULL UNIQUE COLLATE NOCASE,
  pass_hash    TEXT NOT NULL,
  salt         TEXT NOT NULL,
  iterations   INTEGER NOT NULL,
  must_change  INTEGER NOT NULL DEFAULT 0,
  created_at   INTEGER NOT NULL,
  updated_at   INTEGER NOT NULL
);

-- الجلسات (يُخزَّن SHA-256 للتوكن فقط، وليس التوكن نفسه)
CREATE TABLE IF NOT EXISTS sessions (
  token_hash  TEXT PRIMARY KEY,
  user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at  INTEGER NOT NULL,                  -- s
  expires_at  INTEGER NOT NULL,                  -- s
  ip          TEXT NOT NULL DEFAULT '',
  user_agent  TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);

-- سجل محاولات تسجيل الدخول (يُستخدم للحماية من التخمين)
CREATE TABLE IF NOT EXISTS login_attempts (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  ip          TEXT NOT NULL,
  username    TEXT NOT NULL,
  success     INTEGER NOT NULL,
  created_at  INTEGER NOT NULL,                  -- s
  user_agent  TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_attempts_ip ON login_attempts(ip, created_at);
CREATE INDEX IF NOT EXISTS idx_attempts_user ON login_attempts(username, created_at);

-- إعدادات عامة (عداد أرقام الضمان التسلسلية)
CREATE TABLE IF NOT EXISTS meta (
  key    TEXT PRIMARY KEY,
  value  TEXT NOT NULL
);
INSERT OR IGNORE INTO meta (key, value) VALUES ('serial_counter', '0');
