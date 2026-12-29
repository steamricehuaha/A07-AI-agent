import Database from 'libsql';
import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { randomUUID } from 'node:crypto';

/**
 * libsql adds a "_metadata" field to every row; the routes expect plain rows (like node:sqlite gave),
 * so it is removed here, once, for every query.
 * Turso can also report a column name in capitals (it returned "PLAN" for the `plan` column), so every
 * name is made lowercase: all columns and aliases in this server are lowercase snake_case.
 */
function plainRow(row) {
  if (!row || typeof row !== 'object') return row;
  const out = {};
  for (const [key, value] of Object.entries(row)) {
    if (key !== '_metadata') out[key.toLowerCase()] = value;
  }
  return out;
}

function wrap(raw) {
  return {
    raw,
    exec: (sql) => raw.exec(sql),
    prepare(sql) {
      const stmt = raw.prepare(sql);
      return {
        run: (...args) => stmt.run(...args),
        get: (...args) => plainRow(stmt.get(...args)),
        all: (...args) => stmt.all(...args).map(plainRow),
      };
    },
    sync: () => (raw.sync ? raw.sync() : undefined),
  };
}

/**
 * Opens the database.
 *  - Local file or ':memory:' (development and tests).
 *  - With [syncUrl] + [authToken] (Turso, used online): every query goes straight to Turso, so accounts
 *    and history are kept even though the host wipes its disk, and a read always sees the last write.
 *    (A local "embedded replica" was tried first: it read back stale rows right after an update.)
 */
export function openDb(path, { syncUrl = '', authToken = '' } = {}) {
  const remote = Boolean(syncUrl);
  if (!remote && path !== ':memory:') mkdirSync(dirname(path), { recursive: true });
  const db = wrap(remote ? new Database(syncUrl, { authToken }) : new Database(path));
  db.exec(`
    ${remote ? '' : 'PRAGMA journal_mode = WAL;'}
    PRAGMA foreign_keys = ON;

    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      email TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      plan TEXT CHECK (plan IN ('FREE','PLUS')),      -- NULL until the user picks one
      clipboard_monitoring INTEGER NOT NULL DEFAULT 1,
      created_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS scans (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      type TEXT NOT NULL CHECK (type IN ('URL','PHONE','MESSAGE')),
      content TEXT NOT NULL,
      threat TEXT NOT NULL CHECK (threat IN ('SAFE','WARNING','DANGER')),
      details TEXT NOT NULL,
      score INTEGER NOT NULL,
      signals TEXT NOT NULL,                           -- JSON array
      source TEXT NOT NULL DEFAULT 'manual',           -- manual | clipboard
      created_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_scans_user_time ON scans(user_id, created_at DESC);

    -- Known-bad indicators (normalized host or phone digits). Grows from user reports.
    CREATE TABLE IF NOT EXISTS blocklist (
      indicator TEXT NOT NULL,
      type TEXT NOT NULL CHECK (type IN ('URL','PHONE')),
      reports INTEGER NOT NULL DEFAULT 1,
      created_at INTEGER NOT NULL,
      PRIMARY KEY (indicator, type)
    );

    CREATE TABLE IF NOT EXISTS reports (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      scan_id TEXT REFERENCES scans(id) ON DELETE SET NULL,
      type TEXT NOT NULL,
      indicator TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      UNIQUE (user_id, type, indicator)
    );
  `);

  // Server-wide settings (the Google API key entered from the admin screen).
  db.exec('CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)');

  // Migration for databases created before admin support existed.
  if (!db.prepare('PRAGMA table_info(users)').all().some((c) => c.name === 'is_admin')) {
    db.exec('ALTER TABLE users ADD COLUMN is_admin INTEGER NOT NULL DEFAULT 0');
  }

  // Seed a few obviously fake indicators so the blocklist path works out of the box.
  const seed = db.prepare(
    `INSERT OR IGNORE INTO blocklist (indicator, type, reports, created_at) VALUES (?, ?, 25, ?)`
  );
  const now = Date.now();
  for (const host of ['secure-bank-login.com', 'paypa1-verify.com', 'appleid-support-locked.com']) {
    seed.run(host, 'URL', now);
  }
  return db;
}

/**
 * Makes sure the ready-made admin account exists (ADMIN_EMAIL / ADMIN_PASSWORD on the host), so teachers
 * can always sign in as admin. Runs at every start: it creates the account, or resets its password to
 * ADMIN_PASSWORD and keeps it an admin on Prism Plus. Does nothing when either value is missing.
 */
export function ensureAdmin(db, { email, password, hash }) {
  const mail = (email || '').trim().toLowerCase();
  if (!mail || !password) return null;
  const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(mail);
  if (existing) {
    db.prepare("UPDATE users SET password_hash = ?, is_admin = 1, plan = COALESCE(plan, 'PLUS') WHERE id = ?")
      .run(hash(password), existing.id);
    return existing.id;
  }
  const id = randomUUID();
  db.prepare(
    "INSERT INTO users (id, name, email, password_hash, plan, is_admin, created_at) VALUES (?, 'Admin', ?, ?, 'PLUS', 1, ?)"
  ).run(id, mail, hash(password), Date.now());
  return id;
}
