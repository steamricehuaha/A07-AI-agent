process.env.NODE_ENV = 'test';
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import bcrypt from 'bcryptjs';
import { ensureAdmin, openDb } from '../src/db.js';
import { createApp } from '../src/app.js';

const hash = (p) => bcrypt.hashSync(p, 4);
let db, server, base;
before(() => {
  db = openDb(':memory:');
  server = createApp(db).listen(0);
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => server.close());

const login = (email, password) => fetch(`${base}/api/auth/login`, {
  method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email, password }),
}).then(async (r) => ({ status: r.status, json: await r.json() }));

test('ready-made admin is created as an admin on Plus and can sign in', async () => {
  assert.ok(ensureAdmin(db, { email: ' Teacher@School.edu ', password: 'first-pass', hash }));
  const r = await login('teacher@school.edu', 'first-pass');
  assert.equal(r.status, 200);
  assert.equal(r.json.user.plan, 'PLUS');
  const row = db.prepare('SELECT is_admin FROM users WHERE email = ?').get('teacher@school.edu');
  assert.equal(row.is_admin, 1);
});

test('the next start resets its password and keeps it admin, without a second account', async () => {
  db.prepare('UPDATE users SET is_admin = 0 WHERE email = ?').run('teacher@school.edu');
  ensureAdmin(db, { email: 'teacher@school.edu', password: 'second-pass', hash });
  assert.equal((await login('teacher@school.edu', 'first-pass')).status, 401);
  assert.equal((await login('teacher@school.edu', 'second-pass')).status, 200);
  assert.equal(db.prepare('SELECT COUNT(*) AS c FROM users WHERE email = ?').get('teacher@school.edu').c, 1);
  assert.equal(db.prepare('SELECT is_admin FROM users WHERE email = ?').get('teacher@school.edu').is_admin, 1);
});

test('nothing happens without both an email and a password', () => {
  assert.equal(ensureAdmin(db, { email: '', password: 'x', hash }), null);
  assert.equal(ensureAdmin(db, { email: 'a@b.c', password: '', hash }), null);
  assert.equal(db.prepare('SELECT COUNT(*) AS c FROM users WHERE email = ?').get('a@b.c').c, 0);
});

test('rows come back without libsql metadata', () => {
  const row = db.prepare('SELECT email FROM users LIMIT 1').get();
  assert.deepEqual(Object.keys(row), ['email']);
});

test('rows come back with lowercase column names, even when the database reports capitals', () => {
  const db = openDb(':memory:');
  db.exec('CREATE TABLE caps (ID TEXT, Plan TEXT)');
  db.prepare("INSERT INTO caps VALUES ('a', 'PLUS')").run();
  assert.deepEqual(db.prepare('SELECT * FROM caps').get(), { id: 'a', plan: 'PLUS' });
  assert.deepEqual(db.prepare('SELECT * FROM caps').all(), [{ id: 'a', plan: 'PLUS' }]);
});
