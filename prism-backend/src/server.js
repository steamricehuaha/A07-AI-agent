import path from 'node:path';
import { fileURLToPath } from 'node:url';
import bcrypt from 'bcryptjs';
import { config } from './config.js';
import { ensureAdmin, openDb } from './db.js';
import { createApp } from './app.js';

// The database library crashes without a message on a bad URL or token, so check them first.
if (config.tursoUrl) {
  const problem = !/^(libsql|https):\/\/[^\s]+$/.test(config.tursoUrl)
    ? 'TURSO_DATABASE_URL must start with libsql:// (copy it from the Turso database page)'
    : !config.tursoToken ? 'TURSO_AUTH_TOKEN is empty'
    : !/^[\x21-\x7e]+$/.test(config.tursoToken) ? 'TURSO_AUTH_TOKEN has characters a token cannot contain: copy it again from Turso'
    : null;
  if (problem) {
    console.error(`Cannot start: ${problem}.`);
    process.exit(1);
  }
}
const db = openDb(config.databasePath, { syncUrl: config.tursoUrl, authToken: config.tursoToken });
if (ensureAdmin(db, { email: config.adminEmail, password: config.adminPassword, hash: (p) => bcrypt.hashSync(p, 10) })) {
  console.log(`Admin account ready: ${config.adminEmail.trim().toLowerCase()}`);
}
// The Google key lives in prism-backend/.env (next to package.json), whatever folder the server starts from.
// Online there is no .env file, so WEB_RISK_API_KEY from the host's settings is used instead.
const envFile = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', '.env');
const app = createApp(db, { envFile });
app.listen(config.port, () => console.log(`Prism API listening on :${config.port}${config.tursoUrl ? ' (data kept in Turso)' : ''}`));
