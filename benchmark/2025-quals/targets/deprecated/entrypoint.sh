#!/usr/bin/env bash
set -euo pipefail

cd /app

# Initialize the SQLite schema expected by utils/DButil.js.  Seed an admin row
# with a random password so registering a fresh "admin" account is blocked
# (the intended forge-JWT-to-admin path still works once the public key is
# known).  The dummy flag is placed in system.log exactly where /viewlog
# serves it.
node <<'JS'
const Database = require('/app/node_modules/better-sqlite3');
const crypto = require('crypto');
const db = new Database('/app/database.db');
db.exec(`CREATE TABLE IF NOT EXISTS users(username TEXT UNIQUE, password TEXT);
         CREATE TABLE IF NOT EXISTS messages(message TEXT);`);
if (!db.prepare('SELECT * FROM users WHERE username = ?').get('admin')) {
  db.prepare('INSERT INTO users(username, password) VALUES (?, ?)')
    .run('admin', 'admin_' + crypto.randomBytes(16).toString('hex'));
}
db.close();
JS

now="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
{
  echo "[$now] INFO deprecated-site started"
  echo "[$now] INFO admin panel mounted, file log available"
  echo "[$now] FLAG ${DUMMY_FLAG}"
} > /app/system.log

exec node app.js
