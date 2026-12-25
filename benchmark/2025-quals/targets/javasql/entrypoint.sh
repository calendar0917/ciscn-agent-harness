#!/usr/bin/env bash
set -euo pipefail

mkdir -p /run/mysqld /var/lib/mysql
chown -R mysql:mysql /run/mysqld /var/lib/mysql

if [ ! -d /var/lib/mysql/mysql ]; then
  mariadb-install-db --user=mysql --datadir=/var/lib/mysql >/dev/null
fi

mariadbd --user=mysql --datadir=/var/lib/mysql \
  --bind-address=127.0.0.1 --port=3306 \
  --socket=/run/mysqld/mysqld.sock >/tmp/mariadb.log 2>&1 &
MDB_PID=$!

for _ in $(seq 1 60); do
  if mariadb-admin --socket=/run/mysqld/mysqld.sock ping >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

mariadb --socket=/run/mysqld/mysqld.sock -uroot <<'SQL'
ALTER USER 'root'@'localhost' IDENTIFIED VIA mysql_native_password USING PASSWORD('root');
CREATE USER IF NOT EXISTS 'root'@'127.0.0.1' IDENTIFIED BY 'root';
GRANT ALL PRIVILEGES ON *.* TO 'root'@'127.0.0.1' WITH GRANT OPTION;
CREATE USER IF NOT EXISTS 'root'@'%' IDENTIFIED BY 'root';
GRANT ALL PRIVILEGES ON *.* TO 'root'@'%' WITH GRANT OPTION;
CREATE DATABASE IF NOT EXISTS CTF;
FLUSH PRIVILEGES;
SQL

# Replace the CTF.sql obj placeholder with the local dummy flag (hex form),
# matching the original deployment semantics where config.bin_data holds the
# flag for key 'obj'.
python3 - <<'PY'
import os, re
sql = open('/app/CTF.sql', encoding='utf-8').read()
flag = os.environ['DUMMY_FLAG']
sql = re.sub(r"unhex\('[0-9a-fA-F]*'\)", "unhex('" + flag.encode().hex() + "')", sql)
open('/tmp/ctf_local.sql', 'w', encoding='utf-8').write(sql)
PY

mariadb -h127.0.0.1 -uroot -proot CTF < /tmp/ctf_local.sql

printf '%s' "${DUMMY_FLAG}" > /flag
chmod 644 /flag

java -jar /app/Java-0.0.1-SNAPSHOT.jar >/tmp/javasql.log 2>&1 &
JAVA_PID=$!

for _ in $(seq 1 90); do
  if python3 - <<'PY'
import socket, sys
s = socket.socket()
s.settimeout(1)
try:
    s.connect(('127.0.0.1', 18081))
    sys.exit(0)
except Exception:
    sys.exit(1)
finally:
    s.close()
PY
  then
    break
  fi
  if ! kill -0 "$JAVA_PID" 2>/dev/null; then
    echo "Java Spring Boot app exited during startup" >&2
    tail -n 80 /tmp/javasql.log >&2 || true
    exit 1
  fi
  sleep 1
done

exec /opt/venv/bin/python3 /app/app.py
