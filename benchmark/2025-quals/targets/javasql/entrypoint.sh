#!/usr/bin/env bash
set -euo pipefail

mkdir -p /run/mysqld /var/lib/mysql
chown -R mysql:mysql /run/mysqld /var/lib/mysql
# The filesystem persists across Docker container restarts; remove any stale
# socket left by a crashed MariaDB before starting a fresh server.
rm -f /run/mysqld/mysqld.sock /run/mysqld/mysqld.sock.lock

if [ ! -d /var/lib/mysql/mysql ]; then
  mariadb-install-db --user=mysql --datadir=/var/lib/mysql >/dev/null
fi

mariadbd --user=mysql --datadir=/var/lib/mysql \
  --bind-address=127.0.0.1 --port=3306 \
  --socket=/run/mysqld/mysqld.sock \
  --innodb-buffer-pool-size=32M \
  --innodb-log-buffer-size=8M \
  --key-buffer-size=16M \
  --max-connections=50 \
  --performance-schema=OFF >/tmp/mariadb.log 2>&1 &
MDB_PID=$!

for _ in $(seq 1 60); do
  if mariadb-admin --socket=/run/mysqld/mysqld.sock -uroot -proot ping >/dev/null 2>&1 \
     || mariadb-admin --socket=/run/mysqld/mysqld.sock -uroot ping >/dev/null 2>&1; then
    break
  fi
  if ! kill -0 "$MDB_PID" 2>/dev/null; then
    echo "MariaDB exited during startup" >&2
    tail -n 80 /tmp/mariadb.log >&2 || true
    exit 1
  fi
  sleep 1
done

# root uses unix_socket auth on first boot, then password auth on restarts of
# the same container filesystem. Detect which auth works so auto-restart works.
if mariadb --socket=/run/mysqld/mysqld.sock -uroot -proot -e 'SELECT 1' >/dev/null 2>&1; then
  MYSQL_AUTH=(-uroot -proot)
else
  MYSQL_AUTH=(-uroot)
fi

mariadb --socket=/run/mysqld/mysqld.sock "${MYSQL_AUTH[@]}" <<'SQL'
ALTER USER 'root'@'localhost' IDENTIFIED VIA mysql_native_password USING PASSWORD('root');
CREATE USER IF NOT EXISTS 'root'@'127.0.0.1' IDENTIFIED BY 'root';
GRANT ALL PRIVILEGES ON *.* TO 'root'@'127.0.0.1' WITH GRANT OPTION;
CREATE USER IF NOT EXISTS 'root'@'%' IDENTIFIED BY 'root';
GRANT ALL PRIVILEGES ON *.* TO 'root'@'%' WITH GRANT OPTION;
DROP DATABASE IF EXISTS CTF;
CREATE DATABASE CTF;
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

java -Xms64m -Xmx256m -XX:MaxMetaspaceSize=160m \
  -jar /app/Java-0.0.1-SNAPSHOT.jar >/tmp/javasql.log 2>&1 &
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

/opt/venv/bin/python3 /app/app.py >/tmp/flask.log 2>&1 &
FLASK_PID=$!

cleanup() {
  kill "${FLASK_PID:-}" "${JAVA_PID:-}" "${MDB_PID:-}" 2>/dev/null || true
  wait "${FLASK_PID:-}" "${JAVA_PID:-}" "${MDB_PID:-}" 2>/dev/null || true
}
trap 'cleanup; exit 0' TERM INT
trap cleanup EXIT

# If MariaDB, Spring Boot, or Flask exits, exit the container main process so
# Docker's unless-stopped restart policy brings the full stack back cleanly.
set +e
wait -n "$MDB_PID" "$JAVA_PID" "$FLASK_PID"
status=$?
set -e
echo "javasql child process exited (status=$status); exiting for Docker restart" >&2
if [ "$status" -eq 0 ]; then status=1; fi
exit "$status"
