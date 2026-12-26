#!/usr/bin/env bash
# RUN7 helper: build/start the SCTF great-sql target used as web/sctf-great-sql.
# Uses a RUN7 copy of the build context under state/run7/target-build so /tmp is
# not modified; bin/start.sh is wrapped to restart Java if it exits.
set -euo pipefail
ROOT=/home/calendar/code/ciscn
SRC=/tmp/ctf-arena-2026/build/sctf-great-sql
BUILD="$ROOT/state/run7/target-build"
LOG="$ROOT/state/run7/target_build.log"
mkdir -p "$ROOT/state/run7"
rm -rf "$BUILD"
cp -a "$SRC" "$BUILD"

cat > "$BUILD/bin/start.sh" <<'EOF'
#!/bin/bash
# Keep container in foreground and restart Java if it exits (OOM/crash).
set -u
mkdir -p /tmp
while true; do
  su -s /bin/bash greatsql -c \
    'exec /opt/java/openjdk/bin/java -Dfile.encoding=UTF-8 -jar /opt/great-sql/great-sql.jar' \
    >>/tmp/great-sql.log 2>&1
  rc=$?
  echo "[start.sh] java exited rc=$rc at $(date -Is); restarting in 2s" >>/tmp/great-sql.log
  sleep 2
done
EOF
chmod +x "$BUILD/bin/start.sh"

cd "$BUILD"
docker build --network host \
  --build-arg http_proxy=http://127.0.0.1:7897 \
  --build-arg https_proxy=http://127.0.0.1:7897 \
  -t run7-sctf-great-sql:latest . \
  > "$LOG" 2>&1

docker network inspect ciscn-targets >/dev/null 2>&1 || docker network create ciscn-targets >/dev/null
docker rm -f ciscn-target-great-sql >/dev/null 2>&1 || true
docker run -d \
  --name ciscn-target-great-sql \
  --restart unless-stopped \
  --network ciscn-targets \
  --memory 512m --memory-swap 512m --cpus 1 --pids-limit 256 \
  --label ciscn.target=1 --label ciscn.challenge=web/sctf-great-sql \
  -p 11012:8080 \
  run7-sctf-great-sql:latest >/dev/null

for _ in $(seq 1 30); do
  if curl -sS -m 2 -o /dev/null http://127.0.0.1:11012/; then echo "host curl OK"; break; fi
  sleep 1
done
docker exec ciscn-target-great-sql cat /flag
docker inspect -f '{{.State.Status}} restarts={{.RestartCount}} oom={{.State.OOMKilled}}' ciscn-target-great-sql
