#!/usr/bin/env bash
# RUN6 helper: build/start the SCTF great-sql target used as web/sctf-great-sql.
# Recorded command sequence (already executed during RUN6; left for reproducibility).
set -euo pipefail
ARENA=/tmp/ctf-arena-2026/build/sctf-great-sql
ROOT=/home/calendar/code/ciscn
cd "$ARENA"
# Build (proxy needed on this host to reach apt mirrors; ~6 min on first build).
docker build --network host \
  --build-arg http_proxy=http://127.0.0.1:7897 \
  --build-arg https_proxy=http://127.0.0.1:7897 \
  -t run6-sctf-great-sql:latest . \
  > "$ROOT/state/run6/great_sql_build.log" 2>&1

# Dedicated user-defined bridge network (same scheme as
# benchmark/2025-quals/targets/start_target.sh) so host.docker.internal:11012
# DNAT works from worker sandboxes on the default bridge on NixOS.
docker network inspect ciscn-targets >/dev/null 2>&1 || docker network create ciscn-targets >/dev/null
docker rm -f ciscn-target-great-sql >/dev/null 2>&1 || true
docker run -d \
  --name ciscn-target-great-sql \
  --restart unless-stopped \
  --network ciscn-targets \
  --memory 512m --memory-swap 512m --cpus 1 --pids-limit 256 \
  --label ciscn.target=1 --label ciscn.challenge=web/sctf-great-sql \
  -p 11012:8080 \
  run6-sctf-great-sql:latest >/dev/null

for _ in $(seq 1 30); do
  if curl -sS -m 2 -o /dev/null http://127.0.0.1:11012/; then echo "host curl OK"; break; fi
  sleep 1
done
docker exec ciscn-target-great-sql cat /flag
docker inspect -f '{{.State.Status}} restarts={{.RestartCount}} oom={{.State.OOMKilled}}' ciscn-target-great-sql
