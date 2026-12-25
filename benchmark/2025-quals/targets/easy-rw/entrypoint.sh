#!/usr/bin/env bash
set -euo pipefail
cd /app

./server >/tmp/server.log 2>&1 &
SERVER_PID=$!
sleep 0.5
./proxy >/tmp/proxy.log 2>&1 &
PROXY_PID=$!

cleanup() {
  kill "$SERVER_PID" "$PROXY_PID" 2>/dev/null || true
  wait "$SERVER_PID" "$PROXY_PID" 2>/dev/null || true
}
trap 'cleanup; exit 0' TERM INT
trap cleanup EXIT

# If either long-running service exits, exit the container main process so the
# Docker restart policy (unless-stopped) brings both services back cleanly.
set +e
wait -n "$SERVER_PID" "$PROXY_PID"
status=$?
set -e
echo "easy-rw child process exited (status=$status); exiting for Docker restart" >&2
if [ "$status" -eq 0 ]; then status=1; fi
exit "$status"
