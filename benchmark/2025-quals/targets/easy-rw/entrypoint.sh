#!/usr/bin/env bash
set -euo pipefail
cd /app

./server >/tmp/server.log 2>&1 &
SERVER_PID=$!
sleep 0.5
./proxy >/tmp/proxy.log 2>&1 &
PROXY_PID=$!

trap 'kill "$SERVER_PID" "$PROXY_PID" 2>/dev/null || true' TERM INT
wait
