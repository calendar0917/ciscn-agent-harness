#!/usr/bin/env bash
# Start one local benchmark target container.
# Usage: bash benchmark/2025-quals/targets/start_target.sh <challenge-id|slug>
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../../.." && pwd)"
TARGETS_JSON="$HERE/targets.json"

if [ $# -ne 1 ]; then
  echo "usage: $0 <challenge-id|slug>" >&2
  echo "available targets:" >&2
  python3 - "$TARGETS_JSON" <<'PY' >&2
import json, sys
d=json.load(open(sys.argv[1]))
for cid,t in d["targets"].items():
    print(f"  {cid:<20s} port={t['port']:<6d} flag={t['dummy_flag']}")
PY
  exit 2
fi

ARG="$1"
mapfile -t INFO < <(python3 - "$TARGETS_JSON" "$ARG" <<'PY'
import json, sys
d=json.load(open(sys.argv[1]))
arg=sys.argv[2]
t=None
key=None
for cid, ent in d["targets"].items():
    if arg in (cid, ent["slug"], ent["category"]+"/"+ent["slug"]):
        t=ent; key=cid; break
if t is None:
    sys.exit(3)
for v in (key, t["slug"], t["image"], t["container_name"], str(t["port"]), str(t["container_port"]),
          t["dummy_flag"], t["dockerfile"], t["build_context"], t["url"]):
    print(v)
PY
) || { echo "unknown target: $ARG" >&2; exit 2; }

KEY="${INFO[0]}"
SLUG="${INFO[1]}"
IMAGE="${INFO[2]}"
CONTAINER="${INFO[3]}"
PORT="${INFO[4]}"
CPORT="${INFO[5]}"
DUMMY_FLAG="${INFO[6]}"
DOCKERFILE="${INFO[7]}"
BUILD_CONTEXT="${INFO[8]}"
URL="${INFO[9]}"

if docker ps --format '{{.Names}}' | grep -qx "$CONTAINER"; then
  echo "target $KEY already running: container=$CONTAINER url=$URL flag=$DUMMY_FLAG"
  exit 0
fi

# Remove a leftover container if present (e.g. previous version without --rm).
if docker ps -a --format '{{.Names}}' | grep -qx "$CONTAINER"; then
  docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
  for _ in $(seq 1 50); do
    docker ps -a --format '{{.Names}}' | grep -qx "$CONTAINER" || break
    sleep 0.1
  done
fi

if [ "${FORCE_BUILD:-0}" = "1" ] || ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  echo "building $IMAGE from $BUILD_CONTEXT/$DOCKERFILE ..."
  docker build \
    --build-arg "DUMMY_FLAG=$DUMMY_FLAG" \
    --label "ciscn.target=$KEY" \
    --label "ciscn.dummy_flag=$DUMMY_FLAG" \
    -t "$IMAGE" \
    -f "$REPO/$DOCKERFILE" \
    "$REPO/$BUILD_CONTEXT"
fi

# Use a dedicated user-defined bridge network.  Docker's published-port DNAT
# rule then excludes this bridge (not docker0), so a worker sandbox on the
# default bridge can reach host.docker.internal:$PORT and get DNAT'd to this
# target even on hosts whose firewall drops docker0 -> host traffic.
TARGET_NETWORK="ciscn-targets"
if ! docker network inspect "$TARGET_NETWORK" >/dev/null 2>&1; then
  docker network create "$TARGET_NETWORK" >/dev/null
fi

echo "starting $CONTAINER ($IMAGE) on host port $PORT -> container $CPORT ..."
docker run -d --rm \
  --name "$CONTAINER" \
  --network "$TARGET_NETWORK" \
  --label "ciscn.target=1" \
  --label "ciscn.challenge=$KEY" \
  -p "${PORT}:${CPORT}" \
  "$IMAGE" >/dev/null

# Wait for the TCP port to accept connections (or container exit).
for i in $(seq 1 90); do
  if ! docker ps --format '{{.Names}}' | grep -qx "$CONTAINER"; then
    echo "target $KEY container exited during startup" >&2
    docker logs "$CONTAINER" 2>&1 | tail -n 80 >&2 || true
    exit 1
  fi
  if python3 - "$PORT" <<'PY'
import socket, sys
s = socket.socket()
s.settimeout(1)
try:
    s.connect(("127.0.0.1", int(sys.argv[1])))
    sys.exit(0)
except Exception:
    sys.exit(1)
finally:
    s.close()
PY
  then
    echo "target $KEY ready"
    echo "  container: $CONTAINER"
    echo "  url:       $URL"
    echo "  port:      host.docker.internal:$PORT (sandbox) / 127.0.0.1:$PORT (host)"
    echo "  dummy_flag: $DUMMY_FLAG"
    exit 0
  fi
  sleep 1
done

echo "target $KEY failed health check on port $PORT" >&2
docker logs "$CONTAINER" 2>&1 | tail -n 100 >&2 || true
docker stop -t 5 "$CONTAINER" >/dev/null 2>&1 || true
exit 1
