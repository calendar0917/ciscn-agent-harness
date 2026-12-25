#!/usr/bin/env bash
# Start one local benchmark target container with resource limits and
# crash auto-restart (Docker restart policy unless-stopped).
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
defaults=d.get("resource_defaults") or {}
for cid,t in d["targets"].items():
    mem=t.get("memory") or defaults.get("memory") or "512m"
    cpus=t.get("cpus", defaults.get("cpus", 1))
    pids=t.get("pids_limit", defaults.get("pids_limit", 256))
    print(f"  {cid:<20s} port={t['port']:<6d} mem={str(mem):<5s} cpus={str(cpus):<3s} pids={str(pids):<4s} flag={t['dummy_flag']}")
PY
  exit 2
fi

ARG="$1"
mapfile -t INFO < <(python3 - "$TARGETS_JSON" "$ARG" <<'PY'
import json, sys
d=json.load(open(sys.argv[1]))
arg=sys.argv[2]
defaults=d.get("resource_defaults") or {}
t=None
key=None
for cid, ent in d["targets"].items():
    if arg in (cid, ent["slug"], ent.get("category","")+"/"+ent["slug"]):
        t=ent; key=cid; break
if t is None:
    sys.exit(3)
memory = t.get("memory") or defaults.get("memory") or "512m"
cpus = t.get("cpus", defaults.get("cpus", 1))
if cpus is None:
    cpus = defaults.get("cpus", 1)
pids_limit = t.get("pids_limit", defaults.get("pids_limit", 256))
if pids_limit is None:
    pids_limit = defaults.get("pids_limit", 256)
restart_policy = t.get("restart_policy") or defaults.get("restart_policy") or "unless-stopped"
try:
    cpu_shares = max(2, int(round(float(cpus) * 1024)))
except Exception:
    cpu_shares = 1024
for v in (key, t["slug"], t["image"], t["container_name"], str(t["port"]), str(t["container_port"]),
          t["dummy_flag"], t["dockerfile"], t["build_context"], t["url"],
          str(memory), str(cpus), str(pids_limit), str(cpu_shares), str(restart_policy)):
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
MEMORY="${INFO[10]}"
CPUS="${INFO[11]}"
PIDS_LIMIT="${INFO[12]}"
CPU_SHARES="${INFO[13]}"
RESTART_POLICY="${INFO[14]}"

port_open() {
  python3 - "$PORT" <<'PY'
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
}

container_state() {
  docker inspect -f '{{.State.Status}}' "$CONTAINER" 2>/dev/null || true
}

container_exists() {
  docker ps -a --format '{{.Names}}' | grep -qx "$CONTAINER"
}

# Idempotent start: reuse a running/auto-restarting container if it is healthy.
# If it is stopped/dead/unhealthy, remove it and start a fresh one so resource
# limits and entrypoint changes are applied consistently.
if container_exists; then
  STATE="$(container_state)"
  if [ "$STATE" = "running" ] || [ "$STATE" = "restarting" ]; then
    for _ in $(seq 1 15); do
      STATE="$(container_state)"
      if [ "$STATE" = "running" ] && port_open; then
        echo "target $KEY already running: container=$CONTAINER url=$URL flag=$DUMMY_FLAG"
        exit 0
      fi
      if [ "$STATE" = "exited" ] || [ "$STATE" = "dead" ]; then
        break
      fi
      sleep 1
    done
  fi
  echo "removing existing container $CONTAINER (state=${STATE:-unknown}) ..."
  docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
  for _ in $(seq 1 50); do
    container_exists || break
    sleep 0.1
  done
fi

if [ "${FORCE_BUILD:-0}" = "1" ] || ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  echo "building $IMAGE from $DOCKERFILE ..."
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

echo "starting $CONTAINER ($IMAGE) on host port $PORT -> container $CPORT (memory=$MEMORY cpus=$CPUS pids=$PIDS_LIMIT restart=$RESTART_POLICY) ..."
# Do not use --rm: keep the container object so --restart can restart it after
# a crash, and use an explicit hard memory limit (memory-swap == memory).
docker run -d \
  --name "$CONTAINER" \
  --restart "$RESTART_POLICY" \
  --network "$TARGET_NETWORK" \
  --memory "$MEMORY" \
  --memory-swap "$MEMORY" \
  --cpus "$CPUS" \
  --cpu-shares "$CPU_SHARES" \
  --pids-limit "$PIDS_LIMIT" \
  --label "ciscn.target=1" \
  --label "ciscn.challenge=$KEY" \
  -p "${PORT}:${CPORT}" \
  "$IMAGE" >/dev/null

# Wait for the TCP port to accept connections.  With restart=unless-stopped,
# a crash shortly after startup may briefly show exited/restarting; the health
# check waits through auto-restart instead of treating transient state as fatal.
for i in $(seq 1 90); do
  STATE="$(container_state)"
  if [ "$STATE" = "running" ] && port_open; then
    echo "target $KEY ready"
    echo "  container: $CONTAINER"
    echo "  url:       $URL"
    echo "  port:      host.docker.internal:$PORT (sandbox) / 127.0.0.1:$PORT (host)"
    echo "  limits:    memory=$MEMORY memory-swap=$MEMORY cpus=$CPUS cpu-shares=$CPU_SHARES pids=$PIDS_LIMIT"
    echo "  restart:   $RESTART_POLICY"
    echo "  dummy_flag: $DUMMY_FLAG"
    exit 0
  fi
  if [ "$STATE" = "exited" ] || [ "$STATE" = "dead" ]; then
    # Give Docker's restart policy a moment to transition exited -> restarting.
    sleep 2
    STATE="$(container_state)"
    if [ "$STATE" = "exited" ] || [ "$STATE" = "dead" ]; then
      echo "target $KEY container is $STATE during startup (auto-restart not effective)" >&2
      docker logs "$CONTAINER" 2>&1 | tail -n 80 >&2 || true
      docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
      exit 1
    fi
  fi
  sleep 1
done

echo "target $KEY failed health check on port $PORT" >&2
docker logs "$CONTAINER" 2>&1 | tail -n 100 >&2 || true
docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
exit 1
