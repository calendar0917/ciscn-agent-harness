#!/usr/bin/env bash
# Stop one local benchmark target container (or --all).
# Usage: bash benchmark/2025-quals/targets/stop_target.sh <challenge-id|slug|--all>
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGETS_JSON="$HERE/targets.json"

if [ $# -ne 1 ]; then
  echo "usage: $0 <challenge-id|slug|--all>" >&2
  exit 2
fi

stop_one() {
  local name="$1"
  if ! docker ps -a --format '{{.Names}}' | grep -qx "$name"; then
    echo "not running: $name"
    return 0
  fi
  docker stop -t 5 "$name" >/dev/null 2>&1 || true
  for _ in $(seq 1 50); do
    docker ps -a --format '{{.Names}}' | grep -qx "$name" || break
    sleep 0.1
  done
  if docker ps -a --format '{{.Names}}' | grep -qx "$name"; then
    docker rm -f "$name" >/dev/null 2>&1 || true
    for _ in $(seq 1 50); do
      docker ps -a --format '{{.Names}}' | grep -qx "$name" || break
      sleep 0.1
    done
  fi
  echo "stopped: $name"
}

if [ "$1" = "--all" ]; then
  mapfile -t NAMES < <(docker ps -a --filter 'label=ciscn.target=1' --format '{{.Names}}')
  if [ ${#NAMES[@]} -eq 0 ]; then
    echo "no ciscn target containers"
    exit 0
  fi
  for n in "${NAMES[@]}"; do
    stop_one "$n"
  done
  if [ -z "$(docker ps -a --filter 'label=ciscn.target=1' --format '{{.Names}}')" ]; then
    docker network rm ciscn-targets >/dev/null 2>&1 || true
  fi
  exit 0
fi

CONTAINER="$(python3 - "$TARGETS_JSON" "$1" <<'PY'
import json, sys
d=json.load(open(sys.argv[1]))
arg=sys.argv[2]
for cid,t in d["targets"].items():
    if arg in (cid, t["slug"]):
        print(t["container_name"]); sys.exit(0)
sys.exit(3)
PY
)" || { echo "unknown target: $1" >&2; exit 2; }

stop_one "$CONTAINER"
