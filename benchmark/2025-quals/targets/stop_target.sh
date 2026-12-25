#!/usr/bin/env bash
# Stop one local benchmark target container (or --all) and remove leftovers.
# Usage: bash benchmark/2025-quals/targets/stop_target.sh <challenge-id|slug|--all>
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGETS_JSON="$HERE/targets.json"
TARGET_NETWORK="ciscn-targets"

if [ $# -ne 1 ]; then
  echo "usage: $0 <challenge-id|slug|--all>" >&2
  exit 2
fi

container_exists() {
  docker ps -a --format '{{.Names}}' | grep -qx "$1"
}

stop_one() {
  local name="$1"
  if ! container_exists "$name"; then
    echo "not running: $name"
    return 0
  fi
  # stop sends SIGTERM and waits briefly; rm -f guarantees cleanup and removes
  # the container so --restart=unless-stopped cannot resurrect it afterwards.
  docker stop -t 5 "$name" >/dev/null 2>&1 || true
  docker rm -f "$name" >/dev/null 2>&1 || true
  for _ in $(seq 1 50); do
    container_exists "$name" || break
    sleep 0.1
  done
  echo "stopped: $name"
}

remove_network_if_unused() {
  if [ -z "$(docker ps -a --filter 'label=ciscn.target=1' --format '{{.Names}}')" ]; then
    if docker network inspect "$TARGET_NETWORK" >/dev/null 2>&1; then
      docker network rm "$TARGET_NETWORK" >/dev/null 2>&1 || true
      echo "removed network: $TARGET_NETWORK"
    fi
  fi
}

if [ "$1" = "--all" ]; then
  mapfile -t NAMES < <(docker ps -a --filter 'label=ciscn.target=1' --format '{{.Names}}')
  if [ ${#NAMES[@]} -eq 0 ]; then
    echo "no ciscn target containers"
  else
    for n in "${NAMES[@]}"; do
      stop_one "$n"
    done
  fi
  remove_network_if_unused
  exit 0
fi

CONTAINER="$(python3 - "$TARGETS_JSON" "$1" <<'PY'
import json, sys
d=json.load(open(sys.argv[1]))
arg=sys.argv[2]
for cid,t in d["targets"].items():
    if arg in (cid, t["slug"], t.get("category","")+"/"+t["slug"]):
        print(t["container_name"]); sys.exit(0)
sys.exit(3)
PY
)" || { echo "unknown target: $1" >&2; exit 2; }

stop_one "$CONTAINER"
