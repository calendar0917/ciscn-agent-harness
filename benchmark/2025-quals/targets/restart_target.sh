#!/usr/bin/env bash
# Restart one local benchmark target container (or --all).
# Usage: bash benchmark/2025-quals/targets/restart_target.sh <challenge-id|slug|--all>
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGETS_JSON="$HERE/targets.json"

if [ $# -ne 1 ]; then
  echo "usage: $0 <challenge-id|slug|--all>" >&2
  exit 2
fi

if [ "$1" = "--all" ]; then
  bash "$HERE/stop_target.sh" --all
  mapfile -t IDS < <(python3 - "$TARGETS_JSON" <<'PY'
import json, sys
d=json.load(open(sys.argv[1]))
for cid in d["targets"]:
    print(cid)
PY
)
  for id in "${IDS[@]}"; do
    bash "$HERE/start_target.sh" "$id"
  done
  exit 0
fi

bash "$HERE/stop_target.sh" "$1"
bash "$HERE/start_target.sh" "$1"
