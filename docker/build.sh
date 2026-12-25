#!/usr/bin/env bash
# Build all (or selected) CISCN CTF tool images.
#
# Usage:
#   ./docker/build.sh                 # build all 3 core images
#   ./docker/build.sh pwn-rev web     # build selected core images
#   ./docker/build.sh --all           # core + optional (ghidra, ml-torch)
#   ./docker/build.sh --optional      # only optional images
#   ./docker/build.sh --only web
#   ./docker/build.sh --proxy http://127.0.0.1:7897 web
#   ./docker/build.sh --no-proxy web
#
# Notes:
# - Tags use prefix ciscn/ (e.g. ciscn/pwn-rev:latest).
# - If the proxy points at localhost/127.0.0.1, builds use --network host so
#   the build containers can reach the host-side proxy.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DOCKER_DIR="$REPO_ROOT/docker"

PROXY="${http_proxy:-${HTTP_PROXY:-${https_proxy:-${HTTPS_PROXY:-}}}}"
PROXY_EXPLICIT=0
NO_PROXY_MODE=0
OPTIONAL_ONLY=0
INCLUDE_OPTIONAL=0
TARGETS=()

usage() {
  sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --proxy)
      PROXY="$2"; PROXY_EXPLICIT=1; shift 2 ;;
    --no-proxy)
      NO_PROXY_MODE=1; shift ;;
    --all)
      INCLUDE_OPTIONAL=1; shift ;;
    --optional)
      OPTIONAL_ONLY=1; shift ;;
    --only)
      TARGETS+=("$2"); shift 2 ;;
    -h|--help)
      usage; exit 0 ;;
    -*)
      echo "Unknown option: $1" >&2; usage; exit 1 ;;
    *)
      TARGETS+=("$1"); shift ;;
  esac
done

if [[ "$NO_PROXY_MODE" == "1" ]]; then
  PROXY=""
elif [[ "$PROXY_EXPLICIT" == "0" && -z "$PROXY" ]]; then
  PROXY="http://127.0.0.1:7897"
fi

BUILD_NET_ARGS=()
BUILD_PROXY_ARGS=()
if [[ -n "$PROXY" ]]; then
  proxy_host="$(printf '%s' "$PROXY" | sed -E 's#^[a-zA-Z]+://##; s#[/:].*$##')"
  if [[ "$proxy_host" == "127.0.0.1" || "$proxy_host" == "localhost" || "$proxy_host" == "::1" ]]; then
    BUILD_NET_ARGS=(--network host)
  fi
  BUILD_PROXY_ARGS=(
    --build-arg "http_proxy=$PROXY"
    --build-arg "https_proxy=$PROXY"
    --build-arg "HTTP_PROXY=$PROXY"
    --build-arg "HTTPS_PROXY=$PROXY"
    --build-arg "ALL_PROXY=$PROXY"
    --build-arg "NO_PROXY=localhost,127.0.0.1,::1"
    --build-arg "no_proxy=localhost,127.0.0.1,::1"
  )
fi

build_one() {
  local name="$1"
  local dockerfile=""
  local context="$DOCKER_DIR/$name"
  local tag="ciscn/$name:latest"

  case "$name" in
    pwn-rev|web|crypto-ml-forensics)
      dockerfile="$DOCKER_DIR/$name/Dockerfile" ;;
    ghidra)
      dockerfile="$DOCKER_DIR/ghidra/Dockerfile"; context="$DOCKER_DIR/ghidra"; tag="ciscn/ghidra:latest" ;;
    ml-torch)
      dockerfile="$DOCKER_DIR/ml-torch/Dockerfile"; context="$DOCKER_DIR/ml-torch"; tag="ciscn/ml-torch:latest" ;;
    *)
      echo "Unknown target: $name" >&2; return 1 ;;
  esac

  echo "============================================================"
  echo "[build] target=$name tag=$tag"
  echo "[build] dockerfile=$dockerfile context=$context"
  echo "[build] proxy=${PROXY:-<none>} net=${BUILD_NET_ARGS[*]:-default}"
  echo "============================================================"
  local start=$SECONDS
  docker build "${BUILD_NET_ARGS[@]}" "${BUILD_PROXY_ARGS[@]}" \
      -t "$tag" -f "$dockerfile" "$context"
  local dur=$((SECONDS - start))
  local size
  size="$(docker image inspect "$tag" --format '{{.Size}}' 2>/dev/null || echo 0)"
  local human
  human="$(numfmt --to=iec --suffix=B "$size" 2>/dev/null || echo "${size}B")"
  echo "[done] $tag  size=$human  time=${dur}s"
}

CORE=(pwn-rev web crypto-ml-forensics)
OPTIONAL=(ghidra ml-torch)

if [[ ${#TARGETS[@]} -eq 0 ]]; then
  if [[ "$OPTIONAL_ONLY" == "1" ]]; then
    TARGETS=("${OPTIONAL[@]}")
  elif [[ "$INCLUDE_OPTIONAL" == "1" ]]; then
    TARGETS=("${CORE[@]}" "${OPTIONAL[@]}")
  else
    TARGETS=("${CORE[@]}")
  fi
elif [[ "$INCLUDE_OPTIONAL" == "1" ]]; then
  TARGETS+=("${OPTIONAL[@]}")
fi

docker buildx version >/dev/null 2>&1 || true

for t in "${TARGETS[@]}"; do
  build_one "$t"
done

echo
echo "Built images:"
docker images --format '{{.Repository}}:{{.Tag}}\t{{.Size}}' | grep '^ciscn/' || true
