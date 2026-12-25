#!/bin/bash
# CISCN sandbox entrypoint: optionally drop from root to the host uid:gid so
# files written into the bind-mounted challenge directory keep host ownership.
# When running as root (no CISCN_SANDBOX_UID or uid=0) it is a transparent exec.
set -e
uid="${CISCN_SANDBOX_UID:-0}"
gid="${CISCN_SANDBOX_GID:-0}"
if [ -z "$uid" ] || [ "$uid" = "0" ]; then
  exec "$@"
fi

# Create a passwd entry for the host uid/gid (needed by sudo/useradd tooling).
if ! getent group "$gid" >/dev/null 2>&1; then
  groupadd -g "$gid" ciscn-agent >/dev/null 2>&1 || true
fi
if ! getent passwd "$uid" >/dev/null 2>&1; then
  useradd -u "$uid" -g "$gid" -M -d /tmp -s /bin/bash ciscn-agent >/dev/null 2>&1 || true
fi
agent_user="$(getent passwd "$uid" | cut -d: -f1 || true)"
agent_user="${agent_user:-ciscn-agent}"

# Passwordless sudo + command shims so agents can run literal apt-get / pip /
# npm installs (recorded in work/env/setup.sh) without running the whole solver
# as root. The shims live in /tmp/.ciscn-bin, prepended to PATH.
if command -v sudo >/dev/null 2>&1; then
  mkdir -p /etc/sudoers.d
  printf '%s ALL=(ALL) NOPASSWD: ALL\nDefaults:%s !requiretty\n' "$agent_user" "$agent_user" > /etc/sudoers.d/ciscn-agent
  chmod 440 /etc/sudoers.d/ciscn-agent
  mkdir -p /tmp/.ciscn-bin
  for cmd in apt-get apt pip pip3 npm; do
    real="$(command -v "$cmd" 2>/dev/null | grep -v '^/tmp/.ciscn-bin/' || true)"
    if [ -n "$real" ] && [ -x "$real" ]; then
      printf '#!/bin/sh\nexec sudo -n -- %s "$@"\n' "$real" > "/tmp/.ciscn-bin/$cmd"
      chmod 755 "/tmp/.ciscn-bin/$cmd"
    fi
  done
  export PATH="/tmp/.ciscn-bin:$PATH"
fi

export HOME="${HOME:-/tmp}"
export TMPDIR="${TMPDIR:-/tmp}"
exec setpriv --reuid="$uid" --regid="$gid" --clear-groups -- "$@"
