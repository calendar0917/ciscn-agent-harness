#!/usr/bin/env bash
set -euo pipefail

# Each connection gets its own QEMU VM whose serial console is attached to the
# TCP socket, mirroring a typical kernel-pwn service wrapper.
exec socat TCP-LISTEN:9000,reuseaddr,fork EXEC:/challenge/start_qemu.sh,pty,stderr,raw,echo=0
