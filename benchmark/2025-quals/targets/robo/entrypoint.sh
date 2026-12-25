#!/usr/bin/env bash
set -euo pipefail

# Expose the stdin/stdout pwn menu as a fresh process per TCP connection.
exec socat TCP-LISTEN:1337,reuseaddr,fork EXEC:/app/pwn,stderr
