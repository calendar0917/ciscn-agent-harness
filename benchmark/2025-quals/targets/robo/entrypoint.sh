#!/usr/bin/env bash
set -euo pipefail

# Expose the stdin/stdout pwn menu as a fresh process per TCP connection.
# Run /app/pwn explicitly through the challenge-provided loader/libc in /app
# (the image base OS glibc is different; the attachment libc must be used).
exec socat TCP-LISTEN:1337,reuseaddr,fork \
  EXEC:"/app/ld-linux-x86-64.so.2 --library-path /app /app/pwn",stderr
