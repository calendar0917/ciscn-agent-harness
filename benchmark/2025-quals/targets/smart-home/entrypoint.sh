#!/usr/bin/env bash
set -euo pipefail

mkdir -p /data /var/lib/php/sessions /var/www/html
printf '%s' "${DUMMY_FLAG}" > /flag
chmod 644 /flag

cat > /hub <<'SH'
#!/bin/sh
case "$1" in
  status) echo '{"status":"ok","device":"SmartHome Hub","mode":"normal"}' ;;
  restart) echo '{"status":"ok","message":"restarting"}' ;;
  *) echo '{}' ;;
esac
SH
chmod +x /hub

exec php -d session.save_path=/tmp -S 0.0.0.0:8080 -t /var/www/html
