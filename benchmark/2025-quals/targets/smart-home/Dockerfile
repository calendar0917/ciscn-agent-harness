FROM ciscn/web:latest

ARG DUMMY_FLAG=flag{local_smart_home_dummy}
ENV DUMMY_FLAG=${DUMMY_FLAG}
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && \
    apt-get install -y --no-install-recommends php-cli php-sqlite3 && \
    rm -rf /var/lib/apt/lists/*

RUN mkdir -p /var/www/html /data
COPY update.bin /tmp/update.bin
RUN python3 - <<'PY'
import zlib
raw = open('/tmp/update.bin', 'rb').read()
idx = raw.find(b'\x78\xda')
payload = zlib.decompress(raw[idx:])
php_start = payload.find(b'<?php')
# Payload layout: <len><path>\x00\x00<2-byte big-endian api.php length><php bytes>...
php_len = int.from_bytes(payload[php_start - 2:php_start], 'big')
php = payload[php_start:php_start + php_len]
assert php.startswith(b'<?php') and len(php) == 17099, (len(php), php_len)
open('/var/www/html/api.php', 'wb').write(php)
PY

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 8080
ENTRYPOINT ["/entrypoint.sh"]
