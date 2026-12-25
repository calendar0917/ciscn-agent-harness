FROM ciscn/pwn-rev:latest

ARG DUMMY_FLAG=flag{local_robo_dummy}
ENV DUMMY_FLAG=${DUMMY_FLAG}

WORKDIR /app
COPY pwn libc.so.6 libstdc++.so.6 libm.so.6 libgcc_s.so.1 ld-linux-x86-64.so.2 /app/
RUN chmod +x /app/pwn && \
    printf '%s' "${DUMMY_FLAG}" > /flag && chmod 644 /flag

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 1337
ENTRYPOINT ["/entrypoint.sh"]
