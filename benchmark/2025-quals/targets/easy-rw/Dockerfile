FROM ubuntu:20.04

ARG DUMMY_FLAG=flag{local_easy_rw_dummy}
ENV DUMMY_FLAG=${DUMMY_FLAG}
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && \
    apt-get install -y --no-install-recommends libssl1.1 ca-certificates && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY server proxy libc-2.31.so config.txt /app/
RUN chmod +x /app/server /app/proxy && \
    printf '%s' "${DUMMY_FLAG}" > /flag && chmod 644 /flag

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 8888
ENTRYPOINT ["/entrypoint.sh"]
