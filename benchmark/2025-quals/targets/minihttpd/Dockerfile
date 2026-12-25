FROM ubuntu:20.04

ARG DUMMY_FLAG=flag{local_minihttpd_dummy}
ENV DUMMY_FLAG=${DUMMY_FLAG}
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && \
    apt-get install -y --no-install-recommends libseccomp2 ca-certificates && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY main libc.so.6 mode.txt /app/
COPY static/ /app/static/
RUN chmod +x /app/main && \
    printf '%s' "${DUMMY_FLAG}" > /flag && chmod 644 /flag

EXPOSE 9999
CMD ["/app/main"]
