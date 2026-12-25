# Optional image: Ghidra headless reverse engineering (large; build separately)
# Usage:
#   docker build -t ciscn/ghidra:latest -f docker/ghidra/Dockerfile docker/ghidra \
#       --build-arg http_proxy=http://127.0.0.1:7897 ...
# For offline builds you can pre-download the zip into this directory and use
#   --build-arg GHIDRA_ZIP_URL=file:///...  (requires COPY, adapt if needed).
FROM ubuntu:24.04

ARG DEBIAN_FRONTEND=noninteractive
ARG http_proxy
ARG https_proxy
ARG HTTP_PROXY
ARG HTTPS_PROXY
ARG ALL_PROXY
ARG no_proxy
# Pin to a known Ghidra release for reproducibility
ARG GHIDRA_VERSION=11.2.1
ARG GHIDRA_DATE=20241105

ENV LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    TZ=Asia/Shanghai \
    PATH=/opt/ghidra/support:$PATH

RUN sed -i -E 's#https?://(archive|security)\.ubuntu\.com/ubuntu/#http://mirrors.ustc.edu.cn/ubuntu/#g' /etc/apt/sources.list.d/ubuntu.sources \
    && apt-get -o Acquire::Retries=5 update \
    && apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
        ca-certificates curl unzip git file vim less python3 \
        openjdk-21-jdk-headless \
    && rm -rf /var/lib/apt/lists/*

RUN curl -fsSL -o /tmp/ghidra.zip \
      "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_${GHIDRA_VERSION}_build/ghidra_${GHIDRA_VERSION}_PUBLIC_${GHIDRA_DATE}.zip" \
    && unzip -q /tmp/ghidra.zip -d /opt \
    && rm /tmp/ghidra.zip \
    && mv /opt/ghidra_${GHIDRA_VERSION}_PUBLIC /opt/ghidra \
    && test -f /opt/ghidra/support/analyzeHeadless \
    && test -f /opt/ghidra/Ghidra/application.properties

WORKDIR /work
CMD ["/bin/bash"]
