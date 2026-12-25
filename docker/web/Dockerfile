FROM ubuntu:24.04

ARG DEBIAN_FRONTEND=noninteractive
ARG http_proxy
ARG https_proxy
ARG HTTP_PROXY
ARG HTTPS_PROXY
ARG ALL_PROXY
ARG no_proxy

ENV LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    TZ=Asia/Shanghai \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    PATH=/opt/venv/bin:$PATH

# ---------------------------------------------------------------------------
# Web toolbox
#   python: requests/httpx/bs4/lxml/pyjwt/websocket-client
#   network: curl, wget, jq, nmap, netcat, dig, openssl, whatweb
#   scanners: sqlmap, ffuf, gobuster, nikto, dirb (+wordlists)
#   runtimes: JRE 21 (Java web), Node.js/npm, PHP CLI (php-curl), redis-cli
# ---------------------------------------------------------------------------
RUN sed -i -E 's#https?://(archive|security)\.ubuntu\.com/ubuntu/#http://mirrors.ustc.edu.cn/ubuntu/#g' /etc/apt/sources.list.d/ubuntu.sources \
    && apt-get -o Acquire::Retries=5 update \
    && apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
        ca-certificates curl wget git jq file xxd vim less openssl \
        zip unzip netcat-openbsd dnsutils nmap socat \
        sqlmap ffuf gobuster nikto whatweb dirb \
        default-jre-headless redis-tools php-cli php-curl \
        nodejs npm \
        python3 python3-dev python3-venv build-essential \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /tmp/requirements.txt
RUN python3 -m venv /opt/venv \
    && /opt/venv/bin/pip install --upgrade pip setuptools wheel \
    && /opt/venv/bin/pip install --no-cache-dir -r /tmp/requirements.txt \
    && rm -f /tmp/requirements.txt

# Common wordlists for ffuf / gobuster (dirb installs /usr/share/dirb/wordlists)
RUN mkdir -p /usr/share/wordlists \
    && curl -fsSL https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/raft-small-words.txt \
         -o /usr/share/wordlists/raft-small-words.txt || true \
    && cp /usr/share/dirb/wordlists/common.txt /usr/share/wordlists/common.txt 2>/dev/null || true \
    && ls -lh /usr/share/wordlists

ENV TERM=xterm

WORKDIR /work
CMD ["/bin/bash"]
