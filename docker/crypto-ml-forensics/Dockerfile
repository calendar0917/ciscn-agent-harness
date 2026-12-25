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
# Crypto / ML / Forensics toolbox
#   crypto: pycryptodome, cryptography, sympy, z3, gmpy2
#   ml: numpy/pandas/scipy/scikit-learn/xgboost/jieba/opencv/matplotlib
#   forensics: tshark/tcpdump (capture+analysis), scapy, binwalk, foremost,
#              sleuthkit, 7z/unzip, file/xxd/strings, volatility3, pefile
# ---------------------------------------------------------------------------
RUN sed -i -E 's#https?://(archive|security)\.ubuntu\.com/ubuntu/#http://mirrors.ustc.edu.cn/ubuntu/#g' /etc/apt/sources.list.d/ubuntu.sources \
    && apt-get -o Acquire::Retries=5 update \
    && apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
        ca-certificates curl wget git file vim less jq xxd \
        unzip zip p7zip-full p7zip-rar \
        binutils binwalk foremost sleuthkit yara \
        tshark tcpdump \
        python3 python3-dev python3-venv \
        build-essential pkg-config \
        openssl libssl-dev libffi-dev \
        libgmp-dev libmpfr-dev libmpc-dev libmagic1 \
        gnupg sudo \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /tmp/requirements.txt
RUN python3 -m venv /opt/venv \
    && /opt/venv/bin/pip install --upgrade pip setuptools wheel \
    && /opt/venv/bin/pip install --no-cache-dir -r /tmp/requirements.txt \
    && rm -f /tmp/requirements.txt


# ---------------------------------------------------------------------------
# Node.js 22 + pi coding agent runtime (harness Docker sandbox)
#   Ubuntu 24.04 apt node is v18, but pi 1.10 requires node >= 22.19.
#   Installed under /opt/node and /opt/pi so the same pi version/flags run
#   both on the host and inside sandbox containers.
# ---------------------------------------------------------------------------
ARG NODE_VERSION=22.19.0
ARG PI_VERSION=1.10.0
RUN curl -fsSL --retry 5 "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-x64.tar.gz" -o /tmp/node.tar.gz \
    && tar -xzf /tmp/node.tar.gz -C /opt \
    && mv "/opt/node-v${NODE_VERSION}-linux-x64" /opt/node \
    && rm -f /tmp/node.tar.gz \
    && ln -sf /opt/node/bin/node /usr/local/bin/node \
    && ln -sf /opt/node/bin/npm /usr/local/bin/npm \
    && ln -sf /opt/node/bin/npx /usr/local/bin/npx \
    && mkdir -p /opt/node/etc \
    && printf 'prefix=/opt/pi\n' > /opt/node/etc/npmrc \
    && npm install --global --no-audit --no-fund --prefix /opt/pi "@earendil-works/pi-coding-agent@${PI_VERSION}" \
    && ln -sf /opt/pi/bin/pi /usr/local/bin/pi \
    && npm cache clean --force >/dev/null 2>&1 || true \
    && rm -rf /root/.npm /tmp/.npm \
    && chmod -R a+rwX /opt/venv \
    && node --version && pi --version

# Sandbox entrypoint: drops to host uid:gid when requested, exposes sudo shims
# for apt-get/pip/npm; transparent exec when run as root (compat with README).
COPY sandbox-entrypoint.sh /usr/local/bin/ciscn-sandbox-entrypoint
RUN chmod 755 /usr/local/bin/ciscn-sandbox-entrypoint

ENV PATH=/opt/pi/bin:/opt/node/bin:$PATH
ENTRYPOINT ["/usr/local/bin/ciscn-sandbox-entrypoint"]

ENV TERM=xterm

WORKDIR /work
CMD ["/bin/bash"]
