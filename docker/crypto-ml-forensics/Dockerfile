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
        gnupg \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /tmp/requirements.txt
RUN python3 -m venv /opt/venv \
    && /opt/venv/bin/pip install --upgrade pip setuptools wheel \
    && /opt/venv/bin/pip install --no-cache-dir -r /tmp/requirements.txt \
    && rm -f /tmp/requirements.txt

ENV TERM=xterm

WORKDIR /work
CMD ["/bin/bash"]
