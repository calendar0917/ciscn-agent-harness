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
# Base PWN / Reverse toolchain
#   - gdb + gef (lightweight alternative to pwndbg)
#   - pwntools, z3, capstone, ropper, ROPgadget, keystone, unicorn
#   - radare2, binutils, checksec, patchelf, one_gadget
#   - qemu-user multi-arch emulation
#   - node + wabt for wasm reverse engineering
# ---------------------------------------------------------------------------
RUN sed -i -E 's#https?://(archive|security)\.ubuntu\.com/ubuntu/#http://mirrors.ustc.edu.cn/ubuntu/#g' /etc/apt/sources.list.d/ubuntu.sources \
    && apt-get -o Acquire::Retries=5 update \
    && apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
        ca-certificates curl wget git file vim less jq xxd unzip zip \
        build-essential gcc g++ make pkg-config \
        python3 python3-dev python3-venv \
        gdb libc6-dbg libc6-dev binutils patchelf checksec radare2 \
        qemu-user qemu-user-static \
        socat netcat-openbsd strace ltrace lsof procps \
        ruby-full ruby-dev nodejs npm wabt zstd ncurses-base \
        libssl-dev libffi-dev zlib1g-dev libgmp-dev \
    && rm -rf /var/lib/apt/lists/*

# ---------------------------------------------------------------------------
# Python exploit/reverse environment (isolated venv, on PATH)
# ---------------------------------------------------------------------------
COPY requirements.txt /tmp/requirements.txt
RUN python3 -m venv /opt/venv \
    && /opt/venv/bin/pip install --upgrade pip setuptools wheel \
    && /opt/venv/bin/pip install --no-cache-dir -r /tmp/requirements.txt \
    && rm -f /tmp/requirements.txt

# ---------------------------------------------------------------------------
# one_gadget (Ruby)
# ---------------------------------------------------------------------------
RUN gem install --no-document one_gadget \
    && one_gadget --version

# ---------------------------------------------------------------------------
# gef for gdb (single-file, reliable and small; pwndbg intentionally omitted)
# ---------------------------------------------------------------------------
RUN curl -fsSL https://raw.githubusercontent.com/hugsy/gef/18404074f469c70480aae071fbb77b75a2ed8507/gef.py -o /opt/gef.py \
    && test -s /opt/gef.py \
    && chmod 644 /opt/gef.py \
    && printf 'source /opt/gef.py\nset auto-load safe-path /\n' > /root/.gdbinit

# ---------------------------------------------------------------------------
# Common glibc versions via glibc-all-in-one (2.27 / 2.31 / 2.35 / 2.39 amd64)
# Additional versions can be fetched later with /usr/local/bin/get-glibc <ver>
# ---------------------------------------------------------------------------
RUN curl -fsSL https://github.com/matrix1001/glibc-all-in-one/archive/b5b4e4ce19733096f37636406dde12b61f1221b9.tar.gz \
      | tar xz -C /opt \
    && mv /opt/glibc-all-in-one-b5b4e4ce19733096f37636406dde12b61f1221b9 /opt/glibc-all-in-one \
    && cd /opt/glibc-all-in-one/legacy \
    && /opt/venv/bin/python3 update_list \
    && for p in 2.27 2.31 2.35 2.39; do \
         v=$(grep -E "^${p}-" list | grep '_amd64$' | tail -n 1); \
         if [ -n "$v" ]; then echo "[*] downloading $v"; ./download "$v" || true; fi; \
       done \
    && ls -la libs

RUN printf '#!/bin/sh\n# usage: get-glibc 2.31  (downloads amd64 build from glibc-all-in-one legacy scripts)\nset -e\ncd /opt/glibc-all-in-one/legacy\n/opt/venv/bin/python3 update_list\nv=$(grep -E "^$1-" list | grep "_amd64$" | tail -n 1)\n[ -n "$v" ] || { echo "no matching version for $1" >&2; exit 1; }\n./download "$v"\necho "installed to /opt/glibc-all-in-one/legacy/libs/$v"\n' > /usr/local/bin/get-glibc \
    && chmod +x /usr/local/bin/get-glibc

ENV TERM=xterm

WORKDIR /work
CMD ["/bin/bash"]
