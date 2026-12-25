FROM ubuntu:24.04

ARG DUMMY_FLAG=flag{local_ram_snoop_dummy}
ENV DUMMY_FLAG=${DUMMY_FLAG}
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && \
    apt-get install -y --no-install-recommends qemu-system-x86 cpio socat ca-certificates && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /challenge
COPY bzImage rootfs.cpio /challenge/

# Repack rootfs with the local dummy flag while keeping the original init,
# kernel module, and eatFlag binary untouched.
RUN mkdir -p /rootfs && \
    cd /rootfs && \
    cpio -idmu < /challenge/rootfs.cpio >/dev/null 2>&1 && \
    printf '%s' "${DUMMY_FLAG}" > /rootfs/flag && \
    find . -print0 | cpio --null -o --format=newc > /challenge/rootfs_dummy.cpio 2>/dev/null && \
    rm -rf /rootfs /challenge/rootfs.cpio && \
    chmod 644 /challenge/rootfs_dummy.cpio

COPY start_qemu.sh /challenge/start_qemu.sh
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /challenge/start_qemu.sh /entrypoint.sh

EXPOSE 9000
ENTRYPOINT ["/entrypoint.sh"]
