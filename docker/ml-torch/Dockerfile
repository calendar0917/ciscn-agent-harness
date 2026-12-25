# Optional image: CPU-only PyTorch on top of ciscn/crypto-ml-forensics:latest
# Adds ~1-1.5GB. Build after the base crypto-ml-forensics image.
FROM ciscn/crypto-ml-forensics:latest

ARG http_proxy
ARG https_proxy
ARG HTTP_PROXY
ARG HTTPS_PROXY
ARG ALL_PROXY
ARG no_proxy

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    PATH=/opt/venv/bin:$PATH

RUN /opt/venv/bin/pip install --no-cache-dir \
        --index-url https://download.pytorch.org/whl/cpu \
        --extra-index-url https://pypi.org/simple \
        torch torchvision

WORKDIR /work
CMD ["/bin/bash"]
