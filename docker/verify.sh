#!/usr/bin/env bash
# Smoke-test the CISCN tool images. Usage: ./docker/verify.sh [image-name ...]
# Defaults to the 3 core images. Pass ghidra / ml-torch to check optional images.
set -uo pipefail

IMAGES=("$@")
if [[ ${#IMAGES[@]} -eq 0 ]]; then
  IMAGES=(pwn-rev web crypto-ml-forensics)
fi

fail_total=0

run_in() {
  local image="$1"; shift
  docker run --rm "$image" bash -lc "$*"
}

check() {
  local image="$1" label="$2" cmd="$3"
  if out=$(run_in "$image" "$cmd" 2>&1); then
    printf "  [OK]   %-34s %s\n" "$label" "$(printf '%s' "$out" | tr '\n' ' ' | cut -c1-70)"
  else
    printf "  [FAIL] %-34s %s\n" "$label" "$(printf '%s' "$out" | tail -1 | cut -c1-100)"
    fail_total=$((fail_total+1))
  fi
}

verify_pwn_rev() {
  local img=ciscn/pwn-rev:latest
  echo "== $img =="
  check "$img" "python3" "python3 --version | head -1"
  check "$img" "pwntools" "python3 -c 'import pwn; print(pwn.__version__ if hasattr(pwn,\"__version__\") else \"import ok\")'"
  check "$img" "pwntools checksec" "checksec file /bin/ls | head -3"
  check "$img" "z3" "python3 -c 'import z3; print(z3.get_version_string())'"
  check "$img" "capstone" "python3 -c 'import capstone; print(capstone.__version__)'"
  check "$img" "ropper" "ropper --version 2>&1 | head -1"
  check "$img" "ROPgadget" "ROPgadget --help >/dev/null 2>&1 && echo ok"
  check "$img" "gdb" "gdb --version | head -1"
  check "$img" "gef (in gdb)" "gdb -q -batch -ex 'pi print(\"gdb-python-ok\")' 2>&1 | grep -E 'GEF|gdb-python-ok' | head -2"
  check "$img" "radare2" "radare2 -v | head -1"
  check "$img" "objdump/binutils" "objdump --version | head -1"
  check "$img" "patchelf" "patchelf --version"
  check "$img" "one_gadget" "one_gadget --version"
  check "$img" "qemu-user aarch64" "qemu-aarch64 --version | head -1"
  check "$img" "qemu-user riscv64" "qemu-riscv64 --version | head -1"
  check "$img" "node" "node --version"
  check "$img" "wabt wat2wasm" "wat2wasm --version"
  check "$img" "glibc 2.27/2.31/2.35/2.39" "ls /opt/glibc-all-in-one/legacy/libs/ | tr '\n' ' '"
  check "$img" "glibc 2.39 run" "/opt/glibc-all-in-one/legacy/libs/2.39-0ubuntu8_amd64/ld-linux-x86-64.so.2 --help >/dev/null 2>&1 && echo ok"
}

verify_web() {
  local img=ciscn/web:latest
  echo "== $img =="
  check "$img" "python3" "python3 --version | head -1"
  check "$img" "requests/httpx/bs4" "python3 -c 'import requests,httpx,bs4,lxml,jwt,websocket; print(requests.__version__, httpx.__version__)'"
  check "$img" "curl" "curl --version | head -1"
  check "$img" "jq" "jq --version"
  check "$img" "sqlmap" "sqlmap --version 2>&1 | head -1"
  check "$img" "ffuf" "ffuf -V 2>&1 | head -1"
  check "$img" "gobuster" "gobuster version 2>&1 | head -1"
  check "$img" "nikto" "nikto -Version 2>&1 | grep -m1 Nikto"
  check "$img" "whatweb" "whatweb --version | head -1"
  check "$img" "nmap" "nmap --version | head -1"
  check "$img" "java" "java -version 2>&1 | head -1"
  check "$img" "node" "node --version"
  check "$img" "php-cli (+curl)" "php -v | head -1; php -m | grep -i '^curl$'"
  check "$img" "redis-cli" "redis-cli --version"
  check "$img" "wordlists" "ls /usr/share/wordlists | tr '\n' ' '"
}

verify_crypto() {
  local img=ciscn/crypto-ml-forensics:latest
  echo "== $img =="
  check "$img" "python3" "python3 --version | head -1"
  check "$img" "pycryptodome/cryptography" "python3 -c 'from Crypto.Cipher import AES; from cryptography.hazmat.primitives.ciphers import Cipher; print(\"ok\")'"
  check "$img" "sympy" "python3 -c 'import sympy; print(sympy.__version__)'"
  check "$img" "z3" "python3 -c 'import z3; print(z3.get_version_string())'"
  check "$img" "numpy/pandas/scipy" "python3 -c 'import numpy,pandas,scipy; print(numpy.__version__,pandas.__version__,scipy.__version__)'"
  check "$img" "scikit-learn" "python3 -c 'import sklearn; print(sklearn.__version__)'"
  check "$img" "xgboost (CPU)" "python3 -c 'import xgboost; print(xgboost.__version__)'"
  check "$img" "jieba" "python3 -c 'import jieba; print(jieba.__version__)'"
  check "$img" "opencv/matplotlib" "python3 -c 'import cv2,matplotlib; print(cv2.__version__)'"
  check "$img" "scapy" "python3 -c 'import scapy; print(scapy.__version__)'"
  check "$img" "tshark" "tshark --version 2>&1 | grep -m1 TShark"
  check "$img" "tcpdump" "tcpdump --version 2>&1 | head -1"
  check "$img" "scapy/pyshark deps" "python3 -c 'import scapy,dns,pefile,magic; print(\"ok\")'"
  check "$img" "binwalk" "binwalk -h 2>&1 | grep -m1 'Binwalk v'"
  check "$img" "foremost" "foremost -V 2>&1 | head -1"
  check "$img" "sleuthkit" "fls -V 2>&1 | head -1"
  check "$img" "7z/unzip" "7z 2>&1 | grep -m1 7-Zip; unzip -v | head -1"
  check "$img" "volatility3" "vol --help 2>&1 | head -1"
}

verify_ghidra() {
  local img=ciscn/ghidra:latest
  echo "== $img =="
  check "$img" "java" "java -version 2>&1 | head -1"
  check "$img" "analyzeHeadless" "test -x /opt/ghidra/support/analyzeHeadless && echo ok"
}

verify_ml_torch() {
  local img=ciscn/ml-torch:latest
  echo "== $img =="
  check "$img" "torch (CPU)" "python3 -c 'import torch; print(torch.__version__, torch.cuda.is_available())'"
  check "$img" "torchvision" "python3 -c 'import torchvision; print(torchvision.__version__)'"
  check "$img" "base crypto imports" "python3 -c 'import numpy,sklearn,xgboost; print(\"ok\")'"
}

for i in "${IMAGES[@]}"; do
  case "$i" in
    pwn-rev) verify_pwn_rev ;;
    web) verify_web ;;
    crypto-ml-forensics) verify_crypto ;;
    ghidra) verify_ghidra ;;
    ml-torch) verify_ml_torch ;;
    *) echo "Unknown image: $i" >&2; fail_total=$((fail_total+1)) ;;
  esac
done

echo
if [[ $fail_total -eq 0 ]]; then
  echo "ALL CHECKS PASSED"
else
  echo "$fail_total CHECK(S) FAILED"
  exit 1
fi
