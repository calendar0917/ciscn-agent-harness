# CISCN CTF Agent 工具镜像

本目录提供 2025 初赛 6 个类别（AI安全、PWN、Web、Crypto、流量分析/Forensics、Reverse）所需的 Docker 工具镜像。
统一 tag 前缀为 `ciscn/`，所有镜像基于 `ubuntu:24.04`（amd64），Python 依赖安装在 `/opt/venv` 并加入 `PATH`。

三个必选核心镜像（`pwn-rev`、`web`、`crypto-ml-forensics`）还预装了 **Node.js 22**（`/opt/node`）和
**pi coding agent 1.10.0**（`/opt/pi/bin/pi`），供 `harness` 的 Docker sandbox 直接运行 worker；同时带
`/usr/local/bin/ciscn-sandbox-entrypoint`：设置 `CISCN_SANDBOX_UID/GID` 时会从 root 降到宿主 uid:gid
（保证 bind mount 文件属主一致），并在 `/tmp/.ciscn-bin` 提供 `apt-get`/`pip`/`npm` 的 sudo shim。
未设置这些环境变量时 entrypoint 只是透明 `exec "$@"`，原有 `docker run ... bash -lc` 用法不变。

目录结构：

```
docker/
├── build.sh                     # 一键构建（支持代理/目标选择/可选镜像）
├── verify.sh                    # 冒烟验证脚本（docker run --rm ... 逐项检查）
├── README.md
├── pwn-rev/
│   ├── Dockerfile
│   └── requirements.txt
├── web/
│   ├── Dockerfile
│   └── requirements.txt
├── crypto-ml-forensics/
│   ├── Dockerfile
│   └── requirements.txt
├── ghidra/Dockerfile            # 可选：Ghidra 无头反编译
└── ml-torch/Dockerfile          # 可选：CPU-only PyTorch
```

## 镜像清单（均已实际构建并验证）

| 镜像 tag | 用途 | 关键工具 | 大小 (docker images) | 状态 |
|---|---|---|---|---|
| `ciscn/pwn-rev:latest` | PWN + Reverse | python3 + pwntools/z3/capstone/ropper/ROPgadget/keystone/unicorn/r2pipe、gdb 15 + gef、radare2、binutils/objdump、checksec、patchelf、one_gadget 1.10、qemu-user 多架构、glibc 2.27/2.31/2.35/2.39（含 debug）、Node.js 22 + pi 1.10 + wabt（wasm）、ruby、gcc/g++/make | ~3.3 GB | 必选，已验证 |
| `ciscn/web:latest` | Web | requests/httpx/aiohttp/bs4/lxml/pyjwt/websocket-client/pyyaml、curl、jq、sqlmap、ffuf、gobuster、nikto、whatweb、nmap、dirb + 常用 wordlist、JRE 21（headless）、Node.js 22 + pi 1.10 + npm、php-cli + php-curl、redis-cli、dnsutils、netcat | ~2.3 GB | 必选，已验证 |
| `ciscn/crypto-ml-forensics:latest` | Crypto + AI/ML + 流量/取证 | pycryptodome、cryptography、sympy、z3、gmpy2、numpy/pandas/scipy、scikit-learn、xgboost-cpu、jieba、matplotlib、Pillow、opencv-headless、scapy、dnspython、pefile、python-magic、volatility3、tshark 4.2、tcpdump、binwalk、foremost、sleuthkit、yara、7z/unzip、file/xxd/strings、Node.js 22 + pi 1.10 | ~4.3 GB | 必选，已验证 |
| `ciscn/ghidra:latest` | Reverse（Ghidra 无头） | OpenJDK 21 + Ghidra 11.2.1 PUBLIC (`analyzeHeadless`) | 1.95 GB | 可选，已构建验证 |
| `ciscn/ml-torch:latest` | AI安全（PyTorch CPU） | 基于 `ciscn/crypto-ml-forensics:latest` + torch 2.16.0+cpu、torchvision 0.29.2+cpu | 3.64 GB | 可选，已构建验证 |

> 说明：`crypto-ml-forensics` 用 `xgboost-cpu` 而非 `xgboost`，避免拉入 200MB+ 的 `nvidia-nccl`。
> `torch` 单独拆成 `ml-torch` tag，避免所有类别都背 1.2GB 的 PyTorch。

## 构建

### 快速开始

```bash
cd /home/calendar/code/ciscn

# 默认构建 3 个必选镜像
./docker/build.sh

# 只构建指定镜像
./docker/build.sh pwn-rev
./docker/build.sh web crypto-ml-forensics

# 构建全部（含可选 ghidra、ml-torch）
./docker/build.sh --all

# 只构建可选镜像
./docker/build.sh --optional

# 显式指定/关闭代理
./docker/build.sh --proxy http://127.0.0.1:7897 web
./docker/build.sh --no-proxy pwn-rev
```

### 代理处理

- `build.sh` 默认读取环境变量 `http_proxy/https_proxy/HTTP_PROXY/HTTPS_PROXY`，都为空时回退到 `http://127.0.0.1:7897`。
- 通过 `--build-arg` 把代理注入构建阶段（**不会**写入最终镜像的 ENV）。
- 若代理主机是 `127.0.0.1/localhost/::1`，脚本会自动加 `--network host`，否则容器内 `127.0.0.1` 无法访问宿主机代理。
- 本机 Docker daemon 已有代理配置，但 docker build 容器内访问 `127.0.0.1` 会 Connection refused，所以脚本显式使用 `--network host` 的方式已在本机验证可用。
- apt 源在 Dockerfile 内切换为 `http://mirrors.ustc.edu.cn/ubuntu/` 并设置 `Acquire::Retries=5`（实测比 archive.ubuntu.com 快约 10 倍，且避免 502/超时）。

### 构建耗时参考（本机实测，16 核，代理环境）

| 镜像 | 冷构建耗时 |
|---|---|
| `pwn-rev` | ~4.5 分钟（首次 apt 下载较慢；改用 USTC 后约 2–3 分钟） |
| `web` | ~4 分钟（首次）；改 USTC 后约 2–3 分钟 |
| `crypto-ml-forensics` | ~3 分钟 |
| `ghidra`（可选） | ~1.3 分钟（下载 425MB zip） |
| `ml-torch`（可选） | ~2–3 分钟（下载 CPU torch wheel） |

重复执行 `build.sh` 会命中 Docker layer cache，修改单个 Dockerfile 时只重建受影响层。

### 复现性说明

- 基础镜像固定为 `ubuntu:24.04`；Ghidra 固定为 `11.2.1`（`20241105` build）。
- `glibc-all-in-one` 固定到 commit `b5b4e4ce19733096f37636406dde12b61f1221b9`（上游 master 已重写为 v2，改用该 commit 下的 `legacy/` 脚本），GEF 固定到 tag `2026.01` 对应 commit `18404074f469c70480aae071fbb77b75a2ed8507`。
- Python 包的 `requirements.txt` 只列包名（构建时取最新兼容版本，本次构建的实际版本见测试输出）。如需严格锁定，可在构建后保存快照：
  ```bash
  docker run --rm ciscn/pwn-rev:latest /opt/venv/bin/pip freeze > docker/pwn-rev/requirements.lock
  ```
  然后把 Dockerfile 中的 `requirements.txt` 换成 lock 文件即可。
- 若 `build.sh` 构建失败，检查宿主机代理是否存活（`curl -x http://127.0.0.1:7897 -I https://pypi.org`）后直接重跑即可，Docker cache 会复用已完成层。

## 验证

```bash
# 验证 3 个必选镜像
./docker/verify.sh

# 验证全部（含可选）
./docker/verify.sh pwn-rev web crypto-ml-forensics ghidra ml-torch
```

本次构建验证结果：**57 项检查全部通过**。部分关键项：

- `pwn-rev`：`python3 3.12.3`、pwntools（import + `checksec file /bin/ls`）、z3 5.5.0、capstone 6.0.0、ropper 1.13.13、ROPgadget、gdb 15.1 + gef 加载成功、radare2 5.5.0、objdump 2.42、patchelf 0.18.0、one_gadget 1.10.0、qemu-aarch64/qemu-riscv64 8.2.2、node v18.19.1、wabt 1.0.34、glibc 2.27/2.31/2.35/2.39 均可用（2.35/2.39 用 `ld-linux` 实际跑 hello 验证通过）。
- `web`：Python 依赖 import 通过、curl 8.5.0、jq 1.7、sqlmap 1.8.4、ffuf 2.1.0、gobuster 3.6、nikto、whatweb 0.5.5、nmap 7.94、java 21、node 18、php 8.3（含 curl 扩展）、redis-cli 7.0.15、wordlists（`common.txt`、`raft-small-words.txt`）。
- `crypto-ml-forensics`：pycryptodome/cryptography/sympy 1.14/z3 5.5/numpy 2.5.5/pandas 3.1.2/scipy 1.18.1/sklearn 1.10.0/xgboost-cpu 3.5.0/jieba/opencv/matplotlib/scapy 2.8.0、tshark 4.2.2、tcpdump 4.99.4、binwalk 2.3.3、foremost 1.5.7、sleuthkit 4.12.1、yara 4.5.0、7z 23.01、unzip、volatility3 2.28.2（`vol --help`）。
- `ghidra`：java 21 + `/opt/ghidra/support/analyzeHeadless` 可执行。
- `ml-torch`：`torch 2.16.0+cpu`（`cuda.is_available()==False`）、`torchvision 0.29.2+cpu`，并保留基础镜像全部包。

也可以逐项手工检查，例如：

```bash
docker run --rm ciscn/pwn-rev:latest gdb --version
docker run --rm ciscn/pwn-rev:latest python3 -c 'import pwn, z3, capstone; print("ok")'
docker run --rm ciscn/web:latest sqlmap --version
docker run --rm ciscn/crypto-ml-forensics:latest tshark --version
docker run --rm ciscn/ghidra:latest test -x /opt/ghidra/support/analyzeHeadless
docker run --rm ciscn/ml-torch:latest python3 -c 'import torch; print(torch.__version__)'
```

> 注意：不是所有工具都支持 `--version`。例如 Ubuntu 的 `checksec` 是 pwntools 的 wrapper，用 `checksec file <bin>` 验证；`nikto` 用 `-Version`；`ffuf` 用 `-V`；`gobuster` 用 `version` 子命令。`verify.sh` 已按各工具实际参数处理。

## 给 Agent / Worker 运行容器

所有镜像默认 `WORKDIR /work`，以 root 运行，适合把题目目录 bind mount 到 `/work`：

```bash
# PWN / Reverse（gdb 调试需要 ptrace 权限）
docker run --rm -it --network host \
  --cap-add SYS_PTRACE \
  -v "/path/to/challenge:/work" -w /work \
  ciscn/pwn-rev:latest bash

# Web（需要访问动态靶机；--network host 可直接访问宿主机端口，
# 也可以改成 --network <ctf-net> 与题目容器同网络）
docker run --rm -it --network host \
  -v "/path/to/challenge:/work" -w /work \
  ciscn/web:latest bash
# 非交互执行 agent 生成的脚本：
docker run --rm --network host \
  -v "/path/to/challenge:/work" -w /work \
  ciscn/web:latest python3 /work/exp.py

# Crypto / ML / 流量/取证
# 现场抓包需要 NET_RAW/NET_ADMIN；只分析 pcap 文件则不需要
docker run --rm -it --network host \
  --cap-add NET_RAW --cap-add NET_ADMIN \
  -v "/path/to/challenge:/work" -w /work \
  ciscn/crypto-ml-forensics:latest bash

# Ghidra 无头分析
docker run --rm \
  -v "/path/to/challenge:/work" -w /work \
  ciscn/ghidra:latest \
  /opt/ghidra/support/analyzeHeadless /work/ghidra_proj proj \
    -import /work/chall -postScript /work/script.py

# PyTorch CPU 训练/推理
docker run --rm \
  -v "/path/to/challenge:/work" -w /work \
  ciscn/ml-torch:latest python3 /work/train.py
```

使用提示：

- **代理**：最终镜像没有烘焙 `http_proxy` 环境变量；容器运行时若需要联网（如下载 libc/wordlist/依赖），自行加 `-e http_proxy=http://127.0.0.1:7897 -e https_proxy=http://127.0.0.1:7897` 并配合 `--network host`。
- **文件权限**：容器内默认 root；harness sandbox 通过 entrypoint + `-e CISCN_SANDBOX_UID=$(id -u) -e CISCN_SANDBOX_GID=$(id -g) -e HOME=/tmp` 降到宿主 uid:gid，写回文件属主与宿主一致。直接手工运行且非 root（例如 `-u $(id -u):$(id -g)`）时，gdb 的 `/root/.gdbinit` 不会自动加载，可显式 `gdb -ex 'source /opt/gef.py'`。
- **PWN glibc**：预置在 `/opt/glibc-all-in-one/legacy/libs/<version>/`，包含 `ld-*.so`、`libc.so.6` 和 `.debug` 符号。
  可配合 `patchelf --set-interpreter ... --set-rpath ...` 或 `ld-linux --library-path` 使用；额外版本可用 `/usr/local/bin/get-glibc 2.31`（从 tuna 镜像下载）。
- **qemu-user**：提供 `qemu-aarch64/qemu-arm/qemu-mips/qemu-riscv64/qemu-ppc64` 等二进制，但不含各架构 cross-libc sysroot；请使用静态链接样本，或自行把 rootfs 通过 `-L /path/to/sysroot` 传入。
- **wasm 逆向**：`node` + `wabt`（`wasm2wat` / `wat2wasm`）；未装 wasm-decompile 等额外反编译工具，可按需补充。
- **Ghidra**：单独镜像，`analyzeHeadless` 已加入 `PATH`；不会拖慢/增大 `pwn-rev`。
- **Docker 资源限制**：16 核/27GB 内存下并行构建 3 个镜像无压力；比赛时每个 solver 容器建议按题给 1–2 CPU、2–4GB 内存。

## 缺失 / 未安装工具及原因

| 工具 | 状态 | 原因 / 替代 |
|---|---|---|
| pwndbg | 未装 | 按需求「pwndbg（或 gef）」选择了 gef：单文件、镜像小、启动稳定；gdb 15 + gef 已验证。需要 pwndbg 时可在自己层里 `pip install pwndbg` 或单独加 Dockerfile。 |
| SageMath / sagemath | 未装 | apt 安装体积数 GB、构建极慢；crypto 题常用 sympy + gmpy2 + z3 + Python 大整数即可覆盖，必要时临时 `pip install` 或另建镜像。 |
| angr | 未装 | 未在需求内，依赖较大；需要符号执行时 `pip install angr` 或按要求加层。 |
| Playwright / Chromium / Selenium | 未装 | 浏览器体积 500MB+ 且常需沙箱权限；web 题用 requests/httpx/curl 为主。 |
| 完整 SecLists / dirbuster 大字典 | 未装 | 只内置 `common.txt`（dirb）和 `raft-small-words.txt`（SecLists），足够常规爆破且控制体积。 |
| metasploit / 大型漏洞框架 | 未装 | 体积过大且 CTF web 题用不到。 |
| web 镜像中的 JDK (`javac`) | 未装（只有 JRE 21） | web 运行/验证 Java 反序列化 payload 只需要 JRE；需要编译 Java 时用 `ciscn/ghidra`（含 JDK 21）或临时安装 `openjdk-21-jdk-headless`。 |
| yara-python | 未装 | 装了 `yara` CLI（扫描样本足够）；Python 里需要时 `pip install yara-python`。 |
| CUDA / GPU PyTorch | 未装 | `ml-torch` 为 CPU-only（比赛环境按 CPU 考虑，且 CUDA 镜像体积 5GB+）。 |
| tcpdump/tshark 现场抓包权限 | 需 runtime 参数 | 容器默认无 `CAP_NET_RAW/CAP_NET_ADMIN`，运行时加 `--cap-add NET_RAW --cap-add NET_ADMIN`；分析 pcap 文件不受影响。 |
| gdb 调试 ptrace | 需 runtime 参数 | 视宿主机 yama/seccomp 配置，运行时加 `--cap-add SYS_PTRACE`（必要时 `--security-opt seccomp=unconfined`）。 |
| 其他架构 glibc sysroot | 未预置 | 只预置 amd64 glibc 2.27/2.31/2.35/2.39；qemu-user 模拟需自备 rootfs。 |

## 维护备注（本次构建踩坑记录）

1. 通过宿主机本地代理（`127.0.0.1:7897`）构建时，必须用 `--network host`，否则 build 容器访问不到代理；`build.sh` 已自动处理。
2. 并行构建 3 个镜像时 `archive.ubuntu.com` 经代理出现过 502 且只有 ~450KB/s；切换 USTC 镜像后达到 5–7MB/s，构建稳定。
3. Ubuntu 24.04 的 `glibc 2.35/2.39` .deb 使用 zstd 压缩，`glibc-all-in-one` 的 `extract` 需要 `zstd` 包，否则会解压出空目录；`pwn-rev` 已安装 `zstd` 并实际验证四个版本可运行。
4. Ubuntu `checksec` 包依赖 `pwn checksec`，因此需要 `/opt/venv/bin` 在 PATH 中（镜像已设置）。
5. `glibc-all-in-one` 上游 master 已重写为 Python CLI v2，旧 shell 脚本移到 `legacy/`；Dockerfile 已固定旧 commit 并调用 `legacy/update_list` + `legacy/download`。
