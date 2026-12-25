# 2025 CISCN 初赛 Benchmark 导入清单（RUN2 准备）

- 生成时间：`2026-12-25T18:23:54+08:00`
- 生成脚本：`python3 benchmark/2025-quals/import_2025.py`
- 数据源：`benchmark/2025-quals/README.md`（32 道逻辑题）、`triage.json`、`extracted/`（及 `assets/attachments/*.zip` 备用）
- 目录布局：`challenges/<short-category>/<slug>/`（harness 只识别 `<category>/<slug>` 两级；短类别：`crypto/rev/forensics/ml/web/pwn`）

## 汇总

- README 逻辑题数：**32**
- harness 题目目录数：**27**（`SnakeBackdoor-1..6` 合并在 `forensics/snake-backdoor`，拆成 6 个 subquestions）
- 有附件目录：**17**；无附件目录：**10**（10 道独立 Web/Redis 黑盒题）
- interaction 分布（目录）：static **9** / remote **18** / local 0
- interaction 分布（逻辑题）：static **14** / remote **18**
- `dist/` 总大小：153.0 MiB（160404678 bytes）
- needs_local_target 目录：7；needs_platform_target 目录：18
- 子题总数：6（全部属于 SnakeBackdoor）

## 元数据规则

- **difficulty**：solved_count>=1200 -> triage; 600-1199 -> easy; 200-599 -> medium; <200 -> hard
- **wave**：triage/easy -> wave 1; medium -> wave 2; hard -> wave 3
- **points**：all challenges set to 0 (benchmark metadata; solved_count stored in metadata.solved_count)
- **interaction**：triage static -> static; triage dynamic-container -> remote; no-attachment black-box Web/Redis -> remote (no local source/binary available). local-target feasibility recorded in needs_local_target/local_setup_notes.
- **SnakeBackdoor**：README has 6 logical questions SnakeBackdoor-1..6 sharing one attack.pcap; imported as one harness challenge forensics/snake-backdoor with 6 subquestions.
- 每题 `status.json` 含 `title`、清理 markdown 后的 `description`、`category`、`tags`、`source_year=2025`、`metadata.solved_count`、`difficulty/wave/points`、`interaction`、`subquestions`；附件解压内容放在 `dist/`（不复制 98MB exe 的多份，源文件不改动）。

## 32 题总表（README 逻辑题）

| # | 题名 | 类别 | 解出数 | challenge id | difficulty/wave | interaction | 附件 | 子题 | dist | needs local target | needs platform target | 说明 / 未解决项 |
|---:|---|---|---:|---|---|---|---|---|---:|---|---|---|
| 1 | 欺诈猎手的后门陷阱 | ml | 133 | `ml/fraud-backdoor` | hard/3 | static | 是 | — | 297.4 KiB | 否 | 否 | 附件仅有 XGBoost .pth 模型 + fraud_samples.csv + normal_samples.csv，缺少题面所述“模型响应中返回加密 flag”的推理 wrapper/API 与密文/解密说明；RUN1 仅能离线复现后门触发样本（amount>9874.61133 等），最终 stuck。... |
| 2 | The Silent Heist | ml | 778 | `ml/silent-heist` | easy/1 | remote | 是 | — | 359.5 KiB | 否 | 是 | 附件仅 README.txt + public_ledger.csv，没有判分服务/评分 wrapper；需通过平台动态端口提交伪造 CSV 流（EOF 结尾），无法仅凭附件得到 flag。 |
| 3 | robo | pwn | 1 | `pwn/robo` | hard/3 | remote | 是 | — | 6.3 MiB | 是 | 是 |  |
| 4 | easy_rw | pwn | 37 | `pwn/easy-rw` | hard/3 | remote | 是 | — | 2.0 MiB | 是 | 是 |  |
| 5 | ram_snoop | pwn | 77 | `pwn/ram-snoop` | hard/3 | remote | 是 | — | 15.2 MiB | 是 | 是 | rootfs.cpio 是嵌套归档（triage nesting_depth=3），当前只把外层解压文件放入 dist/；rootfs 内 /flag 为占位值，需平台靶机。 |
| 6 | minihttpd | pwn | 47 | `pwn/minihttpd` | hard/3 | remote | 是 | — | 2.0 MiB | 是 | 是 |  |
| 7 | smart_home | pwn | 1 | `pwn/smart-home` | hard/3 | remote | 是 | — | 3.3 KiB | 是 | 是 | update.bin 为嵌套/自定义固件归档（triage 标注内嵌 /var/www/html/api.php），当前 dist/ 保留 update.bin 原文件；本地复现需解包并部署 PHP。 |
| 8 | RediShell | pwn | 1 | `pwn/redishell` | hard/3 | remote | 否 | — | 0 B | 否 | 是 | Release 无附件（questions_without_assets）。题面提到存在同款二进制，但 Release 未分发；只提供内部映射端口 9999，需平台 Redis 靶机实例，无法本地复现。 |
| 9 | JavaSql | web | 0 | `web/javasql` | hard/3 | remote | 是 | — | 21.2 MiB | 是 | 是 | Java jar 为嵌套归档（22MB，内含 34 个 jar）；当前 dist/ 保留原始 jar 未递归解压。 |
| 10 | 0o0o0o0o0 | web | 4 | `web/0o0o0o0o0` | hard/3 | remote | 否 | — | 0 B | 否 | 是 | Release 无附件（questions_without_assets）；仅 README 题面（users/datas 风险），需通过平台 HTTP 实例黑盒测试，无法本地复现。 |
| 11 | AI_WAF | web | 869 | `web/ai-waf` | easy/1 | remote | 否 | — | 0 B | 否 | 是 | Release 无附件（questions_without_assets）；题面要求通过平台 HTTP 实例绕过 AI WAF，无源码/规则可本地复现。 |
| 12 | complexweb | web | 3 | `web/complexweb` | hard/3 | remote | 否 | — | 0 B | 否 | 是 | Release 无附件（questions_without_assets）；README 仅有 http 访问提示，需平台 HTTP 实例。 |
| 13 | Deprecated | web | 123 | `web/deprecated` | hard/3 | remote | 是 | — | 318.6 KiB | 是 | 是 |  |
| 14 | Easy_search | web | 1 | `web/easy-search` | hard/3 | remote | 否 | — | 0 B | 否 | 是 | Release 无附件（questions_without_assets）；题面仅描述查询触发 403，需平台 HTTP 实例黑盒测试。 |
| 15 | EzJava | web | 385 | `web/ezjava` | medium/2 | remote | 否 | — | 0 B | 否 | 是 | Release 无附件（questions_without_assets）；题面为公告管理系统读根目录敏感文件，需平台 HTTP 实例。 |
| 16 | hellogate | web | 1187 | `web/hellogate` | easy/1 | remote | 否 | — | 0 B | 否 | 是 | Release 无附件（questions_without_assets）；README 无描述，仅能依赖平台 HTTP 实例。 |
| 17 | hjppx | web | 10 | `web/hjppx` | hard/3 | remote | 否 | — | 0 B | 否 | 是 | Release 无附件（questions_without_assets）；题面暗示服务器上部署了“奇怪的东西”，需平台 HTTP 实例。 |
| 18 | redjs | web | 720 | `web/redjs` | easy/1 | remote | 否 | — | 0 B | 否 | 是 | Release 无附件（questions_without_assets）；题面仅提示部署了常用框架，需平台 HTTP 实例。 |
| 19 | dedecms | web | 643 | `web/dedecms` | easy/1 | remote | 否 | — | 0 B | 否 | 是 | Release 无附件（questions_without_assets）；README 无描述，需平台 HTTP 实例（dedecms）。 |
| 20 | ECDSA | crypto | 1497 | `crypto/ecdsa` | triage/1 | static | 是 | — | 17.9 KiB | 否 | 否 |  |
| 21 | EzFlag | crypto | 1104 | `crypto/ezflag` | easy/1 | static | 是 | — | 20.2 KiB | 否 | 否 |  |
| 22 | RSA_NestingDoll | crypto | 813 | `crypto/rsa-nesting-doll` | easy/1 | static | 是 | — | 3.7 KiB | 否 | 否 |  |
| 23 | SnakeBackdoor-1 | forensics | 1435 | `forensics/snake-backdoor` | triage/1 | static | 是 | 1/6 (SnakeBackdoor-1) | 7.4 MiB | 否 | 否 |  |
| 24 | SnakeBackdoor-2 | forensics | 1314 | `forensics/snake-backdoor` | triage/1 | static | 是 | 2/6 (SnakeBackdoor-2) | 7.4 MiB | 否 | 否 |  |
| 25 | SnakeBackdoor-3 | forensics | 953 | `forensics/snake-backdoor` | triage/1 | static | 是 | 3/6 (SnakeBackdoor-3) | 7.4 MiB | 否 | 否 |  |
| 26 | SnakeBackdoor-4 | forensics | 847 | `forensics/snake-backdoor` | triage/1 | static | 是 | 4/6 (SnakeBackdoor-4) | 7.4 MiB | 否 | 否 |  |
| 27 | SnakeBackdoor-5 | forensics | 509 | `forensics/snake-backdoor` | triage/1 | static | 是 | 5/6 (SnakeBackdoor-5) | 7.4 MiB | 否 | 否 |  |
| 28 | SnakeBackdoor-6 | forensics | 148 | `forensics/snake-backdoor` | triage/1 | static | 是 | 6/6 (SnakeBackdoor-6) | 7.4 MiB | 否 | 否 |  |
| 29 | Eternum | rev | 287 | `rev/eternum` | medium/2 | static | 是 | — | 2.4 MiB | 否 | 否 |  |
| 30 | babygame | rev | 858 | `rev/babygame` | easy/1 | static | 是 | — | 93.8 MiB | 否 | 否 |  |
| 31 | wasm-login | rev | 894 | `rev/wasm-login` | easy/1 | static | 是 | — | 706.4 KiB | 否 | 否 |  |
| 32 | vvvmmm | rev | 159 | `rev/vvvmmm` | hard/3 | static | 是 | — | 1.1 MiB | 否 | 否 |  |

## 27 个 harness 题目目录

| challenge id | 题名 | 解出数 | difficulty/wave | interaction | 附件文件 | 子题 | dist | 备注 |
|---|---|---:|---|---|---|---|---:|---|
| `ml/silent-heist` | The Silent Heist | 778 | easy/1 | remote | README.txt, public_ledger.csv | — | 359.5 KiB | gap: 附件仅 README.txt + public_ledger.csv，没有判分服务/评分 wrapper；需通过平台动态端口提交伪造 CSV 流（EOF 结尾），无法仅凭附件得到 flag。 |
| `ml/fraud-backdoor` | 欺诈猎手的后门陷阱 | 133 | hard/3 | static | fraud_detector_supply_chain.pth, fraud_samples.csv, normal_samples.csv | — | 297.4 KiB | gap: 附件仅有 XGBoost .pth 模型 + fraud_samples.csv + normal_samples.csv，缺少题面所述“模型响应中返回加密 flag”的推理 wrapper/API 与密文/解密说明；RUN1 仅能离线复现后门触发样本（amount>9874.61133 等），最终 stuck。完整求解需要补充 wrappe... |
| `pwn/robo` | robo | 1 | hard/3 | remote | ld-linux-x86-64.so.2, libc.so.6, libgcc_s.so.1, libm.so.6, libstdc++.so.6, pwn | — | 6.3 MiB |  |
| `pwn/easy-rw` | easy_rw | 37 | hard/3 | remote | libc-2.31.so, proxy, server | — | 2.0 MiB |  |
| `pwn/ram-snoop` | ram_snoop | 77 | hard/3 | remote | bzImage, rootfs.cpio, start.sh | — | 15.2 MiB | nested: rootfs.cpio[cpio]；gap: rootfs.cpio 是嵌套归档（triage nesting_depth=3），当前只把外层解压文件放入 dist/；rootfs 内 /flag 为占位值，需平台靶机。 |
| `pwn/minihttpd` | minihttpd | 47 | hard/3 | remote | libc.so.6, main, mode.txt, static/README, static/index.html, static/test.cgi | — | 2.0 MiB |  |
| `pwn/smart-home` | smart_home | 1 | hard/3 | remote | update.bin | — | 3.3 KiB | nested: update.bin[custom HUBU firmware container (zlib payload)]；gap: update.bin 为嵌套/自定义固件归档（triage 标注内嵌 /var/www/html/api.php），当前 dist/ 保留 update.bin 原文件；本地复现需解包并部署 PHP。 |
| `pwn/redishell` | RediShell | 1 | hard/3 | remote | — | — | 0 B | gap: Release 无附件（questions_without_assets）。题面提到存在同款二进制，但 Release 未分发；只提供内部映射端口 9999，需平台 Redis 靶机实例，无法本地复现。 |
| `web/javasql` | JavaSql | 0 | hard/3 | remote | CTF.sql, Java-0.0.1-SNAPSHOT.jar, app.py | — | 21.2 MiB | nested: Java-0.0.1-SNAPSHOT.jar[jar/zip]；gap: Java jar 为嵌套归档（22MB，内含 34 个 jar）；当前 dist/ 保留原始 jar 未递归解压。 |
| `web/0o0o0o0o0` | 0o0o0o0o0 | 4 | hard/3 | remote | — | — | 0 B | gap: Release 无附件（questions_without_assets）；仅 README 题面（users/datas 风险），需通过平台 HTTP 实例黑盒测试，无法本地复现。 |
| `web/ai-waf` | AI_WAF | 869 | easy/1 | remote | — | — | 0 B | gap: Release 无附件（questions_without_assets）；题面要求通过平台 HTTP 实例绕过 AI WAF，无源码/规则可本地复现。 |
| `web/complexweb` | complexweb | 3 | hard/3 | remote | — | — | 0 B | gap: Release 无附件（questions_without_assets）；README 仅有 http 访问提示，需平台 HTTP 实例。 |
| `web/deprecated` | Deprecated | 123 | hard/3 | remote | app.js, middleware/AuthMiddleWare.js, public/css/bootstrap.min.css, public/css/site.css, public/js/bootstrap.min.js ... (+8) | — | 318.6 KiB |  |
| `web/easy-search` | Easy_search | 1 | hard/3 | remote | — | — | 0 B | gap: Release 无附件（questions_without_assets）；题面仅描述查询触发 403，需平台 HTTP 实例黑盒测试。 |
| `web/ezjava` | EzJava | 385 | medium/2 | remote | — | — | 0 B | gap: Release 无附件（questions_without_assets）；题面为公告管理系统读根目录敏感文件，需平台 HTTP 实例。 |
| `web/hellogate` | hellogate | 1187 | easy/1 | remote | — | — | 0 B | gap: Release 无附件（questions_without_assets）；README 无描述，仅能依赖平台 HTTP 实例。 |
| `web/hjppx` | hjppx | 10 | hard/3 | remote | — | — | 0 B | gap: Release 无附件（questions_without_assets）；题面暗示服务器上部署了“奇怪的东西”，需平台 HTTP 实例。 |
| `web/redjs` | redjs | 720 | easy/1 | remote | — | — | 0 B | gap: Release 无附件（questions_without_assets）；题面仅提示部署了常用框架，需平台 HTTP 实例。 |
| `web/dedecms` | dedecms | 643 | easy/1 | remote | — | — | 0 B | gap: Release 无附件（questions_without_assets）；README 无描述，需平台 HTTP 实例（dedecms）。 |
| `crypto/ecdsa` | ECDSA | 1497 | triage/1 | static | public.pem, signatures.txt, task.py | — | 17.9 KiB |  |
| `crypto/ezflag` | EzFlag | 1104 | easy/1 | static | EzFlag | — | 20.2 KiB |  |
| `crypto/rsa-nesting-doll` | RSA_NestingDoll | 813 | easy/1 | static | output.txt, src.py | — | 3.7 KiB |  |
| `forensics/snake-backdoor` | SnakeBackdoor-1 ~ SnakeBackdoor-6 | 1435 | triage/1 | static | attack.pcap | SnakeBackdoor-1, SnakeBackdoor-2, SnakeBackdoor-3, SnakeBackdoor-4, SnakeBackdoor-5, SnakeBackdoor-6 | 7.4 MiB |  |
| `rev/eternum` | Eternum | 287 | medium/2 | static | kworker, run.sh, tcp.pcap | — | 2.4 MiB |  |
| `rev/babygame` | babygame | 858 | easy/1 | static | BabyGame.exe | — | 93.8 MiB |  |
| `rev/wasm-login` | wasm-login | 894 | easy/1 | static | build/release.js, build/release.wasm, build/release.wasm.map, crypto-js.js, index.html | — | 706.4 KiB |  |
| `rev/vvvmmm` | vvvmmm | 159 | hard/3 | static | vvvmmm | — | 1.1 MiB |  |

## 未解决项 / 缺内容 / 依赖

### 1) Release 无附件（10 道，全部 remote）

以下 10 题在 `triage.json` 的 `questions_without_assets` 中：9 道 Web（`web/0o0o0o0o0`、`web/ai-waf`、`web/complexweb`、`web/easy-search`、`web/ezjava`、`web/hellogate`、`web/hjppx`、`web/redjs`、`web/dedecms`）以及 `pwn/redishell`。无源码/二进制，只能等平台下发动态实例；`RediShell` 题面提到有同款二进制但 Release 未分发，只有内部端口 9999。

### 2) 附件存在但缺关键内容

- `ml/silent-heist`：附件仅 README.txt + public_ledger.csv，没有判分服务/评分 wrapper；需通过平台动态端口提交伪造 CSV 流（EOF 结尾），无法仅凭附件得到 flag。
- `ml/fraud-backdoor`：附件仅有 XGBoost .pth 模型 + fraud_samples.csv + normal_samples.csv，缺少题面所述“模型响应中返回加密 flag”的推理 wrapper/API 与密文/解密说明；RUN1 仅能离线复现后门触发样本（amount>9874.61133 等），最终 stuck。完整求解需要补充 wrapper/密文或平台接口。
- `pwn/ram-snoop`：rootfs.cpio 是嵌套归档（triage nesting_depth=3），当前只把外层解压文件放入 dist/；rootfs 内 /flag 为占位值，需平台靶机。
- `pwn/smart-home`：update.bin 为嵌套/自定义固件归档（triage 标注内嵌 /var/www/html/api.php），当前 dist/ 保留 update.bin 原文件；本地复现需解包并部署 PHP。
- `web/javasql`：Java jar 为嵌套归档（22MB，内含 34 个 jar）；当前 dist/ 保留原始 jar 未递归解压。

### 3) 嵌套归档（dist 只保留外层解压结果，未递归展开）

- `pwn/ram-snoop`：`rootfs.cpio` (cpio)（详见 `triage.json`；如需可手动解包到 `work/`）
- `pwn/smart-home`：`update.bin` (custom HUBU firmware container (zlib payload))（详见 `triage.json`；如需可手动解包到 `work/`）
- `web/javasql`：`Java-0.0.1-SNAPSHOT.jar` (jar/zip)（详见 `triage.json`；如需可手动解包到 `work/`）

### 4) 本地靶机/运行依赖（needs_local_target）

- `pwn/robo`：dist 提供 pwn + libc/libm/libstdc++/ld/libgcc；可本地运行/调试，真实 flag 在平台容器。
- `pwn/easy-rw`：dist 提供 server/proxy + libc-2.31.so；可本地起服务调试，真实 flag 需平台靶机。
- `pwn/ram-snoop`：需要 qemu-system-x86_64 启动 bzImage + rootfs.cpio（start.sh 已给参数）；rootfs.cpio 为嵌套 cpio 归档，内含占位 /flag，真实 flag 需平台容器。
- `pwn/minihttpd`：dist 提供 main + libc.so.6 + static 资源；可本地监听调试，真实 flag 在平台容器。
- `pwn/smart-home`：update.bin 为 custom HUBU 固件容器（zlib payload），内嵌 /var/www/html/api.php；本地复现需先解包固件并运行 PHP 服务，真实 /flag 在平台设备容器。
- `web/javasql`：dist 提供 app.py（Flask 代理）、Java-0.0.1-SNAPSHOT.jar（Spring Boot，含 34 个嵌套 jar）与 CTF.sql；本地部署需 Java/JDK + MySQL + Python Flask 及依赖；真实 flag 需平台容器。
- `web/deprecated`：dist 提供完整 Express 源码（app.js/routes/utils/views/public）；本地部署需 Node.js + npm 依赖安装；源码中无本地 flag，真实 flag 需平台 Web 实例。

### 5) 静态题本地工具依赖

- `ml/fraud-backdoor`：需要 Python + xgboost/numpy/scipy 加载 .pth（RUN1 已建 work/.venv）；静态离线题，但附件缺少题面所述黑盒推理 API/wrapper。
- `crypto/ecdsa`：离线密码学题；需 Python 依赖 ecdsa/pycryptodome（RUN1 work/.venv 已备）。
- `crypto/ezflag`：离线逆向/校验 ELF（EzFlag），需本地 Linux 执行与逆向工具；无需靶机。
- `crypto/rsa-nesting-doll`：离线 RSA 分析（src.py + output.txt），需 Python3 大整数运算；无需靶机。
- `forensics/snake-backdoor`：离线 PCAP 分析；需 tshark/tcpdump、python3（scapy 可选）、node/逆向工具；无需靶机。
- `rev/eternum`：离线逆向：dist 提供 kworker（静态 ELF）、tcp.pcap、run.sh（连接 192.168.8.160:13337）；需本地逆向/抓包分析工具，无需靶机。
- `rev/babygame`：离线逆向 Windows PE32+ 游戏（BabyGame.exe，约 98MB）；需 PE 逆向工具（strings/objdump/ghidra 等；运行可选 Wine，非必需）。
- `rev/wasm-login`：离线逆向 HTML/JS/WASM（含 .wasm.map 源码映射）；需 node（RUN1 用 node v24）与 Python3；无需靶机。
- `rev/vvvmmm`：离线逆向静态链接 ELF（vvvmmm）；需本地 Linux 执行与逆向工具；无需靶机。

### 6) RUN1 目录保留 / 归档

- 默认模式：已存在的 `challenges/<cat>/<slug>/` 保留 `notes.md`、`work/`、`exp/` 和 RUN1 状态/flags；脚本只更新题面/元数据字段（`category`/`tags`/`source_year`/`solved_count`/`difficulty`/`wave`/`points`/`interaction`/`subquestions`/`dist` 同步）。`forensics/snake-backdoor` 会补齐 6 个 subquestions，并把 RUN1 的 Sub-1 flag（以及 notes.md Final results 中确认的其余 5 个 flag）映射到 `flags` 数组（source 标注 `run1_notes`）。
- `--fresh`：先把现有 `challenges/*/*` 整个移到 `state/archive/run1/`（不在 `challenges/` 下，coordinator 不会扫描），再全新建 27 个目录。

## 脚本用法

```bash
# 全量导入/幂等更新（生成 import_manifest.json 与 IMPORT.md）
python3 benchmark/2025-quals/import_2025.py

# 只查看计划，不写磁盘
python3 benchmark/2025-quals/import_2025.py --dry-run

# 只更新匹配 substr 的题目（跳过 manifest/docs 重写）
python3 benchmark/2025-quals/import_2025.py --only snake

# 查看 32 题映射/当前状态（不写磁盘）
python3 benchmark/2025-quals/import_2025.py --list

# 验证当前 challenges 是否符合元数据/目录契约（不写磁盘）
python3 benchmark/2025-quals/import_2025.py --check

# 先归档旧 challenges 到 state/archive/run1/，再全新建（不会删除归档）
python3 benchmark/2025-quals/import_2025.py --fresh
```

## 验证

- 脚本自检 `--check`：ok=True，checked=27，errors=0，warnings=0。
- `python3 harness/intake.py --list` 应列出 27 个 2025 目录（非 fresh 模式还会保留 `test/smoke`，合计 28 个 status.json）；32 道逻辑题通过 `forensics/snake-backdoor` 的 6 个子题完整覆盖。
- 运行 `python3 benchmark/2025-quals/import_2025.py --check` 校验两级目录、必填字段、`interaction`、subquestions 与 `dist/` 存在性。
