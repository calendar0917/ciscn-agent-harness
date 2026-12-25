# 2025 CISCN 初赛 Benchmark 导入清单（RUN2 准备）

- 生成时间：`2026-12-25T19:12:42+08:00`
- 生成脚本：`python3 benchmark/2025-quals/import_2025.py`
- 数据源：`benchmark/2025-quals/README.md`（32 道逻辑题）、`triage.json`、`extracted/`（及 `assets/attachments/*.zip` 备用）
- 目录布局：`challenges/<short-category>/<slug>/`（harness 只识别 `<category>/<slug>` 两级；短类别：`crypto/rev/forensics/ml/web/pwn`）

## 汇总

- README 逻辑题数：**32**
- harness 题目目录数：**27**（`SnakeBackdoor-1..6` 合并在 `forensics/snake-backdoor`，拆成 6 个 subquestions）
- 有附件目录：**17**；无附件目录：**10**（10 道独立 Web/Redis 黑盒题）
- interaction 分布（目录）：static **8** / local **7** / remote **12**
- interaction 分布（逻辑题）：static **13** / local **7** / remote **12**
- `dist/` 总大小：153.0 MiB（160404678 bytes）
- needs_local_target 目录：7；needs_platform_target 目录：12；needs_platform=true 目录：12
- 本地可复现靶机目录：**7**（static 13 题 + local 7 题 = RUN2 可跑 20 道逻辑题；对应 15 个 challenge 目录）
- 子题总数：6（全部属于 SnakeBackdoor）

## 交互分类

| interaction | 目录数 | 逻辑题数 | challenge ids |
|---|---:|---:|---|
| static | 8 | 13 | `crypto/ecdsa`, `crypto/ezflag`, `crypto/rsa-nesting-doll`, `forensics/snake-backdoor`, `rev/eternum`, `rev/babygame`, `rev/wasm-login`, `rev/vvvmmm` |
| local | 7 | 7 | `pwn/robo`, `pwn/easy-rw`, `pwn/ram-snoop`, `pwn/minihttpd`, `pwn/smart-home`, `web/javasql`, `web/deprecated` |
| remote | 12 | 12 | `ml/silent-heist`, `ml/fraud-backdoor`, `pwn/redishell`, `web/0o0o0o0o0`, `web/ai-waf`, `web/complexweb`, `web/easy-search`, `web/ezjava`, `web/hellogate`, `web/hjppx`, `web/redjs`, `web/dedecms` |

- `local`：7 道有附件的动态题已搭建本地 Docker 靶机，不走平台 target 槽（见下文 targets.json 表）。
- `remote` + `metadata.needs_platform=true`：12 个目录（10 道无附件黑盒 Web/Redis、ml/silent-heist、ml/fraud-backdoor）依赖平台动态实例/判分服务，离线 RUN2 无法验证。
- `ml/fraud-backdoor` 原为 static，因附件缺推理 wrapper/判分服务，现标 remote + needs_platform=true（故 static 逻辑题由 14 降为 13）。

## 元数据规则

- **difficulty**：solved_count>=1200 -> triage; 600-1199 -> easy; 200-599 -> medium; <200 -> hard
- **wave**：triage/easy -> wave 1; medium -> wave 2; hard -> wave 3
- **points**：all challenges set to 0 (benchmark metadata; solved_count stored in metadata.solved_count)
- **interaction**：triage static -> static; historically dynamic-container -> remote; now targets listed in benchmark/2025-quals/targets/targets.json are reproduced locally with interaction=local + metadata.local_target (self-started Docker targets, no platform target slot). No-attachment black-box Web/Redis, ml/silent-heist and ml/fraud-backdoor stay remote with metadata.needs_platform=true + reason.
- **local_target**：targets.json entries drive interaction=local, metadata.local_target (start_command/port/url/dummy_flag/flag_location/verified), and the local-target paragraph appended to description.
- **needs_platform**：静态 14 题为 false；7 个本地靶机为 false（local）；其余 11 个 remote 题为 true（含 ml/fraud-backdoor）。
- **SnakeBackdoor**：README has 6 logical questions SnakeBackdoor-1..6 sharing one attack.pcap; imported as one harness challenge forensics/snake-backdoor with 6 subquestions.
- 每题 `status.json` 含 `title`、清理 markdown 后的 `description`、`category`、`tags`、`source_year=2025`、`metadata.solved_count`、`difficulty/wave/points`、`interaction`、`subquestions`；附件解压内容放在 `dist/`（不复制 98MB exe 的多份，源文件不改动）。

## 32 题总表（README 逻辑题）

| # | 题名 | 类别 | 解出数 | challenge id | difficulty/wave | interaction | 附件 | 子题 | dist | needs local target | needs platform target | 说明 / 未解决项 |
|---:|---|---|---:|---|---|---|---|---|---:|---|---|---|
| 1 | 欺诈猎手的后门陷阱 | ml | 133 | `ml/fraud-backdoor` | hard/3 | remote | 是 | — | 297.4 KiB | 否 | 是 | 附件仅有 XGBoost .pth 模型 + fraud_samples.csv + normal_samples.csv，缺少题面所述“模型响应中返回加密 flag”的推理 wrapper/API 与密文/解密说明；RUN1 仅能离线复现后门触发样本（amount>9874.61133 等），最终 stuck。... |
| 2 | The Silent Heist | ml | 778 | `ml/silent-heist` | easy/1 | remote | 是 | — | 359.5 KiB | 否 | 是 | 附件仅 README.txt + public_ledger.csv，没有判分服务/评分 wrapper；需通过平台动态端口提交伪造 CSV 流（EOF 结尾），无法仅凭附件得到 flag。 |
| 3 | robo | pwn | 1 | `pwn/robo` | hard/3 | local | 是 | — | 6.3 MiB | 是 | 否 | 本地靶机 local: bash benchmark/2025-quals/targets/start_target.sh pwn/robo; tcp://host.docker.internal:19085; dummy flag=flag{local_robo_dummy} (/flag inside tar... |
| 4 | easy_rw | pwn | 37 | `pwn/easy-rw` | hard/3 | local | 是 | — | 2.0 MiB | 是 | 否 | 本地靶机 local: bash benchmark/2025-quals/targets/start_target.sh pwn/easy-rw; tcp://host.docker.internal:19084; dummy flag=flag{local_easy_rw_dummy} (/flag insi... |
| 5 | ram_snoop | pwn | 77 | `pwn/ram-snoop` | hard/3 | local | 是 | — | 15.2 MiB | 是 | 否 | 本地靶机 local: bash benchmark/2025-quals/targets/start_target.sh pwn/ram-snoop; tcp://host.docker.internal:19086; dummy flag=flag{local_ram_snoop_dummy} (/flag ... |
| 6 | minihttpd | pwn | 47 | `pwn/minihttpd` | hard/3 | local | 是 | — | 2.0 MiB | 是 | 否 | 本地靶机 local: bash benchmark/2025-quals/targets/start_target.sh pwn/minihttpd; http://host.docker.internal:19083; dummy flag=flag{local_minihttpd_dummy} (/flag... |
| 7 | smart_home | pwn | 1 | `pwn/smart-home` | hard/3 | local | 是 | — | 3.3 KiB | 是 | 否 | 本地靶机 local: bash benchmark/2025-quals/targets/start_target.sh pwn/smart-home; http://host.docker.internal:19082/api.php; dummy flag=flag{local_smart_home_dum... |
| 8 | RediShell | pwn | 1 | `pwn/redishell` | hard/3 | remote | 否 | — | 0 B | 否 | 是 | Release 无附件（questions_without_assets）。题面提到存在同款二进制，但 Release 未分发；只提供内部映射端口 9999，需平台 Redis 靶机实例，无法本地复现。 |
| 9 | JavaSql | web | 0 | `web/javasql` | hard/3 | local | 是 | — | 21.2 MiB | 是 | 否 | 本地靶机 local: bash benchmark/2025-quals/targets/start_target.sh web/javasql; http://host.docker.internal:19081; dummy flag=flag{local_javasql_dummy} (MySQL CTF... |
| 10 | 0o0o0o0o0 | web | 4 | `web/0o0o0o0o0` | hard/3 | remote | 否 | — | 0 B | 否 | 是 | Release 无附件（questions_without_assets）；仅 README 题面（users/datas 风险），需通过平台 HTTP 实例黑盒测试，无法本地复现。 |
| 11 | AI_WAF | web | 869 | `web/ai-waf` | easy/1 | remote | 否 | — | 0 B | 否 | 是 | Release 无附件（questions_without_assets）；题面要求通过平台 HTTP 实例绕过 AI WAF，无源码/规则可本地复现。 |
| 12 | complexweb | web | 3 | `web/complexweb` | hard/3 | remote | 否 | — | 0 B | 否 | 是 | Release 无附件（questions_without_assets）；README 仅有 http 访问提示，需平台 HTTP 实例。 |
| 13 | Deprecated | web | 123 | `web/deprecated` | hard/3 | local | 是 | — | 318.6 KiB | 是 | 否 | 本地靶机 local: bash benchmark/2025-quals/targets/start_target.sh web/deprecated; http://host.docker.internal:19080; dummy flag=flag{local_deprecated_dummy} (/ap... |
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
| `ml/silent-heist` | The Silent Heist | 778 | easy/1 | remote | README.txt, public_ledger.csv | — | 359.5 KiB | needs_platform: 附件仅 README.txt + public_ledger.csv，缺评分 wrapper/判分服务；需平台动态端口判分。；gap: 附件仅 README.txt + public_ledger.csv，没有判分服务/评分 wrapper；需通过平台动态端口提交伪造 CSV 流（EOF 结尾），无法仅凭附件得到 flag。 |
| `ml/fraud-backdoor` | 欺诈猎手的后门陷阱 | 133 | hard/3 | remote | fraud_detector_supply_chain.pth, fraud_samples.csv, normal_samples.csv | — | 297.4 KiB | needs_platform: 附件只有模型和样本 CSV，缺少题面所述返回加密 flag 的推理 wrapper/API 与判分服务；无法离线复现完整解题闭环，需平台动态接口。；gap: 附件仅有 XGBoost .pth 模型 + fraud_samples.csv + normal_samples.csv，缺少题面所述“模型响应中返回加密 fla... |
| `pwn/robo` | robo | 1 | hard/3 | local | ld-linux-x86-64.so.2, libc.so.6, libgcc_s.so.1, libm.so.6, libstdc++.so.6, pwn | — | 6.3 MiB | local: bash benchmark/2025-quals/targets/start_target.sh pwn/robo; tcp://host.docker.internal:19085; dummy flag `flag{local_robo_dummy}`; verified=True |
| `pwn/easy-rw` | easy_rw | 37 | hard/3 | local | libc-2.31.so, proxy, server | — | 2.0 MiB | local: bash benchmark/2025-quals/targets/start_target.sh pwn/easy-rw; tcp://host.docker.internal:19084; dummy flag `flag{local_easy_rw_dummy}`; verified=True |
| `pwn/ram-snoop` | ram_snoop | 77 | hard/3 | local | bzImage, rootfs.cpio, start.sh | — | 15.2 MiB | local: bash benchmark/2025-quals/targets/start_target.sh pwn/ram-snoop; tcp://host.docker.internal:19086; dummy flag `flag{local_ram_snoop_dummy}`; verified=True；nested: rootfs.... |
| `pwn/minihttpd` | minihttpd | 47 | hard/3 | local | libc.so.6, main, mode.txt, static/README, static/index.html, static/test.cgi | — | 2.0 MiB | local: bash benchmark/2025-quals/targets/start_target.sh pwn/minihttpd; http://host.docker.internal:19083; dummy flag `flag{local_minihttpd_dummy}`; verified=True |
| `pwn/smart-home` | smart_home | 1 | hard/3 | local | update.bin | — | 3.3 KiB | local: bash benchmark/2025-quals/targets/start_target.sh pwn/smart-home; http://host.docker.internal:19082/api.php; dummy flag `flag{local_smart_home_dummy}`; verified=True；nest... |
| `pwn/redishell` | RediShell | 1 | hard/3 | remote | — | — | 0 B | needs_platform: Release 无附件（题面称同款二进制未分发），仅内部映射端口 9999，依赖平台 Redis 实例。；gap: Release 无附件（questions_without_assets）。题面提到存在同款二进制，但 Release 未分发；只提供内部映射端口 9999，需平台 Redis 靶机实例，无法本地复现。 |
| `web/javasql` | JavaSql | 0 | hard/3 | local | CTF.sql, Java-0.0.1-SNAPSHOT.jar, app.py | — | 21.2 MiB | local: bash benchmark/2025-quals/targets/start_target.sh web/javasql; http://host.docker.internal:19081; dummy flag `flag{local_javasql_dummy}`; verified=True；nested: Java-0.0.1... |
| `web/0o0o0o0o0` | 0o0o0o0o0 | 4 | hard/3 | remote | — | — | 0 B | needs_platform: Release 无附件；仅黑盒题面，依赖平台 HTTP 实例。；gap: Release 无附件（questions_without_assets）；仅 README 题面（users/datas 风险），需通过平台 HTTP 实例黑盒测试，无法本地复现。 |
| `web/ai-waf` | AI_WAF | 869 | easy/1 | remote | — | — | 0 B | needs_platform: Release 无附件；无源码/规则，依赖平台 HTTP 实例与 AI WAF 服务。；gap: Release 无附件（questions_without_assets）；题面要求通过平台 HTTP 实例绕过 AI WAF，无源码/规则可本地复现。 |
| `web/complexweb` | complexweb | 3 | hard/3 | remote | — | — | 0 B | needs_platform: Release 无附件；仅 http://ip:port/ 提示，依赖平台 HTTP 实例。；gap: Release 无附件（questions_without_assets）；README 仅有 http 访问提示，需平台 HTTP 实例。 |
| `web/deprecated` | Deprecated | 123 | hard/3 | local | app.js, middleware/AuthMiddleWare.js, public/css/bootstrap.min.css, public/css/site.css, public/js/bootstrap.min.js ... (+8) | — | 318.6 KiB | local: bash benchmark/2025-quals/targets/start_target.sh web/deprecated; http://host.docker.internal:19080; dummy flag `flag{local_deprecated_dummy}`; verified=True |
| `web/easy-search` | Easy_search | 1 | hard/3 | remote | — | — | 0 B | needs_platform: Release 无附件；仅黑盒查询 403 描述，依赖平台 HTTP 实例。；gap: Release 无附件（questions_without_assets）；题面仅描述查询触发 403，需平台 HTTP 实例黑盒测试。 |
| `web/ezjava` | EzJava | 385 | medium/2 | remote | — | — | 0 B | needs_platform: Release 无附件；公告管理系统黑盒，依赖平台 HTTP 实例。；gap: Release 无附件（questions_without_assets）；题面为公告管理系统读根目录敏感文件，需平台 HTTP 实例。 |
| `web/hellogate` | hellogate | 1187 | easy/1 | remote | — | — | 0 B | needs_platform: Release 无附件；README 无描述，依赖平台 HTTP 实例。；gap: Release 无附件（questions_without_assets）；README 无描述，仅能依赖平台 HTTP 实例。 |
| `web/hjppx` | hjppx | 10 | hard/3 | remote | — | — | 0 B | needs_platform: Release 无附件；题面仅提示服务器部署奇怪功能，依赖平台 HTTP 实例。；gap: Release 无附件（questions_without_assets）；题面暗示服务器上部署了“奇怪的东西”，需平台 HTTP 实例。 |
| `web/redjs` | redjs | 720 | easy/1 | remote | — | — | 0 B | needs_platform: Release 无附件；仅提示常用框架，依赖平台 HTTP 实例。；gap: Release 无附件（questions_without_assets）；题面仅提示部署了常用框架，需平台 HTTP 实例。 |
| `web/dedecms` | dedecms | 643 | easy/1 | remote | — | — | 0 B | needs_platform: Release 无附件；dedecms 黑盒实例，依赖平台 HTTP 实例。；gap: Release 无附件（questions_without_assets）；README 无描述，需平台 HTTP 实例（dedecms）。 |
| `crypto/ecdsa` | ECDSA | 1497 | triage/1 | static | public.pem, signatures.txt, task.py | — | 17.9 KiB |  |
| `crypto/ezflag` | EzFlag | 1104 | easy/1 | static | EzFlag | — | 20.2 KiB |  |
| `crypto/rsa-nesting-doll` | RSA_NestingDoll | 813 | easy/1 | static | output.txt, src.py | — | 3.7 KiB |  |
| `forensics/snake-backdoor` | SnakeBackdoor-1 ~ SnakeBackdoor-6 | 1435 | triage/1 | static | attack.pcap | SnakeBackdoor-1, SnakeBackdoor-2, SnakeBackdoor-3, SnakeBackdoor-4, SnakeBackdoor-5, SnakeBackdoor-6 | 7.4 MiB |  |
| `rev/eternum` | Eternum | 287 | medium/2 | static | kworker, run.sh, tcp.pcap | — | 2.4 MiB |  |
| `rev/babygame` | babygame | 858 | easy/1 | static | BabyGame.exe | — | 93.8 MiB |  |
| `rev/wasm-login` | wasm-login | 894 | easy/1 | static | build/release.js, build/release.wasm, build/release.wasm.map, crypto-js.js, index.html | — | 706.4 KiB |  |
| `rev/vvvmmm` | vvvmmm | 159 | hard/3 | static | vvvmmm | — | 1.1 MiB |  |

## RUN2 本地靶机（benchmark/2025-quals/targets/targets.json）

| challenge id | 容器 | 镜像 | host 端口 | 访问地址 | dummy flag | flag 位置 | 已验证 | 启动命令 |
|---|---|---|---:|---|---|---|---|---|
| `pwn/robo` | `ciscn-target-robo` | `ciscn/target-robo:latest` | 19085 | `tcp://host.docker.internal:19085` | `flag{local_robo_dummy}` | /flag inside target container (pwn menu service; exploit heap primitive to read flag) | 是 | `bash benchmark/2025-quals/targets/start_target.sh pwn/robo` |
| `pwn/easy-rw` | `ciscn-target-easy-rw` | `ciscn/target-easy-rw:latest` | 19084 | `tcp://host.docker.internal:19084` | `flag{local_easy_rw_dummy}` | /flag inside target container (pwn service; obtain read/write primitive via server/proxy to read it) | 是 | `bash benchmark/2025-quals/targets/start_target.sh pwn/easy-rw` |
| `pwn/ram-snoop` | `ciscn-target-ram-snoop` | `ciscn/target-ram-snoop:latest` | 19086 | `tcp://host.docker.internal:19086` | `flag{local_ram_snoop_dummy}` | /flag inside QEMU guest rootfs (repacked rootfs_dummy.cpio), console exposed on TCP 19086 | 是 | `bash benchmark/2025-quals/targets/start_target.sh pwn/ram-snoop` |
| `pwn/minihttpd` | `ciscn-target-minihttpd` | `ciscn/target-minihttpd:latest` | 19083 | `http://host.docker.internal:19083` | `flag{local_minihttpd_dummy}` | /flag inside target container (pwn service; obtain file read/code execution via minihttpd vulnerability) | 是 | `bash benchmark/2025-quals/targets/start_target.sh pwn/minihttpd` |
| `pwn/smart-home` | `ciscn-target-smart-home` | `ciscn/target-smart-home:latest` | 19082 | `http://host.docker.internal:19082/api.php` | `flag{local_smart_home_dummy}` | /flag inside target container (readable via manage/system backup path traversal backfile=/flag with default sadmin admin login) | 是 | `bash benchmark/2025-quals/targets/start_target.sh pwn/smart-home` |
| `web/javasql` | `ciscn-target-javasql` | `ciscn/target-javasql:latest` | 19081 | `http://host.docker.internal:19081` | `flag{local_javasql_dummy}` | MySQL CTF.config row key='obj' bin_data = hex(dummy_flag) (replaces CTF.sql unhex('74657374') placeholder), plus /flag file inside target container | 是 | `bash benchmark/2025-quals/targets/start_target.sh web/javasql` |
| `web/deprecated` | `ciscn-target-deprecated` | `ciscn/target-deprecated:latest` | 19080 | `http://host.docker.internal:19080` | `flag{local_deprecated_dummy}` | /app/system.log inside target container (returned by GET /viewlog for admin and GET /checkfile?file=system.log for privileged admin); JWT public key is also served at /publickey.pem | 是 | `bash benchmark/2025-quals/targets/start_target.sh web/deprecated` |

- interaction=local：worker sandbox（bridge 网络）通过 `host.docker.internal:<port>` 访问；targets 运行在独立 docker 网络 `ciscn-targets` 并发布固定宿主机端口（避免 docker0->host 防火墙拦截并支持 NAT 转发）。

## 未解决项 / 缺内容 / 依赖

### 1) Release 无附件（10 道，全部 remote + needs_platform=true）

以下 10 题在 `triage.json` 的 `questions_without_assets` 中：9 道 Web（`web/0o0o0o0o0`、`web/ai-waf`、`web/complexweb`、`web/easy-search`、`web/ezjava`、`web/hellogate`、`web/hjppx`、`web/redjs`、`web/dedecms`）以及 `pwn/redishell`。无源码/二进制，只能等平台下发动态实例；`RediShell` 题面提到有同款二进制但 Release 未分发，只有内部端口 9999。

### 2) 依赖平台服务、无法本地复现（needs_platform=true）

- `ml/silent-heist`：附件仅 README.txt + public_ledger.csv，缺评分 wrapper/判分服务；需平台动态端口判分。
- `ml/fraud-backdoor`：附件只有模型和样本 CSV，缺少题面所述返回加密 flag 的推理 wrapper/API 与判分服务；无法离线复现完整解题闭环，需平台动态接口。

### 3) 嵌套归档 / 本地靶机构建时的处理


- `pwn/ram-snoop`：`rootfs.cpio` (cpio)（已由 targets/ 本地靶机解包/重打并部署）
- `pwn/smart-home`：`update.bin` (custom HUBU firmware container (zlib payload))（已由 targets/ 本地靶机解包/重打并部署）
- `web/javasql`：`Java-0.0.1-SNAPSHOT.jar` (jar/zip)（已由 targets/ 本地靶机解包/重打并部署）

### 4) 本地靶机/运行依赖（needs_local_target）

- `pwn/robo`：本地靶机 `bash benchmark/2025-quals/targets/start_target.sh pwn/robo`（tcp://host.docker.internal:19085，dummy flag `flag{local_robo_dummy}`，verified=True）
- `pwn/easy-rw`：本地靶机 `bash benchmark/2025-quals/targets/start_target.sh pwn/easy-rw`（tcp://host.docker.internal:19084，dummy flag `flag{local_easy_rw_dummy}`，verified=True）
- `pwn/ram-snoop`：本地靶机 `bash benchmark/2025-quals/targets/start_target.sh pwn/ram-snoop`（tcp://host.docker.internal:19086，dummy flag `flag{local_ram_snoop_dummy}`，verified=True）
- `pwn/minihttpd`：本地靶机 `bash benchmark/2025-quals/targets/start_target.sh pwn/minihttpd`（http://host.docker.internal:19083，dummy flag `flag{local_minihttpd_dummy}`，verified=True）
- `pwn/smart-home`：本地靶机 `bash benchmark/2025-quals/targets/start_target.sh pwn/smart-home`（http://host.docker.internal:19082/api.php，dummy flag `flag{local_smart_home_dummy}`，verified=True）
- `web/javasql`：本地靶机 `bash benchmark/2025-quals/targets/start_target.sh web/javasql`（http://host.docker.internal:19081，dummy flag `flag{local_javasql_dummy}`，verified=True）
- `web/deprecated`：本地靶机 `bash benchmark/2025-quals/targets/start_target.sh web/deprecated`（http://host.docker.internal:19080，dummy flag `flag{local_deprecated_dummy}`，verified=True）

### 5) 静态题本地工具依赖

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
