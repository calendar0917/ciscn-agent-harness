# 2025 CISCN 初赛（Quals）Triage

数据来源：`CTF-Archives/2025-CCB-CISCN-Quals`，release tag `attachments`。

## 汇总

- Release 数：1；release asset 数：1（`attachments.zip`，81641704 bytes / 77.86 MiB）
- 下载总量：81641704 bytes（77.86 MiB），未重复拉取同一文件
- 外层 zip 内嵌套题目附件：17 个 zip，合计 81775697 bytes
- 解压后的检查目录（gitignored）：160404678 bytes
- README 题目总数：32；有附件覆盖：22；无附件：10
- README 各类题数：AI安全 2，PWN 6，Web安全 11，密码学 3，流量分析 6，逆向工程 4
- 附件各类数量：AI安全 2，PWN 5，Web安全 2，密码学 3，流量分析 1，逆向工程 4
- 题型推断（按 17 个题目附件）：static 9，dynamic-container 8，unknown 0
- 需要密码的附件：0 个（全部可正常解压，无加密条目）

## 附件逐项 Triage

| 类别 | 题名 | 解出数 | 附件名 | 大小 (bytes) | file/magic | 题型 | 压缩/嵌套 | 需要密码 |
|---|---|---:|---|---:|---|---|---|---|
| AI安全 | The Silent Heist | 778 | `AI安全-The_Silent_Heist.zip` | 178155 | Zip archive data, made by v3.1, extract using at least v2.0, last modified Nov 24 2025 17:52:28, uncompressed size 366733, method=deflate | dynamic-container | 无额外归档 | 否 |
| AI安全 | 欺诈猎手的后门陷阱 | 133 | `AI安全-欺诈猎手的后门陷阱.zip` | 114517 | Zip archive data, made by v2.0, extract using at least v2.0, last modified Nov 30 2025 11:48:52, uncompressed size 91020, method=deflate | static | 无额外归档 | 否 |
| PWN | easy_rw | 37 | `PWN-easy_rw.zip` | 851358 | Zip archive data, made by v6.3, extract using at least v2.0, last modified Dec 20 2025 15:13:06, uncompressed size 10156, method=deflate | dynamic-container | 无额外归档 | 否 |
| PWN | minihttpd | 47 | `PWN-minihttpd.zip` | 844389 | Zip archive data, made by v6.3, extract using at least v2.0, last modified Nov 28 2025 19:27:58, uncompressed size 22608, method=deflate | dynamic-container | 无额外归档 | 否 |
| PWN | ram_snoop | 77 | `PWN-ram_snoop.zip` | 14310154 | Zip archive data, at least v2.0 to extract, compression method=deflate | dynamic-container | rootfs.cpio [cpio] | 否 |
| PWN | robo | 1 | `PWN-robo.zip` | 2650882 | Zip archive data, made by v6.3, extract using at least v2.0, last modified Nov 29 2025 13:17:20, uncompressed size 2326088, method=deflate | dynamic-container | 无额外归档 | 否 |
| PWN | smart_home | 1 | `PWN-smart_home.zip` | 3519 | Zip archive data, made by v6.3, extract using at least v1.0, last modified Nov 21 2025 17:36:52, uncompressed size 3365, method=store | dynamic-container | update.bin [custom HUBU firmware container (zlib payload)]（内嵌 /var/www/html/api.php） | 否 |
| Web安全 | Deprecated | 123 | `Web安全-Deprecated.zip` | 77349 | Zip archive data, made by v6.3, extract using at least v2.0, last modified Nov 24 2025 14:03:08, uncompressed size 634, method=deflate | dynamic-container | 无额外归档 | 否 |
| Web安全 | JavaSql | 0 | `Web安全-JavaSql.zip` | 19971470 | Zip archive data, at least v2.0 to extract, compression method=deflate | dynamic-container | Java-0.0.1-SNAPSHOT.jar [jar/zip]（含 34 个嵌套 jar） | 否 |
| 密码学 | ECDSA | 1497 | `密码学-ECDSA.zip` | 10713 | Zip archive data, made by v2.0 UNIX, extract using at least v2.0, last modified Nov 19 2025 21:42:18, uncompressed size 17100, method=deflate | static | 无额外归档 | 否 |
| 密码学 | EzFlag | 1104 | `密码学-EzFlag.zip` | 5589 | Zip archive data, made by v3.0 UNIX, extract using at least v2.0, last modified Nov 18 2025 11:52:34, uncompressed size 20640, method=deflate | static | 无额外归档 | 否 |
| 密码学 | RSA_NestingDoll | 813 | `密码学-RSA_NestingDoll.zip` | 2083 | Zip archive data, made by v6.3, extract using at least v2.0, last modified Nov 21 2025 18:41:58, uncompressed size 1234, method=deflate | static | 无额外归档 | 否 |
| 流量分析 | SnakeBackdoor-1 ~ SnakeBackdoor-6 | 1435 | `流量分析-SnakeBackdoor.zip` | 4058948 | Zip archive data, made by v2.0 UNIX, extract using at least v2.0, last modified Dec 21 2025 13:19:32, uncompressed size 7795907, method=deflate | static | 无额外归档 | 否 |
| 逆向工程 | Eternum | 287 | `逆向工程-Eternum.zip` | 2408247 | Zip archive data, made by v6.3, extract using at least v1.0, last modified Dec 22 2025 17:32:40, uncompressed size 27, method=store | static | 无额外归档 | 否 |
| 逆向工程 | babygame | 858 | `逆向工程-babygame.zip` | 35052232 | Zip archive data, at least v2.0 to extract, compression method=deflate | static | 无额外归档 | 否 |
| 逆向工程 | vvvmmm | 159 | `逆向工程-vvvmmm.zip` | 1092261 | Zip archive data, made by v6.3, extract using at least v2.0, last modified Dec 11 2025 18:37:40, uncompressed size 1133076, method=deflate | static | 无额外归档 | 否 |
| 逆向工程 | wasm-login | 894 | `逆向工程-wasm-login.zip` | 143831 | Zip archive data, made by v2.0 UNIX, extract using at least v2.0, last modified Dec 22 2025 01:18:48, uncompressed size 0, method=store | static | 无额外归档 | 否 |

## 嵌套归档明细

- `attachments.zip`（nesting_depth=1）→ 17 个题目 zip（nesting_depth=2），原始文件名保留在 `assets/attachments/`。
- `PWN-ram_snoop.zip` 内：
  - `rootfs.cpio`：cpio，2715136 bytes，nesting_depth=3，needs_password=False
- `PWN-smart_home.zip` 内：
  - `update.bin`：custom HUBU firmware container (zlib payload)，3365 bytes，nesting_depth=3，needs_password=False
- `Web安全-JavaSql.zip` 内：
  - `Java-0.0.1-SNAPSHOT.jar`：jar/zip，22186419 bytes，nesting_depth=3，needs_password=False

## 需要动态容器的题

- `The Silent Heist`（AI安全，solved 778）：README.txt 要求把生成的 CSV 流发送到题目端口；需要平台动态服务判分。
- `easy_rw`（PWN，solved 37）：提供 server/proxy 网络服务程序与 libc，题面指向目标直播平台，需远端/平台容器获取 flag。
- `minihttpd`（PWN，solved 47）：提供监听端口的 httpd 二进制与 libc，属于远程 PWN 服务题。
- `ram_snoop`（PWN，solved 77）：内核 PWN：bzImage + rootfs.cpio + QEMU 启动脚本；rootfs 内 /flag 为占位值，真实 flag 需平台靶机容器。
- `robo`（PWN，solved 1）：提供 pwn 二进制与配套 libc，标准远程 PWN 题，需平台服务实例。
- `smart_home`（PWN，solved 1）：update.bin 固件包内为 PHP API 源码（含命令执行/备份路径处理），题面称 flag 位于 /flag，需运行中的设备服务容器。
- `Deprecated`（Web安全，solved 123）：提供完整 Express 源码但无本地 flag，需要部署/访问平台 Web 服务进行利用。
- `JavaSql`（Web安全，solved 0）：提供 Flask 代理、Spring Boot jar 与 SQL 初始化脚本，需平台 Web/Java 服务实例。

## 静态题

- `欺诈猎手的后门陷阱`（AI安全，solved 133）：附件为 .pth 模型与样本 CSV，题面要求本地黑箱测试模型并解密模型返回的 flag，无需远程靶机。
- `ECDSA`（密码学，solved 1497）：附件为离线脚本、签名与公钥，纯密码学分析，无需靶机。
- `EzFlag`（密码学，solved 1104）：单个本地 ELF 逆向/校验程序，离线求解。
- `RSA_NestingDoll`（密码学，solved 813）：附件为生成脚本与输出数据，纯离线 RSA 分析。
- `SnakeBackdoor-1 ~ SnakeBackdoor-6`（流量分析，solved 1435）：附件仅为 attack.pcap，离线流量/木马取证分析。
- `Eternum`（逆向工程，solved 287）：附件为二进制、抓包与运行参数脚本，可离线逆向分析协议；无需动态靶机。
- `babygame`（逆向工程，solved 858）：单个 Windows PE 游戏程序，本地逆向求解。
- `vvvmmm`（逆向工程，solved 159）：单个静态链接 ELF，本地逆向求解。
- `wasm-login`（逆向工程，solved 894）：附件为 HTML/JS/WASM，纯前端离线逆向求解时间戳。

## 异常大附件（Top 5）

- `逆向工程-babygame.zip`：35052232 bytes（33.43 MiB）
- `Web安全-JavaSql.zip`：19971470 bytes（19.05 MiB）
- `PWN-ram_snoop.zip`：14310154 bytes（13.65 MiB）
- `流量分析-SnakeBackdoor.zip`：4058948 bytes（3.87 MiB）
- `PWN-robo.zip`：2650882 bytes（2.53 MiB）

## README 中存在但 Release 无独立附件的题

- PWN / RediShell | solved 1
- Web安全 / 0o0o0o0o0 | solved 4
- Web安全 / AI_WAF | solved 869
- Web安全 / complexweb | solved 3
- Web安全 / Easy_search | solved 1
- Web安全 / EzJava | solved 385
- Web安全 / hellogate | solved 1187
- Web安全 / hjppx | solved 10
- Web安全 / redjs | solved 720
- Web安全 / dedecms | solved 643

> 说明：`SnakeBackdoor.zip` 单附件覆盖 `SnakeBackdoor-1` ~ `SnakeBackdoor-6`，子题解出数见 `triage.json` 的 `sub_challenges`。
