# 2025 CISCN 初赛 PWN 4 题复核 — RUN4（RPC worker + 控制面 + 本地靶机修复）

- 日期：2026-12-26（宿主机本地时间，UTC+8）
- 范围：仅 4 道本地可复现 PWN 题（未跑全量、未调用强模型/consult model）
- 隔离方式：`state/run4/challenges/` 为 4 题干净副本（仅复制 `dist/`，`status=todo`、`flags/attempt_history/notes/work/exp` 清空；保留 `metadata.local_target` 但 dummy flag 脱敏为 `<local-dummy-flag-redacted>`）；运行时全部写入 `state/run4/state/`；真实 `challenges/`、`state/` 未改动。
- 配置：`benchmark/2025-quals/run4/config.toml`（绝对路径；`pi=magpie/group/opgs thinking=high`；`sandbox enabled=true memory=2g`；`rpc_enabled=true`；`timeout_sec=0, max_wall_sec=1500`；`wrapup_grace_sec=90, wrapup_enabled=true`；`max_tokens_per_attempt=1000000`；`auto_retry=true, max_workers=4, max_attempts=2, max_infra_retries=2, retry_backoff_sec=30, attempt_thinking=["high","max"]`；`min_free_mem_mb=3072, min_free_disk_mb=2048, max_containers=2`；`consult.auto_on_exhausted=true` 且 model 为空；`competition.start_time=""`）。
- 启停：4 个本地靶机（smart-home 19082 / minihttpd 19083 / easy-rw 19084 / robo 19085）启动并用模拟 sandbox 验证可达；coordinator 后台运行（`state/run4/coordinator.pid`，日志 `state/run4/coordinator.log`）；`monitor.py --config ... watch --json --timeout 60` 后台轮询并写入 `state/run4/monitor_digests.jsonl`（外部每轮 sleep 5s 避免 token/心跳更新导致日志过密）。未给任何人工解题提示，未调用 ctl steer/note/consult ask。
- 辅助脚本/产物：`benchmark/2025-quals/run4/prepare_isolated.py`、`collect.py`、`config.toml`；运行数据 `state/run4/`（含 `results_summary.json`）。

## 1. 总览

| 指标 | 数值 |
|---|---:|
| 运行开始 / 最后一题终态 | `2026-12-26T09:46:45+08:00` / `10:21:33+08:00` |
| 实际墙钟（至全部终态 / coordinator 停止） | **34 分 48 秒（2,088s）** / **35 分 28 秒（2,128s）** |
| 题数：solved / stuck / unresolved | **3 / 1 / 0**（minihttpd、easy-rw、smart-home solved；robo stuck） |
| 本地靶机 dummy flag 匹配 | **3/3 solved 全部匹配 `targets.json`**；无低置信/未验证候选 |
| 总尝试次数 | **5**（3 题 attempt1 solved；robo 2 attempts） |
| 总 Token（`tokens_total` / 单请求 max 口径求和） | **962,825** |
| 总 Token（`cumulative_tokens` 跨 attempt session 累计） | **19,307,922** |
| Worker 运行时长求和 | **4,332.45s**（5 次 attempt） |
| 验证 flag（ledger valid） | **3**（均与 dummy flag 一致） |
| wrapup / stall / auto_retry / host_crash / infra | wrapup **2**（1 完成、1 超时 abort）；stall **1**；auto_retry **1**（robo attempt2）；host_crash **0**；infra/rpc_infra/sandbox_infra **0** |
| 容器/靶机残留 | **0**（sandbox 容器、target 容器、`ciscn-targets` 网络全部清理；无新增 `/tmp/ciscn-sbx-pi-*`） |
| harness 改动 | **无**（`git diff -- harness/` 为空）；`./harness/run_tests.sh` 复跑 **157 tests OK**（60.6s） |

### 1.1 逐题结果

| Challenge | 最终状态 | attempts | 关键耗时 / 轨迹 | tokens（context / cumulative） | 触发事件 | 说明 |
|---|---|---:|---|---|---|---|
| `pwn/smart-home` | **solved** | 1 | attempt1 200.11s（elapsed 201.15s）；`starting → waiting/streaming_model ↔ tool_running → finished` | 34,948 / 299,428 | 无 wrapup/stall/retry | dummy flag 匹配；但发生 status.json 并发覆盖，见 §4 |
| `pwn/easy-rw` | **solved** | 1 | attempt1 908.69s（elapsed 910.63s）；`starting → waiting/streaming_model ↔ tool_running → finished` | 200,337 / 6,126,314 | 无 wrapup/stall/retry | attempt1 直接解出；目标容器 exploit 后自动重启 1 次并恢复 |
| `pwn/minihttpd` | **solved** | 1 | attempt1 1,168.93s（elapsed 1,171.15s）；`starting → waiting/streaming_model ↔ tool_running → finished` | 202,625 / 4,979,222 | 无 wrapup/stall/retry | 首次在 harness 中解出；靶机未崩（restarts=0） |
| `pwn/robo` | **stuck** | 2 | attempt1 1,551.82s（elapsed 1,553.71s）`… → wrapping_up(10:11:45) → finished(10:12:37)`；30s 后 attempt2 502.90s（elapsed 505.52s）`starting(10:13:08) → streaming_model → tool_running(10:15:01) → wrapping_up(10:20:02) → finished(10:21:34)` | 251,043 + 273,872 = **524,915** / session cumulative 7,902,958 | attempt1 `wall_budget` wrapup；attempt2 `stall`（in-flight tool 301s）wrapup timeout；auto_retry；consult pending | 未解出；见 §3/§4（靶机 glibc 版本不一致 + 长 tool 被 stall 限时） |

### 1.2 各 attempt 明细（thinking / failure_type / 统计口径）

| Challenge | Attempt | Thinking | 状态 / failure_type | 耗时 | context_tokens（最新请求） | cumulative_tokens（本 attempt / 累计） | 结果摘要 |
|---|---:|---|---|---:|---:|---:|---|
| smart-home | 1 | high | solved / — | 200.11s | 34,948 | 299,428 / 299,428 | exp/solve.py 打 19082，manage/login + backup `/flag`；bash 18、write 1 |
| easy-rw | 1 | high | solved / — | 908.69s | 200,337 | 6,126,314 / 6,126,314 | proxy 弱配置 + cookie 握手 + show(-10) libc leak + 栈溢出 ROP 读 `/flag`；bash 62 |
| minihttpd | 1 | high | solved / — | 1,168.93s | 202,625 | 4,979,222 / 4,979,222 | `/echo` leak + `/setmode` overflow + ret2csu ROP 打 19083；bash 51 |
| robo | 1 | high | stuck / `budget`（wall budget 1500s） | 1,551.82s | 251,043 | 7,101,349 / 7,101,349 | 本地 2.42 exploit 完成，但发现远端为 glibc 2.39；wrapup 52s 内落盘 notes/exp 并结构化报告 stuck；bash 57 |
| robo | 2 | max | stuck / `stall`（in-flight tool 301s > 300s） | 502.90s | 273,872 | 801,609 / **7,902,958** | auto_retry 复用 session；正在按 2.39 改造时单条 bash（9×ropper 循环，每次 timeout 60）超过 300s 被 stall；wrapup grace 90s 到期 abort；bash 3 |

> 新版统计口径：`context_tokens` = 最近一次 assistant 请求 `usage.totalTokens`；`cumulative_tokens` = 持久 session 内每个 assistant `message_end` usage 累加（含重复 cacheRead），跨 attempt 延续。robo attempt2 result 中 `attempt_cumulative_tokens=801,609`，session 总累计 7,902,958。`max_tokens_per_attempt=1000000` 按单请求 max/latest 口径，本轮所有 attempt 的 context 均远低于上限，未触发 token budget。

### 1.3 wrapup / retry / 失败分类观察

- **robo attempt1（wall budget）**：10:11:45 达到 1500s 软 wall，进入 `wrapping_up`；wrapup steer 成功送达（`send_mode=steer`），agent 在 52s 内保存 notes/脚本并输出结构化 stuck JSON，`wrapup.completed=true, timed_out=false`；10:12:37 正常结束，failure_type=`budget`。此后 coordinator 在 10:13:08（退避 30s）自动 requeue/spawn attempt2，thinking 升为 `max`，复用同一 session 文件。
- **robo attempt2（stall）**：10:15:00 启动单条 bash（连续 9 次 `ropper` 搜索，每次 `timeout 60`，理论可运行 >300s）；10:20:01 coordinator 以 in-flight tool 301s > `inflight_tool_max_sec=300s` 判 stall，发送 wrapup steer 并进入 `wrapping_up`。因 pi 仍被 tool 占用，90s grace 内未能收尾，10:21:31 `worker_wrapup_timeout`，abort pi，保留 partial usage/结果并记录 failure_type=`stall`。
- **max_attempts=2 耗尽**：robo 2 attempts 后 `auto_retry_exhausted=true`；`consult.auto_on_exhausted=true` 创建脱敏请求 `state/run4/state/consult/requests/pwn__robo-20261226T022133Z.json`，因 model 为空只产生 `consult_pending`（事件 `consult_request_created` / `consult_pending`），未调用强模型，也未自动追加 attempt。
- 事件计数：`worker_spawned=5, worker_started=5, worker_finished=5, flag_verified=3, challenge_finalized=5, worker_wrapup_started=2, worker_wrapup_requested=1, worker_wrapup_timeout=1, worker_stalled=1, challenge_requeued=2, consult_request_created=1, consult_pending=1, coordinator_shutdown=1`。无 `worker_killed`/`host_crash`/`rpc_failed`/`sandbox_failed`/`sandbox_fallback`。

## 2. 与 RUN2 / RUN3 对比

| Challenge | RUN2（2025-12-25） | RUN3（部分） | RUN4（本轮） | 变化结论 |
|---|---|---|---|---|
| smart-home | solved 38.17s，17,514 tokens，attempt1 | — | **solved 200.11s**，34,948 tokens（cum 299,428），attempt1 | 仍能解出；耗时约 5.2×，主因 worker 直接写 `status.json` 与 worker.py 心跳写并发覆盖，额外花了约 135s 诊断/加 guard（见 §4）。 |
| easy-rw | stuck（RUN2 notes stall 1225s） | attempt2 solved 1,231.85s（attempt2 1,230.8s，thinking max；累计 tokens 424,320） | **solved attempt1 910.63s**，thinking high，200,337 tokens（cum 6,126,314） | 仍能解出且更快：attempt1 直接解出，墙钟约降 26%，总 tokens 约降 53%。exploit 结束时 target 容器自动重启 1 次并恢复。 |
| minihttpd | stuck（wall 1634.7s / token 251,995 截断） | attempt2 wall_timeout 1800.36s；attempt3 运行中被中断 | **solved attempt1 1,171.15s**，202,625 tokens（cum 4,979,222） | 首次解出；不再被 250k token 或 1800s wall 截断；target 未崩（restarts=0），无 wrapup/stall。 |
| robo | stuck 1802.38s（本地 probe 阻塞，in-flight 豁免导致 wall 才结束） | attempt2 wall_timeout 1800.35s；attempt3 中断时仍在推进 | **stuck**；attempt1 budget 1,553.71s（wrapup 52s）、attempt2 stall 505.52s（wrapup 90s 超时） | 仍未解出；但不再烧满 30 分钟才被 wall 杀：attempt1 在 1500s 软预算优雅落盘，attempt2 在 300s in-flight 工具上限触发 stall。主要障碍：(1) 本地靶机实际运行系统 glibc 2.39 而非附件提供的 2.42；(2) attempt2 长 ropper 循环触发 stall 提前终止。 |

**靶机崩溃恢复是否有效**：本轮 `easy-rw` 在最终 exploit 后 `server` 子进程退出（`docker logs`: `child process exited (status=0); exiting for Docker restart`），容器在 10:01:37 原地自动重启（`RestartCount=1`，`OOMKilled=false`，`unless-stopped`），端口恢复；worker 已拿到 flag，未受干扰。`minihttpd`/`smart-home`/`robo` 本轮 `RestartCount=0`、无 OOM（未发生需要恢复的崩溃；RUN3 已验证的 minihttpd/javasql 崩溃恢复机制本轮未再造成问题）。4 题内存上限均生效：`memory=memory-swap=256m`、`cpus=1`、`pids_limit=256`、`restart=unless-stopped`，实测空闲内存 0.6–61MiB。

## 3. robo 未解出关键原因（重要发现）

1. **本地靶机未使用附件提供的 libc/ld（benchmark target 缺陷，未修改）**：
   - 附件 `state/run4/challenges/pwn/robo/dist/` 提供 `libc.so.6` = **glibc 2.42**、`ld-linux-x86-64.so.2`、`libstdc++.so.6` 等。
   - `benchmark/2025-quals/targets/robo/entrypoint.sh` 仅为 `exec socat ... EXEC:/app/pwn,stderr`，未通过 `/app/ld-linux-x86-64.so.2 --library-path /app /app/pwn` 启动，也未设置 loader/LD_LIBRARY_PATH。容器内实测 `ldd /app/pwn` 解析到 `/lib/x86_64-linux-gnu/libc.so.6`（**glibc 2.39**），`/app/libc.so.6` 被复制但未生效。
   - 后果：worker attempt1 已对提供的 2.42 完成本地 House of Apple 2 + setcontext + raw syscall exploit（本地验证成功），但打靶机时在 tcache poisoning 阶段失败（2.39 的 `__libc_calloc` 绕过 tcache）；worker 正确诊断出远端 2.39 并写出改造计划，attempt2 正在按 2.39 改写时被 stall 终止。
   - 按要求未修改 `benchmark/2025-quals/targets/`、docker 镜像或已有资产；建议后续在靶机 entrypoint/镜像中用附件 loader+libc 启动，或显式确认平台真实 libc。
2. **长 tool call 触发 in-flight stall 上限**：attempt2 的 bash 命令串联 9 个 `timeout 60 ropper` 搜索（理论最长 >540s），在 300s 时被 `inflight_tool_max_sec=300` 判定 stalled；wrapup steer 无法穿透正在执行的 tool，90s grace 到期 aborted。该保护成功避免再次烧满 wall（相比 RUN2 的 1800s），但对合法长命令偏激进；后续可提示模型拆分命令/给单条 tool 更短 timeout，或评估将 `inflight_tool_max_sec` 调到更大（本轮保持默认 300s）。

## 4. 稳定性观察

- **RPC worker / sandbox**：5/5 attempt 均 `rpc=true, sandbox=true`，握手 prompt/stream 正常；无 `rpc_failed`、`sandbox_failed`、`sandbox_fallback`、`sandbox_exit_diagnostics`、`host_crash`；所有容器正常退出/清理；coordinator 日志为空、无异常栈；SIGTERM 优雅退出（`coordinator_shutdown left_running={}`）。
- **Session 复用**：robo attempt2 复用 attempt1 的同一 session 文件 `state/run4/state/sessions/pwn__robo/2026-12-26T01-46-46-516Z_ciscn-pwn__robo.jsonl`（最终 1,294,937 bytes，mtime 10:13；无第二个 session 文件）；另外 3 题各 1 个 session。attempt1 结果归档 `state/results/pwn__robo.attempt1.json`，`exp/attempt-1`、`exp/attempt-2` 快照齐全。
- **steer / wrapup**：未使用人工 steer；仅 coordinator wrapup 触发 steer 2 次（robo attempt1/2），`send_mode=steer`、`send_error=null`。attempt1 在 grace 内完成并落盘；attempt2 因 tool 占用未消费 steer，grace 超时后 abort 且 partial usage 保留（context 273,872，attempt_cum 801,609）。行为符合预期。
- **Stall 检测**：attempt2 成功按 in-flight 工具 300s 上限触发（不再像 RUN2 因 in-flight 豁免烧满 wall），但如上所述对本轮合法 ropper 循环构成提前终止。
- **Retry**：robo 30s 退避自动 retry 正常，thinking 阶梯 `high → max` 生效，attempt2 自动启动；但发现轻微重复事件：wrapup 期间 worker 于 10:12:28 写入 stuck 后 coordinator 过早记了一次 `challenge_requeued`（failure_type=null），10:12:38 finalize 后又按 next_retry_at 于 10:13:08 正常 requeue/spawn，最终无重复 spawn/无并发同题。另有 `challenge_requeued` 事件早于 `challenge_finalized` 的时序倒置（无害，建议后续 coordinator 在有活跃 child 时不要提前 requeue）。
- **Host 资源 guard**：`min_free_mem_mb=3072`、`min_free_disk_mb=2048` 未触发，全程无 `host_memory_low`/`host_disk_low`；monitor 记录最小 MemAvailable **14,432.5MB**、最小磁盘空闲 **138,417.7MB**；sandbox 并发峰值 4 个（每容器 2g 上限），无 OOM；4 个 target 空闲内存 0.6–61MiB。
- **Monitor/控制面**：`monitor.py watch --json --timeout 60` 正常输出 digest，共记录 563 条非空 digest，0 error；告警共 22 条且全部集中在 robo（`slow_worker=18, stuck=2, retry_exhausted=1, consult_pending=1`），无 `resource`/`sandbox_infra`/`needs_review` 告警。观察：watch 在有 token/status 心跳更新时会快速返回（非严格阻塞 60s），本次外围 poller 每轮 sleep 5s 控制日志量；非 harness 缺陷但长跑时注意输出频率。
- **发现但未修改的 harness 竞态（建议后续修复）**：`worker` 按 prompt 用 bash 直接写 `status.json`，而 `worker.py` 在运行期以 0.25s 节流通过 `update_status` 写 phase/heartbeat；由于 worker 的 bash 写入不持有 status lock，smart-home 在 09:47:50 写入 `status=solved` 后数秒内被 worker.py 的读-改-写旧副本覆盖回 `running/flags=[]`（worker 于 09:47:54 实测确认）。worker 因此额外尝试排查并准备后台 status guard，最终仍靠正常 final structured JSON 由 coordinator 验证 solved（耗时从大致 ~65s 拉长到 200s，tokens 也增）。本轮未改 harness（保持当前提交基线可比）；建议后续让 worker.py 的实时状态写合并/保护外部 `status`/`flags` 字段，或改为仅通过带锁 helper 更新并在冲突时重试。
- **容器清理**：coordinator 停止后剩余 sandbox 容器 0；`stop_target.sh --all` 停止并删除 4 个 target 容器及 `ciscn-targets` 网络；`/tmp/ciscn-sbx-pi-*` 无本轮新增（仅存 2 个 2025-12-25 21:19 的旧目录，未触碰）。

## 5. 清理与产物

- 已停止 coordinator（PID 记录 `state/run4/coordinator.pid`；`coordinator_shutdown` 已记录）；已停止 monitor poller/watchdog；无 coordinator/worker/pi 残留进程。
- 已执行 `bash benchmark/2025-quals/targets/stop_target.sh --all`：4 个 target 容器停止删除，网络 `ciscn-targets` 删除；无 `ciscn.sandbox=1` / `ciscn.target=1` 容器残留。
- 保留运行数据供复查：`state/run4/`（含隔离 challenges、state/events/flags/results/logs/sessions/consult、monitor_digests、results_summary.json、coordinator.log）；`benchmark/2025-quals/run4/` 下新增 `config.toml`、`prepare_isolated.py`、`collect.py`、本报告 `RUN4_PWN.md`。
- 未修改真实 `challenges/`、`state/` 现有数据（`state/run4/` 为隔离新增，已 gitignore）；未修改 `docker/`、`prompts/`、`benchmark/2025-quals/` 已有报告/资产/靶机脚本；`harness/` 零改动。
- 报告/脚本未提交 git（仅 git status 显示未跟踪 `benchmark/2025-quals/run4/`）。
