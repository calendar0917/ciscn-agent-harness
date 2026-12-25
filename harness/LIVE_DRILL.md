# 小规模真实演练报告（LIVE DRILL）

日期：2026-12-25（23:51–23:58）
环境：真实 Docker 29.9.3 + 真实 `pi`（宿主 1.11.0，sandbox 镜像内 `/opt/pi/bin/pi` 1.10.0），真实模型 `magpie/group/opgs`，`thinking=high`，`[sandbox].enabled=true`。
隔离方式：所有运行数据放在 `/tmp/ciscn-live-drill/`（临时 `challenges/`、`state/`、绝对路径 `config.toml`）；未触碰真实 `challenges/`、`state/` 运行时数据、`benchmark/` 资产与 `docker/`。演练结束已删除 `/tmp/ciscn-live-drill/` 及临时日志/进程/容器。

临时配置要点：`max_workers=2`，`poll_interval_sec=0.5`，`retry_backoff_sec=2`，`max_attempts=3`，`attempt_thinking=["high","high","high"]`，`max_tokens_per_attempt=150000`，`max_wall_sec=240`，`budget_multiplier_per_attempt=1.0`，`wrapup_grace_sec=15`，`steer_poll_sec=0.5`，`min_free_mem_mb=1024`，`min_free_disk_mb=512`。

## 总览

| # | 演练项 | 结果 | 耗时（worker/关键阶段） | tokens（`tokens_total` / `cumulative_tokens`） |
|---|---|---|---|---|
| 1 | RPC worker + sandbox 端到端 | **PASS** | 33.21s | 9,204 / 53,017 |
| 2 | 实时 steer | **PASS** | 31.86s | 10,487 / 61,113 |
| 3 | 优雅 wrapup + 跨 attempt session 复用 | **PASS** | attempt1 25.33s + 2s backoff + attempt2 22.36s（总约 50s） | 8,465 / 28,338 + 14,378 / 69,872（累计） |
| 4 | coordinator 故障恢复（kill -9） | **PASS**（实时收养路径） | 21s（worker 20.3s） | 10,436 / 51,076 |
| 5 | 控制面 / skill 接管 | **PASS** | worker 16.75s；doctor/intake/policy/monitor 约 58s 全流程 | 8,149 / 34,620 |
| 6 | 本地靶机 helper + monitor/doctor 冒烟 | **PASS** | start 1s，stop 即时 | 0（未调用模型） |
| 7 | 清理 + 回归测试 | **PASS** | `./run_tests.sh` 157 tests / 60.1s | 0 |
| — | 项目 skill 发现验证（真实 pi 短测试） | **PASS**（等价检查） | 2s + 4s | 537 + 2,237 = 2,774 |

真实 pi 总 token（`cumulative_tokens` 口径：各次 assistant `message_end` usage.totalTokens 求和，含重复 cacheRead）：worker 6 次 attempt 合计 **298,036**，skill 检查合计 **2,774**，总计约 **300,810 tokens**。按每 attempt `tokens_total`（单请求 max/latest 口径）合计为 61,119。

---

## 1. RPC worker + sandbox 端到端（PASS）

合成题 `crypto/rpc_file`：`dist/rpc_file/payload.b64` 是 flag `flag{drill_rpc_sandbox_ok}` 的标准 Base64，description 明确 `flag{...}` 格式。

步骤与观察：
1. 临时 config 启动 `coordinator.py run`（pid 记录在临时 `state/orchestrator/coordinator.pid`）。
2. worker 自动在 `ciscn/crypto-ml-forensics:latest` 容器中启动 RPC pi，容器名 `ciscn-sbx-crypto__rpc_file`。
3. worker 解出并写入 `notes.md`、`exp/solve.py`、`status.json`；coordinator 校验 flag、写入 `state/flags.jsonl` 并 finalize。
4. 验证项：
   - `status`: `solved`，`flag=flag{drill_rpc_sandbox_ok}`，`flags[0].verified=true`，`attempts=1`，`phase=finished`，`worker_pid=null`。
   - 文件：`notes.md`、`exp/solve.py`、`activity.jsonl`、`exp/attempt-1/`、`state/results/crypto__rpc_file.json` 与 `.attempt1.json`、`state/sessions/crypto__rpc_file/*.jsonl` 均生成。
   - 清理：容器已删除（`docker ps -a --filter label=ciscn.sandbox=1` 为空）；无本次新建的 `/tmp/ciscn-sbx-pi-*` 残留（此前 21:19 已存在的两个目录早于本次演练，未动）。
   - `monitor.py --config ... --json watch --once` 可见 `crypto/rpc_file` 为 `solved`、verified flag、tokens/耗时、`worker_mode=rpc`、session id。
   - `ctl.py --config ... --json doctor`：`pass=10, warn=2, fail=0`（warn：consult model 未配置、本地 benchmark targets 未全部运行；生产 remote 不依赖本地 targets）。
5. `events.jsonl` 记录 `worker_spawned`、`worker_started`、`worker_finished`、`flag_verified`、`challenge_finalized`。

备注：worker 会按 prompt 规则在最终回复前先写 `status.json=solved`，此时 coordinator 尚未校验（`verified=false`）；随后 worker 退出、coordinator finalize 才置 `verified=true` 并写 flag 账本。比赛当天不要把 worker 写的 `status` 当成平台确认。

## 2. 实时 steer（PASS）

合成题 `crypto/steer_parts`：flag `flag{drill_live_steer_ok}` 分片在 `dist/steer_parts/part_01..04.txt`（Base64），并有 6 个 decoy 文件。

步骤与观察：
1. resume 后等待 worker `running`（`waiting_model`），在启动后约 1s 执行：
   `ctl.py steer --challenge crypto/steer_parts --text "提示：先检查 dist 下所有文件"`
2. `ctl` 返回 `queued=true, delivered=false, applied=false, status="pending_worker_rpc"`（未假装已送达）。
3. 约 1s 内 worker 消费队列并通过 RPC `steer` 发送；`state/control/steer/crypto__steer_parts.ack.json` 写入 `delivered=true, applied=true, status=applied, disposition=queued`；`activity.jsonl` 出现两条 `kind=steer`（queued / delivered）；`events.jsonl` 出现 `steer_queued`、`steer_delivered`；`status.steer_delivered_count=1`。
4. 最终 31.86s 解出 `flag{drill_live_steer_ok}`，`verified=true`；容器清理正常。

注意/风险：ack 的 `applied=true` 来自 pi RPC 接受（`disposition=queued`），能证明已入队/投递，不能严格证明模型行为一定被改变；本次仅确认投递与最终解出。

## 3. 优雅 wrapup + 跨 attempt session 复用（PASS）

合成题 `crypto/wrapup_replay`：Base64 + XOR + 反转多步解码；metadata `max_wall_sec=10`、`budget_multiplier_per_attempt=10`、`max_attempts=3`。

步骤与观察：
1. **attempt 1**：运行到 10s 触发软 wall budget；`events` 记 `worker_wrapup_started`（trigger=`wall_budget`，grace=15s），status `phase=wrapping_up`；15s 后 `worker_wrapup_timeout`，worker abort/清理并写 result；`status=stuck`，`failure_type=budget`，`last_error="wall budget exceeded: 10s > max_wall_sec=10s (base=10s, multiplier=10, attempt=1)"`；`attempt_history` 第 1 条为 `stuck/budget`，`state/results/crypto__wrapup_replay.attempt1.json` 归档，`exp/attempt-1/` 快照；时长 25.33s，tokens `8,465` / cumulative `28,338`。
2. coordinator 在 `retry_backoff_sec=2` 后自动 requeue：`challenge_requeued`（reason=`auto_retry`，retry_source=`auto_retry`），**attempt 2** 自动以有效 wall budget `10 * 10 = 100s` 启动。
3. **attempt 2** 在 22.36s 解出 `flag{drill_wrapup_session_ok}`（`verified=true`）；`attempt_history` 共 2 条（attempt1 stuck/budget，attempt2 solved）；无重复/残留容器。
4. **session 复用**：同一 session 文件 `state/sessions/crypto__wrapup_replay/2026-12-25T15-54-22-517Z_ciscn-crypto__wrapup_replay.jsonl`：
   - attempt1 后：42,520 bytes / 15 行
   - attempt2 进行中：64,452 bytes / 18 行
   - final：71,099 bytes / 21 行
   同一 session 文件跨 attempt 续写，未新建 session。

**发现并修复的 bug**：attempt1 result/attempt_history 的 `wrapup.deadline` 为 `1970-01-01T10:21:21+08:00`。原因是 `worker.py` 的 `start_wrapup()` 用 `datetime.fromtimestamp(now_m + wrapup_grace_sec)`，而 `now_m` 是 `time.monotonic()`。已改为基于 `time.time()` 计算 wall-clock ISO deadline（内部单调时钟 `deadline` 继续用于超时判定），并在 `tests/test_rpc.py` wrapup timeout 测试加回归断言。

## 4. coordinator 故障恢复（真实，PASS）

合成题 `crypto/crash_adopt`：26 个 `frag_*.txt` 分片 Base64，另有 8 个 pad 诱饵。

步骤与观察：
1. **重复启动拒绝**：运行中执行第二次 `coordinator.py --config ... run --once`，退出码 3，stderr 提示已有 coordinator（pid=456801），`events.jsonl` 记 `coordinator_lock_denied`；未产生第二个 coordinator。
2. resume 题目后 worker 启动（pid 471218，`streaming_model`，容器 `ciscn-sbx-crypto__crash_adopt` Up）。
3. 对临时 coordinator pid 456801 执行 `kill -9`（先确认 `/proc/456801/cmdline` 为 `python3 harness/coordinator.py --config /tmp/ciscn-live-drill/config.toml run`，未杀其他进程）。
   - coordinator 死亡后 worker 进程存活、sandbox 容器仍 Up、`status` 仍为 `running/worker_pid=471218`。
4. 重启临时 coordinator（pid 472513）：
   - 成功获取锁（原 flock 随进程死亡释放）；`events` 记 `worker_adopted`（pid=471218）。
   - **没有重复 spawn**：`crypto/crash_adopt` 的 `worker_spawned` 事件计数为 1。
   - 新 coordinator 通过 status/文件监控接管，worker 在 23:55:59 完成并 finalize：`status=solved`，flag `flag{drill_crash_adopt_ok}` 验证通过，时长 20.3s，tokens `10,436` / cumulative `51,076`；容器已清理。
5. 说明：本次真实验证的是“存活 RPC worker 被新 coordinator 接管”路径；死孤儿（worker 也死）`host_crash` 清理/自动重试路径由离线 `test_drill.py` 覆盖，本次未额外做真实死孤儿演练。

## 5. 控制面 / skill 接管演练（PASS）

按 `.pi/skills/ctf-orchestrator/SKILL.md` 流程在临时环境执行：
1. `ctl.py --config ... --json doctor`：`pass=10, warn=2, fail=0`（同前，consult model 未配置、本地 targets 0/7）。
2. 在临时 `state/inbox/crypto__inbox_task/` 放入 `meta.json + flag.b64`（flag `flag{drill_inbox_control_ok}`）。
3. `ctl.py --config ... intake --from-inbox`：成功创建 `crypto/inbox_task`（`events: challenge_created source=inbox:...`）。
4. 策略热加载：`ctl policy set --max-workers 1 --pause-all` → `state/policy.json` 写入覆盖；`monitor.py --config ... --json watch --once` 返回 `counts={'solved':4,'todo':1}`、`alerts_count=2`（`todo` + `new_challenge`），`board.policy.overrides={max_workers:1, pause_all:true}`。
5. `ctl policy set --resume-all` 后 coordinator 热加载并 spawn；`ctl note --challenge crypto/inbox_task --text "drill control-plane note: decode dist/flag.b64"` 追加 human note 并审计。
6. `monitor.py --config ... --json watch --timeout 40` 立即返回：`running:1`、`alerts_count=0`、`new_events` 含 `policy_updated`/`policy_reloaded`/`human_note`/`worker_spawned`。
7. worker 16.75s 解出并 finalize（tokens `8,149` / cumulative `34,620`）；再次 `monitor watch --once`：`counts={'solved':5}`、`alerts_count=0`；`ctl status` 返回 `ok=true`；`state/control/actions.jsonl` 记录 policy-set/note/intake/target 等审计。
8. **项目 skill 可发现性实测**：
   - `pi 1.11.0` **不支持** `pi --list-skills`（返回 `Error: Unknown option: --list-skills`）。
   - 使用等价检查：从仓库根目录执行 `pi --mode json -p --approve --provider magpie --model group/opgs --thinking low "..."` 询问系统提示中广告的 skill。返回 JSONL 的 system message `sections` 中包含 `skills` 段（1401 字符），内容包含 `.pi/skills/ctf-orchestrator/SKILL.md`；模型回复明确列出 **ctf-orchestrator** 及其描述（另有用户级 `remote-research-runner`）。
   - 对照实验：首次带 `--no-extensions --no-mcp --no-context-files --no-prompt-templates --no-tools` 的调用 system sections 无 `skills`，模型回复 `NONE`（说明 worker 那类 `--no-*` 受限参数会影响 skill 加载；普通 orchestrator 会话不要带 worker 的 `--no-skills/--no-extensions` 组合）。
   - 项目 trust：`~/.pi/agent/trust.json` 当前未保存 `/home/calendar/code/ciscn`；打印/RPC 等非交互模式需要 `--approve`（或交互式 `/trust` 保存、或 `defaultProjectTrust:"always"`）才能加载项目 `.pi/skills`。若环境无法发现，可按 README 复制到 `~/.pi/agent/skills/ctf-orchestrator/SKILL.md`。
   - 未额外调用模型读取完整 20KB SKILL.md（以系统提示广告 + 模型回答作为发现性证据，控制 token）。

## 6. 本地靶机 helper + monitor/doctor 冒烟（PASS）

使用临时 config（`targets_dir` 指向真实只读 benchmark targets 脚本；只启动/停止容器，不跑解题、不改 benchmark 文件）：
1. `ctl target status pwn/smart-home`：启动前 `running=false, state=missing`。
2. `ctl target start pwn/smart-home`：1s 完成，输出 `target pwn/smart-home ready`，容器 `ciscn-target-smart-home` Up；`target status` 显示 `running=1, unhealthy=0`。
3. 健康探测 `curl http://127.0.0.1:19082/api.php`：可连接，返回 HTTP 400 `{"status":"error","message":"Invalid args parameter"}`（服务响应正常，仅缺少参数）。
4. `monitor watch --once`：`alerts_count=0`；`board.resources` 含 `host_mem_available_mb=16907.8`、`disk_free_mb=146335`、`disk_low=false`、`sandbox_containers.count=0`、`local_targets.running=1, unhealthy=0`；`host_mem_low=false`、`disk_low=false`。
5. `doctor`：`local_targets` 由 0/7 变为 warn `1/7`（符合预期，仅启动一个本地靶机）。
6. `ctl target stop pwn/smart-home` → `stopped: ciscn-target-smart-home`；随后执行 `benchmark/2025-quals/targets/stop_target.sh --all` → `no ciscn target containers`、`removed network: ciscn-targets`。最终 `target status` 为 0/missing，`docker ps -a --filter label=ciscn.target=1` 为空且无 `ciscn-targets` 网络。
7. 备注：单用 `ctl target stop <id>` 只停容器，不删除 `ciscn-targets` 网络；需 `stop_target.sh --all`（或手工）才会清理网络。生产不使用本地 target helper。

## 7. 清理与回归（PASS）

- 已 SIGTERM 停止临时 coordinator（`coordinator_shutdown` event，锁释放）；确认无临时 worker 进程、无 `ciscn.sandbox=1` 容器、无 `ciscn.target=1` 容器、无本次新建 `/tmp/ciscn-sbx-pi-*`。
- 已删除 `/tmp/ciscn-live-drill/`、临时测试日志；`/tmp/ciscn-sbx-pi-93v3038q` 与 `/tmp/ciscn-sbx-pi-fofki6tn`（mtime 21:19:39）早于本次演练，未触碰。
- 真实 `challenges/`、`state/` 无新增/修改数据文件（`find ... -newermt '2026-12-25 23:50' -type f` 为空；`git status` 仅 harness 代码/测试及本报告）。
  - 透明说明：调试 `--json` 修复时曾误用默认 config 运行过一次只读 `monitor watch --once` / `ctl status`，在真实 `state/` 产生瞬时 `state/orchestrator/cursor.json`、`state/locks/monitor_cursor.lock`、`state/harness.db-wal/-shm`；已立即删除，未改动任何 challenge/flag/status/数据库数据文件（`state/` 目录 mtime 变化）。之后所有命令均显式 `--config /tmp/ciscn-live-drill/config.toml`。
- 修改文件：`harness/ctl.py`、`harness/monitor.py`、`harness/worker.py`、`harness/tests/test_control_plane.py`、`harness/tests/test_rpc.py`（新增 `harness/LIVE_DRILL.md`）。
- `./harness/run_tests.sh`：**157 tests 全部通过**（60.1s，0 fail/skip；原 156 + 新增 1 个 CLI `--json` 兼容回归测试，另在既有 wrapup 测试加 deadline 断言）。

## 发现并修复的问题汇总

1. **`monitor.py --json watch ...` 文档命令失败**（argparse 把 `--json` 只定义在 `watch` 子命令，前置 `--json` 报 rc=2）：已支持顶层 `--json` 与子命令 `--json` 两种位置；README/SKILL 中 `python3 harness/monitor.py --json watch --timeout 60` 现在可直接运行。
2. **`ctl.py --json doctor/status/...` 文档命令失败**（`--json` 未定义，报 argument error）：已在 ctl 入口剥离并接受任意位置的 `--json`（ctl 输出本就是 JSON）；新增回归测试覆盖 `monitor --json watch`、`ctl --json status`、`ctl --json policy get`。
3. **wrapup `deadline` 显示 1970 年**：`worker.py start_wrapup` 用 monotonic 时间戳格式化 ISO；已改为 wall clock `time.time() + grace`（内部超时仍用 monotonic），并加测试断言。

未修复的小观察：
- `intake.py --meta key=value` 将数值存成字符串（如 `max_wall_sec="10"`、`max_attempts="3"`）；worker/coordinator 运行期用 `float()/int()` 容错解析，本次演练正常，但类型不严谨，后续可考虑自动类型转换。
- steer ack 在 pi RPC 返回 `disposition=queued` 时即标 `applied=true`；建议比赛时以最终 solver 行为/活动记录为准，不把 ack 当模型必然遵从的证明。

## 剩余风险 / 比赛当天注意

- **未真实验证**：死孤儿 `host_crash` 清理+自动重试（本次只真实验证 live adoption，离线测试覆盖死孤儿）；token/wall 预算在超大真实题目下的表现；多题并发（本次 `max_workers=2` 但基本串行单题）；dashboard/SSE 真实浏览器长时间运行；remote 平台靶机网络连通（本地靶机已验证，但平台地址需当天 `target-grant`）。
- **pi 版本差异**：宿主 pi 1.11.0 vs sandbox 镜像 pi 1.10.0，本次 RPC 链路正常，但协议/事件字段变化需留意；升级镜像前先做小规模验证。
- **skill 加载条件**：项目 skill 需要项目 trust（`--approve` 或保存 trust）且不要带 `--no-skills/--no-extensions` 等受限参数；普通交互 pi 首次可能提示 trust。若发现不了，按 README 复制到 `~/.pi/agent/skills/`。
- **wrapup 行为**：grace 过短可能来不及保存/输出；生产默认 90s 较稳；本次 15s 下未恢复但自动重试成功。预算过小的题首轮可能被截断，需要依赖 attempt 重试/预算倍率。
- **steer 语义**：`delivered/applied` 仅证明 RPC 接受入队，模型可能未执行；需要确定生效时用 `ctl note` 供下一次 attempt 读取，或观察后续 activity/结果。
- **doctor warn**：consult model 未配置会一直 warn（consult pending）；本地 targets 未起会 warn（生产 remote 不依赖，可忽略）。
- **本地靶机网络残留**：`ctl target stop <id>` 不删 `ciscn-targets` 网络，演练结束用 `stop_target.sh --all` 已清；比赛生产不使用本地 helper。
- **系统级既有风险不变**：sandbox 共享 rw `state/` 挂载、原型 credentials 复制到临时 agent dir、dashboard 无鉴权等，见 `harness/README.md` Known limitations。
