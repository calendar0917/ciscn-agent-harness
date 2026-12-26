# 赛前稳定性 / 故障演练测试计划（TEST_PLAN）

目标：在**不跑全量 benchmark、不调用真实模型**的前提下，用离线测试（fake pi/docker、临时目录）覆盖比赛当天最可能出问题的链路，并给出当天可执行的检查/恢复步骤。所有测试均不读写真实 `challenges/`、`state/`、`benchmark/` 资产。

## 0. 赛前必须执行的命令

```bash
# 1) 离线全量回归（当前 186 tests；含原有 128 + 演练 28 + RUN4 回归 11 + 其他新增）
cd /home/calendar/code/ciscn/harness && ./run_tests.sh

# 2) 环境预检（只读；重点确认 fail=0，warn 逐项理解）
cd /home/calendar/code/ciscn
python3 harness/ctl.py --json doctor
python3 harness/doctor.py --json

# 3) 只读控制面冒烟
python3 harness/ctl.py --json schema
python3 harness/ctl.py --json policy get
python3 harness/ctl.py --json status
python3 harness/monitor.py --json watch --once
python3 harness/ops.py pending
python3 harness/coordinator.py board --json

# 4) 磁盘清理演练（只预览，不删）
python3 harness/ctl.py --json prune --dry-run
```

可选（真实环境、不调用模型）：如机器有 Docker，可手工确认 `docker info`、`docker image inspect ciscn/...` 与一个临时 challenge 目录的 sandbox 启动/清理；不要在真实比赛 `state/` 上跑 `smoke_test.py`。

## 1. 比赛当天可能出的问题 → 如何验证 → 恢复步骤

| 场景 | 如何测试/验证（离线） | 当天判断/恢复步骤 |
|---|---|---|
| **误开两个 coordinator** 导致重复 spawn/写状态 | `tests/test_drill.py::CoordinatorLockAndRecoveryTests::test_coordinator_lock_blocks_second_and_force_stops_verified_holder`；`test_force_refuses_unrelated_lock_holder_cmdline` | 第二个 `coordinator.py run` 会退出码 3 并在 stderr 提示已运行，同时记 `coordinator_lock_denied` 事件；确认 `state/locks/coordinator.lock` 中 pid。需要替换旧进程时用 `coordinator.py run --force`（只停止 cmdline 校验为 coordinator.py 的持锁进程）；绝不并发跑两个 coordinator，也不要用程序直接绕过 CLI 锁。 |
| **coordinator 被 SIGKILL/宿主崩溃**，运行中 RPC worker 怎么处理 | `RpcAdoptionDrillTests::test_sigkill_restart_adopts_live_rpc_worker_no_duplicate_spawn`（SIGKILL coordinator 后重启，只认领不重复 spawn，steer 仍可用直至 solved）；`test_sigterm_coordinator_leaves_worker_alive_and_next_run_adopts`；`test_repeated_recovery_is_idempotent_and_cleans_artifacts` | 重新执行 `coordinator.py run`（如锁文件残留 flock 会在进程死后自动释放）；看 `events.jsonl` 中 `worker_adopted` / `worker_recovered_stale` / `sandbox_orphans_cleaned`。存活 worker 由新 coordinator 通过 status/wrapup/steer 文件监控，不重复 spawn；死孤儿标记 `host_crash` 并清理临时/容器/孤儿 pi 后自动重试。重复崩溃恢复幂等。 |
| **死孤儿 / 遗留容器 / 临时 pi 配置目录** 占资源 | `test_repeated_recovery...`（agent_dir/partial usage/attempt_history）、现有 `test_sandbox.py::test_orphan_sandbox_cleanup_on_coordinator_recovery`、`test_rpc.py::test_orphan_recovery_cleans_host_rpc_child` | 启动 coordinator 自动清理；确认 `results/<slug>.json` 与 `attempt_history` 有 `host_crash`，`status=stuck` 按配额自动重试；不要手动编辑 status。 |
| **RPC 握手超时 / pi 不存在 / sandbox 启动失败** | 现有 `test_rpc.py` 握手超时/启动失败/独立 infra 配额；新增 `ProviderFailureDrillTests::test_prompt_transport_timeout_is_rpc_infra_and_cleans_up`、`test_missing_pi_executable_clear_error_not_silent_fallback`；现有 `test_sandbox.py` 启动失败/超时/清理 | 看 `last_failure_type`：`rpc_infra`/`sandbox_infra` 使用独立 `max_infra_retries` 配额（不吞正常 attempts）。先 `ctl doctor` 修 docker/镜像/pi 路径/权限；不会静默回退 host（除非显式 `[sandbox].on_failure="fallback_host"`）。 |
| **prompt 后无事件 / 长 streaming 无新 token / 连接半途断开 / provider error** | `test_prompt_accepted_no_events_hard_timeout_no_hang`、`test_long_streaming_no_new_token_stalls_and_kills_with_partial_usage`、`test_disconnect_midway_preserves_partial_usage_and_auto_retries`、`test_provider_error_event_classified_pi_error_with_partial_usage` | 组合防线：RPC 握手/ prompt 超时（`rpc_infra`）→ 软 wall/token/cumulative wrapup → coordinator phase-aware stall（streaming 无新 token 超过 `stall_sec` 先 wrapup 再强杀）→ hard timeout。worker 不挂死，partial usage 落盘 result/attempt_history/status，`pi_error`/`wall_timeout`/`stall`/`rpc_infra` 分类正确并自动重试。当天可临时 `ctl policy set --pause-all` 后 `ctl stop` 卡死题。 |
| **`pi` 路径不存在/退出码异常** | 新增缺 pi 测试；现有非零退出/无 structured/aborted 测试 | `status=stuck`、`last_error="pi start failed: ..."` 或 `pi error: ...`、`last_failure_type=pi_error`，结果/历史写盘且可重试；先 `ctl doctor` 修 `pi_cli` / `worker_model`。 |
| **宿主机内存不足** | 现有 `test_run3_fixes.py`（低内存暂停/恢复/run --once 等待）；新增 `test_memory_and_disk_helpers_fail_open_on_missing_or_malformed_data`（meminfo 缺失/格式异常 fail-open） | 看 `board.resources.host_mem_available_mb/host_mem_low` 与 `host_memory_low` 事件；coordinator 自动暂停新 spawn，已有 worker 继续。当天用 `ctl policy set --max-workers <更小>` / `--pause-all`，释放容器或 kill 低价值题；绝不在低内存时硬加并发。 |
| **磁盘/日志增长（GB 级）耗尽** | 新增 `DiskAndResourceDrillTests`：磁盘低暂停/恢复/run --once 等待、monitor `host_disk_low` 告警、doctor 阈值、`ctl prune` dry-run/执行/`--sessions` 只清终态题；`monitor_and_dashboard_tolerate_corrupt_status_and_huge_logs` | 先 `ctl prune --dry-run` 预览，再 `ctl prune`（只删 solved/abandoned 且无存活 worker 的 logs + 旧 attempt 结果，保留最新 result）；磁盘很紧再 `ctl prune --sessions`。monitor/doctor 报 `host_disk_low`/`disk` fail 时不要继续加并发。 |
| **并发写 status/JSONL/steer ack 丢更新或半截 JSON** | 新增多进程 4×15 更新压力 + 并发 JSON 读取、4×5 steer ack/队列写、4 个并发 `ctl note` + 4 个并发 `ctl steer` 进程 | 全部走 `common.update_status`（flock + 原子替换）与 `append_jsonl`（flock 追加）。若怀疑损坏：monitor/dashboard 会跳过不可解析 status 并正常显示其他题；从 `attempt_history`/`state/results`/`events.jsonl` 恢复诊断，不要手工并发改文件。 |
| **steer 并发/重复消费/残留** | 现有 steer 消费/ack 不重发测试；新增 requeue/stop/abandon 清理 wrapup/steer、并发 ack | `ctl steer` 入队后运行中 RPC worker 消费并写 ack/status；非 RPC 或未运行保留 pending。人工 `requeue`/`stop`/`abandon` 会清掉旧连队列/ack/wrapup，避免指示泄漏到新 attempt。 |
| **多次重试丢 `attempt_history` / needs_review 状态跳变** | 新增 3 次重试历史/归档测试、needs_review→ok→ok→fail→ok 幂等测试；现有 partial 子题/consult 重试测试 | `attempt_history` 按 attempt 累计不丢，旧结果归档 `results/<slug>.attempt<N>.json`；platform `flag-result` 幂等可反复确认/拒绝；needs_review 需人工确认，绝不伪造 flag。 |
| **咨询 pending 长期不更新 / 失败超时卡调度** | `test_run5_fixes.ConsultPendingTests`（手工/自动 answered/failed、超时、并发锁、monitor 已答不显示）、`ConsultRoundPolicyTests`（首败即咨询、多轮上限、no-model 单次 pending、咨询失败仍正常重试、旧配置兼容、脱敏/advice 注入） | 看 `state/consult/pending.jsonl` 状态与 `status.consult_history`；answered/failed 不再显示 pending；模型未配置只留一次 pending，失败/超时不阻塞普通 retry；旧 `auto_on_exhausted` 配置保持原语义。 |
| **wrapup deadline 与 abort 记录不一致 / 长工具拖延收尾** | `test_run5_fixes.Run5WrapupTests`（soft/hard/stall 触发 shared deadline、aborted_at/abort_reason、`wrapup_tool_extend_max_sec` cap、无工具正常 wrapup、coordinator 同步/cap） | worker/coordinator 使用同一 wall-clock `deadline_epoch`；cap 默认 `grace + wrapup_tool_extend_max_sec(240s)`；到达上限或 grace 仍 abort 并写 `abort_kind=tool_extend_cap`/`abort_reason`；需要更长可调 `wrapup_tool_extend_max_sec` 或 `wrapup_max_wait_sec`。 |
| **SIGINT/SIGTERM**：coordinator 杀死在跑 worker / worker 留下容器 | 新增/现有 graceful shutdown、SIGKILL/SIGTERM 接管测试；新增 sandbox worker SIGTERM 测试（删容器、删临时 agent dir、写 result/signal/历史） | coordinator 收到 SIGTERM 只优雅退出，保留运行中 worker 供下次接管；worker 收到信号 abort RPC、`docker rm -f`、删临时 dir、写 result 后退出。当天不要手动 `kill -9` worker 组，优先 `ctl stop` 或重启 coordinator 接管。 |
| **控制面输出损坏 / doctor 误报 / skill 命令失效** | 新增 corrupt status/超长事件日志/空 state monitor+dashboard 容错、ctl JSON 错误码、doctor 缺 consult/targets 仅 warn、skill 命令/路径/`--help` 契约检查 | 控制面均输出 JSON `{ok:...}`；doctor 缺 consult 模型/本地 targets 只 warn，不阻塞生产 remote。发现 skill 中命令路径不符先跑测试修复文档/脚本。 |
| **单靶机共享 / 动态题误并行** | 现有 `test_control_plane.py` 共享单靶机拒绝/确认、脱敏 consult、policy 热加载 | 生产 remote 题坚持一题一实例、全队 2 槽；`ctl parallel` 仍只记录不支持并发，remote/local 未显式 `--allow-shared-target` 直接拒绝；consult 必须走脱敏通道。 |

## 2. 演练步骤（比赛前建议在临时目录/测试配置做一遍）

1. `cd harness && ./run_tests.sh` 必须全绿（当前 186 tests，约 90s）。
2. `python3 harness/ctl.py --json doctor`：确认 `fail=0`；`policy`/`docker_daemon`/`sandbox_images`/`memory`/`disk`/`pi_cli`/`worker_model`/`state_dirs` 全部按预期 pass。
3. 用临时 config + 临时 state/challenges（不要碰真实 state）启动一次 coordinator 并尝试再开第二个：
   - 第二个应退出并报 lock；`state/events.jsonl` 出现 `coordinator_lock_denied`；
   - `coordinator.py run --once --force` 可接管（不要在生产同时跑两个）。
4. 观察 `monitor.py --json watch --once` 的 `board.resources` 包含 `host_mem_available_mb`、`disk_free_mb`、`disk_low`；`alerts.resource` 能出现低内存/低磁盘提示。
5. 演练 `ctl prune --dry-run` 确认不会列 running/stuck 等未完成题；确认最新 `results/<slug>.json` 不会被列。
6. 真实 Docker 环境（可选、人工）：确认 `docker ps -a --filter label=ciscn.sandbox=1` 无残留容器，镜像完整；不运行真实模型题，不触碰比赛 `challenges/`/`state/`。

## 3. 测试文件对应关系

- 原有 128 tests：`test_harness.py` / `test_auto_retry.py` / `test_run3_fixes.py` / `test_control_plane.py` / `test_rpc.py` / `test_sandbox.py` / `test_supervisor.py` / `test_dashboard*.py`。
- RUN4 回归 11 tests：`tests/test_run4_fixes.py`。
- RUN5 回归 18 tests：`tests/test_run5_fixes.py`（consult pending/multi-round/legacy+sanitizer、wrapup deadline/abort/tool cap、coordinator sync；另 `test_rpc.py` stall wrapup 用例改为稳健轮询超时）。
- 新增 28 tests：`tests/test_drill.py`，按故障域分组：
  - `CoordinatorLockAndRecoveryTests`（锁/force/拒绝无关进程/恢复幂等）
  - `RpcAdoptionDrillTests`（SIGKILL/SIGTERM 重启接管）
  - `ProviderFailureDrillTests`（prompt 超时/无事件/断流/provider error/长时间无 token/缺 pi）
  - `DiskAndResourceDrillTests`（mem/disk fail-open、磁盘暂停/恢复、monitor/doctor 告警、`ctl prune` 安全边界）
  - `StateConcurrencyAndTransitionTests`（多进程状态/JSONL/steer ack/ctl 并发、历史、flag-result 幂等、requeue/stop/abandon 清理）
  - `WorkerSignalDrillTests`（worker SIGTERM 清理沙箱/临时目录/写 result）
  - `ControlPlaneDrillTests`（skill 命令/路径契约、corrupt status/大日志/空 state 容错、doctor 缺 targets/consult 仅 warn、生产 runner 不依赖本地 target helper）
