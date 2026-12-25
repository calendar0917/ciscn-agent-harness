# 赛前稳定性 / 故障演练报告（DRILL_REPORT）

日期：2026-12-25（离线演练，无全量 benchmark、无真实模型生成；所有测试使用临时目录 + fake pi/docker）。
结果：`./run_tests.sh` **156 tests 全部通过**（原有 128 + 新增 28，未跳过或弱化既有测试语义）。

## 1. 发现并修复的问题 / 加固点

1. **coordinator 无单实例锁（误开两个会重复 spawn/破坏状态）**
   - 修复：新增 `common.InstanceLock`（OS flock + `state/locks/coordinator.lock` 写 pid/started_at/config 元数据，进程崩溃/SIGKILL 自动释放）。`coordinator.py run`（含 `--once`）启动前获取锁；第二个实例退出码 3、stderr 明确报错并记录 `coordinator_lock_denied` 事件。
   - 提供 `coordinator.py run --force`：仅在持锁 pid 存活且 `/proc/<pid>/cmdline` 确认包含 `coordinator.py` 时 SIGTERM（5s 后 SIGKILL）旧 coordinator，再接管；拒绝杀无关进程。
2. **RPC 半途断连/EOF 处理会挂到 timeout**
   - 修复：`worker.py` RPC 主循环遇到 stdout EOF/`__closed__` 立即结束并回收/终止进程，不再依赖 `proc.poll()` 和等到 wall/hard timeout；partial usage 仍从已流式事件解析落盘。
3. **prompt RPC 传输失败被误分类/不够清晰**
   - 修复：prompt 请求超时、管道关闭、进程提前退出归类为 `rpc_failure` → `rpc_infra`（走 `max_infra_retries` 独立配额，不静默回退）；provider 显式 error/拒绝仍为 `pi_error`。prompt 等待下限由 5s 降到 1s（可失败更快）。
4. **宿主机 `pi` 路径不存在/启动失败被误报成 no_result**
   - 修复：保留 `outcome.start_error` 到 result/status；`status=stuck`、`last_error="pi start failed: ..."`、`last_failure_type=pi_error`，容器/临时目录清理，可重试。
5. **worker 收到 SIGINT/SIGTERM 没有统一收尾**
   - 修复：sandbox 与 host 模式都安装信号处理（不再直接 `SystemExit` 绕过 result 写入）；RPC/legacy 循环检测信号后终止/abort 子进程、`docker rm -f`、删临时 agent dir、写 result JSON（`signal`/`error_message`）与 `attempt_history`；不遗留 `/tmp/ciscn-sbx-pi-*` 或容器。
   - 附：coordinator 强杀导致 worker 写出的 result 带 `signal` 时，`classify_failure` 仍优先采用 coordinator 的 `stall`/`timeout` kill_reason，避免错分类。
6. **缺磁盘保护 / 日志增长无清理手段**
   - 新增 `[scheduling].min_free_disk_mb`（默认 2048，0 禁用）、`disk_check_interval_sec`、可选 `disk_check_path`：coordinator spawn 前检查，低磁盘暂停新 spawn（已有 worker 继续），只记一次 `host_disk_low` / 恢复 `host_disk_recovered`；无法读取磁盘信息 fail-open；`run --once` 等待恢复。
   - `monitor` 的 `board.resources` 新增 `disk_free_mb/min_free_disk_mb/disk_low/disk_path`，`alerts.resource` 新增 `host_disk_low`；`doctor` 的 `disk` 检查同时覆盖 `min_free_disk_mb` 并给 `ctl prune` 建议。
   - 新增 `ctl.py prune [--dry-run] [--sessions] [--older-than-hours H]`：只清终态 `solved`/`abandoned` 且无存活 `worker_pid` 的题目日志和旧归档 `results/<slug>.attempt*.json`，保留最新 result；`--sessions` 才清理终态 session；绝不删除 running/未完成题数据；写操作审计 + `prune_completed` 事件。
7. **操作状态清理不完整（旧 wrapup/steer 残留）**
   - 修复：新增 `common.clear_steer_state`；`ops.py` 的 `requeue`/`stop`/`abandon` 同时清理 wrapup 请求、steer 队列/ack 文件和 status 的 wrapup/steer 统计字段，避免旧 steer 泄漏到新 attempt。
8. **损坏 status 的 monitor 容错**
   - 修复：`monitor.py` 对 `attempts/tokens_total/context_tokens/cumulative_tokens/infra_failures/elapsed` 等改用安全数值转换，坏字段不再让 digest 崩溃；不可解析/非对象 status 被跳过。
9. **监控/文档契约**
   - 更新 `.pi/skills/ctf-orchestrator/SKILL.md` 与 `harness/ORCHESTRATOR.md`（保持镜像同步）：修正过时的“steer 当前占位未消费”描述，补充 coordinator 单实例锁/`--force`、磁盘保护/`ctl prune`、状态清理说明。

## 2. 新增配置与命令

- 配置（`harness/config.toml` `[scheduling]`）：
  - `min_free_disk_mb = 2048`（0 禁用）
  - `disk_check_interval_sec = 10`
  - `disk_check_path = "../state"`（可选，默认 `state_dir`）
  - `coordinator_lock_path = "../state/locks/coordinator.lock"`（可选）
- 命令：
  - `python3 harness/coordinator.py run [--once] [--force]`（`--force` 停止校验过的旧 coordinator 后接管）
  - `python3 harness/ctl.py prune --dry-run [--sessions] [--older-than-hours H]`
  - `python3 harness/ctl.py prune [--sessions] [--older-than-hours H]`
- 新事件/告警：`coordinator_lock_denied`、`host_disk_low`、`host_disk_recovered`、`prune_completed`；monitor resource 告警 `host_disk_low`。
- 新 result 字段：`signal`、`start_error`；RPC prompt 传输失败写入 `rpc_failure`（`rpc_infra`）；`infra_failures` 现在 worker 直接落盘时也会按历史汇总（与 coordinator finalize 一致）。

## 3. 新增测试（`harness/tests/test_drill.py`，28 个）

- 锁与恢复（3）：双 coordinator 拒绝+`--force` 替换、拒绝杀无关持锁进程、重复 recovery 幂等清理/自动重试。
- 重启接管（2）：SIGKILL/SIGTERM 后 live RPC worker 存活并被下次 run 接管完成（SIGKILL 场景含 steer 消费到 solved）。
- provider/网络（6）：prompt 传输超时 `rpc_infra` 清理、prompt 接受后无事件 hard timeout、半途断流 partial usage + 自动重试、provider error `pi_error` + partial usage、长时间 streaming 无新 token stall 强杀 + partial usage、缺 pi 清晰错误可重试。
- 资源/磁盘（6）：磁盘低暂停/恢复、`run --once` 等待磁盘恢复、mem/disk helper 缺失/异常 fail-open、`ctl prune` 安全边界（dry-run/执行/`--sessions` 不动未完成题与最新结果）、monitor 低磁盘告警、doctor 磁盘阈值。
- 状态/并发（6）：4 进程并发 update_status + append_activity 无丢失/无半截 JSON、并发 steer ack/队列无丢失、并发 `ctl note`/`ctl steer` 多进程、requeue/stop/abandon 清理 wrapup/steer、多 attempt 历史/归档不丢、needs_review/flag-result 多次转换幂等。
- 信号（1）：sandbox worker SIGTERM 删容器/临时 dir、写 result/signal/历史。
- 控制面/韧性（4）：SKILL 命令/路径/`--help` 契约检查、ctl JSON 错误与损坏 status 容错、monitor/dashboard 对损坏 status/超大日志/空 state 容错、doctor 缺 targets/consult 仅 warn 且生产 runner 不依赖本地 target helper。

## 4. 剩余风险与比赛当天操作注意项

- **未跑真实模型/真实 Docker 全流程**（任务限制）：fake pi/docker 无法覆盖真实模型网关限流、代理、模型输出格式漂移、真实容器 OOM/僵尸进程细节。赛前如机器允许，建议人工做一次单题 sandbox 冒烟（不碰真实 state/challenges），并实际跑 `ctl doctor` 确认镜像与 provider model 列表。
- **adopted RPC worker 的 stdin 不转移**：新 coordinator 通过 status/wrapup/steer 文件监控和指挥存活 worker，不会接管旧 worker 的 RPC stdin；若需要立即终止用 `ctl stop` 或重启用 `--force`/等待 wrapup。不要手工再 spawn 同一题 worker。
- **直接调用 `Coordinator.run_once()` 的脚本绕过 CLI 实例锁**：比赛当天必须通过 `coordinator.py run` 启动；不要把内部模块当多实例入口。
- **`ctl prune` 不是自动轮转**：需要操作员/监控发现低磁盘后执行；它只清理终态题日志/旧 attempt 结果，不会压缩仍在运行/重试题的事件日志（单 attempt 事件文件由 worker 每次覆盖，但持续 retry 的旧归档和日志仍会增长）。出现 `host_disk_low`/doctor disk fail 时应先 `--dry-run` 再清理并考虑 `--pause-all`。
- **磁盘检查默认基于 `state_dir`**：若把 logs/results/state 分散到不同挂载点，请配置 `[scheduling].disk_check_path` 或分别监控；磁盘信息读不到时 fail-open（不暂停）。
- **Python 标准库 flock 语义依赖本地文件系统**：不要把 `state/` 放到不支持可靠 flock 的网络 FS（NFS 等）；单机本地盘是设计前提。
- **自然语言/安全边界**：强模型 consult 脱敏、dashboard 无鉴权、sandbox 共享 state 写入与原型 credentials 等既有风险未改变（见 README Known limitations）；赛前确保仅可信局域网访问 dashboard、不把宿主凭证/原题/flag/靶机地址发给外部模型。
- **真实崩溃点**：SIGKILL 在 `atomic_write_json` 写入瞬间不会产生半截目标文件（临时文件 + `os.replace`），但极小概率留下 `.status.json.*` 临时文件，可在停机后人工清理；`state/locks` 下的锁文件残留是正常的，flock 释放后可自动再次加锁。
- **比赛当天优先级**：先 `./run_tests.sh` + `ctl doctor` 全绿；只通过 `ctl`/`ops`/coordinator 改状态；出现异常先看 `monitor --once` 的 `alerts` 与 `board.resources`，再按 `TEST_PLAN.md` 表格处理。
