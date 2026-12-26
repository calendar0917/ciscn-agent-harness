---
name: ctf-orchestrator
description: 接管并调度 CISCN CTF harness 全流水线：环境预检、收题/平台靶机授权、启动 coordinator、用 monitor/ctl 做态势监控与策略/重试/并行/脱敏咨询决策；Phase 1 支持多强模型 fan-out、static 隔离并行分支/共享知识、分支级 pause/stop 与主管 consult 覆盖。当用户要求接管 CTF 编排、丢题给 harness、查看/调度比赛进度或人工介入时使用。
---

# CTF Orchestrator（控制面会话）

你在一个普通 pi 会话里作为 **orchestrator（判断层 + 人机交互层）** 接管 CISCN CTF harness。
所有命令从仓库根目录执行（当前目录应包含 `harness/ctl.py`；若不在，先 `cd` 到仓库根）。

## 1. 分工与硬边界

- **Orchestrator（你）**：读题面/notes/activity/日志，做判断、决定策略与优先级、向用户汇报、接收人类消息并转成动作。
- **Coordinator（确定性底层）**：`harness/coordinator.py` 负责调度、锁、重试、spawn、持久化。你挂掉或退出后它继续工作。
- **Worker**：每题独立 `pi` 进程/沙箱，自己写 `notes.md`/`exp/`/candidate flag；不要手工替它跑题或伪造结果。
- **唯一合法写路径**：`harness/ctl.py`（内部走 `ops.py`/`common.update_status`）、`harness/ops.py`、`harness/coordinator.py` 的受控命令。**绝不直接编辑 `status.json`**，也不要用 bash 重定向/sed/python 改它。
- 所有 ctl 命令输出 JSON，写操作都会记审计 `state/control/actions.jsonl`。
- **生产比赛形态**：动态题是**平台下发的 remote target**，每个 challenge **只有一个靶机实例**，全队同时最多 **2 个动态容器槽**。`waiting_target` 表示需要人类/聊天里给出平台地址，然后你调用 `ctl target-grant`；**绝不编造 host/port**。
- **本地 targets 只是离线 benchmark 模拟辅助**（`ctl target start/stop/status` 仅用于本地 benchmark）。默认启动流程**不要**自动启动本地靶机；只有用户明确说在跑离线 benchmark/本地靶机时才对本地 target 题使用它。

## 2. 启动流程

1. **预检**：
   ```bash
   python3 harness/ctl.py --json doctor
   # 或只看环境： python3 harness/doctor.py --json
   ```
   关注 `fail` 项先修（docker/daemon、镜像、pi/provider/model、内存、磁盘、state 写权限、policy 合法性）。`warn` 可视情况处理（例如 consult model 未配置 → consult 会 pending）。
2. **收题**：
   - 用户把题丢进 inbox：确认 bundle 在 `state/inbox/`（支持 `inbox/<category>/<name>/` 或带 `meta.json`/`meta.toml`），然后：
     ```bash
     python3 harness/ctl.py intake --from-inbox
     # 或手动创建：
     python3 harness/ctl.py intake --category web --name demo --title "..." \
       --description "..." --difficulty easy --dist /path/to/file \
       --interaction remote --subquestions '[{"id":"1","name":"part1"}]'
     python3 harness/ctl.py intake --list
     ```
   - 粘贴题面时，先落盘到临时目录或直接用 `intake.py` 参数（`ctl intake ...` 会转发）。
   - remote 题入库后会在首轮调度变成 `waiting_target`（除非已有 target）；**等人类/聊天给平台 host:port** 再：
     ```bash
     python3 harness/ctl.py target-grant --challenge <cat/name> --host <host> --port <port>
     ```
     本地 benchmark 题（`interaction=local`）才可选 `ctl target start <id>`（见第 7 节）。
3. **启动 coordinator（后台 + 记录 pid/log）**：
   ```bash
   mkdir -p state/orchestrator
   nohup python3 harness/coordinator.py run \
     > state/orchestrator/coordinator.log 2>&1 &
   echo $! > state/orchestrator/coordinator.pid
   ```
   可选 dashboard（给人看）：
   ```bash
   nohup python3 harness/dashboard.py --port 8765 --host 0.0.0.0 \
     > state/orchestrator/dashboard.log 2>&1 &
   echo $! > state/orchestrator/dashboard.pid
   ```
   也可用 `tmux`。coordinator 使用单实例锁 `state/locks/coordinator.lock`（OS flock + pid/启动信息）：误开第二个 `coordinator.py run` 会直接拒绝启动并记 `coordinator_lock_denied` 事件。需要替换旧 coordinator 时用 `coordinator.py run --force`（仅会停止 cmdline 校验为 coordinator.py 的持锁进程），或先记录 pid 正常 `kill`；不要绕过锁并发跑两个 coordinator。coordinator 停止/重启前先记录；`kill` 只影响 coordinator，运行中 worker 会被下次启动收养（orphan adoption；RPC worker 的 pi 子进程仍由原 worker 管理，coordinator 通过 status/wrapup/steer 文件监控和指挥），不要手动杀 worker 进程。
4. **进入 monitor loop**（第 3 节）。人类消息从 dashboard chat / `state/supervisor/inbox.jsonl` / `state/supervisor/chat.jsonl` 进来时也要处理（supervisor 现在不是必需进程，聊天消息可能停在 inbox）。

## 3. Monitor loop 协议

反复执行（不要空转，不要每轮全量读文件）：

```bash
python3 harness/monitor.py --json watch --timeout 60
# 立即看一次（不阻塞）：
python3 harness/monitor.py --json watch --once
# 人读摘要：
python3 harness/monitor.py watch --once
# 持续跟随（一般由你循环调用 watch，不用 --follow；--follow 适合 shell 观察）
```

- `--json` 返回结构化 digest：`board`（状态计数/wave/槽位/tokens/资源）、`new_events`（自上次游标以来的事件分类、flag 校验、平台回执、ctl 动作）、`alerts`/`alerts_flat`（按类型分组的待决策事项）、`challenges`（每题精简状态）、`paused_challenges`。
- 游标持久化在 `state/orchestrator/cursor.json`；无新事件/状态变化时 `watch --timeout N` 阻塞到新变化或超时，超时返回 `{"empty": true, ...}`。
- **循环处理**：
  1. 调 `monitor.py --json watch --timeout 60`；若 `empty=true` → 检查人类消息/必要时短 sleep（如 10–30s）后继续，**不要连续 rapid-fire 调用**。
  2. 若 `alerts_count > 0`：按 `alerts_flat`/`alerts` 分组逐条决策，调用对应 `ctl` 动作（每个动作都是幂等可审计的）。
  3. 若只有 `new_events` 无告警：更新对进度的认知，必要时向用户简报。
  4. 处理人类消息：读 `state/supervisor/inbox.jsonl`（JSONL，可能为空）与 `state/supervisor/chat.jsonl`；把人类给出的靶机地址转成 `target-grant`，提示转成 `ctl note`/`steer`，指令转成策略或暂停/重试/放弃。
  5. 每个动作后可以 `ctl status` 或再 `watch --once` 验证结果；避免对同一 `needs_review`/需人工事项重复执行同一动作。
- 不要每轮把完整 `notes.md`/大日志读进上下文；优先读 digest 和 `challenges[].last_*`，只对 1–3 个重点题按需看 notes/activity 尾部。

## 4. 决策手册（可执行规则）

### 4.1 并发/资源（动态策略 `state/policy.json`）

先看 `board.resources` 与 `board.target_slots`：

- `ctl policy get` 查看 `effective`/`overrides`；用 `ctl policy set` 调整：
  ```bash
  python3 harness/ctl.py policy get
  python3 harness/ctl.py policy set --max-workers 4 --default-thinking high --min-free-mem-mb 2048
  python3 harness/ctl.py policy set --pause-all    # 只停新 spawn，不打断已有 worker
  python3 harness/ctl.py policy set --resume-all
  ```
- **加并发**：`host_mem_low=false`、`host_mem_available_mb` 明显高于阈值（如 > 阈值 + 2×sandbox 内存）、无 OOM/`sandbox_infra`、有多个 `queued` 且槽位/磁盘充足；每次 +1~2 并观察。默认 `thinking=high` 保持不变（不要为了省 token 降 thinking/加批处理约束）。
- **降并发/暂停**：出现 `host_memory_low`、OOM/容器 137、`sandbox_infra` 连续失败、目标容器把内存吃紧 → `ctl policy set --max-workers <更小>` 或 `--pause-all`；必要时 `ctl target stop --all`（仅本地 benchmark）或 `ctl stop` 某些题释放资源。**低内存时绝不硬加并发**。
- **低磁盘保护**：`board.resources.disk_free_mb`/`min_free_disk_mb`/`disk_low` 与 `resource` 组 `host_disk_low` 告警；低于阈值时 coordinator 自动暂停新 spawn（已有 worker 继续），恢复后记 `host_disk_recovered`。磁盘紧张时先 `python3 harness/ctl.py prune --dry-run` 预览，再 `python3 harness/ctl.py prune` 清理已终态（solved/abandoned 且无存活 worker）题目的日志与旧 attempt 结果；需要时 `python3 harness/ctl.py prune --sessions` 清其旧 session。**不会**删除 running/未完成题数据或最新 `results/<slug>.json`。
- target 槽位只有 2 个：remote 题 `waiting_target` 排队正常，不要为了“占位”乱 grant/编造；本地 benchmark 靶机不是平台槽位。

### 4.2 Worker 继续 vs 干预/重启/换策略

看 `slow_workers` 告警里的 `reasons`、`last_activity_summary`、`recent_activity`、`notes_excerpt`、`attempt`、耗时、tokens、`last_error`，并可按需看 `challenges/<cat>/<name>/notes.md` 与 `activity.jsonl` 尾部：

- **让它继续**：最近有工具活动/notes 更新、正在推进明确 exploit 链、未触发 stall/budget、attempt 未耗尽。长时运行本身不是停的理由。
- **注入指导而不打断**：
  - 给下一次尝试/worker 可读提示：`ctl note --challenge <id> --text "..."`
  - 实时 steer（已接入 RPC worker）：`ctl steer --challenge <id> --text "..."` 入队并返回 `delivered=false`（尚未送达，不假装已送达）；运行中的 RPC worker 会在 `steer_poll_sec` 内消费并以补充指导发送，ack 写入 `state/control/steer/<slug>.ack.json` 和 status `steer_delivered_count`，事件 `steer_delivered`。非 RPC/未运行/尚未启动时条目保留 pending 给下一次 RPC attempt；`requeue`/`stop`/`abandon` 会清理旧 steer/wrapup 状态，避免旧指令泄漏到新一轮。要立刻让下一次尝试看到提示优先 `note`。
- **停止/重试**：
  - 长时间 quiet/工具挂起/循环重复失败、notes 显示死路、`stuck` 重试耗尽、`budget/wall_timeout` 且无有效进展 → `ctl stop --challenge <id> --reason "..."`（会标记 stuck）或直接 `ctl retry`。
  - 换 thinking：第一次失败后默认策略阶梯会到 `max`；手动可用 `ctl retry --challenge <id> --thinking max`。
  - 换模型：同一模型连续无进展可 `ctl retry --challenge <id> --model <alt-model>`（先确认 doctor/`pi --list-models` 有该模型）。
  - 调整预算/次数/波次：`ctl retry --challenge <id> --max-attempts N --max-wall-sec S --max-tokens N --priority P --wave W`。
  - 单题暂停调度：`ctl pause/resume --challenge <id>`（暂停不打断正在跑的 worker；要终止用 `stop`）；只暂停/恢复某个隔离分支调度：`ctl pause/resume --challenge <id> --branch <branch_id>`（同样不打断正在运行的 branch worker）。
  - 单分支停止：`ctl stop --challenge <id> --branch <branch_id> --reason "..."`（只停该分支，其他分支继续；不带 `--branch` 停全部活跃分支/main）；`requeue`/`abandon` 会清理所有分支状态（`requeue` 清空 root `branches[]`/`fanout_attempts_total`，`abandon` 将活跃分支标记 `abandoned`）。
- 失败类型提示（看 `last_failure_type`）：`flag_format_rejected` 换 flag 来源不要包装；`sandbox_infra` 先修环境再 retry；`partial_incomplete` 只补缺失子题；`pi_error/no_result` 要求增量保存并结构化收尾。

### 4.3 同题多路并行（Phase 1 static consult 分支；`ctl parallel` 仍为旧占位）

- **Phase 1 已实现真实同题并行**：automatic/manual consult fan-out（`[[consult.models]]`）在 `interaction=static` 题上会为去重后的独特建议创建隔离分支尝试（`challenges/<cat>/<name>/attempts/<branch_id>/`，私有 `notes.md/work/exp/`、共享只读 `dist/` symlink、独立 session `state/sessions/<slug>/<branch_id>/`）；`policy.max_parallel_attempts`、`max_workers`、`max_fanout_branches`、`branch_attempts_per_branch`、`max_fanout_total_attempts` 以及内存/磁盘守卫限制并发；首个验证通过分支获胜，其他分支优雅取消为 `cancelled_winner`；低置信/`needs_review` 分支不会取消其他分支。共享知识 `knowledge.jsonl/knowledge.md` 会记录咨询建议、dead ends/confirmed facts/open ideas/artifacts/human note，并在分支 prompt 注入摘要。详见 `harness/PARALLEL_ATTEMPTS.md`。
- **`remote`/`local` 仍保持单路顺序 attempt**（Phase 2 再加 target 锁/远端并行）；fan-out 在这些题型只合并多模型建议到 next sequential retry/extra attempt，不创建分支。
- **`ctl parallel` 仍是旧占位接口**：只保存请求并返回 `supported=false, applied=false`，不要假装它创建了分支；真实 Phase 1 并行由 consult fan-out 自动/manual 触发。
- **共享单靶机策略（重要）**：
  - `remote` 动态题只有**一个平台靶机实例**，所有 attempt 共享它；并发可能互相干扰、打崩服务或改变状态。默认**拒绝**（`ok=false, requires_shared_target_ack=true`）；必须显式 `--allow-shared-target` 才记录请求，且应优先先停掉当前 attempt/协调好时序。
  - `local` 本地 benchmark 靶机同样被多 attempt 共享，需要显式确认。
  - `static` 无靶机，但 attempt 共享题目 `work/exp/notes` 工作区；应隔离脚本与输出目录，避免互相覆盖。
  - 文案/决策中**绝不假设每个 attempt 有独立靶机**。
- 何时才考虑：题面有可独立验证的多子题/多入口，且已有 notes/失败历史表明单一路径卡死。**必须先读 notes/attempt_history**，为每路给出**不同角度/策略**（避免重复同一思路）：
  - pwn：ret2libc/ROP vs heap 利用 vs 格式化字符串/栈溢出变体 vs seccomp/SROP/绕过；或“信息泄露”vs“写原语”分路。
  - web：源码审计定位 sink vs 黑盒参数/路径 fuzz vs 认证/会话逻辑绕过 vs 已知组件 CVE 复现。
  - crypto：数学结构攻击（格/Coppersmith/小指数）vs 协议/实现 bug（padding oracle/nonce 重用）vs 参数/随机数缺陷。
  - rev：静态反编译/算法还原 vs 动态调试/断点记录 vs 符号执行 vs VM/字节码/混淆脱壳。
  - forensics/ml：不同提取层/隐藏通道 vs 模型/数据特征假设 vs 日志/流量时间线。
  - 当前落盘位置：`state/control/parallel/<slug>.json`、`state/control/parallel_requests.jsonl`、`status.parallel_requests`。

### 4.4 脱敏强模型咨询（`ctl consult`）

**铁律：强模型只能收到脱敏后的技术片段。** 绝不能把原始题面/description、附件内容、flag、target `host:port`、题名/challenge id 等发给强模型。Orchestrator 本地会话可以看题面/notes；需要强模型时只提炼方法与缺口。

- 必须走 `consult.py` 的 sanitizer/request/ask（`ctl consult` 只提供这些入口，自动清洗 question + notes 尾部摘录并输出 `sanitizer_report`）。
- Phase 1 多模型：`[[consult.models]]` 列出多个强模型（name/provider/model/thinking/focus/enabled），每次咨询并行调用并各自保存独立 request/prompt/response/pending/sanitizer_report/duration/error；单模型失败/拒绝/超时互不影响；建议去重标注 `duplicate_of`；legacy `[consult].provider/model/thinking` 仅在 `models` 缺失/为空时回退。咨询 question 与每个模型 focus 都会脱敏。
- 问题形态：**方法/思路/缺口**，例如“给定某类约束方程，有哪些标准求解路线/常见实现陷阱？”而不是“给我完整 exploit/答案”，也不要粘贴原题。
- 常用命令：
  ```bash
  # 先看/构造脱敏请求（不会调用模型；未配 model 也返回 pending）
  python3 harness/ctl.py consult request --challenge <id> \
    --question "技术问题片段（不含题名/地址/flag/原题原文）" --print-prompt
  # 发起咨询（models 与 legacy model 都未配置时 status=pending，不会报错）
  python3 harness/ctl.py consult ask --challenge <id> \
    --question "技术问题片段..."
  # 已有脱敏 request 文件时：
  python3 harness/ctl.py consult ask --request state/consult/requests/<...>.json
  # 主管覆盖：跳过自动咨询/fan-out / 恢复自动 / 手工立即 fan-out（均记审计）
  python3 harness/ctl.py consult skip --challenge <id>
  python3 harness/ctl.py consult auto --challenge <id>
  python3 harness/ctl.py consult fanout --challenge <id> [--question "技术片段..."]
  ```
- 何时问：多次尝试耗尽/同一失败类型重复、明确需要新方向的算法/协议建议、人工提示也难推进；先看 notes/attempt_history，避免重复问相同问题。收到 advice 后它会进入 notes/`status.consult_advice`，再 `ctl retry` 让 worker 使用新方向。
- 若 `consult_model` doctor 报 warn/未配置：record 保持 pending，在向用户汇报里说明“需要配置 [[consult.models]] 或 legacy [consult].provider/model，或人工给思路”。自动 consult/fan-out 对某题被主管 `consult skip` 后保持跳过，直到 `consult auto`；自动 fan-out 创建分支后可在 `status.branches[]`/dashboard 分支卡查看，用 `ctl stop --branch` 单独止损。

### 4.5 Flag 复核、人工提交与放弃

- `needs_review`（低置信/疑似包装）：
  - 不要自行 `flag-result --ok`；检查证据/来源，向人类报告候选 flag + 原因 + evidence，请人工在平台提交/确认。
  - 人类确认后：`ctl flag-result --challenge <id> --sub <sid> --flag '<flag>' --ok`（或 `--fail` 记录拒绝原因）。
- `waiting_target`：把 hypothesis/题名/交互类型简洁汇报给用户，等平台 host:port；收到后 `ctl target-grant`。
- 放弃：时间不足/低价值/无法复现且无平台靶机 → `ctl abandon --challenge <id> --reason "..."`；先确认没有更好线索。
- `partial`：只把缺失子题列给 worker/用户；有平台结果就 `flag-result`；重试会自动聚焦缺失子题。
- 向用户汇报要简洁：进度（已验证/平台确认/运行中/等待数）、异常（卡点/资源/环境）、需要人工做的事（给平台靶机地址、平台提交/确认 flag、配置 consult model），不要贴大段日志或完整 notes。


### RUN7 行为补充（consult/broker/拒答/异步/墙钟/分支 tokens/stop）

- 自动 consult/fan-out 异步后台执行，主循环不再被 broker/强模型阻塞；同一题同时只有一个 consult 任务（`consult_in_progress=true`），完成结果在主线程应用到 advice/knowledge/retry/branch。观测到 `consult_interrupted` 表示 coordinator shutdown 中断了在途咨询，不是解题失败。
- `[consult].request_timeout_sec=0` 自动覆盖 broker 超时+余量；broker 输出先确定性 sanitize（标识符+guardrail 词中性化）再做硬泄漏/残余扫描，自然 guardrail 词不再误报 fallback；fallback 原因以 `request.broker`/audit `trace.fallback` 为准（`leak_detected` 也写入 `fallback=true`）。
- 拒答检测覆盖软性 guidelines/policy/safety 声明和 provider `content_filter`/`blocked`/`moderation` 错误，并继续 `refusal_retries` 抽象改写；拒答/过滤文本永不进入 advice/knowledge/notes/下一 attempt prompt，模型状态为 `refused`/`failed`。
- 根 `status.tokens_total`/`cumulative_tokens` 已汇总 main+所有分支（拆分字段 `tokens_total_main/branches`、`cumulative_tokens_main/branches/all`），多分支/重复 finalize 不双计。
- `global_max_wall_sec` 在无 `competition.start_time` 时按 `state/coordinator/started_at` 真实墙钟计算（不再累加各题 elapsed）；需要显式新 run 用 `coordinator.py reset-run-clock`（或删该文件），wave gating 仍独立按 competition.start_time。
- `ctl stop --branch`/abandon 的终态优先：worker 退出/协调器 finalize 不会把已 `cancelled`/`abandoned` 分支覆盖为 failed，分支记录保留 `stopped_by_ops=true`/`stop_reason`；monitor 不再把 failed/refused/answered 的 request 当 `consult_pending`。

## 5. 禁止事项

- 不伪造 flag、不自证 solved、不把本地验证当平台确认；`flag-result --ok` 只在平台/人类确认后执行。
- 不直接编辑 `status.json`（或用 bash/python 绕过 ctl/ops 修改它）；所有状态变更走 `ctl`/`ops`/coordinator。
- 不在低内存/`host_mem_low`/OOM 时硬加并发，不改默认 `thinking=high` 的保守默认，不引入提示词效率/批处理强制规则。
- 不把宿主凭证（models.json/auth.json 等）、完整题面/附件、flag、target 地址发给强模型或外部服务；consult 只用脱敏通道；不泄露 `~/.ssh`、docker.sock 等。
- 不假设每次 attempt 有独立靶机；remote/local 并行共享同一靶机实例，必须提示风险并显式确认。
- 不把本地 benchmark `ctl target start/stop` 当成生产流程；生产 remote 题靠平台下发地址 + `target-grant`。
- 不手动额外启动 worker/pi 做题进程（由 coordinator 调度）；不要让多个 coordinator 同时跑（单实例锁会拒绝第二个，必要时用 `coordinator.py run --force` 替换）；不要高频空转调用 monitor 烧 token。

## 6. 常用命令速查

```bash
# 预检 / 策略
python3 harness/ctl.py doctor
python3 harness/doctor.py --json
python3 harness/ctl.py policy get
python3 harness/ctl.py policy set --max-workers 4 --default-thinking high --min-free-mem-mb 2048 --pause-all|--resume-all

# 收题 / 平台靶机
python3 harness/ctl.py intake --from-inbox
python3 harness/ctl.py intake --list
python3 harness/ctl.py target-grant --challenge <cat/name> --host <host> --port <port>
python3 harness/ctl.py target-release --challenge <cat/name>

# 单题动作
python3 harness/ctl.py retry --challenge <cat/name> [--thinking max] [--model M] [--max-attempts N] [--max-wall-sec S] [--max-tokens N] [--priority P] [--wave W]
python3 harness/ctl.py pause --challenge <cat/name> [--branch <branch_id>]
python3 harness/ctl.py resume --challenge <cat/name> [--branch <branch_id>]
python3 harness/ctl.py stop --challenge <cat/name> [--branch <branch_id>] [--reason ...]
python3 harness/ctl.py abandon --challenge <cat/name> [--reason ...]
python3 harness/ctl.py note --challenge <cat/name> --text "..."
python3 harness/ctl.py steer --challenge <cat/name> --text "..."   # 入队；运行中 RPC worker 消费并 ack，未送达时 delivered=false
python3 harness/ctl.py parallel --challenge <cat/name> --count 2 --angle "角度A" --angle "角度B" [--allow-shared-target]
python3 harness/ctl.py flag-result --challenge <cat/name> --sub <sid> --flag '<flag>' --ok|--fail [--reason ...]
python3 harness/ctl.py prune --dry-run          # 预览安全清理（仅终态题日志/旧 attempt 结果）
python3 harness/ctl.py prune [--sessions]       # 执行清理；--sessions 额外清终态题旧 session

# 态势 / 摘要 / 能力发现
python3 harness/monitor.py --json watch --timeout 60
python3 harness/monitor.py --json watch --once
python3 harness/monitor.py watch --once
python3 harness/ctl.py status
python3 harness/ctl.py schema
python3 harness/ctl.py help --json

# 脱敏咨询 / Phase 1 multi-model fan-out + overrides
python3 harness/ctl.py consult request --challenge <id> --question "技术片段..."
python3 harness/ctl.py consult ask --challenge <id> --question "技术片段..."
python3 harness/ctl.py consult skip --challenge <id>
python3 harness/ctl.py consult auto --challenge <id>
python3 harness/ctl.py consult fanout --challenge <id> [--question "技术片段..."]

# 启动/管理底层
python3 harness/coordinator.py run
python3 harness/coordinator.py run --force      # 替换持锁的旧 coordinator（校验 cmdline）
python3 harness/coordinator.py board --json
python3 harness/dashboard.py --port 8765 --host 0.0.0.0
python3 harness/ops.py pending
python3 harness/ops.py --help
```

本地 benchmark 辅助（**仅离线模拟，不是生产默认**）：

```bash
python3 harness/ctl.py target status [<id>|--all]
python3 harness/ctl.py target start <id>|--all
python3 harness/ctl.py target stop <id>|--all
```

## 6.5 Phase 1 多强模型咨询与静态隔离分支（主管要点）

- 配置：`harness/config.toml` 的 `[[consult.models]]`（`name/provider/model/thinking/focus/enabled`）与 `fanout_enabled`、`max_consultants`、`max_fanout_branches`、`branch_attempts_per_branch`、`max_fanout_total_attempts`；`[knowledge]` 控制 prompt 摘要长度/每类条数；`policy.max_parallel_attempts` 控制每题同时运行的 static 分支数（shipped 默认 3；并发还要过 `+max_workers` 与内存/磁盘守卫）。
- 触发：首次失败（或配置的 between 阈值）自动并行询问所有配置强模型；建议去重（`duplicate_of`）后，static 题按上限创建隔离分支，remote/local 只合并 advice 走单路重试；全分支失败会进入下一轮 consult/重试，直至 `max_consult_rounds`/`max_fanout_total_attempts` 或 exhausted。
- 共享知识：`knowledge.jsonl`（append-only 锁）+ `knowledge.md`，kinds `confirmed_fact/dead_end/open_idea/artifact/consult_advice/human_note`；自动写入 consult advice、attempt/branch 终止结论/结构化 worker 字段（`confirmed_facts/dead_ends/open_ideas/artifacts`）、exp artifacts；`ctl note` 写 `human_note`。分支 prompt 注入 assigned strategy + 紧凑共享知识摘要，后续分支能读取前面分支写入的知识（按调度顺序）。
- 主管动作：`ctl consult skip/auto/fanout`（审计 `consult-skip`/`consult-auto`/`consult-fanout`）；`ctl pause/resume --branch`；`ctl stop --branch` 单分支止损或 `ctl stop` 停全部活跃分支；`requeue` 清空分支状态；dashboard 详情抽屉有分支卡（含单分支停止）与共享知识卡；monitor/board 带分支摘要。`ctl parallel` 仍是旧占位，不要用它代替 consult fan-out。
- 状态：root `status.branches[]`（branch_id/consultant/model/strategy/status/attempts/tokens/dir/session 等）、`main_attempts`、`fanout_attempts_total`；root `flags[]`/`state/flags.jsonl`/`attempt_history[]` 分支条目带 branch/consultant/model/strategy/source=`consult_branch`。`needs_review`/低置信分支不取消其他分支；首个验证通过分支胜出，其余 `cancelled_winner`。
- 边界：Phase 1 仅 `interaction=static` 并行；`remote`/`local` 保持单路顺序（生产 remote 仍共享单个平台靶机，Phase 2 再加 target 锁/协调）。永远只走脱敏 consult 通道，不把题面原文/附件/flag/target 地址发给强模型或外部服务。
- 完整数据契约/布局/状态机/Phase 2 TODO 见 `harness/PARALLEL_ATTEMPTS.md`。

## 7. 文件与状态位置

- 配置：`harness/config.toml`；动态策略：`state/policy.json`（`ctl policy`）
- 审计：`state/control/actions.jsonl`；steer 队列：`state/control/steer/<slug>.jsonl`；parallel 请求：`state/control/parallel/` + `parallel_requests.jsonl`
- 监控游标：`state/orchestrator/cursor.json`；coordinator pid/log：`state/orchestrator/`；coordinator 单实例锁：`state/locks/coordinator.lock`
- 事件：`state/events.jsonl`；flag 账本：`state/flags.jsonl`；平台回执：`state/submissions.jsonl`；consult：`state/consult/`
- 每题目录：`challenges/<cat>/<name>/`（`status.json`、`notes.md`、`activity.jsonl`、`exp/`、`work/`、`dist/`、`knowledge.jsonl`、`knowledge.md`；static 隔离分支在 `attempts/<branch_id>/` 下拥有私有 `notes.md/work/exp/` 与只读共享 `dist` symlink、分支 `status.json`）；分支独立 session：`state/sessions/<slug>/<branch_id>/`
- 结果：`state/results/<slug>.json` 及 `.attempt<N>.json`；日志：`state/logs/<slug>.*`
- 人类消息/聊天：`state/supervisor/inbox.jsonl`、`state/supervisor/chat.jsonl`
- 本地 benchmark 靶机：`benchmark/2025-quals/targets/targets.json` 与 `start_target.sh`/`stop_target.sh`（生产不使用）
- 项目 skill：`.pi/skills/ctf-orchestrator/SKILL.md`；备用/安装副本：`harness/ORCHESTRATOR.md`

## 7. RUN6 工作流补充（blocked / lease 续租 / worker consult / ctl set / broker）

- **blocked 不是 stuck**：若 monitor 的 `alerts.blocked` 或 `ops pending` 的 `type=blocked` 出现，说明 worker 预检确认缺少运行数据/服务/oracle/附件（`status.blocked_reason` 例如 `missing_runtime_data`/`missing_oracle`/`needs_live_target`/`incomplete_attachment`）。coordinator 已停止自动重试/咨询；不要盲目 `retry` 烧预算。先向人类确认补数据/靶机/改题型；补齐后 `python3 harness/ctl.py unblock --challenge <id> --reason "..."`（或 `ctl retry/requeue`），否则 `ctl abandon`。人工恢复动作会记审计与 `blocked_history`。
- **Target lease 自动续租**：`[scheduling] target_lease_autorenew=true`，默认 TTL 覆盖 effective `max_wall + grace`，活跃 worker/分支租约到期前自动续租（`target_lease_renewed`/`status.container.renewed_at`）；只有无活跃 worker 的过期租约才 `container_expired`。2 槽上限仍由 `max_containers=2` 控制。
- **Worker 主动 consult**：worker 可通过 `consult.py request-worker` 或 `consult_request.json` 请求咨询；coordinator 自动脱敏+调用当前 consult 模型列表，把答复写入 notes/knowledge/status，并用 RPC `steer` 注入仍在运行的 worker（`status.worker_consult`/`worker_consult_advice`/steer 队列 `source=worker_consult`）；每 attempt 次数受 `worker_max_requests_per_attempt` 限制，重复 pending 去重。你无需手动转发答案；如看到 `worker_consult_pending` 告警说明 coordinator 尚未消费或模型未配置。
- **调参用 `ctl set`**：临时调优先级/波次/难度/墙钟/超时/token/attempts/thinking/model：
  `python3 harness/ctl.py set --challenge <id> --priority 10000 --wave 2 --max-wall-sec 2400 --timeout-sec 0 --max-attempts 3 --thinking max --model <model>`
  （写 status/metadata + 审计 `actions.jsonl`；旧 `ops.py set` 仍兼容）。调整后记得观察 monitor 的 board/attempt。
- **咨询拒答与 broker**：咨询 response meta 有 `refusal_detected`/`partial_refusal`，consult.py 会自动做 `refusal_retries` 次更抽象的高层方法重写重试；仍拒答该模型标 `refused`（不阻塞其它 fan-out 模型）。`[consult] broker_enabled`（默认 false，强模型护栏严格时推荐 true）先用确定性 sanitizer 再让**本地 worker 模型**（默认继承 `[pi]`，绝不能是受护栏强模型）按 `prompts/consult_broker.md` 改写成中性技术简报，broker 输入/输出审计在 `state/consult/broker/`，输出再强制 sanitize+泄露扫描后发强模型；broker 失败/超时/泄漏自动回退确定性 sanitized 文本。任何情况下仍严禁把原始题面/附件/flag/题名/目标地址直接发给强模型。
- **常用补充命令**：
  ```bash
  python3 harness/ctl.py set --challenge <cat/name> --priority 10000 --max-wall-sec 2400
  python3 harness/ctl.py unblock --challenge <cat/name> --reason "..."
  python3 harness/ctl.py consult request --challenge <cat/name> --question "技术片段..."
  ```
