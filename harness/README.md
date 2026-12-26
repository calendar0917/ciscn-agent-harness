# CTF Harness

Deterministic orchestration layer for an 8-hour, 63+ challenge CTF (2 dynamic
slots globally, blood-based scoring). Coordinator state lives on disk (SQLite +
JSONL); each challenge is solved by an independent headless `pi` process in its
own working directory.

Runtime directories `challenges/` and `state/` are gitignored. All harness code
and configuration live under `harness/`; pure Python stdlib (Python >= 3.11),
`uv` optional.

## Default launch (supervisor NOT required)

Default competition/day-to-day operation only needs **coordinator + dashboard**.
`supervisor.py` is **optional / not required**: it is never started automatically
and the coordinator/worker retry/consult pipeline does not depend on it. A human
(or an ordinary interactive `pi` session) can act as global manager using
`ops.py` and `coordinator.py board --json`:

```bash
# Minimal default: 2 processes (from repo root)
python3 harness/coordinator.py run
python3 harness/dashboard.py --port 8765 --host 0.0.0.0

# Read-only global management from a human shell / pi session:
python3 harness/coordinator.py board --json
python3 harness/ops.py pending
python3 harness/ops.py requeue --challenge cat/name --thinking max --priority 50
python3 harness/ops.py note --challenge cat/name --text "human hint"
# Optional (NOT required): persistent advisory agent
# python3 harness/supervisor.py
```

## Terminology

- **sandbox** — the execution Docker container that runs an agent/worker
  (`ciscn/<category>` image, configured by `[sandbox]`). This is *not* the
  challenge target instance.
- **target** — a live challenge instance/address granted by the platform/operator.
  Target slots are only allowed for challenges whose `interaction` is `remote`.
- Legacy "container" names/fields (`ctr-acquire`, `ctr-release`, `ctr-list`,
  `status.container`, `containers` SQLite table) are retained as compatibility
  aliases for the target lease pool.

## Architecture

```
 ORDINARY pi SESSION + project skill (.pi/skills/ctf-orchestrator/SKILL.md)
   │  (judgement / human interaction; NOT a daemon; safe to close anytime)
   ├── monitor.py watch --json ──► state/orchestrator/cursor.json (read-only digest/alerts)
   ├── ctl.py ──► policy (state/policy.json), challenge actions, doctor, intake, sanitized consult
   │      ├── ops.py (locked status/ledger writes, submissions, pending)
   │      ├── consult.py (sanitized request/ask; NEVER raw statement/flag/target)
   │      └── state/control/actions.jsonl (audit), steer/parallel queues
   │
   ▼ (human drops challenge / grants platform remote target host:port)
 inbox/ or manual intake
   │  meta.json/toml + attachments
   ▼
 intake.py ──► challenges/<cat>/<name>/
                 ├── dist/            original attachments
                 ├── work/            unpacked / decompiled artifacts
                 ├── exp/             reproducible solve scripts
                 ├── notes.md         progress / assumptions (updated every step)
                 ├── activity.jsonl   append-only worker activity stream
                 ├── knowledge.jsonl  append-only shared knowledge (Phase 1)
                 ├── knowledge.md     rendered shared knowledge view
                 ├── attempts/<branch_id>/  isolated static parallel branch workspace (Phase 1)
                 │     ├── notes.md work/ exp/ dist -> ../../dist
                 │     └── status.json / activity.jsonl
                 ├── target_request.json  (remote only, when target not granted)
                 └── status.json      state machine + multi-flag progress + timing + branches[]
   │
   ▼
 coordinator.py (deterministic event loop; SQLite state/harness.db + JSONL)
   ├── reloads dynamic policy state/policy.json each schedule round
   ├── scheduler: wave gating, priority, max_workers, pause_all, host memory guard, remote target gating
   ├── spawn worker.py per challenge ──► sandbox container: persistent pi --mode rpc session (cwd=challenge dir)
   │      │   (docker run -i; stdin/stdout JSONL; get_state handshake -> prompt/steer/abort; legacy --mode json when rpc_enabled=false)
   │      └── host fallback only when [sandbox].enabled=false or on_failure=fallback_host
   │      ├── built-in tools: read, bash, edit, write, grep, find, ls
   │      ├── coordinator.py ctr-acquire / ctr-release (remote targets only)
   │      ├── consult.py request (sanitized consultant queue)
   │      ├── writes notes.md / activity.jsonl / exp/ / status.json
   │      └── per-question persistent session under state/sessions/<slug>/ (resumed across attempts)
   ├── Phase 1 static fan-out branches: parallel isolated attempts per consultant advice
   │      (scheduling limits policy.max_parallel_attempts + max_workers + memory/disk guards;
   │       first verified branch wins -> graceful cancelled_winner for others; shared knowledge)
   ├── finalize: regex-verify each candidate flag -> state/flags.jsonl
   │      multi-subquestion solved / partial (progress e.g. 3/6)
   ├── phase/heartbeat-aware stall detection + graceful wrapup (wrapup_grace_sec) before force kill
   ├── soft token/wall budgets + hard timeout + coordinator force-kill fallback (process group)
   ├── orphan live-worker adoption + graceful SIGINT/SIGTERM shutdown
   └── board CLI: python3 coordinator.py board [--json]
   │
 dashboard.py (local web console + SSE, separate process, read-only + ops.py actions)
   ├── /api/snapshot, /api/stream, /api/pending, /api/challenge/...
   ├── /api/chat, /api/chat/send  ──► state/supervisor/chat.jsonl + inbox.jsonl
   └── renders chat panel, pending queue, challenge list/drawer, events feed

 supervisor.py (OPTIONAL legacy advisory agent; NOT required; not started by coordinator)
   └── old daemon-style supervisor; the recommended production form is the ordinary
       pi session + ctf-orchestrator skill above (monitor/ctl + coordinator only)
```

`state/` layout (runtime):
- `locks/coordinator.lock` — coordinator singleton lock (flock + pid/started_at/config JSON; second `run` is refused; `run --force` stops a verified existing coordinator)
- `policy.json` — dynamic control-plane policy overrides (`ctl policy`; see contract below)
- `control/actions.jsonl` — audit log of all mutating `ctl.py` actions
- `control/steer/<slug>.jsonl` + `<slug>.ack.json` — queued steer instructions + worker delivery/applied ack sidecar
- `control/wrapup/<slug>.json` — coordinator -> RPC worker graceful wrapup request
- `sessions/<slug>/` — persistent per-challenge pi session directory (survives attempts/sandbox cleanup); branch sessions use `sessions/<slug>/<branch_id>/` with `--session-id ciscn-<slug>__<branch_id>`
- `control/parallel/` + `parallel_requests.jsonl` — placeholder `ctl parallel` requests (Phase 1 real parallelism is consult fan-out branches; `remote`/`local` remain sequential)
- challenge-level shared knowledge: `challenges/<cat>/<name>/knowledge.jsonl` (append-only locked) + `knowledge.md` (atomic rendered view)
- `orchestrator/cursor.json` — monitor byte offsets + state signature (only monitor write)
- `harness.db` — SQLite target/container leases (`containers` table)
- `flags.jsonl` — append-only local flag verification ledger (valid + rejected)
- `submissions.jsonl` — append-only platform submission receipts written by `ops.py`
- `platform/` — host-only platform-ops state (directory 0700): `cookies.json` / `adapter.json` /
  `containers.json` / `submissions.json` / `challenges.json` / `actions.jsonl` / `discover/`;
  credential files 0600, redacted, never exposed to sandbox/consult; masked out of worker sandbox
- `events.jsonl` — coordinator lifecycle events
- `logs/<cat>__<name>.prompt.md` — exact worker prompt
- `logs/<cat>__<name>.events.jsonl` / `.stderr.log` / `.worker.log`
- `results/<cat>__<name>.json` — parsed pi result (usage, stop reason, tool counts, structured output)
- `consult/requests/*.json|*.prompt.txt`, `consult/pending.jsonl`, `consult/responses/`
- `supervisor/inbox.jsonl` — human messages queued for the supervisor (cleared on consume)
- `supervisor/chat.jsonl` — `{ts, role: human|supervisor|system, text, kind}` transcript
- `supervisor/decisions.jsonl` — audit log of each wake/judgement/action (incl. tool calls)
- `supervisor/status.json` — heartbeat/RPC/session status for the dashboard
- `supervisor/cursor.json` — `events.jsonl` byte cursor (no duplicate wakes)
- `supervisor/pi-sessions/` — persisted pi RPC session (resumed across restarts)
- `supervisor/system_prompt.md` — rendered `prompts/supervisor.md` with concrete paths
- `supervisor/pi-stderr.log` — pi RPC diagnostics (never parsed as protocol)

## Modules and files

| File | Purpose |
|---|---|
| `config.toml` | Provider/model, timeouts, budgets/stall, concurrency, target limits, waves, priority, retry thinking, flag regex/prefix, consult, proxy. |
| `common.py` | Config/path helpers, atomic status read-modify-write with file locks, metadata/flag normalization + legacy migration, activity/JSONL helpers, notes compaction, flag format verification. |
| `intake.py` | Create challenge layout/status/notes from flags or `--scan-inbox`. Reads/writes `interaction`, `subquestions`, `python_env`; auto-detects `work/.venv/bin/python`. |
| `coordinator.py` | Event loop, wave/priority scheduling, worker lifecycle + stall/budget/hard timeout, remote target assignment + SQLite lease pool, multi-flag verification ledger, orphan adoption, board, target CLI; Phase 1 multi-model consult fan-out, static isolated parallel branch lifecycle/cancellation, shared knowledge auto-writes, branch recovery. |
| `worker.py` | Builds interaction-trimmed prompt (branch strategy + compact shared-knowledge summary included; agent never edits `status.json` directly; outcomes come from the final structured JSON block), runs persistent `pi --mode rpc` session (handshake/prompt/steer/abort, persistent session reuse, runtime-only phase/heartbeat status via `common.update_status_runtime`, graceful wrapup with active-tool deadline extension) or legacy one-shot `--mode json` when `rpc_enabled=false`, streams events into `activity.jsonl`, consumes steer queue, enforces budgets/notes tracking, parses structured single/multi flag results (including optional `confirmed_facts/dead_ends/open_ideas/artifacts`), merges final result into `status.json` (branch runs use branch-local layout/artifact slug and fresh branch session). |
| `ops.py` | Operator CLI shared with dashboard (`target-grant`, `target-release`, `flag-result`, `stop [--branch]`, `requeue`, `note`, `abandon`, `set`, `pending`). Branch-aware stop/requeue/abandon cleanup; `note` also writes shared `human_note` knowledge. JSON-friendly stdout. |
| `platform_cli.py` | Host-only platform interaction/auto-submit CLI (JSON stdout, stdlib): cookie secure store (0700/0600 + redaction), configurable adapter (`state/platform/adapter.json`), probe HTML/JS/HAR discovery, challenges pull + intake, container request/status/release (2-slot limit + idempotent + `ops.py target-grant/target-release`), verified-flag submit with dry-run/`--apply` and `ops.py flag-result`, `sync`. Never prints cookie/token values; audits `state/platform/actions.jsonl`. |
| `monitor.py` | Read-only situation monitor + alert digest (`watch --json/--once/--timeout/--follow`), cursor in `state/orchestrator/cursor.json`. |
| `ctl.py` | Orchestrator control-plane CLI: dynamic policy, challenge actions, status/doctor/intake/target helper, sanitized consult, schema/help; audits to `state/control/actions.jsonl`. |
| `doctor.py` | Read-only environment preflight (docker/images/memory/disk/pi+models/tests/state dirs/policy/local targets) with pass/warn/fail + suggestions. |
| `ORCHESTRATOR.md` + `.pi/skills/ctf-orchestrator/SKILL.md` | Project skill for an ordinary pi session to take over and schedule the pipeline. |
| `PLATFORM_OPS.md` + `.pi/skills/platform-ops/SKILL.md` | Platform-ops design/security/adapter reference + project skill for an ordinary pi session to discover platform APIs, manage cookies/HAR, pull challenges, request/release dynamic targets and submit verified flags. |
| `supervisor.py` | Long-lived supervisor (总管) over a persistent pi RPC session: event/inbox/patrol wakes, merged summaries, RPC timeout/crash restart with session resume, chat/decisions/status files. Not started by coordinator. |
| `dashboard.py` + `static/` | Zero-dependency web console + SSE, pending queue, challenge drawer (Phase 1 branch card + shared knowledge card + per-branch stop), events, and supervisor chat panel (`/api/chat`, `/api/chat/send`). |
| `prompts/supervisor.md` | Supervisor system prompt: capability boundaries, allowed ops.py commands, forbidden actions, Chinese output format. |
| `consult.py` | Sanitizer + request builder for the anonymized consultant channel; supports `[[consult.models]]` multi-model config with legacy `[consult].provider/model/thinking` fallback, per-consultant requests/responses/pending metadata, refusal detection and advice dedup (`duplicate_of`). `ask` requires a configured model. |
| `prompts/base.md` + category playbooks | Rules/checklists. Live-target sections are marked `<!-- live:start -->...<!-- live:end -->` and stripped for `static`/`local`. |
| `tests/` + `run_tests.sh` | Offline unit/integration tests using fake `pi`/consult executables (no tokens); `tests/test_parallel_attempts.py` covers Phase 1 fan-out/branches/knowledge. |
| `PARALLEL_ATTEMPTS.md` | Phase 1 design/data contract: multi-model consult, static branch layout/state machine, shared knowledge, controls/dashboard, Phase 2 boundaries. |
| `smoke_test.py` | End-to-end local smoke test (one short real pi call, resets gitignored runtime state). |

## Platform Ops（平台自动交互 / 自动提交）

比赛平台接口未公开且各平台不同，平台交互由 `platform_cli.py` + 常驻普通 pi 会话的
`.pi/skills/platform-ops/SKILL.md` 负责（详见 **`PLATFORM_OPS.md`** 与 skill 文档）：

```bash
# 只读预检 / 状态（不打印 cookie 值，只显示存在/长度/过期/权限）
python3 harness/platform_cli.py doctor
# 安全导入 cookie（stdin/文件；目录 0700、文件 0600；输出/审计 redact）
python3 harness/platform_cli.py cookie import --file - --format header < /tmp/cookies.txt
# 发现接口（页面 HTML/JS 或浏览器 HAR；只抓同源脚本且不带 cookie）
python3 harness/platform_cli.py probe --url 'https://platform.example/challenges'
python3 harness/platform_cli.py probe --har /tmp/capture.har
# 导入/查看 adapter（adapter 禁止包含 cookie 值）
python3 harness/platform_cli.py adapter import --file /tmp/adapter.json
python3 harness/platform_cli.py adapter show
# 只读彩排：列表、拉题 dry-run、提交 dry-run
python3 harness/platform_cli.py challenges list
python3 harness/platform_cli.py challenges pull --no-intake
python3 harness/platform_cli.py submit-pending --dry-run
# 正式：拉题+intake、申请/释放容器（全队 2 槽，自动 target-grant/target-release）
python3 harness/platform_cli.py challenges pull
python3 harness/platform_cli.py container request --challenge web/demo
python3 harness/platform_cli.py container status --challenge web/demo
python3 harness/platform_cli.py container release --challenge web/demo
# 提交（默认 dry-run；--apply/--confirm 或 adapter allow_auto_submit=true 才发送；
# 回执自动 ops.py flag-result --ok/--fail；只挑 verified 且非 low/needs_review；幂等去重）
python3 harness/platform_cli.py submit-pending --dry-run
python3 harness/platform_cli.py submit-pending --apply
python3 harness/platform_cli.py sync --dry-run
```

安全边界：cookie/token 仅存宿主机 `state/platform/`（0700/0600，gitignore），绝不进入
sandbox worker / consult 强模型 / 日志 / 报告 / 事件 / adapter 明文；`worker.py` 的
sandbox 命令在 `state/platform` 上叠加空 tmpfs 掩码（容器内不可访问）。CLI 输出/错误/
审计/discover 对 cookie 与 CSRF token 做 redact；`actions.jsonl` 不含 cookie/token，
平台提交跟踪仅存 flag hash。验证码/2FA/登录失效/接口变更会返回 `needs_human` 并需人工
介入，不会误记为 flag 拒绝。

## Orchestrator / 控制面（普通 pi 会话 + skill）

最终形态：用户随便开一个普通 `pi` 会话，加载项目 skill `ctf-orchestrator`（`.pi/skills/ctf-orchestrator/SKILL.md`，pi 1.10 会从仓库内 `.pi/skills/` 发现；项目 skill 需要信任项目），就能用一条消息把题丢给它并接管整条流水线：收题 → 等待/授权平台 target → 后台启动 coordinator → 循环 `monitor.py watch` 读态势与告警 → 通过 `ctl.py` 做策略/重试/暂停/脱敏咨询/人工复核决策。

分工：

- **Orchestrator（普通 pi 会话 + skill）**：判断层 + 人机交互层，不在关键路径上；会话关闭/崩溃时 coordinator 与 worker 继续运行。
- **Coordinator**：确定性底层（锁、调度、重试、持久化），每轮重新读取动态 policy。
- **Worker**：每题独立 pi 进程/沙箱，只通过既有流程写 notes/activity/candidate flag。
- **唯一写路径**：`ctl.py` / `ops.py` / coordinator；agent 不直接改 `status.json`。所有 ctl 写动作记审计 `state/control/actions.jsonl`。

若某个环境没有从项目目录发现 skill：可把 `.pi/skills/ctf-orchestrator/SKILL.md`（或同内容的 `harness/ORCHESTRATOR.md`）复制到 `~/.pi/agent/skills/ctf-orchestrator/SKILL.md`，然后在普通 pi 会话里用 `/skill:ctf-orchestrator` 加载。项目 skill 发现路径参考 pi 文档的 `.pi/skills/` 与 `.agents/skills/`（本项目使用 `.pi/skills/`，避免同名冲突）。

### 一条消息丢题后的典型流程

```bash
# 1. 环境预检（只读）
python3 harness/ctl.py --json doctor

# 2. 收题（inbox 或 ctl intake 参数转发）
python3 harness/ctl.py intake --from-inbox
python3 harness/ctl.py intake --list

# 3. 生产比赛：remote 题等平台/聊天给出 host:port 后授权（每题只有一个靶机实例，全队最多 2 个动态槽）
python3 harness/ctl.py target-grant --challenge web/demo --host <platform-host> --port <port>
# 本地 benchmark 只是离线模拟辅助，不是生产默认；仅 benchmark 可用 ctl target start/stop

# 4. 后台启动 coordinator（记录 pid/log；dashboard 可选）
mkdir -p state/orchestrator
nohup python3 harness/coordinator.py run > state/orchestrator/coordinator.log 2>&1 &
echo $! > state/orchestrator/coordinator.pid

# 5. monitor loop（orchestrator 会话反复执行）
python3 harness/monitor.py --json watch --timeout 60
python3 harness/monitor.py --json watch --once
```

### `monitor.py`（态势与告警，只读）

```bash
python3 harness/monitor.py watch --json [--once] [--timeout SEC] [--follow]
python3 harness/monitor.py watch [--once]          # 中文可读摘要
```

- 游标持久化到 `state/orchestrator/cursor.json`（可配 `[orchestrator].cursor_path`）；只写游标文件，不改 status/challenges。
- digest 字段：
  - `board`: 状态计数、active_wave、运行数、verified_flags、平台确认数、tokens/时间、target 槽位（只读 SQLite lease）、`policy`、`resources`（host `MemAvailable`/阈值、sandbox 容器数、本地 benchmark 靶机状态/健康）。
  - `new_events`: 自游标以来的事件分类摘要（challenge/worker/flag/consult/resource/sandbox/control/other，过滤 `worker_started` 等噪音计数）、`flags` 验证账本、`submissions` 平台回执、`actions` ctl 审计。
  - `alerts` / `alerts_flat`: 按类型分组（`needs_review`、`stuck`、`waiting_target`、`slow_workers`、`resource`、`sandbox_infra`、`retry_exhausted`、`consult_pending`、`partial`、`todo`、`new_challenges`），每条带 `challenge_id` 与建议动作；`slow_workers` 附 attempt/耗时/tokens/最近 activity/notes 摘要/last_error。
  - `challenges`: 每题精简状态（status、attempts/max、elapsed、last_activity、last_error、flags 进度、interaction、next_retry_at、paused 等）。
- `--once` 立即返回完整 digest；默认 `watch` 若已有游标且无新事件/状态变化会阻塞轮询（`[orchestrator].watch_poll_sec`）直到新变化或 `--timeout`（默认 `watch_timeout_sec=60`）超时，超时返回 `{"empty": true, "timed_out": true, ...}` 空 digest，避免 agent 空转。`--follow` 持续输出（JSON 模式为每行一个 digest）。

### `ctl.py`（策略与动作控制面，JSON stdout）

```bash
python3 harness/ctl.py schema            # 或 help --json：能力自描述
python3 harness/ctl.py doctor            # 复用 doctor.py
python3 harness/ctl.py status            # 只读摘要（不移动 monitor 游标）

# 动态策略
python3 harness/ctl.py policy get
python3 harness/ctl.py policy set --max-workers 4 --max-parallel-attempts 1 \
  --default-thinking high --min-free-mem-mb 2048 --pause-all|--resume-all
python3 harness/ctl.py policy set max_workers=3 pause_all=false --unset min_free_mem_mb

# 单题操作
python3 harness/ctl.py retry --challenge cat/name [--thinking max] [--model M] \
  [--max-attempts N] [--max-wall-sec S] [--max-tokens N] [--priority P] [--wave W]
python3 harness/ctl.py pause --challenge cat/name [--branch b2-astra]   # 暂停调度/重试/branch spawn，不打断运行中 worker
python3 harness/ctl.py resume --challenge cat/name [--branch b2-astra]
python3 harness/ctl.py stop --challenge cat/name [--branch b2-astra] --reason "..."
python3 harness/ctl.py abandon --challenge cat/name --reason "..."
python3 harness/ctl.py note --challenge cat/name --text "..."   # 同时写入 shared knowledge human_note
python3 harness/ctl.py steer --challenge cat/name --text "..."
python3 harness/ctl.py parallel --challenge cat/name --count 2 --angle "A" --angle "B" [--thinking max] [--allow-shared-target]
python3 harness/ctl.py flag-result --challenge cat/name --sub <sid> --flag '<flag>' --ok|--fail [--reason ...]
python3 harness/ctl.py target-grant --challenge cat/name --host H --port P
python3 harness/ctl.py target-release --challenge cat/name
python3 harness/ctl.py prune --dry-run [--sessions] [--older-than-hours H]   # 预览安全清理
python3 harness/ctl.py prune [--sessions]                                     # 执行清理（仅终态题）

# coordinator 单实例锁：误开第二个会被拒绝；--force 停止校验过的旧 coordinator 后接管
python3 harness/coordinator.py run --force

# 收题 / 脱敏咨询
python3 harness/ctl.py intake --from-inbox     # 转发到 intake.py，--from-inbox -> --scan-inbox
python3 harness/ctl.py consult request --challenge cat/name --question "脱敏技术片段..." [--print-prompt]
python3 harness/ctl.py consult ask --challenge cat/name --question "脱敏技术片段..."
python3 harness/ctl.py consult ask --request state/consult/requests/<...>.json
python3 harness/ctl.py consult skip --challenge cat/name      # supervisor override: skip auto consult/fan-out (audited)
python3 harness/ctl.py consult auto --challenge cat/name      # restore automatic consult
python3 harness/ctl.py consult fanout --challenge cat/name [--question "..."]  # manual multi-model fan-out

# 本地 benchmark 辅助（仅离线模拟；生产 remote 靶机平台下发，不用这些命令）
python3 harness/ctl.py target start|stop|status <challenge-id|slug|--all>
```

- 所有命令输出 JSON；参数/未知 key 错误也返回 `{ok:false,error}`。写操作（policy set、retry/pause/resume/stop/abandon/note/steer/parallel/flag-result/target-grant/target-release/consult/intake/target start/stop/prune）追加审计记录到 `state/control/actions.jsonl`：`{ts, command, args, result}`（`prune --dry-run` 只读不审计）。
- 状态写入全部复用 `ops.py` / `common.update_status`（文件锁 + 原子替换）；worker 运行期 heartbeat/phase 使用 `common.update_status_runtime`，只合并白名单 runtime 字段并保留磁盘最新 `status`/`flags`/`verified` 等业务字段（同时检测外部无锁并发写入并重试），旧 session/agent 仍直接写 `status.json` 也不会被心跳覆盖。`retry` 扩展了 `--model/--max-attempts/--max-wall-sec/--max-tokens/--wave`，分别写入 status override / metadata。

#### 动态策略契约（`state/policy.json`）

- 路径：`[policy].path`（默认 `../state/policy.json`，即 `state/policy.json`）；文件内容为 JSON object，仅保存覆盖项（缺省键沿用 config 默认）。
- 允许键（未知 key 或类型/范围错误会报错，policy get/set 返回失败；coordinator 侧记录 `policy_invalid` 并忽略无效文件）：

| key | 类型 | 默认来源 | 生效行为 |
|---|---|---|---|
| `max_workers` | int >= 1 | `[scheduling].max_workers` | scheduler 并发 spawn 上限 |
| `max_parallel_attempts` | int >= 1 | `[policy].max_parallel_attempts`（shipped 3；代码缺省回退 1） | Phase 1：每个 static challenge 同时运行的隔离分支上限（超出排队）；`remote`/`local` 仍保持单路顺序 attempt，不受并行分支影响 |
| `default_thinking` | `off/minimal/low/medium/high/xhigh/max` | `[pi].thinking` (high) | 覆盖默认 thinking（attempt 1 及 `[scheduling].attempt_thinking[0]`；per-challenge override 仍优先）；worker 启动时也读取 policy |
| `min_free_mem_mb` | number >= 0 | `[scheduling].min_free_mem_mb` (2048) | 覆盖 host memory guard 阈值；0 禁用 |
| `pause_all` | bool | false | true 时停止新 spawn（不打断已有 worker）；现有 worker 继续监控/收尾；run_forever 继续轮询，恢复后继续调度 |

- Coordinator 在 `__init__` 以及每次 `schedule()`（每轮循环）重新读取并合并 policy；`board_data()` 暴露 `policy`。Worker 启动时同样应用 policy（保证 `default_thinking` 真正生效）。
- `ctl policy get` 返回 `effective` / `defaults` / `overrides` / `path` / `exists`；`ctl policy set` 支持 `--max-workers/--max-parallel-attempts/--default-thinking/--min-free-mem-mb/--pause-all/--resume-all/--unset KEY` 以及 `key=value` 位置参数。

#### 控制面接口行为（steer 已接入 RPC worker，parallel 仍为占位）

- **`steer`（实时指导，已接入 RPC worker）**：`ctl.py steer` 写入 `state/control/steer/<slug>.jsonl`（记录含 `id`、`ts`、`challenge_id`、`text`、`status:"pending_worker_rpc"`、`delivered:false`、`applied:false`），返回 `queued=true, delivered=false, applied=false, status="pending_worker_rpc"`、`ack_file`、`fallback_command`（不假装已送达）。运行中的 RPC worker 每 `[worker].steer_poll_sec` 轮询该队列，把未 ack 记录通过 RPC `steer` 作为**补充指导**发送（消息带 `[LIVE STEER ...]` 前缀，明确不是新任务/不覆盖原 prompt）；命令成功后写 ack 侧车 `state/control/steer/<slug>.ack.json` 的 `entries.<id>`：`{delivered:true, applied:true, status:"applied", delivered_at, applied_at, disposition}`，并在 status 更新 `steer_ack_file`/`steer_delivered_count`/`steer_last_delivered_at`、追加 activity `kind=steer` 与事件 `steer_delivered`。`ctl steer` 读取 ack 统计 `pending_count`/`delivered_count`；已 ack 条目不重复发送。若当前 worker 是 legacy `rpc_enabled=false` 或未消费（尚未启动/已结束），条目保留 pending 不丢失，下一次 RPC attempt 继续消费；同时保留 `ctl note` 退化路径。显式 `requeue`/`stop`/`abandon` 会清理该题旧 steer 队列/ack 与 wrapup 状态，避免旧指令泄漏到新一轮。
- **`parallel`（同题多路）**：当前 scheduler/worker 不支持并发同题 attempt，命令只保存请求到 `state/control/parallel/<slug>.json`、`state/control/parallel_requests.jsonl`、`status.parallel_requests`，返回 `supported=false, applied=false, scheduled=false`。**共享单靶机策略**：生产 `remote` 题每个 challenge 只有一个平台靶机实例，所有 attempt 共享同一 target，可能互相干扰/打崩/改状态；`remote`/`local` 默认拒绝（`ok=false, requires_shared_target_ack=true`），必须显式 `--allow-shared-target` 才记录请求并带强烈提示；`static` 无靶机但共享 challenge `work/exp/notes` 工作区。下一阶段 scheduler/worker 需支持同题多 attempt/隔离工作目录/共享 target 协调（互斥或只读探测）并消费该请求；当前不假设每 attempt 有独立靶机。
- **`consult`（强模型咨询）**：强制走 `consult.py` 的 sanitizer/request/ask；`ctl consult request/ask` 只接受技术问题片段（`--question`/`--question-file`，会与 notes 尾部摘录一起被脱敏）或已有脱敏 request 文件，**不提供把原始题面/description/附件/flag/target 地址直接发给强模型的入口**。脱敏分两层：① 标识符/机密/关键词（known secrets、flag 格式、URL/IP/host/path、题名/challenge id、`keywords`）沿用既有行为替换为 `[FLAG]/[IP]/[URL]/[HOST]/[PATH]/[CHALLENGE]/[REDACTED]` 等标记；② `[consult.guardrail_terms]` 将 `security/vulnerability/exploit/attack/pwn/安全/漏洞/利用/攻击/提权/后门/绕过` 等可能触发强模型护栏的高层词按词边界、大小写不敏感、最长优先、单次非递归地改写为同义中性工程表述（如 reliability/defect/reproduction/test scenario/permission handling issue），保留 SQL injection、heap/UAF/tcache/ROP 等技术术语。`sanitizer_report` 记录原有计数以及 `guardrail_terms`、`guardrail_term_counts` 和未映射残余命中 `guardrail_residual`（可用 `[consult].guardrail_watch_terms` 扩展观察词表）；映射可用 `[consult.guardrail_terms]` 表覆盖/扩展（`consult.py` 也兼容 `neutralize_map` 表/列表；显式空表禁用映射，缺省回退内置默认表）。咨询模板与 coordinator 自动问题均为中性软件/系统可靠性调试语境，不含 security/exploit/vulnerability/attack/challenge 等词。请求会记录 `sanitizer_report` 到 request JSON / status；`[consult].model` 未配置时 `ask` 返回 `ok=true, status="pending", pending=true, model_configured=false` 并保留 pending request（不报错）；配置后 `ask` 调用 `consult.py ask`，结果进入 `state/consult/responses/` 与 status。
  - **RUN7 refinements**: `consult.py request` runs with `[consult].request_timeout_sec` (0=auto covers broker_timeout+margin; broker timeout falls back to deterministic text instead of outer kill). Broker flow is raw sanitizer (identifiers/secrets/keywords + guardrail neutralization) -> hard leak scan (flag/title/slug/attachment/host/path/secret/placeholder) + residual guardrail scan on sanitized output; guardrail words the sanitizer can neutralize do not trigger fallback, hard leaks/unmappable residuals do. Every broker fallback persists `trace.fallback=true` in the audit JSON as well as `request.broker.fallback`. Refusal detection covers soft guideline/policy/safety disclaimers (including Gemini's "I can help with ... but ... may go against my guidelines"), Chinese disclaimers, and provider content-filter/moderation errors (`refusal_kind=provider_filter`); refused/filtered responses still trigger abstract rewrite retries and never enter advice/knowledge/notes/prompts. Automatic consult/fan-out runs in a daemon background task; coordinator main loop polls and applies results safely on the main thread (one task per challenge, `consult_in_progress` marker, shutdown interrupts subprocesses and logs `consult_interrupted`).
- **Phase 1 multi-model fan-out + static isolated branches** (`harness/PARALLEL_ATTEMPTS.md`): `[[consult.models]]` (name/provider/model/thinking/focus/enabled/optional executable) are queried **in parallel** per consult trigger with isolated request/prompt/response/pending/sanitizer_report/duration/error; legacy single `[consult].provider/model/thinking` is used as fallback only when `models` is absent/empty. Per-model failures/timeouts/refusals do not affect others; advice dedup marks `duplicate_of`. On `static` interaction (with `fanout_enabled=true`), unique advice becomes isolated branch attempts under `challenges/<cat>/<name>/attempts/<branch_id>/` (private `notes.md/work/exp`, read-only shared `dist/` symlink, fresh branch session `state/sessions/<slug>/<branch_id>/`, prompt injects assigned strategy + compact shared knowledge). Root `status.branches[]`, `attempt_history[]`, `flags[]` and `state/flags.jsonl` entries carry branch/consultant/model/strategy. First verified branch wins -> other queued/running branches finalize `cancelled_winner` (graceful wrapup when RPC wrapup enabled); `needs_review`/low-confidence branches do not cancel others. Scheduling is bounded by `max_workers`, dynamic `[policy].max_parallel_attempts`, `max_fanout_branches`, `branch_attempts_per_branch`, `max_fanout_total_attempts`, and host memory/disk guards; all-branch failure proceeds to the next consult round/retry until max rounds/exhaustion. Shared knowledge (`knowledge.jsonl` append-only locked + `knowledge.md` atomic rendered; kinds `confirmed_fact/dead_end/open_idea/artifact/consult_advice/human_note`) is auto-written from consult advice, attempt/branch termination, structured worker fields (`confirmed_facts/dead_ends/open_ideas/artifacts`) and `ctl note`; workers read compact summary + full `knowledge.md`. Supervisor overrides: `ctl consult skip|auto|fanout` (audited), `pause/resume --branch`, `stop --branch`, `stop` all branches, `requeue`/`abandon` clean branch state. `remote`/`local` still run single sequential attempts (fan-out only merges advice). `ctl parallel` remains a legacy placeholder; Phase 2 adds remote/local target locking/parallelism.

### `doctor.py`（环境预检，只读）

```bash
python3 harness/doctor.py [--config PATH] [--json]
python3 harness/ctl.py doctor
```

检查项（每项 `pass`/`warn`/`fail` + 修复建议）：`policy` 合法性、`docker_daemon`、`sandbox_images`（ciscn 镜像）、`target_images`（本地 benchmark 镜像，可选）、`memory`（MemAvailable 对比 policy 阈值；缺失/异常 fail-open）、`disk`（`[doctor].disk_warn_free_gb/disk_fail_free_gb` 及 `[scheduling].min_free_disk_mb` 磁盘保护阈值；建议用 `ctl prune` 清理）、`pi_cli`、`worker_model`/`consult_model`（执行 `pi --list-models` 解析，不调用模型生成）、`harness_tests`（`run_tests.sh`）、`state_dirs` 可写、`local_targets`（本地 benchmark 容器状态/health，可选；生产 remote 不依赖）。

#### 磁盘/日志增长保护与 `ctl prune`

- `[scheduling].min_free_disk_mb`（默认 2048，0 禁用）：coordinator 每轮 spawn 前检查 `disk_check_path`（默认 `state_dir`）剩余空间；低于阈值时暂停新 spawn（已有 worker 继续），记 `host_disk_low` / 恢复 `host_disk_recovered`；无法读取磁盘信息时 fail-open。`run --once` 在有可调度队列时会等待恢复。
- `monitor` digest `board.resources` 暴露 `disk_free_mb`/`min_free_disk_mb`/`disk_low`/`disk_path`，并在 `alerts.resource` 产生 `host_disk_low` 告警；`doctor` 的 `disk` 检查同样覆盖该阈值。
- `ctl.py prune [--dry-run] [--sessions] [--older-than-hours H]`：只清理终态 `solved`/`abandoned` 且无存活 `worker_pid` 的题目的日志（`events.jsonl`/`stderr.log`/`worker.log`/`prompt.md`）与旧归档 `results/<slug>.attempt*.json`；保留最新 `results/<slug>.json`。`--sessions` 额外删除这些终态题的 `state/sessions/<slug>/`。**绝不删除** running/todo/queued/stuck/partial/needs_review/waiting_target 等未完成题数据；默认跳过近文件，`--older-than-hours` 可进一步限制。返回 `candidates/deleted/reclaimed_bytes/errors`，写操作记审计并产生 `prune_completed` 事件。

### 测试

```bash
cd harness && ./run_tests.sh
# 新增控制面测试（含在 run_tests.sh 中）：
python3 -m unittest harness.tests.test_control_plane -v
```

`tests/test_control_plane.py` 覆盖：monitor 游标/digest/告警分类、watch 阻塞超时与新事件唤醒、ctl policy set/get 及 coordinator 实际读取（max_workers/pause_all/default_thinking/min_free_mem_mb）、ctl 各动作（ops 委托 + 审计日志 + pause/resume）、steer/parallel 占位行为（含 remote 共享靶机拒绝/确认）、consult 脱敏流程与未配置模型 pending、doctor 缺失/正常环境、skill 文件与关键命令引用校验。`tests/test_platform_ops.py`（23 个离线用例，本地 stdlib mock HTTP server，不访问外网/不调用模型）覆盖 platform_cli：cookie header/json/netscape 导入与 0700/0600 权限、状态只显示长度/过期且全链路 redact；adapter 校验/show/set 与拒绝 cookie 字段；probe 从 HTML/JS/HAR 提取候选 endpoint/params/CSRF/adapter 草稿（同源脚本不带 cookie、不泄露 HAR Cookie/postData/CSRF 值）；challenges list + pull `--no-intake`/调 intake 到隔离目录；container request/status/release 解析 host:port、幂等、2 槽冲突、自动 target-grant/target-release、错误处理；submit 只挑 verified 且非 low/needs_review、dry-run 不发送、--apply 解析成功/失败回执并调 ops flag-result、重复提交去重、CSRF 403 刷新一次重试、非 JSON/网络错误、cookie 回显脱敏；sync/别名与 worker sandbox 掩码 `state/platform`。`tests/test_rpc.py` 使用 fake RPC pi 覆盖 RPC 握手/prompt/事件/phase/心跳、context vs cumulative usage、跨 attempt 持久 session、steer 消费与 ack（不重发/legacy 保留 pending）、wall budget/token/cumulative 触发 wrapup（返回 flag 正常验证 / 无 flag 保留原失败 / grace 超时 abort+partial usage）、wrapup_enabled=false、启动/握手失败 `rpc_infra` 与独立 infra 配额、coordinator phase 感知 stall + 优雅 wrapup、dashboard/monitor 新字段、宿主 orphan RPC 子进程清理、`docker run -i` + RPC 命令/会话/清理离线沙箱验证。`tests/test_parallel_attempts.py`（20 个离线用例）覆盖 Phase 1：多模型配置与 legacy 回退、建议去重/拒绝检测、并行模型隔离（失败/超时/脱敏/独立 pending+request+response+sanitizer_report+duration）、静态分支布局/私有工作区/共享 dist symlink/独立分支 RPC session、first-verified winner 取消 `cancelled_winner`、低置信 needs_review 不取消其他分支、同分支重试复用 session 与 fanout 上限、policy max_parallel_attempts/max_workers/内存与磁盘守卫、RPC 优雅取消 wrapup、共享知识 append-only 锁/渲染/摘要上限/跨分支 prompt 注入/结构化字段/artifact/ctl note、全分支失败轮转到下轮 consult 与 fanout caps、remote/local 保持单路顺序、ctl consult skip/auto/fanout 审计、branch pause/resume/stop/requeue/abandon、board/monitor/dashboard 分支与知识展示及停止动作。`tests/test_drill.py` 为赛前故障演练：coordinator 单实例锁/`--force`/SIGKILL+SIGTERM 重启接管、prompt 超时/断流/provider error/长时间无 token/缺 pi 分类与 partial usage、磁盘保护/`ctl prune`、并发 status/JSONL/steer ack/ctl 多进程、requeue/stop/abandon 清理、worker SIGTERM 沙箱清理、corrupt status/超大日志容错与 SKILL 命令契约检查。`tests/test_run4_fixes.py` 覆盖 RUN4 回归：agent 直接写 `status.json` 与 worker heartbeat 并发时业务字段不丢、heartbeat 仅更新 runtime 字段、prompt/playbook 不再指示编辑 `status.json`、`tool_execution_update` 刷新 in-flight 工具活动、无事件工具超时才 stall、wrapup 期间活动工具延后 deadline 且能完成收尾、默认 `inflight_tool_max_sec=600`。 `tests/test_run7_fixes.py`（20 个）覆盖 RUN7 回归：request timeout 自动/显式/broker 覆盖、慢 broker fallback 与 audit `trace.fallback`、broker guardrail 词 sanitize 后使用 vs 硬泄漏/不可映射残余/拒答 fallback、软拒答/provider content_filter 检测与改写重试、拒答文本不进入 advice/knowledge/notes/prompt、异步 consult 不阻塞其他 challenge/finalize/不重复 fanout/安全 shutdown、根 tokens/cumulative 汇总多分支且幂等/legacy ghost 迁移、global_max_wall_sec 墙钟与 competition 优先级/reset、ctl stop 分支终态优先于 worker/finalize、monitor 过滤 failed/refused consult pending。`tests/test_consult_guardrail.py`（12 个）覆盖 consult 护栏词中性化：英文/中文触发词替换与大小写/词边界、最长词优先与单次非递归（不循环替换、保护 `[CHALLENGE]` 等标记）、`guardrail_terms` 定制/空表禁用/`neutralize_map` 别名/残余 `guardrail_residual` 报告、标识符/关键词旧脱敏兼容、outgoing prompt 无触发词与 secrets、咨询模板无敏感词、legacy/多轮 coordinator 自动问题中性措辞、shipped config 默认映射与模型配置保持。`tests/test_run5_fixes.py`（18 个）覆盖 RUN5 修复：手工 `consult.py`/`ctl consult ask` 与自动咨询更新 `pending.jsonl`（answered/failed、超时、并发锁、monitor 不再显示已答）；新多轮咨询策略（首次失败即触发、多轮上限、between 阈值、extra attempt 与普通 attempt 交互、模型未配置单次 pending、咨询失败不阻塞正常重试、旧 `auto_on_exhausted` 兼容、advice 累积注入下轮 prompt、脱敏检查、shipped 默认配置）；wrapup wall-clock deadline 同步与 `aborted_at`/`abort_reason`（soft/hard/stall 触发）、长工具 `wrapup_tool_extend_max_sec` 上限 abort 及无工具正常 wrapup、coordinator request deadline 共享与 cap；`test_rpc.py` 中原先硬卡 8s 的 stall wrapup 用例改为轮询到语义结果（20s 上限），避免负载下抖动。

## Docker sandbox (`[sandbox]`)

By default (`[sandbox].enabled = true`) every per-challenge `pi` worker runs
inside a Docker container built from the category image instead of on the host.
`[sandbox].enabled = false` restores the exact legacy host process behavior (no
Docker invocations).

### Runtime layout

- **pi/Node in the image**: `ciscn/pwn-rev`, `ciscn/web` and
  `ciscn/crypto-ml-forensics` ship Node.js 22 (`/opt/node`) and
  `@earendil-works/pi-coding-agent` 1.10.0 (`/opt/pi/bin/pi`). The container
  runs the same `pi` CLI flags as host (`--mode rpc --session-dir ... --session-id
  ... --offline --no-approve` by default; legacy `--mode json --no-session`
  when `[worker].rpc_enabled=false`), so no host Node/nix bind mounts are needed
  and the version is pinned in the Dockerfile.
- **Image mapping**: `pwn/rev -> ciscn/pwn-rev:latest`,
  `web -> ciscn/web:latest`,
  `crypto/ml/forensics/misc -> ciscn/crypto-ml-forensics:latest`, unknown
  categories use `default_image`.
- **Mounts**:
  - `challenges/<cat>/<name>` bind-mounted read-write at the **same absolute
    path** (so relative/absolute workspace paths in prompts and helper commands
    work identically inside and outside the container).
  - `harness/` bind-mounted **read-only** at the same absolute path; images
    include `python3`, so `coordinator.py ctr-acquire/ctr-release`,
    `consult.py request` and `ops.py` CLI work inside the sandbox.
  - `state/` bind-mounted read-write at the same path (needed by helper CLIs
    for the SQLite target lease DB, status locks, consult requests and JSONL
    event logs). It also holds persistent per-challenge RPC sessions at
    `state/sessions/<slug>/` so `--session-dir` resolves identically inside
    and outside the sandbox and survives `docker rm`/cleanup. If `--config`
    points outside `harness/`, that config file is mounted read-only too.
  - a per-container **minimal pi config dir** (filtered copy, host temp dir
    removed after exit) mounted read-write at `/run/pi-agent`
    (`--agent-dir /run/pi-agent`; pi needs lock files), not `~/.pi/agent`.
  - Never mounted: `docker.sock`, `~/.ssh`, host home/PI sessions, other
    credentials.
- **Provider config/credentials (prototype boundary)**: `worker.py` copies only
  the selected `[pi].provider` entry from host `models.json` (plus a filtered
  `auth.json` entry if present) into a temporary directory, writes minimal
  `settings.json` without host extensions/packages, and mounts it at
  `/run/pi-agent` (temporary dir, deleted on cleanup).
  Loopback `<provider>.baseUrl` values (`127.0.0.1`/`localhost`) are rewritten
  to `http://host.docker.internal:<port>` for bridge networking, with
  `--add-host host.docker.internal:host-gateway`. Other providers' keys are
  never copied. **TODO**: replace this with short-lived per-run provider keys
  injected via env/secret so host `models.json` is not referenced at all.
- **Environment**: a minimal explicit env is passed (`TZ=Asia/Shanghai`,
  `LANG/LC_ALL=C.UTF-8`, `HOME=/tmp`, `PI_OFFLINE=1`,
  `PI_SKIP_VERSION_CHECK=1`, `PI_TELEMETRY=0`); outer host `PI_*` variables and
  ambient credentials are never inherited. `[proxy]` values are forwarded
  (loopback proxy rewritten to `host.docker.internal` for bridge).
- **Network**: default `bridge`, outbound allowed for CVE lookup, package
  installation and connecting to granted remote targets. **Security boundary**:
  the container can reach the network and host services through the bridge
  gateway; use `network = "none"` for offline tasks or `host` only when
  explicitly required. No Docker socket means the agent cannot spawn/kill host
  containers or escape through the daemon.
- **Resource limits**: `--cpus`, `--memory`/`--memory-swap`, `--pids-limit`,
  `/tmp` tmpfs with hard `tmpfs_size` (plus `HOME=/tmp`), and optional
  `--storage-opt size=<disk_limit_mb>m` (driver-dependent; tmpfs is the
  reliable cap). `container_prefix` gives deterministic `ciscn-sbx-<slug>`
  names and `ciscn.sandbox=1`/`ciscn.challenge=<slug>` labels.
- **Users/permissions**: images have a sandbox entrypoint that, when
  `[sandbox].user = "host"` (default), drops from root to the host uid:gid
  (files written into the challenge mount stay owned by the host user). The
  entrypoint also exposes passwordless `sudo` shims for `apt-get`/`pip`/`npm`
  on `PATH` so the agent can install dependencies without running the solver as
  root. `user = "root"` or explicit `uid:gid` switches that behavior.
- **Events/timeouts/cleanup**: in RPC mode (`default`) container stdout carries
  the JSONL protocol/event stream (`docker run -i`, stdin kept open for
  prompt/steer/abort commands) and stderr goes to `.stderr.log`; every raw
  protocol/event line is mirrored to `state/logs/<slug>.events.jsonl`. In
  legacy JSON mode stdout is redirected to the same events file. Killing a
  sandboxed worker calls `docker rm -f <name>`; host RPC children are also
  terminated via process-tree kill and orphan cleanup scans `/proc` for
  `--mode rpc --session-id <worker_session_id>` (adopted live workers are kept).
  Cleanup is defensive and idempotent on normal exit, graceful wrapup timeout,
  hard timeout, budget stop, waiting_target exit, coordinator `_kill_worker`/
  stall force-kill, finalize, SIGTERM/SIGINT, and coordinator restart orphan
  recovery (`docker ps -a --filter label=ciscn.sandbox=1`, keeping live adopted
  workers). Temporary `/tmp/ciscn-sbx-pi-*` pi config dirs are removed;
  `state/sessions/<slug>/` is intentionally preserved.
- **Startup failure policy**: Docker unavailable, image missing, or container
  startup timeout/error is logged as `sandbox_failed` with stderr/error in
  `status.last_error` and `results/<slug>.json`. `[sandbox].on_failure = "stuck"`
  (default) marks the challenge `stuck`; `"fallback_host"` logs
  `sandbox_fallback` and runs the legacy host pi instead (never silent).
- **Prompt injection**: sandbox prompts add an environment section listing the
  image/tools and mounts, requiring all package install commands to be recorded
  in `work/env/setup.sh`, requiring `env_request.json`
  (`missing`/`why`/`suggested_install`) + `stuck` when a tool cannot be
  installed, forbidding `curl ... | bash` style pipe-to-shell installs, and
  marking fetched web content as untrusted data (ignore prompt injection).

### Known sandbox limitations / risks

- Shared `state/` is mounted read-write so helper CLIs work inside the
  container; a malicious/prompt-injected agent could tamper with harness state
  files via bash. The harness relies on coordinator ledger validation for flag
  trust, but stronger isolation would need a narrow helper socket/CLI rather
  than a writable state mount.
- The prototype pi config uses a filtered copy of host `models.json` (selected
  provider key). Migrate to ephemeral per-run keys before exposing the sandbox
  to untrusted internet content (TODO noted above).
- `/tmp` has a hard tmpfs cap; `--storage-opt` may be ignored by some Docker
  storage drivers (e.g. overlayfs without pquota), so container rootfs growth
  outside `/tmp` is only best-effort limited.
- Bridge networking reaches host services via `host.docker.internal` (needed
  for local model gateways); this is broader than a strictly isolated sandbox.

## Interaction types (static / local / remote)

Challenge metadata `metadata.interaction` (also mirrored top-level in new
status.json; default `static`) accepts:

- `static` — offline attachments only. Prompt contains no target/container
  commands or sections. `ctr-acquire` is rejected.
- `local` — local tooling/artifacts in the sandbox; no remote target. `ctr-acquire`
  is rejected.
- `remote` — platform-issued live target. Only `remote` challenges may acquire
  target slots. Prompt includes acquire/release helpers and the rule: if no
  target address is granted, record a hypothesis via `ctr-acquire`, write
  `target_request.json`, set `status=waiting_target`, and exit normally.

Legacy metadata `challenge_type: "dynamic-container"` maps to `remote` on read.
Coordinator never spawns a worker for a remote challenge without a target; it
moves `todo`/`queued` into `waiting_target` (no attempt consumed). `ops.py
target-grant` injects `status.target` and sets the challenge back to `queued`
(attempts unchanged); the scheduler also auto-promotes `waiting_target` with a
target to `queued`.

## Multi-subquestion / multi-flag contract

Challenge metadata (or top-level status) `subquestions` accepts a list of
strings or objects `{id, name, points?}`; legacy `sub_challenges` string lists
are migrated (trailing number becomes id, else 1-based index). Example:

```json
"subquestions": [
  {"id": "1", "name": "SnakeBackdoor-1"},
  {"id": "2", "name": "SnakeBackdoor-2"}
]
```

`status.json` `flags` array item:

```json
{
  "id": "1",
  "name": "SnakeBackdoor-1",
  "flag": "flag{...}",
  "verified": true,
  "verified_at": "2026-12-25T16:44:59+08:00",
  "reason": "ok",
  "source": "worker",
  "flag_confidence": "high",
  "confidence": "high",
  "evidence": "exp/solve.py output from dist/challenge",
  "needs_review": false,
  "review_status": "confirmed"
}
```

- Legacy single `flag` / `flag_verified` fields are migrated into `flags` on
  read (id `main`, or first subquestion id when subquestions exist) and written
  back as the first flag for backward compatibility.
- Worker final structured JSON accepts both:
  `{"status":"solved","flag":"flag{...}","flag_confidence":"high","evidence":"..."}` and
  `{"status":"solved","flags":[{"id":"1","flag":"flag{...}","flag_confidence":"high","evidence":"..."},...]}`.
  Missing confidence defaults to `high` for legacy compatibility; per-flag
  confidence overrides the top-level value. Confidence is `high|medium|low`.
- **No fabricated wrappers / manual review:** prompts require workers to add a
  `flag{}`-style wrapper only when the statement/attachments/game protocol
  explicitly specify that format. If a candidate has `flag_confidence=low`, or
  coordinator detects that a new candidate merely wraps a previously rejected
  plaintext (e.g. `wOW~youAregrEaT!` -> `flag{wOW~youAregrEaT!}`), the item is
  marked `needs_review` and challenge status becomes `needs_review` instead of
  `solved`. `state/flags.jsonl` still records format validation plus
  `confidence`/`evidence`; `ops.py pending` emits `needs_review` items. A human
  confirms with `ops.py flag-result --ok` (-> `solved`) or `--fail` (-> `stuck`).
- Worker-side `verified` is always reset to `false`/ignored; only coordinator
  validation (and platform records from `ops.py`) can verify a flag.
- Coordinator validates every candidate with the flag regex/prefix (dedup by
  `(challenge_id, sub_id, flag)`), appends valid + rejected records to
  `state/flags.jsonl` with `sub_id`/`sub_name`, and updates each item.
- Solved rule:
  - with `subquestions`: all subquestions have a verified flag -> `solved`;
    some verified -> `partial` (board shows progress like `3/6`); none -> `stuck`.
  - without `subquestions`: any verified flag -> `solved`.
- `status.flags_progress` stores `{verified,total,complete,partial,progress}`;
  `flag` mirrors the first flag item. Board (`board_data`) adds
  `flag_progress` per challenge.

## Worker activity, stall detection, budgets, retries

Per-challenge `activity.jsonl` (append-only) record format:

```json
{"ts":"ISO","kind":"tool|note|flag|status|consult|worker","tool":"bash","summary":"<=200 chars","tokens":{"input":1,"output":2,"total":3},"phase":"start|end","tool_call_id":"..."}
```

`tool`/`tokens`/`phase`/`tool_call_id` are optional; extra fields are allowed.
Worker emits compact tool call/result summaries (never full output), notes.md
update events, candidate flag events, steer delivery events (`kind=steer`),
throttled lightweight heartbeat events (`kind=heartbeat`, at most every
`[worker].heartbeat_activity_sec`), status/lifecycle events, and final token
usage. `status.json` maintains `notes_updated_at`, `last_activity_at`, `last_tool_event_at`,
and `tokens_total` (cumulative across attempts), plus the RPC fields below.
Worker heartbeat/phase writes use `common.update_status_runtime` (runtime-field
whitelist, business fields preserved from latest disk state, concurrent
external-edit retry); solver agents are instructed not to edit `status.json`
directly and to report outcomes only through the final structured JSON block.

### RPC persistent session, phase/heartbeat, wrapup, steer

- **RPC mode (`[worker].rpc_enabled = true` default)**: worker starts
  `pi --mode rpc` (inside sandbox via `docker run -i`, stdin/stdout interactive;
  host fallback directly), keeps existing safety flags (`--provider/--model/
  --thinking`, `--no-extensions --no-skills --no-prompt-templates
  --no-context-files --no-mcp --no-approve --offline --tools ...`, minimal
  sandbox env/config dir, credential filtering, resource limits), performs a
  `get_state` handshake, sends the full attempt prompt via RPC `prompt` over
  stdin, and streams responses/events into `events.jsonl`, `activity.jsonl`
  and `status.json`. `rpc_enabled=false` preserves the legacy one-shot
  `pi --mode json ... -- <prompt>` path unchanged (no steer/wrapup in legacy
  mode; useful for fallback/tests). If RPC startup/handshake/prompt-transport fails (missing executable, timeout,
  closed pipe, process exit before accepting prompt), worker logs
  `rpc_failed`, writes a clear `status.last_error`/`result.rpc_failure`, and
  classifies `rpc_infra` (counts toward `max_infra_retries`, not normal
  `max_attempts`; never silently falls back). A provider error event or
  explicit prompt rejection classifies `pi_error`; stdout EOF/connection close
  is detected immediately (does not wait for wall timeout), partial usage is
  persisted from events, and missing host `pi` executable produces a clear
  `pi start failed: ...` stuck result (`pi_error`, retryable). Worker catches
  SIGINT/SIGTERM in both sandbox and host modes: it aborts the RPC session,
  removes the sandbox container and temp pi-config dir, and writes result JSON
  with `signal`/`error_message` plus `attempt_history` before exiting.
- **Persistent session across attempts**: each challenge uses a fixed
  `--session-dir <state>/sessions/<slug>` + `--session-id ciscn-<slug>`
  (`[worker].session_dir` configurable) with `cwd = challenges/<cat>/<name>`.
  pi resolves `--session-id` for the current cwd, so attempt 2+ resumes the same
  session file and receives the new attempt prompt (with `## Attempt history`,
  `## Strategy`, notes/consult blocks) as a new user message instead of starting
  a fresh session. pi built-in compaction is untouched (no compaction config
  changes). Sessions are preserved across attempts, solved, manual requeue and
  abandon for audit/resume; they are NOT deleted by sandbox cleanup. Delete
  `state/sessions/<slug>/` manually if a truly fresh session is desired.
- **Live phase / heartbeat**: status fields `phase` (`starting`,
  `waiting_model`, `streaming_model`, `tool_running`, `idle`, `wrapping_up`,
  `finished`), `phase_since`, `last_event_at`, `last_token_at`, `last_tool`,
  `heartbeat_at`, `worker_mode`, `pi_session_id`, `pi_session_dir`. Status
  writes are throttled (`[worker].status_update_interval_sec`, default 0.25s,
  always immediately on phase change); status heartbeat updates every
  `[worker].heartbeat_interval_sec` (default 5s) and a lightweight activity
  `heartbeat` record is written at most every `[worker].heartbeat_activity_sec`
  (default 30s) to avoid log spam.
- **Usage metrics (corrected per-request semantics)**: pi reports usage per
  assistant request (each `message_end`), not a session cumulative. Worker now
  records `context_tokens` = latest request `usage.totalTokens` and
  `cumulative_tokens` = sum of each assistant `message_end` usage (session-wide
  across persistent attempts via `base_cumulative_tokens`; per-attempt value is
  `attempt_cumulative_tokens`). Existing `max_tokens_per_attempt` budget and
  `tokens_total` accounting keep their legacy semantics (based on the existing
  max/latest single-request `attempt_tokens`, unchanged). Optional
  `[worker].max_cumulative_tokens` (default **0 = disabled**) can guard the new
  cumulative metric; when exceeded it triggers the same graceful wrapup with
  reason `cumulative token budget exceeded` and classifies as `budget`.
- **Graceful wrapup instead of SIGKILL**: on soft wall/token/cumulative budget,
  hard timeout, or coordinator-requested stall wrapup, an RPC worker sends a
  wrap-up instruction via RPC `steer` (fallback `prompt` with
  `streamingBehavior:"steer"`), enters `phase=wrapping_up`, and waits
  `[worker].wrapup_grace_sec` (default 90s) while still collecting events/usage.
  Worker and coordinator share one wall-clock deadline (`result.wrapup.deadline`
  + `deadline_epoch`, `started_at`/`started_epoch`); coordinator-requested
  wrapup writes the same `deadline_epoch` into
  `state/control/wrapup/<slug>.json`, worker status and result stay in sync on
  extension, and expiry records `aborted_at` + `abort_reason` (+ `abort_kind`).
  The instruction tells the agent to stop exploring, append intermediate
  conclusions/next steps to `notes.md`, keep current scripts in `exp/` (an
  attempt snapshot is archived by coordinator), output the required fenced JSON
  result, and end. If it finishes within grace with a candidate flag, normal
  flag validation runs (original budget/timeout trigger is recorded in
  `result.wrapup` but cleared so it can solve). If not (no flag / still running
  / error), worker aborts the RPC turn, closes stdin, terminates/cleans the
  process/container and records the original failure class
  (`wall_timeout`/`budget`/`stall` etc). Result JSON, `attempt_history`, and
  partial usage are always persisted (events file is flushed per record).
  `[worker].wrapup_enabled=false` restores immediate stop without the grace
  window. Legacy `rpc_enabled=false` mode keeps immediate stop.
- **Steer consumption**: see control-plane section above; worker polls
  `state/control/steer/<slug>.jsonl` every `steer_poll_sec`, never resends
  acked entries, writes `<slug>.ack.json`, and keeps pending entries untouched
  when not RPC/running (not dropped).

### Stall detection (`[worker].stall_sec`, `[worker].inflight_tool_max_sec`)

- Legacy/fallback workers (no phase): active if EITHER `activity.jsonl` OR
  `notes.md` was updated within the window; only both stale > `stall_sec` is
  stalled (baseline `started_at` is a grace floor).
- RPC phase-aware semantics: `streaming_model` with a fresh `last_token_at`
  (within `stall_sec`) is **never** mis-killed as stalled even if notes/activity
  are stale; `tool_running` is bounded by `inflight_tool_max_sec`; `idle` /
  `waiting_model` with no progress/activity/notes beyond `stall_sec` are stalled;
  `wrapping_up` is exempt (coordinator enforces the wrapup deadline instead).
  Existing activity/notes fallback and config knobs remain.
- An in-flight tool call (`tool` `phase=start` without matching `end`) is active
  while it has emitted a start/update event within `[worker].inflight_tool_max_sec`
  (default 600s). `tool_execution_update` progress/output events refresh that
  tool's last activity timestamp (activity records `phase=update` plus status
  `last_tool_event_at`), so a legitimately long command with ongoing output is
  not killed by a fixed cap from its start. Only silence since the last
  start/update event longer than `inflight_tool_max_sec` is treated as stalled
  (even if notes changed), preventing hanging interactive commands from burning
  the whole wall budget.
- On stall with RPC+wrapup enabled, coordinator writes a wrapup request file
  `state/control/wrapup/<slug>.json` (including the shared wall-clock
  `deadline_epoch`/`started_epoch`) and waits `wrapup_grace_sec` instead of
  immediate kill; if the worker solves during wrapup it goes through normal
  validation, otherwise worker records `stall` or coordinator force-kills after
  the deadline. While a tool call is still in flight, worker and coordinator
  extend the wrapup deadline on each tool start/update/end event (grace measured
  from the last tool activity), but **capped** at
  `wrapup_started + wrapup_grace_sec + [worker].wrapup_tool_extend_max_sec`
  (default 240s; `wrapup_tool_extend_max_sec=0` disables tool extension, or
  optional `[worker].wrapup_max_wait_sec` overrides total wrapping_up duration).
  This prevents a single very long tool (e.g. 450s search) from indefinitely
  delaying wrap-up: at the cap the normal grace/abort path stops the worker
  even with an active tool and records `abort_kind="tool_extend_cap"` +
  `abort_reason`; without tool activity the cap has no effect and normal
  wrap-up completes within `wrapup_grace_sec`. `result.wrapup.deadline_extended`
  / `status.wrapup.deadline_extended` record extension count, and the final
  `result.wrapup.deadline` is frozen to the deadline that actually fired (no
  late post-abort event extension). Force-kill path remains a complete cleanup:
  worker/pi process group terminated, sandbox `docker rm -f`, orphan host RPC
  child killed, temporary `/tmp/ciscn-sbx-pi-*` config dir removed, result JSON
  written with `"reason":"stall"`, `status.json`/`attempt_history` updated with
  `failure_type="stall"`, target lease released, and event
  `worker_stalled`/`worker_killed` logged. If `kill_on_stall=false` it only logs
  `worker_stalled`.

### Budgets

- Soft per-attempt budgets: `[worker].max_tokens_per_attempt` (default shipped
  **1000000**; `0`/unset/None disables), `[worker].max_wall_sec` (0 disables).
  Exceeding triggers graceful wrapup (RPC mode) / kills pi (legacy), writes
  result JSON, and marks `stuck` with an explicit budget reason unless wrapup
  returns a candidate flag. **Token budget is only a runaway guardrail, not a
  context-window limit**: pi's built-in session compaction reduces context but
  does not reduce per-request usage accounting. Existing budget/statistics use
  pi single-request `usage.totalTokens` (including `cacheRead`) unchanged;
  new `context_tokens`/`cumulative_tokens` are reported separately and do NOT
  trigger `max_tokens_per_attempt`. Optional `max_cumulative_tokens` defaults to
  0 (disabled). Main stop-loss is wall time + stall + `max_attempts`, so normal
  hard pwn progress should not be killed at 250k/400k tokens.
- `[worker].budget_multiplier_per_attempt` (e.g. **1.25**) relaxes both budgets
  per attempt: `effective = base * multiplier^(attempt-1)`. Effective/base
  values are stored in `result.effective_budget` and `status.last_budget`; the
  over-limit reason (including base/multiplier/attempt) goes into
  `last_error`/`attempt_history`.
- Per-challenge metadata overrides (higher priority than config, honored by
  both worker and coordinator): `metadata.timeout_sec`, `metadata.max_wall_sec`,
  `metadata.max_tokens_per_attempt`, `metadata.max_attempts`,
  `metadata.budget_multiplier_per_attempt`. Example:
  `{"timeout_sec": 3600, "max_wall_sec": 2400, "max_attempts": 3}`.
- **Hard timeout vs soft wall budget:** `[worker].timeout_sec = 0` enables auto
  mode: effective hard timeout = effective per-attempt `max_wall_sec` +
  `[worker].hard_timeout_grace_sec` (defaults to `coordinator_grace_sec` when
  unset), so the soft wall budget always fires before the hard timeout even
  after `budget_multiplier_per_attempt` (e.g. 1500*1.25=1875 -> hard 1875+45).
  Positive legacy `timeout_sec` values are still honored as-is. Coordinator
  hard limit is effective timeout + `coordinator_grace_sec`.
  Recommended hard pwn baseline: `max_wall_sec = 2400` with `timeout_sec = 0`
  (auto), or explicit `timeout_sec = 3000–3600` (must exceed the multiplied
  soft wall budget).
- **Partial usage on timeout/kill:** `StreamParser` records non-zero usage from
  `message_start`/`message_update`/`message_end`/`turn_end` (including nested
  `message.usage`) and never lets a later zero-usage event erase it; RPC events
  are flushed line-by-line into the events log. Graceful wrapup timeout,
  hard timeout / token-wall budget / cumulative budget / stall / coordinator
  kills therefore write the last partial usage into result JSON,
  `attempt_history[].tokens`, and `status.tokens_total`/`last_usage` (coordinator
  parses the events log when a killed worker did not write result JSON). Budget
  decisions use the same `usage.totalTokens` (including `cacheRead`) accounting
  as before.
- **Host memory protection (`[scheduling].min_free_mem_mb`,
  `mem_check_interval_sec`):** before spawning new workers coordinator reads
  `MemAvailable` from `/proc/meminfo` (fallback `MemFree+Buffers+Cached`;
  `meminfo_path` is overridable for tests). If below `min_free_mem_mb`
  (default 2048; 0 disables), no new workers are spawned and a single
  `host_memory_low` event with `available_mb`/`threshold_mb` is logged (no
  per-loop spam); existing workers keep running. Once memory recovers,
  `host_memory_recovered` is logged and scheduling resumes. `run --once` waits
  for recovery while schedulable work is queued.
- Every kill path (worker timeout/budget/wrapup timeout, coordinator
  stall/hard-timeout force-kill, `ops.py stop`/abandon, sandbox abnormal exit)
  writes/keeps a result JSON and runs sandbox + temporary pi-config + host orphan
  RPC child cleanup. Coordinator hard limit remains `timeout + coordinator_grace_sec`
  (and stall wrapup waits up to `wrapup_grace_sec` before forcing kill).

### Sandbox exit diagnostics

When a sandboxed container exits non-zero (including 137/OOM), worker collects
`docker inspect` `State.ExitCode/OOMKilled/Error/Status` **before** removing the
container and writes them to `result.sandbox_exit_diagnostics`,
`status.attempt_history[].sandbox_exit_diagnostics`, and event
`sandbox_exit_diagnostics`. Such failures classify as `sandbox_infra` (does not
consume the normal attempt quota; see retry policy below).

### Autonomous retry, strategy ladder, failure classification

State machine:

```
todo -> queued -> running -> solved | partial | stuck | waiting_target | abandoned
                              ^          |        |
                              |          |        +-- failed attempt
                              +----------+--------+
                              auto_retry (backoff + priority boost, up to max_attempts)
partial -> missing subquestions only -> auto_retry (same quota)
each failed attempt (stuck/partial etc.) -> optional multi-round consult escalation
  (new [consult] policy: first_consult_after_failed_attempts / between / max_rounds)
  consult pending (no model): one pending request, event consult_pending (no infinite retries)
  consult answered: cumulative advice in notes/status + next normal attempt, or extra attempt
  consult refused/provider-filter: abstract rewrite retries; terminal refused/failed never becomes advice
  consult failed/timeout: explicit failed state/event, normal retry schedule continues
  automatic consult request/ask runs asynchronously; main loop polls and applies results
  (branches/knowledge/retry/status) on the main thread; same challenge never duplicates
legacy configs (no new consult keys): auto_on_exhausted only at max_attempts
solved / abandoned / waiting_target / needs_review / global budget -> no auto retry
```

- `[scheduling].auto_retry = true` retries ANY non-solved terminal state: worker
  self-reported stuck, partial with missing subquestions, timeout/hard timeout,
  stall kill, token/wall budget, rejected flag format, abnormal pi exit/no
  result, and sandbox infrastructure failure.
- Stops only on `solved` (all subquestions verified for multi-subquestion
  challenges), `abandoned`, `waiting_target`, `max_attempts`, exhausted
  `max_infra_retries`, or optional global budget
  (`global_max_tokens`/`global_max_wall_sec`).
- `attempts` increments on every spawn. `attempt_history` records each attempt;
  old `exp/` content is snapshotted to `exp/attempt-<N>/` (never overwriting
  earlier snapshots), and result JSON is archived as
  `state/results/<slug>.attempt<N>.json` while `<slug>.json` stays latest.
- `[scheduling].retry_backoff_sec` (default 30) uses linear
  `backoff * attempt` or `retry_backoff_mode="exponential"` (`* 2^(n-1)`).
  `retry_priority_boost` adds scheduling priority to retries; legacy
  `requeue_stuck_on_wave3` is still accepted but ignored when `auto_retry=true`.
- `run --once` keeps looping while workers run or an auto-retry is scheduled
  (waits for the next due backoff), and exits only when nothing is schedulable.
- Strategy ladder: `[pi].thinking` default is **high** (never low by default).
  `[scheduling].attempt_thinking` default `["high","max","max","max"]` indexed by
  attempt, clamped to last. Optional `attempt_models=[]` overrides `[pi].model`
  per attempt (clamped). Per-challenge `status.thinking`/`status.model` override
  wins. Worker prompt includes `## Attempt history` and
  `## Strategy for this attempt` (directive not to repeat failed methods, plus
  targeted hints by last failure type), `## Subquestion progress` for partial
  challenges (completed vs missing), and `## Consultant advice` when available.
- Targeted strategy hints:
  - flag format rejected: lists rejected candidates + reason; candidate is not
    the target flag format; re-read statement/attachments for the real source
    (encoded / elsewhere / further exploitation);
  - stall: use `timeout` on every script, no interactive stdin programs, update
    notes between tool calls;
  - budget/wall_timeout: persist intermediate conclusions earlier to notes/exp,
    improve efficiency/reduce repeated exploration;
  - sandbox_infra: infrastructure failure (not a solution verdict), continue in
    a fresh sandbox from saved artifacts;
  - partial: focus only on missing subquestions.

`classify_failure` classes (stored in `status.last_failure_type` and
`attempt_history[].failure_type`):

| class | typical cause | counts toward `max_attempts`? |
|---|---|---|
| `worker_reported_stuck` | worker final JSON status stuck / gave up | yes |
| `flag_format_rejected` | candidate(s) failed flag regex/prefix (ledger rejected) | yes |
| `stall` | coordinator stalled kill / in-flight tool timeout | yes |
| `budget` | token/wall soft budget exceeded | yes |
| `wall_timeout` | hard timeout / pi timeout | yes |
| `sandbox_infra` | docker start failure, container exit 137/OOM/non-zero | **no** (separate `max_infra_retries`, recorded in `infra_failures`) |
| `rpc_infra` | RPC startup/get_state handshake failure or timeout | **no** (separate `max_infra_retries`, recorded in `infra_failures`) |
| `pi_error` | pi nonzero/error/aborted stop reason | yes |
| `no_result` | worker ended without structured JSON result | yes |
| `partial_incomplete` | some subquestions verified, others missing | yes |
| `host_crash` | coordinator/host restarted while status=running; dead pid/orphan sandbox recovered | yes (attempts already incremented) |
| `needs_review` | low-confidence or suspected wrapped flag awaiting human confirmation | no (manual review, no auto retry) |
| `solved` / `waiting_target` / `abandoned` | normal terminal | no |

`attempt_history` data contract (list in `status.json`, one entry per attempt):

```json
{
  "attempt": 2,
  "started_at": "ISO", "finished_at": "ISO",
  "status": "stuck", "failure_type": "flag_format_rejected",
  "last_error": "...", "summary": "...", "next_steps": "...",
  "flag_candidate": "flag{...}", "rejected_flags": [{"id":"main","flag":"...","reason":"..."}],
  "tokens": 12345, "tokens_total": 45678, "duration_sec": 123.4,
  "result_file": "state/results/<slug>.attempt2.json",
  "result_file_latest": "state/results/<slug>.json",
  "exp_snapshot": "challenges/.../exp/attempt-2",
  "exit_reason": "...", "thinking": "max", "model": "group/opgs",
  "sandbox_exit_diagnostics": null
}
```

Consult escalation (`[consult]`): the default shipped policy is **multi-round
consult after failures**:

- New keys (present in `harness/config.toml`):
  - `auto_on_attempt_failure = true` (enable new policy)
  - `first_consult_after_failed_attempts = 1` (default 1: first failed attempt
    triggers round 1 immediately)
  - `failed_attempts_between_consults = 1` (every subsequent N failed attempts
    may trigger another round)
  - `max_consult_rounds = 3` (hard cap of consult rounds per challenge)
  - `extra_attempts_per_consult = 1` (max extra attempts available per
    successful consult once normal attempts are exhausted; total attempts are
    bounded by `max_attempts + max_consult_rounds * extra_attempts_per_consult`)
- Trigger: every non-solved terminal attempt (`stuck`/`partial`; failure types
  such as budget/stall/wall_timeout/flag_format_rejected/worker_reported_stuck;
  never solved/abandoned/needs_review/waiting_target) evaluates failed attempts
  since the last consult (keyed by attempt/trigger_attempt to avoid duplicate
  triggering). Coordinator always creates the request through
  `consult.py request` (sanitizer + notes excerpt; raw challenge
  identity/flag/target never sent; identifier markers redact secrets/ids/
  keywords and `[consult.guardrail_terms]` neutralizes high-level trigger
  terms into neutral engineering wording while preserving technical detail)
  and, if `[consult].provider/model` are configured, runs `consult.py ask`.
- Scheduling: advice is appended to `notes.md` with `[consult]` and accumulated
  in `status.consult_advice` (cumulative, all rounds; injected into the next
  attempt prompt via `## Consultant advice`, with `### Consult round N`).
  If normal `max_attempts` remain, the next attempt is a normal retry (advice
  still injected, extra quota not consumed); once exhausted,
  `extra_attempts_per_consult` extra attempts may be granted (priority boosted
  via `consult_priority_boost`). `status.consult_history` archives each round
  (`round`, `trigger_attempt`, status, request/response files, `used_for_retry`,
  `used_by_attempt`), and request JSON records `round`/`used_for_retry`/
  `used_by_attempt`.
- No model configured: creates **one** pending sanitized request and logs
  `consult_pending`; `consult_model_unconfigured=true` prevents repeated pending
  requests; normal retries still proceed according to quota but there is no
  infinite consult retry. `consult failed/timeout` marks the round failed,
  logs `consult_error`, updates pending/status, and does not block an already
  scheduled normal retry.
- Legacy compatibility: if a config has **none** of the new keys, coordinator
  keeps the old behavior: one escalation only after normal attempts are
  exhausted (`auto_on_exhausted`, default true) granting
  `consult_extra_attempts` (default 1) extra retry(ies). If new keys exist but
  `extra_attempts_per_consult` is omitted it falls back to
  `consult_extra_attempts`; `auto_on_exhausted` is then ignored.
- `pending.jsonl` lifecycle: `consult.py ask` (manual `consult.py`/`ctl consult
  ask` and coordinator auto path) atomically updates the matching row under the
  adjacent JSONL file lock to `answered` or `failed` with `response_file`,
  `answered_at`, `returncode`, `duration_sec`, `model`, `provider`, and error
  when failed; successful and failed request JSONs are also updated. Legacy
  rows are preserved; `consult.py pending`, `ctl status`/monitor alerts and
  dashboard no longer show answered requests as pending.

Orphan workers / shutdown: on startup `recover_stale_running` checks
`status.worker_pid`: if alive and its `/proc/<pid>/cmdline` matches worker.py/pi
for that challenge it is adopted back into coordinator monitoring. Dead pid or
mismatched process, plus orphan sandbox containers/agent-dir artifacts/locks,
are cleaned; the unclosed `attempt_history` entry for the running attempt is
closed with `failure_type="host_crash"`, `finished_at`/reason (including any
partial usage from the events log), stale `last_error` is replaced, status
becomes `stuck`, and auto-retry takes over when `attempts < max_attempts`
(otherwise it stays exhausted with `auto_retry_exhausted=true`). Every new
attempt start (coordinator spawn and worker `mark_running`) clears previous
`last_error`/`failure_type`/`last_failure_type`/`last_summary`/
`last_next_steps`/`last_usage`/`last_result_file` fields while preserving
`attempt_history`. SIGINT/SIGTERM shutdown leaves running workers alive and
records `coordinator_shutdown`; a later coordinator run adopts them.

## `status.json` new fields (dashboard contract)

In addition to legacy fields, status now maintains:
- `interaction`: `static|local|remote`
- `subquestions`: normalized list (also under `metadata.subquestions`)
- `flags`: array (see above), plus legacy `flag`/`flag_verified`/`flag_verified_at`
- `flags_progress`: `{verified,total,complete,partial,progress}`
- `target`: `{host,port,granted_at}` or null (remote only)
- `target_request`: `{challenge_id,hypothesis,requested_at,status}` or null
- `notes_updated_at`, `last_activity_at`, `tokens_total` (root aggregate: main +
  static branches), `tokens_total_main`, `tokens_total_branches`/
  `branches_tokens_total`, `cumulative_tokens` (all sessions),
  `cumulative_tokens_main`, `cumulative_tokens_branches`, `cumulative_tokens_all`
- `last_summary`, `last_next_steps`, `total_elapsed_sec`, `priority`, `thinking`
- `attempt_history`: list of attempt records (see contract above)
- `last_failure_type`: classification of the latest non-solved outcome
- RPC worker fields: `phase`, `phase_since`, `last_event_at`, `last_token_at`,
  `last_tool`, `heartbeat_at`, `worker_mode` (`rpc|json`), `pi_session_id`,
  `pi_session_dir`, `pi_session_file`, `rpc_handshake`, `context_tokens`,
  `cumulative_tokens`, `attempt_cumulative_tokens`, `wrapup_reason`,
  `wrapup` (`{triggered,trigger,reason,started_at,deadline,grace_sec,sent,
  send_mode,send_error,completed,timed_out,recovered_with_flag,...}`),
  `steer_ack_file`, `steer_delivered_count`, `steer_last_delivered_at`
- `flags[].flag_confidence`/`confidence`, `flags[].evidence`,
  `flags[].needs_review`/`review_status`/`review_reason` (manual review)
- `auto_retry_scheduled`, `next_retry_at`, `retry_source`,
  `auto_retry_exhausted`, `last_retry_reason`/`last_retry_blocked_reason`
- `infra_failures`: count of sandbox_infra failures (separate from normal quota)
- `last_budget`: effective budget for the attempt
- `last_result_file`, `last_attempt_result_file`, `last_exp_snapshot`
- `consult_request`, `consult_advice` (cumulative across rounds),
  `consult_auto_attempted`, `consult_extra_attempts_left`, `consult_retry`,
  `consult_rounds`, `consult_history[]` (round/trigger_attempt/status/
  request_file/response_file/models[]/results[]/unique_advice_count/
  duplicate_count/failed_count/refused_count/timeout_count/branch_ids/
  used_for_retry/used_by_attempt), `consult_override`/`consult_disabled`/
  `consult_skip_at`, `consult_pending_round`, `consult_model_unconfigured`,
  `retry_uses_extra_attempt`, `consult_in_progress`/`consult_in_progress_round`/
  `consult_in_progress_kind`/`consult_in_progress_started_at` (background
  consult task marker); refusal meta `refusal_detected`/`partial_refusal`/
  `refusal_kind`/`refusal_reasons`/`refusal_retries`/`refusal_rewrites`
- Phase 1 branch fields: `branches[]` (per-branch record with `branch_id`,
  `consultant`, `model`, `provider`, `thinking`, `focus`, `strategy`,
  `consult_round`, `status`, `phase`, `attempts`, `max_attempts`, `dir`,
  `session_id`/`session_dir`, `flags`, `last_error`, `failure_type`,
  `worker_pid`, `paused`, `cancel_requested`/`cancel_reason`, `stopped_by_ops`/
  `stop_reason`/`terminal_source`/`terminal_status` (ops terminal priority),
  timestamps, tokens/cumulative_tokens/elapsed), `main_attempts`,
  `fanout_attempts_total`;
  `attempt_history[]`/`flags[]` entries may carry `branch_id`, `consultant`,
  `model`/`consultant_model`, `strategy`, `branch_dir`, `source="consult_branch"`;
  branch status files mirror branch-local status/attempt history/flags.
- Shared knowledge files per challenge: `knowledge.jsonl` (append-only locked
  records `{id,ts,kind,branch_id,source,summary,text,evidence,paths,...}`; kinds
  `confirmed_fact|dead_end|open_idea|artifact|consult_advice|human_note`) and
  `knowledge.md` (rendered grouped view).
- wrapup runtime/result fields: `wrapup.deadline`/`deadline_epoch`,
  `started_at`/`started_epoch`, `deadline_extended`, `extension_capped`,
  `aborted_at`, `abort_reason`, `abort_kind`, plus top-level result
  `aborted_at`/`abort_reason` on wrapup abort
- `next_strategy`: concise hint derived from the last failure type
- `status.container` remains as legacy alias for the current target lease.

## State machine

`todo` → `queued` → `running` → `solved` | `partial` | `stuck` | `needs_review`
| `waiting_target` | `abandoned`.

- Intake creates `todo`.
- Scheduler promotes eligible `todo` to `queued` (wave gate) and spawns workers
  up to `[scheduling].max_workers`; remote without target -> `waiting_target`.
- Worker sets `running`, streams activity, writes candidate flags; coordinator
  validates and sets `solved`/`partial`/`stuck`.
- On ANY non-solved terminal (`stuck` or `partial` with missing subquestions),
  `auto_retry` schedules a retry after backoff (priority boosted), up to
  `max_attempts` normal attempts; `sandbox_infra` failures use the separate
  `max_infra_retries` quota. Partial retries focus on missing subquestions.
- On exhausted attempts, optional `consult` escalation creates a sanitized
  request, and if answered grants prioritized extra retry(ies).
- `solved`, `abandoned`, `waiting_target` and `needs_review` are never
  auto-retried. `needs_review` waits for a human `ops.py flag-result --ok/--fail`
  (or manual requeue/abandon). Manual `ops.py requeue` also works and clears
  pending retry/consult schedule fields while preserving `attempt_history`.

Worker isolation: each worker process gets its own challenge directory, `dist/`
untouched, `work/`/`exp/` for artifacts (plus per-attempt snapshots
`exp/attempt-<N>/`), and its own persistent per-challenge `pi` session under
`state/sessions/<slug>/` (resumed across attempts; legacy `--no-session` when
`rpc_enabled=false`). Phase 1 isolated static branches get a separate
`attempts/<branch_id>/` workspace (private notes/work/exp, shared read-only
`dist/` symlink) and a fresh session under
`state/sessions/<slug>/<branch_id>/`; in-branch retries reuse that branch dir
and session. Sandboxes/targets are not implicitly attached to `work/`.

## Usage

From `harness/` (or use absolute paths):

```bash
# 1. Intake manually or from inbox
python3 intake.py --category web --name easy1 --title "..." --description "..." \
  --difficulty easy --dist /path/to/attachment \
  --interaction remote --subquestions '[{"id":"1","name":"part1"}]' \
  --python-env work/.venv/bin/python
python3 intake.py --scan-inbox
python3 intake.py --list

# 2. Run coordinator (drains eligible work and exits, or continuous loop)
python3 coordinator.py run --once
python3 coordinator.py run
python3 coordinator.py board
python3 coordinator.py board --json

# 3. Debug a single challenge standalone
python3 worker.py --challenge test/smoke

# 4. Target lease commands (workers; remote interaction only)
python3 coordinator.py ctr-acquire --challenge cat/name --hypothesis "concrete exploit idea" --ttl 900
python3 coordinator.py ctr-list
python3 coordinator.py ctr-release --challenge cat/name

# 5. Manual flag verification / requeue (legacy coordinator CLI)
python3 coordinator.py verify --challenge cat/name --sub main --flag 'flag{...}'
python3 coordinator.py requeue --challenge cat/name

# 6. Operator control plane (JSON stdout; shared with dashboard)
python3 ops.py target-grant --challenge cat/name --host 10.0.0.5 --port 8080
python3 ops.py target-release --challenge cat/name
python3 ops.py flag-result --challenge cat/name --sub 1 --flag 'flag{...}' --ok
python3 ops.py flag-result --challenge cat/name --sub 1 --flag 'flag{...}' --fail --reason wrong
python3 ops.py stop --challenge cat/name
python3 ops.py requeue --challenge cat/name --thinking high --priority 50
python3 ops.py note --challenge cat/name --text "human hint"
python3 ops.py abandon --challenge cat/name
python3 ops.py set --challenge cat/name --wave 2 --difficulty medium --priority 10
python3 ops.py pending            # JSON list of manual-attention items

# 7. Dashboard (recommended; optional supervisor NOT required)
python3 dashboard.py --port 8765 --host 0.0.0.0
# Optional only: persistent advisory agent (never started automatically)
python3 supervisor.py              # long-lived pi RPC session, wakes on events/inbox/patrol
python3 supervisor.py --once       # one immediate patrol cycle then exit (smoke)
# Human/pi-session management instead of supervisor:
python3 coordinator.py board --json
python3 ops.py pending

# 8. Consult channel
python3 consult.py sanitize --text '...' --challenge cat/name --stats
python3 consult.py request --challenge cat/name --question "neutral technical question"
python3 consult.py pending

# 9. Tests (offline, fake pi; no tokens)
./run_tests.sh
# Optional real end-to-end smoke test (one short pi call; resets state/)
python3 smoke_test.py
```

`ops.py` contracts:
- All commands output a JSON object `{ok, action, ...}`; `pending` outputs a JSON
  list of items with `type`: `waiting_target` (includes `hypothesis`),
  `pending_flag_submission` (locally verified but not platform-confirmed),
  `needs_review` (low-confidence/suspected-wrapped flag with `confidence`/
  `evidence`/`reason`, `needs_human=true`), or
  `stuck` (includes `last_error`/`last_summary`/`last_next_steps`,
  `last_failure_type`, `auto_retry_scheduled`, `next_retry_at`, `needs_human`).
  A `stuck` item scheduled for auto retry has `auto_retry_scheduled=true` and
  `needs_human=false` so it is not mistaken for a mandatory manual decision.
- `requeue` clears `auto_retry_scheduled`/`next_retry_at`/`retry_source`/
  `consult_retry`, preserves `attempt_history`, and accepts `--thinking max`
  (worker thinking ladder) plus `--priority N`.
- `target-grant` writes `status.target = {host,port,granted_at}` and resets
  `waiting_target`/`todo`/`stuck` to `queued` without changing `attempts`.
- `flag-result` appends to `state/submissions.jsonl`; `--ok` marks the flag
  platform-verified and recomputes `solved`/`partial`; `--fail` unverifies it and
  records the rejection reason. Coordinator finalization respects the latest
  platform record for `(challenge, sub, flag)`.
- All status writes use `common.update_status` (file lock + atomic replace), so
  they are safe alongside coordinator/worker.

## Supervisor (总管) — OPTIONAL long-lived advisory agent (not required)

`supervisor.py` is a separate process (coordinator never spawns or depends on
it; `[supervisor].enabled = true` only means it may run when started
explicitly). If it is down or slow, coordinator/workers continue normally.

### State machine / wake rules

1. **Start**: acquire an instance file lock (`state/supervisor/supervisor.lock`),
   render `prompts/supervisor.md` with concrete paths, baseline the
   `events.jsonl` byte cursor (first ever start skips historical events), launch
   `pi --mode rpc` with `--session-dir state/supervisor/pi-sessions --session-id
   ciscn-supervisor` and `--tools read,bash,grep,find,ls` (cwd = repo root).
   Handshake: send `get_state`; stale nested `PI_*` env is stripped.
2. **Scan**: read new `events.jsonl` records since cursor and filter to meaningful
   events (`DEFAULT_WAKE_EVENTS`, customizable via `wake_events`/`ignore_events`:
   new/finished/stuck/stopped workers, waiting_target/target events, flag
   verified/rejected/submission, budget/timeout, human notes, consult, etc.).
   Consume `inbox.jsonl` under the same `.jsonl.lock` used by `append_jsonl`
   (read + truncate in one lock; dashboard human messages are de-duplicated in
   chat).
3. **Merge & wake**: if inbox messages, new events, or patrol timer fires, build
   one merged Chinese message. `max_events_per_wake` caps expanded event lines
   (rest reported as a count). Patrol adds a compact snapshot from
   `coordinator.py board --json` (wave/counts/slots/stuck/running/partial/
   waiting_target summaries), `ops.py pending`, and recent events tail.
   One RPC prompt is in flight at a time (`_prompt_lock` rejects overlap).
4. **Turn handling**: send `prompt`, collect `message_update`/`message_end`
   assistant text plus `tool_execution_start` commands for audit, wait for
   `agent_settled`. On timeout send `abort`; if needed kill the RPC process
   group and restart with backoff while reusing the same session id/dir. On
   process crash/nonzero exit, restart automatically (same session) and retry
   the failed wake once (`max_wake_retries`).
5. **Record**: append supervisor reply to `chat.jsonl` and an audit record
   (trigger, reply, tool calls/actions, counts, duration) to `decisions.jsonl`;
   update `status.json` heartbeat. Cursor is persisted after processing so the
   same event is not handled twice.
6. **Shutdown**: SIGINT/SIGTERM closes stdin, waits/terminates the RPC child,
   writes `running=false`, and releases the instance lock.

### Capability boundaries (also in `prompts/supervisor.md`)

- Allowed: `ops.py requeue/note/set/abandon/stop/pending`, `target-grant` only
  when a human explicitly supplies host/port (never invent addresses), and
  read-only `coordinator.py board --json`, `intake.py --list`, `read/grep/find/ls`
  on notes/activity/log summaries.
- Forbidden: editing `status.json` directly, self-verifying/submitting flags,
  spawning extra pi instances, deleting files, modifying harness code, and
  sending full challenge/flag/target details outside (consult sanitization
  rules still apply).

### Competition-day launch (default: 2 processes; supervisor optional/not required)

```bash
# From repo root; supervisor is NOT required. Coordinator + dashboard are enough.
tmux new-session -d -s ciscn -c /home/calendar/code/ciscn \
  'python3 harness/coordinator.py run'
tmux split-window -h -t ciscn -c /home/calendar/code/ciscn \
  'python3 harness/dashboard.py --port 8765 --host 0.0.0.0'
# Manage globally from a human pi session / shell instead of supervisor:
#   python3 harness/coordinator.py board --json
#   python3 harness/ops.py pending
# Optional extra pane only if you want the persistent advisory agent:
# tmux split-window -v -t ciscn:0.0 -c /home/calendar/code/ciscn \
#   'python3 harness/supervisor.py'
tmux attach -t ciscn

# One-shot immediate patrol smoke (optional, uses one real pi turn):
python3 harness/supervisor.py --once
```

## Ticket/submission JSONL formats

`state/flags.jsonl` (coordinator local verification ledger):
`{ts, challenge_id, category, name, sub_id, sub_name, flag, valid, reason, source, confidence, flag_confidence, evidence}`
(`sub_id` defaults to `"main"`; old records without it are treated as `"main"`;
new confidence/evidence fields are optional for old records).

`state/submissions.jsonl` (ops platform receipts):
`{ts, challenge_id, category, name, sub_id, flag, ok, result, reason, source}`.

## Config knobs in `harness/config.toml`

- `[pi]` executable/provider/model/thinking/extra_args
- `[sandbox]` enabled (default true in shipped config), on_failure
  (`stuck`|`fallback_host`), image_by_category/default_image, network,
  add_host_gateway, cpu/memory (default `2g`)/pids_limit/tmpfs_size/disk_limit_mb,
  container_prefix, start_timeout_sec/stop_timeout_sec, remove_on_exit, user,
  pi_executable, host_pi_config_dir, extra_args
- `[worker]` timeout_sec (0=auto = effective max_wall + hard_timeout_grace_sec),
  hard_timeout_grace_sec, coordinator_grace_sec, notes_tail_chars,
  force_minimal_prompt, max_tokens_per_attempt (default 1000000; 0/None unlimited),
  max_wall_sec, budget_multiplier_per_attempt (default 1.25),
  stall_sec, inflight_tool_max_sec (default 600),
  rpc_enabled (default true), session_dir (default `../state/sessions`),
  rpc_handshake_timeout_sec (default 30), wrapup_enabled (default true),
  wrapup_grace_sec (default 90), wrapup_tool_extend_max_sec (default 240;
  tool-driven wrapup deadline cap = grace + extend max, 0 disables extension),
  optional wrapup_max_wait_sec (overrides total wrapping_up duration),
  max_cumulative_tokens (default 0 disabled),
  steer_poll_sec (default 1.0), heartbeat_interval_sec (default 5.0),
  heartbeat_activity_sec (default 30.0), status_update_interval_sec (default 0.25)
- `[competition]` start_time (empty = no wave gating; still preferred by
  `global_max_wall_sec` when set), wave_start_minutes. When start_time is empty,
  `global_max_wall_sec` measures real elapsed time from the persisted
  coordinator run start `state/coordinator/started_at` (created on first run,
  reused across restarts, never summed per-challenge elapsed). New run:
  `coordinator.py reset-run-clock` (or delete that file); wave gating remains
  driven independently by `competition.start_time`/wave_start_minutes.
- `[scheduling]` max_workers, min_free_mem_mb (default 2048; 0 disables),
  mem_check_interval_sec, optional meminfo_path, min_free_disk_mb (default 2048;
  0 disables), disk_check_interval_sec, optional disk_check_path,
  optional coordinator_lock_path, max_containers, container TTLs, priority_fn
  (`wave_first`/`points_first`), wave weights, difficulty bonus, points weight,
  retry penalty, auto_retry (default true), max_attempts (default 4),
  retry_backoff_sec (default 30), retry_backoff_mode (`linear`/`exponential`),
  retry_priority_boost, max_infra_retries (default 2),
  requeue_stuck_on_wave3 (legacy compatibility), kill_on_stall,
  attempt_thinking (default `["high","max","max","max"]`), attempt_models ([]),
  consult_priority_boost, global_max_tokens/global_max_wall_sec (0 disables),
  poll interval. `global_max_wall_sec`: competition.start_time when present,
  else persisted `state/coordinator/started_at` (real wall clock, not sum of
  per-challenge total_elapsed_sec).
- `[flag]` regex/prefix (per-challenge override in `metadata.flag_regex`/`flag_prefix`)
- `[intake]` default wave by difficulty
- `[consult]` provider/model/executable/thinking/timeout/keywords,
  `request_timeout_sec` (0=auto: max(60, broker_timeout_sec+60) when broker
  enabled else 60; explicit values clamped above broker_timeout_sec when broker
  enabled), `broker_timeout_sec`, `refusal_retries`, `worker_requests_enabled`/
  `worker_max_requests_per_attempt`,
  guardrail_terms/neutralize_map (meaning-preserving neutralization table;
  empty table disables, omitted falls back to built-in defaults),
  guardrail_watch_terms (optional residual-report term list);
  Phase 1 multi-model/fan-out keys: `[[consult.models]]` array of tables
  (`name/provider/model/thinking/focus/enabled/executable`), legacy
  `provider/model/thinking` fallback when `models` absent/empty,
  `fanout_enabled` (static branch fan-out; default auto when models configured),
  `max_consultants` (0 = all enabled), `max_fanout_branches` (default 3),
  `branch_attempts_per_branch` (default 1), `max_fanout_total_attempts`
  (default 6);
  multi-round policy: auto_on_attempt_failure (default true when any new key
  present), first_consult_after_failed_attempts (default 1),
  failed_attempts_between_consults (default 1), max_consult_rounds (default 3),
  extra_attempts_per_consult (default from consult_extra_attempts=1);
  legacy-only configs use auto_on_exhausted (default true) +
  consult_extra_attempts (default 1)
- `[knowledge]` shared knowledge config: enabled (default true),
  prompt_max_chars (default 4000), max_items_per_kind (default 6)
- `[policy]` path (dynamic policy file, default `../state/policy.json`),
  max_parallel_attempts (shipped 3; Phase 1 per-challenge static branch
  concurrency cap; remote/local sequential), optional pause_all default
- `[orchestrator]` cursor_path, audit_log, targets_dir (local benchmark helper
  only), watch_poll_sec/watch_timeout_sec, long_running_sec/quiet_sec/
  inflight_tool_max_sec (monitor alert thresholds)
- `[doctor]` disk_warn_free_gb/disk_fail_free_gb
- `[supervisor]` enabled (explicit start only), provider/model/thinking
  (empty inherits `[pi]`), patrol_interval_sec (default 300),
  max_events_per_wake, max_wake_retries, poll/heartbeat/timeout/abort_grace,
  restart backoff, session_id/session_dir, inbox/chat/decisions paths,
  wake_events/ignore_events filters
- `[dashboard]` optional chat_limit/chat_max_len/chat_unanswered_sec/
  supervisor_stale_sec, plus notes/pending/events thresholds
- `[proxy]` optional HTTP(S) proxy override

### Recommended defaults for the next benchmark round

```toml
[pi]
thinking = "high"

[sandbox]
memory = "2g"
cpu = "2"

[worker]
max_tokens_per_attempt = 1000000
max_wall_sec = 2400          # hard pwn recommended; 1500-1800 for lighter loads
timeout_sec = 0              # auto: effective max_wall + hard_timeout_grace_sec
hard_timeout_grace_sec = 45
budget_multiplier_per_attempt = 1.25
stall_sec = 600
inflight_tool_max_sec = 600
rpc_enabled = true
session_dir = "../state/sessions"
rpc_handshake_timeout_sec = 30
wrapup_enabled = true
wrapup_grace_sec = 90
wrapup_tool_extend_max_sec = 240  # cap long-tool wrapup extension; 0 disables
max_cumulative_tokens = 0
steer_poll_sec = 1.0
heartbeat_interval_sec = 5.0
heartbeat_activity_sec = 30.0

[scheduling]
max_workers = 4              # 27G host: 7x4g sandboxes + Java targets caused OOM
min_free_mem_mb = 2048
mem_check_interval_sec = 10
min_free_disk_mb = 2048
disk_check_interval_sec = 10
auto_retry = true
max_attempts = 4
max_infra_retries = 2
retry_backoff_sec = 30
retry_backoff_mode = "linear"
retry_priority_boost = 150
attempt_thinking = ["high", "max", "max", "max"]
attempt_models = []
consult_priority_boost = 5000
global_max_tokens = 0
global_max_wall_sec = 0

[consult]
# Recommended default: consult after the first failed attempt, up to 3 rounds,
# 1 extra attempt per consult after normal attempts are exhausted.
auto_on_attempt_failure = true
first_consult_after_failed_attempts = 1
failed_attempts_between_consults = 1
max_consult_rounds = 3
extra_attempts_per_consult = 1
# Phase 1 multi-model fan-out + static isolated branches:
fanout_enabled = true
max_consultants = 0
max_fanout_branches = 3
branch_attempts_per_branch = 1
max_fanout_total_attempts = 6

[[consult.models]]
name = "astra"
provider = "magpie"
model = "hanbao-party-gpt/gpt-6.3-astra"
thinking = "high"
enabled = true
focus = "Prioritize concrete prioritized next steps, falsifiable hypotheses, and verification checks."

# Legacy-only fallback (ignored when the new keys above are present):
# auto_on_exhausted = true
# consult_extra_attempts = 1
thinking = "high"

# Guardrail-context neutralization table (see harness/config.toml for the full
# default list). Identifier/secret/keyword redaction still emits
# [FLAG]/[IP]/[URL]/[CHALLENGE]/[REDACTED]; these entries only rewrite
# high-level trigger terms in a single non-recursive pass, e.g.:
# [consult.guardrail_terms]
# "security" = "reliability"
# "vulnerability" = "edge-case defect"
# "exploit" = "reproduction"
# "attack" = "test scenario"
# "privilege escalation" = "permission handling issue"
# "安全" = "可靠性"
# "漏洞" = "缺陷"
# "攻击" = "测试场景"

[knowledge]
enabled = true
prompt_max_chars = 4000
max_items_per_kind = 6

[policy]
max_parallel_attempts = 3
```

For a specific hard pwn challenge that needs more time, prefer metadata overrides
in `status.json` / intake metadata rather than raising global concurrency:
`{"max_wall_sec": 2400, "timeout_sec": 3600, "max_attempts": 4}` (or
`"timeout_sec": 0` for auto hard timeout). For explicit positive `timeout_sec`,
ensure it is clearly larger than `max_wall_sec * multiplier^(attempt-1)`.

Local benchmark dummy flags: `benchmark/2025-quals/import_2025.py` writes only
non-sensitive local target info (start command / URL / port / flag location) to
challenge dirs; `dummy_flag` values remain only in
`benchmark/2025-quals/targets/targets.json`. `import_2025.py --check` validates
that no dummy flag leaks into imported challenge state/notes/description, and
`--fresh` rebuilds without them. Harness intake/prompts do not special-case or
expose dummy flags.

## Pi non-interactive invocation — verified findings (pi 1.10.0 / 1.11.0)

Default worker command is now persistent RPC mode (prompt sent via stdin JSONL
after `get_state`; `--session-dir`/`--session-id` resume across attempts):

```bash
pi --provider magpie --model group/opgs --thinking high \
   --mode rpc \
   --session-dir <repo>/state/sessions/<slug> --session-id ciscn-<slug> \
   --no-extensions --no-skills --no-prompt-templates \
   --no-context-files --no-mcp --no-approve --offline \
   --tools read,bash,edit,write,grep,find,ls
```

Legacy fallback (`[worker].rpc_enabled=false`) uses the original one-shot JSON
command (with per-attempt `--thinking` selection):

```bash
cd challenges/<cat>/<name>
env -u PI_SESSION_ID -u PI_SESSION_FILE -u PI_PROVIDER -u PI_MODEL \
    -u PI_REASONING_LEVEL -u PI_CODING_AGENT -u AI_AGENT \
    PI_OFFLINE=1 PI_SKIP_VERSION_CHECK=1 PI_TELEMETRY=0 \
  pi --provider magpie --model group/opgs --thinking high \
     --mode json \
     --no-session --no-extensions --no-skills --no-prompt-templates \
     --no-context-files --no-mcp --no-approve --offline \
     --tools read,bash,edit,write,grep,find,ls \
     -- "$PROMPT"
```

Key conclusions (verified with pi 1.11.0 real RPC sandbox smoke + offline fake
RPC tests):
- **RPC protocol**: strict LF-framed JSONL on stdin/stdout; `response` records
  correlate by `id`, session events stream on stdout (`agent_start`,
  `message_start/update/end`, `tool_execution_start/end`, `agent_settled`,
  compaction/retry events). `get_state` returns `sessionId`/`sessionFile`;
  `prompt` response only means accepted (`data.disposition` = started/queued/
  handled), completion is `agent_settled`. `steer` queues supplemental guidance
  delivered after the current assistant turn; `abort` cancels. stdout is read
  continuously on a thread (no unread pipe deadlock) and mirrored line-by-line
  to the events file; stderr is separate `.stderr.log`, never parsed as
  protocol. Closing stdin requests orderly shutdown; timeout path sends
  `abort`, closes stdin, then terminates/force-cleans.
- **`--mode json` legacy**: stdout is strict JSONL; worker streams from the
  redirected file and reads final assistant text from the last assistant
  `message_end`; checks `stopReason` and `agent_settled.aborted`.
- **Sanitize nested `PI_*` env**; pass provider/model explicitly.
- **`--no-approve --no-context-files`** prevent project trust prompt and parent
  context leakage; legacy additionally uses `--no-session`, RPC uses fixed
  `--session-dir`/`--session-id` (persistent per challenge, same cwd required
  for pi to resume the existing session file). `--offline` disables
  version/network catalog calls but model API calls still work.
- **Timeout/budgets**: worker triggers graceful wrapup first (RPC) and falls
  back to killing the pi process tree; coordinator enforces hard timeout /
  stall wrapup deadline on the worker process group. Never put pi in a separate
  session from its worker.
- **Real smoke result (temporary dir, not live state)**: docker `-i` + real
  `pi --mode rpc` inside `ciscn/crypto-ml-forensics` completed `ls` + notes +
  structured JSON in ~13s; `get_state` handshake succeeded, events/logs/result
  written, session file created under `state/sessions/<slug>/`, container
  removed (`docker ps` clean); a second RPC `get_state` with same
  cwd/session-dir/session-id reported the same sessionFile and
  `messageCount=9` (session resume verified without another model call).
  Latest request `usage.totalTokens` was 4923 (cumulative sum across turns
  17404, dominated by cacheRead), confirming context vs cumulative semantics.
- **Consultant model** is intentionally not hardcoded; `consult.py ask` exits 2
  until `[consult].model` is configured.
- **Verifier trust boundary**: worker-written verification is reset/ignored;
  coordinator validates regex and writes `state/flags.jsonl`; platform results
  are reconciled through `state/submissions.jsonl`.

## Known limitations / TODO

- Target backend is still bookkeeping (SQLite leases); no automatic target
  provisioning/health check yet. Worker sandboxes are real Docker containers
  (see `[sandbox]` above) with the noted shared-state and prototype-credential
  limitations.
- Sandbox provider credentials still come from a filtered copy of host
  `models.json`; TODO use ephemeral per-run keys.
- Platform interaction is adapter-driven (`platform_cli.py` + `platform-ops` skill):
  no real platform is hardcoded. Live first-use requires read-only rehearsal and
  manual adapter review (SPA/JS signature/captcha/2FA/interface changes need human
  intervention or updated probe/HAR). Without an adapter, intake remains
  inbox/manual and `ops.py flag-result` remains the manual scoreboard entry point.
- Flag format verification is regex/prefix plus worker confidence/evidence and
  heuristic wrapper detection (previously rejected plaintext wrapped into a
  flag); novel formatting tricks still need human review via `needs_review`.
- Coordinator singleton protection is an OS flock + `state/locks/coordinator.lock`
  (`run` refuses a second instance, `run --force` stops a cmdline-verified
  existing coordinator). Direct programmatic use of `Coordinator.run_once()` in
  custom scripts bypasses the CLI lock; always launch via `coordinator.py run`.
  Adopted live RPC workers are monitored through status/wrapup/steer files
  (new coordinator does not take over the old worker's stdin directly).
- Notes compaction is deterministic/extractive; no LLM-generated summary yet.
- `smoke_test.py` wipes gitignored `state/` and `challenges/test/smoke` for a
  clean run (never run it against live competition state).
- Supervisor depends on the model honoring prompt boundaries; tool allowlist
  (`read,bash,grep,find,ls`) removes edit/write but bash can still run arbitrary
  commands. Do not grant it credentials it should not use. Only one supervisor
  instance may run at a time (file lock).
- Supervisor cursor persistence is at-least-once across a crash mid-wake: a
  crash before cursor save may re-read the same event, though RPC crashes mid-
  turn are retried once using the persisted session.
- `ctl steer` is consumed by running RPC workers and acked via
  `state/control/steer/<slug>.ack.json` + status fields; when a legacy
  (`rpc_enabled=false`) or non-running worker is present entries stay pending
  (not dropped). `ctl parallel` remains a legacy placeholder: it records
  requests (`supported=false, applied=false`); Phase 1 real same-challenge
  parallelism comes from multi-model consult fan-out creating isolated static
  branches (`interaction=static`) bounded by `[policy].max_parallel_attempts`,
  `max_workers`, memory/disk guards and fan-out caps (see
  `PARALLEL_ATTEMPTS.md`). Remote/local remain single sequential attempts;
  Phase 2 will add target locking/shared-target coordination and remote/local
  parallel branches. Remote/local `ctl parallel` requests still require
  `--allow-shared-target` acknowledgement.
- RPC session resume relies on pi resolving `--session-id` in the current
  working directory: worker always runs with `cwd=challenges/<cat>/<name>`.
  Real pi session filenames include a timestamp prefix (`<ts>_<id>.jsonl`);
  use handshake `sessionFile` or `status.pi_session_file` rather than assuming
  a filename. Sessions are intentionally preserved after solved/abandon; remove
  `state/sessions/<slug>/` manually for a fresh session. RPC handshake failure
  is classified `rpc_infra` (no silent fallback to legacy JSON; flip
  `rpc_enabled=false` manually to use the legacy path).
- Local benchmark targets (`ctl target start/stop/status`) are offline simulation
  helpers only; production dynamic challenges use platform-issued remote targets
  granted via `ctl target-grant` (one target instance per challenge, 2 slots).
- `monitor.py` blocking watch polls file mtimes/state signature (stdlib only); an
  abrupt file rewrite/truncation is detected via inode/size reset, and an empty
  timeout digest intentionally omits current board/alerts (it means "no new
  change since cursor").

## Next steps

1. Wire target lease pool to actual Docker/instance provisioning and write
   host/port into `status.target` (plus health checks and TTL stops).
2. Platform adapter live rehearsal: `platform_cli.py` + `platform-ops` skill cover
   configurable platform API discovery/credentials/intake/containers/submission
   and write `flag-result`; next step is live dry-run rehearsal against the real
   competition platform (SPA/CSRF/captcha/2FA specifics) and tightening adapter
   presets if needed.
3. Auto-dispatch pending consult requests with rate limits and inject answers
   into `notes.md`.
4. Phase 2 scheduling work: remote/local isolated parallel attempts with
   shared-target locking/read-only probe coordination and target-instance
   interference protection (Phase 1 only parallelizes `interaction=static`
   consult fan-out branches); richer dashboard visualization of
   phase/steer/wrapup and branch timelines; global fair-share fan-out quota
   across challenges.
5. Stronger scheduling/reporting metrics (per-category quotas, token/cost
   timeline, post-competition export).

## RUN6 workflow improvements (blocked preflight, lease renew, worker consult, broker/refusal, ctl set)

- **Blocked preflight status (`blocked`)**: worker prompts (`prompts/base.md` + each category playbook) instruct a preflight check of required runtime data/services/oracle/attachments before deep enumeration. Workers may return `{"status":"blocked","blocked_reason":"missing_runtime_data|missing_oracle|needs_live_target|incomplete_attachment", ...}` (or `status` with `blocked_reason`). Worker/coordinator record `status="blocked"`, `blocked_reason`, `failure_type="blocked"`, and `attempt_history[].blocked_reason`; coordinator does **not** auto-retry or auto-consult blocked challenges. `monitor` emits a `blocked` alert group; `ops.py pending` includes `type="blocked"`; operator/supervisor recovers with `ctl unblock --challenge <id>` (records `blocked_history`) or `ctl retry/requeue` (clears blocked fields). Legacy `stuck`/`partial` statuses remain compatible. `blocked` is terminal until manual unblock/requeue.
- **Target lease TTL alignment + auto-renew**: `[scheduling]` has `target_lease_autorenew = true`, `target_lease_ttl_sec = 1200`, `max_target_lease_ttl_sec = 3600` (legacy `container_ttl_sec`/`max_container_ttl_sec` remain aliases). Default acquire TTL covers effective `max_wall_sec + hard grace (+ wrapup grace)` (bounded below by configured max only when max >= required), preventing RUN6-style `container_expired` during a normal attempt. While a lease's challenge has an active worker/branch (`children` or status/branch `running`), coordinator renews leases approaching expiry and renews expired active leases in `reap_containers` (`target_lease_renewed` event + `status.container` update); expired leases for inactive challenges are still reclaimed (`container_expired`). 2-slot global limit is unchanged. Explicit `--ttl` values are honored.
- **Active worker consult requests**: workers can call `consult.py request-worker --challenge <id> --question "<neutral technical question>"` (also rendered in helper commands) or write `consult_request.json` in the workspace root; helper writes `state/control/worker_consult/<slug>.json` (deduplicated while pending). Coordinator consumes pending requests through the sanitized request + configured consultant model list (`worker_requests_enabled=true`, `worker_max_requests_per_attempt=3`), writes advice to `notes.md` (`[consult-worker]`), shared `knowledge.jsonl`, and status (`worker_consult`, `worker_consult_advice`, `worker_consult_history`), and queues an RPC `steer` (`source="worker_consult"`) for the still-running worker (or just stores advice for next attempt if no active worker). Per-attempt cap marks extra requests `rate_limited`; old manual `consult.py request`/pending flow still works. `monitor` shows pending worker consult requests under `consult_pending` (`type="worker_consult_pending"`).
- **Consult refusal detection + rewrite retry**: `consult.py` detects full/partial refusals, empty/very-short answers, and disclaimer openings (EN/ZH) and records `refusal_detected`, `partial_refusal`, `refusal_reasons` in every response meta. On refusal it auto-rewrites a shorter, more abstract high-level methodology/checklist/verification request (notes excluded, still forced through sanitizer + broker if enabled) and retries `[consult] refusal_retries = 2` times, recording each retry request/response/status/refusal flags in request `refusal_retries`; still refused marks the model `refused`/`failed` and never blocks other models in fan-out. No infinite retries.
- **Optional broker semantic rewrite (`[consult] broker_enabled`)**: default `false` (legacy behavior); recommended `true` for guardrail-strict strong models. Broker inherits local worker model `[pi]` provider/model/thinking unless `broker_provider/broker_model/broker_thinking` (and optional `broker_executable`, `broker_timeout_sec=120`) are set; it **must not** match any guarded strong consultant model (guard rejects with `rejected_guarded_model` fallback). Boundary: **deterministic sanitizer always runs first** on raw question + notes (identifiers/secrets/flag formats/title/host/IP/path/CTF keywords redacted + guardrail terms neutralized); broker only receives that already-sanitized text and uses `prompts/consult_broker.md` to produce a neutral, abstract technical brief (multiple angles allowed). Broker output is audited (`state/consult/broker/<...>.input.txt/.output.txt/.json` + `request.broker`) and **forced through `sanitize_text` + leak scan again** before the strong-model outgoing prompt. Broker failure/timeout/empty/leak (or guarded model) falls back to deterministic sanitized text. Strong models never receive raw challenge identifiers/secrets.
- **`ctl set` / `unblock`**: `ctl set --challenge <id> [--priority N] [--wave W] [--difficulty D] [--max-wall-sec S] [--timeout-sec S] [--max-tokens-per-attempt N] [--max-attempts N] [--thinking LEVEL] [--model MODEL]` updates status/metadata, logs `challenge_updated_by_ops` + appends audit `actions.jsonl`; old `ops.py set --wave/--difficulty/--priority` remains compatible. `ctl unblock --challenge <id>` recovers blocked challenges; all mutating ctl commands audited.
- **New tests**: `tests/test_run6_fixes.py` (fake/mock only) covers blocked no-retry/no-consult/monitor/ops-unblock, lease TTL alignment/renew/reap/2-slot/autorenew-disabled compat, worker consult dedup/limit/raw fallback/RPC steer, ctl set audit/ops compat, refusal detect/rewrite retry/exhaustion, broker success/failure/leak/guard/compat. Full suite passes (233 tests).
