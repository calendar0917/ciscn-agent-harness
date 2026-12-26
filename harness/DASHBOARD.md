# CISCN Harness Dashboard

本地零依赖 Web 指挥台，用于比赛期间在浏览器里实时查看全局状态、每个 worker 的进度，并通过 `ops.py` 完成人工介入（申请靶机、提交 flag、重试/提示/停止/放弃）。后端仅使用 Python 3 stdlib（`http.server` / `sqlite3` / `subprocess`），前端为原生 HTML/CSS/JS，无 CDN、无外部字体/图标库、完全离线可用。

## 启动

```bash
# 在仓库根目录或任意目录都可以
python3 harness/dashboard.py
# 浏览器打开 http://<host>:8765/
```

可选参数：

```bash
python3 harness/dashboard.py \
  --port 8765 \
  --host 0.0.0.0 \
  --config harness/config.toml \
  [--state-dir /path/to/state] \
  [--challenges-dir /path/to/challenges] \
  [--ops-script /path/to/ops.py]

# 示例：使用测试配置/临时状态目录（不会污染真实 state/challenges）
python3 harness/dashboard.py --config /tmp/ciscn-dashboard-demo/config.toml --port 8800
```

说明：

- 默认配置为 `harness/config.toml`，挑战目录/状态目录复用 `common.py` 的 `load_config` / `path_cfg` 解析规则（相对路径基于 `harness/`）。
- `--state-dir` 会同时派生 `logs_dir`、`results_dir`、`flags_ledger`、`events_log`、`consultant_dir`；`--challenges-dir` 覆盖 `challenges_dir`。
- `--ops-script` 默认指向 `harness/ops.py`，主要便于测试/演练时替换。
- **注意**：真实 `ops.py` 只接受 `--config`，不会感知 dashboard 的 `--state-dir/--challenges-dir` 覆盖。如果使用非默认状态目录并希望写入也落到同一目录，请写一份指向该目录的 config 并同时给 dashboard 与 ops 使用 `--config <that config>`（dashboard 会自动把自定义 `--config` 传给 `ops.py`）。
- 没有鉴权，默认绑定 `0.0.0.0` 供队友内网访问；请只在可信比赛局域网使用，或用 `--host 127.0.0.1` 仅本机访问。

## 页面功能

### 1. 顶部总览条（粘性置顶）

- 系统时间、比赛已进行 elapsed（配置了 `[competition].start_time` 时按比赛开始计算；未配置时退回“最早题目开始/创建时间以来的会话时长”，并标注“会话已进行”；未开始显示“未开始”）、active wave（无 `start_time` 时显示“全部开放”）。
- 状态计数：todo / queued / running / solved / partial / stuck / needs_review / waiting_target / abandoned；点击状态 chip 可直接筛选题目列表。
- 已验证 flag 数 / 平台已确认数（来自 `state/flags.jsonl` 与 `state/submissions.jsonl`，分别按 `(challenge, sub/flag)` 去重）。
- 靶机槽位可视化（2 槽，来自 `state/harness.db` 活跃 lease；无 DB lease 时回退到 status 的 `target` 字段）：显示 challenge id / 题名 / host:port / 剩余 TTL 与进度条，点击槽位打开对应题目详情。
- Active workers 数（status=running）、累计 token、平均 token 速率（tokens/min，按 elapsed 计算）。
- 连接状态（实时 SSE / 重连中 / 轮询兜底 / 离线）与 `ops.py` 就绪状态。
- 提示音开关（默认静音，开启后新 flag 验证/新待办会响；偏好存 localStorage，音效用 WebAudio 生成，无外部音频文件）。

### 2. 人工待办队列（主栏置顶，内部滚动避免挤走题目列表）

来源优先使用 `python3 harness/ops.py pending`；失败/缺失时自动从 status 文件推导（页面显示“本地推导”及原因）。三类卡片：

1. **待申请靶机**（waiting_target 且无 target）：题名、id/category/wave/状态、worker hypothesis；按钮“已申请，填入地址”→ Modal 填 host/port → POST `target-grant`。“查看详情”打开抽屉。
2. **待提交 Flag**：sub id/子题名、flag 字符串（等宽）、一键复制、本地已验证/候选徽章、置信度、来源、证据（evidence）、说明；`needs_review` 候选会显示“待复核”原因/证据；按钮“平台提交成功 / 失败”→ POST `flag-result`（失败有确认弹窗，避免误点）。
3. **需要决策**：stuck / needs_review 或 running 停滞超时（`[dashboard].decision_stale_sec`，默认 900s）；展示 last_error/last_summary/last_next_steps、attempts、停滞时长；操作：重试（可填 thinking 级别）、注入提示（Modal textarea → `note`）、停止（`stop`）、放弃（`abandon`）。

空待办时显示“暂无人工待办”；若 `ops.py` 缺失/失败会显示提示条（仍是可用的本地推导视图，但写入操作会返回清晰错误）。

### 3. 题目列表

- 搜索（id / 题名 / category / 摘要 / hypothesis / 最后 activity / 难度 / 状态）。
- 筛选：类别、状态、波次；排序：默认（活跃优先+波次）、按状态、耗时 ↑/↓、Notes 最久未更新、Token ↓、按波次；一键清空。
- 列：题名+id+interaction/子题数、状态徽章、类别、W、attempt/max、耗时（running 实时走秒）、Notes 最后更新时间（相对时间；活跃状态超过黄/红阈值变色，solved/abandoned 保持中性避免噪音）、Flags `已验证/候选` 比例+进度条、Token、卡住原因摘要（悬浮显示完整文本）。
- 点击任意行打开右侧详情抽屉，不跳页；支持键盘 Esc 关闭。

### 4. 单题详情抽屉

- 标题区：题名、状态、id、类别、wave、难度、分值、interaction。
- 操作与基本信息：重试（thinking 可选）、注入提示、停止、放弃、改 wave / difficulty / priority（Modal）、Target host/port 表单（绑定/更新/释放）；kv 信息含 attempts、当前/累计耗时、tokens、notes 更新时间、target、起止时间、tags；题面描述可折叠。
- **当前在做什么**：高亮最后一次 activity（kind/tool/相对时间/tokens/摘要）+ 最近 20 条 activity 时间线（最新在前）。
- **notes.md**：默认展开、可折叠，纯文本 `pre-wrap` 展示（最多读取 512KB，超出标记已截断），显示更新时间与字符数。
- **Candidate Flags**：逐条展示 sub、子题名、flag（可复制）、本地已验证/候选、平台确认/失败/未提交、置信度、验证时间、来源、原因、平台回执；可直接点“平台成功/失败”。有 `subquestions` 时额外显示子题列表。
- **结果与最近一次运行**：`last_summary` / `last_next_steps` / `last_error`；`state/results/<slug>.json` 的 duration/usage（input/output/cacheRead/reasoning/totalTokens）/stop_reason/returncode/timed_out/tool_counts/final_text（折叠）。API 额外提供 RPC worker 字段：`phase`、`phase_since`、`heartbeat_at`、`last_event_at`、`last_token_at`、`last_tool`、`context_tokens`、`cumulative_tokens`、`worker_mode`、`pi_session_id`、`wrapup`/`wrapup_reason`（旧 status 缺失时返回 null/0，保持向后兼容）。
- **Phase 1 隔离并行分支（`branches[]`）**：展示每个静态 fan-out 分支的状态徽章、branch_id、顾问 `consultant` / `model`、attempt/max、tokens/耗时、`strategy` 摘要、`last_error`、cancel 状态；每个 queued/running 分支有独立“停止该分支”按钮（POST `/api/ops/stop` 携带 `{challenge, branch}`，后端校验 branch id 正则并通过 `ops.py stop --branch ...` 执行；running 分支会被杀掉并标记 `cancelled`，其他分支不受影响）。`first-verified-branch-wins` 后其他分支显示 `cancelled_winner`。
- **共享知识（`knowledge.md` / `knowledge.jsonl`）**：详情抽屉底部默认折叠、展开时懒加载/展示（`/api/challenge/<id>` 返回 `knowledge: {exists, count, text}`，最多读取 512KB）；包含 `confirmed_fact/dead_end/open_idea/artifact/consult_advice/human_note` 分组渲染内容；无知识文件时显示空态。分支详情仍可在 `challenge.branches[]` 查看，主目录 `notes.md/work/exp` 与分支私有 notes/work/exp 不混用。
- **原始 pi 事件 tail**：默认折叠且**不请求**；展开时懒加载 `GET /api/challenge/<id>/raw-events?lines=150`，只从文件尾部读取（不整文件加载），单行超过 4000 字符截断，可手动刷新 tail。

### 5. 总管聊天面板（侧栏顶部）

- 位于右侧栏顶部（事件流上方），移动端/窄屏下移堆叠；保留现有深色主题与响应式布局。
- 消息气泡区分「队友 / 总管 / 系统」，显示中文角色、时间与纯文本内容（`textContent` 文本渲染，不使用消息 HTML，防 XSS）；总管巡检/事件/回复类型在标签上标明。
- 顶部状态徽章：总管在线 / 未启动 / 状态异常（读取 `state/supervisor/status.json` 心跳 + PID）；未启动或未运行仍可查看历史消息，并提示“消息会保存在 inbox，启动 supervisor.py 后处理”。
- 输入框发送：`POST /api/chat/send {text, from?}` → 追加 `state/supervisor/inbox.jsonl` 并同步记入 `chat.jsonl`；Enter 发送、Shift+Enter 换行；长度/空内容/字段类型校验（默认最多 4000 字符）。可选的快捷话术按钮：看板总结 / 异常卡点 / 需要人工。
- “需要人工处理”提示：解析总管最新回复中“需要人工处理”小节（忽略“无/暂无”），非空时在面板顶部高亮展示；总管消息气泡也同步高亮。
- 未回复提示：最后一条是人类消息且之后无总管回复时，若总管离线或超过 `[dashboard].chat_unanswered_sec` 未回复，显示“总管尚未回复/未启动”提示。
- 实时更新：聊天记录/版本号纳入 `/api/snapshot` 与 SSE 快照签名，新消息通过现有 `event: snapshot` 实时出现；断线时仍可用 2s 轮询兜底。

### 6. 全局事件流侧栏

- 合并：`state/events.jsonl`、`state/flags.jsonl`（flag 账本）、`state/submissions.jsonl`（平台回执）、以及 dashboard 运行时检测到的状态变化（`status_changed` / `challenge_added` / `challenge_removed`）。
- 最新在前；新事件高亮 7 秒；新 flag 验证 / 新平台确认 / 新待办触发 toast（可选提示音）；点击事件里的 challenge id 打开抽屉。
- 仅在语义状态变化时通过 SSE 推送（避免每秒全量重发）；浏览器端计时器本地走秒。总管消息/状态/提示变化同样会改变快照签名并触发推送。

### 7. 状态与视觉

- 深色主题（8 小时盯屏），状态颜色统一：solved 绿、partial 青、running 蓝（脉冲）、stuck 红、needs_review 黄、waiting_target 橙、abandoned 灰、queued 紫、todo 灰。
- flag/命令/时间用等宽字体；圆角卡片、清晰的 panel/卡片层级；1440 与 1920 宽屏自适应多列（待办卡 auto-fit 2~4 列），窄屏（<=1180）侧栏下移、表格隐藏次要列、抽屉全屏宽。
- 加载态（骨架/占位）、空状态（无题目/无待办/无事件/无 notes/无 activity/results）、错误态（顶部错误条+重试、抽屉加载失败重试、Modal 内错误、Toast）均有覆盖。

## 后端 API 列表

所有 JSON 响应带 `Cache-Control: no-store`；错误统一 `{"ok": false, "error": "..."}`。

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/`、`/index.html` | 返回 dashboard HTML |
| GET | `/static/<file>` | CSS/JS 静态资源（防目录穿越） |
| GET | `/api/health` | `{"ok": true, "ts", "service"}` |
| GET | `/api/snapshot` | 完整快照：`now/now_epoch`、`thresholds`、`competition`、`overview`、`leases`、`challenges`（列表摘要）、`pending`、`events`（最近 N 条）、`chat`（近期消息/版本号/总管状态/提示）、`meta`（路径/ops 状态） |
| GET | `/api/pending` | 仅待办队列：`{source: "ops"|"derived", ops_error, ops_exists, items, counts}` |
| GET | `/api/events?limit=N` | 最近事件合并流（默认按快照上限） |
| GET | `/api/chat?limit=N` | 总管聊天：`{ok, messages, version, supervisor, alive, pending_inbox, waiting_reply, unanswered, needs_human, needs_human_text, notice}`；`limit` 1..500（默认 `[dashboard].chat_limit`），消息按时间正序，取最近 N 条 |
| POST | `/api/chat/send` | body `{text, from?}`，校验非空/字符串/长度/`from` ≤64；写入 `state/supervisor/chat.jsonl`（human 气泡）与 `inbox.jsonl`（供 supervisor 消费），返回 `{ok, ts, from, message}`；错误 400 |
| GET | `/api/stream` | **SSE**：`event: snapshot` + 完整快照 JSON；语义未变时每 10s 发 `: keepalive`；浏览器断线自动重连，并带 2s 轮询兜底 |
| GET | `/api/challenge/<cat>/<name>` | 单题详情：challenge 摘要（含 `branches[]`/`branch_count`）、description、metadata、tags、notes、activity（最近 20，最新在前）、flags（含 ledger/platform）、subquestions、result、last_summary/next_steps/error/last_usage、`branches[]`（consultant/model/strategy/status/phase/attempts/tokens/last_error/dir/session 等）、`knowledge`（`exists/count/text`）、raw_events 元信息 |
| GET | `/api/challenge/<cat>/<name>/raw-events?lines=150` | 原始 pi 事件 tail（`lines` 1..500，逐行截断到 4000 字符，仅尾部读取） |
| POST | `/api/ops/target-grant` | body `{challenge, host, port}` → `ops.py target-grant --challenge ... --host ... --port ...` |
| POST | `/api/ops/target-release` | body `{challenge}` → `ops.py target-release --challenge ...` |
| POST | `/api/ops/flag-result` | body `{challenge, sub?, flag, ok: true|false}` 或 `{..., result: "ok"|"fail"}` → `ops.py flag-result ... --ok|--fail` |
| POST | `/api/ops/stop` | body `{challenge, branch?}` → `ops.py stop --challenge ... [--branch <branch_id>]`（带 branch 时只停该分支并校验 branch id；不带时停所有活跃分支/main） |
| POST | `/api/ops/requeue` | body `{challenge, thinking?, priority?}` → `ops.py requeue ... [--thinking LEVEL] [--priority N]` |
| POST | `/api/ops/note` | body `{challenge, text}` → `ops.py note --challenge ... --text ...` |
| POST | `/api/ops/abandon` | body `{challenge}` → `ops.py abandon --challenge ...` |
| POST | `/api/ops/set` | body `{challenge, wave?, difficulty?, priority?}`（至少一项）→ `ops.py set ...` |

POST 状态码约定：

- `200` + `{ok: true, action, challenge, returncode, stdout, stderr}`：ops 执行成功。
- `400`：参数校验失败（非法 challenge id、空 host、port 越界、flag 为空/以 `-` 开头、非法 thinking/priority 等）。
- `404`：未知 action / 未知题目。
- `502`：ops.py 执行返回非 0、超时、或输出失败；响应含 `error`、`returncode`、`stdout`、`stderr`、`command`。
- `503`：找不到 ops.py；`error` 为清晰中文提示（包含期望路径），前端直接 Toast/Modal 展示。

## 如何接 ops.py

- dashboard 通过 `subprocess.run([sys.executable, ops_path, ...])` 调用，参数以 argv 列表传递（无 shell，无注入）。
- 自定义 `--config` 时，优先尝试在子命令前传 `--config <path>`（与 `coordinator.py`/`ops.py` 的全局 `--config` 兼容）；如报参数不识别的错误，会依次回退到子命令后 `--config`、最后不带 `--config`。
- `ops.py pending` 结果缓存 1.5s（`[dashboard].pending_cache_ttl_sec`），任何 POST 动作后立即使缓存失效，避免每次快照都 spawn 进程；ops 执行失败时自动切换为本地推导。
- 对 `ops.py pending` 的字段做了容错别名归一化：支持 `type/kind/action` 映射到 `target/flag/decision/other`，支持 `flag_entry/subquestion/challenge` 嵌套对象，支持 `challenge_id/challenge/cid` 等键名；并用 status 的 `flags` 补全 confidence/source/verified_at。
- `ops.py pending` 未包含 running 停滞题时，dashboard 会从本地推导补充 `running_stalled` 决策卡（不会重复已有的 stuck 决策卡）。
- `ops.py` 未就绪时不阻塞页面：待办由 status/flags/activity 推导，页面顶部提示，写入动作返回 503。

## 数据容错与口径说明

- `flags[]` 缺失/为空时兼容旧的 `flag` + `flag_verified` + `flag_verified_at`（生成 sub=`main` 条目）；`flags[]` 项也支持字符串形式简写。
- `subquestions` 支持 list/dict/字符串，缺失时回退 `metadata.subquestions` / `metadata.sub_challenges`。
- `target` 缺失时兼容旧 `container` 字段；`target` 无 `expires_at` 时用 `granted_at + ttl_sec`（默认 `scheduling.container_ttl_sec`）估算剩余 TTL；无 host/port 视为未绑定。
- `interaction` 缺失时按 target/waiting_target 推断 remote，否则 static（兼容 `challenge_type`/`dynamic-container` 等旧值）。
- `notes_updated_at` 缺失时回退 `notes.md` mtime；`activity.jsonl` 缺失时列表/详情显示空状态；`last_activity_at` 缺失时回退 activity.ts 或文件 mtime。
- `tokens_total` 缺失时回退 `last_usage.totalTokens`；`results` 文件缺失时结果区显示“尚无结果”而不是报错。
- 平台确认数/状态优先读 `state/submissions.jsonl`；若 status 的 flags 项已有 `platform_verified`/`platform_status`（ops.py flag-result 后会写入），也会识别为平台确认/失败，避免 demo/旧数据无 submissions 时漏判。
- `state/events.jsonl` 与 `flags.jsonl` 中同一次验证（同 challenge+flag，5 秒内）会去重；`flags.jsonl` 无效记录仍会显示为账本事件。
- 所有 JSONL 读取带 mtime+size 缓存；activity/events 只读尾部；raw events 只读尾部且限制单行长度；不会全量加载巨大的 `state/logs/*.events.jsonl`。
- 聊天记录从 `state/supervisor/chat.jsonl` 尾部读取，`version` 为文件 `mtime_ns:size` 哈希；兼容 `[supervisor].chat_path/inbox_path/status_path` 自定义路径（`--state-dir` 会同步覆盖到 `state/supervisor/`）。`chat.jsonl` 缺失/总管未启动时 `messages=[]`，`alive=false`，页面显示离线提示与历史空态。
- 总管状态心跳 `state/supervisor/status.json`：`running && pid 存活 && heartbeat 未超过 [dashboard].supervisor_stale_sec` 视为在线；心跳时间不进入快照语义签名（避免每 2s 刷 SSE），只有在线状态/消息/提示变化才推送。
- RPC worker 实时字段：`status.json` 新增 `phase`（`starting/waiting_model/streaming_model/tool_running/idle/wrapping_up/finished`）、`phase_since`、`heartbeat_at`、`last_event_at`、`last_token_at`、`last_tool`、`context_tokens`（最新一轮请求 usage.totalTokens）、`cumulative_tokens`（各轮 assistant message_end usage 求和；与 `tokens_total` 旧口径并存）、`attempt_cumulative_tokens`、`worker_mode`、`pi_session_id`/`pi_session_dir`/`pi_session_file`、`wrapup_reason`/`wrapup`、`steer_ack_file`/`steer_delivered_count`/`steer_last_delivered_at`。Dashboard `/api/snapshot` 的 challenge summary 与 `/api/challenge/<cat>/<name>` 均原样透传这些字段（缺失时容错），不改变既有字段与 SSE 语义；`monitor.py` digest 的 challenge 信息与 slow_workers 告警也带 phase/心跳/token 字段。 `wrapup` 现统一使用 wall-clock `started_at`/`started_epoch`、`deadline`/`deadline_epoch`、`deadline_extended`/`extension_capped`，abort 时带 `aborted_at`/`abort_reason`/`abort_kind`（与 coordinator deadline 同步；长工具最长 wrapup 等待受 `wrapup_grace_sec + wrapup_tool_extend_max_sec` 限制）。
- steer 投递状态：`state/control/steer/<slug>.jsonl` 为队列，worker ack 在 `state/control/steer/<slug>.ack.json`（以及 status 的 steer 字段）；`ctl.py steer` 返回的 `pending_count`/`delivered_count` 读取 ack 合并后统计。
- 可选 `[dashboard]` 配置（不写则用默认值）：
  - `notes_warn_sec = 300`、`notes_stale_sec = 900`
  - `decision_stale_sec = 900`
  - `pending_cache_ttl_sec = 1.5`
  - `events_limit = 120`、`activity_limit = 20`
  - `chat_limit = 100`、`chat_max_len = 4000`、`chat_unanswered_sec = 20`、`supervisor_stale_sec = 15`（心跳超时判定秒数）

## 测试与本地演示

单元测试（stdlib `unittest`，自动创建临时目录，不污染真实 `state/` 与 `challenges/`）：

```bash
python3 -m unittest discover -s harness/tests -p 'test_dashboard*.py' -v
```

新增测试（`tests/test_dashboard_chat.py`、`tests/test_supervisor.py`）覆盖：总管聊天 GET/POST 校验与路径、前端总管面板与 `textContent` 安全渲染、快照 `chat` 字段/版本号/SSE 签名变化、`needs_human` 与未启动/未回复提示、以及假 pi RPC 的握手/事件唤醒/巡检/inbox 消费/过滤合并/崩溃重启续会话/超时取消/并发保护/不直接改 status。

测试覆盖：

- 大文件 tail 读取（`tail_lines`/`tail_json_lines` 不多读全文件）
- `--state-dir/--challenges-dir` 覆盖
- 本地推导待办（waiting_target / 多子题候选 flag / stuck / running 停滞）、平台已确认过滤、overview 统计、DB lease
- `ops.py pending` 正常归一化/字段补全/停滞补充、无效 JSON 回退
- 详情（notes/activity 最近 20 反转、flags ledger/platform、result usage、raw events 截断）
- 全部 POST 动作的 argv 构造、参数校验、缺失 ops.py 的 503
- 状态变化合成事件与 SSE 快照签名
- 事件合并去重（events/flags/submissions）
- HTTP 集成：HTML/CSS/JS、health/snapshot/detail/raw、404/目录穿越、POST ops、SSE `event: snapshot`

本地演示数据（可选，放 `/tmp`，本次交付已在 `/tmp/ciscn-dashboard-demo` 生成）：

```bash
# 配置与数据在 /tmp/ciscn-dashboard-demo/config.toml
python3 harness/dashboard.py --config /tmp/ciscn-dashboard-demo/config.toml --port 8800 --host 127.0.0.1
```

演示数据覆盖全部 8 种状态、多子题 6 个 flag（4 verified + 候选）、waiting_target 假设、running+target 槽位/DB lease、stalled running、stuck 决策、已确认/待提交平台回执、activity/notes/results/events/raw logs。

真实 RUN1 数据启动验证（默认配置，只读）：

```bash
python3 harness/dashboard.py --port 8799 --host 127.0.0.1
curl -sS http://127.0.0.1:8799/api/snapshot
```

## Orchestrator 控制面（与 dashboard 并行）

普通 pi 会话可通过项目 skill `ctf-orchestrator`（`.pi/skills/ctf-orchestrator/SKILL.md`，同内容副本 `harness/ORCHESTRATOR.md`）接管流水线；控制面脚本与 dashboard 共用同一份 state/ops 契约：

- `python3 harness/monitor.py --json watch --timeout 60`：只读态势/告警 digest（游标 `state/orchestrator/cursor.json`）；`--once` 立即返回，超时无变化返回 `empty: true`。
- `python3 harness/ctl.py schema`：JSON 能力自描述；`ctl policy` 管理 `state/policy.json`（max_workers / max_parallel_attempts / default_thinking / pause_all / min_free_mem_mb，coordinator 每轮热加载）；`ctl doctor` 预检；单题 retry/pause/resume/stop/abandon/note/steer/parallel/flag-result/target-grant 等动作均记审计 `state/control/actions.jsonl`。Phase 1 支持 `pause/resume --branch <bid>`、`stop --branch <bid>`（或省略停全部分支）、`requeue/abandon` 清理分支状态、`note` 同时写入共享 `human_note`；`ctl consult skip/auto/fanout` 提供主管咨询覆盖/手工 fan-out 并记审计（`consult-skip`/`consult-auto`/`consult-fanout`）。
- 生产动态题是平台下发的 remote target（每题单实例、全队 2 槽），通过 `ctl target-grant` 录入；`ctl target start/stop` 仅本地 benchmark 辅助，不是生产流程。
- 强模型咨询必须走 `ctl consult request/ask` → `consult.py` 脱敏流程；不会把题面原文/附件/flag/靶机地址发给强模型。脱敏分两层：标识符/机密/关键词替换为 `[FLAG]/[IP]/[URL]/[HOST]/[PATH]/[CHALLENGE]/[REDACTED]`；`[consult.guardrail_terms]`（可配置、单次非递归、词边界/大小写不敏感、最长优先）把 `security/vulnerability/exploit/attack/pwn/安全/漏洞/利用/攻击` 等护栏触发词改写为同义中性工程表述并保留技术含义，`sanitizer_report` 含 `guardrail_terms`/`guardrail_term_counts`/`guardrail_residual`。咨询模板与 coordinator 自动提问默认中性软件/可靠性调试措辞。Phase 1 `[[consult.models]]` 多模型在每次咨询触发时并行调用（每模型独立脱敏 request/prompt/response/pending/sanitizer_report/duration/error；单模型失败/拒绝/超时不影响其他模型；建议去重记录 `duplicate_of`）；static 题唯一建议生成隔离分支（`attempts/<branch_id>/` 私有 notes/work/exp + 只读共享 dist symlink + 全新分支 session），`policy.max_parallel_attempts`/`max_workers`/内存磁盘守卫限制并发，首个验证通过分支获胜并取消其他分支为 `cancelled_winner`（低置信 `needs_review` 不取消其他分支）；共享知识 `knowledge.jsonl/knowledge.md` 自动记录咨询建议、终止结论、结构化字段与 `ctl note`。remote/local 保持单路顺序尝试；Phase 2 再引入 target 锁/远端并行。详见 `harness/PARALLEL_ATTEMPTS.md`。
- `steer` 已接入 RPC worker：`ctl.py steer` 入队（`delivered=false` 不假装送达），运行中的 RPC worker 轮询、以补充指导消息通过 RPC `steer` 投递，并写 `state/control/steer/<slug>.ack.json` + status `steer_delivered_count` 等；legacy/non-running 时条目保留 pending。`ctl parallel` 仍为旧占位（仅记录请求且 `supported=false/applied=false`）；Phase 1 真实的同题隔离并行由 consult fan-out static 分支提供（remote/local 多 attempt 仍共享同一靶机实例，`ctl parallel` 默认需 `--allow-shared-target` 确认，Phase 2 加 target 锁/协调）。

命令/契约/测试详见 `harness/README.md` 的 "Orchestrator / 控制面" 章节；新增离线测试在 `harness/tests/test_control_plane.py`。

## 已知限制

- 总管聊天面板默认无身份认证：`from` 只是展示标签，不能视为可信身份；与 dashboard 整体一样仅限可信内网使用。
- 总管未运行时消息只进入 inbox/chat，不会被处理；需要手动启动 `python3 harness/supervisor.py`（dashboard 不会自动拉起）。
- 聊天记录目前无删除/分页历史 UI，只展示最近 `chat_limit` 条；长对话由 `chat.jsonl` 追加保存。

- 无认证/无权限控制：能访问 `0.0.0.0:8765` 的局域网用户均可触发 ops 动作；比赛环境请确认网络范围。
- `ops.py` 是唯一写路径；dashboard 不直接写 status/notes/flags，因此没有 ops.py 时只能看不能改。
- 目标槽位来自 coordinator 的 SQLite lease 与 status.target 合并估算，不探测实际容器/TCP 连通性。
- 平台提交回执依赖 `state/submissions.jsonl` 或 flags 的 `platform_verified` 字段；没有平台 API 自动提交。
- 历次结果只展示当前 `last_result_file` / `results/<slug>.json` 一次运行；未保存历史 attempt 列表。
- running 停滞补充卡依赖 dashboard 进程内的 `decision_stale_sec` 计算；page 重启后由状态时间重新推导。
- 事件流里的“状态变化”是 dashboard 运行时观测到的变化（进程内），重启后会从当前状态重新开始；持久事件仍以 `events.jsonl` 为准。
- raw pi events 只提供尾部查看，不是完整事件浏览器；超大单行会截断到 4000 字符。
- Notes 超时变色只对活跃状态（todo/queued/running/stuck/waiting_target/partial）强调；solved/abandoned 保持中性，避免已结束题造成整屏红色噪音。

## 比赛当天启动示例（默认 2 进程；supervisor 可选/非必需）

```bash
# 仓库根目录；默认只需 coordinator + dashboard，supervisor 非必需。
# 可以用人工 pi 会话通过 ops.py / coordinator.py board --json 做全局管理。
tmux new-session -d -s ciscn -c /home/calendar/code/ciscn 'python3 harness/coordinator.py run'
tmux split-window -h -t ciscn -c /home/calendar/code/ciscn 'python3 harness/dashboard.py --port 8765 --host 0.0.0.0'
# 可选：持久总管（非必需，不启动不影响自动重试/consult 升级）
# tmux split-window -v -t ciscn:0.0 -c /home/calendar/code/ciscn 'python3 harness/supervisor.py'
tmux attach -t ciscn
```

## 自动重试/strategy/consult 新字段兼容说明

- status.json 新增 `attempt_history`、`last_failure_type`、`auto_retry_scheduled`、
  `next_retry_at`、`retry_source`、`infra_failures`、`consult_request`/`consult_advice`、
  `consult_extra_attempts_left`、`consult_rounds`、`consult_history` 等字段；dashboard
  对缺失/老状态保持容错（读取时使用 `.get` 默认值）。强模型咨询现在默认“首次失败后即可
  咨询、最多 3 轮、每轮 advice 累积注入下轮 prompt”；`pending.jsonl` 行在手工/自动咨询
  完成后更新为 `answered`/`failed`（含 response_file/answered_at/returncode/duration_sec/model），
  monitor 的 `consult_pending` 告警与 `ctl status`/`consult.py pending` 不再把已答请求显示为 pending，
  失败/超时会以 `failed` 状态显式展示且不阻塞调度。
- `ops.py pending` 对将要自动重试的 stuck 标记 `auto_retry_scheduled=true`、
  `needs_human=false`、`next_retry_at`、`last_failure_type`；对低置信/疑似包装
  flag 输出 `type="needs_review"`（含 confidence/evidence/reason），等待人工用
  `flag-result --ok/--fail` 或 requeue/abandon 处理。
- `flags[]` 新增 `flag_confidence`/`confidence`、`evidence`、
  `needs_review`/`review_status`/`review_reason`；旧 status 缺失这些字段时
  dashboard 按原有候选/已验证逻辑容错显示。
- 历次 attempt 的 result JSON 归档在 `state/results/<slug>.attempt<N>.json`，`exp/attempt-<N>/`
  保存该轮 exp 快照；dashboard 当前仍展示最新 `last_result_file`/`results/<slug>.json`。
- Phase 1 status 新字段兼容：`branches[]`（缺失时为空列表）、`main_attempts`、
  `fanout_attempts_total`、branch/consultant/model/strategy 元数据（root
  flags/attempt_history/branch records）、`consult_history[].models/results`；
  dashboard/monitor 对旧 status 缺失这些字段容错。`/api/challenge/<id>` 的
  `branches`/`knowledge` 旧数据返回空列表/`{exists:false,count:0,text:""}`。
  `state/sessions/<slug>/<branch_id>/` 为分支独立 session 目录（Phase 1 新
  RPC session 隔离）。

## RUN6 新增状态/告警/控制面字段

- `status` 新增 `blocked`：带 `blocked_reason`、`blocked_at`（不自动重试/咨询）；monitor digest 新增 `alerts.blocked` 分组并在 `challenges[]` 透传 `blocked_reason`/`blocked_at`；`ops pending` 含 `type=blocked`；`ctl unblock` 记录 `blocked_history` 后恢复 queued。
- **Target lease 续租**：`status.container` 在续租时更新 `expires_at`/`ttl_sec`/`renewed_at`/`renewed_at_epoch`，事件 `target_lease_renewed`；monitor board `leases` 仍读 SQLite 最新 `expires_at`，过期回收行为仅对无活跃 worker/branch 的租约执行。配置 `[scheduling] target_lease_autorenew/target_lease_ttl_sec/max_target_lease_ttl_sec`。
- **Active worker consult**：`status.worker_consult`（latest request/status/steered/steer_id）、`worker_consult_advice`（注入下次 prompt 与 `_render_consult_block`）、`worker_consult_history[]`；worker 端 steer 复用既有 `steer` 队列/ack 与 `steer_delivered_count`。monitor `consult_pending` 里 `type=worker_consult_pending` 表示等待 coordinator 处理。
- **Consult 拒答/broker 审计**：response `.json` meta 含 `refusal_detected`/`partial_refusal`/`refusal_reasons`/`refusal_attempt`；request JSON 含 `refusal_retries[]`、`broker.{enabled,used,fallback,status,model,provider,audit_file,input_file,output_file,leak_scan}`；审计 trace 文件在 `state/consult/broker/`。
- **`ctl set` / `unblock`**：`ctl set` 可调 priority/wave/difficulty/max_wall_sec/timeout_sec/max_tokens_per_attempt/max_attempts/thinking/model 并写审计；`ctl unblock` 恢复 blocked；dashboard 既有 `POST /api/ops/set` 旧字段兼容不变。
