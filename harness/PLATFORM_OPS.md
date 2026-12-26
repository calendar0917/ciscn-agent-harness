# Platform Ops（平台自动交互 / 自动提交基础设施）

`harness/platform_cli.py` 是面向“比赛平台交互”的本地 CLI 层，供一个普通 pi 会话
加载 `.pi/skills/platform-ops/SKILL.md` 后使用。比赛平台没有公开 API、且各平台页面/
接口不同，因此本层**不写死任何平台**：所有 URL、请求方法、字段映射、CSRF 规则、
成功判定与回执字段都在 `state/platform/adapter.json` 中配置；凭据（cookie）只保存在
宿主机 `state/platform/cookies.json`。

设计目标：
- 凭据与 token 永不进入 sandbox worker / consult 强模型 / 日志 / 报告 / 事件明文；CLI
  输出、错误、审计、发现摘要全部 redact。
- 自动提交默认安全：只提交本地已验证且非 `low` confidence / `needs_review` 的 flag；
  幂等去重；`--dry-run` 默认安全；明确 `--apply`/`--confirm` 或 adapter
  `allow_auto_submit=true` 才真正发送。
- 动态容器申请/释放遵守全队 2 槽（`[scheduling].max_containers`），与 harness
  `Coordinator` leases 合并计数；成功后自动调用现有 `ops.py target-grant` /
  `target-release`，提交回执自动调用 `ops.py flag-result --ok/--fail`。
- 不修改 coordinator/worker 业务逻辑；只对 `worker.py` 做了一处**安全加固**（见下）。

## 1. 新增/修改的文件

| 文件 | 说明 |
|---|---|
| `harness/platform_cli.py` | 新增：纯 Python stdlib（urllib/cookiejar 逻辑 + HTMLParser）平台交互 CLI，全部 JSON stdout。 |
| `.pi/skills/platform-ops/SKILL.md` | 新增：常驻 platform-ops 会话 skill（流程/红线/命令速查/adapter 字段说明）。 |
| `harness/PLATFORM_OPS.md` | 新增：本设计/接口/安全/限制文档。 |
| `harness/config.toml` | 新增 `[platform]` 配置段（状态目录默认 `<state_dir>/platform`、超时/重试/发现大小上限等）。 |
| `harness/tests/test_platform_ops.py` | 新增：本地 mock HTTP server 离线测试（23 个用例）。 |
| `harness/worker.py` | 小改（安全加固）：worker sandbox 仍挂载 `state/` 供 helper CLIs 使用，但在容器内用空 tmpfs (`mode=000`) 掩盖 `state/platform`，防止 sandbox 读取宿主机平台凭据/adapter/审计。原有 233 测试保持通过。 |
| `harness/README.md` / `README.md` | 新增 platform-ops 文档链接与说明。 |

## 2. 状态文件与安全模型

### 2.1 `state/platform/`（gitignored）

目录权限 `0700`；敏感文件 `0600`：

- `cookies.json`：归一化 cookies（`name/value/domain/path/expires_at/secure/http_only`）
  以及可选 `raw_headers`（仅本地保存；不会输出/记录）。`cookie import` 后自动创建
  `state/platform/` 并设置权限。
- `adapter.json`：平台 adapter，**校验禁止包含 cookie/credential 值字段**
  （`cookie/cookies/raw_cookie/cookie_value/cookie_header/set-cookie`）。
- `containers.json`：容器申请跟踪（`challenge_id/platform_id/host/port/expires_at/
  container_id/status/requested_at/released_at/receipt`）。
- `submissions.json`：平台提交跟踪（仅存 `flag_hash`（SHA-256）与 `flag_len`，不存
  flag 明文；`accepted/verdict/receipt_id/http_status/ops_recorded`）。
- `challenges.json`：harness `category/name` ↔ 平台 challenge id 映射。
- `discover/probe_*.json`：probe/HAR 发现摘要 + redact 后截断的页面 body；大小上限
  `[platform].discover_max_body_chars`（响应体可能含页面隐私，仅本地会话分析，不贴报告/
  聊天）。
- `actions.jsonl`：审计日志（`ts/action/ok` + 计数/hash/摘要；不写 cookie/token 值；
  提交条目只有 `flag_hash` 与 `flag_len`）。

### 2.2 凭据隔离与脱敏

- **只存宿主机**：cookie/token 只写入 `state/platform/cookies.json`；不进
  `state/events.jsonl`、`state/logs/`、`state/control/actions.jsonl`、`flags.jsonl`、
  `submissions.jsonl`、`challenges/`、consult 请求/响应、dashboard 报告或 adapter。
- **sandbox 隔离**：worker sandbox 为了 helper CLIs 仍需要 `state/` 读写挂载；`worker.py`
  的 `build_sandbox_command` 在 `state/platform` 上叠加 `--tmpfs ...:rw,size=1m,
  nosuid,nodev,mode=000`，容器内看到空且不可访问目录（看不到宿主机 cookies/adapter/
  actions）。worker 不挂载 `state/platform` 本身，也不把 cookie 放入环境变量/agent dir。
- **CLI 输出脱敏**：进程内全局 `Redactor` 收集：
  * 所有已导入 cookie 值（长度 >= 4）与完整 Cookie header；
  * 运行时 CSRF token 与响应 `Set-Cookie` 值；
  * 通用 header 行（`Cookie:`/`Set-Cookie:`/`Authorization:`/`X-CSRF-Token:`/`X-XSRF-Token:`）
    与 query 参数（`token=`/`csrf=`/`session=` 等）。
  所有 `_emit` 输出、`PlatformError`、错误响应摘要、`actions.jsonl` 审计、discover 文件
  在写出前统一脱敏。测试断言 cookie/token 值不出现在 stdout/stderr/actions/discover/
  submissions/ops ledger 中。
- **命令行凭据**：首选 `cookie import --file -` 从 stdin 读；也支持临时文件。
  `--header <cookie>` 虽可用但会输出 `cookie_on_command_line_discouraged` 警告，且输出/
  审计仍 redact（避免 `ps`/history 泄露）。不提供位置参数 cookie。
- **网络边界**：
  * `probe --url` 仅抓取与页面同源的 `<script src>`，并且同源脚本抓取**不携带 Cookie**；
    跨源脚本/链接不抓取；
  * 附件下载只允许 adapter `attachment_download` 或同源 `url`，拒绝跨源附件；
  * 自定义 redirect handler 在跨源重定向时剥离 `Cookie`/`Authorization`；
  * HAR 解析只读取同源 XHR/fetch 候选：丢弃 postData 值，只记录参数名；忽略 Cookie/
    Authorization/Sec-Cookie 等 header 值（仅记录 CSRF header 名）；
  * 错误响应体摘要截断 (`response_excerpt_chars`) 并 redact。
- **operator/worker 边界**：`platform_cli.py` 只在宿主机由 platform-ops 会话执行，worker
  不需要也不应该运行它拿平台凭据；consult 强模型从不接触 `state/platform`。

### 2.3 提交安全

`submit` / `submit-pending` / `sync`：
- **eligibility**：候选来自 `challenges/*/*/status.json` 的 flags；需满足
  `status flag verified=true` 或 `flags.jsonl` 有 `valid=true` 记录；confidence
  （item `flag_confidence`/`confidence` 或 ledger）不能是 `low`；item 不能有
  `needs_review` / `review_status in (pending, needs_review)`，且 challenge `status`
  不能是 `needs_review`。不满足的进入 `skipped` 并附 `reasons`。
- **去重**：按 `challenge_id + flag_hash`（跨 `state/platform/submissions.json` 与
  `state/submissions.jsonl`）检查：
  * 已 `ok` → skip `already_submitted_ok`；
  * 已 `fail` → skip `already_submitted_fail`（除非 `--retry-failed`）；
  * status flag 已 `platform_verified/platform_status=ok` → skip `already_platform_ok`。
- **安全开关**：
  * 默认（无 `--apply`/`--confirm` 且 adapter `allow_auto_submit=false`）只输出
    `mode: "dry_run"` 计划，不发送、不写 submissions；
  * `--apply`/`--confirm` 实际发送；
  * adapter `"allow_auto_submit": true` 时无 `--apply` 也发送（`mode: "adapter_auto"`）；
  * `--dry-run` 永远覆盖以上，只打印计划；
  * 建议完成只读彩排/真实小流量验证后才启用 `allow_auto_submit`。
- **回执分类**：
  * 成功：平台成功判定通过 → 调用 `ops.py flag-result ... --ok`，更新
    `state/submissions.jsonl`/`status.json`/`flags.jsonl`/events；平台跟踪写
    `accepted=true/verdict=confirmed`。
  * 明确业务拒绝（如 HTTP 2xx JSON `{"ok": false, "msg": "wrong flag"}`）→ 调用
    `ops.py flag-result ... --fail` 记录原因；平台跟踪写 `accepted=false/verdict=rejected`；
    后续默认不重复提交。
  * 认证/挑战/接口异常（401/403 在 CSRF 刷新一次后仍失败；响应匹配 login/captcha/2FA/
    验证码/`challenge_regex`；CSRF fetch 失败；非 JSON 响应；网络错误）→ 返回
    `verdict: "error"` 或 `"needs_human"`、`needs_human: true`、`recorded: false`，
    **不会调用 `flag-result --fail`**，避免把登录/接口故障误记为 flag 错误。
- **ops 兼容**：`ops.py flag-result` 的现有行为/账本格式保持不变；platform_cli 通过
  in-process 调用 `ops.main(["--config", ..., "flag-result", ...])` 并解析 JSON，
  兼容现有 233 测试。

### 2.4 容器 / 目标槽位安全

- 每个容器跟踪记录 `status`（`active`/`released`）+ `expires_at`；到期自动视为非活跃。
- **幂等**：同 challenge 已有活跃平台容器时 `container request` 直接返回 `reused: true`，
  不再发平台 HTTP 请求；若 harness `status.target` 已一致则不重复 `target-grant`。
- **槽位限制**：活跃平台容器集合与 harness `Coordinator.list_containers()` lease 集合
  取并集；去重后其他活跃 challenge 数 >= `[scheduling].max_containers`（默认 2）时拒绝
  新申请（`error.code = container_slot_limit`，返回活跃列表/leases/hint），不调用平台。
- 仅 `interaction=remote` 的 challenge 可申请（除非 `--force`，不建议）；申请前校验
  challenge 存在，失败/解析不到 `host:port` 不会写 target 或污染容器跟踪。
- 成功后记录 `host/port/expires_at/container_id`，自动 `ops.py target-grant` 更新
  `status.target` 并可能 requeue；`--no-grant` 时输出可执行的 `grant_command`。
- 释放：平台 release 成功后标记 `released`，自动 `ops.py target-release`（释放
  Coordinator lease，按状态回 `waiting_target`）；`--dry-run`/`--no-release` 只输出计划/
  命令；重复释放幂等返回 `already_released`。
- `container status [--challenge <id>]`：本地跟踪 + harness leases + 槽位计数；指定
  challenge 且 adapter 配置 `container_status` 时查询平台并更新地址/到期时间。

## 3. CLI 参考（全部 JSON stdout）

通用：`python3 harness/platform_cli.py [--config <path>] [--json] <cmd> ...`
`--config` 默认 `harness/config.toml`；参数错误也输出 JSON `usage_error`。成功/业务结果
`ok: true`，操作/校验失败 `ok: false` + `error: {code, message, details?}`（退出码非 0）。
所有输出统一 redact。

| 命令 | 作用 / 关键参数 |
|---|---|
| `doctor` / `status` | 平台配置/凭据（仅存在/长度/过期/权限，不打印值）/adapter/pending 提交数/容器槽位。 |
| `cookie status` | 凭据摘要（cookies 的 name/domain/path/value_len/expires_at/expired；file/dir mode）。 |
| `cookie import`（别名 `cookie set`）`--file <path|-> [--format auto|header|json|netscape] [--domain D] [--header ...]` | 安全导入 cookie；优先 stdin；写 `cookies.json` 0600；`--header` 警告且不输出值。 |
| `cookie clear` | 删除 cookie 存储。 |
| `adapter show` | 显示 adapter + 校验 summary；敏感字段屏蔽。 |
| `adapter import`（别名 `adapter set`）`--file <path|->` | 读取/校验并写 `adapter.json` 0600；拒绝 cookie 值字段。 |
| `probe` / `discover` `--url URL` 或 `--har FILE` | 发现候选 endpoint/参数/CSRF/adapter 草稿；保存 `discover/probe_*.json`；支持同时给 `--url`+`--har` 合并候选。 |
| `challenges list` | 按 adapter `challenge_list` 列出题目摘要（harness_id/platform_id/category/name/title/difficulty/interaction/attachments）。 |
| `challenges pull`（别名 `fetch`）`[--no-intake] [--challenge id] [--force] [--keep-inbox]` | 拉列表/详情/附件：下载到 `state/inbox/<cat>/<name>/`；默认调用 `intake.create_challenge` 导入并清理 staging；`--no-intake` 只下载；任一附件失败则不自动 intake（保留 staging 供重试）；输出各题摘要/errors。 |
| `container request`（别名 `targets request`）`--challenge id [--hypothesis ...] [--dry-run] [--no-grant] [--force]` | 申请动态容器 + 解析 host:port/expiry；成功后自动 `ops.py target-grant`；幂等；槽位限制。 |
| `container status` `[--challenge id]` | 本地/平台状态、harness leases、槽位计数。 |
| `container release` `--challenge id [--dry-run] [--no-release]` | 释放平台容器 + 自动 `ops.py target-release`；幂等。 |
| `submit --challenge <id> --flag <flag> [--sub sid] [--apply|--confirm|--dry-run] [--force] [--retry-failed]` | 提交单个 flag；默认安全计划；执行 eligibility/去重；解析回执并调 `ops.py flag-result`。 |
| `submit --pending|--from-ledger [--dry-run|--apply|--confirm]` / `submit --challenge <id> [--dry-run|--apply]` | 批量/过滤 pending；同 submit-pending。 |
| `submit-pending [--apply|--confirm|--dry-run] [--retry-failed]` | 一次处理全部 eligible pending flags（供会话/定时任务循环调用）。 |
| `sync [--apply|--confirm|--dry-run] [--retry-failed]` | 一次 `submit-pending` + 容器状态（不跑无限 loop；由会话循环调用）。 |

### 3.1 输出示例（成功/失败统一 JSON）

`submit-pending --dry-run` 摘要字段：
```json
{
  "ok": true,
  "action": "submit_pending",
  "mode": "dry_run",
  "apply": false,
  "adapter_allow_auto_submit": false,
  "items": [{
    "challenge_id": "web/demo", "platform_id": "p1", "sub_id": "main",
    "flag": "flag{...}", "flag_len": 10, "flag_hash": "…",
    "sent": false, "accepted": null, "recorded": false,
    "verdict": "planned", "plan": "would_submit",
    "endpoint": {"base_url": "...", "method": "POST", "path": "/api/flag/submit"}
  }],
  "skipped": [{"challenge_id": "web/low", "reasons": ["low_confidence"]}],
  "summary": {"planned": 1, "sent": 0, "accepted": 0, "rejected": 0, "errors": 0, "skipped": 1, "needs_human": 0}
}
```

`submit --apply` 失败回执（业务拒绝）：
```json
{
  "ok": true,
  "action": "submit",
  "mode": "apply",
  "apply": true,
  "item": {
    "challenge_id": "web/demo", "sub_id": "main", "sent": true,
    "accepted": false, "verdict": "rejected", "recorded": true,
    "receipt": {"accepted": false, "http_status": 200, "message": "wrong flag"}
  },
  "sent": true, "accepted": false, "verdict": "rejected", "recorded": true
}
```
（`ok` 表示命令执行完成；flag 是否被平台接受看 `accepted`/`verdict`；认证/验证码/接口异常时
`ok=false`、`verdict="needs_human"`、`recorded=false`。）

`probe --url` 摘要字段：`page_origin`, `endpoints[]`, `csrf_candidates[]`,
`csrf_headers[]`, `param_candidates[]`, `forms[]`, `scripts[]`, `adapter_draft`,
`saved_to`, `body_excerpt`（截断且 redact）。

## 4. Adapter 规范

完整示例见 `.pi/skills/platform-ops/SKILL.md` 第 4 节。关键语义：

- `base_url`：必填 http(s) URL。
- `allow_auto_submit`：默认 `false`；为 `true` 时允许无 `--apply` 自动提交
  （`--dry-run` 仍只计划）。
- `auth`:
  * `use_cookie`（默认 `true`）：自动从 `cookies.json` 构造 `Cookie` header（按 domain
    匹配请求 host；无 domain 的 header 导入 cookie 只在 `base_url`/probe 页面 host 发送）。
  * `headers`：附加 header（支持 `{csrf_token}` 模板；禁止放 cookie）。
  * `csrf`：`enabled`, `header`（如 `X-CSRF-Token`）, `field`（表单/JSON/query 字段名）,
    `fetch: {method, path, extract}`（`extract` 支持 json/header/html meta|input/regex 或
    简写 `json:path`, `meta:name@attr`, `input:name@attr`, `header:name`, `regex:...`）,
    `refresh_on_status`（默认 `[401,403]`，仅对非 GET/HEAD 请求且 `op.csrf != false`）、
    `refresh_on_regex`。遇到触发条件刷新 token 并重试**一次**；仍失败返回
    `csrf_refresh_failed`（`needs_human`），不会无限重试。
  * `auth_failure_statuses`（默认 `[401,403]`）、`challenge_regex`（默认识别 captcha/
    验证码/2FA/OTP/login required/请登录 等）：用于提交回执分类为 needs_human。
- `defaults.headers`：所有请求默认 header；`[platform]` 的 timeout/retries 可覆盖网络
  错误重试次数（仅 URLError/timeout/连接错误；有限重试，默认 0 次）。
- `operations` 支持操作名：`challenge_list`, `challenge_detail`,
  `attachment_download`, `container_request`, `container_status`, `container_release`,
  `flag_submit`（名字固定，平台路径/方法可任意配置）。
  * `method` + `path`（路径模板 `{var}` 自动 quote）。
  * `params`: `{"location": "json|form|query|path|none", "fields": {平台字段: 模板}, "static": {}}`。
    模板变量可用：`challenge_id`（解析后的 platform id）、`platform_id`、`harness_id`、
    `name`、`category`、`sub_id`、`flag`、`attachment_id`、`attachment_name`、`filename`、
    `container_id`、`hypothesis` 等；可写 `{"var": "challenge_id"}` 或 `{"literal": ...}`。
  * `success`: `status_in`/`status`, `json_path`/`json` + `equals`/`not_equals`/`in`/
    `truthy`/`falsy`, `regex`；缺省 2xx 成功。`json_path` 用于非 JSON 响应会抛
    `invalid_json_response`。
  * `result`: 回执/地址 JSON 路径映射（`message`, `receipt_id`, `host`, `port`,
    `host_port`/`address`/`endpoint`/`url`, `expires_at`, `container_id`, `status`）。
    `host_port_regex`（operation 或顶层）用于组合字段/文本解析 host:port；默认
    `host:port` / `scheme://host:port` / IPv6 `[::1]:port` 正则；显式 `host`+`port` 优先，
    其次组合字段/URL，再回退响应文本正则。
  * `challenge_list.items_path` 定位列表；`challenge_detail.item_path` 定位题目对象；
    `challenge_list/detail` 可配 `mapping`（或顶层 `mapping`）映射
    `platform_id/id/harness_id/category/name/title/description/difficulty/attachments/
    interaction/subquestions/tags`。附件项可为字符串或对象（`id/name/url/filename`）。
- **adapter 校验**：`base_url` 必须是 http(s)；`operations` 非空；method/path/params/
  success/result 结构合法；`auth.csrf.enabled` 时必须有 extract；任何
  `cookie/cookies/raw_cookie/cookie_value/cookie_header/set-cookie` 值字段会被拒绝
  （错误只列字段路径，不回显值）。`adapter show` 也屏蔽敏感字段值。

## 5. 与现有 harness 对接（只调用现有 CLI/函数）

- `challenges pull` 直接调用 `intake.create_challenge(...)`（与 `intake.py` 同一函数），
  创建 `challenges/<cat>/<name>/`（dist/work/exp/notes/status），`source="platform"`，
  `metadata.platform_id` 记录平台 id；`interaction` 来自映射或
  `adapter.challenge_defaults.interaction`（默认 `remote`）。因此 `intake.py`、coordinator、
  dashboard 无需修改。
- `container request` / `container release` 成功/释放后调用现有
  `ops.main(["--config", ..., "target-grant"/"target-release", ...])`（in-process，
  捕获 JSON），保持 `status.target`/`status.target_request`/`container` lease/事件/审计与
  现有 233 测试完全兼容；槽位计算使用 `Coordinator.list_containers()`。
- `submit` / `submit-pending` / `sync` 成功或业务拒绝后调用现有
  `ops.main([..., "flag-result", "--ok"/"--fail", ...])`：更新 `status.json` flags/
  `platform_status`/progress、`state/submissions.jsonl`、`state/flags.jsonl` 兼容性
  （ledger 由 coordinator finalize 写，flag-result 写 status/submissions/events）、
  events；无需改 ops/coordinator/ctl。
- **唯一修改的现有运行时代码**：`worker.py` 的 `build_sandbox_command` 增加
  `state/platform` 的容器内空 tmpfs 掩码（见 2.2）。不改调度/重试/验证逻辑；原有
  233 tests 全过。
- 测试：`harness/tests/test_platform_ops.py` 使用本地 stdlib `ThreadingHTTPServer` mock
  平台，不访问外网、不调用真实模型、不污染真实 `state/`/`challenges/`（全部临时目录）。

## 6. Mock 测试覆盖（23 个用例）

- cookie：header/json/netscape 导入、自动创建 `0700` 目录/`0600` 文件、状态仅显示存在/
  长度/过期、redact 断言（stdout/stderr/actions）、`--header` 警告、clear。
- adapter：非法结构/含 cookie 值拒绝、show/set、文件 0600、不存 cookie。
- probe HTML/JS：表单/参数/脚本/同源链接候选 endpoint、CSRF meta/input/header 候选、
  adapter 草稿；同源脚本抓取不带 Cookie；发现文件 0600 且 redact cookie/CSRF 值。
- probe HAR：同源 XHR/fetch 提取方法/路径/query/post 参数名/CSRF header 名；跨源跳过；
  HAR 中 Cookie、CSRF header 值、postData flag 值不泄露到输出/发现文件/审计。
- challenges：list + pull `--no-intake`（inbox 文件/meta，无 cookie）与 pull 调 intake
  （dist 附件、状态、platform_id、interaction=remote）。
- container：request 解析 host:port/expires_at 并自动 target-grant；status 查询；
  release 自动 target-release；幂等（重复 request/release 不再发 HTTP）；2 槽冲突拒绝
  第三个（不发 HTTP、不授权 target）；平台拒绝/地址解析失败错误且不污染状态；非 remote
  拒绝。
- submit：只挑 verified 且非 low/needs_review（low/needs_review/not_verified 进 skipped）；
  默认/`--dry-run` 不发送；`--apply` 发送并解析回执，`ops flag-result --ok` 更新状态/
  ledger；业务拒绝 `--fail` 记录且默认去重；`--retry-failed` 可人工重试；显式 submit
  eligibility + `--force`；`allow_auto_submit` 模式（且 `--dry-run` 覆盖）；CSRF 首次
  403 → 刷新一次重试成功（断言 GET/POST 各 2 次、token 不泄露）；刷新后仍 403 登录/
  captcha → needs_human 且不误记 fail；非 JSON/网络错误清晰 JSON 且不记 fail；回执
  回显 cookie 在 stdout/stderr/actions/platform/ops submissions 全部 redact。
- sync/别名/隔离：`submit --pending/--from-ledger/--challenge` dry-run；sync 组合
  pending+容器状态；worker sandbox 命令对 `state/platform` 加空 tmpfs 掩码。

## 7. 已知限制 / 现场彩排风险

- **真实平台未知**：`probe` 的 HTML/JS/HAR 提取是通用启发式，不能保证自动猜中所有
  字段/成功判定；首次使用必须按 SKILL 流程做只读彩排并人工核对 adapter（特别是
  `host:port` 字段、成功判定 `success`、回执字段 `result`、CSRF 获取页面/字段、参数位置
  与字段名）。
- **SPA/前端渲染**：若平台是重前端 SPA（token 通过 JS 动态签名/GraphQL/WebSocket），
  HTML/JS 静态扫描可能找不到全部接口；需要用户提供浏览器 HAR、更多页面或人工确认
  CSRF/token 刷新方式；必要时配置 adapter 的 `csrf.fetch`/`extract` 与 `auth.headers`。
- **验证码 / 2FA / 短信/扫码登录**：无法自动完成；遇到时 CLI 会返回 `needs_human` /
  `platform_auth_or_challenge_required`，会话必须暂停并通知人工重新登录/导入 cookie。
- **接口变更**：平台页面/接口/字段变更会导致成功判定失败或 `invalid_json_response` /
  `operation_not_configured`；应重新 `probe --url`/`--har` 更新 adapter，不要硬编码或
  强行把失败写 `--fail`。
- **CSRF 刷新策略**：只按配置 `csrf.fetch` 刷新一次；若平台 token 需要复杂会话/图形
  验证码/WebSocket 推送，需要人工/额外适配。默认只对非 GET/HEAD 请求附加 CSRF；GET
  接口若需要 token 可在 `auth.headers` 用 `{csrf_token}`（会触发 fetch）或在 adapter
  中扩展（当前未支持 GET 自动附加 CSRF header 以外复杂逻辑）。
- **平台侧容器有效期**：`expires_at` 来自平台响应（ISO/epoch）；若平台不返回到期时间，
  本地不会自动回收（需会话按 `container status`/约定释放；harness Coordinator lease
  自身有 TTL/自动续期）。平台容器过期后本地视为非活跃，可重新申请；若平台要求先显式
  release 旧容器，需人工处理并更新 adapter 回执解析。
- **附件大小/格式**：有 `[platform].max_attachment_bytes`/`max_response_bytes` 上限；
  超大附件会被拒绝，需要调整或人工下载。附件名会做安全化；同名冲突加索引后缀。
- **worker.py 小改说明**：为避免 sandbox 通过 `state/` bind mount 读取 `state/platform/`，
  新增了容器内 tmpfs 掩码。这依赖 Docker 支持在 bind mount 子路径上叠加 tmpfs（常规
  Docker 支持嵌套 mount）；若现场 Docker 对该组合报错，可改用只读空目录 bind 或独立
  state 子卷方案，并在真实环境彩排验证。原有 233 测试覆盖的 sandbox 命令断言保持通过。
- **不调用真实模型/平台测试**：本次测试全部本地 mock；首次真实平台使用前请按
  `PLATFORM_OPS.md`/`SKILL.md` 做只读彩排（cookie 状态、probe、challenges list、
  container status、submit dry-run），再开启 `--apply` 或 `allow_auto_submit=true`。
