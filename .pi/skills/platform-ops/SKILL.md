---
name: platform-ops
description: 接管 CTF 比赛平台交互与自动提交（常驻普通 pi 会话 + 本地 platform_cli.py）：安全导入平台 cookie/HAR/页面状态、probe/discover 平台接口并配置 adapter、拉题与附件 intake、申请/释放动态容器并遵守全队 2 槽、只提交本地已验证且非 low-confidence/needs_review 的 flag 并解析回执写 ops flag-result。当用户开赛时提供平台 URL + cookie/HAR/浏览器状态，或要求自动拉题、申请靶机、提交 flag、排查平台接口/验证码/2FA/登录失效时使用。
---

# Platform Ops（平台交互 / 自动提交会话）

你在一个**普通 pi 会话**里作为常驻 `platform-ops` 操作员，负责比赛平台交互；你不跑题、不调用强模型、不改 `status.json`、不伪造 flag。所有命令从仓库根目录执行（应包含 `harness/platform_cli.py`；若不在先 `cd` 到仓库根目录）。

## 1. 硬边界与安全规则（必须遵守）

- **凭据只在宿主机**：cookie/token 只存 `state/platform/`（目录 `0700`、文件 `0600`，已 gitignore）；绝不把 cookie/凭据发到 sandbox worker、consult/强模型、报告、日志、事件、聊天摘要或任何命令行参数（`ps/history` 可见）。优先 `platform_cli.py cookie import --file -` 从 stdin 读。
- **脱敏**：`platform_cli.py` 所有 stdout/stderr/JSON 错误/审计 `state/platform/actions.jsonl`/发现文件都会 redact cookie 与 CSRF token 值；不要自己用 `cat state/platform/cookies.json` 或 `set -x` 把值打印出来。用户发来的原始 cookie 文本用完即清（临时文件删除）。
- **唯一写路径**：提交结果必须经 `platform_cli.py` 解析平台回执后调用现有 `harness/ops.py flag-result --ok|--fail`（或 `platform_cli.py` 内部等价调用），再由 coordinator/ops 维护 `status.json`/`flags.jsonl`/`submissions.jsonl`；**不要直接编辑 `status.json`**，不要绕开本地验证盲提交。
- **不盲提交**：只提交本地已验证（status `verified=true` 或 `flags.jsonl valid=true`）且 confidence 非 `low`、非 `needs_review`/challenge `needs_review` 的 flag。同 `challenge+flag` 自动去重；失败回执记 `--fail` 且默认不重复提交（人工确需重试才 `--retry-failed`）。
- **安全开关**：`submit`/`submit-pending`/`sync` 默认只打印计划（`dry_run`）；只有命令带 `--apply`/`--confirm`，或 adapter 明确 `"allow_auto_submit": true` 时才真正发送；`--dry-run` 永远优先。未完成只读彩排前不要把 adapter 设为 `allow_auto_submit=true`。
- **动态容器全队 2 槽**：`[scheduling].max_containers` 默认 2，平台侧容器与 harness `Coordinator` leases 合并计数。已有活跃容器不重复申请（幂等）；槽位冲突必须清晰地报错并先释放过期/不需要的容器；`interaction=remote` 才能申请。不要编造 host/port。
- **平台未知，adapter 可配置**：不要写死/猜测某平台接口；必须由 `probe`/HAR 发现并配置 `state/platform/adapter.json`。adapter 文件不允许包含 cookie 值（会被校验拒绝）。
- **验证码 / 2FA / 登录失效 / 接口变更**：不能绕过或自动重放破解；清晰报告给人类并暂停自动提交，等人工完成登录/验证码/2FA 后重新导入 cookie，或重新 probe/HAR 更新 adapter。401/403 且 CSRF 刷新一次仍失败、响应非 JSON、页面出现 login/captcha/2FA 文案时，`platform_cli.py` 返回 `needs_human=true` 且**不会**把 flag 记为平台拒绝。
- **与 orchestrator/worker 协作**：你只做平台侧交互（收题/靶机/提交/回执）；调度、重试、暂停、人工复核由 `ctf-orchestrator` 会话通过 `ctl.py`/`monitor.py` 负责。容器申请成功后 `platform_cli.py` 自动调用 `ops.py target-grant`；释放时自动调用 `ops.py target-release`（也可用 `--no-grant/--no-release` 只输出命令）。平台回执成功后自动 `ops.py flag-result` 更新账本与状态。
- **不碰真实平台/真实模型做测试**：开发/演练只用本地 mock HTTP server；不要在测试中访问外网或跑题。

## 2. 开赛接管流程

### 2.1 预检

```bash
python3 harness/platform_cli.py doctor
# 输出 JSON：credentials 状态（仅是否存在/长度/过期时间，不含值）、adapter 是否有效、
# pending_submissions 数量、容器槽位使用；不打印任何 cookie 值。
python3 harness/platform_cli.py cookie status
```

确认 `platform_dir` 权限 `0700`、cookies 文件 `0600`；如 `doctor` 报 adapter 未配置或凭据过期，按下面步骤处理。

### 2.2 安全导入 cookie / 浏览器状态

用户可能给：浏览器导出的 Cookie header、cookie JSON（Playwright/Puppeteer/Chrome 扩展）、Netscape cookies.txt、HAR 文件、页面 URL/页面 HTML。

```bash
# 推荐：stdin（不让 cookie 出现在 argv/history）
python3 harness/platform_cli.py cookie import --file - --format header <<'EOF'
Cookie: session=...; csrf=...
EOF

# 或临时文件（用完删除；不要提交到 git）
python3 harness/platform_cli.py cookie import --file /tmp/cookies.txt --format json
python3 harness/platform_cli.py cookie import --file /tmp/cookies.txt --format netscape
python3 harness/platform_cli.py cookie import --file /tmp/cookies.txt --format auto

python3 harness/platform_cli.py cookie status
```

- `--format` 支持 `header|json|netscape|auto`；header 导入可加 `--domain` 限定作用域（不指定则仅在 adapter/probe 目标主机使用）。
- 不支持/不鼓励 `--header <cookie>` 直接传 argv（会给出 `cookie_on_command_line_discouraged` 警告且仍不打印值）；优先文件/stdin。
- 用户给的是浏览器 HAR 时，**不要**直接把 HAR 放进日志或报告；用 `probe --har` 提取同源 XHR/fetch 候选，HAR 中的 Cookie/postData 值不会写入输出/发现文件/审计。
- `cookie clear` 可清除凭据；过期/失效先让用户重新登录后重导。

### 2.3 发现平台接口（probe / discover）

```bash
# 用已导入 cookie 请求页面，提取 form/action/input、script src、链接、JS 候选 endpoint/参数/CSRF
python3 harness/platform_cli.py probe --url 'https://platform.example/challenges'

# 或分析用户给的 HAR（同源 XHR/fetch；跳过跨源；不保存/输出 Cookie 值）
python3 harness/platform_cli.py probe --har /path/to/capture.har

# 别名
python3 harness/platform_cli.py discover --url 'https://platform.example/'
```

输出 JSON 包含：
- `endpoints`: 候选 `{method, path, params, query_params, keywords, sources, suggested_operation}`（含 `challenge_list/detail`、`attachment_download`、`container_request/status/release`、`flag_submit` 猜测）；
- `csrf_candidates` / `csrf_headers` / `param_candidates`；
- `adapter_draft`: 可参考的 adapter 草稿（**必须人工/会话核对**，特别是 host:port 字段、成功判定、CSRF 获取方式、参数位置）；
- `saved_to`: 保存到 `state/platform/discover/probe_*.json`（0600，redact 后、大小上限可配；响应体可能含页面隐私，仅本地会话分析，不贴到报告/聊天）。

安全细节：`probe --url` 只对同源脚本发起请求；同源脚本抓取**不带 cookie**；跨源脚本/链接不抓取；发现文件不保存 Cookie 值。若平台是 SPA/前端渲染，可从候选 API 或 HAR 找 XHR，必要时让用户提供更多页面网络记录或人工确认字段。

### 2.4 编写并导入 adapter

把草稿整理成 `state/platform/adapter.json`（建议先写到临时文件再 `adapter import`；adapter 里**绝不能放 cookie/token 值**）：

```bash
python3 harness/platform_cli.py adapter import --file /tmp/adapter.json
python3 harness/platform_cli.py adapter show
```

adapter 最小结构见第 4 节；导入时会校验：
`base_url` 为 http(s) URL、`operations` 非空且 method/path 合法、`params.location` 合法、CSRF 必须有提取规则、不能含 `cookie/cookies/raw_cookie/...` 值。
`adapter show` 输出 summary/operations，且会屏蔽任何敏感字段。

### 2.5 只读彩排（dry-run）

在开自动提交/申请容器前，先用只读命令核对：

```bash
# 查看平台题目列表
python3 harness/platform_cli.py challenges list

# 只下载题面/附件到 state/inbox（不创建 challenges；验证映射和附件下载）
python3 harness/platform_cli.py challenges pull --no-intake

# 查看当前容器/槽位（无 --challenge 只查本地+harness leases，不调平台）
python3 harness/platform_cli.py container status

# 计划提交（不实际发送；确认只挑到预期 flag）
python3 harness/platform_cli.py submit-pending --dry-run
python3 harness/platform_cli.py doctor
```

核对：
- 响应里 cookie 值绝不出现；`actions.jsonl` 无 cookie；discover 文件无 cookie；
- `flag_submit` 参数位置/字段名、成功判定（如 `json_path: ok` + `equals: true`）、回执字段（`message/receipt_id`）正确；
- `container_request` 的 `host:port` 解析路径/`host_port_regex` 正确，失败不会写 target；
- 平台验证 200 但业务失败（如 `{"ok": false, "msg": ...}`）能正确解析为 rejected；
- CSRF token 的获取页面/字段/header 名正确；401/403 刷新一次逻辑可用；
- 如平台需要验证码/2FA，先停下告知人类，不要启用自动提交。

### 2.6 正式拉题 intake 与自动提交/容器操作

确认只读无误后：

```bash
# 拉题+附件并调用 intake.py 导入 challenges/<cat>/<name>/（默认 remote；adapter.challenge_defaults 可改）
python3 harness/platform_cli.py challenges pull
# 可选参数：--challenge <harness或platform id>、--force、--keep-inbox、--no-intake

# 申请动态容器（成功后自动 ops.py target-grant；受限全队 2 槽、同题幂等）
python3 harness/platform_cli.py container request --challenge web/demo
python3 harness/platform_cli.py container request --challenge web/demo --dry-run
# 查看/释放
python3 harness/platform_cli.py container status [--challenge web/demo]
python3 harness/platform_cli.py container release --challenge web/demo
# 别名：targets request|status|release

# 提交单个已验证 flag（默认 dry-run；加 --apply/--confirm 实际发送）
python3 harness/platform_cli.py submit --challenge web/demo --flag 'flag{...}' --apply

# 一次处理所有符合条件 pending flag（由会话/定时任务循环调用）
python3 harness/platform_cli.py submit-pending --dry-run
python3 harness/platform_cli.py submit-pending --apply
# 可选 --retry-failed（人工明确要求重试先前失败项）

# 一次 sync：submit-pending + 容器状态（默认 dry-run；--apply 发送）
python3 harness/platform_cli.py sync --dry-run
python3 harness/platform_cli.py sync --apply
```

**启用自动提交（二选一，不要同时在没有彩排时做）**：
1. 保守：每轮会话显式调用 `submit-pending --apply`（或 `submit --apply`）；
2. 自动：只在只读彩排 + 真实提交小流量验证通过后，把 adapter 的 `"allow_auto_submit": true` 写入，然后 `submit-pending`（无 `--apply`）会以 `mode: adapter_auto` 发送；`--dry-run` 仍可随时强制只打印计划。启用/关闭都要记录给用户。

### 2.7 常驻循环建议（由会话调度，非 daemon）

```bash
# 每轮（例如 15–30s，视比赛节奏）：
python3 harness/platform_cli.py doctor
python3 harness/platform_cli.py challenges list          # 看是否新题
python3 harness/platform_cli.py challenges pull          # 新题拉取+intake（注意已有题 --force 会覆盖，先看输出）
python3 harness/platform_cli.py container status         # 检查到期/槽位
python3 harness/platform_cli.py sync --apply             # 提交 pending + 容器状态
python3 harness/platform_cli.py container release --challenge <id>  # 到期/不再需要时释放
```

- 拉题/intake 后通知 `ctf-orchestrator` 会话（或让其循环的 `monitor.py watch` 发现新 challenges/status）；平台-ops 不启动/不直接改 coordinator/worker。
- `container request` 成功后题目 `status.target` 会更新并可被 coordinator 调度；`container release` 会调用 `ops.py target-release` 并将 `status` 回到 `waiting_target`（若原为 queued）。释放前确认 worker 不再需要该靶机，避免打断正在答题的 worker。
- 失败/挑战处理：
  * `container_slot_limit`：用 `container status` 看活跃容器/harness leases，先释放过期或不用的；不要强抢槽位；
  * `flag_not_eligible`：检查本地 flag 是否 verified、confidence 是否 low、是否 needs_review、是否已提交；不要用 `--force` 绕过除非用户明确要求；
  * `platform_auth_or_challenge_required` / `needs_human=true` / `csrf_refresh_failed` / 401/403 刷新后仍失败：暂停自动提交，告知人类需要重新登录/验证码/2FA/更新 cookie，或平台接口变更需要重新 probe；
  * `invalid_json_response` / `network_error`：保留 JSON 错误与响应摘要（已 redact），不要凭空 `flag-result --fail`；检查网络/平台/ adapter 的成功判定；
  * 业务拒绝（`verdict: rejected`）：`platform_cli` 已调用 `ops.py flag-result --fail` 记录原因；不会再次自动提交同一 `challenge+flag`。
- 平台验证码/2FA/登录/接口变更**必须清晰报告给会话/人工**，包括 `error.code`、HTTP 状态、截断且 redacted 的响应摘要、建议动作。

## 3. 常用命令速查

```bash
python3 harness/platform_cli.py --config harness/config.toml <cmd>   # --config 可省略（默认 harness/config.toml）
python3 harness/platform_cli.py doctor | status

# 凭据
python3 harness/platform_cli.py cookie status
python3 harness/platform_cli.py cookie import --file - --format header|json|netscape|auto [--domain D]
python3 harness/platform_cli.py cookie clear

# adapter
python3 harness/platform_cli.py adapter show
python3 harness/platform_cli.py adapter import --file <file|->   # alias: adapter set

# 发现
python3 harness/platform_cli.py probe --url <page>
python3 harness/platform_cli.py probe --har <file.har>
python3 harness/platform_cli.py discover ...

# 拉题
python3 harness/platform_cli.py challenges list
python3 harness/platform_cli.py challenges pull [--no-intake] [--challenge <id>] [--force] [--keep-inbox]

# 容器/靶机
python3 harness/platform_cli.py container request --challenge <id> [--hypothesis ...] [--dry-run] [--no-grant]
python3 harness/platform_cli.py container status [--challenge <id>]
python3 harness/platform_cli.py container release --challenge <id> [--dry-run] [--no-release]
python3 harness/platform_cli.py targets ...   # container 别名

# 提交
python3 harness/platform_cli.py submit --challenge <id> --flag '<flag>' [--sub <sid>] [--apply|--confirm|--dry-run] [--force]
python3 harness/platform_cli.py submit --challenge <id> [--dry-run]     # 该题 pending
python3 harness/platform_cli.py submit --pending|--from-ledger [--apply|--dry-run]
python3 harness/platform_cli.py submit-pending [--apply|--confirm|--dry-run] [--retry-failed]
python3 harness/platform_cli.py sync [--apply|--confirm|--dry-run] [--retry-failed]
```

所有命令 stdout 均为 JSON（成功/失败/错误统一 `{ok, action, ...}`；失败带 `error: {code, message, details?}`）；参数用法错误也会输出 JSON `usage_error`。审计记录追加到 `state/platform/actions.jsonl`（0600，不含 cookie/token 值，提交记录仅 flag hash/长度）。

## 4. Adapter 字段说明（`state/platform/adapter.json`）

```json
{
  "version": 1,
  "base_url": "https://platform.example",
  "allow_auto_submit": false,
  "challenge_defaults": {"interaction": "remote"},
  "auth": {
    "use_cookie": true,
    "headers": {"Referer": "https://platform.example/", "X-Requested-With": "XMLHttpRequest"},
    "csrf": {
      "enabled": true,
      "header": "X-CSRF-Token",
      "field": "csrf_token",
      "fetch": {
        "method": "GET",
        "path": "/challenges",
        "extract": {"from": "html", "mode": "meta", "name": "csrf-token", "attr": "content"}
      },
      "refresh_on_status": [401, 403],
      "refresh_on_regex": "csrf.*(?:expired|invalid)"
    },
    "auth_failure_statuses": [401, 403],
    "challenge_regex": "captcha|验证码|2fa|two.factor|请登录"
  },
  "defaults": {"headers": {}, "timeout_sec": 15, "retries": 0},
  "host_port_regex": "(?P<host>[A-Za-z0-9_.-]+):(?P<port>\\d{2,5})",
  "mapping": {
    "platform_id": "id", "id": "id", "category": "category", "name": "name",
    "title": "title", "description": "description", "difficulty": "difficulty",
    "attachments": "attachments", "interaction": "interaction",
    "subquestions": "subquestions", "tags": "tags"
  },
  "operations": {
    "challenge_list": {
      "method": "GET", "path": "/api/challenges",
      "success": {"status_in": [200], "json_path": "ok", "equals": true},
      "items_path": "data",
      "mapping": {"id": "id", "category": "category", "name": "name", "title": "title", "attachments": "attachments"}
    },
    "challenge_detail": {
      "method": "GET", "path": "/api/challenges/{challenge_id}",
      "success": {"json_path": "ok", "equals": true},
      "item_path": "data"
    },
    "attachment_download": {
      "method": "GET", "path": "/api/attachments/{attachment_id}"
    },
    "container_request": {
      "method": "POST", "path": "/api/container/request",
      "params": {"location": "json", "fields": {"challenge_id": "{challenge_id}"}},
      "success": {"json_path": "ok", "equals": true},
      "result": {"host_port": "data.address", "container_id": "data.container_id", "expires_at": "data.expires_at", "message": "msg"},
      "host_port_regex": "(?P<host>[A-Za-z0-9_.-]+):(?P<port>\\d{2,5})"
    },
    "container_status": {
      "method": "GET", "path": "/api/container/status",
      "params": {"location": "query", "fields": {"challenge_id": "{challenge_id}"}},
      "success": {"json_path": "ok", "equals": true},
      "result": {"host_port": "data.address", "expires_at": "data.expires_at"}
    },
    "container_release": {
      "method": "POST", "path": "/api/container/release",
      "params": {"location": "json", "fields": {"challenge_id": "{challenge_id}", "container_id": "{container_id}"}},
      "success": {"json_path": "ok", "equals": true},
      "result": {"message": "msg"}
    },
    "flag_submit": {
      "method": "POST", "path": "/api/flag/submit",
      "params": {"location": "json", "fields": {"challenge_id": "{challenge_id}", "flag": "{flag}", "sub_id": "{sub_id}"}},
      "success": {"json_path": "ok", "equals": true},
      "result": {"message": "msg", "receipt_id": "receipt_id", "status": "data.status"}
    }
  }
}
```

字段要点：
- `base_url`：平台根 URL（必填）；`operations.<name>.path` 可含 `{变量}`，路径替换自动 URL-quote。
- `params.location`: `json|form|query|path|none`；`params.fields` 是“平台字段名 → 模板 `{challenge_id}`/`{platform_id}`/`{flag}`/`{sub_id}`/`{attachment_id}`/`{container_id}`...”映射（也支持 `{"var":"challenge_id"}` / `{"literal": ...}`）；`params.static` 可加固定字段。缺省 fields 时发送原始变量（建议显式配置）。
- `success`: 可用 `status_in`/`status`、`json_path`（点/索引路径如 `data.ok`、`items[0].id`）+ `equals`/`not_equals`/`in`/`truthy`/`falsy`、`regex`；缺省按 2xx 成功。若 `success.json_path` 存在但响应非 JSON → `invalid_json_response`（清晰报错，不记 flag fail）。
- `result`: 回执/地址映射，如 `host`/`port`/`host_port`/`address`/`endpoint`/`expires_at`/`container_id`/`message`/`receipt_id`/`status`（JSON 路径）；`host_port_regex` 可用命名组 `host`/`port`（或通用 `host:port` 正则）。`_extract_host_port` 支持显式 host/port、组合字段（含 URL scheme）、未显式配置时在响应文本中回退匹配正则。
- `challenge_list`: `items_path` 定位列表；`challenge_detail`: `item_path` 定位题目对象；`mapping` 顶层/operation 级映射字段（`platform_id`/`id`/`harness_id`/`category`/`name`/`title`/`description`/`difficulty`/`attachments`/`interaction`/`subquestions`/`tags`）。平台 id 与 harness `category/name` 映射保存在 `state/platform/challenges.json`；后续 `submit`/`container --challenge <harness id>` 会自动使用 `platform_id` 变量。
- `auth.csrf`: `enabled`；`header`（如 `X-CSRF-Token`）和/或 `field`（form/json/query 字段名）；`fetch` GET 页面/接口 + `extract`（支持 `{"from":"json","path":...}`、`{"from":"header","name":...}`、`{"from":"html","mode":"meta|input","name":...,"attr":...}`、`{"from":"regex","pattern":...,"group":...}`，也支持简写 `json:data.token`/`meta:csrf-token@content`/`input:csrf_token@value`/`header:X-CSRF-Token`/`regex:...`）；遇到 `refresh_on_status`（默认 401/403 仅非只读请求）或 `refresh_on_regex` 会刷新 token 并重试**一次**；仍失败报错为 `needs_human`，不记 flag fail。
- `allow_auto_submit`: 默认 `false`；只有设为 `true` 才允许 `submit-pending`/`submit` 在无 `--apply` 时发送（`--dry-run` 仍强制计划）。建议彩排和真实小流量验证后再启用。
- adapter **禁止**包含 `cookie/cookies/raw_cookie/cookie_value/cookie_header/set-cookie` 等敏感值字段；cookie 由 `state/platform/cookies.json` 自动注入 `Cookie` 头（`auth.use_cookie=false` 可关闭）。`auth.headers` 可用 `{csrf_token}` 模板，不要放 cookie。

## 5. 状态文件与审计（均位于宿主机 `state/platform/`，gitignore）

| 文件 | 权限 | 内容 |
|---|---|---|
| `cookies.json` | 0600 | 归一化 cookies（name/value/domain/path/expires_at/secure/http_only）+ 可选原始 header（仅本地；绝不外发） |
| `adapter.json` | 0600 | 平台接口 adapter（不含任何 cookie/token 值） |
| `containers.json` | 0600 | 申请记录（challenge_id/platform_id/host/port/expires_at/container_id/status/requested_at/released_at/receipt） |
| `submissions.json` | 0600 | 平台提交跟踪（flag_hash/长度、accepted/verdict、receipt_id、http_status、ops_recorded；不存原始 flag 明文） |
| `challenges.json` | 0600 | harness challenge ↔ platform_id 映射 |
| `discover/probe_*.json` | 0600 | probe/HAR 发现摘要 + redacted/截断 body（不含 cookie 值，大小上限 `[platform].discover_max_body_chars`） |
| `actions.jsonl` | 0600 | 审计：时间、动作、ok、计数/hash/摘要；cookie/token 值被 redact，提交项仅 flag_hash/长度 |

提交/容器结果与 harness 兼容：
- 容器：`platform_cli` 成功后内部调用 `ops.py target-grant` / `ops.py target-release`（也可用 `--no-grant/--no-release` 只拿 `grant_command`/`release_command` 自行执行；命令形如 `python3 harness/ops.py --config ... target-grant --challenge <id> --host <host> --port <port>`）。
- 提交：成功/业务拒绝后调用 `ops.py flag-result --challenge <id> --sub <sid> --flag <flag> --ok|--fail --reason ...`，与现有 `status.json`/`flags.jsonl`/`submissions.jsonl`/事件完全兼容；平台响应非 JSON/网络错误/登录/CSRF失败不会误记 `--fail`，而是 `needs_human=true` 报告。
- 容器/提交幂等依靠 `state/platform/containers.json` 与 `state/platform/submissions.json` + `state/submissions.jsonl` 交叉去重；同一 `challenge+flag` 默认不重复提交。

## 6. 明确禁止（再强调）

1. 不要把 cookie/token 原文放进聊天回复、报告、事件、日志、consult、sandbox、adapter、命令行参数、git commit 或测试断言。
2. 不要为了让提交通过而伪造本地 verified/confidence 或直接改 `status.json`；不要提交未本地验证、low-confidence、needs_review 的 flag（除非用户明确人工确认并 `--force`，且仍需记录原因）。
3. 不要绕过 `ops.py`/ledger 的提交结果记录；不要让 worker/consult 直接访问平台凭据或代替平台提交。
4. 不要无视 2 槽限制并发申请平台容器；不要在 worker 正在使用靶机时擅自释放（先确认/按协调器约定）。
5. 不要把验证码/2FA/登录页/CSRF 失败当成 flag 错误自动重试或自动标记 fail；应暂停并通知人工。
6. 不要在没有本地 mock 测试或只读彩排的情况下启用 `allow_auto_submit`。
