# CTF Harness

Deterministic orchestration layer for an 8-hour, 63+ challenge CTF (2 dynamic
slots globally, blood-based scoring). Coordinator state lives on disk (SQLite +
JSONL); each challenge is solved by an independent headless `pi` process in its
own working directory.

Runtime directories `challenges/` and `state/` are gitignored. All harness code
and configuration live under `harness/`; pure Python stdlib (Python >= 3.11),
`uv` optional.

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
 inbox/ (manual or semi-auto platform drops)
   │  meta.json/toml + attachments
   ▼
 intake.py ──► challenges/<cat>/<name>/
                 ├── dist/            original attachments
                 ├── work/            unpacked / decompiled artifacts
                 ├── exp/             reproducible solve scripts
                 ├── notes.md         progress / assumptions (updated every step)
                 ├── activity.jsonl   append-only worker activity stream
                 ├── target_request.json  (remote only, when target not granted)
                 └── status.json      state machine + multi-flag progress + timing
   │
   ▼
 coordinator.py (deterministic event loop; SQLite state/harness.db + JSONL)
   ├── scheduler: wave gating, priority, max worker concurrency, remote target gating
   ├── spawn worker.py per challenge ──► sandbox container: pi --mode json (headless, cwd=challenge dir)
   │      └── host fallback only when [sandbox].enabled=false or on_failure=fallback_host
   │      ├── built-in tools: read, bash, edit, write, grep, find, ls
   │      ├── coordinator.py ctr-acquire / ctr-release (remote targets only)
   │      ├── consult.py request (sanitized consultant queue)
   │      └── writes notes.md / activity.jsonl / exp/ / status.json
   ├── finalize: regex-verify each candidate flag -> state/flags.jsonl
   │      multi-subquestion solved / partial (progress e.g. 3/6)
   ├── stall detection + soft token/wall budgets + hard timeout kill (process group)
   ├── orphan live-worker adoption + graceful SIGINT/SIGTERM shutdown
   └── board CLI: python3 coordinator.py board [--json]
   │
 ops.py (operator control plane; JSON stdout)
   ├── target-grant / target-release / flag-result
   ├── stop / requeue / note / abandon / set / pending
   └── writes state/submissions.jsonl and updates status.json under file locks

 dashboard.py (local web console + SSE, separate process, read-only + ops.py actions)
   ├── /api/snapshot, /api/stream, /api/pending, /api/challenge/...
   ├── /api/chat, /api/chat/send  ──► state/supervisor/chat.jsonl + inbox.jsonl
   └── renders chat panel, pending queue, challenge list/drawer, events feed

 supervisor.py (总管: advisory judgement + human interaction, NOT on critical path)
   ├── persistent `pi --mode rpc` session (session-dir/session-id resume)
   ├── wakes on events.jsonl + supervision/inbox.jsonl + periodic patrol
   ├── tools: read,bash,grep,find,ls; cwd=repo root
   ├── allowed mutations only via ops.py (requeue/note/set/abandon/stop/pending)
   └── writes state/supervisor/{chat,decisions,inbox,status,cursor}.jsonl/json
```

`state/` layout (runtime):
- `harness.db` — SQLite target/container leases (`containers` table)
- `flags.jsonl` — append-only local flag verification ledger (valid + rejected)
- `submissions.jsonl` — append-only platform submission receipts written by `ops.py`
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
| `coordinator.py` | Event loop, wave/priority scheduling, worker lifecycle + stall/budget/hard timeout, remote target assignment + SQLite lease pool, multi-flag verification ledger, orphan adoption, board, target CLI. |
| `worker.py` | Builds interaction-trimmed prompt, runs one `pi` process while streaming JSONL events into `activity.jsonl`, enforces soft budgets/notes tracking, parses structured single/multi flag results, updates `status.json`. |
| `ops.py` | Operator CLI shared with dashboard (`target-grant`, `target-release`, `flag-result`, `stop`, `requeue`, `note`, `abandon`, `set`, `pending`). JSON-friendly stdout. |
| `supervisor.py` | Long-lived supervisor (总管) over a persistent pi RPC session: event/inbox/patrol wakes, merged summaries, RPC timeout/crash restart with session resume, chat/decisions/status files. Not started by coordinator. |
| `dashboard.py` + `static/` | Zero-dependency web console + SSE, pending queue, challenge drawer, events, and supervisor chat panel (`/api/chat`, `/api/chat/send`). |
| `prompts/supervisor.md` | Supervisor system prompt: capability boundaries, allowed ops.py commands, forbidden actions, Chinese output format. |
| `consult.py` | Sanitizer + request builder for the anonymized consultant channel; `ask` requires `[consult].model`. |
| `prompts/base.md` + category playbooks | Rules/checklists. Live-target sections are marked `<!-- live:start -->...<!-- live:end -->` and stripped for `static`/`local`. |
| `tests/` + `run_tests.sh` | Offline unit/integration tests using a fake `pi` executable (no tokens). |
| `smoke_test.py` | End-to-end local smoke test (one short real pi call, resets gitignored runtime state). |

## Docker sandbox (`[sandbox]`)

By default (`[sandbox].enabled = true`) every per-challenge `pi` worker runs
inside a Docker container built from the category image instead of on the host.
`[sandbox].enabled = false` restores the exact legacy host process behavior (no
Docker invocations).

### Runtime layout

- **pi/Node in the image**: `ciscn/pwn-rev`, `ciscn/web` and
  `ciscn/crypto-ml-forensics` ship Node.js 22 (`/opt/node`) and
  `@earendil-works/pi-coding-agent` 1.10.0 (`/opt/pi/bin/pi`). The container
  runs the same `pi` CLI flags as host (`--mode json --no-session ... --offline
  --no-approve`), so no host Node/nix bind mounts are needed and the version is
  pinned in the Dockerfile.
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
    event logs). If `--config` points outside `harness/`, that config file is
    mounted read-only too.
  - a per-container **minimal pi config dir** (filtered copy, host temp dir
    removed after exit) mounted read-write at `/run/pi-agent`
    (`--agent-dir /run/pi-agent`; pi needs lock files even with
    `--no-session`), not `~/.pi/agent`.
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
- **Events/timeouts/cleanup**: container stdout (`pi --mode json`) is redirected
  to `state/logs/<slug>.events.jsonl` and stderr to `.stderr.log`, so worker
  streaming/activity/token/wall budgets and waiting_target interruption work
  unchanged. Killing a sandboxed worker calls `docker rm -f <name>`.
  Cleanup is defensive and idempotent on normal exit, hard timeout, budget
  stop, waiting_target exit, coordinator `_kill_worker`/stall kill, finalize,
  SIGTERM/SIGINT, and coordinator restart orphan recovery
  (`docker ps -a --filter label=ciscn.sandbox=1`, keeping live adopted workers).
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
  "source": "worker"
}
```

- Legacy single `flag` / `flag_verified` fields are migrated into `flags` on
  read (id `main`, or first subquestion id when subquestions exist) and written
  back as the first flag for backward compatibility.
- Worker final structured JSON accepts both:
  `{"status":"solved","flag":"flag{...}"}` and
  `{"status":"solved","flags":[{"id":"1","flag":"flag{...}"},...]}`.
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
update events, candidate flag events, status/lifecycle events, and final token
usage. `status.json` maintains `notes_updated_at`, `last_activity_at`, and
`tokens_total` (cumulative across attempts).

Coordinator stall detection (`[worker].stall_sec`, default 600):
- triggers when there is no new activity OR `notes.md` has not been updated for
  `stall_sec`, with a grace baseline from `started_at`;
- an in-flight tool start (`phase=start` without matching end) is treated as
  active so long bash commands are not falsely killed;
- logs event `worker_stalled`; if `[scheduling].kill_on_stall` (default true),
  kills the worker and marks `stuck` with the stall reason in `last_error`.

Soft per-attempt budgets (`[worker].max_tokens_per_attempt`,
`[worker].max_wall_sec`, 0 disables) kill the pi child and mark `stuck` with an
explicit budget reason in `last_error`; the coordinator hard limit
(`timeout_sec + coordinator_grace_sec`) remains as a backstop.

Retries: coordinator increments `attempts` on spawn; worker chooses thinking from
`[scheduling].attempt_thinking` (e.g. `["low","high"]`, clamped to last entry;
per-challenge `status.thinking` override wins). Retry prompts include previous
`last_error`, `last_summary`, `last_next_steps`, plus compacted notes (head +
explicit summary/key lines + tail, not just tail truncation).

Orphan workers / shutdown: on startup `recover_stale_running` checks
`status.worker_pid`: if alive and its `/proc/<pid>/cmdline` matches worker.py/pi
for that challenge it is adopted back into coordinator monitoring; otherwise it
is marked stuck. SIGINT/SIGTERM shutdown leaves running workers alive and records
`coordinator_shutdown`; a later coordinator run adopts them.

## `status.json` new fields (dashboard contract)

In addition to legacy fields, status now maintains:
- `interaction`: `static|local|remote`
- `subquestions`: normalized list (also under `metadata.subquestions`)
- `flags`: array (see above), plus legacy `flag`/`flag_verified`/`flag_verified_at`
- `flags_progress`: `{verified,total,complete,partial,progress}`
- `target`: `{host,port,granted_at}` or null (remote only)
- `target_request`: `{challenge_id,hypothesis,requested_at,status}` or null
- `notes_updated_at`, `last_activity_at`, `tokens_total`
- `last_summary`, `last_next_steps`, `total_elapsed_sec`, `priority`, `thinking`
- `status.container` remains as legacy alias for the current target lease.

## State machine

`todo` → `queued` → `running` → `solved` | `partial` | `stuck` | `waiting_target`
| `abandoned`.

- Intake creates `todo`.
- Scheduler promotes eligible `todo` to `queued` (wave gate) and spawns workers
  up to `[scheduling].max_workers`; remote without target -> `waiting_target`.
- Worker sets `running`, streams activity, writes candidate flags; coordinator
  validates and sets `solved`/`partial`/`stuck`.
- On failure/invalid flags/stall/budget: `stuck`. Wave 3 (or wave gating off)
  retries `stuck` up to `max_attempts`; manual `ops.py requeue` also works.
- `abandoned` is never scheduled again.

Worker isolation: each worker process gets its own challenge directory, `dist/`
untouched, `work/`/`exp/` for artifacts, and its own `pi` session
(`--no-session`). Sandboxes/targets are not implicitly attached to `work/`.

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

# 7. Dashboard + supervisor (optional; run as separate processes)
python3 dashboard.py --port 8765 --host 0.0.0.0
python3 supervisor.py              # long-lived pi RPC session, wakes on events/inbox/patrol
python3 supervisor.py --once       # one immediate patrol cycle then exit (smoke)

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
  `pending_flag_submission` (locally verified but not platform-confirmed), or
  `stuck` (includes `last_error`/`last_summary`/`last_next_steps`).
- `target-grant` writes `status.target = {host,port,granted_at}` and resets
  `waiting_target`/`todo`/`stuck` to `queued` without changing `attempts`.
- `flag-result` appends to `state/submissions.jsonl`; `--ok` marks the flag
  platform-verified and recomputes `solved`/`partial`; `--fail` unverifies it and
  records the rejection reason. Coordinator finalization respects the latest
  platform record for `(challenge, sub, flag)`.
- All status writes use `common.update_status` (file lock + atomic replace), so
  they are safe alongside coordinator/worker.

## Supervisor (总管) — optional long-lived advisory agent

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

### Competition-day launch (3 processes / tmux example)

```bash
# From repo root; supervisor is optional and can be started/restarted anytime.
tmux new-session -d -s ciscn -c /home/calendar/code/ciscn \
  'python3 harness/coordinator.py run'
tmux split-window -h -t ciscn -c /home/calendar/code/ciscn \
  'python3 harness/dashboard.py --port 8765 --host 0.0.0.0'
tmux split-window -v -t ciscn:0.0 -c /home/calendar/code/ciscn \
  'python3 harness/supervisor.py'
tmux attach -t ciscn

# One-shot immediate patrol smoke (uses one real pi turn):
python3 harness/supervisor.py --once
```

## Ticket/submission JSONL formats

`state/flags.jsonl` (coordinator local verification ledger):
`{ts, challenge_id, category, name, sub_id, sub_name, flag, valid, reason, source}`
(`sub_id` defaults to `"main"`; old records without it are treated as `"main"`).

`state/submissions.jsonl` (ops platform receipts):
`{ts, challenge_id, category, name, sub_id, flag, ok, result, reason, source}`.

## Config knobs in `harness/config.toml`

- `[pi]` executable/provider/model/thinking/extra_args
- `[sandbox]` enabled (default true in shipped config), on_failure
  (`stuck`|`fallback_host`), image_by_category/default_image, network,
  add_host_gateway, cpu/memory/pids_limit/tmpfs_size/disk_limit_mb,
  container_prefix, start_timeout_sec/stop_timeout_sec, remove_on_exit, user,
  pi_executable, host_pi_config_dir, extra_args
- `[worker]` timeout_sec, coordinator_grace_sec, notes_tail_chars,
  force_minimal_prompt, max_tokens_per_attempt, max_wall_sec, stall_sec
- `[competition]` start_time (empty = no wave gating), wave_start_minutes
- `[scheduling]` max_workers, max_containers, container TTLs, priority_fn
  (`wave_first`/`points_first`), wave weights, difficulty bonus, points weight,
  retry penalty, max_attempts, requeue_stuck_on_wave3, kill_on_stall,
  attempt_thinking, poll interval
- `[flag]` regex/prefix (per-challenge override in `metadata.flag_regex`/`flag_prefix`)
- `[intake]` default wave by difficulty
- `[consult]` provider/model/thinking/timeout/keywords
- `[supervisor]` enabled (explicit start only), provider/model/thinking
  (empty inherits `[pi]`), patrol_interval_sec (default 300),
  max_events_per_wake, max_wake_retries, poll/heartbeat/timeout/abort_grace,
  restart backoff, session_id/session_dir, inbox/chat/decisions paths,
  wake_events/ignore_events filters
- `[dashboard]` optional chat_limit/chat_max_len/chat_unanswered_sec/
  supervisor_stale_sec, plus notes/pending/events thresholds
- `[proxy]` optional HTTP(S) proxy override

## Pi non-interactive invocation — verified findings (pi 1.10.0)

Worker command (unchanged, with per-attempt `--thinking` selection):

```bash
cd challenges/<cat>/<name>
env -u PI_SESSION_ID -u PI_SESSION_FILE -u PI_PROVIDER -u PI_MODEL \
    -u PI_REASONING_LEVEL -u PI_CODING_AGENT -u AI_AGENT \
    PI_OFFLINE=1 PI_SKIP_VERSION_CHECK=1 PI_TELEMETRY=0 \
  pi --provider magpie --model group/opgs --thinking low \
     --mode json \
     --no-session --no-extensions --no-skills --no-prompt-templates \
     --no-context-files --no-mcp --no-approve --offline \
     --tools read,bash,edit,write,grep,find,ls \
     -- "$PROMPT"
```

Key conclusions:
- **Use `--mode json`**: stdout is strict JSONL. Worker streams events from the
  redirected file while pi runs (avoiding stdout pipe deadlock) and reads final
  assistant text from the last assistant `message_end`; checks `stopReason` and
  `agent_settled.aborted`.
- **Redirect stdout/stderr to files** (worker does); never use an unread pipe.
- **Sanitize nested `PI_*` env**; pass provider/model explicitly.
- **`--no-approve --no-context-files --no-session`** prevent project trust prompt
  and parent context leakage; `--offline` disables version/network catalog calls
  but model API calls still work.
- **Timeout/budgets**: worker kills the pi process tree on hard timeout or
  token/wall soft budget; coordinator enforces hard timeout on the worker
  process group. Never put pi in a separate session from its worker.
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
- No platform API integration: intake is inbox/manual; `ops.py flag-result` is
  the manual scoreboard receipt entry point.
- Flag format verification is regex/prefix only (plus platform receipts).
- Single coordinator assumption (orphan workers can now be adopted, but two
  coordinators running simultaneously are not coordinated).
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

## Next steps

1. Wire target lease pool to actual Docker/instance provisioning and write
   host/port into `status.target` (plus health checks and TTL stops).
2. Platform submission adapter consuming `ops.py pending` /
   `pending_flag_submission` items and writing `flag-result`.
3. Auto-dispatch pending consult requests with rate limits and inject answers
   into `notes.md`.
4. Stronger scheduling/reporting metrics (per-category quotas, token/cost
   timeline, post-competition export).
