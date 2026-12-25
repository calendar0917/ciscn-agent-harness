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
   ├── scheduler: wave gating, priority, max worker concurrency, host memory guard, remote target gating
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

 supervisor.py (总管: OPTIONAL advisory judgement + human interaction, NOT on critical path)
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
update events, candidate flag events, status/lifecycle events, and final token
usage. `status.json` maintains `notes_updated_at`, `last_activity_at`, and
`tokens_total` (cumulative across attempts).

### Stall detection (`[worker].stall_sec`, `[worker].inflight_tool_max_sec`)

- A worker is **active** if EITHER `activity.jsonl` OR `notes.md` was updated
  within the window. Notes-only staleness no longer kills.
- Kill only when **both** activity and notes are stale for more than `stall_sec`
  (baseline `started_at` is a grace floor).
- An in-flight tool call (`tool` `phase=start` without matching `end`) is active
  while younger than `[worker].inflight_tool_max_sec` (default 300s). Once older
  than that threshold it is treated as stalled even if notes changed, preventing
  hanging interactive commands from burning the whole wall budget.
- A stall kill is a complete cleanup: worker/pi process group is terminated,
  sandbox `docker rm -f`, temporary `/tmp/ciscn-sbx-pi-*` config dir removed,
  result JSON written with `"reason":"stall"`, `status.json`/
  `attempt_history` updated with `failure_type="stall"`, target lease released,
  and event `worker_stalled`/`worker_killed` logged. If `kill_on_stall=false` it
  only logs `worker_stalled`.

### Budgets

- Soft per-attempt budgets: `[worker].max_tokens_per_attempt` (default shipped
  **1000000**; `0`/unset/None disables), `[worker].max_wall_sec` (0 disables).
  Exceeding kills pi, writes result JSON, and marks `stuck` with an explicit
  budget reason. **Token budget is only a runaway guardrail, not a context-window
  limit**: pi's built-in session compaction reduces context but does not reduce
  cumulative `usage.totalTokens` (which includes `cacheRead`). Budget/token
  statistics use pi `usage.totalTokens` (including `cacheRead`); main stop-loss
  is wall time + stall + `max_attempts`, so normal hard pwn progress should not
  be killed at 250k/400k tokens.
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
  `message.usage`) and never lets a later zero-usage event erase it. Hard
  timeout / token-wall budget / stall / coordinator kills therefore write the
  last partial usage into result JSON, `attempt_history[].tokens`, and
  `status.tokens_total`/`last_usage` (coordinator parses the events log when a
  killed worker did not write result JSON). Budget decisions use the same
  `usage.totalTokens` (including `cacheRead`) accounting as reporting.
- **Host memory protection (`[scheduling].min_free_mem_mb`,
  `mem_check_interval_sec`):** before spawning new workers coordinator reads
  `MemAvailable` from `/proc/meminfo` (fallback `MemFree+Buffers+Cached`;
  `meminfo_path` is overridable for tests). If below `min_free_mem_mb`
  (default 2048; 0 disables), no new workers are spawned and a single
  `host_memory_low` event with `available_mb`/`threshold_mb` is logged (no
  per-loop spam); existing workers keep running. Once memory recovers,
  `host_memory_recovered` is logged and scheduling resumes. `run --once` waits
  for recovery while schedulable work is queued.
- Every kill path (worker timeout/budget, coordinator stall/hard-timeout,
  `ops.py stop`, sandbox abnormal exit) writes/keeps a result JSON and runs
  sandbox + temporary pi-config cleanup.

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
stuck/partial at max_attempts -> consult escalation (if auto_on_exhausted)
  consult pending (no model): stays stuck, event consult_pending
  consult answered: append notes [consult] + grant consult_extra_attempts retry (higher priority)
solved / abandoned / waiting_target / global budget -> no auto retry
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

Consult escalation (`[consult].auto_on_exhausted = true`): when a challenge
reaches `max_attempts` still non-solved, coordinator automatically creates a
sanitized request through `consult.py request` (never sends raw challenge
identity/flag/target). If `[consult].provider/model` are configured it also runs
`consult.py ask`; otherwise it only leaves the pending request and logs event
`consult_pending`. On a valid response it appends the advice to `notes.md` with
`[consult]` marker, stores `status.consult_advice`, and grants
`[consult].consult_extra_attempts` (default 1) extra retry(ies) with higher
scheduling priority committed to the next attempt prompt (`## Consultant
advice`).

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
- `notes_updated_at`, `last_activity_at`, `tokens_total`
- `last_summary`, `last_next_steps`, `total_elapsed_sec`, `priority`, `thinking`
- `attempt_history`: list of attempt records (see contract above)
- `last_failure_type`: classification of the latest non-solved outcome
- `flags[].flag_confidence`/`confidence`, `flags[].evidence`,
  `flags[].needs_review`/`review_status`/`review_reason` (manual review)
- `auto_retry_scheduled`, `next_retry_at`, `retry_source`,
  `auto_retry_exhausted`, `last_retry_reason`/`last_retry_blocked_reason`
- `infra_failures`: count of sandbox_infra failures (separate from normal quota)
- `last_budget`: effective budget for the attempt
- `last_result_file`, `last_attempt_result_file`, `last_exp_snapshot`
- `consult_request`, `consult_advice`, `consult_auto_attempted`,
  `consult_extra_attempts_left`, `consult_retry`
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
`exp/attempt-<N>/`), and its own `pi` session (`--no-session`).
Sandboxes/targets are not implicitly attached to `work/`.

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
  stall_sec, inflight_tool_max_sec (default 300)
- `[competition]` start_time (empty = no wave gating), wave_start_minutes
- `[scheduling]` max_workers, min_free_mem_mb (default 2048; 0 disables),
  mem_check_interval_sec, optional meminfo_path, max_containers, container TTLs, priority_fn
  (`wave_first`/`points_first`), wave weights, difficulty bonus, points weight,
  retry penalty, auto_retry (default true), max_attempts (default 4),
  retry_backoff_sec (default 30), retry_backoff_mode (`linear`/`exponential`),
  retry_priority_boost, max_infra_retries (default 2),
  requeue_stuck_on_wave3 (legacy compatibility), kill_on_stall,
  attempt_thinking (default `["high","max","max","max"]`), attempt_models ([]),
  consult_priority_boost, global_max_tokens/global_max_wall_sec (0 disables),
  poll interval
- `[flag]` regex/prefix (per-challenge override in `metadata.flag_regex`/`flag_prefix`)
- `[intake]` default wave by difficulty
- `[consult]` provider/model/executable/thinking/timeout/keywords,
  auto_on_exhausted (default true), consult_extra_attempts (default 1)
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
inflight_tool_max_sec = 300

[scheduling]
max_workers = 4              # 27G host: 7x4g sandboxes + Java targets caused OOM
min_free_mem_mb = 2048
mem_check_interval_sec = 10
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
auto_on_exhausted = true
consult_extra_attempts = 1
thinking = "high"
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

## Pi non-interactive invocation — verified findings (pi 1.10.0)

Worker command (unchanged, with per-attempt `--thinking` selection):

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
- Flag format verification is regex/prefix plus worker confidence/evidence and
  heuristic wrapper detection (previously rejected plaintext wrapped into a
  flag); novel formatting tricks still need human review via `needs_review`.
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
