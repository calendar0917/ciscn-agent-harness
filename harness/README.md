# CTF Harness

Deterministic orchestration layer for an 8-hour, 63+ challenge CTF (2 dynamic
slots globally, blood-based scoring). Coordinator state lives on disk (SQLite +
JSONL); each challenge is solved by an independent headless `pi` process in its
own working directory.

Runtime directories `challenges/` and `state/` are gitignored. All harness code
and configuration live under `harness/`; pure Python stdlib (Python >= 3.11),
`uv` optional.

## Terminology

- **sandbox** — the execution container that runs an agent/worker (future Docker
  backend). This is *not* the challenge instance.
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
   ├── spawn worker.py per challenge ──► pi --mode json (headless, cwd=challenge dir)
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

## Modules and files

| File | Purpose |
|---|---|
| `config.toml` | Provider/model, timeouts, budgets/stall, concurrency, target limits, waves, priority, retry thinking, flag regex/prefix, consult, proxy. |
| `common.py` | Config/path helpers, atomic status read-modify-write with file locks, metadata/flag normalization + legacy migration, activity/JSONL helpers, notes compaction, flag format verification. |
| `intake.py` | Create challenge layout/status/notes from flags or `--scan-inbox`. Reads/writes `interaction`, `subquestions`, `python_env`; auto-detects `work/.venv/bin/python`. |
| `coordinator.py` | Event loop, wave/priority scheduling, worker lifecycle + stall/budget/hard timeout, remote target assignment + SQLite lease pool, multi-flag verification ledger, orphan adoption, board, target CLI. |
| `worker.py` | Builds interaction-trimmed prompt, runs one `pi` process while streaming JSONL events into `activity.jsonl`, enforces soft budgets/notes tracking, parses structured single/multi flag results, updates `status.json`. |
| `ops.py` | Operator CLI shared with dashboard (`target-grant`, `target-release`, `flag-result`, `stop`, `requeue`, `note`, `abandon`, `set`, `pending`). JSON-friendly stdout. |
| `consult.py` | Sanitizer + request builder for the anonymized consultant channel; `ask` requires `[consult].model`. |
| `prompts/base.md` + category playbooks | Rules/checklists. Live-target sections are marked `<!-- live:start -->...<!-- live:end -->` and stripped for `static`/`local`. |
| `tests/` + `run_tests.sh` | Offline unit/integration tests using a fake `pi` executable (no tokens). |
| `smoke_test.py` | End-to-end local smoke test (one short real pi call, resets gitignored runtime state). |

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

# 7. Consult channel
python3 consult.py sanitize --text '...' --challenge cat/name --stats
python3 consult.py request --challenge cat/name --question "neutral technical question"
python3 consult.py pending

# 8. Tests (offline, fake pi; no tokens)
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

## Ticket/submission JSONL formats

`state/flags.jsonl` (coordinator local verification ledger):
`{ts, challenge_id, category, name, sub_id, sub_name, flag, valid, reason, source}`
(`sub_id` defaults to `"main"`; old records without it are treated as `"main"`).

`state/submissions.jsonl` (ops platform receipts):
`{ts, challenge_id, category, name, sub_id, flag, ok, result, reason, source}`.

## Config knobs in `harness/config.toml`

- `[pi]` executable/provider/model/thinking/extra_args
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

- Sandbox/target backends are still bookkeeping (SQLite leases); no Docker
  start/stop or automatic target provisioning yet.
- No platform API integration: intake is inbox/manual; `ops.py flag-result` is
  the manual scoreboard receipt entry point.
- Flag format verification is regex/prefix only (plus platform receipts).
- Single coordinator assumption (orphan workers can now be adopted, but two
  coordinators running simultaneously are not coordinated).
- Notes compaction is deterministic/extractive; no LLM-generated summary yet.
- `smoke_test.py` wipes gitignored `state/` and `challenges/test/smoke` for a
  clean run (never run it against live competition state).

## Next steps

1. Wire target lease pool to actual Docker/instance provisioning and write
   host/port into `status.target` (plus health checks and TTL stops).
2. Platform submission adapter consuming `ops.py pending` /
   `pending_flag_submission` items and writing `flag-result`.
3. Auto-dispatch pending consult requests with rate limits and inject answers
   into `notes.md`.
4. Stronger scheduling/reporting metrics (per-category quotas, token/cost
   timeline, post-competition export).
