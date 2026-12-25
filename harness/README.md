# CTF Harness (skeleton)

Deterministic orchestration layer for an 8-hour, 63+ challenge CTF (2 dynamic
container slots globally, blood-based scoring). Coordinator state lives on disk
(SQLite + JSONL); each challenge is solved by an independent headless `pi`
process with its own working directory.

Runtime directories `challenges/` and `state/` are gitignored. All harness code
and configuration live under `harness/`; pure Python stdlib (Python >= 3.11),
`uv` optional.

## Architecture

```
 inbox/ (manual or semi-auto platform drops)
   │  meta.json/toml + attachments
   ▼
 intake.py ──► challenges/<cat>/<name>/
                 ├── dist/        original attachments
                 ├── work/        unpacked / decompiled artifacts
                 ├── exp/         reproducible solve scripts
                 ├── notes.md     progress / assumptions (updated every step)
                 └── status.json  state machine + candidate flag + timing
   │
   ▼
 coordinator.py (deterministic event loop; SQLite state/harness.db + JSONL)
   ├── scheduler: wave gating, configurable priority, max worker concurrency
   ├── spawn worker.py per challenge ──► pi --mode json (headless, cwd=challenge dir)
   │      ├── built-in tools: read, bash, edit, write, grep, find, ls
   │      ├── coordinator.py ctr-acquire / ctr-release  (SQLite lease pool, max 2)
   │      ├── consult.py request                        (sanitized consultant queue)
   │      └── writes notes.md / exp/ / status.json
   ├── finalize: verify flag format -> state/flags.jsonl -> solved
   ├── container TTL expiry + hard worker timeout kill (process group)
   └── board CLI: python3 coordinator.py board [--json]
```

`state/` layout (runtime):
- `harness.db` — SQLite container leases (`containers` table)
- `flags.jsonl` — append-only flag verification ledger (valid + rejected)
- `events.jsonl` — coordinator lifecycle events
- `logs/<cat>__<name>.prompt.md` — exact worker prompt
- `logs/<cat>__<name>.events.jsonl` / `.stderr.log` / `.worker.log`
- `results/<cat>__<name>.json` — parsed pi result (usage, stop reason, tool counts, structured output)
- `consult/requests/*.json|*.prompt.txt`, `consult/pending.jsonl`, `consult/responses/`

## Modules and files

| File | Purpose |
|---|---|
| `config.toml` | Models/provider, timeouts, concurrency, container limits, waves, priority weights, flag regex/prefix, consult model, proxy. Relative paths resolve from `harness/`. |
| `common.py` | Config/path helpers, atomic status read-modify-write with file locks, JSONL/event logging, flag format verification. |
| `intake.py` | Create challenge layout/status/notes from flags or `--scan-inbox` (`inbox/<cat>__<name>/` or `inbox/<cat>/<name>/` with `meta.json`/`meta.toml` + attachments). |
| `coordinator.py` | Event loop, wave/priority scheduling, worker lifecycle + hard timeout, SQLite container pool, flag verifier + ledger, requeue, board, worker container CLI. |
| `worker.py` | Builds minimal/full prompt (base rules + category playbook + metadata + notes tail), runs one `pi` process, parses JSONL events/final structured JSON, updates `status.json`, saves result JSON. |
| `consult.py` | Sanitizer (strips challenge title/name/id, flag patterns/known flags, URLs/IPs/hosts, local paths, configurable CTF keywords), request builder writing to `state/consult/`, `ask` stub reading model from `config.toml`. |
| `prompts/base.md` | Mandatory worker rules (update notes every step, avoid reading large files, container discipline, status/result contract). |
| `prompts/{pwn,web,crypto,rev,forensics,ml}.md` | Practical checklists + tool commands per category. |
| `prompts/consult_prompt.md` | Neutral technical-consultant prompt template. |
| `smoke_test.py` | End-to-end local smoke test (resets runtime state, creates inbox challenge, runs real pi worker). |
| `pyproject.toml` | Project metadata (zero dependencies). |

## Status state machine

`todo` → `queued` → `running` → `solved` | `stuck`.

- Intake creates `todo`.
- Scheduler promotes eligible `todo` to `queued` (wave gate) and spawns workers up to `[scheduling].max_workers`.
- Worker sets `running`; updates `notes.md` and writes candidate flag into `status.json` (`"status": "solved"`, `"flag": "..."`).
- Coordinator verifies flag format and appends `state/flags.jsonl`; only coordinator sets `flag_verified`.
- On failure/invalid flag: `stuck`. Wave 3 (or when wave gating is disabled) retries `stuck` up to `max_attempts`; manual `coordinator.py requeue --challenge <id>` also works.

Worker isolation: each worker process gets its own challenge directory, `dist/` untouched, `work/`/`exp/` for artifacts, and its own `pi` session (`--no-session`). Dynamic containers are only leased, never implicitly attached to `work/`.

## Usage

From `harness/` (or use absolute paths):

```bash
# 1. Intake manually or from inbox
python3 intake.py --category web --name easy1 --title "..." --description "..." --difficulty easy --dist /path/to/attachment
python3 intake.py --scan-inbox
python3 intake.py --list

# 2. Run coordinator (drains eligible work and exits, or continuous loop)
python3 coordinator.py run --once
python3 coordinator.py run
python3 coordinator.py board
python3 coordinator.py board --json

# 3. Debug a single challenge standalone
python3 worker.py --challenge test/smoke

# 4. Worker container lease commands (work even if event loop is busy)
python3 coordinator.py ctr-acquire --challenge cat/name --hypothesis "concrete exploit idea" --ttl 900
python3 coordinator.py ctr-list
python3 coordinator.py ctr-release --challenge cat/name

# 5. Manual flag verification / requeue
python3 coordinator.py verify --challenge cat/name --flag 'flag{...}'
python3 coordinator.py requeue --challenge cat/name

# 6. Consult channel (sanitize works now; ask needs [consult].model in config.toml)
python3 consult.py sanitize --text '...' --challenge cat/name --stats
python3 consult.py request --challenge cat/name --question "neutral technical question"
python3 consult.py pending
python3 consult.py ask --request state/consult/requests/<file>.json

# 7. End-to-end smoke test (one short pi call, resets state/ + challenges/test/smoke)
python3 smoke_test.py
```

With `uv`: `uv run python coordinator.py board` (no dependencies to install).

Config knobs in `harness/config.toml`:
- `[pi]` executable/provider/model/thinking/extra_args
- `[worker]` timeout_sec, coordinator_grace_sec, notes_tail_chars, force_minimal_prompt
- `[competition]` `start_time` (empty = no wave gating), `wave_start_minutes`
- `[scheduling]` max_workers, max_containers, container TTLs, priority_fn (`wave_first`/`points_first`), wave weights, difficulty bonus, points weight, retry penalty, max_attempts, poll interval
- `[flag]` regex/prefix (per-challenge override in `metadata.flag_regex`/`flag_prefix`)
- `[consult]` provider/model/thinking/timeout/keywords — **model left empty on purpose**, set later
- `[proxy]` optional HTTP(S) proxy override

## Pi non-interactive invocation — verified findings (pi 1.10.0)

Worker command actually used (verified end-to-end; see `worker.py`):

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

For a plain one-shot final text response, `pi --print ... -- "$PROMPT"` also works
and produces final assistant text on stdout (non-TTY stdin/stdout auto-selects
print mode if no mode flag is given).

Key conclusions from actually running it:
- **Use `--mode json`** for workers: stdout is strict JSONL (session header, then
  events). Read final assistant text from the last `message_end` with
  `message.role == "assistant"`; usage from `message.usage`/`message_update.usage`;
  verify `stopReason` is `stop` and `agent_settled.aborted` is false (JSON mode can
  exit 0 even when the assistant errored, so exit code alone is insufficient).
- **Always redirect stdout/stderr to files** (worker does) rather than an
  unread pipe: stdout is reserved for JSONL and a full pipe buffer stalls pi.
- **Project trust / approvals**: print/JSON modes cannot show the trust prompt.
  Use `--no-approve` for deterministic runs (project `.pi` resources are skipped);
  `--approve` would load project resources. `--no-context-files` also prevents
  inheriting `AGENTS.md`/`CLAUDE.md` from parent directories.
- **Nested pi environment leak**: shells launched from an outer pi process export
  `PI_SESSION_ID`, `PI_SESSION_FILE`, `PI_PROVIDER`, `PI_MODEL`,
  `PI_REASONING_LEVEL`, etc. Strip those from the worker child env; otherwise a
  nested pi can inherit stale session metadata. Pass model/provider explicitly.
- **Disable unrelated resources** for reproducibility/speed: `--no-extensions`,
  `--no-skills`, `--no-prompt-templates`, `--no-mcp`, `--no-session`, `--offline`.
  `--offline` still permits model API calls (observed working); it only disables
  auto version/catalog network actions.
- **Tools**: default built-ins are read/bash/edit/write; explicitly pass
  `--tools read,bash,edit,write,grep,find,ls` to include grep/find/ls.
- **Prompt transport**: pass the prompt as a single argument after `--`. Full
  challenge prompt is ~7–10 KB (fine under ARG_MAX); minimal smoke prompt is
  ~0.5 KB. If prompts ever approach ARG_MAX, switch to a temp file/`@file`.
- **Timeout safety**: worker kills the pi process tree on timeout; coordinator
  enforces `worker.timeout_sec + coordinator_grace_sec` and `killpg`s the worker
  process group. Never set pi in a separate session from its worker.
- **Model/thinking**: `pi --list-models` lists models; the configured default here
  is provider `magpie`, model `group/opgs`, `--thinking low` (accepted; smoke run
  reported `reasoning: 0`). Keep the model in `config.toml` so it can be swapped
  cheaply (e.g. flash models) without code changes.
- **Consultant model**: intentionally not hardcoded; `consult.py ask` exits 2 with
  a clear message until `[consult].model` (and optionally `provider`) is set in
  `config.toml`.
- **Verifier trust boundary**: a model may edit `flag_verified` in
  `status.json` on its own (observed in smoke). Worker resets it and coordinator
  never trusts it: verification uses the configured regex + append-only ledger,
  and only coordinator writes `state/flags.jsonl`.

## Smoke test result

`python3 harness/smoke_test.py` (inbox → intake → coordinator `--once` → real pi
worker → status/notes/flag → verifier ledger) passed. Typical run on this host:
- wall ~11 s, pi worker ~10.7 s
- usage ~3.8K total tokens (`cacheRead` ~3.6K, short prompt/profile `minimal`)
- tools used: `ls`, `bash`, `edit`
- final: `status=solved`, `flag=flag{smoke_local_ok_2026}`, `flag_verified=true`
- ledger entry written to `state/flags.jsonl` with `valid: true`

Challenges/issues solved during bring-up:
1. `group/opgs` thinking mapping hides lower levels; `--thinking low` was still
   accepted and smoke reported zero reasoning tokens.
2. Outer pi `PI_*` env leaked into nested pi → child env sanitized in `worker.py`.
3. Model self-set `flag_verified: true` → coordinator now ignores that field and
   always checks ledger/regex; worker resets it before finalization.
4. Bytes/pipes: events are streamed to a file to avoid stdout pipe deadlock.
5. Sanitizer IPv6 regex initially matched timestamps (`16:01:03`) → tightened to
   require `::` or 3+ colons; verified timestamps pass through unchanged.

## Known limitations

- Container pool is **lease bookkeeping only** (SQLite + TTL + 2 slots); it does
  not start/stop Docker containers or inject target addresses yet.
- No real platform API integration: intake is inbox/manual, and verified flags
  are only recorded locally (no submission to the scoreboard).
- Single coordinator assumption. If a coordinator dies while a worker is still
  alive, a new coordinator leaves the live process alone rather than adopting it.
- Flag verification is regex/prefix format checking only (no remote checker).
- Wave gating requires `[competition].start_time`; when empty all waves are
  eligible immediately (intended for development/testing).
- No sandbox isolation: pi tools run with the harness user's OS permissions.
- Prompt/notes tail is simple tail truncation; no automatic context compaction
  across repeated retries.
- `smoke_test.py` wipes gitignored `state/` and `challenges/test/smoke` for a
  clean run.

## Next steps / TODO

1. Wire container pool to Docker (start challenge container with 2-slot semaphore,
   capture host/port into `status.json`, stop on release/TTL expiry, health check).
2. Add platform submission adapter (read `state/flags.jsonl` valid entries, submit
   with retry/rate-limit, record platform response and score).
3. Auto-triage from `benchmark/` into `intake.py` metadata (category/difficulty/
   wave heuristics, playbook mapping).
4. Coordinator adoption/recovery for orphaned live workers, plus graceful shutdown.
5. Strong-model consultant: configure `[consult]` model, add automatic dispatch
   of pending requests with rate limits and response injection into `notes.md`;
   keep human-forward mode.
6. Smarter scheduling: score/points decay, per-category concurrency quotas,
   stuck-time budgeting, Wave 3 time-boxed retries.
7. Prompt token budgeting: compress playbooks, summarize notes with a script,
   support `@file`/stdin prompt transport if prompts grow.
8. Metrics/reporting: per-challenge timeline, token/cost tracking, post-competition
   export.
