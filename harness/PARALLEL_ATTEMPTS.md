# Phase 1: Multi-Model Consult Fan-out + Static Isolated Parallel Attempts

Status: **implemented** (Phase 1). Applies to `interaction = "static"` only.
`remote` and `local` deliberately stay on the single sequential attempt path
(Phase 2 will add target locks / remote-safe parallelism).

This document is the design/data contract for:

- parallel multi-strong-model consultation (`[consult].models`, legacy
  `[consult].provider/model/thinking` fallback);
- isolated static-challenge attempt branches
  (`challenges/<cat>/<slug>/attempts/<branch_id>/`);
- challenge-level shared knowledge (`knowledge.jsonl` + `knowledge.md`);
- fresh per-branch pi sessions (`state/sessions/<slug>/<branch_id>/`);
- first-verified-branch-wins with graceful `cancelled_winner` cleanup;
- budget/scheduling guards and control-plane/monitor/dashboard visibility.

## 1. Multi-model config and isolation

```toml
[consult]
provider = "magpie"                     # legacy single-model fallback
model = "hanbao-party-gpt/gpt-6.3-astra"
thinking = "high"
fanout_enabled = true                  # static branch fan-out; default auto if models configured
max_consultants = 0                    # 0 = all enabled models
max_fanout_branches = 3                # per consult round
branch_attempts_per_branch = 1         # Phase 1 default 1; max attempts inside one branch/session
max_fanout_total_attempts = 6          # branch records + in-branch retries per challenge

[[consult.models]]
name = "astra"
provider = "magpie"
model = "hanbao-party-gpt/gpt-6.3-astra"
thinking = "high"
enabled = true
focus = "Prioritize concrete prioritized next steps, falsifiable hypotheses, and verification checks."
```

- `[[consult.models]]` entries support `name`, `provider`, `model`, `thinking`,
  `focus`, `enabled` (default true), optional `executable`. Disabled models are
  skipped; `max_consultants > 0` caps the number of models asked per round.
- If `models` is absent/empty, the legacy single `provider/model/thinking`
  entry is used as a one-entry list (fully backward compatible). When non-empty,
  `models` is authoritative and the legacy single fields are not queried.
- Each consult round asks all selected models **in parallel** (thread pool of
  per-model subprocess calls). Every model gets its own sanitized request JSON,
  prompt file, response file, pending row, and result record:
  `name/consultant/provider/model/thinking/focus/round/status/request_file/
  prompt_file/response_file/sanitizer_report/duration_sec/error/advice/
  duplicate_of/returncode/timed_out`.
- Per-model failure, timeout, refusal, or empty output never blocks the other
  models; each result carries its own `status` (`answered|duplicate|failed|
  refused`) and error. The outer `consult_history[round]` record has `models`
  and `results` arrays plus counters (`unique_advice_count`, `duplicate_count`,
  `failed_count`, `refused_count`, `timeout_count`).
- Sanitization runs on both the question/notes excerpt and each model's focus
  hint; prompts never contain raw challenge title/name/id, flags, target
  address, or unmapped guardrail terms (`[FLAG]/[IP]/[URL]/[HOST]/[PATH]/
  [CHALLENGE]/[REDACTED]` markers; see `[consult.guardrail_terms]`).
- Advice is deduplicated within a round with normalized text similarity
  (`SequenceMatcher`, ratio >= 0.9); duplicates keep their raw response but are
  marked `status="duplicate"` and `duplicate_of=<first consultant name>` and do
  not create branches or inject duplicate advice.
- `consult.py request/ask` support `--consultant/--focus/--round/--tag/--models`;
  manual single-model `ask` path remains compatible.

## 2. Trigger and supervisor overrides

- Auto trigger uses the existing multi-round consult policy:
  `auto_on_attempt_failure`, `first_consult_after_failed_attempts`,
  `failed_attempts_between_consults`, `max_consult_rounds`,
  `extra_attempts_per_consult`, plus fan-out budgets above. Legacy configs
  without new consult keys still behave as `auto_on_exhausted` +
  `consult_extra_attempts`.
- After the first failed attempt (default thresholds), coordinator fans out to
  all configured consultant models, publishes advice to shared knowledge, and:
  - **static** + fan-out enabled: creates isolated branch attempts for unique
    advice (up to `max_fanout_branches` and remaining
    `max_fanout_total_attempts`) and queues them for scheduling;
  - **remote/local** or fan-out disabled / budget exhausted: merges unique
    advice into `status.consult_advice` + notes and schedules the ordinary
    sequential retry/extra attempt (no branches).
- If every branch fails and rounds/budget remain, coordinator records the
  branch outcomes in shared knowledge and cycles to the next consult round
  (`round_no+1`), respecting `max_consult_rounds` and
  `max_fanout_total_attempts`; otherwise the challenge ends `stuck` with
  `auto_retry_exhausted=true`/`last_retry_blocked_reason`.
- Supervisor overrides via `ctl.py consult`:
  - `ctl.py consult skip --challenge <id>` sets `consult_override="skip"` and
    `consult_disabled=true`; automatic consult and branch creation are skipped
    until restored. Audited in `state/control/actions.jsonl` as `consult-skip`.
  - `ctl.py consult auto --challenge <id>` clears the skip override. Audited as
    `consult-auto`.
  - `ctl.py consult fanout --challenge <id> [--question ...]` runs an immediate
    manual sanitized fan-out (`Coordinator.manual_consult_fanout`), creating
    branches on static and merging/scheduling on other interactions. Audited
    as `consult-fanout`; event `consult_fanout_manual` + `branch_created`.
- Manual `ctl.py consult request/ask` continues to work; manual ask does not
  create branches automatically.

## 3. Isolated static branch layout and data contracts

```
challenges/<cat>/<slug>/
├── dist/                    # original attachments (shared; branch dist is a symlink)
├── work/ exp/ notes.md      # root/main attempt workspace
├── notes.md
├── knowledge.jsonl          # append-only shared knowledge records
├── knowledge.md             # rendered human/worker-readable view (atomic replace)
├── status.json              # root challenge status + branches[] + consult fields
├── flags_ledger.jsonl       # (root/global ledger is state/flags.jsonl; branch flags merged)
├── activity.jsonl
└── attempts/
    └── <branch_id>/         # e.g. b2-astra (b<root_attempt_no>-<sanitized-consultant>)
        ├── status.json      # branch-local status (branch_id, branch_root_id, attempts, result/usage)
        ├── notes.md         # branch-private notes
        ├── work/            # branch-private work
        ├── exp/             # branch-private scripts/artifacts (auto-registered in knowledge)
        ├── dist -> ../../dist   # shared read-only attachments symlink
        ├── activity.jsonl
        └── target_request.json (not present for static)
```

Branch status/record fields (in root `status.json` `branches[]` and branch
`status.json`):

```json
{
  "branch_id": "b2-astra",
  "consultant": "astra",
  "model": "hanbao-party-gpt/gpt-6.3-astra",
  "provider": "magpie",
  "thinking": "high",
  "focus": "sanitized focus hint",
  "strategy": "first line of unique consultant advice (<=240 chars)",
  "strategy_brief": "same",
  "consult_round": 1,
  "trigger_attempt": 1,
  "request_file": "state/consult/requests/...json",
  "response_file": "state/consult/responses/...md",
  "duplicate_of": null,
  "status": "queued|running|solved|failed|needs_review|cancelled_winner|cancelled|abandoned",
  "phase": "queued|starting|...|finished",
  "attempts": 1,
  "max_attempts": 1,
  "started_at": null,
  "finished_at": null,
  "elapsed_sec": 0.0,
  "tokens_total": 0,
  "flags": [],
  "last_error": null,
  "failure_type": null,
  "worker_pid": null,
  "session_id": "ciscn-<slug>__<branch_id>",
  "session_dir": "state/sessions/<slug>/<branch_id>",
  "dir": "challenges/<cat>/<slug>/attempts/<branch_id>",
  "created_at": "ISO",
  "paused": false,
  "cancelled": false,
  "root_attempt_no": 2
}
```

- Branch `branch_id` is `b<next_root_attempt>-<safe consultant name>`; it is
  stable for in-branch retries (same branch dir + same session).
- Each branch gets a **fresh isolated pi session**:
  `state/sessions/<slug>/<branch_id>/` with
  `--session-id ciscn-<slug>__<branch_id>`; root/main keeps
  `state/sessions/<slug>/` + `ciscn-<slug>`. Branch sessions never reuse the
  main session id/dir. On in-branch retry the same branch session is resumed.
- Worker prompt for a branch includes:
  - `## Isolated branch strategy (branch ..., consultant ..., model ...)` with
    focus hint, strategy summary, and assigned consultant advice brief;
  - privacy rules (`notes.md`/`work/`/`exp/` private, `dist/` shared read-only,
    root `knowledge.md` shared read-only);
  - compact shared knowledge summary (`## Shared knowledge ...`) with full
    `knowledge.md` path and do-not-repeat-dead-end/reuse instructions.
- Root flags (`status.flags[]`), authoritative ledger (`state/flags.jsonl`),
  and root `attempt_history[]` entries from branches carry
  `branch_id`, `consultant`, `model`/`consultant_model`, `strategy`,
  `branch_dir`, `source="consult_branch"`; branch attempt history entries are
  also present in branch `status.json`. Root `status.branches` is always
  normalized to a list; `main_attempts` counts non-branch attempts; root
  `attempts` includes branch spawns; `fanout_attempts_total` counts branch
  creations + in-branch retry reservations bounded by
  `max_fanout_total_attempts`.
- Legacy statuses without `branches`/`main_attempts`/knowledge files load with
  defaults (`branches=[]`, `fanout_attempts_total=0`, `main_attempts` derived)
  and behave exactly as before.

## 4. Scheduling, budget limits and cancellation

- Scheduler scans queued branch records when a root has active branches
  (`_has_active_branches`): branch tasks are prioritized like challenges and
  spawned only while `len(self.children) < [scheduling].max_workers` and the
  root has fewer active branch children than
  `[policy].max_parallel_attempts` (dynamic policy override; default shipped
  3 for static branch parallelism; set 1 to serialize branches).
- Host memory guard (`[scheduling].min_free_mem_mb` / `meminfo_path`) and disk
  guard (`min_free_disk_mb` / `disk_check_path`) are checked before any branch
  spawn; low memory/disk blocks new branch spawns (`host_memory_low`/
  `host_disk_low`) while existing branches continue; recovery resumes queued
  branches (`host_memory_recovered`/`host_disk_recovered`).
- Root challenges with any queued/running branch are not spawned as main
  attempts. Branches can be paused individually (`paused=true`), in which case
  the scheduler skips only that branch; running workers are not interrupted by
  pause.
- Branch lifecycle:
  - branch exits with verified root-complete flag -> branch `solved`; root
    status/ledger updated; other `queued` branches become `cancelled_winner`
    immediately; other `running` branches receive graceful wrapup request
    (`wrapup` fields) then force-kill on grace expiry if needed, finalizing as
    `cancelled_winner` with reason `cancelled_winner: branch <id> solved...`;
  - `needs_review` / low-confidence flag -> branch `needs_review`, **does not
    cancel other branches**; root derives `needs_review` only when no valid
    branch solved the challenge;
  - failed/stuck branch -> branch `failed`; if
    `attempts < branch_attempts_per_branch` and fanout total budget remains,
    branch is re-queued and re-runs in the same branch dir/session (one root
    attempt number per spawn); otherwise branch terminal;
  - all branches terminal without verified solve -> `_after_branches_idle`
    derives `stuck`/`partial`/`needs_review`, then attempts next consult round
    (budget permitting), ordinary retry, or exhaustion;
  - supervisor `stop --branch`, `requeue`, `abandon` mark branch statuses and
    clean runtime resources; root status derives from remaining branches.
- Recovery: `recover_stale_running` adopts live branch workers by pid/cmdline,
  closes dead running branches as `host_crash`, leaves queued branches for
  schedule, and orphan sandbox cleanup keeps active branch container names.

## 5. Challenge-level shared knowledge

- Files: `challenges/<cat>/<slug>/knowledge.jsonl` (append-only, per-challenge
  file lock + fsync) and `knowledge.md` (rendered grouped view, atomically
  replaced after each append). Root and all branches/attempts share the same
  files; branch `notes.md/work/exp` remain private.
- Kinds (exactly): `confirmed_fact`, `dead_end`, `open_idea`, `artifact`,
  `consult_advice`, `human_note`.
- Record contract:
  `{id, ts, kind, branch_id, source, summary, text, evidence, paths, ...extra}`
  where extras include `consultant`, `consultant_model`, `round`,
  `duplicate_of`, `request_file`, `response_file`, `duration_sec`, `status`,
  `attempt`, `strategy`, `failure_type`, `next_steps`.
- Auto-writes:
  - consult fan-out: one `consult_advice` per answered/duplicate model (with
    consultant/model/round/duplicate_of/request/response/duration);
  - attempt/branch termination: structured worker fields
    `confirmed_facts/dead_ends/open_ideas/artifacts/files`; solved/partial
    verified flags -> `confirmed_fact`; failed/stuck summary -> `dead_end` (if
    no explicit dead_ends) and next_steps -> `open_idea` (if no explicit
    open_ideas); files under `exp/` auto-registered as `artifact` with path;
  - `ctl/ops note` writes `human_note` (plus notes.md line).
- Worker prompt injection: `knowledge_summary` renders a compact grouped
  summary (bounded by `[knowledge].prompt_max_chars`, default 4000, and
  `[knowledge].max_items_per_kind`, default 6; newest items prioritized within
  kind) in both main and branch prompts; full `knowledge.md` is referenced by
  path and readable on disk. Branch spawned later sees knowledge written by
  earlier finished branches (ordered scheduling with
  `max_parallel_attempts=1` guarantees this).
- `[knowledge]` config: `enabled` (default true), `prompt_max_chars`,
  `max_items_per_kind`.

## 6. Control plane / monitor / dashboard / ops

- `ctl.py consult skip|auto|fanout` as above (audit records
  `consult-skip`/`consult-auto`/`consult-fanout`).
- `ctl.py pause/resume --challenge <id> [--branch <branch_id>]` pauses branch
  scheduling (does not interrupt running worker).
- `ctl.py stop --challenge <id> [--branch <branch_id>]` (delegates to
  `ops.py`): with `--branch` stops only that branch (runtime kill if live,
  status `cancelled`, root derived); without it stops all active branches
  (root `stuck` unless solved/abandoned) or legacy main worker.
- `ops.py requeue` stops active branches, clears root `branches[]` and
  `fanout_attempts_total` (reports `branch_state_cleaned`); `ops.py abandon`
  stops active branches and marks them `abandoned`; `ops.py pending`/`ctl status`
  include branch summaries.
- `ctl.py note` -> `ops.py note` appends `human_note` knowledge and returns
  `knowledge_file`.
- `coordinator.py board` / `--json` includes each challenge `branches[]`,
  `branch_count`, `branches_active`; text board prints one line per branch
  (`branch <id> <status> consultant=... model=... attempts=... tokens=...
  strategy=... error=...`).
- `monitor.py` challenge info includes `consult_rounds` and `branches[]`
  (branch_id/consultant/model/strategy/status/phase/attempts/max_attempts/
  elapsed_sec/tokens_total/flags/last_error/failure_type/consult_round/dir/
  result_file); digest `board` summary adds `branches_total` and
  `branches_running`.
- `dashboard.py` snapshot summary includes `branches`/`branch_count`;
  `/api/challenge/<id>` includes `branches[]` and `knowledge`
  (`{exists,count,text}` from `knowledge.md`/`knowledge.jsonl`). Static UI has
  a branch card (consultant/model/status/attempts/tokens/strategy/error and
  per-branch stop action sending `branch` to `/api/ops/stop`) and lazy shared
  knowledge card. `execute_action("stop", {"challenge", "branch"})` validates
  branch id and passes `--branch` to `ops.py`. Snapshot signature includes
  branch state for SSE updates.

## 7. Compatibility and Phase 2 boundaries

- Remote/local interaction paths remain single sequential attempts: consult
  fan-out still asks multiple models in parallel but only merges advice and
  schedules one next attempt; no branch dirs/status are created.
- Legacy `ctl parallel` request placeholder remains supported/unchanged; real
  Phase 1 parallelism is driven by consult fan-out branches, not `parallel`.
- Tests: `tests/test_parallel_attempts.py` is an offline suite using fake
  pi/consult scripts (no token spend): config/legacy fallback, advice
  dedup/refusal, parallel fan-out isolation/timeout/sanitizer/pending,
  static branch layout/symlink/private workspace/fresh RPC session, winner
  cancellation (legacy + RPC graceful wrapup), low-confidence
  non-cancellation, in-branch retry/session reuse,
  policy/max_workers/memory/disk guards, knowledge append/lock/render/bounds,
  cross-branch prompt injection/structured fields/artifacts/ctl note,
  all-fail consult rotation/fanout caps, remote/local sequential compatibility,
  ctl consult overrides/audit, pause/resume/stop/requeue/abandon (queued and
  running), board/monitor/dashboard branch display/stop action, and static
  frontend assets.
- Known Phase 2 TODOs / risks:
  - Remote/local parallel branches require target locking/coordination and
    shared-target interference handling; Phase 1 deliberately keeps them
    sequential.
  - Fan-out scheduling is per challenge via global `max_workers` + root
    `max_parallel_attempts`; no global fair-share preemption between
    challenges yet.
  - `fanout_attempts_total` counts branch creations plus retry reservations;
    fine-grained per-attempt token caps apply per worker as before, not a
    separate global fan-out token pool.
  - Graceful wrapup cancellation of RPC branches uses existing wrapup/
    steer/abort machinery; legacy (`rpc_enabled=false`) branches are killed
    immediately and marked `cancelled_winner`.
  - Shared knowledge prompt summary is bounded/compacted; workers should read
    `knowledge.md` for full detail. Manual conflict/editing reconciliation is
    append-only (no record mutation/delete).

## RUN6 additions relevant to parallel/fan-out consult

- **Refusal handling per model**: each consultant model still runs isolated; `consult.py ask` now detects full/partial refusal/empty/disclaimer meta (`refusal_detected`, `partial_refusal`) and automatically retries with an abstracted sanitized rewrite up to `[consult] refusal_retries` (default 2). Retries are recorded in `request.refusal_retries` (with separate request/response files); after exhaustion the model result is `refused`/`failed`, never blocking sibling models/branches.
- **Optional broker before strong models**: `[consult] broker_enabled` (default false; recommended true for guardrail-strict models) runs after deterministic sanitization and before the strong consultant template. Broker uses local `[pi]` model by default (never a guarded strong model), output is audited under `state/consult/broker/`, re-sanitized + leak-scanned, and any failure/leak falls back to deterministic sanitized text. Static branch strategy still derives only from accepted consultant advice.
- **Blocked is not stuck**: a blocked branch/challenge has status `blocked` and is excluded from all-branch-failure consult/retry progression and fan-out triggering until an operator unblocks/requeues. `blocked_reason` is carried in branch/root status and attempt history.
- **Active worker consult** is separate from auto fan-out rounds: coordinator consumes `worker_consult` requests via the same model list/sanitizer, writes knowledge/status, and steers the live RPC worker; caps per attempt and dedups pending requests.

## RUN7 fixes relevant to parallel/fan-out consult

- **Async coordinator consult**: automatic consult/fanout subprocesses (request + broker + model asks) run in a daemon background task; the coordinator main loop continues scheduling/monitoring other challenges and renewing leases. Completed results are applied on the main thread (advice, shared knowledge, retry schedule, branch creation, status). A challenge has at most one in-flight consult task (`status.consult_in_progress=true`, `consult_in_progress_round/kind/started_at`); scheduler skips it until completion, and `manual_consult_fanout` rejects concurrent in-flight fanout. `graceful_shutdown` signals task cancellation, kills in-flight consult subprocesses cooperatively, logs `consult_interrupted` when polled, and records `interrupted_consult_tasks` in `coordinator_shutdown`.
- **Request timeout + broker order**: coordinator request subprocess timeout uses `consult.effective_request_timeout_sec(cfg)` (`[consult].request_timeout_sec=0` auto >= broker_timeout_sec+60 when broker enabled; explicit values clamped above broker timeout). Broker output flow: raw deterministic sanitizer (identifier/secret/keyword redaction + guardrail neutralization) -> hard leak scan + residual guardrail scan on sanitized text; only hard leaks/unmappable residual terms fall back. Audit JSON `trace.fallback` is true on every fallback (including `leak_detected`/`residual_leak`/timeout/failed/empty).
- **Refusal/filter purity**: refusal detection includes soft guideline/policy/safety disclaimers (EN/ZH) and provider content-filter/moderation errors (`refusal_kind=provider_filter`), still triggering `refusal_retries` abstract rewrites. Refused/filtered/partial-refusal responses never become `consult_advice`, branch strategy, knowledge/notes entries, or next-attempt prompt text; model result status is `refused` and advice empty.
- **Branch token aggregation**: root `tokens_total`/`cumulative_tokens` now include main + all fan-out branches (recomputed idempotently from branch records; no delta/double count across branch retries/repeated finalize/sync). Explicit split fields: `tokens_total_main`, `tokens_total_branches` (`branches_tokens_total`), `cumulative_tokens_main`, `cumulative_tokens_branches`, `cumulative_tokens_all`. Root main worker updates use `tokens_total_main`/`cumulative_tokens_main` then recompute aggregate; branch runtime sync/finalize updates branch record `tokens_total`/`cumulative_tokens` then recomputes root.
- **Ops terminal priority**: `ctl stop --branch`/`abandon` marks branch status/record terminal (`cancelled`/`abandoned`, `stopped_by_ops=true`, `stop_reason`, `terminal_source="ops"`, `terminal_status`) before killing the worker; worker exit finalization and coordinator `_finalize_branch` preserve explicit terminal `cancelled`/`abandoned`/`cancelled_winner`/`solved` and only supplement process/usage fields, logging `branch_stopped_by_ops`/`stopped_by_ops` reason.
- **Global wall clock + monitor**: `global_max_wall_sec` uses `[competition].start_time` when set, else persisted `state/coordinator/started_at` (real wall clock; `coordinator.py reset-run-clock` starts a new run). Monitor no longer reports failed/refused/answered/timeout consult requests as `consult_pending`; it converges status using pending.jsonl + request JSON terminal states.
