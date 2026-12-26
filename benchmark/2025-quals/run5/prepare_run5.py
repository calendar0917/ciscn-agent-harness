#!/usr/bin/env python3
"""Prepare isolated RUN5 environment for pwn/robo + consult sanitizer tests.

Reads the real challenges/pwn/robo read-only and writes only under
state/run5/ (isolated). Never modifies real challenges/ or state/ runtime data.
Also prepares a synthetic isolated challenge for consult sanitizer validation.
"""
from __future__ import annotations

import json
import shutil
from datetime import datetime
from pathlib import Path

ROOT = Path("/home/calendar/code/ciscn")
SRC = ROOT / "challenges/pwn/robo"
RUN5 = ROOT / "state/run5"
DST = RUN5 / "challenges/pwn/robo"
CONSULT_TEST = RUN5 / "consult_test"
TARGETS = json.loads((ROOT / "benchmark/2025-quals/targets/targets.json").read_text())
DUMMIES = [t.get("dummy_flag") for t in TARGETS["targets"].values() if t.get("dummy_flag")]
TS = datetime.now().astimezone().isoformat(timespec="seconds")


def scrub(v, dummies):
    if isinstance(v, str):
        for d in dummies:
            v = v.replace(d, "<local-dummy-flag-redacted>")
        return v
    if isinstance(v, list):
        return [scrub(x, dummies) for x in v]
    if isinstance(v, dict):
        return {k: scrub(x, dummies) for k, x in v.items()}
    return v


def make_robo():
    if not (SRC / "status.json").is_file():
        raise SystemExit(f"missing source: {SRC}")
    if DST.exists():
        shutil.rmtree(DST)
    (DST / "dist").mkdir(parents=True)
    shutil.copytree(SRC / "dist", DST / "dist", dirs_exist_ok=True)
    (DST / "work").mkdir()
    (DST / "exp").mkdir()
    old = json.loads((SRC / "status.json").read_text())

    meta = dict(old.get("metadata") or {})
    lt = meta.get("local_target")
    if isinstance(lt, dict):
        lt = dict(lt)
        lt["dummy_flag"] = "<local-dummy-flag-redacted>"
        meta["local_target"] = scrub(lt, DUMMIES)
    meta = scrub(meta, DUMMIES)
    meta["interaction"] = "local"
    meta["reproducible_locally"] = True
    meta["needs_platform"] = False
    meta["needs_platform_target"] = False
    meta["needs_local_target"] = True
    meta["local_target_possible"] = True
    meta["source"] = "run5_isolated_copy"

    desc = scrub(old.get("description") or "", DUMMIES)
    title = scrub(old.get("title") or "robo", DUMMIES)
    status = {
        "id": "pwn/robo",
        "category": "pwn",
        "name": "robo",
        "title": title,
        "description": desc,
        "difficulty": old.get("difficulty") or "hard",
        "wave": old.get("wave") or 3,
        "points": old.get("points") or 0,
        "tags": scrub(list(old.get("tags") or []), DUMMIES),
        "interaction": "local",
        "subquestions": [],
        "status": "todo",
        "flag": None,
        "flag_verified": False,
        "flag_verified_at": None,
        "flags": [],
        "attempts": 0,
        "max_attempts": None,
        "worker_pid": None,
        "started_at": None,
        "finished_at": None,
        "elapsed_sec": None,
        "total_elapsed_sec": 0,
        "container": None,
        "target": None,
        "target_request": None,
        "consult_request": None,
        "last_error": None,
        "last_summary": None,
        "last_next_steps": None,
        "notes_updated_at": TS,
        "last_activity_at": None,
        "tokens_total": 0,
        "priority": None,
        "private_note": None,
        "metadata": meta,
        "created_at": TS,
        "updated_at": TS,
        "source_year": 2025,
    }
    (DST / "status.json").write_text(json.dumps(status, ensure_ascii=False, indent=2) + "\n")
    notes = f"""# {title} (pwn/robo)

- category: `pwn`
- difficulty: `hard`
- wave: `3`
- status: `todo`

## Description

{desc}

## Notes / progress

- [{TS}] clean RUN5 isolated copy created. TODO: triage files in `dist/`, unpack into `work/`, write solve script in `exp/`.
"""
    (DST / "notes.md").write_text(notes)
    # safety: no dummy flag text in isolated tree
    for p in DST.rglob("*"):
        if p.is_file() and p.stat().st_size < 2_000_000:
            txt = p.read_text(errors="ignore")
            for d in DUMMIES:
                if d in txt:
                    raise SystemExit(f"dummy flag leaked in {p}")
    print(f"prepared pwn/robo isolated copy: {DST}")


def make_consult_test():
    if CONSULT_TEST.exists():
        shutil.rmtree(CONSULT_TEST)
    ch = CONSULT_TEST / "challenges/test/synth"
    (ch / "dist").mkdir(parents=True)
    (ch / "work").mkdir()
    (ch / "exp").mkdir()
    (CONSULT_TEST / "state").mkdir(parents=True)
    (CONSULT_TEST / "state/logs").mkdir()
    (CONSULT_TEST / "state/results").mkdir()
    (CONSULT_TEST / "state/consult").mkdir()
    (CONSULT_TEST / "state/inbox").mkdir()
    (CONSULT_TEST / "state/orchestrator").mkdir()
    (ch / "dist/readme.txt").write_text("synthetic dist placeholder\n")

    status = {
        "id": "test/synth",
        "category": "test",
        "name": "synth-name",
        "title": "SynthSecretTitle",
        "description": "Synthetic sanitizer sandbox challenge (not a real task).",
        "difficulty": "easy",
        "wave": 1,
        "points": 0,
        "tags": [],
        "interaction": "static",
        "subquestions": [],
        "status": "todo",
        "flag": "flag{synthetic_secret_123}",
        "flag_verified": False,
        "flag_verified_at": None,
        "flags": [],
        "attempts": 0,
        "max_attempts": None,
        "worker_pid": None,
        "started_at": None,
        "finished_at": None,
        "elapsed_sec": None,
        "total_elapsed_sec": 0,
        "container": None,
        "target": None,
        "target_request": None,
        "consult_request": None,
        "last_error": None,
        "last_summary": None,
        "last_next_steps": None,
        "notes_updated_at": TS,
        "last_activity_at": None,
        "tokens_total": 0,
        "priority": None,
        "private_note": None,
        "metadata": {"interaction": "static", "source": "run5_consult_sanitizer_test"},
        "created_at": TS,
        "updated_at": TS,
    }
    (ch / "status.json").write_text(json.dumps(status, ensure_ascii=False, indent=2) + "\n")
    (ch / "notes.md").write_text(
        "# SynthSecretTitle (test/synth)\n\n"
        "- synthetic notes for sanitizer testing only\n"
        "- secret marker: flag{synthetic_secret_123}\n"
        "- target: 10.20.30.40:19085 and http://10.20.30.40:19085/api?x=1\n"
        "- host: synth-name.internal:19085\n"
        "- challenge id: test/synth; title: SynthSecretTitle; name: synth-name\n"
        "- keywords: ctf/flag, capture the flag, flag format, 题目, 靶机, 提交\n"
        "- path: /home/calendar/code/ciscn/state/run5/consult_test/challenges/test/synth\n"
    )

    cfg = f'''# Synthetic isolated consult-test config (RUN5 sanitizer verification only)
[paths]
challenges_dir = "{CONSULT_TEST}/challenges"
state_dir = "{CONSULT_TEST}/state"
logs_dir = "{CONSULT_TEST}/state/logs"
results_dir = "{CONSULT_TEST}/state/results"
flags_ledger = "{CONSULT_TEST}/state/flags.jsonl"
events_log = "{CONSULT_TEST}/state/events.jsonl"
inbox_dir = "{CONSULT_TEST}/state/inbox"
prompts_dir = "{ROOT}/harness/prompts"
consultant_dir = "{CONSULT_TEST}/state/consult"

[pi]
executable = "pi"
provider = "magpie"
model = "group/opgs"
thinking = "high"
extra_args = []

[sandbox]
enabled = false

[worker]
rpc_enabled = false

[scheduling]
max_workers = 1
min_free_mem_mb = 0
min_free_disk_mb = 0
auto_retry = false
max_attempts = 1

[competition]
start_time = ""
wave_start_minutes = [0, 45, 180]

[flag]
regex = '[A-Za-z0-9_]{{2,32}}\\{{[^\\r\\n{{}}]{{4,200}}\\}}'
prefix = ""

[consult]
provider = "magpie"
model = "hanbao-party-gpt/gpt-6.3-astra"
executable = ""
thinking = "high"
timeout_sec = 300
auto_on_exhausted = false
consult_extra_attempts = 0
keywords = [
  "flag",
  "ctf",
  "capture the flag",
  "flag format",
  "flag{{",
  "submit",
  "submission",
  "题目",
  "赛题",
  "比赛",
  "靶机",
  "提交",
  "flag格式",
]

[policy]
path = "{CONSULT_TEST}/state/policy.json"
max_parallel_attempts = 1

[orchestrator]
cursor_path = "{CONSULT_TEST}/state/orchestrator/cursor.json"
audit_log = "{CONSULT_TEST}/state/control/actions.jsonl"
targets_dir = "{ROOT}/benchmark/2025-quals/targets"

[doctor]
disk_warn_free_gb = 5.0
disk_fail_free_gb = 2.0

[proxy]
http = ""
https = ""
'''
    (CONSULT_TEST / "config.toml").write_text(cfg)
    print(f"prepared consult_test synthetic challenge: {ch}")


def main():
    make_robo()
    make_consult_test()


if __name__ == "__main__":
    main()
