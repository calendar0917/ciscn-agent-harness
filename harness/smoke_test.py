#!/usr/bin/env python3
"""End-to-end smoke test: inbox -> intake -> coordinator -> real pi worker -> verify ledger.

Uses one short pi call. Resets gitignored runtime state (state/) and
challenges/test/smoke before running.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

HARNESS_DIR = Path(__file__).resolve().parent
REPO_ROOT = HARNESS_DIR.parent
STATE_DIR = REPO_ROOT / "state"
CHALLENGE_ID = "test/smoke"
CHALLENGE_DIR = REPO_ROOT / "challenges" / "test" / "smoke"
FLAG = "flag{smoke_local_ok_2026}"


def run(cmd: list[str], timeout: int = 300) -> subprocess.CompletedProcess[str]:
    print(f"$ {' '.join(cmd)}")
    return subprocess.run(cmd, cwd=str(REPO_ROOT), text=True, capture_output=True, timeout=timeout)


def main() -> int:
    print("== resetting runtime smoke artifacts (state/, challenges/test/smoke) ==")
    if STATE_DIR.exists():
        shutil.rmtree(STATE_DIR)
    if CHALLENGE_DIR.parent.exists() and not any(
        p for p in CHALLENGE_DIR.parent.iterdir() if p.name != "smoke"
    ):
        shutil.rmtree(CHALLENGE_DIR.parent)
    elif CHALLENGE_DIR.exists():
        shutil.rmtree(CHALLENGE_DIR)

    inbox = STATE_DIR / "inbox" / "test__smoke"
    inbox.mkdir(parents=True)
    meta = {
        "category": "test",
        "name": "smoke",
        "title": "Local Flag Smoke Test",
        "description": (
            "Local smoke test: find the flag string in a file under dist/. "
            "Append what you found to notes.md, update status.json with status solved "
            "and the flag field, then reply with the required JSON block."
        ),
        "difficulty": "easy",
        "wave": 1,
        "points": 1,
        "minimal_prompt": True,
    }
    (inbox / "meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    (inbox / "hint.txt").write_text(f"note: the smoke flag is {FLAG}\n", encoding="utf-8")
    (inbox / "readme.txt").write_text("nothing recursive here\n", encoding="utf-8")

    t0 = time.monotonic()
    py = sys.executable
    steps: list[tuple[str, list[str]]] = [
        ("intake", [py, str(HARNESS_DIR / "intake.py"), "--scan-inbox"]),
        ("coordinator", [py, str(HARNESS_DIR / "coordinator.py"), "run", "--once"]),
    ]
    for name, cmd in steps:
        res = run(cmd, timeout=300)
        if res.stdout.strip():
            print(res.stdout.strip())
        if res.returncode != 0:
            print(res.stderr, file=sys.stderr)
            print(f"FAIL: {name} exited {res.returncode}")
            return 1
    elapsed = round(time.monotonic() - t0, 2)

    status_path = CHALLENGE_DIR / "status.json"
    notes_path = CHALLENGE_DIR / "notes.md"
    ledger_path = STATE_DIR / "flags.jsonl"
    result_path = STATE_DIR / "results" / "test__smoke.json"
    status = json.loads(status_path.read_text(encoding="utf-8"))
    notes = notes_path.read_text(encoding="utf-8")
    ledger = (
        [json.loads(line) for line in ledger_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        if ledger_path.exists()
        else []
    )
    result = json.loads(result_path.read_text(encoding="utf-8")) if result_path.exists() else {}

    errors: list[str] = []
    if status.get("status") != "solved":
        errors.append(f"status={status.get('status')!r} (expected solved)")
    if status.get("flag") != FLAG:
        errors.append(f"flag={status.get('flag')!r} (expected {FLAG!r})")
    if not status.get("flag_verified"):
        errors.append("flag_verified is not true")
    if FLAG not in notes:
        errors.append("notes.md does not mention the found flag")
    if not any(r.get("valid") and r.get("challenge_id") == CHALLENGE_ID and r.get("flag") == FLAG for r in ledger):
        errors.append("state/flags.jsonl missing valid ledger entry")
    if result.get("prompt_profile") != "minimal":
        errors.append("result did not use minimal prompt profile")
    if result.get("timed_out"):
        errors.append("pi worker timed out")

    print(f"\n== smoke result (total wall {elapsed}s, pi worker {result.get('duration_sec')}s) ==")
    print(f"status: {status.get('status')}  flag: {status.get('flag')}  verified: {status.get('flag_verified')}")
    print(f"usage: {json.dumps(result.get('usage'), ensure_ascii=False)}")
    print(f"tool_counts: {result.get('tool_counts')}")
    print(f"ledger: {json.dumps(ledger, ensure_ascii=False)}")
    print(f"notes tail: {notes.strip().splitlines()[-1] if notes.strip() else ''}")
    board = run([py, str(HARNESS_DIR / "coordinator.py"), "board"])
    print(board.stdout.strip())
    if errors:
        print("FAIL:")
        for e in errors:
            print(f"  - {e}")
        return 1
    print("PASS: end-to-end smoke test succeeded")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
