#!/usr/bin/env python3
"""Create clean isolated RUN4 challenge copies for 4 local PWN tasks.

Copies only dist/ from the real challenges (read-only source) and builds a
clean todo status.json / notes.md with runtime history cleared and local dummy
flags redacted. Never writes to real challenges/ or state/.
"""
from __future__ import annotations
import json, shutil, sys
from datetime import datetime
from pathlib import Path

ROOT = Path("/home/calendar/code/ciscn")
SRC = ROOT / "challenges"
DST = ROOT / "state/run4/challenges"
TARGETS = json.loads((ROOT / "benchmark/2025-quals/targets/targets.json").read_text())["targets"]
CIDS = ["pwn/smart-home", "pwn/easy-rw", "pwn/minihttpd", "pwn/robo"]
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

def main():
    dummies = [t.get("dummy_flag") for t in TARGETS.values() if t.get("dummy_flag")]
    for cid in CIDS:
        cat, name = cid.split("/", 1)
        src = SRC / cat / name
        dst = DST / cat / name
        if not (src / "status.json").is_file():
            raise SystemExit(f"missing source status: {src}")
        if dst.exists():
            shutil.rmtree(dst)
        (dst / "dist").mkdir(parents=True)
        shutil.copytree(src / "dist", dst / "dist", dirs_exist_ok=True)
        (dst / "work").mkdir()
        (dst / "exp").mkdir()
        old = json.loads((src / "status.json").read_text())

        meta = dict(old.get("metadata") or {})
        # Preserve metadata.local_target but guaranteed redacted dummy flag
        lt = meta.get("local_target")
        if isinstance(lt, dict):
            lt = dict(lt)
            if "dummy_flag" in lt:
                lt["dummy_flag"] = "<local-dummy-flag-redacted>"
            meta["local_target"] = scrub(lt, dummies)
        meta = scrub(meta, dummies)
        meta["interaction"] = "local"
        meta["reproducible_locally"] = True
        meta["needs_platform"] = False
        meta["needs_platform_target"] = False
        meta["needs_local_target"] = True
        meta["local_target_possible"] = True
        meta["source"] = "run4_isolated_copy"

        desc = scrub(old.get("description") or "", dummies)
        title = scrub(old.get("title") or name, dummies)
        difficulty = old.get("difficulty") or "hard"
        wave = old.get("wave") or 3
        points = old.get("points") or 0
        tags = scrub(list(old.get("tags") or []), dummies)

        status = {
            "id": cid,
            "category": cat,
            "name": name,
            "title": title,
            "description": desc,
            "difficulty": difficulty,
            "wave": wave,
            "points": points,
            "tags": tags,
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
        (dst / "status.json").write_text(json.dumps(status, ensure_ascii=False, indent=2) + "\n")
        notes = f"""# {title} ({cid})

- category: `{cat}`
- difficulty: `{difficulty}`
- wave: `{wave}`
- points: `{points}`
- status: `todo`

## Description

{desc}

## Notes / progress

- [{TS}] clean RUN4 isolated copy created. TODO: triage files in `dist/`, unpack into `work/`, write solve script in `exp/`.
"""
        (dst / "notes.md").write_text(notes)
        # safety check no dummy flag text in isolated files
        for p in dst.rglob("*"):
            if p.is_file() and p.stat().st_size < 2_000_000:
                txt = p.read_text(errors="ignore")
                for d in dummies:
                    if d in txt:
                        raise SystemExit(f"dummy flag leaked in {p}")
        print(f"prepared {cid}: dist_files={sum(1 for x in (dst/'dist').rglob('*') if x.is_file())}")

if __name__ == "__main__":
    main()
