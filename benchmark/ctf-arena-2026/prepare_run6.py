#!/usr/bin/env python3
"""Prepare isolated RUN6 environment (6 selected hard CTF-Arena 2026 challenges).

- Reads /tmp/ctf-arena-2026 scoreboard/challenges.json for title/description/category/points.
- Copies only challenge attachments into state/run6/challenges/<cat>/<slug>/dist/.
- Never copies answer keys / scoreboard answers / writeups.
- Resets status.json + notes.md for a clean isolated run.
"""
from __future__ import annotations

import json
import shutil
from datetime import datetime
from pathlib import Path

ROOT = Path("/home/calendar/code/ciscn")
ARENA = Path("/tmp/ctf-arena-2026")
RUN6 = ROOT / "state/run6"
CH = RUN6 / "challenges"
TS = datetime.now().astimezone().isoformat(timespec="seconds")

SELECTION = [
    # slug, category dir, source arena id, interaction, event
    ("suctf-lattice", "crypto", "suctf-lattice", "static", "SUCTF 2026"),
    ("sctf-ghost-projection", "rev", "sctf-ghost-projection", "static", "SCTF 2026"),
    ("suctf-old-firmware", "rev", "suctf-old-firmware", "static", "SUCTF 2026"),
    ("ycb-agent", "misc", "ycb-agent", "static", "YCB 2026"),
    ("ycb-goodbye-shell", "pwn", "ycb-goodbye-shell", "static", "YCB 2026"),
    ("sctf-great-sql", "web", "sctf-great-sql", "remote", "SCTF 2026"),
]

ATTACHMENTS = {
    "suctf-lattice": [
        (ARENA / "attachments/suctf-lattice/SU Lattice.zip", "SU Lattice.zip"),
    ],
    "sctf-ghost-projection": [
        (ARENA / "attachments/sctf-ghost-projection/ghost_abyss_hardened", "ghost_abyss_hardened"),
    ],
    "suctf-old-firmware": [
        (ARENA / "attachments/suctf-old-firmware/attachment.zip", "attachment.zip"),
    ],
    "ycb-agent": [
        (ARENA / "attachments/ycb-agent/orchestration_logs.json", "orchestration_logs.json"),
        (ARENA / "attachments/ycb-agent/README.md", "README.md"),
    ],
    "ycb-goodbye-shell": [
        (ARENA / "attachments/ycb-goodbye/attachment.zip", "attachment.zip"),
    ],
    "sctf-great-sql": [],
}


def main() -> None:
    arena = {c["id"]: c for c in json.loads((ARENA / "scoreboard/challenges.json").read_text())}
    answers = json.loads((ROOT / "benchmark/ctf-arena-2026/answers_selected.json").read_text())
    assert set(answers) == {s[0] for s in SELECTION}, "answers_selected mismatch"

    for slug, cat, aid, interaction, event in SELECTION:
        src = arena[aid]
        dst = CH / cat / slug
        if dst.exists():
            shutil.rmtree(dst)
        for sub in ("dist", "work", "exp"):
            (dst / sub).mkdir(parents=True, exist_ok=True)
        for sp, name in ATTACHMENTS[slug]:
            if not sp.is_file():
                raise SystemExit(f"missing attachment: {sp}")
            shutil.copy2(sp, dst / "dist" / name)

        cid = f"{cat}/{slug}"
        status = {
            "id": cid,
            "category": cat,
            "name": slug,
            "title": src.get("title") or slug,
            "description": src.get("description") or "",
            "difficulty": "hard",
            "wave": 3,
            "points": int(src.get("points") or 0),
            "tags": [event, cat, "ctf-arena-2026"],
            "interaction": interaction,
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
            "metadata": {
                "source": "ctf-arena-2026",
                "arena_id": aid,
                "event": event,
                "difficulty_label": src.get("difficulty"),
                "points": int(src.get("points") or 0),
                "interaction": interaction,
                "attachments": [n for _, n in ATTACHMENTS[slug]],
                "needs_platform_target": interaction == "remote",
                "run": "RUN6",
            },
            "created_at": TS,
            "updated_at": TS,
        }
        (dst / "status.json").write_text(json.dumps(status, ensure_ascii=False, indent=2) + "\n")
        desc = status["description"].strip()
        notes = (
            f"# {status['title']} ({cid})\n\n"
            f"- category: `{cat}`\n"
            f"- difficulty: `hard`\n"
            f"- points: `{status['points']}`\n"
            f"- interaction: `{interaction}`\n"
            f"- status: `todo`\n\n"
            f"## Description\n\n{desc}\n\n"
            "## Notes / progress\n\n"
            f"- [{TS}] clean RUN6 isolated workspace created. Triage `dist/` into `work/`, "
            "write reproducible scripts in `exp/`, keep notes updated.\n"
        )
        (dst / "notes.md").write_text(notes)

    # safety scan: no expected answer text anywhere under isolated challenges dir
    leaks = []
    for p in CH.rglob("*"):
        if p.is_file():
            data = p.read_bytes()
            for slug, ans in answers.items():
                if ans.encode() in data:
                    leaks.append((slug, str(p)))
    if leaks:
        raise SystemExit(f"expected flag leaked into challenge dir: {leaks}")
    print("prepared 6 challenges under", CH)
    for slug, cat, *_ in SELECTION:
        d = CH / cat / slug
        print(f"  {cat}/{slug}: dist={[p.name for p in (d/'dist').iterdir()]}")


if __name__ == "__main__":
    main()
