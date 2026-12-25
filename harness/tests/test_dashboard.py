"""Stdlib tests for harness/dashboard.py (no external dependencies)."""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timedelta
from pathlib import Path

HARNESS_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = HARNESS_DIR.parent
if str(HARNESS_DIR) not in sys.path:
    sys.path.insert(0, str(HARNESS_DIR))

import dashboard  # noqa: E402


def iso(epoch: float | None = None) -> str:
    ts = time.time() if epoch is None else epoch
    return datetime.fromtimestamp(ts).astimezone().isoformat(timespec="seconds")


def write_json(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def write_jsonl(path: Path, rows) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")


def make_env(root: Path, *, start_time: str = "", notes_warn=100, notes_stale=300, decision_stale=200):
    state = root / "state"
    challenges = root / "challenges"
    for d in [state / "logs", state / "results", state / "consult", state / "locks", challenges]:
        d.mkdir(parents=True, exist_ok=True)
    cfg_path = root / "config.toml"
    cfg_path.write_text(
        f'''[paths]
challenges_dir = "{challenges}"
state_dir = "{state}"
logs_dir = "{state / 'logs'}"
results_dir = "{state / 'results'}"
flags_ledger = "{state / 'flags.jsonl'}"
events_log = "{state / 'events.jsonl'}"
inbox_dir = "{state / 'inbox'}"
prompts_dir = "{HARNESS_DIR / 'prompts'}"
consultant_dir = "{state / 'consult'}"

[competition]
start_time = "{start_time}"
wave_start_minutes = [0, 45, 180]

[scheduling]
max_workers = 4
max_containers = 2
container_ttl_sec = 900
max_attempts = 2

[flag]
regex = '[A-Za-z0-9_]+\\{{[^}}]+\\}}'
prefix = ""

[dashboard]
notes_warn_sec = {notes_warn}
notes_stale_sec = {notes_stale}
decision_stale_sec = {decision_stale}
pending_cache_ttl_sec = 0.1
''',
        encoding="utf-8",
    )
    return cfg_path, state, challenges


def add_challenge(challenges: Path, cid: str, *, status: str, **extra):
    cat, name = cid.split("/")
    cdir = challenges / cat / name
    cdir.mkdir(parents=True, exist_ok=True)
    base = {
        "id": cid,
        "title": extra.pop("title", f"Title {cid}"),
        "category": cat,
        "name": name,
        "description": "demo description",
        "status": status,
        "interaction": "static",
        "wave": extra.pop("wave", 1),
        "difficulty": extra.pop("difficulty", "easy"),
        "points": extra.pop("points", 500),
        "attempts": extra.pop("attempts", 0),
        "max_attempts": extra.pop("max_attempts", 2),
        "elapsed_sec": extra.pop("elapsed_sec", 12.5),
        "total_elapsed_sec": extra.pop("total_elapsed_sec", 12.5),
        "started_at": extra.pop("started_at", iso(time.time() - 300)),
        "finished_at": extra.pop("finished_at", None),
        "updated_at": extra.pop("updated_at", iso()),
        "notes_updated_at": extra.pop("notes_updated_at", iso(time.time() - 30)),
        "last_activity_at": extra.pop("last_activity_at", iso(time.time() - 10)),
        "tokens_total": extra.pop("tokens_total", 1000),
        "flags": extra.pop("flags", []),
        "subquestions": extra.pop("subquestions", []),
        "target": extra.pop("target", None),
        "metadata": extra.pop("metadata", {}),
        "last_error": extra.pop("last_error", None),
        "last_summary": extra.pop("last_summary", None),
        "last_next_steps": extra.pop("last_next_steps", None),
    }
    base.update(extra)
    write_json(cdir / "status.json", base)
    (cdir / "notes.md").write_text(f"# {base['title']}\n\nline1\nline2\n", encoding="utf-8")
    return cdir


def make_fake_ops(root: Path, *, pending_items=None, invalid_json=False) -> Path:
    log_path = root / "ops_calls.jsonl"
    script = root / "fake_ops.py"
    if invalid_json:
        body = "print('not valid json at all')\n"
    else:
        pending_text = json.dumps(pending_items or [], ensure_ascii=False)
        body = f'''#!/usr/bin/env python3
import json, sys
LOG = {str(log_path)!r}
PENDING_JSON = {pending_text!r}
args = sys.argv[1:]
with open(LOG, "a", encoding="utf-8") as f:
    f.write(json.dumps(args, ensure_ascii=False) + "\\n")
clean = list(args)
if clean and clean[0] == "--config" and len(clean) > 1:
    clean = clean[2:]
if "--config" in clean:
    idx = clean.index("--config")
    del clean[idx:idx+2]
cmd = clean[0] if clean else ""
if cmd == "pending":
    print(PENDING_JSON)
else:
    print(json.dumps({{"ok": True, "cmd": cmd, "args": clean}}, ensure_ascii=False))
'''
    script.write_text(body, encoding="utf-8")
    return script, log_path


class DashboardUnitTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.cfg_path, self.state, self.challenges = make_env(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def load_cfg(self, **kwargs):
        cfg = dashboard.load_config(self.cfg_path)
        paths = cfg.setdefault("paths", {})
        paths.update({k: str(v) for k, v in kwargs.items()})
        return cfg

    def test_tail_lines_reads_only_tail(self):
        p = self.root / "huge.jsonl"
        with p.open("w", encoding="utf-8") as f:
            for i in range(2000):
                f.write(json.dumps({"i": i, "pad": "x" * 60}) + "\n")
        lines = dashboard.tail_lines(p, 3, initial_bytes=512)
        self.assertEqual(len(lines), 3)
        self.assertEqual(json.loads(lines[-1])["i"], 1999)
        self.assertEqual(json.loads(lines[0])["i"], 1997)

        recs = dashboard.tail_json_lines(p, 2)
        self.assertEqual([r["i"] for r in recs], [1998, 1999])

    def test_tail_lines_handles_missing_and_partial(self):
        self.assertEqual(dashboard.tail_lines(self.root / "nope", 5), [])
        p = self.root / "a.txt"
        p.write_text("one\ntwo\nthree", encoding="utf-8")
        self.assertEqual(dashboard.tail_lines(p, 2, initial_bytes=2), ["two", "three"])

    def test_build_config_overrides(self):
        other_state = self.root / "other_state"
        other_ch = self.root / "other_challenges"
        args = argparse.Namespace(
            config=str(self.cfg_path), state_dir=str(other_state), challenges_dir=str(other_ch)
        )
        cfg = dashboard.build_config(args)
        paths = cfg["paths"]
        self.assertEqual(Path(paths["state_dir"]), other_state.resolve())
        self.assertEqual(Path(paths["logs_dir"]), (other_state / "logs").resolve())
        self.assertEqual(Path(paths["flags_ledger"]), (other_state / "flags.jsonl").resolve())
        self.assertEqual(Path(paths["challenges_dir"]), other_ch.resolve())

    def test_derived_pending_and_overview(self):
        now = time.time()
        add_challenge(
            self.challenges,
            "web/wait",
            status="waiting_target",
            interaction="remote",
            hypothesis="SQLi in login",
            target_request={"hypothesis": "SQLi in login", "status": "pending"},
            wave=2,
        )
        add_challenge(
            self.challenges,
            "crypto/multi",
            status="partial",
            flags=[
                {"id": "1", "name": "Sub1", "flag": "flag{one}", "verified": True, "verified_at": iso(now - 50), "source": "worker", "confidence": "high"},
                {"id": "2", "name": "Sub2", "flag": "flag{two}", "verified": True, "verified_at": iso(now - 40), "source": "worker"},
                {"id": "3", "name": "Sub3", "flag": "flag{cand}", "verified": False, "reason": "candidate", "confidence": "low"},
            ],
            subquestions=[{"id": str(i), "name": f"Sub{i}"} for i in (1, 2, 3)],
            tokens_total=1234,
        )
        add_challenge(
            self.challenges,
            "rev/bad",
            status="stuck",
            attempts=2,
            max_attempts=2,
            last_error="cannot decode table",
            last_summary="stuck after two tries",
        )
        add_challenge(
            self.challenges,
            "pwn/slow",
            status="running",
            interaction="remote",
            started_at=iso(now - 500),
            last_activity_at=iso(now - 400),
            notes_updated_at=iso(now - 400),
            target={"host": "10.0.0.5", "port": 1337, "granted_at": iso(now - 100), "ttl_sec": 300},
            hypothesis="ret2libc",
        )
        add_challenge(self.challenges, "ml/todo", status="todo")
        add_challenge(self.challenges, "forensics/gone", status="abandoned")

        write_jsonl(
            self.state / "flags.jsonl",
            [
                {"ts": iso(now - 50), "challenge_id": "crypto/multi", "sub_id": "1", "flag": "flag{one}", "valid": True, "reason": "ok"},
                {"ts": iso(now - 40), "challenge_id": "crypto/multi", "sub_id": "2", "flag": "flag{two}", "valid": True, "reason": "ok"},
                {"ts": iso(now - 30), "challenge_id": "crypto/multi", "sub_id": "3", "flag": "flag{cand}", "valid": False, "reason": "bad format"},
            ],
        )
        write_jsonl(
            self.state / "submissions.jsonl",
            [{"ts": iso(now - 20), "challenge_id": "crypto/multi", "sub_id": "1", "flag": "flag{one}", "ok": True, "reason": "confirmed"}],
        )
        # active DB lease for pwn/slow
        conn = sqlite3.connect(self.state / "harness.db")
        conn.execute("CREATE TABLE containers (challenge_id TEXT PRIMARY KEY, acquired_at REAL, acquired_at_iso TEXT, expires_at REAL, ttl_sec INTEGER, hypothesis TEXT)")
        conn.execute(
            "INSERT INTO containers VALUES (?,?,?,?,?,?)",
            ("pwn/slow", now - 100, iso(now - 100), now + 200, 300, "ret2libc"),
        )
        conn.commit()
        conn.close()

        app = dashboard.DashboardState(
            self.load_cfg(), config_path=str(self.cfg_path), ops_path=str(self.root / "missing_ops.py")
        )
        snap = app.build_snapshot()
        self.assertTrue(snap["ok"])
        self.assertEqual(snap["overview"]["counts"]["todo"], 1)
        self.assertEqual(snap["overview"]["counts"]["running"], 1)
        self.assertEqual(snap["overview"]["counts"]["waiting_target"], 1)
        self.assertEqual(snap["overview"]["counts"]["stuck"], 1)
        self.assertEqual(snap["overview"]["counts"]["abandoned"], 1)
        self.assertEqual(snap["overview"]["counts"]["partial"], 1)
        self.assertEqual(snap["overview"]["verified_flags"], 2)
        self.assertEqual(snap["overview"]["platform_confirmed"], 1)
        self.assertEqual(snap["overview"]["active_workers"], 1)
        self.assertEqual(snap["overview"]["tokens_total"], 1234 + 1000 * 5)
        self.assertEqual(snap["overview"]["lease_used"], 1)
        self.assertEqual(len(snap["leases"]), 1)
        self.assertEqual(snap["leases"][0]["host"], "10.0.0.5")

        p = snap["pending"]
        self.assertEqual(p["source"], "derived")
        self.assertIn("ops.py 未找到", p["ops_error"])
        kinds = [it["kind"] for it in p["items"]]
        self.assertIn("target", kinds)
        self.assertIn("flag", kinds)
        self.assertIn("decision", kinds)
        # waiting target card carries hypothesis
        target = next(it for it in p["items"] if it["kind"] == "target")
        self.assertEqual(target["challenge_id"], "web/wait")
        self.assertIn("SQLi", target["hypothesis"])
        # platform confirmed flag 1 excluded; verified flag2 + candidate flag3 pending
        flags = [it for it in p["items"] if it["kind"] == "flag"]
        flag_values = {it["flag"] for it in flags}
        self.assertNotIn("flag{one}", flag_values)
        self.assertEqual(flag_values, {"flag{two}", "flag{cand}"})
        # stuck + stalled running decisions
        decisions = {(it["challenge_id"], it["reason_code"]) for it in p["items"] if it["kind"] == "decision"}
        self.assertIn(("rev/bad", "stuck"), decisions)
        self.assertIn(("pwn/slow", "running_stalled"), decisions)

        # challenge summary flag counts
        summary_by_id = {c["id"]: c for c in snap["challenges"]}
        self.assertEqual(summary_by_id["crypto/multi"]["flag_total"], 3)
        self.assertEqual(summary_by_id["crypto/multi"]["flag_verified_count"], 2)
        self.assertEqual(summary_by_id["crypto/multi"]["flag_platform_count"], 1)
        # stats
        self.assertEqual(snap["competition"]["elapsed_source"], "session")
        self.assertIsNone(snap["competition"]["active_wave"])

    def test_ops_pending_normalization_and_stalled_merge(self):
        now = time.time()
        add_challenge(
            self.challenges,
            "web/ops-wait",
            status="waiting_target",
            hypothesis="fallback hyp",
        )
        add_challenge(
            self.challenges,
            "pwn/stalled",
            status="running",
            started_at=iso(now - 500),
            last_activity_at=iso(now - 400),
            notes_updated_at=iso(now - 400),
            tokens_total=0,
        )
        add_challenge(
            self.challenges,
            "crypto/two",
            status="solved",
            flags=[
                {"id": "a", "name": "Alpha", "flag": "flag{alpha}", "verified": True, "source": "worker", "confidence": "high"},
                {"id": "b", "name": "Beta", "flag": "flag{beta}", "verified": True, "source": "worker"},
            ],
            subquestions=[{"id": "a", "name": "Alpha"}, {"id": "b", "name": "Beta"}],
        )
        pending_items = [
            {
                "type": "waiting_target",
                "challenge_id": "web/ops-wait",
                "title": "Ops Wait",
                "hypothesis": "ops hypothesis",
                "interaction": "remote",
            },
            {
                "type": "pending_flag_submission",
                "challenge_id": "crypto/two",
                "sub_id": "a",
                "name": "Alpha",
                "flag": "flag{alpha}",
                "verified": True,
                "source": "worker",
            },
            {
                "type": "stuck",
                "challenge_id": "rev/none",
                "last_error": "some error",
                "last_summary": "summary",
                "last_next_steps": "next",
            },
        ]
        ops_script, log_path = make_fake_ops(self.root, pending_items=pending_items)
        app = dashboard.DashboardState(
            self.load_cfg(), config_path=str(self.cfg_path), ops_path=str(ops_script)
        )
        snap = app.build_snapshot()
        p = snap["pending"]
        self.assertEqual(p["source"], "ops")
        self.assertIsNone(p["ops_error"])
        # ops flag item enriched with confidence from status flags
        flag_item = next(it for it in p["items"] if it["kind"] == "flag")
        self.assertEqual(flag_item["confidence"], "high")
        self.assertEqual(flag_item["sub_name"], "Alpha")
        # stalled running merged from local derivation
        stalled = [it for it in p["items"] if it["kind"] == "decision" and it["reason_code"] == "running_stalled"]
        self.assertEqual([it["challenge_id"] for it in stalled], ["pwn/stalled"])
        self.assertTrue(log_path.read_text(encoding="utf-8").strip())

    def test_ops_pending_invalid_json_falls_back(self):
        ops_script, _ = make_fake_ops(self.root, invalid_json=True)
        app = dashboard.DashboardState(
            self.load_cfg(), config_path=str(self.cfg_path), ops_path=str(ops_script)
        )
        p = app.build_snapshot()["pending"]
        self.assertEqual(p["source"], "derived")
        self.assertIn("不是有效 JSON", p["ops_error"])

    def test_detail_and_raw_events(self):
        now = time.time()
        cdir = add_challenge(
            self.challenges,
            "crypto/detail",
            status="solved",
            interaction="static",
            flags=[
                {"id": "1", "name": "First", "flag": "flag{first}", "verified": True, "verified_at": iso(now - 100), "source": "worker", "confidence": "high"},
                {"id": "2", "name": "Second", "flag": "flag{second}", "verified": False, "reason": "待确认", "source": "worker"},
            ],
            subquestions=[{"id": "1", "name": "First"}, {"id": "2", "name": "Second"}],
            last_summary="all done summary",
            last_next_steps="next step text",
            tokens_total=5000,
            last_result_file=None,
        )
        (cdir / "notes.md").write_text("# Detail Notes\n\nstep A\nstep B\n", encoding="utf-8")
        write_jsonl(
            cdir / "activity.jsonl",
            [{"ts": iso(now - 100 + i), "kind": "tool", "tool": "bash", "summary": f"step {i}", "tokens": i} for i in range(25)],
        )
        write_jsonl(
            self.state / "flags.jsonl",
            [{"ts": iso(now - 100), "challenge_id": "crypto/detail", "sub_id": "1", "flag": "flag{first}", "valid": True, "reason": "ok"}],
        )
        write_jsonl(
            self.state / "submissions.jsonl",
            [{"ts": iso(now - 90), "challenge_id": "crypto/detail", "sub_id": "1", "flag": "flag{first}", "ok": True, "reason": "confirmed"}],
        )
        write_json(
            self.state / "results" / "crypto__detail.json",
            {
                "challenge_id": "crypto/detail",
                "ts": iso(now - 80),
                "duration_sec": 77.5,
                "timed_out": False,
                "returncode": 0,
                "usage": {"input": 10, "output": 20, "cacheRead": 30, "reasoning": 5, "totalTokens": 65},
                "tool_counts": {"bash": 3},
                "final_text": "done",
                "stop_reason": "stop",
            },
        )
        log_path = self.state / "logs" / "crypto__detail.events.jsonl"
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with log_path.open("w", encoding="utf-8") as f:
            f.write('{"type":"session"}\n')
            f.write('{"type":"message","data":"' + "x" * 6000 + '"}\n')
            f.write('{"type":"agent_settled","aborted":false}\n')

        app = dashboard.DashboardState(
            self.load_cfg(), config_path=str(self.cfg_path), ops_path=str(self.root / "missing_ops.py")
        )
        detail = app.get_challenge_detail("crypto/detail")
        self.assertIsNotNone(detail)
        self.assertEqual(detail["challenge"]["id"], "crypto/detail")
        self.assertEqual(len(detail["activity"]), 20)
        # newest first
        self.assertEqual(detail["activity"][0]["summary"], "step 24")
        self.assertEqual(len(detail["flags"]), 2)
        self.assertTrue(detail["flags"][0]["platform_confirmed"])
        self.assertEqual(len(detail["subquestions"]), 2)
        self.assertIn("Detail Notes", detail["notes"]["text"])
        self.assertEqual(detail["result"]["duration_sec"], 77.5)
        self.assertEqual(detail["result"]["usage"]["totalTokens"], 65)
        self.assertEqual(detail["last_next_steps"], "next step text")
        self.assertTrue(detail["raw_events"]["exists"])

        raw = app.get_raw_events("crypto/detail", lines=5)
        self.assertTrue(raw["exists"])
        self.assertEqual(len(raw["lines"]), 3)
        self.assertTrue(raw["any_line_truncated"])
        self.assertIn("单行截断", raw["lines"][1])
        # missing challenge detail
        self.assertIsNone(app.get_challenge_detail("nope/none"))

    def test_actions_build_argv_and_missing_ops(self):
        add_challenge(self.challenges, "web/a", status="waiting_target")
        ops_script, log_path = make_fake_ops(self.root)
        app = dashboard.DashboardState(
            self.load_cfg(), config_path=str(self.cfg_path), ops_path=str(ops_script)
        )
        cases = [
            ("target-grant", {"challenge": "web/a", "host": "10.0.0.1", "port": 8080},
             ["target-grant", "--challenge", "web/a", "--host", "10.0.0.1", "--port", "8080"]),
            ("target-release", {"challenge": "web/a"},
             ["target-release", "--challenge", "web/a"]),
            ("flag-result", {"challenge": "web/a", "sub": "2", "flag": "flag{x}", "ok": True},
             ["flag-result", "--challenge", "web/a", "--sub", "2", "--flag", "flag{x}", "--ok"]),
            ("flag-result", {"challenge": "web/a", "flag": "flag{x}", "result": "fail"},
             ["flag-result", "--challenge", "web/a", "--sub", "main", "--flag", "flag{x}", "--fail"]),
            ("stop", {"challenge": "web/a"}, ["stop", "--challenge", "web/a"]),
            ("requeue", {"challenge": "web/a", "thinking": "high", "priority": 3},
             ["requeue", "--challenge", "web/a", "--thinking", "high", "--priority", "3"]),
            ("note", {"challenge": "web/a", "text": "hello world"},
             ["note", "--challenge", "web/a", "--text", "hello world"]),
            ("abandon", {"challenge": "web/a"}, ["abandon", "--challenge", "web/a"]),
            ("set", {"challenge": "web/a", "wave": 2, "difficulty": "hard", "priority": 7},
             ["set", "--challenge", "web/a", "--wave", "2", "--difficulty", "hard", "--priority", "7"]),
        ]
        for action, body, expected in cases:
            status, payload = app.execute_action(action, body)
            self.assertEqual(status, 200, f"{action} failed: {payload}")
            self.assertTrue(payload["ok"])

        logged = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
        # custom config is passed via top-level --config before action args
        for (action, _body, expected), argv in zip(cases, logged):
            self.assertEqual(argv[:2], ["--config", str(self.cfg_path)])
            self.assertEqual(argv[2:], expected)

        # validation errors
        st, payload = app.execute_action("target-grant", {"challenge": "web/a", "host": " ", "port": 1})
        self.assertEqual(st, 400)
        self.assertFalse(payload["ok"])
        st, _ = app.execute_action("set", {"challenge": "web/a"})
        self.assertEqual(st, 400)
        st, _ = app.execute_action("flag-result", {"challenge": "web/a", "flag": "f"})
        self.assertEqual(st, 400)
        st, _ = app.execute_action("bogus", {"challenge": "web/a"})
        self.assertEqual(st, 404)
        st, _ = app.execute_action("note", {"challenge": "../evil", "text": "x"})
        self.assertEqual(st, 400)

        # missing ops.py gives clear 503
        app2 = dashboard.DashboardState(
            self.load_cfg(), config_path=str(self.cfg_path), ops_path=str(self.root / "nope.py")
        )
        st, payload = app2.execute_action("note", {"challenge": "web/a", "text": "hi"})
        self.assertEqual(st, 503)
        self.assertFalse(payload["ok"])
        self.assertIn("ops.py 未找到", payload["error"])

    def test_status_changes_and_signature(self):
        add_challenge(self.challenges, "web/live", status="todo")
        app = dashboard.DashboardState(
            self.load_cfg(), config_path=str(self.cfg_path), ops_path=str(self.root / "missing_ops.py")
        )
        snap1, sig1 = app.snapshot_with_signature()
        snap2, sig2 = app.snapshot_with_signature()
        self.assertEqual(sig1, sig2)
        self.assertEqual(snap1["events"], [])
        # change status externally
        st_path = self.challenges / "web" / "live" / "status.json"
        st = json.loads(st_path.read_text(encoding="utf-8"))
        st["status"] = "running"
        st["updated_at"] = iso(time.time() + 1)
        write_json(st_path, st)
        os.utime(st_path, (time.time(), time.time() + 1))
        snap3, sig3 = app.snapshot_with_signature()
        self.assertNotEqual(sig2, sig3)
        status_events = [e for e in snap3["events"] if e["event"] == "status_changed"]
        self.assertEqual(len(status_events), 1)
        self.assertEqual(status_events[0]["status"], "running")
        self.assertEqual(status_events[0]["source"], "status")

    def test_events_merge_and_dedup(self):
        now = time.time()
        add_challenge(self.challenges, "web/ev", status="solved", title="Event Challenge")
        write_jsonl(
            self.state / "events.jsonl",
            [
                {"ts": iso(now - 100), "event": "worker_started", "challenge_id": "web/ev", "pid": 42, "profile": "full"},
                {"ts": iso(now - 50), "event": "flag_verified", "challenge_id": "web/ev", "flag": "flag{ev}"},
            ],
        )
        write_jsonl(
            self.state / "flags.jsonl",
            [{"ts": iso(now - 50), "challenge_id": "web/ev", "flag": "flag{ev}", "valid": True, "reason": "ok"}],
        )
        write_jsonl(
            self.state / "submissions.jsonl",
            [{"ts": iso(now - 40), "challenge_id": "web/ev", "sub_id": "main", "flag": "flag{ev}", "ok": True}],
        )
        app = dashboard.DashboardState(
            self.load_cfg(), config_path=str(self.cfg_path), ops_path=str(self.root / "missing_ops.py")
        )
        events = app.build_snapshot()["events"]
        types = [e["event"] for e in events]
        self.assertIn("worker_started", types)
        self.assertIn("flag_verified", types)
        self.assertIn("submission", types)
        # ledger duplicate of flag_verified within 5s is suppressed
        self.assertNotIn("flag_ledger", types)
        # newest first
        epochs = [e["ts_epoch"] for e in events]
        self.assertEqual(epochs, sorted(epochs, reverse=True))
        sub_ev = next(e for e in events if e["event"] == "submission")
        self.assertIs(sub_ev["ok"], True)
        self.assertEqual(sub_ev["challenge_id"], "web/ev")


class DashboardHTTPTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        cfg_path, self.state, self.challenges = make_env(self.root, start_time=iso(time.time() - 3600))
        add_challenge(
            self.challenges,
            "web/http",
            status="waiting_target",
            hypothesis="http test hypothesis",
            flags=[{"id": "1", "name": "Sub1", "flag": "flag{http}", "verified": True, "source": "worker"}],
            subquestions=[{"id": "1", "name": "Sub1"}],
        )
        write_jsonl(self.state / "flags.jsonl", [{"ts": iso(), "challenge_id": "web/http", "sub_id": "1", "flag": "flag{http}", "valid": True}])
        ops_script, self.ops_log = make_fake_ops(self.root, pending_items=[
            {"type": "waiting_target", "challenge_id": "web/http", "title": "HTTP Test", "hypothesis": "http test hypothesis"}
        ])
        self.cfg = dashboard.load_config(cfg_path)
        self.app = dashboard.DashboardState(
            self.cfg, config_path=str(cfg_path), ops_path=str(ops_script)
        )
        self.server = dashboard.DashboardHTTPServer(("127.0.0.1", 0), dashboard.DashboardHandler, self.app)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.port}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.tmp.cleanup()

    def get(self, path):
        try:
            with urllib.request.urlopen(self.base + path, timeout=5) as r:
                return r.status, r.headers.get("Content-Type", ""), r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.headers.get("Content-Type", ""), e.read()

    def post(self, path, payload):
        req = urllib.request.Request(
            self.base + path,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode("utf-8"))

    def test_static_and_apis(self):
        status, ctype, body = self.get("/")
        self.assertEqual(status, 200)
        self.assertIn("text/html", ctype)
        self.assertIn("CTF Harness", body.decode("utf-8"))

        status, ctype, body = self.get("/static/app.css")
        self.assertEqual(status, 200)
        self.assertIn("text/css", ctype)
        self.assertGreater(len(body), 1000)

        status, ctype, body = self.get("/static/app.js")
        self.assertEqual(status, 200)
        self.assertIn("javascript", ctype)
        self.assertIn("EventSource", body.decode("utf-8"))

        status, _, body = self.get("/api/health")
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(body)["ok"])

        status, _, body = self.get("/api/snapshot")
        snap = json.loads(body)
        self.assertEqual(status, 200)
        self.assertEqual(snap["pending"]["source"], "ops")
        self.assertEqual(snap["overview"]["counts"]["waiting_target"], 1)
        self.assertIn("web/http", [c["id"] for c in snap["challenges"]])

        status, _, body = self.get("/api/challenge/web/http")
        detail = json.loads(body)
        self.assertEqual(status, 200)
        self.assertEqual(detail["challenge"]["id"], "web/http")
        self.assertEqual(detail["flags"][0]["flag"], "flag{http}")
        self.assertTrue(detail["notes"]["exists"])

        status, _, body = self.get("/api/challenge/web/http/raw-events?lines=5")
        raw = json.loads(body)
        self.assertEqual(status, 200)
        self.assertFalse(raw["exists"])
        self.assertEqual(raw["lines"], [])

        status, _, body = self.get("/api/challenge/nope/none")
        self.assertEqual(status, 404)
        self.assertFalse(json.loads(body)["ok"])

        status, _, body = self.get("/api/ops/../../etc/passwd")
        self.assertEqual(status, 404)

    def test_ops_post_and_sse(self):
        status, payload = self.post("/api/ops/note", {"challenge": "web/http", "text": "via http"})
        self.assertEqual(status, 200)
        self.assertTrue(payload["ok"])
        logged = [json.loads(l) for l in self.ops_log.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(logged[-1][-5:], ["note", "--challenge", "web/http", "--text", "via http"])

        status, payload = self.post("/api/ops/flag-result", {"challenge": "web/http", "sub": "1", "flag": "flag{http}", "ok": True})
        self.assertEqual(status, 200)
        logged = [json.loads(l) for l in self.ops_log.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(logged[-1][-8:], ["flag-result", "--challenge", "web/http", "--sub", "1", "--flag", "flag{http}", "--ok"])

        status, payload = self.post("/api/ops/target-grant", {"challenge": "web/http", "host": "1.2.3.4", "port": 0})
        self.assertEqual(status, 400)
        self.assertFalse(payload["ok"])

        # SSE: read first snapshot event
        req = urllib.request.Request(self.base + "/api/stream")
        with urllib.request.urlopen(req, timeout=8) as resp:
            self.assertEqual(resp.status, 200)
            self.assertIn("text/event-stream", resp.headers.get("Content-Type", ""))
            collected = b""
            deadline = time.time() + 6
            while time.time() < deadline and b"event: snapshot" not in collected:
                collected += resp.read(2048)
            self.assertIn(b"event: snapshot", collected)
            self.assertIn(b'"ok": true', collected)

    def test_head_and_path_traversal(self):
        req = urllib.request.Request(self.base + "/", method="HEAD")
        with urllib.request.urlopen(req, timeout=5) as resp:
            self.assertEqual(resp.status, 200)
        status, _, body = self.get("/static/%2e%2e/dashboard.py")
        self.assertEqual(status, 404)
        self.assertIn(b"not found", body)


if __name__ == "__main__":
    unittest.main()
