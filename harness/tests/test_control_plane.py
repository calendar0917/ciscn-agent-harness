"""Offline tests for the control plane: monitor, ctl, doctor, dynamic policy,
placeholder interfaces (steer/parallel/consult), and the orchestrator skill.

No real pi calls, no real docker mutations; temp config/state/challenges only.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import stat
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from unittest import mock

HARNESS_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = HARNESS_DIR.parent
sys.path.insert(0, str(HARNESS_DIR))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_harness  # noqa: E402
import common  # noqa: E402
import coordinator  # noqa: E402
import ctl  # noqa: E402
import doctor  # noqa: E402
import monitor  # noqa: E402
import worker  # noqa: E402
from common import (  # noqa: E402
    append_jsonl,
    atomic_write_json,
    challenge_dir,
    load_config,
    now_iso,
    read_jsonl,
    read_status_path,
    update_status,
)
from coordinator import Coordinator  # noqa: E402


def _old_iso(sec: float) -> str:
    return datetime.fromtimestamp(time.time() - sec, timezone.utc).astimezone().isoformat(
        timespec="seconds"
    )


class ControlPlaneBase(test_harness.HarnessTestBase):
    def run_ctl_json(self, *args: str) -> tuple[int, dict[str, Any] | list[Any] | None, str]:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = ctl.main(["--config", str(self.config_path), *args])
        raw = buf.getvalue().strip()
        try:
            payload = json.loads(raw) if raw else None
        except Exception:
            payload = None
        return code, payload, raw

    def run_monitor_json(self, *args: str) -> tuple[int, dict[str, Any] | None, str]:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = monitor.main(["--config", str(self.config_path), *args])
        raw = buf.getvalue().strip()
        try:
            payload = json.loads(raw) if raw else None
        except Exception:
            payload = None
        return code, payload, raw

    def audit_records(self) -> list[dict[str, Any]]:
        path = common.control_dir(self.cfg) / "actions.jsonl"
        return read_jsonl(path)


class MonitorTests(ControlPlaneBase):
    def _write_meminfo(self, available_mb: float) -> Path:
        p = self.root / "meminfo"
        p.write_text(
            "MemTotal:       28530940 kB\n"
            f"MemFree:        {int(available_mb * 1024)} kB\n"
            f"MemAvailable:   {int(available_mb * 1024)} kB\n",
            encoding="utf-8",
        )
        return p

    def _prepare_alert_world(self) -> dict[str, str]:
        meminfo = self._write_meminfo(512)
        self.write_config(
            scheduling_overrides={
                "min_free_mem_mb": 2048,
                "mem_check_interval_sec": 0.0,
                "meminfo_path": str(meminfo),
            },
            orchestrator_overrides={
                "long_running_sec": 60,
                "quiet_sec": 30,
                "inflight_tool_max_sec": 10,
            },
        )
        self.cfg = load_config(self.config_path)
        ids: dict[str, str] = {}

        # needs_review low-confidence flag
        cid, cdir, _ = self.make_challenge(name="nr1", interaction="static")
        ids["needs_review"] = cid

        def mut_nr(s: dict[str, Any]) -> None:
            s["status"] = "needs_review"
            s["last_error"] = "flag candidate needs manual review (low flag confidence)"
            s["flags"] = [
                {
                    "id": "main",
                    "name": "main",
                    "flag": "flag{nr_candidate}",
                    "verified": True,
                    "flag_confidence": "low",
                    "confidence": "low",
                    "needs_review": True,
                    "review_reason": "low flag confidence",
                    "evidence": "exp/solve.py output",
                }
            ]

        update_status(self.cfg, cid, mut_nr)

        # stuck / retry exhausted
        cid, cdir, _ = self.make_challenge(name="stuck1", interaction="static")
        ids["stuck"] = cid

        def mut_stuck(s: dict[str, Any]) -> None:
            s["status"] = "stuck"
            s["attempts"] = 2
            s["max_attempts"] = 2
            s["auto_retry_exhausted"] = True
            s["auto_retry_scheduled"] = False
            s["last_failure_type"] = "worker_reported_stuck"
            s["last_error"] = "dead end in parser"

        update_status(self.cfg, cid, mut_stuck)

        # waiting target remote
        cid, cdir, _ = self.make_challenge(name="wait1", interaction="remote")
        ids["waiting_target"] = cid

        def mut_wait(s: dict[str, Any]) -> None:
            s["status"] = "waiting_target"
            s["target"] = None
            s["target_request"] = {
                "challenge_id": cid,
                "hypothesis": "ret2libc via stack overflow",
                "requested_at": now_iso(),
                "status": "pending",
            }

        update_status(self.cfg, cid, mut_wait)

        # running long/quiet worker
        cid, cdir, _ = self.make_challenge(name="run1", interaction="static")
        ids["running"] = cid
        old = _old_iso(3600)
        append_jsonl(
            cdir / "activity.jsonl",
            {"ts": old, "kind": "tool", "summary": "bash started: python3 solve.py", "tool": "bash"},
        )
        (cdir / "notes.md").write_text("# notes\n- old note line\n", encoding="utf-8")
        os.utime(cdir / "notes.md", (time.time() - 3600, time.time() - 3600))

        def mut_run(s: dict[str, Any]) -> None:
            s["status"] = "running"
            s["attempts"] = 1
            s["max_attempts"] = 4
            s["started_at"] = old
            s["last_activity_at"] = old
            s["notes_updated_at"] = old
            s["tokens_total"] = 12345
            s["last_activity_at"] = old

        update_status(self.cfg, cid, mut_run)

        # partial multi-subquestion
        cid, cdir, _ = self.make_challenge(
            name="part1",
            interaction="static",
            subquestions=[{"id": "1", "name": "Part 1"}, {"id": "2", "name": "Part 2"}],
        )
        ids["partial"] = cid

        def mut_part(s: dict[str, Any]) -> None:
            s["status"] = "partial"
            s["attempts"] = 1
            s["max_attempts"] = 2
            s["auto_retry_scheduled"] = False
            s["flags"] = [
                {"id": "1", "name": "Part 1", "flag": "flag{part_one}", "verified": True}
            ]

        update_status(self.cfg, cid, mut_part)

        # todo
        cid, cdir, _ = self.make_challenge(name="todo1", interaction="static")
        ids["todo"] = cid

        # sandbox infra failure (auto retry scheduled to keep stuck alert separate)
        cid, cdir, _ = self.make_challenge(name="infra1", interaction="static")
        ids["infra"] = cid

        def mut_infra(s: dict[str, Any]) -> None:
            s["status"] = "stuck"
            s["attempts"] = 1
            s["max_attempts"] = 4
            s["auto_retry_scheduled"] = True
            s["next_retry_at"] = now_iso()
            s["last_failure_type"] = "sandbox_infra"
            s["infra_failures"] = 1
            s["last_error"] = "docker start failed"

        update_status(self.cfg, cid, mut_infra)

        # consult pending
        cid, cdir, _ = self.make_challenge(name="cons1", interaction="static")
        ids["consult"] = cid

        def mut_cons(s: dict[str, Any]) -> None:
            s["status"] = "stuck"
            s["attempts"] = 2
            s["max_attempts"] = 2
            s["auto_retry_exhausted"] = True
            s["consult_auto_attempted"] = True
            s["consult_request"] = {
                "ts": now_iso(),
                "request_file": str(self.state / "consult" / "requests" / "x.json"),
                "prompt_file": str(self.state / "consult" / "requests" / "x.prompt.txt"),
                "status": "pending",
            }

        update_status(self.cfg, cid, mut_cons)

        # Append new source records for event digest.
        common.log_event(self.cfg, "challenge_created", challenge_id="crypto/new1", source="manual")
        common.log_event(self.cfg, "worker_started", challenge_id=ids["stuck"])
        common.log_event(
            self.cfg,
            "flag_verified",
            challenge_id=ids["partial"],
            sub_id="1",
            flag="flag{part_one}",
            confidence="high",
        )
        common.log_event(self.cfg, "host_memory_low", available_mb=512, threshold_mb=2048)
        append_jsonl(
            self.cfg["paths"]["flags_ledger"] and Path(self.cfg["paths"]["flags_ledger"]),
            {
                "ts": now_iso(),
                "challenge_id": ids["partial"],
                "sub_id": "1",
                "flag": "flag{part_one}",
                "valid": True,
                "reason": "ok",
                "confidence": "high",
            },
        )
        append_jsonl(
            self.state / "flags.jsonl",
            {
                "ts": now_iso(),
                "challenge_id": ids["stuck"],
                "sub_id": "main",
                "flag": "bad_flag",
                "valid": False,
                "reason": "flag does not match configured format",
            },
        )
        append_jsonl(
            self.state / "submissions.jsonl",
            {
                "ts": now_iso(),
                "challenge_id": ids["partial"],
                "sub_id": "1",
                "flag": "flag{part_one}",
                "ok": True,
                "result": "confirmed",
            },
        )
        append_jsonl(
            self.state / "control" / "actions.jsonl",
            {
                "ts": now_iso(),
                "command": "note",
                "args": {"challenge": ids["partial"], "text": "hi"},
                "result": {"ok": True, "action": "note"},
            },
        )
        return ids

    def test_documented_json_flag_before_and_after_subcommand(self) -> None:
        # README/SKILL document `monitor.py --json watch ...` and `ctl.py --json doctor/status`.
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = monitor.main(["--json", "watch", "--once", "--config", str(self.config_path)])
        self.assertEqual(code, 0)
        digest = json.loads(buf.getvalue())
        self.assertIn("board", digest)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = ctl.main(["--config", str(self.config_path), "--json", "status"])
        self.assertEqual(code, 0)
        payload = json.loads(buf.getvalue())
        self.assertTrue(payload.get("ok"))
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = ctl.main(["--json", "policy", "get", "--config", str(self.config_path)])
        self.assertEqual(code, 0)
        payload = json.loads(buf.getvalue())
        self.assertTrue(payload.get("ok"))

    def test_monitor_digest_alerts_and_cursor(self) -> None:
        ids = self._prepare_alert_world()
        code, digest, raw = self.run_monitor_json("watch", "--json", "--once")
        self.assertEqual(code, 0)
        assert digest is not None
        self.assertFalse(digest["empty"])
        self.assertTrue(digest["initial"])
        self.assertTrue(monitor.cursor_path(self.cfg).exists())

        board = digest["board"]
        self.assertIn("needs_review", board["counts"])
        self.assertIn("stuck", board["counts"])
        self.assertIn("waiting_target", board["counts"])
        self.assertIn("running", board["counts"])
        self.assertIn("partial", board["counts"])
        self.assertIn("todo", board["counts"])
        self.assertEqual(board["active_wave"], None)
        self.assertEqual(board["target_slots"]["limit"], 2)
        self.assertEqual(board["resources"]["host_mem_available_mb"], 512.0)
        self.assertTrue(board["resources"]["host_mem_low"])
        self.assertIn("policy", board)

        ne = digest["new_events"]
        self.assertGreaterEqual(ne["noise_filtered"], 1)
        self.assertGreater(ne["count"], 0)
        cats = ne["categories"]
        self.assertIn("resource", cats)
        self.assertIn("flag", cats)
        self.assertEqual(ne["flags"]["valid"], 1)
        self.assertEqual(ne["flags"]["invalid"], 1)
        self.assertEqual(ne["submissions"]["ok"], 1)
        self.assertEqual(ne["actions"]["count"], 1)

        alerts = digest["alerts"]
        nr_ids = [i["challenge_id"] for i in alerts["needs_review"]]
        self.assertIn(ids["needs_review"], nr_ids)
        self.assertIn(ids["stuck"], [i["challenge_id"] for i in alerts["stuck"]])
        self.assertIn(ids["waiting_target"], [i["challenge_id"] for i in alerts["waiting_target"]])
        slow = [i for i in alerts["slow_workers"] if i["challenge_id"] == ids["running"]]
        self.assertEqual(len(slow), 1)
        self.assertTrue(any("elapsed" in r for r in slow[0]["reasons"]))
        self.assertTrue(any("quiet" in r for r in slow[0]["reasons"]))
        self.assertEqual(slow[0]["attempt"], 1)
        self.assertEqual(slow[0]["tokens_total"], 12345)
        self.assertIn("bash started", slow[0]["last_activity_summary"])
        self.assertIn("old note line", slow[0]["notes_excerpt"])
        self.assertTrue(any(i["type"] == "host_memory_low" for i in alerts["resource"]))
        self.assertIn(ids["infra"], [i["challenge_id"] for i in alerts["sandbox_infra"]])
        self.assertIn(ids["stuck"], [i["challenge_id"] for i in alerts["retry_exhausted"]])
        self.assertIn(ids["consult"], [i["challenge_id"] for i in alerts["consult_pending"]])
        partial = [i for i in alerts["partial"] if i["challenge_id"] == ids["partial"]][0]
        self.assertEqual([m["id"] for m in partial["missing_subquestions"]], ["2"])
        self.assertIn(ids["todo"], [i["challenge_id"] for i in alerts["todo"]])
        self.assertIn("crypto/new1", [i["challenge_id"] for i in alerts["new_challenges"]])

        ch_map = {c["id"]: c for c in digest["challenges"]}
        self.assertIn(ids["running"], ch_map)
        for key in (
            "status",
            "attempts",
            "elapsed_sec",
            "last_activity_at",
            "last_error",
            "flags_progress",
            "interaction",
            "next_retry_at",
            "tokens_total",
        ):
            self.assertIn(key, ch_map[ids["partial"]])
        self.assertEqual(ch_map[ids["waiting_target"]]["interaction"], "remote")
        self.assertIn(ids["running"], [c for c in ch_map if ch_map[c]["elapsed_sec"] >= 60])

        # Text summary is concise Chinese and shows alerts.
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            monitor.main(["--config", str(self.config_path), "watch", "--once"])
        text = buf.getvalue()
        self.assertIn("需要关注/决策", text)
        self.assertIn("[needs_review]", text)

        # Second --once consumes cursor: no duplicate new events/ledger records.
        code2, digest2, _ = self.run_monitor_json("watch", "--json", "--once")
        self.assertEqual(code2, 0)
        assert digest2 is not None
        self.assertFalse(digest2["initial"])
        self.assertEqual(digest2["new_events"]["count"], 0)
        self.assertEqual(digest2["new_events"]["flags"]["count"], 0)
        self.assertEqual(digest2["new_events"]["submissions"]["count"], 0)
        self.assertEqual(digest2["new_events"]["actions"]["count"], 0)
        # Current alerts are still reported in non-empty --once digest.
        self.assertGreater(digest2["alerts_count"], 0)
        cursor = json.loads(monitor.cursor_path(self.cfg).read_text(encoding="utf-8"))
        self.assertTrue(cursor["initialized"])
        self.assertGreater(cursor["files"]["events"]["offset"], 0)

    def test_watch_blocks_times_out_empties_and_wakes_on_new_event(self) -> None:
        cid, _cdir, _ = self.make_challenge(name="watch1", interaction="static")
        code, first, _ = self.run_monitor_json("watch", "--json", "--once")
        self.assertEqual(code, 0)
        self.assertIsNotNone(first)

        t0 = time.monotonic()
        code, empty, _ = self.run_monitor_json("watch", "--json", "--timeout", "0.25")
        elapsed = time.monotonic() - t0
        self.assertEqual(code, 0)
        assert empty is not None
        self.assertTrue(empty["empty"])
        self.assertTrue(empty["timed_out"])
        self.assertEqual(empty["alerts_count"], 0)
        self.assertGreaterEqual(elapsed, 0.18)
        self.assertLess(elapsed, 3.0)

        # New event during wait wakes immediately with non-empty digest.
        def append_later() -> None:
            time.sleep(0.15)
            common.log_event(self.cfg, "host_memory_recovered", available_mb=4096, threshold_mb=2048)

        th = threading.Thread(target=append_later, daemon=True)
        th.start()
        t0 = time.monotonic()
        code, woke, _ = self.run_monitor_json("watch", "--json", "--timeout", "3")
        elapsed = time.monotonic() - t0
        th.join(timeout=2)
        self.assertEqual(code, 0)
        assert woke is not None
        self.assertFalse(woke["empty"])
        self.assertLess(elapsed, 2.0)
        self.assertGreaterEqual(woke["new_events"]["count"], 1)
        rec_events = woke["new_events"]["categories"].get("resource") or []
        self.assertTrue(any(e.get("event") == "host_memory_recovered" for e in rec_events))


class PolicyAndCoordinatorTests(ControlPlaneBase):
    def test_policy_get_set_validation_and_audit(self) -> None:
        code, getp, _ = self.run_ctl_json("policy", "get")
        self.assertEqual(code, 0)
        assert isinstance(getp, dict)
        self.assertTrue(getp["ok"])
        self.assertEqual(getp["effective"]["max_workers"], 4)
        self.assertEqual(getp["effective"]["default_thinking"], "high")
        self.assertEqual(getp["effective"]["max_parallel_attempts"], 1)
        self.assertFalse(getp["effective"]["pause_all"])

        code, setp, _ = self.run_ctl_json(
            "policy",
            "set",
            "--max-workers",
            "2",
            "--max-parallel-attempts",
            "3",
            "--default-thinking",
            "max",
            "--min-free-mem-mb",
            "1500",
            "--pause-all",
        )
        self.assertEqual(code, 0)
        assert isinstance(setp, dict)
        self.assertTrue(setp["ok"])
        self.assertEqual(setp["effective"]["max_workers"], 2)
        self.assertEqual(setp["effective"]["max_parallel_attempts"], 3)
        self.assertEqual(setp["effective"]["default_thinking"], "max")
        self.assertEqual(setp["effective"]["min_free_mem_mb"], 1500)
        self.assertTrue(setp["effective"]["pause_all"])
        pol_file = common.policy_path(self.cfg)
        self.assertTrue(pol_file.exists())
        saved = json.loads(pol_file.read_text(encoding="utf-8"))
        self.assertEqual(saved["max_workers"], 2)
        self.assertEqual(saved["default_thinking"], "max")
        audits = self.audit_records()
        self.assertTrue(any(a["command"] == "policy-set" and a["result"].get("ok") for a in audits))

        # key=value form + unset + resume
        code, setp2, _ = self.run_ctl_json(
            "policy", "set", "max_workers=1", "pause_all=false", "--unset", "min_free_mem_mb"
        )
        self.assertEqual(code, 0)
        assert isinstance(setp2, dict)
        self.assertEqual(setp2["effective"]["max_workers"], 1)
        self.assertFalse(setp2["effective"]["pause_all"])
        self.assertEqual(setp2["overrides"].get("min_free_mem_mb"), None)
        self.assertEqual(setp2["overrides"]["default_thinking"], "max")

        # Unknown key / invalid value error.
        code, bad, _ = self.run_ctl_json("policy", "set", "bogus_key=1")
        self.assertNotEqual(code, 0)
        assert isinstance(bad, dict)
        self.assertFalse(bad["ok"])
        self.assertIn("unknown policy key", bad["error"])
        code, bad2, _ = self.run_ctl_json("policy", "set", "--default-thinking", "ultra")
        self.assertNotEqual(code, 0)
        assert isinstance(bad2, dict)
        self.assertFalse(bad2["ok"])

        # Invalid policy file is also rejected by policy get.
        pol_file.write_text(json.dumps({"unknown": 1}), encoding="utf-8")
        code, bad3, _ = self.run_ctl_json("policy", "get")
        self.assertNotEqual(code, 0)
        assert isinstance(bad3, dict)
        self.assertFalse(bad3["ok"])
        self.assertIn("unknown policy key", bad3["error"])

    def test_coordinator_reads_policy_max_workers_pause_and_thinking(self) -> None:
        cid1, cdir1, _ = self.make_challenge(name="p1", interaction="static")
        cid2, cdir2, _ = self.make_challenge(name="p2", interaction="static")
        cid3, cdir3, _ = self.make_challenge(name="p3", interaction="static")
        for cdir in (cdir1, cdir2, cdir3):
            self.write_fake_control(cdir, mode="sleep")

        code, res, _ = self.run_ctl_json(
            "policy", "set", "--max-workers", "1", "--default-thinking", "max"
        )
        self.assertEqual(code, 0)
        coord = Coordinator(load_config(self.config_path))
        try:
            spawned = coord.schedule()
            self.assertEqual(spawned, 1)
            self.assertEqual(len(coord.children), 1)
            spawned_cid = next(iter(coord.children))
            st = read_status_path(challenge_dir(self.cfg, spawned_cid) / "status.json")
            assert st is not None
            self.assertEqual(st["status"], "running")
            self.assertEqual(st["last_attempt_thinking"], "max")
            # Worker also picks up policy default thinking when launched.
            wcfg = load_config(self.config_path)
            common.apply_policy_to_config(wcfg, strict=True)
            self.assertEqual(worker.select_thinking(wcfg, {"attempts": 1}), "max")

            # raise max_workers to 2 but pause_all: no new spawns, existing worker untouched.
            code, _res, _ = self.run_ctl_json(
                "policy", "set", "--max-workers", "2", "--pause-all"
            )
            self.assertEqual(code, 0)
            self.assertEqual(coord.schedule(), 0)
            self.assertEqual(len(coord.children), 1)
            self.assertIn(spawned_cid, coord.children)
            evs = self.read_events()
            self.assertTrue(any(e.get("event") == "policy_pause_active" for e in evs))

            # resume: scheduling continues (second challenge spawns up to policy max).
            code, _res, _ = self.run_ctl_json("policy", "set", "--resume-all")
            self.assertEqual(code, 0)
            self.assertEqual(coord.schedule(), 1)
            self.assertEqual(len(coord.children), 2)
        finally:
            for cid in list(coord.children):
                try:
                    coord._kill_worker(cid, "test cleanup")
                except Exception:
                    pass
            for child in list(coord.children.values()):
                proc = child.get("proc")
                if proc is not None and proc.poll() is None:
                    proc.kill()
                    try:
                        proc.wait(timeout=5)
                    except Exception:
                        pass

    def test_coordinator_reads_policy_min_free_mem_and_unknown_policy_logged(self) -> None:
        meminfo = self.root / "meminfo_policy"
        meminfo.write_text("MemTotal: 1000 kB\nMemAvailable: 512 kB\n", encoding="utf-8")
        self.write_config(
            scheduling_overrides={
                "min_free_mem_mb": 0,
                "mem_check_interval_sec": 0.0,
                "meminfo_path": str(meminfo),
            },
            consult_overrides={"auto_on_exhausted": False},
        )
        cid, cdir, _ = self.make_challenge(name="mem1", interaction="static")
        self.write_fake_control(
            cdir,
            final={"status": "solved", "flag": "flag{mem_policy}", "summary": "ok", "next_steps": ""},
        )
        code, _res, _ = self.run_ctl_json("policy", "set", "--min-free-mem-mb", "2048")
        self.assertEqual(code, 0)
        coord = Coordinator(load_config(self.config_path))
        self.assertEqual(float(coord.cfg["scheduling"]["min_free_mem_mb"]), 2048.0)
        self.assertEqual(coord.schedule(), 0)
        self.assertEqual(coord.children, {})
        low = [e for e in self.read_events() if e.get("event") == "host_memory_low"]
        self.assertTrue(low)
        self.assertEqual(low[-1]["threshold_mb"], 2048.0)

        # Removing override restores config default (0) -> scheduling resumes.
        code, _res, _ = self.run_ctl_json("policy", "set", "--unset", "min_free_mem_mb")
        self.assertEqual(code, 0)
        self.assertEqual(coord.schedule(), 1)
        self.assertIn(cid, coord.children)
        coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "solved")

        # Corrupt/unknown policy file does not crash coordinator; logs event.
        common.policy_path(self.cfg).write_text(json.dumps({"bogus": 1}), encoding="utf-8")
        cid2, cdir2, _ = self.make_challenge(name="badpol", interaction="static")
        self.write_fake_control(
            cdir2,
            final={"status": "solved", "flag": "flag{bad_policy}", "summary": "ok", "next_steps": ""},
        )
        coord2 = Coordinator(load_config(self.config_path))
        coord2.schedule()
        coord2.run_once()
        inv = [e for e in self.read_events() if e.get("event") == "policy_invalid"]
        self.assertTrue(inv)
        self.assertIn("unknown policy key", inv[-1]["error"])


class CtlActionsTests(ControlPlaneBase):
    def test_ctl_actions_ops_delegation_and_audit(self) -> None:
        cid, cdir, _ = self.make_challenge(name="act1", interaction="static")
        cid2, cdir2, _ = self.make_challenge(name="act2", interaction="static")
        cid3, cdir3, _ = self.make_challenge(name="act3", interaction="remote")

        code, p, _ = self.run_ctl_json("note", "--challenge", cid, "--text", "try parser B")
        self.assertEqual(code, 0)
        assert isinstance(p, dict)
        self.assertTrue(p["ok"])
        self.assertIn("[human] try parser B", (cdir / "notes.md").read_text(encoding="utf-8"))

        code, p, _ = self.run_ctl_json(
            "retry",
            "--challenge",
            cid,
            "--thinking",
            "max",
            "--model",
            "alt/model",
            "--max-attempts",
            "3",
            "--max-wall-sec",
            "1200",
            "--max-tokens",
            "55000",
            "--priority",
            "42",
            "--wave",
            "2",
        )
        self.assertEqual(code, 0)
        assert isinstance(p, dict)
        self.assertTrue(p["ok"])
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "queued")
        self.assertEqual(st["thinking"], "max")
        self.assertEqual(st["model"], "alt/model")
        self.assertEqual(st["metadata"]["max_attempts"], 3)
        self.assertEqual(st["metadata"]["max_wall_sec"], 1200.0)
        self.assertEqual(st["metadata"]["max_tokens_per_attempt"], 55000)
        self.assertEqual(st["priority"], 42)
        self.assertEqual(st["wave"], 2)

        code, p, _ = self.run_ctl_json("pause", "--challenge", cid)
        self.assertEqual(code, 0)
        assert isinstance(p, dict)
        self.assertTrue(p["paused"])
        self.assertTrue(read_status_path(cdir / "status.json")["paused"])
        code, p, _ = self.run_ctl_json("resume", "--challenge", cid)
        self.assertEqual(code, 0)
        self.assertFalse(read_status_path(cdir / "status.json").get("paused", False))

        # steer placeholder: saves queue and does not claim delivered.
        code, p, _ = self.run_ctl_json("steer", "--challenge", cid, "--text", "check win function first")
        self.assertEqual(code, 0)
        assert isinstance(p, dict)
        self.assertTrue(p["queued"])
        self.assertFalse(p["delivered"])
        self.assertFalse(p["applied"])
        self.assertEqual(p["status"], "pending_worker_rpc")
        qfile = Path(p["queue_file"])
        self.assertTrue(qfile.exists())
        qrec = read_jsonl(qfile)[-1]
        self.assertEqual(qrec["text"], "check win function first")
        self.assertFalse(qrec["delivered"])

        # stop / abandon delegate to ops.
        code, p, _ = self.run_ctl_json("stop", "--challenge", cid, "--reason", "wrong path")
        self.assertEqual(code, 0)
        assert isinstance(p, dict)
        self.assertTrue(p["ok"])
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "stuck")
        self.assertIn("wrong path", st["last_error"])
        code, p, _ = self.run_ctl_json("abandon", "--challenge", cid, "--reason", "not worth it")
        self.assertEqual(code, 0)
        self.assertEqual(read_status_path(cdir / "status.json")["status"], "abandoned")

        # flag-result delegates to ops and writes submissions ledger.
        code, p, _ = self.run_ctl_json(
            "flag-result",
            "--challenge",
            cid2,
            "--sub",
            "main",
            "--flag",
            "flag{valid_ok}",
            "--ok",
        )
        self.assertEqual(code, 0)
        assert isinstance(p, dict)
        self.assertTrue(p["ok"])
        self.assertEqual(read_status_path(cdir2 / "status.json")["status"], "solved")
        subs = read_jsonl(self.state / "submissions.jsonl")
        self.assertTrue(any(r["challenge_id"] == cid2 and r["ok"] for r in subs))

        # target-grant / target-release.
        code, p, _ = self.run_ctl_json(
            "target-grant", "--challenge", cid3, "--host", "10.20.30.40", "--port", "8080"
        )
        self.assertEqual(code, 0)
        st3 = read_status_path(cdir3 / "status.json")
        assert st3 is not None
        self.assertEqual(st3["target"]["host"], "10.20.30.40")
        code, p, _ = self.run_ctl_json("target-release", "--challenge", cid3)
        self.assertEqual(code, 0)
        st3 = read_status_path(cdir3 / "status.json")
        assert st3 is not None
        self.assertIsNone(st3["target"])

        audits = self.audit_records()
        cmds = {a["command"] for a in audits}
        for expected in (
            "note",
            "retry",
            "pause",
            "resume",
            "steer",
            "stop",
            "abandon",
            "flag-result",
            "target-grant",
            "target-release",
        ):
            self.assertIn(expected, cmds)
        for a in audits:
            self.assertIn("ts", a)
            self.assertIn("command", a)
            self.assertIn("args", a)
            self.assertIn("result", a)

        # Read-only commands do not append audit records.
        before = len(audits)
        code, statusp, _ = self.run_ctl_json("status")
        self.assertEqual(code, 0)
        assert isinstance(statusp, dict)
        self.assertTrue(statusp["ok"])
        self.assertIn("board", statusp)
        self.assertFalse(monitor.cursor_path(self.cfg).exists())
        code, schemap, _ = self.run_ctl_json("schema")
        self.assertEqual(code, 0)
        assert isinstance(schemap, dict)
        self.assertIn("commands", schemap)
        self.assertIn("policy", schemap["commands"])
        code, helpp, _ = self.run_ctl_json("help", "--json")
        self.assertEqual(code, 0)
        assert isinstance(helpp, dict)
        self.assertEqual(helpp["action"], "schema")
        self.assertEqual(len(self.audit_records()), before)

    def test_parallel_placeholder_shared_target_policy(self) -> None:
        cid_s, _cdirs, _ = self.make_challenge(name="par_s", interaction="static")
        cid_r, _cdirr, _ = self.make_challenge(name="par_r", interaction="remote")

        code, p, _ = self.run_ctl_json(
            "parallel",
            "--challenge",
            cid_s,
            "--count",
            "2",
            "--angle",
            "ret2libc ROP",
            "--angle",
            "heap leak then tcache",
            "--thinking",
            "max",
        )
        self.assertEqual(code, 0)
        assert isinstance(p, dict)
        self.assertTrue(p["ok"])
        self.assertFalse(p["supported"])
        self.assertFalse(p["applied"])
        self.assertFalse(p["scheduled"])
        self.assertEqual(p["status"], "recorded_pending_worker_rpc")
        self.assertFalse(p["shared_target"])
        self.assertTrue(Path(p["request_file"]).exists())
        st_s = read_status_path(challenge_dir(self.cfg, cid_s) / "status.json")
        assert st_s is not None
        self.assertEqual(len(st_s["parallel_requests"]), 1)
        self.assertIn("workspace", p["shared_target_note"])

        # Duplicate angles warning.
        code, pdup, _ = self.run_ctl_json(
            "parallel", "--challenge", cid_s, "--count", "2", "--angle", "same", "--angle", "same"
        )
        self.assertEqual(code, 0)
        assert isinstance(pdup, dict)
        self.assertTrue(pdup["duplicate_angle_warning"])

        # Remote default is blocked: single platform target shared by all attempts.
        code, pblock, _ = self.run_ctl_json(
            "parallel", "--challenge", cid_r, "--count", "2", "--angle", "A", "--angle", "B"
        )
        self.assertNotEqual(code, 0)
        assert isinstance(pblock, dict)
        self.assertFalse(pblock["ok"])
        self.assertTrue(pblock["requires_shared_target_ack"])
        self.assertTrue(pblock["shared_target"])
        self.assertIn("share", pblock["error"].lower())
        self.assertTrue(pblock["saved"])
        self.assertIn("ONE platform target", pblock["shared_target_note"])

        # Explicit acknowledgement records the placeholder request with shared-target warning.
        code, pack, _ = self.run_ctl_json(
            "parallel",
            "--challenge",
            cid_r,
            "--count",
            "2",
            "--angle",
            "A",
            "--angle",
            "B",
            "--allow-shared-target",
        )
        self.assertEqual(code, 0)
        assert isinstance(pack, dict)
        self.assertTrue(pack["ok"])
        self.assertTrue(pack["shared_target"])
        self.assertTrue(pack["shared_target_ack"])
        self.assertFalse(pack["supported"])
        self.assertFalse(pack["applied"])
        self.assertIn("SHARE", pack["shared_target_note"])

    def test_consult_is_sanitized_and_pending_when_unconfigured(self) -> None:
        cid, cdir, _ = self.make_challenge(
            name="secretname", title="Secret Title", interaction="static"
        )
        # Put sensitive material in notes (consult request excerpt must be sanitized).
        (cdir / "notes.md").write_text(
            "# notes\nflag{supersecretflag} http://10.9.8.7:8080 internal host 192.168.1.5\n"
            "algorithm uses AES-CBC with fixed IV and PKCS7 padding oracle behavior.\n",
            encoding="utf-8",
        )
        code, p, _ = self.run_ctl_json(
            "consult",
            "request",
            "--challenge",
            cid,
            "--question",
            "How to approach a padding oracle when flag{supersecretflag} and 10.9.8.7:8080 are involved?",
        )
        self.assertEqual(code, 0)
        assert isinstance(p, dict)
        self.assertTrue(p["ok"])
        self.assertTrue(p["sanitized"])
        self.assertTrue(p["pending"])
        self.assertEqual(p["status"], "pending")
        self.assertFalse(p["model_configured"])
        req_file = Path(p["request_file"])
        self.assertTrue(req_file.exists())
        req = json.loads(req_file.read_text(encoding="utf-8"))
        prompt_text = req["outgoing_prompt"]
        for leak in ("supersecretflag", "10.9.8.7", "192.168.1.5", "secretname", "Secret Title"):
            self.assertNotIn(leak, prompt_text)
        self.assertTrue(req["sanitizer_report"])
        self.assertTrue((self.state / "consult" / "pending.jsonl").exists())
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["consult_request"]["status"], "pending")

        # ask with unconfigured model returns explicit pending (no model call).
        code, p2, _ = self.run_ctl_json(
            "consult", "ask", "--challenge", cid, "--question", "method hint for padding oracle?"
        )
        self.assertEqual(code, 0)
        assert isinstance(p2, dict)
        self.assertTrue(p2["ok"])
        self.assertTrue(p2["pending"])
        self.assertEqual(p2["status"], "pending")
        self.assertFalse(p2["model_configured"])
        self.assertTrue(Path(p2["request_file"]).exists())

    def test_intake_forwarding_and_target_helper_missing(self) -> None:
        inbox = self.state / "inbox"
        bundle = inbox / "crypto__inbox1"
        bundle.mkdir(parents=True)
        (bundle / "meta.json").write_text(
            json.dumps(
                {
                    "category": "crypto",
                    "name": "inbox1",
                    "title": "Inbox One",
                    "description": "from inbox",
                    "difficulty": "easy",
                    "interaction": "static",
                }
            ),
            encoding="utf-8",
        )
        (bundle / "chal.txt").write_text("attachment data\n", encoding="utf-8")
        code, p, _ = self.run_ctl_json("intake", "--from-inbox")
        self.assertEqual(code, 0)
        assert isinstance(p, dict)
        self.assertTrue(p["ok"])
        self.assertIn("--scan-inbox", p["argv"])
        out = p["stdout"]
        self.assertIn("crypto/inbox1", out)
        st = read_status_path(self.challenges / "crypto" / "inbox1" / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "todo")
        self.assertTrue(any(a["command"] == "intake" for a in self.audit_records()))

        # Local benchmark target helper missing scripts -> friendly benchmark-only error.
        code, p2, _ = self.run_ctl_json("target", "start", "web/deprecated")
        self.assertNotEqual(code, 0)
        assert isinstance(p2, dict)
        self.assertFalse(p2["ok"])
        self.assertTrue(p2["benchmark_helper"])
        self.assertIn("not found", p2["error"])
        self.assertIn("target-grant", p2["error"])
        code, p3, _ = self.run_ctl_json("target", "status")
        self.assertNotEqual(code, 0)
        assert isinstance(p3, dict)
        self.assertFalse(p3["ok"])
        self.assertTrue(p3["benchmark_helper"])


class DoctorAndSkillTests(ControlPlaneBase):
    def _fake_executable(self, path: Path, body: str) -> Path:
        path.write_text(body, encoding="utf-8")
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
        return path

    def _check_by_name(self, result: dict[str, Any]) -> dict[str, dict[str, Any]]:
        return {c["name"]: c for c in result["checks"]}

    def test_doctor_missing_environment_reports_fail_and_suggestions(self) -> None:
        empty_bin = self.root / "emptybin"
        empty_bin.mkdir()
        missing_pi = self.root / "no-such-pi"
        self.write_config(
            pi_overrides={"executable": str(missing_pi)},
            doctor_overrides={"disk_warn_free_gb": 1e9, "disk_fail_free_gb": 5e8},
        )
        cfg = load_config(self.config_path)
        with mock.patch.dict(os.environ, {"PATH": str(empty_bin)}):
            result = doctor.run_doctor(cfg)
        checks = self._check_by_name(result)
        self.assertFalse(result["healthy"])
        self.assertGreaterEqual(result["counts"]["fail"], 2)
        self.assertEqual(checks["docker_daemon"]["status"], "fail")
        self.assertEqual(checks["pi_cli"]["status"], "fail")
        self.assertEqual(checks["disk"]["status"], "fail")
        self.assertEqual(checks["state_dirs"]["status"], "pass")
        self.assertEqual(checks["harness_tests"]["status"], "pass")
        self.assertEqual(checks["worker_model"]["status"], "warn")  # skipped
        for c in result["checks"]:
            if c["status"] in ("warn", "fail"):
                self.assertTrue(c.get("suggestion"))

        # ctl doctor wraps the same structured result.
        code, p, _ = self.run_ctl_json("doctor")
        self.assertEqual(code, 0)
        assert isinstance(p, dict)
        self.assertTrue(p["ok"])
        self.assertEqual(p["action"], "doctor")
        self.assertIn("checks", p)

    def test_doctor_normal_fake_environment_all_pass(self) -> None:
        # Fake docker + pi + fake local targets config.
        bin_dir = self.root / "fakebin"
        bin_dir.mkdir()
        self._fake_executable(
            bin_dir / "docker",
            f"""#!{sys.executable}
import sys
args = sys.argv[1:]
if not args:
    sys.exit(0)
if args[0] == "info":
    print("29.9.0-fake")
    sys.exit(0)
if args[0] == "image" and len(args) >= 2 and args[1] == "inspect":
    sys.exit(0)
if args[0] == "ps":
    print("ciscn-target-demo\\trunning\\tUp 2 minutes (healthy)")
    sys.exit(0)
sys.exit(0)
""",
        )
        fake_pi = self._fake_executable(
            self.root / "fake_pi_models",
            f"""#!{sys.executable}
import sys
if "--list-models" in sys.argv:
    print("provider  model             context  max-out  thinking  images")
    print("mock      mock-model        100K     10K      yes       no")
    print("mock2     consult-model     100K     10K      yes       no")
    sys.exit(0)
sys.exit(1)
""",
        )
        meminfo = self.root / "meminfo_good"
        meminfo.write_text("MemTotal: 32000000 kB\nMemAvailable: 8192000 kB\n", encoding="utf-8")
        targets = self.root / "targets_good"
        targets.mkdir()
        (targets / "targets.json").write_text(
            json.dumps(
                {
                    "targets": {
                        "web/demo": {
                            "challenge_id": "web/demo",
                            "slug": "demo",
                            "category": "web",
                            "container_name": "ciscn-target-demo",
                            "image": "ciscn/target-demo:latest",
                            "port": 19080,
                            "url": "http://host.docker.internal:19080",
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        (targets / "start_target.sh").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
        (targets / "stop_target.sh").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
        self.write_config(
            pi_overrides={
                "executable": str(fake_pi),
                "provider": "mock",
                "model": "mock-model",
            },
            consult_overrides={
                "provider": "mock2",
                "model": "consult-model",
                "auto_on_exhausted": True,
            },
            scheduling_overrides={
                "min_free_mem_mb": 2048,
                "meminfo_path": str(meminfo),
            },
            orchestrator_overrides={"targets_dir": str(targets)},
        )
        cfg = load_config(self.config_path)
        with mock.patch.dict(os.environ, {"PATH": str(bin_dir)}):
            result = doctor.run_doctor(cfg)
        checks = self._check_by_name(result)
        self.assertEqual(result["counts"]["fail"], 0, result)
        self.assertEqual(checks["docker_daemon"]["status"], "pass")
        self.assertEqual(checks["sandbox_images"]["status"], "pass")
        self.assertEqual(checks["target_images"]["status"], "pass")
        self.assertEqual(checks["memory"]["status"], "pass")
        self.assertEqual(checks["disk"]["status"], "pass")
        self.assertEqual(checks["pi_cli"]["status"], "pass")
        self.assertEqual(checks["worker_model"]["status"], "pass")
        self.assertEqual(checks["consult_model"]["status"], "pass")
        self.assertEqual(checks["local_targets"]["status"], "pass")
        self.assertEqual(checks["harness_tests"]["status"], "pass")
        self.assertEqual(checks["state_dirs"]["status"], "pass")
        self.assertEqual(checks["policy"]["status"], "pass")

    def test_skill_files_and_key_references(self) -> None:
        skill = REPO_ROOT / ".pi" / "skills" / "ctf-orchestrator" / "SKILL.md"
        mirror = HARNESS_DIR / "ORCHESTRATOR.md"
        self.assertTrue(skill.is_file())
        self.assertTrue(mirror.is_file())
        text = skill.read_text(encoding="utf-8")
        self.assertIn("name: ctf-orchestrator", text)
        self.assertIn("description:", text)
        # Critical commands / control-plane surfaces referenced.
        for needle in (
            "monitor.py",
            "ctl.py",
            "ctl.py doctor",
            "policy set",
            "ctl.py retry",
            "ctl.py pause",
            "ctl.py resume",
            "ctl.py note",
            "ctl.py steer",
            "ctl.py parallel",
            "ctl.py consult",
            "ctl.py flag-result",
            "target-grant",
            "target-release",
            "--allow-shared-target",
            "intake",
            "coordinator.py run",
            "dashboard.py",
        ):
            self.assertIn(needle, text, needle)
        # User-confirmed production constraints reflected.
        self.assertIn("平台下发", text)
        self.assertIn("只有一个靶机实例", text)
        self.assertIn("本地 targets 只是离线 benchmark", text)
        self.assertIn("共享", text)
        self.assertIn("脱敏", text)
        self.assertIn("绝不能把原始题面", text)
        self.assertIn("不直接编辑 `status.json`" if "不直接编辑 `status.json`" in text else "绝不直接编辑", text)
        # Every harness/<script>.py referenced exists.
        import re

        for match in re.findall(r"harness/([A-Za-z0-9_]+\.py)", text):
            self.assertTrue((HARNESS_DIR / match).is_file(), match)
        # Mirror stays in sync (same content).
        self.assertEqual(text, mirror.read_text(encoding="utf-8"))
        # README documents the orchestrator control plane + policy contract.
        readme = (HARNESS_DIR / "README.md").read_text(encoding="utf-8")
        for needle in (
            "Orchestrator / 控制面",
            "state/policy.json",
            "max_workers",
            "max_parallel_attempts",
            "default_thinking",
            "pause_all",
            "min_free_mem_mb",
            "test_control_plane.py",
            "共享单靶机",
            "脱敏",
        ):
            self.assertIn(needle, readme, needle)


if __name__ == "__main__":
    unittest.main()
