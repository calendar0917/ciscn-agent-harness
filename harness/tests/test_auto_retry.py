"""Tests for autonomous retry, strategy escalation, consult escalation,
stall/budget/sandbox stability fixes, board/ops fields, and dummy redaction.
All offline (fake pi/docker/consult scripts; no tokens).
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import stat
import sys
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

HARNESS_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HARNESS_DIR))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_harness  # noqa: E402
import test_sandbox  # noqa: E402
import coordinator  # noqa: E402
import ops  # noqa: E402
import worker  # noqa: E402
from common import (  # noqa: E402
    append_activity,
    atomic_write_json,
    challenge_dir,
    classify_failure,
    cleanup_agent_dir_path,
    effective_budget,
    extract_rejected_flags,
    inspect_activity,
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


class AutoRetryTests(test_harness.HarnessTestBase):
    def _assert_default_high(self) -> None:
        cfg = load_config(self.config_path)
        self.assertEqual(worker.select_thinking(cfg, {"attempts": 1}), "high")

    def test_shipped_defaults_token_budget_and_usage_total(self) -> None:
        cfg = load_config(HARNESS_DIR / "config.toml")
        self.assertEqual(cfg["pi"]["thinking"], "high")
        self.assertEqual(int(cfg["worker"]["max_tokens_per_attempt"]), 1000000)
        self.assertEqual(cfg["scheduling"]["attempt_thinking"][0], "high")
        self.assertEqual(cfg["scheduling"]["attempt_thinking"][1], "max")
        self.assertEqual(worker._usage_total({"input": 10, "output": 5, "cacheRead": 7, "totalTokens": 22}), 22)
        self.assertEqual(worker._usage_total({"input": 10, "output": 5, "cacheRead": 7}), 22)

    def test_auto_retry_second_attempt_solved_and_archives(self) -> None:
        self.write_config(
            scheduling_overrides={
                "auto_retry": True,
                "max_attempts": 3,
                "retry_backoff_sec": 0,
            },
            consult_overrides={"auto_on_exhausted": False},
        )
        cid, cdir, _ = self.make_challenge(name="retryseq", interaction="static")
        (cdir / "exp" / "round.py").write_text("print('attempt script')\n", encoding="utf-8")
        self.write_fake_control(
            cdir,
            attempts=[
                {
                    "final": {
                        "status": "stuck",
                        "summary": "dead end A",
                        "next_steps": "try parser B",
                    }
                },
                {
                    "final": {
                        "status": "solved",
                        "flag": "flag{retry_ok}",
                        "summary": "solved via B",
                        "next_steps": "",
                    }
                },
            ],
        )
        coord = Coordinator(load_config(self.config_path))
        coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "solved")
        self.assertEqual(st["attempts"], 2)
        self.assertEqual(len(st["attempt_history"]), 2)
        h0, h1 = st["attempt_history"]
        self.assertEqual(h0["attempt"], 1)
        self.assertEqual(h0["failure_type"], "worker_reported_stuck")
        self.assertIn("dead end A", str(h0["last_error"]))
        self.assertIn("try parser B", str(h0["next_steps"]))
        self.assertEqual(h1["status"], "solved")
        self.assertEqual(h1["failure_type"], "solved")
        self.assertEqual(h1["flag_candidate"], "flag{retry_ok}")
        self.assertTrue(h0.get("result_file") and Path(h0["result_file"]).exists())
        slug = cid.replace("/", "__")
        self.assertTrue((self.state / "results" / f"{slug}.attempt1.json").exists())
        self.assertTrue((self.state / "results" / f"{slug}.attempt2.json").exists())
        self.assertTrue((cdir / "exp" / "attempt-1" / "round.py").exists())
        events = self.read_events()
        self.assertTrue(any(e.get("event") == "challenge_requeued" and e.get("reason") == "auto_retry" for e in events))
        self._assert_default_high()

    def test_auto_retry_stops_at_max_attempts(self) -> None:
        self.write_config(
            scheduling_overrides={
                "auto_retry": True,
                "max_attempts": 2,
                "retry_backoff_sec": 0,
            },
            consult_overrides={"auto_on_exhausted": False},
        )
        cid, cdir, _ = self.make_challenge(name="retrymax", interaction="static")
        self.write_fake_control(
            cdir,
            final={"status": "stuck", "summary": "still stuck", "next_steps": "none"},
        )
        coord = Coordinator(load_config(self.config_path))
        coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "stuck")
        self.assertEqual(st["attempts"], 2)
        self.assertFalse(st["auto_retry_scheduled"])
        self.assertTrue(st["auto_retry_exhausted"])
        self.assertEqual(st.get("last_retry_blocked_reason"), "max_attempts")
        self.assertEqual(len(st["attempt_history"]), 2)
        slug = cid.replace("/", "__")
        self.assertTrue((self.state / "results" / f"{slug}.attempt2.json").exists())
        self.assertFalse((self.state / "results" / f"{slug}.attempt3.json").exists())

    def test_partial_subquestions_retry_prompt_lists_completed_and_missing(self) -> None:
        self.write_config(
            scheduling_overrides={
                "auto_retry": True,
                "max_attempts": 2,
                "retry_backoff_sec": 0,
            },
            consult_overrides={"auto_on_exhausted": False},
        )
        cid, cdir, _ = self.make_challenge(
            name="partialretry",
            interaction="static",
            subquestions=[{"id": "1", "name": "sub one"}, {"id": "2", "name": "sub two"}],
        )
        self.write_fake_control(
            cdir,
            attempts=[
                {
                    "final": {
                        "status": "solved",
                        "flags": [
                            {"id": "1", "flag": "flag{partone}"},
                            {"id": "2", "flag": "not-a-flag"},
                        ],
                        "summary": "got part 1",
                        "next_steps": "finish part 2",
                    }
                },
                {
                    "final": {
                        "status": "solved",
                        "flags": [
                            {"id": "1", "flag": "flag{partone}"},
                            {"id": "2", "flag": "flag{parttwo}"},
                        ],
                        "summary": "all done",
                        "next_steps": "",
                    }
                },
            ],
        )
        coord = Coordinator(load_config(self.config_path))
        coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "solved")
        self.assertEqual(st["flags_progress"]["progress"], "2/2")
        self.assertEqual(st["attempts"], 2)
        h0 = st["attempt_history"][0]
        self.assertEqual(h0["status"], "partial")
        self.assertEqual(h0["failure_type"], "partial_incomplete")
        prompt = (self.state / "logs" / "crypto__partialretry.prompt.md").read_text(encoding="utf-8")
        self.assertIn("## Attempt history", prompt)
        self.assertIn("## Subquestion progress", prompt)
        self.assertIn("completed (verified)", prompt)
        self.assertIn("`1` sub one", prompt)
        self.assertIn("missing (not yet verified)", prompt)
        self.assertIn("`2` sub two", prompt)
        self.assertIn("## Strategy for this attempt", prompt)

    def test_attempt_strategy_thinking_and_model_escalation(self) -> None:
        self.write_config(
            scheduling_overrides={
                "auto_retry": True,
                "max_attempts": 3,
                "retry_backoff_sec": 0,
                "attempt_thinking": ["high", "max"],
                "attempt_models": ["model-a", "model-b"],
            },
            pi_overrides={"model": "mock-model"},
            consult_overrides={"auto_on_exhausted": False},
        )
        cid, cdir, _ = self.make_challenge(name="strategy", interaction="static")
        self.write_fake_control(
            cdir,
            attempts=[
                {"final": {"status": "stuck", "summary": "first", "next_steps": "new idea"}},
                {"final": {"status": "solved", "flag": "flag{strat_ok}", "summary": "second", "next_steps": ""}},
            ],
        )
        coord = Coordinator(load_config(self.config_path))
        coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "solved")
        self.assertEqual(st["attempt_history"][0]["thinking"], "high")
        self.assertEqual(st["attempt_history"][0]["model"], "model-a")
        self.assertEqual(st["attempt_history"][1]["thinking"], "max")
        self.assertEqual(st["attempt_history"][1]["model"], "model-b")
        prompt = (self.state / "logs" / "crypto__strategy.prompt.md").read_text(encoding="utf-8")
        self.assertIn("thinking=`max`", prompt)
        self.assertIn("model=`model-b`", prompt)
        self.assertIn("Do NOT repeat methods that failed", prompt)
        self.assertIn("## Attempt history", prompt)
        self.assertIn("first", prompt)
        cfg = load_config(self.config_path)
        cmd = worker.build_pi_command(cfg, "p", thinking="max", model="model-b")
        self.assertEqual(cmd[cmd.index("--thinking") + 1], "max")
        self.assertEqual(cmd[cmd.index("--model") + 1], "model-b")

    def test_flag_format_rejected_retry_includes_rejected_candidate(self) -> None:
        self.write_config(
            scheduling_overrides={
                "auto_retry": True,
                "max_attempts": 2,
                "retry_backoff_sec": 0,
            },
            consult_overrides={"auto_on_exhausted": False},
        )
        cid, cdir, _ = self.make_challenge(name="rejflag", interaction="static")
        bad = "wOW~youAregrEaT!"
        self.write_fake_control(
            cdir,
            attempts=[
                {
                    "final": {
                        "status": "solved",
                        "flag": bad,
                        "summary": "found password",
                        "next_steps": "check flag format",
                    }
                },
                {"final": {"status": "solved", "flag": "flag{real_target}", "summary": "fixed", "next_steps": ""}},
            ],
        )
        coord = Coordinator(load_config(self.config_path))
        coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "solved")
        self.assertEqual(st["attempts"], 2)
        h0 = st["attempt_history"][0]
        self.assertEqual(h0["failure_type"], "flag_format_rejected")
        rej_text = json.dumps(h0.get("rejected_flags"), ensure_ascii=False)
        self.assertIn(bad, rej_text)
        ledger = read_jsonl(self.state / "flags.jsonl")
        self.assertTrue(any(r.get("flag") == bad and not r.get("valid") for r in ledger))
        prompt = (self.state / "logs" / "crypto__rejflag.prompt.md").read_text(encoding="utf-8")
        self.assertIn(bad, prompt)
        self.assertIn("NOT the target flag format", prompt)
        self.assertIn("## Strategy for this attempt", prompt)
        self.assertTrue(any(e.get("event") == "flag_rejected" for e in self.read_events()))

    def test_stall_semantics_notes_only_activity_and_inflight_limit(self) -> None:
        self.write_config(
            worker_overrides={"stall_sec": 60, "inflight_tool_max_sec": 300},
            scheduling_overrides={"auto_retry": False},
        )
        cid, cdir, _ = self.make_challenge(name="stallsem", interaction="static")
        coord = Coordinator(load_config(self.config_path))
        now = time.time()
        old_iso = _old_iso(120)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        st["status"] = "running"
        st["started_at"] = old_iso
        st["notes_updated_at"] = old_iso
        atomic_write_json(cdir / "status.json", st)
        notes = cdir / "notes.md"
        notes.write_text("old notes\n", encoding="utf-8")
        os.utime(notes, (now - 120, now - 120))

        def write_activity(records: list[dict[str, Any]]) -> None:
            (cdir / "activity.jsonl").write_text(
                "\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8"
            )

        # Recent activity + stale notes => still active (notes-only does not kill).
        write_activity([{"ts": _old_iso(5), "kind": "tool", "phase": "end", "tool_call_id": "c1", "summary": "done"}])
        self.assertIsNone(coord._check_stall(cid, st, {"started_epoch": now - 120}, now))

        # Both activity and notes stale => stalled.
        write_activity([{"ts": _old_iso(90), "kind": "tool", "phase": "end", "tool_call_id": "c1", "summary": "old"}])
        reason = coord._check_stall(cid, st, {"started_epoch": now - 120}, now)
        self.assertIsNotNone(reason)
        self.assertIn("no activity", reason)
        self.assertIn("notes.md not updated", reason)

        # Recent notes but stale activity => active (notes counts).
        st["notes_updated_at"] = now_iso()
        notes.write_text("fresh notes\n", encoding="utf-8")
        self.assertIsNone(coord._check_stall(cid, st, {"started_epoch": now - 120}, now))

        # In-flight tool under limit => not stalled even with stale notes.
        write_activity([{"ts": _old_iso(50), "kind": "tool", "phase": "start", "tool_call_id": "c2", "summary": "run"}])
        st["notes_updated_at"] = old_iso
        os.utime(notes, (now - 120, now - 120))
        self.assertIsNone(coord._check_stall(cid, st, {"started_epoch": now - 120}, now))

        # In-flight tool over inflight_tool_max_sec => stalled despite fresh notes.
        write_activity([{"ts": _old_iso(400), "kind": "tool", "phase": "start", "tool_call_id": "c3", "summary": "hang"}])
        st["notes_updated_at"] = now_iso()
        notes.write_text("fresh\n", encoding="utf-8")
        reason2 = coord._check_stall(cid, st, {"started_epoch": now - 500}, now)
        self.assertIsNotNone(reason2)
        self.assertIn("in-flight tool", reason2)
        self.assertIn("inflight_tool_max_sec", reason2)

    def test_stall_kill_complete_cleanup_result_history_and_release(self) -> None:
        self.write_config(
            worker_overrides={"stall_sec": 1, "timeout_sec": 30},
            scheduling_overrides={"auto_retry": False},
            consult_overrides={"auto_on_exhausted": False},
        )
        cid, cdir, _ = self.make_challenge(category="crypto", name="stallkill", interaction="remote")
        st = read_status_path(cdir / "status.json")
        assert st is not None
        st["target"] = {"host": "127.0.0.1", "port": 9999, "granted_at": now_iso()}
        atomic_write_json(cdir / "status.json", st)
        coord = Coordinator(load_config(self.config_path))
        ok, msg, lease = coord.acquire_container(cid, "test hypothesis", 60)
        self.assertTrue(ok, msg)
        self.assertEqual(len(coord.list_containers()), 1)
        agent_dir = Path(tempfile.mkdtemp(prefix="ciscn-sbx-pi-", dir=str(self.root)))
        (agent_dir / "settings.json").write_text("{}", encoding="utf-8")
        update_status(load_config(self.config_path), cid, lambda s: s.__setitem__("sandbox_agent_dir", str(agent_dir)))
        # Rebind config on coordinator after update (same cfg path).
        coord.cfg = load_config(self.config_path)
        self.write_fake_control(cdir, mode="sleep")
        coord.run_once()
        st2 = read_status_path(cdir / "status.json")
        assert st2 is not None
        self.assertEqual(st2["status"], "stuck")
        self.assertIn("worker stalled", st2["last_error"])
        result = json.loads((self.state / "results" / "crypto__stallkill.json").read_text(encoding="utf-8"))
        self.assertEqual(result.get("reason"), "stall")
        self.assertIn("worker stalled", result.get("kill_reason", ""))
        hist = st2.get("attempt_history") or []
        self.assertTrue(hist)
        self.assertEqual(hist[-1]["failure_type"], "stall")
        self.assertTrue(hist[-1].get("started_at"))
        self.assertFalse(agent_dir.exists())
        self.assertEqual(coord.list_containers(), [])
        self.assertNotIn("sandbox_agent_dir", st2)
        events = self.read_events()
        self.assertTrue(any(e.get("event") == "worker_stalled" for e in events))
        self.assertTrue(any(e.get("event") == "worker_killed" for e in events))

    def test_inflight_tool_over_limit_integration_kills_and_writes_result(self) -> None:
        self.write_config(
            worker_overrides={"stall_sec": 100, "inflight_tool_max_sec": 0.5, "timeout_sec": 30},
            scheduling_overrides={"auto_retry": False},
            consult_overrides={"auto_on_exhausted": False},
        )
        cid, cdir, _ = self.make_challenge(name="inflight", interaction="static")
        self.write_fake_control(cdir, mode="sleep_tool")
        coord = Coordinator(load_config(self.config_path))
        t0 = time.monotonic()
        coord.run_once()
        self.assertLess(time.monotonic() - t0, 8)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "stuck")
        self.assertIn("in-flight tool", st["last_error"])
        result = json.loads((self.state / "results" / "crypto__inflight.json").read_text(encoding="utf-8"))
        self.assertEqual(result.get("reason"), "stall")

    def test_budget_multiplier_relaxes_across_attempts(self) -> None:
        self.write_config(
            worker_overrides={
                "max_tokens_per_attempt": 100,
                "max_wall_sec": 0,
                "timeout_sec": 2.0,
                "budget_multiplier_per_attempt": 2.0,
            },
            scheduling_overrides={"auto_retry": False},
            consult_overrides={"auto_on_exhausted": False},
        )
        cid, cdir, _ = self.make_challenge(name="budgetrelax", interaction="static")
        self.write_fake_control(
            cdir,
            attempts=[
                {
                    "mode": "budget_tokens",
                    "usage": {"input": 50, "output": 100, "totalTokens": 150},
                },
                {
                    "final": {
                        "status": "solved",
                        "flag": "flag{budget_ok}",
                        "summary": "budget relaxed",
                        "next_steps": "",
                    },
                    "usage": {"input": 50, "output": 100, "totalTokens": 150},
                },
            ],
        )
        cfg = load_config(self.config_path)
        # attempt 1: effective budget 100 < 150 -> token budget kill
        self.assertEqual(worker.run_challenge(cfg, cid), 1)
        slug = cid.replace("/", "__")
        result1 = json.loads((self.state / "results" / f"{slug}.json").read_text(encoding="utf-8"))
        self.assertIn("token budget", result1["budget_exceeded"])
        self.assertIn("100", result1["budget_exceeded"])
        self.assertEqual(result1["effective_budget"]["max_tokens_per_attempt"], 100)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertIn("token budget", st["last_error"])
        # attempt 2: effective budget 200 >= 150 -> no budget kill; completes normally
        st["attempts"] = 2
        st["status"] = "queued"
        st["tokens_total"] = 0
        st["last_error"] = None
        atomic_write_json(cdir / "status.json", st)
        self.assertEqual(worker.run_challenge(cfg, cid), 0)
        result2 = json.loads((self.state / "results" / f"{slug}.json").read_text(encoding="utf-8"))
        self.assertIsNone(result2["budget_exceeded"])
        self.assertEqual(result2["effective_budget"]["max_tokens_per_attempt"], 200)
        st2 = read_status_path(cdir / "status.json")
        assert st2 is not None
        self.assertEqual(st2["status"], "solved")
        # effective_budget helper
        self.assertEqual(effective_budget(1000, 1.25, 1), 1000)
        self.assertAlmostEqual(effective_budget(1000, 1.25, 3), 1562.5)

    def test_board_and_ops_show_retry_fields_and_requeue_clears_schedule(self) -> None:
        self.write_config(
            scheduling_overrides={"auto_retry": True, "max_attempts": 4},
            consult_overrides={"auto_on_exhausted": False},
        )
        cid, cdir, _ = self.make_challenge(name="boardretry", interaction="static")
        st = read_status_path(cdir / "status.json")
        assert st is not None
        next_at = _old_iso(-120)  # 120s in the future
        st.update(
            {
                "status": "stuck",
                "attempts": 1,
                "last_error": "temporary blocker",
                "last_failure_type": "worker_reported_stuck",
                "auto_retry_scheduled": True,
                "next_retry_at": next_at,
                "retry_source": "auto_retry",
                "attempt_history": [
                    {
                        "attempt": 1,
                        "status": "stuck",
                        "failure_type": "worker_reported_stuck",
                        "last_error": "temporary blocker",
                        "finished_at": now_iso(),
                    }
                ],
            }
        )
        atomic_write_json(cdir / "status.json", st)
        coord = Coordinator(load_config(self.config_path))
        board = coord.board_data()
        ch = [c for c in board["challenges"] if c["id"] == cid][0]
        self.assertEqual(ch["attempt_history_count"], 1)
        self.assertEqual(ch["last_failure_type"], "worker_reported_stuck")
        self.assertEqual(ch["next_retry_at"], next_at)
        self.assertIsInstance(ch["attempt_history"], list)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            coord.print_board()
        out = buf.getvalue()
        self.assertIn("HIST", out)
        self.assertIn("FAIL", out)
        self.assertIn("NEXT_RETRY", out)
        self.assertIn("worker_reported_stuck", out)
        rc, pending, _ = self.run_ops("pending")
        self.assertEqual(rc, 0)
        stuck = [p for p in pending if p["type"] == "stuck" and p["challenge_id"] == cid][0]
        self.assertTrue(stuck["auto_retry_scheduled"])
        self.assertFalse(stuck["needs_human"])
        self.assertEqual(stuck["next_retry_at"], next_at)
        self.assertEqual(stuck["last_failure_type"], "worker_reported_stuck")
        rc, payload, _ = self.run_ops("requeue", "--challenge", cid, "--thinking", "max")
        self.assertEqual(rc, 0)
        st2 = read_status_path(cdir / "status.json")
        assert st2 is not None
        self.assertEqual(st2["status"], "queued")
        self.assertFalse(st2["auto_retry_scheduled"])
        self.assertIsNone(st2["next_retry_at"])
        self.assertEqual(len(st2["attempt_history"]), 1)
        self.assertEqual(st2["thinking"], "max")
        self.assertEqual(payload["attempt_history_count"], 1)

    def test_legacy_status_and_config_compatibility(self) -> None:
        cid, cdir, _ = self.make_challenge(name="legacycompat", interaction="static")
        legacy_status = {
            "id": cid,
            "category": "crypto",
            "name": "legacycompat",
            "title": "legacycompat",
            "description": "old",
            "difficulty": "easy",
            "wave": 1,
            "status": "stuck",
            "attempts": 1,
            "last_error": "old failure",
            "metadata": {"interaction": "static"},
        }
        atomic_write_json(cdir / "status.json", legacy_status)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["attempt_history"], [])
        self.assertIsNone(st["last_failure_type"])
        self.assertEqual(st["infra_failures"], 0)
        # Old config with only legacy keys (no auto_retry/attempt_models/consult auto/new worker keys).
        old_cfg = self.root / "old_config.toml"
        old_cfg.write_text(
            f'''[paths]
challenges_dir = {str(self.challenges)!r}
state_dir = {str(self.state)!r}
logs_dir = {str(self.state / "logs")!r}
results_dir = {str(self.state / "results")!r}
flags_ledger = {str(self.state / "flags.jsonl")!r}
events_log = {str(self.state / "events.jsonl")!r}
inbox_dir = {str(self.state / "inbox")!r}
prompts_dir = {str(HARNESS_DIR / "prompts")!r}
consultant_dir = {str(self.state / "consult")!r}

[pi]
executable = {str(self.fake_pi)!r}
provider = "mock"
model = "mock-model"
thinking = "high"
extra_args = []

[sandbox]
enabled = false
on_failure = "stuck"

[worker]
timeout_sec = 20
coordinator_grace_sec = 3
notes_tail_chars = 1500
force_minimal_prompt = false
max_tokens_per_attempt = 0
max_wall_sec = 0
stall_sec = 0

[competition]
start_time = ""
wave_start_minutes = [0, 45, 180]

[scheduling]
max_workers = 2
max_containers = 2
container_ttl_sec = 900
max_container_ttl_sec = 1800
poll_interval_sec = 0.1
priority_fn = "wave_first"
wave_weights = [0, 1000, 500, 100]
points_weight = 0.1
retry_penalty = 120
difficulty_bonus = {{ triage = 120, easy = 80, medium = 40, hard = 0 }}
requeue_stuck_on_wave3 = true
max_attempts = 2
kill_on_stall = true
attempt_thinking = ["high", "max"]

[flag]
regex = '[A-Za-z0-9_]{{2,32}}\\{{[^\\r\\n{{}}]{{4,200}}\\}}'
prefix = ""

[consult]
provider = ""
model = ""
thinking = "high"
timeout_sec = 30
keywords = ["flag", "ctf"]
''',
            encoding="utf-8",
        )
        cfg = load_config(old_cfg)
        coord = Coordinator(cfg)
        board = coord.board_data()
        self.assertTrue(board["challenges"])
        prompt = worker.build_full_prompt(cfg, st, cdir)
        self.assertIn("## Attempt history", prompt)
        self.assertEqual(worker.select_thinking(cfg, {"attempts": 1}), "high")
        self.assertEqual(worker.select_thinking(cfg, {"attempts": 2}), "max")

    def test_legacy_stuck_attempt_quota_not_undercounted_by_missing_history(self) -> None:
        self.write_config(
            scheduling_overrides={
                "auto_retry": True,
                "max_attempts": 4,
                "retry_backoff_sec": 0,
            },
            consult_overrides={"auto_on_exhausted": False},
        )
        cid, cdir, _ = self.make_challenge(name="legacyquota", interaction="static")
        legacy_status = {
            "id": cid,
            "category": "crypto",
            "name": "legacyquota",
            "title": "legacyquota",
            "description": "old",
            "difficulty": "easy",
            "wave": 1,
            "status": "stuck",
            "attempts": 1,
            "last_error": "old failure",
            "metadata": {"interaction": "static"},
        }
        atomic_write_json(cdir / "status.json", legacy_status)
        self.write_fake_control(
            cdir,
            final={"status": "stuck", "summary": "still stuck", "next_steps": "none"},
        )
        coord = Coordinator(load_config(self.config_path))
        coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "stuck")
        self.assertEqual(st["attempts"], 4)
        self.assertTrue(st["auto_retry_exhausted"])
        self.assertEqual(st.get("last_retry_blocked_reason"), "max_attempts")
        slug = cid.replace("/", "__")
        self.assertFalse((self.state / "results" / f"{slug}.attempt5.json").exists())

    def test_coordinator_resolves_relative_config_path_for_workers(self) -> None:
        rel = os.path.relpath(self.config_path, Path.cwd())
        self.assertFalse(Path(rel).is_absolute())
        coord = Coordinator(load_config(self.config_path), config_path=rel)
        self.assertTrue(Path(coord.config_path).is_absolute())
        self.assertEqual(Path(coord.config_path).resolve(), Path(self.config_path).resolve())
        self.assertTrue(Path(coord.config_path).exists())

    def test_inspect_activity_since_ignores_prior_attempt_open_tool(self) -> None:
        cid, cdir, _ = self.make_challenge(name="staleactivity", interaction="static")
        old_ts = _old_iso(1200)
        now_iso_s = now_iso()
        with (cdir / "activity.jsonl").open("a", encoding="utf-8") as f:
            f.write(json.dumps({"ts": old_ts, "kind": "tool", "phase": "start", "tool": "bash", "tool_call_id": "old1"}) + "\n")
            f.write(json.dumps({"ts": now_iso_s, "kind": "worker", "summary": "worker started attempt=2"}) + "\n")
        cutoff = time.time() - 60
        info = inspect_activity(cdir, since=cutoff)
        self.assertFalse(info["in_flight"])
        self.assertIsNone(info["oldest_inflight_age"])
        self.assertGreater(info["last_ts"], cutoff)
        # An open tool started in the current attempt is still detected.
        with (cdir / "activity.jsonl").open("a", encoding="utf-8") as f:
            f.write(json.dumps({"ts": now_iso(), "kind": "tool", "phase": "start", "tool": "bash", "tool_call_id": "new1"}) + "\n")
        info2 = inspect_activity(cdir, since=cutoff)
        self.assertTrue(info2["in_flight"])
        self.assertEqual(info2["open_tools"], 1)

    def test_consult_auto_pending_when_model_unconfigured(self) -> None:
        self.write_config(
            scheduling_overrides={
                "auto_retry": True,
                "max_attempts": 1,
                "retry_backoff_sec": 0,
            },
            consult_overrides={"auto_on_exhausted": True, "model": "", "provider": ""},
        )
        cid, cdir, _ = self.make_challenge(name="consultpend", interaction="static")
        self.write_fake_control(
            cdir,
            final={"status": "stuck", "summary": "need a new idea", "next_steps": "consult"},
        )
        coord = Coordinator(load_config(self.config_path))
        coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "stuck")
        self.assertEqual(st["attempts"], 1)
        self.assertTrue(st.get("consult_auto_attempted"))
        self.assertFalse(st.get("auto_retry_scheduled"))
        self.assertTrue(st.get("auto_retry_exhausted"))
        cr = st.get("consult_request")
        self.assertIsInstance(cr, dict)
        self.assertEqual(cr.get("status"), "pending")
        self.assertTrue(Path(cr["request_file"]).exists())
        self.assertTrue(Path(cr["prompt_file"]).exists())
        events = self.read_events()
        self.assertTrue(any(e.get("event") == "consult_pending" for e in events))
        outgoing = Path(cr["prompt_file"]).read_text(encoding="utf-8")
        self.assertNotIn("consultpend", outgoing)
        self.assertIn("[CHALLENGE]", outgoing)

    def _write_fake_consult(self, advice: str = "Try a fresh algebraic approach and verify against the second sample.") -> Path:
        script = self.root / "fake_consult.py"
        script.write_text(
            "#!/usr/bin/env python3\n"
            "import sys\n"
            f"print({advice!r})\n",
            encoding="utf-8",
        )
        script.chmod(script.stat().st_mode | stat.S_IXUSR)
        return script

    def test_consult_answered_appends_notes_and_grants_priority_extra_retry(self) -> None:
        fake_consult = self._write_fake_consult("CONSULT_ADVICE_MARKER: try nonce reuse on signature pair 2")
        self.write_config(
            scheduling_overrides={
                "auto_retry": True,
                "max_attempts": 1,
                "retry_backoff_sec": 0,
            },
            consult_overrides={
                "auto_on_exhausted": True,
                "consult_extra_attempts": 1,
                "provider": "mock",
                "model": "strong-model",
                "executable": str(fake_consult),
            },
        )
        cid, cdir, _ = self.make_challenge(name="consultok", interaction="static")
        self.write_fake_control(
            cdir,
            attempts=[
                {"final": {"status": "stuck", "summary": "exhausted", "next_steps": "maybe nonce"}},
                {"final": {"status": "solved", "flag": "flag{consult_ok}", "summary": "used consult", "next_steps": ""}},
            ],
        )
        coord = Coordinator(load_config(self.config_path))
        coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "solved")
        self.assertEqual(st["attempts"], 2)
        self.assertTrue(st.get("consult_auto_attempted"))
        self.assertIn("CONSULT_ADVICE_MARKER", str(st.get("consult_advice") or ""))
        self.assertEqual(int(st.get("consult_extra_attempts_left") or 0), 0)
        self.assertFalse(st.get("consult_retry"))
        notes = (cdir / "notes.md").read_text(encoding="utf-8")
        self.assertIn("[consult]", notes)
        self.assertIn("CONSULT_ADVICE_MARKER", notes)
        prompt = (self.state / "logs" / "crypto__consultok.prompt.md").read_text(encoding="utf-8")
        self.assertIn("## Consultant advice", prompt)
        self.assertIn("CONSULT_ADVICE_MARKER", prompt)
        events = self.read_events()
        names = [e.get("event") for e in events]
        self.assertIn("consult_auto_answered", names)
        self.assertIn("consult_extra_attempt_scheduled", names)
        # Consult retry must outrank a normal retry in scheduling priority.
        base_st = {
            "wave": 1,
            "difficulty": "easy",
            "points": 0,
            "attempts": 1,
            "retry_penalty": 120,
        }
        normal = dict(base_st, retry_source="auto_retry")
        consult = dict(base_st, retry_source="consult")
        self.assertGreater(coord.priority_score(consult), coord.priority_score(normal))


class SandboxAutoRetryTests(test_sandbox.SandboxTestBase):
    def _enable_auto_sandbox(self, scheduling: dict[str, Any] | None = None, worker: dict[str, Any] | None = None) -> None:
        sched = {
            "auto_retry": True,
            "max_attempts": 2,
            "max_infra_retries": 2,
            "retry_backoff_sec": 0,
        }
        sched.update(scheduling or {})
        self.write_config(
            scheduling_overrides=sched,
            worker_overrides=worker or {},
            consult_overrides={"auto_on_exhausted": False},
            sandbox_overrides={"enabled": True, "host_pi_config_dir": str(self.host_pi_agent)},
        )

    def test_sandbox_exit137_diagnostics_infra_retry_not_counted_as_normal_attempt(self) -> None:
        os.environ["FAKE_DOCKER_OOM"] = "1"
        self._enable_auto_sandbox(scheduling={"max_attempts": 1, "max_infra_retries": 2})
        cid, cdir, _ = self.make_challenge(category="rev", name="exit137", interaction="static")
        self.write_fake_control(
            cdir,
            attempts=[
                {"mode": "exit137"},
                {"final": {"status": "solved", "flag": "flag{wasm_ok}", "summary": "second ok", "next_steps": ""}},
            ],
        )
        coord = Coordinator(load_config(self.config_path))
        coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "solved")
        self.assertEqual(st["attempts"], 2)
        self.assertEqual(st["infra_failures"], 1)
        hist = st["attempt_history"]
        self.assertEqual(len(hist), 2)
        h0 = hist[0]
        self.assertEqual(h0["failure_type"], "sandbox_infra")
        diag = h0.get("sandbox_exit_diagnostics") or {}
        self.assertEqual(diag.get("exit_code"), 137)
        self.assertTrue(diag.get("oom_killed"))
        result1 = json.loads(
            (self.state / "results" / "rev__exit137.attempt1.json").read_text(encoding="utf-8")
        )
        self.assertEqual(result1["sandbox_exit_diagnostics"]["exit_code"], 137)
        self.assertTrue(result1["sandbox_exit_diagnostics"]["oom_killed"])
        events = self.read_events()
        self.assertTrue(any(e.get("event") == "sandbox_exit_diagnostics" for e in events))
        self.assertEqual(hist[1]["status"], "solved")

    def test_sandbox_infra_retries_capped_by_max_infra_retries(self) -> None:
        os.environ["FAKE_DOCKER_MODE"] = "start_fail"
        self._enable_auto_sandbox(scheduling={"max_attempts": 1, "max_infra_retries": 2})
        cid, cdir, _ = self.make_challenge(category="web", name="infrafail", interaction="static")
        self.write_fake_control(cdir)
        coord = Coordinator(load_config(self.config_path))
        coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "stuck")
        # 1 initial + 2 infra retries = 3 attempts; normal attempt quota never consumed.
        self.assertEqual(st["attempts"], 3)
        self.assertEqual(st["infra_failures"], 3)
        self.assertTrue(st["auto_retry_exhausted"])
        self.assertEqual(st.get("last_retry_blocked_reason"), "max_infra_retries")
        hist = st["attempt_history"]
        self.assertEqual(len(hist), 3)
        self.assertTrue(all(h["failure_type"] == "sandbox_infra" for h in hist))

    def test_sandbox_stall_kill_cleans_container_agent_dir_and_result(self) -> None:
        self._enable_auto_sandbox(
            scheduling={"auto_retry": False},
            worker={"stall_sec": 1, "timeout_sec": 30},
        )
        cid, cdir, _ = self.make_challenge(category="pwn", name="sbxstall", interaction="static")
        self.write_fake_control(cdir, mode="sleep")
        coord = Coordinator(load_config(self.config_path))
        coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "stuck")
        self.assertIn("worker stalled", st["last_error"])
        result = json.loads((self.state / "results" / "pwn__sbxstall.json").read_text(encoding="utf-8"))
        self.assertEqual(result.get("reason"), "stall")
        self.assertEqual(st["attempt_history"][-1]["failure_type"], "stall")
        self.assertNotIn("sandbox_agent_dir", st)
        calls = self.docker_calls()
        self.assertTrue(
            any(len(c) >= 3 and c[0] == "rm" and c[1] == "-f" and c[-1] == "ciscn-sbx-pwn__sbxstall" for c in calls)
        )


class ImportDummyRedactionTests(unittest.TestCase):
    def _load_import_module(self):
        path = HARNESS_DIR.parent / "benchmark" / "2025-quals" / "import_2025.py"
        spec = importlib.util.spec_from_file_location("import_2025_test", path)
        mod = importlib.util.module_from_spec(spec)
        assert spec and spec.loader
        spec.loader.exec_module(mod)
        return mod

    def test_local_target_sanitized_in_status_and_notes(self) -> None:
        mod = self._load_import_module()
        targets = mod.load_target_config()["targets"]
        target = targets["web/deprecated"]
        dummy = target["dummy_flag"]
        san = mod.sanitize_local_target(target)
        assert san is not None
        self.assertNotIn("dummy_flag", san)
        self.assertNotIn(dummy, json.dumps(san, ensure_ascii=False))
        self.assertEqual(san["port"], target["port"])
        self.assertIn("start_command", san)
        questions = mod.parse_readme()
        triage = mod.load_triage()
        mod.enrich_specs(questions, triage)
        s = next(sp for sp in mod.SPECS if sp.get("local_target"))
        raw_target = s["local_target"]
        raw_dummy = raw_target["dummy_flag"]
        st = mod.build_status(s, None, [])
        self.assertNotIn(raw_dummy, json.dumps(st, ensure_ascii=False))
        lt = st["metadata"]["local_target"]
        self.assertNotIn("dummy_flag", lt)
        notes = mod.default_notes(st, s, [])
        self.assertNotIn(raw_dummy, notes)
        self.assertNotIn(raw_dummy, mod.local_target_description_block(raw_target))
        self.assertNotIn(raw_dummy, mod.redact_dummy_flags(f"leak {raw_dummy}"))
        # --check leak scanner detects dummy flags in challenge dirs.
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "status.json").write_text(json.dumps({"description": raw_dummy}), encoding="utf-8")
            self.assertTrue(mod.find_dummy_flag_leaks(d, [raw_dummy]))
            (d / "status.json").write_text(json.dumps({"description": "clean"}), encoding="utf-8")
            self.assertEqual(mod.find_dummy_flag_leaks(d, [raw_dummy]), [])
            self.assertTrue(san.get("dummy_flag_redacted"))


if __name__ == "__main__":
    unittest.main()
