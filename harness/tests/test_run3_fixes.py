"""Regression tests for RUN3 harness fixes (host memory guard, host crash
recovery, partial usage, metadata budgets, timeout/wall relationship, and
flag confidence/wrapping review). All offline (fake pi/docker, temp files).
"""

from __future__ import annotations

import json
import os
import sys
import time
import unittest
from pathlib import Path

HARNESS_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HARNESS_DIR))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_harness import HARNESS_DIR as _HARNESS_DIR, HarnessTestBase  # noqa: E402

import common  # noqa: E402
import coordinator  # noqa: E402
import worker  # noqa: E402
from common import (  # noqa: E402
    append_jsonl,
    atomic_write_json,
    challenge_dir,
    load_config,
    now_iso,
    read_jsonl,
    read_status_path,
    resolve_attempt_limits,
)
from coordinator import Coordinator  # noqa: E402


class Run3FixTests(HarnessTestBase):
    def _write_meminfo(self, available_mb: float, path: Path | None = None) -> Path:
        p = path or (self.root / "meminfo")
        p.write_text(
            "MemTotal:       28530940 kB\n"
            f"MemFree:        {int(available_mb * 1024)} kB\n"
            f"MemAvailable:   {int(available_mb * 1024)} kB\n"
            "Buffers:             1000 kB\n"
            "Cached:              2000 kB\n",
            encoding="utf-8",
        )
        return p

    # ------------------------------------------------------------------
    # 1. Host memory guard
    # ------------------------------------------------------------------
    def test_host_memory_low_pauses_spawn_and_recovers(self) -> None:
        meminfo = self._write_meminfo(512)
        self.write_config(
            scheduling_overrides={
                "min_free_mem_mb": 2048,
                "mem_check_interval_sec": 0.0,
                "meminfo_path": str(meminfo),
            },
            consult_overrides={"auto_on_exhausted": False},
        )
        cid, cdir, _ = self.make_challenge(name="memguard", interaction="static")
        self.write_fake_control(
            cdir,
            final={"status": "solved", "flag": "flag{mem_ok}", "summary": "ok", "next_steps": ""},
        )
        coord = Coordinator(load_config(self.config_path))
        self.assertEqual(coord.schedule(), 0)
        self.assertEqual(coord.children, {})
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "queued")
        events = [e for e in self.read_events() if e.get("event") == "host_memory_low"]
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["available_mb"], 512.0)
        self.assertEqual(events[0]["threshold_mb"], 2048.0)
        # Repeated schedule while low does not spam events or spawn workers.
        self.assertEqual(coord.schedule(), 0)
        self.assertEqual(len([e for e in self.read_events() if e.get("event") == "host_memory_low"]), 1)

        # Memory recovers -> next schedule spawns and the challenge completes.
        self._write_meminfo(4096, meminfo)
        self.assertEqual(coord.schedule(), 1)
        self.assertIn(cid, coord.children)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "running")
        coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "solved")
        events = self.read_events()
        self.assertTrue(any(e.get("event") == "host_memory_recovered" for e in events))

    def test_run_once_waits_for_memory_recovery(self) -> None:
        meminfo = self._write_meminfo(256)
        self.write_config(
            scheduling_overrides={
                "min_free_mem_mb": 2048,
                "mem_check_interval_sec": 0.05,
                "meminfo_path": str(meminfo),
            },
            consult_overrides={"auto_on_exhausted": False},
        )
        cid, cdir, _ = self.make_challenge(name="memwait", interaction="static")
        self.write_fake_control(
            cdir,
            final={"status": "solved", "flag": "flag{mem_wait_ok}", "summary": "ok", "next_steps": ""},
        )
        coord = Coordinator(load_config(self.config_path))
        t0 = time.monotonic()
        # Restore memory shortly after run_once starts waiting.
        import threading

        def restore() -> None:
            time.sleep(0.25)
            self._write_meminfo(4096, meminfo)

        th = threading.Thread(target=restore, daemon=True)
        th.start()
        coord.run_once()
        th.join(timeout=2)
        self.assertLess(time.monotonic() - t0, 6)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "solved")

    def test_shipped_and_run3_safety_config_defaults(self) -> None:
        cfg = load_config(HARNESS_DIR / "config.toml")
        self.assertEqual(cfg["sandbox"]["memory"], "2g")
        self.assertEqual(int(cfg["scheduling"]["min_free_mem_mb"]), 2048)
        self.assertEqual(float(cfg["worker"]["timeout_sec"]), 0.0)
        self.assertEqual(common.get_sandbox_config({"sandbox": {}})["memory"], "2g")
        r3_path = HARNESS_DIR.parent / "benchmark" / "2025-quals" / "run3" / "config.toml"
        if r3_path.is_file():
            r3 = load_config(r3_path)
            self.assertEqual(r3["sandbox"]["memory"], "2g")
            self.assertEqual(int(r3["scheduling"]["max_workers"]), 4)
            self.assertEqual(int(r3["scheduling"]["min_free_mem_mb"]), 2048)
            self.assertEqual(float(r3["worker"]["timeout_sec"]), 0.0)
            lim = resolve_attempt_limits(r3, {"attempts": 2, "metadata": {}}, 2)
            self.assertGreater(lim["timeout_sec"], lim["max_wall_sec"])

    # ------------------------------------------------------------------
    # 2. Restart / orphan recovery
    # ------------------------------------------------------------------
    def _seed_run3_robo_status(self, cdir: Path, cid: str) -> Path:
        agent_dir = Path(self.root / "ciscn-sbx-pi-test")
        agent_dir.mkdir(exist_ok=True)
        (agent_dir / "settings.json").write_text("{}", encoding="utf-8")
        old = {
            "id": cid,
            "category": "pwn",
            "name": "robo",
            "title": "robo",
            "description": "old RUN3 shape",
            "difficulty": "hard",
            "wave": 3,
            "points": 0,
            "tags": ["2025-ciscn", "pwn"],
            "interaction": "local",
            "subquestions": [],
            "status": "running",
            "flag": None,
            "flag_verified": False,
            "flag_verified_at": None,
            "flags": [],
            "attempts": 3,
            "max_attempts": None,
            "worker_pid": 99999999,
            "started_at": now_iso(),
            "finished_at": None,
            "elapsed_sec": 1801.91,
            "total_elapsed_sec": 3604.29,
            "container": None,
            "target": None,
            "last_error": "pi timeout after 1800s",
            "last_summary": None,
            "last_next_steps": None,
            "notes_updated_at": None,
            "last_activity_at": None,
            "tokens_total": 500684,
            "metadata": {"interaction": "local"},
            "attempt_history": [
                {
                    "attempt": 2,
                    "started_at": now_iso(),
                    "finished_at": now_iso(),
                    "status": "stuck",
                    "failure_type": "wall_timeout",
                    "last_error": "pi timeout after 1800s",
                    "tokens": 0,
                    "duration_sec": 1800.35,
                    "thinking": "max",
                    "model": "group/opgs",
                    "tokens_total": 356030,
                    "source": "auto_retry",
                },
                {
                    "attempt": 3,
                    "started_at": now_iso(),
                    "finished_at": None,
                    "status": "running",
                    "failure_type": None,
                    "last_error": None,
                    "tokens": 0,
                    "duration_sec": None,
                    "thinking": "max",
                    "model": "group/opgs",
                    "source": "auto_retry",
                },
            ],
            "last_failure_type": "wall_timeout",
            "auto_retry_scheduled": False,
            "last_usage": {
                "input": 0,
                "output": 0,
                "cacheRead": 0,
                "totalTokens": 0,
            },
            "last_budget": {
                "max_tokens_per_attempt": 1250000,
                "max_wall_sec": 1875.0,
            },
            "sandbox_agent_dir": str(agent_dir),
        }
        atomic_write_json(cdir / "status.json", old)
        # Simulate streamed partial usage from the crashed attempt's events.
        logs = self.state / "logs"
        logs.mkdir(parents=True, exist_ok=True)
        (logs / "pwn__robo.events.jsonl").write_text(
            json.dumps(
                {
                    "type": "message_end",
                    "message": {
                        "role": "assistant",
                        "content": [{"type": "text", "text": ""}],
                        "usage": {
                            "input": 918,
                            "output": 16760,
                            "cacheRead": 126976,
                            "totalTokens": 144654,
                        },
                    },
                }
            )
            + "\n",
            encoding="utf-8",
        )
        return agent_dir

    def test_run3_old_shape_recovery_host_crash_and_auto_retry(self) -> None:
        self.write_config(
            scheduling_overrides={
                "auto_retry": True,
                "max_attempts": 4,
                "retry_backoff_sec": 0,
            },
            consult_overrides={"auto_on_exhausted": False},
        )
        cid, cdir, _ = self.make_challenge(category="pwn", name="robo", interaction="local")
        agent_dir = self._seed_run3_robo_status(cdir, cid)
        self.write_fake_control(
            cdir,
            final={
                "status": "solved",
                "flag": "flag{robo_after_crash}",
                "flag_confidence": "high",
                "evidence": "exp/solve.py output",
                "summary": "solved on attempt 4",
                "next_steps": "",
            },
        )
        coord = Coordinator(load_config(self.config_path))
        coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "solved")
        self.assertEqual(st["attempts"], 4)
        self.assertFalse(agent_dir.exists())
        self.assertNotIn("sandbox_agent_dir", st)
        hist = {int(e["attempt"]): e for e in st["attempt_history"]}
        self.assertEqual(hist[3]["failure_type"], "host_crash")
        self.assertIsNotNone(hist[3]["finished_at"])
        self.assertIn("process gone", str(hist[3]["last_error"]))
        self.assertEqual(hist[3]["tokens"], 144654)
        self.assertEqual(hist[2]["failure_type"], "wall_timeout")
        self.assertEqual(hist[3]["tokens_total"], 500684)
        self.assertEqual(st["tokens_total"], 500684 + 30)
        slug = cid.replace("/", "__")
        self.assertTrue((self.state / "results" / f"{slug}.attempt3.json").exists())
        self.assertTrue((self.state / "results" / f"{slug}.attempt4.json").exists())
        result4 = json.loads((self.state / "results" / f"{slug}.json").read_text(encoding="utf-8"))
        self.assertEqual(result4["attempt"], 4)
        events = self.read_events()
        self.assertTrue(any(e.get("event") == "worker_recovered_stale" and e.get("failure_type") == "host_crash" for e in events))

    def test_run3_old_shape_recovery_exhausted_stays_stuck(self) -> None:
        self.write_config(
            scheduling_overrides={
                "auto_retry": True,
                "max_attempts": 3,
                "retry_backoff_sec": 0,
            },
            consult_overrides={"auto_on_exhausted": False},
        )
        cid, cdir, _ = self.make_challenge(category="pwn", name="robo", interaction="local")
        self._seed_run3_robo_status(cdir, cid)
        coord = Coordinator(load_config(self.config_path))
        coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "stuck")
        self.assertEqual(st["attempts"], 3)
        self.assertEqual(st["last_failure_type"], "host_crash")
        self.assertFalse(st["auto_retry_scheduled"])
        self.assertTrue(st["auto_retry_exhausted"])
        self.assertEqual(st.get("last_retry_blocked_reason"), "max_attempts")
        self.assertIn("host crash", str(st["last_error"]))
        self.assertNotEqual(st["last_error"], "pi timeout after 1800s")

    def test_new_attempt_clears_previous_error_fields(self) -> None:
        self.write_config(
            scheduling_overrides={"auto_retry": False},
            consult_overrides={"auto_on_exhausted": False},
        )
        cid, cdir, _ = self.make_challenge(name="clearold", interaction="static")
        st = read_status_path(cdir / "status.json")
        assert st is not None
        st.update(
            {
                "status": "queued",
                "attempts": 1,
                "last_error": "old timeout error",
                "failure_type": "wall_timeout",
                "last_failure_type": "wall_timeout",
                "last_summary": "old summary",
                "last_next_steps": "old next",
                "last_usage": {"input": 1, "output": 2, "totalTokens": 3},
                "last_result_file": "/tmp/old.json",
                "attempt_history": [
                    {
                        "attempt": 1,
                        "started_at": now_iso(),
                        "finished_at": now_iso(),
                        "status": "stuck",
                        "failure_type": "wall_timeout",
                        "tokens": 3,
                    }
                ],
            }
        )
        atomic_write_json(cdir / "status.json", st)
        self.write_fake_control(cdir, mode="sleep")
        coord = Coordinator(load_config(self.config_path))
        self.assertEqual(coord.schedule(), 1)
        try:
            st = read_status_path(cdir / "status.json")
            assert st is not None
            self.assertEqual(st["status"], "running")
            self.assertEqual(st["attempts"], 2)
            self.assertIsNone(st.get("last_error"))
            self.assertIsNone(st.get("failure_type"))
            self.assertIsNone(st.get("last_failure_type"))
            self.assertIsNone(st.get("last_summary"))
            self.assertIsNone(st.get("last_next_steps"))
            self.assertIsNone(st.get("last_usage"))
            self.assertIsNone(st.get("last_result_file"))
            self.assertEqual(len(st["attempt_history"]), 2)
            self.assertEqual(st["attempt_history"][0]["failure_type"], "wall_timeout")
            self.assertEqual(st["attempt_history"][1]["status"], "running")
        finally:
            coord._kill_worker(cid, "test cleanup")
            coord.monitor_children()

    # ------------------------------------------------------------------
    # 3. Partial usage on timeout / kill
    # ------------------------------------------------------------------
    def test_worker_timeout_preserves_partial_usage(self) -> None:
        self.write_config(
            worker_overrides={"timeout_sec": 0.5, "max_wall_sec": 0, "max_tokens_per_attempt": 0},
            consult_overrides={"auto_on_exhausted": False},
        )
        cid, cdir, _ = self.make_challenge(name="partialto", interaction="static")
        self.write_fake_control(
            cdir,
            mode="usage_then_sleep",
            usage={"input": 120, "output": 80, "cacheRead": 5, "totalTokens": 205},
        )
        rc = worker.run_challenge(load_config(self.config_path), cid)
        self.assertEqual(rc, 1)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "stuck")
        self.assertIn("pi timeout", st["last_error"])
        self.assertEqual(st["tokens_total"], 205)
        self.assertEqual(st["last_usage"]["totalTokens"], 205)
        result = json.loads((self.state / "results" / "crypto__partialto.json").read_text(encoding="utf-8"))
        self.assertTrue(result["timed_out"])
        self.assertEqual(result["usage"]["totalTokens"], 205)
        self.assertTrue(result["usage_partial"])
        h = st["attempt_history"][-1]
        self.assertEqual(h["tokens"], 205)
        self.assertEqual(h["tokens_total"], 205)

    def test_coordinator_stall_kill_preserves_partial_usage(self) -> None:
        self.write_config(
            worker_overrides={"stall_sec": 0.5, "timeout_sec": 30},
            scheduling_overrides={
                "auto_retry": False,
                "requeue_stuck_on_wave3": False,
                "max_attempts": 1,
            },
            consult_overrides={"auto_on_exhausted": False},
        )
        cid, cdir, _ = self.make_challenge(name="partialstall", interaction="static")
        self.write_fake_control(
            cdir,
            mode="usage_then_sleep",
            usage={"input": 200, "output": 100, "cacheRead": 21, "totalTokens": 321},
        )
        coord = Coordinator(load_config(self.config_path))
        coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "stuck")
        self.assertIn("worker stalled", st["last_error"])
        self.assertEqual(st["tokens_total"], 321)
        self.assertEqual(st["last_usage"]["totalTokens"], 321)
        result = json.loads((self.state / "results" / "crypto__partialstall.json").read_text(encoding="utf-8"))
        self.assertEqual(result["reason"], "stall")
        self.assertEqual(result["usage"]["totalTokens"], 321)
        hist = st["attempt_history"][-1]
        self.assertEqual(hist["failure_type"], "stall")
        self.assertEqual(hist["tokens"], 321)
        self.assertEqual(hist["tokens_total"], 321)

    # ------------------------------------------------------------------
    # 4. Metadata budget overrides + timeout/wall relationship
    # ------------------------------------------------------------------
    def test_metadata_budget_overrides_worker_and_coordinator(self) -> None:
        self.write_config(
            worker_overrides={"timeout_sec": 20, "max_wall_sec": 0, "max_tokens_per_attempt": 0},
            consult_overrides={"auto_on_exhausted": False},
        )
        # metadata timeout_sec overrides config timeout (0.5s vs 20s).
        cid, cdir, _ = self.make_challenge(
            name="metato",
            interaction="static",
            metadata={"timeout_sec": 0.5, "max_wall_sec": 0},
        )
        self.write_fake_control(cdir, mode="sleep")
        t0 = time.monotonic()
        rc = worker.run_challenge(load_config(self.config_path), cid)
        self.assertEqual(rc, 1)
        self.assertLess(time.monotonic() - t0, 5)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertIn("pi timeout after 0.5s", st["last_error"])
        result = json.loads((self.state / "results" / "crypto__metato.json").read_text(encoding="utf-8"))
        self.assertAlmostEqual(result["effective_budget"]["timeout_sec"], 0.5)

        # metadata max_wall_sec overrides config max_wall_sec=0.
        cid2, cdir2, _ = self.make_challenge(
            name="metawall",
            interaction="static",
            metadata={"max_wall_sec": 0.5, "timeout_sec": 0},
        )
        self.write_fake_control(cdir2, mode="sleep")
        t0 = time.monotonic()
        rc = worker.run_challenge(load_config(self.config_path), cid2)
        self.assertEqual(rc, 1)
        self.assertLess(time.monotonic() - t0, 5)
        st2 = read_status_path(cdir2 / "status.json")
        assert st2 is not None
        self.assertIn("wall budget", st2["last_error"])
        result2 = json.loads((self.state / "results" / "crypto__metawall.json").read_text(encoding="utf-8"))
        self.assertAlmostEqual(result2["effective_budget"]["max_wall_sec"], 0.5)
        self.assertGreater(result2["effective_budget"]["timeout_sec"], 0.5)

        # metadata max_attempts overrides config max_attempts=3.
        self.write_config(
            scheduling_overrides={
                "auto_retry": True,
                "max_attempts": 3,
                "retry_backoff_sec": 0,
            },
            consult_overrides={"auto_on_exhausted": False},
        )
        cid3, cdir3, _ = self.make_challenge(
            name="metaatt",
            interaction="static",
            metadata={"max_attempts": 1},
        )
        # Ensure it is metadata (not only the mirrored status field) driving the limit.
        st3 = read_status_path(cdir3 / "status.json")
        assert st3 is not None
        st3["max_attempts"] = None
        atomic_write_json(cdir3 / "status.json", st3)
        self.write_fake_control(
            cdir3,
            final={"status": "stuck", "summary": "still stuck", "next_steps": "none"},
        )
        coord = Coordinator(load_config(self.config_path))
        self.assertEqual(coord.effective_max_attempts(read_status_path(cdir3 / "status.json") or {}), 1)
        coord.run_once()
        st3 = read_status_path(cdir3 / "status.json")
        assert st3 is not None
        self.assertEqual(st3["attempts"], 1)
        self.assertTrue(st3["auto_retry_exhausted"])

    def test_timeout_auto_is_above_soft_wall_budget_even_with_multiplier(self) -> None:
        cfg = load_config(self.config_path)
        cfg["worker"] = {
            "timeout_sec": 0,
            "hard_timeout_grace_sec": 45,
            "max_wall_sec": 1500,
            "max_tokens_per_attempt": 1000000,
            "coordinator_grace_sec": 3,
        }
        cfg["scheduling"] = {"budget_multiplier_per_attempt": 1.25}
        for attempt in (1, 2, 3, 4):
            lim = resolve_attempt_limits(cfg, {"attempts": attempt, "metadata": {}}, attempt)
            self.assertTrue(lim["timeout_auto"])
            self.assertAlmostEqual(lim["max_wall_sec"], 1500 * (1.25 ** (attempt - 1)))
            self.assertAlmostEqual(lim["timeout_sec"], lim["max_wall_sec"] + 45)
            self.assertGreater(lim["timeout_sec"], lim["max_wall_sec"])

        # Legacy explicit timeout_sec remains honored (compatibility).
        cfg["worker"]["timeout_sec"] = 1800
        lim_legacy = resolve_attempt_limits(cfg, {"attempts": 2, "metadata": {}}, 2)
        self.assertFalse(lim_legacy["timeout_auto"])
        self.assertEqual(lim_legacy["timeout_sec"], 1800.0)

        # Integration: timeout_sec=0 auto means the soft wall budget fires first.
        self.write_config(
            worker_overrides={
                "timeout_sec": 0,
                "hard_timeout_grace_sec": 3,
                "max_wall_sec": 0.4,
                "max_tokens_per_attempt": 0,
            },
            consult_overrides={"auto_on_exhausted": False},
        )
        cid, cdir, _ = self.make_challenge(name="autorel", interaction="static")
        self.write_fake_control(cdir, mode="sleep")
        rc = worker.run_challenge(load_config(self.config_path), cid)
        self.assertEqual(rc, 1)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertIn("wall budget", st["last_error"])
        result = json.loads((self.state / "results" / "crypto__autorel.json").read_text(encoding="utf-8"))
        self.assertFalse(result["timed_out"])
        self.assertIn("wall budget", result["budget_exceeded"])
        self.assertGreater(result["effective_budget"]["timeout_sec"], result["effective_budget"]["max_wall_sec"])

    # ------------------------------------------------------------------
    # 5. Flag confidence / wrapping review
    # ------------------------------------------------------------------
    def test_low_confidence_flag_goes_needs_review_and_ops_confirms(self) -> None:
        self.write_config(
            scheduling_overrides={"auto_retry": False, "max_attempts": 2},
            consult_overrides={"auto_on_exhausted": False},
        )
        cid, cdir, _ = self.make_challenge(name="lowconf", interaction="static")
        self.write_fake_control(
            cdir,
            final={
                "status": "solved",
                "flag": "flag{guess}",
                "flag_confidence": "low",
                "evidence": "password string in dist/readme.txt",
                "summary": "only found a plaintext password",
                "next_steps": "confirm flag format",
            },
        )
        coord = Coordinator(load_config(self.config_path))
        coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "needs_review")
        self.assertIn("manual review", st["last_error"])
        item = st["flags"][0]
        self.assertEqual(item["flag"], "flag{guess}")
        self.assertEqual(item["flag_confidence"], "low")
        self.assertEqual(item["confidence"], "low")
        self.assertIn("password string", item["evidence"])
        self.assertTrue(item.get("needs_review"))
        self.assertEqual(item.get("review_status"), "pending")
        ledger = read_jsonl(self.state / "flags.jsonl")
        rec = [r for r in ledger if r.get("challenge_id") == cid][-1]
        self.assertTrue(rec["valid"])
        self.assertEqual(rec["confidence"], "low")
        self.assertIn("password string", rec["evidence"])
        rc, pending, _ = self.run_ops("pending")
        self.assertEqual(rc, 0)
        review = [p for p in pending if p.get("type") == "needs_review" and p.get("challenge_id") == cid]
        self.assertEqual(len(review), 1)
        self.assertEqual(review[0]["flag"], "flag{guess}")
        self.assertEqual(review[0]["confidence"], "low")
        self.assertIn("password string", review[0]["evidence"])

        # Human confirms via ops.py flag-result --ok -> solved.
        rc, payload, _ = self.run_ops(
            "flag-result", "--challenge", cid, "--sub", "main", "--flag", "flag{guess}", "--ok"
        )
        self.assertEqual(rc, 0)
        self.assertEqual(payload["status"], "solved")
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "solved")
        item = st["flags"][0]
        self.assertTrue(item["platform_verified"])
        self.assertFalse(item.get("needs_review"))

    def test_suspected_wrapped_rejected_plaintext_goes_needs_review(self) -> None:
        self.write_config(
            scheduling_overrides={"auto_retry": False, "max_attempts": 2},
            consult_overrides={"auto_on_exhausted": False},
        )
        cid, cdir, _ = self.make_challenge(category="rev", name="babygame", interaction="static")
        append_jsonl(
            self.state / "flags.jsonl",
            {
                "ts": now_iso(),
                "challenge_id": cid,
                "category": "rev",
                "name": "babygame",
                "sub_id": "main",
                "sub_name": "main",
                "flag": "wOW~youAregrEaT!",
                "valid": False,
                "reason": "flag does not match configured format",
                "source": "worker",
            },
        )
        self.write_fake_control(
            cdir,
            final={
                "status": "solved",
                "flag": "flag{wOW~youAregrEaT!}",
                "flag_confidence": "high",
                "evidence": "in-game acceptance string wrapped with flag{}",
                "summary": "wrapped plaintext",
                "next_steps": "",
            },
        )
        coord = Coordinator(load_config(self.config_path))
        coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "needs_review")
        self.assertNotEqual(st["status"], "solved")
        item = st["flags"][0]
        self.assertTrue(item.get("needs_review"))
        self.assertIn("wraps previously rejected", str(item.get("review_reason")))
        rc, pending, _ = self.run_ops("pending")
        self.assertEqual(rc, 0)
        self.assertTrue(any(p.get("type") == "needs_review" and p.get("challenge_id") == cid for p in pending))
        # Human rejects via ops.py flag-result --fail -> stuck.
        rc, payload, _ = self.run_ops(
            "flag-result", "--challenge", cid, "--sub", "main", "--flag", "flag{wOW~youAregrEaT!}", "--fail", "--reason", "wrapped plaintext"
        )
        self.assertEqual(rc, 0)
        self.assertEqual(payload["status"], "stuck")
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "stuck")
        self.assertFalse(st["flags"][0]["verified"])


if __name__ == "__main__":
    unittest.main()
