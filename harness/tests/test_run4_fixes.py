"""Offline regression tests for RUN4 fixes (status race, in-flight tools, prompts)."""

from __future__ import annotations

import json
import sys
import threading
import time
import unittest
from pathlib import Path
from typing import Any

HARNESS_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HARNESS_DIR))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_harness  # noqa: E402, F401
import test_rpc  # noqa: E402
from common import (  # noqa: E402
    append_activity,
    atomic_write_json,
    challenge_dir,
    inspect_activity,
    load_config,
    now_iso,
    read_jsonl,
    read_status_path,
    update_status,
    update_status_runtime,
)
from coordinator import Coordinator  # noqa: E402
import worker  # noqa: E402


class Run4PromptAndConfigTests(test_harness.HarnessTestBase):
    def test_prompts_forbid_direct_status_edits_and_keep_final_json_contract(self) -> None:
        cid, cdir, st = self.make_challenge(category="pwn", name="promptcheck", interaction="static")
        cfg = load_config(self.config_path)
        full = worker.build_full_prompt(cfg, st, cdir)
        minimal = worker.build_minimal_prompt(st, cdir, cfg=cfg)
        for prompt in (full, minimal):
            self.assertNotIn("Edit status.json in place", prompt)
            self.assertNotIn("Update `status.json`", prompt)
            self.assertNotIn("write candidate flags in \"flags\"", prompt)
            self.assertNotIn("write candidate flags to `status.json`", prompt)
            self.assertIn("do not edit", prompt.lower())
            self.assertIn("status.json", prompt)
            self.assertIn("JSON", prompt)
        # Playbooks must not instruct writing status.json directly either.
        prompts_dir = Path(worker.__file__).resolve().parent / "prompts"
        for name in ("base.md", "crypto.md", "pwn.md", "rev.md", "web.md", "ml.md", "forensics.md"):
            text = (prompts_dir / name).read_text(encoding="utf-8")
            self.assertNotIn("Edit status.json in place", text, name)
            self.assertNotIn("Update `status.json`", text, name)
            self.assertNotIn("write candidate flags to `status.json`", text, name)
            self.assertNotIn("write candidate flag(s) to `status.json`", text, name)
            self.assertNotIn("Record verified flags in `status.json`", text, name)
        pwn = (prompts_dir / "pwn.md").read_text(encoding="utf-8")
        self.assertIn("remote libc", pwn.lower())
        self.assertNotIn("2.42", pwn)
        self.assertNotIn("robo", pwn.lower())

    def test_shipped_default_inflight_tool_max_is_raised(self) -> None:
        cfg = load_config()
        self.assertEqual(int(cfg["worker"]["inflight_tool_max_sec"]), 600)
        self.assertEqual(int(cfg["orchestrator"]["inflight_tool_max_sec"]), 600)


class Run4StatusRaceTests(test_harness.HarnessTestBase):
    def test_runtime_update_only_touches_runtime_fields_and_protects_business(self) -> None:
        cid, cdir, _ = self.make_challenge(name="runtimeprotect", interaction="static")
        st = read_status_path(cdir / "status.json")
        assert st is not None
        st["status"] = "solved"
        st["flag"] = "flag{business_safe}"
        st["flags"] = [
            {
                "id": "main",
                "name": "main",
                "flag": "flag{business_safe}",
                "verified": True,
                "verified_at": now_iso(),
                "flag_confidence": "high",
                "evidence": "unit",
            }
        ]
        st["business_marker"] = "keep-me"
        atomic_write_json(cdir / "status.json", st)

        def heartbeat(s: dict[str, Any]) -> None:
            # Even a buggy runtime mutator attempting to alter business fields
            # must not clobber them through update_status_runtime.
            s["phase"] = "tool_running"
            s["heartbeat_at"] = now_iso()
            s["tokens_total"] = 123
            s["status"] = "running"
            s["flag"] = "flag{clobbered}"
            s["flags"] = []
            s["verified"] = True

        updated = update_status_runtime(self.cfg, cid, heartbeat)
        self.assertEqual(updated["status"], "solved")
        self.assertEqual(updated["flag"], "flag{business_safe}")
        self.assertEqual(updated["business_marker"], "keep-me")
        self.assertEqual(len(updated["flags"]), 1)
        self.assertTrue(updated["flags"][0]["verified"])
        self.assertEqual(updated["phase"], "tool_running")
        self.assertEqual(updated["tokens_total"], 123)
        persisted = read_status_path(cdir / "status.json")
        assert persisted is not None
        self.assertEqual(persisted["status"], "solved")
        self.assertEqual(persisted["flag"], "flag{business_safe}")
        self.assertTrue(persisted["flags"][0]["verified"])
        self.assertEqual(persisted["business_marker"], "keep-me")

    def test_concurrent_external_status_write_survives_heartbeats(self) -> None:
        cid, cdir, _ = self.make_challenge(name="concurrentstatus", interaction="static")
        stop = threading.Event()
        errors: list[str] = []

        def heartbeat_loop() -> None:
            try:
                i = 0
                while not stop.is_set() and i < 120:
                    i += 1
                    update_status_runtime(
                        self.cfg,
                        cid,
                        lambda s, _i=i: (
                            s.__setitem__("phase", "tool_running"),
                            s.__setitem__("heartbeat_at", now_iso()),
                            s.__setitem__("last_activity_at", now_iso()),
                            s.__setitem__("tokens_total", int(s.get("tokens_total") or 0) + 1),
                        ),
                    )
                    time.sleep(0.002)
            except Exception as exc:  # pragma: no cover - surfaced in assertion
                errors.append(f"heartbeat: {exc!r}")

        def external_agent_writer() -> None:
            try:
                for n in range(40):
                    sp = cdir / "status.json"
                    try:
                        data = json.loads(sp.read_text(encoding="utf-8"))
                    except Exception:
                        data = {}
                    data.update(
                        {
                            "status": "solved",
                            "flag": "flag{concurrent_ok}",
                            "flags": [
                                {
                                    "id": "main",
                                    "name": "main",
                                    "flag": "flag{concurrent_ok}",
                                    "verified": False,
                                    "flag_confidence": "high",
                                    "evidence": f"external write {n}",
                                }
                            ],
                            "business_marker": "external",
                        }
                    )
                    tmp = sp.with_name(f".status.agent.{n}")
                    tmp.write_text(json.dumps(data), encoding="utf-8")
                    tmp.replace(sp)
                    time.sleep(0.003)
            except Exception as exc:  # pragma: no cover
                errors.append(f"external: {exc!r}")

        th1 = threading.Thread(target=heartbeat_loop)
        th2 = threading.Thread(target=external_agent_writer)
        th1.start()
        th2.start()
        th2.join(timeout=5)
        stop.set()
        th1.join(timeout=5)
        self.assertEqual(errors, [])
        # One final heartbeat after the external writer finished must preserve
        # the business fields from disk.
        update_status_runtime(
            self.cfg,
            cid,
            lambda s: (s.__setitem__("phase", "waiting_model"), s.__setitem__("heartbeat_at", now_iso())),
        )
        persisted = read_status_path(cdir / "status.json")
        assert persisted is not None
        self.assertEqual(persisted["status"], "solved")
        self.assertEqual(persisted["flag"], "flag{concurrent_ok}")
        self.assertEqual(persisted["business_marker"], "external")
        self.assertEqual(persisted["flags"][0]["flag"], "flag{concurrent_ok}")
        self.assertFalse(persisted["flags"][0]["verified"])
        self.assertEqual(persisted["phase"], "waiting_model")


class Run4RpcTests(test_rpc.RpcTestBase):
    def test_worker_heartbeat_does_not_overwrite_agent_direct_status_write(self) -> None:
        self.write_rpc_config(
            worker_overrides={
                "rpc_enabled": True,
                "heartbeat_interval_sec": 0.05,
                "heartbeat_activity_sec": 0.05,
                "status_update_interval_sec": 0.05,
                "timeout_sec": 20,
                "wrapup_grace_sec": 2,
            }
        )
        cid, cdir, _ = self.make_challenge(name="statusrace", interaction="static")
        self.write_rpc_control(
            cdir,
            mode="status_race",
            race_flag="flag{race_ok}",
            hold_sec=0.7,
            final={"status": "solved", "flag": "flag{race_ok}", "summary": "race solved", "next_steps": ""},
        )
        done = threading.Event()
        result: dict[str, Any] = {}

        def run() -> None:
            try:
                result["rc"] = worker.run_challenge(self.cfg, cid)
            finally:
                done.set()

        th = threading.Thread(target=run, daemon=True)
        th.start()
        seen_solved = False
        regressed = False
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline and not done.is_set():
            st = read_status_path(cdir / "status.json")
            if st and st.get("status") == "solved":
                seen_solved = True
                if st.get("flag") != "flag{race_ok}" or st.get("business_marker") != "must_survive_heartbeat":
                    regressed = True
            elif seen_solved and st and st.get("status") == "running":
                regressed = True
            time.sleep(0.015)
        th.join(timeout=8)
        self.assertEqual(result.get("rc"), 0)
        self.assertTrue(seen_solved, "agent-written solved status was never observed mid-run")
        self.assertFalse(regressed, "heartbeat clobbered solved/flag/business_marker during run")
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "solved")
        self.assertEqual(st["flag"], "flag{race_ok}")
        self.assertFalse(st["flags"][0]["verified"])
        self.assertEqual(st["business_marker"], "must_survive_heartbeat")
        self.assertEqual(st["phase"], "finished")
        activity = read_jsonl(cdir / "activity.jsonl")
        self.assertTrue(any(a.get("kind") == "tool" and a.get("phase") == "update" for a in activity))

    def test_inspect_activity_update_refreshes_tool_last_activity(self) -> None:
        cid, cdir, _ = self.make_challenge(name="activityupdate", interaction="static")
        now = time.time()
        old = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(now - 500))
        recent = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(now - 5))
        records = [
            {"ts": old, "kind": "tool", "tool": "bash", "phase": "start", "tool_call_id": "c1", "summary": "long"},
            {"ts": recent, "kind": "tool", "tool": "bash", "phase": "update", "tool_call_id": "c1", "summary": "progress"},
        ]
        (cdir / "activity.jsonl").write_text(
            "\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8"
        )
        info = inspect_activity(cdir, since=now - 1000)
        self.assertTrue(info["in_flight"])
        self.assertAlmostEqual(info["oldest_inflight_start_age"], 500, delta=10)
        self.assertAlmostEqual(info["oldest_inflight_silence_age"], 5, delta=10)
        self.assertAlmostEqual(info["oldest_inflight_age"], 5, delta=10)
        self.assertEqual(info["open_tools"], 1)
        # End record clears in-flight even after updates.
        with (cdir / "activity.jsonl").open("a", encoding="utf-8") as f:
            f.write(json.dumps({"ts": now_iso(), "kind": "tool", "tool": "bash", "phase": "end", "tool_call_id": "c1", "summary": "done"}) + "\n")
        info2 = inspect_activity(cdir, since=now - 1000)
        self.assertFalse(info2["in_flight"])
        self.assertIsNone(info2["oldest_inflight_age"])

    def test_coordinator_long_tool_updates_not_mistaken_for_stall(self) -> None:
        self.write_rpc_config(
            worker_overrides={
                "rpc_enabled": True,
                "stall_sec": 100,
                "inflight_tool_max_sec": 0.6,
                "timeout_sec": 20,
                "wrapup_grace_sec": 0.5,
                "status_update_interval_sec": 0.05,
            },
            scheduling_overrides={"kill_on_stall": True, "poll_interval_sec": 0.05},
            consult_overrides={"auto_on_exhausted": False},
        )
        cid, cdir, _ = self.make_challenge(name="longupd", interaction="static")
        self.write_rpc_control(
            cdir,
            mode="long_tool_updates",
            tool_duration=1.0,
            update_interval=0.08,
            final={"status": "solved", "flag": "flag{long_tool_ok}", "summary": "done", "next_steps": ""},
        )
        coord = Coordinator(self.cfg)
        t0 = time.monotonic()
        coord.run_once()
        self.assertLess(time.monotonic() - t0, 6.0)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "solved")
        self.assertEqual(st["flag"], "flag{long_tool_ok}")
        self.assertFalse(any(e.get("event") == "worker_stalled" for e in self.read_events()))
        self.assertTrue(any(a.get("kind") == "tool" and a.get("phase") == "update" for a in read_jsonl(cdir / "activity.jsonl")))

    def test_coordinator_inflight_tool_without_any_events_stalls(self) -> None:
        self.write_rpc_config(
            worker_overrides={
                "rpc_enabled": True,
                "stall_sec": 100,
                "inflight_tool_max_sec": 0.4,
                "timeout_sec": 20,
                "wrapup_grace_sec": 0.3,
                "status_update_interval_sec": 0.05,
            },
            scheduling_overrides={"kill_on_stall": True, "poll_interval_sec": 0.05},
            consult_overrides={"auto_on_exhausted": False},
        )
        cid, cdir, _ = self.make_challenge(name="toolhang", interaction="static")
        self.write_rpc_control(cdir, mode="tool_hang")
        coord = Coordinator(self.cfg)
        t0 = time.monotonic()
        coord.run_once()
        self.assertLess(time.monotonic() - t0, 6.0)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "stuck")
        self.assertIn("in-flight tool", st["last_error"])
        self.assertIn("inflight_tool_max_sec", st["last_error"])
        self.assertEqual(st["last_failure_type"], "stall")
        self.assertTrue(any(e.get("event") == "worker_stalled" for e in self.read_events()))

    def test_wrapup_grace_extends_while_tool_keeps_updating(self) -> None:
        self.write_rpc_config(
            worker_overrides={
                "rpc_enabled": True,
                "max_wall_sec": 0.2,
                "max_tokens_per_attempt": 0,
                "timeout_sec": 10,
                "wrapup_grace_sec": 0.3,
                "heartbeat_interval_sec": 0.1,
                "status_update_interval_sec": 0.05,
            },
            consult_overrides={"auto_on_exhausted": False},
        )
        cid, cdir, _ = self.make_challenge(name="wrapuptool", interaction="static")
        self.write_rpc_control(
            cdir,
            mode="long_tool_updates",
            tool_duration=0.9,
            update_interval=0.06,
            final={"status": "solved", "flag": "flag{wrapped_tool}", "summary": "finished after tool", "next_steps": ""},
        )
        t0 = time.monotonic()
        rc = worker.run_challenge(self.cfg, cid)
        self.assertLess(time.monotonic() - t0, 5.0)
        self.assertEqual(rc, 0)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "solved")
        self.assertEqual(st["flag"], "flag{wrapped_tool}")
        result = json.loads((self.state / "results" / "crypto__wrapuptool.json").read_text(encoding="utf-8"))
        self.assertTrue(result["wrapup"]["triggered"])
        self.assertTrue(result["wrapup"]["completed"])
        self.assertTrue(result["wrapup"]["recovered_with_flag"])
        self.assertFalse(result["wrapup"]["timed_out"])
        self.assertTrue(result["wrapup"]["sent"])
        w = st.get("wrapup") if isinstance(st.get("wrapup"), dict) else {}
        self.assertGreaterEqual(int(w.get("deadline_extended") or 0), 1)

    def test_coordinator_sync_wrapup_deadline_with_tool_activity(self) -> None:
        cid, cdir, _ = self.make_challenge(name="wrapsync", interaction="static")
        coord = Coordinator(self.cfg)
        now = time.time()
        now_m = time.monotonic()
        try:
            from datetime import datetime, timedelta, timezone

            fut = (
                datetime.now(timezone.utc).astimezone() + timedelta(seconds=5)
            ).isoformat(timespec="seconds")
        except Exception:  # pragma: no cover
            fut = now_iso()
        append_activity(
            self.cfg,
            cid,
            "tool",
            "progress",
            tool="bash",
            phase="update",
            tool_call_id="t1",
            update=False,
        )
        # Worker-reported extended deadline must extend the coordinator deadline.
        st = {
            "started_at": now_iso(),
            "phase": "wrapping_up",
            "wrapup": {"deadline": fut, "deadline_extended": 2},
            "last_tool_event_at": now_iso(),
        }
        child = {
            "started_epoch": now - 5,
            "wrapup_requested": "stall",
            "wrapup_deadline": now_m + 0.1,
        }
        coord._sync_wrapup_deadline(cid, child, st, now_m, 0.3)
        self.assertGreater(child["wrapup_deadline"], now_m + 3.0)
        # Activity fallback also extends when status deadline has not been flushed.
        child2 = {
            "started_epoch": now - 5,
            "wrapup_requested": "stall",
            "wrapup_deadline": now_m + 0.1,
        }
        st2 = {"started_at": now_iso(), "phase": "wrapping_up", "last_tool_event_at": now_iso()}
        coord._sync_wrapup_deadline(cid, child2, st2, now_m, 0.5)
        self.assertGreater(child2["wrapup_deadline"], now_m + 0.5)

    def test_coordinator_wrapup_with_running_tool_updates_completes(self) -> None:
        self.write_rpc_config(
            worker_overrides={
                "rpc_enabled": True,
                "max_wall_sec": 0.2,
                "max_tokens_per_attempt": 0,
                "stall_sec": 100,
                "inflight_tool_max_sec": 10,
                "timeout_sec": 10,
                "coordinator_grace_sec": 5,
                "wrapup_grace_sec": 0.2,
                "heartbeat_interval_sec": 0.1,
                "status_update_interval_sec": 0.05,
            },
            scheduling_overrides={"kill_on_stall": True, "poll_interval_sec": 0.05},
            consult_overrides={"auto_on_exhausted": False},
        )
        cid, cdir, _ = self.make_challenge(name="coordwrapuptool", interaction="static")
        self.write_rpc_control(
            cdir,
            mode="long_tool_updates",
            tool_duration=1.2,
            update_interval=0.08,
            final={"status": "solved", "flag": "flag{coord_wrapped_tool}", "summary": "coord wrap synced", "next_steps": ""},
        )
        coord = Coordinator(self.cfg)
        t0 = time.monotonic()
        coord.run_once()
        self.assertLess(time.monotonic() - t0, 7.0)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "solved")
        self.assertEqual(st["flag"], "flag{coord_wrapped_tool}")
        events = self.read_events()
        self.assertTrue(any(e.get("event") == "worker_wrapup_started" for e in events))
        self.assertFalse(any(e.get("event") == "worker_wrapup_timeout" for e in events))
        result = json.loads((self.state / "results" / "crypto__coordwrapuptool.json").read_text(encoding="utf-8"))
        self.assertTrue(result["wrapup"]["recovered_with_flag"])


if __name__ == "__main__":
    unittest.main()
