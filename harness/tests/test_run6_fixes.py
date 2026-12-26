"""Offline RUN6 regression tests: blocked preflight status, target lease
auto-renew/TTL alignment, active worker consult requests + steer, ctl set,
consult refusal rewrite retries, and optional broker semantic rewrite.

All models/pi/docker are fake scripts; no real tokens/network/docker.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import sqlite3
import stat
import sys
import threading
import time
import unittest
from pathlib import Path
from typing import Any

HARNESS_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HARNESS_DIR))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import consult  # noqa: E402
import test_control_plane  # noqa: E402
import test_harness  # noqa: E402
import test_rpc  # noqa: E402
from common import (  # noqa: E402
    atomic_write_json,
    challenge_dir,
    load_config,
    now_iso,
    now_ts,
    read_jsonl,
    read_knowledge,
    read_status_path,
    steer_queue_path,
    update_status,
    worker_consult_path,
)
from coordinator import Coordinator  # noqa: E402


class Run6BlockedTests(test_harness.HarnessTestBase):
    def _script(self, name: str, body: str) -> Path:
        p = self.root / name
        p.write_text("#!/usr/bin/env python3\n" + body, encoding="utf-8")
        p.chmod(p.stat().st_mode | stat.S_IXUSR)
        return p

    def test_blocked_worker_no_retry_no_consult_monitor_and_unblock(self) -> None:
        calls = self.root / "consult_calls.log"
        script = self._script(
            "fake_consult_blocked.py",
            "import sys\n"
            f"open({str(calls)!r}, 'a').write('called\\n')\n"
            "print('THIS SHOULD NOT BE CALLED')\n",
        )
        self.write_config(
            scheduling_overrides={"auto_retry": True, "max_attempts": 3, "retry_backoff_sec": 0},
            consult_overrides={
                "provider": "mock",
                "model": "strong-model",
                "executable": str(script),
                "auto_on_attempt_failure": True,
                "first_consult_after_failed_attempts": 1,
                "failed_attempts_between_consults": 1,
                "max_consult_rounds": 2,
                "extra_attempts_per_consult": 1,
                "timeout_sec": 5,
            },
        )
        cid, cdir, _ = self.make_challenge(name="blocked1", interaction="static")
        self.write_fake_control(
            cdir,
            final={
                "status": "blocked",
                "blocked_reason": "missing_runtime_data",
                "summary": "binary expects ./data deployment files that are absent",
                "next_steps": "provide deployment data or mark needs_review",
            },
        )
        coord = Coordinator(load_config(self.config_path))
        coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "blocked")
        self.assertEqual(st["blocked_reason"], "missing_runtime_data")
        self.assertEqual(st["attempts"], 1)
        self.assertEqual(st["last_failure_type"], "blocked")
        self.assertTrue(st.get("finished_at"))
        self.assertFalse(st.get("auto_retry_scheduled"))
        hist = st.get("attempt_history") or []
        self.assertTrue(hist)
        self.assertEqual(hist[-1]["status"], "blocked")
        self.assertEqual(hist[-1]["blocked_reason"], "missing_runtime_data")
        events = self.read_events()
        self.assertFalse(any(e.get("event") == "challenge_requeued" for e in events))
        self.assertFalse(any(e.get("event") == "consult_request_created" for e in events))
        self.assertFalse(calls.exists())

        # Monitor reports blocked alert; ops pending includes blocked.
        cfg = load_config(self.config_path)
        import monitor

        digest, _ = monitor.compute_digest(cfg, {}, initial=True)
        blocked_alerts = digest["alerts"].get("blocked") or []
        self.assertTrue(any(a.get("challenge_id") == cid for a in blocked_alerts))
        a = [x for x in blocked_alerts if x.get("challenge_id") == cid][0]
        self.assertEqual(a["type"], "blocked")
        self.assertEqual(a["blocked_reason"], "missing_runtime_data")
        self.assertIn("ctl unblock", a["suggestion"])
        self.assertNotIn(cid, [x.get("challenge_id") for x in digest["alerts"].get("stuck") or []])
        rc, pending, _ = self.run_ops("pending")
        self.assertEqual(rc, 0)
        blocked_items = [x for x in pending if x.get("type") == "blocked"]
        self.assertTrue(any(x.get("challenge_id") == cid for x in blocked_items))
        item = [x for x in blocked_items if x.get("challenge_id") == cid][0]
        self.assertEqual(item["blocked_reason"], "missing_runtime_data")

        # ctl unblock recovers to queued with blocked_history + audit.
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = test_control_plane.ctl.main(
                ["--config", str(self.config_path), "unblock", "--challenge", cid, "--reason", "data supplied"]
            )
        self.assertEqual(code, 0)
        payload = json.loads(buf.getvalue())
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["action"], "unblock")
        self.assertEqual(payload["previous_status"], "blocked")
        self.assertEqual(payload["previous_blocked_reason"], "missing_runtime_data")
        self.assertEqual(payload["status"], "queued")
        st2 = read_status_path(cdir / "status.json")
        assert st2 is not None
        self.assertIsNone(st2.get("blocked_reason"))
        self.assertEqual(st2["status"], "queued")
        self.assertTrue(st2.get("blocked_history"))
        audits = read_jsonl(cfg["paths"]["state_dir"] and self.state / "control" / "actions.jsonl")
        self.assertTrue(any(a.get("command") == "unblock" and a["result"].get("ok") for a in audits))
        events2 = self.read_events()
        self.assertTrue(any(e.get("event") == "challenge_unblocked" for e in events2))

    def test_blocked_reason_variants_and_legacy_stuck_unaffected(self) -> None:
        self.write_config(
            scheduling_overrides={"auto_retry": False},
            consult_overrides={"auto_on_exhausted": False},
        )
        # Worker structured result with missing_oracle maps to blocked.
        cid, cdir, _ = self.make_challenge(name="blockedoracle", interaction="static")
        self.write_fake_control(
            cdir,
            final={"status": "stuck", "blocked_reason": "missing_oracle", "summary": "no oracle endpoint"},
        )
        import worker

        worker.run_challenge(load_config(self.config_path), cid)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "blocked")
        self.assertEqual(st["blocked_reason"], "missing_oracle")
        self.assertEqual(st["last_failure_type"], "blocked")

        # Old stuck status remains stuck and retryable-compatible.
        cid2, cdir2, _ = self.make_challenge(name="legacy_stuck", interaction="static")
        self.write_fake_control(cdir2, final={"status": "stuck", "summary": "dead end", "next_steps": "x"})
        c = Coordinator(load_config(self.config_path))
        c.run_once()
        st2 = read_status_path(cdir2 / "status.json")
        assert st2 is not None
        self.assertEqual(st2["status"], "stuck")
        self.assertEqual(st2["last_failure_type"], "worker_reported_stuck")


class Run6LeaseTests(test_harness.HarnessTestBase):
    def _remote_challenge(self, name: str) -> tuple[str, Path]:
        cid, cdir, _ = self.make_challenge(name=name, interaction="remote")
        update_status(
            load_config(self.config_path),
            cid,
            lambda s: s.__setitem__(
                "target",
                {"host": "10.0.0.9", "port": 8080, "granted_at": now_iso()},
            ),
        )
        return cid, cdir

    def test_default_lease_ttl_covers_wall_and_grace(self) -> None:
        self.write_config(
            worker_overrides={
                "max_wall_sec": 1200,
                "timeout_sec": 0,
                "wrapup_enabled": True,
                "wrapup_grace_sec": 90,
                "coordinator_grace_sec": 45,
            },
            scheduling_overrides={
                "container_ttl_sec": 900,
                "target_lease_ttl_sec": 900,
                "max_container_ttl_sec": 1800,
                "max_target_lease_ttl_sec": 1800,
                "target_lease_autorenew": True,
            },
        )
        cid, _ = self._remote_challenge("leasettl")
        coord = Coordinator(load_config(self.config_path))
        ok, msg, lease = coord.acquire_container(cid, "hyp")
        self.assertTrue(ok, msg)
        assert lease is not None
        self.assertGreaterEqual(lease["ttl_sec"], 1200 + 45)
        # Explicit smaller ttl is still honored.
        cid2, _ = self._remote_challenge("leasettl2")
        ok2, msg2, lease2 = coord.acquire_container(cid2, "hyp", 60)
        self.assertTrue(ok2, msg2)
        assert lease2 is not None
        self.assertEqual(lease2["ttl_sec"], 60)

    def test_lease_renewed_while_active_and_reaped_when_inactive(self) -> None:
        self.write_config(
            worker_overrides={"max_wall_sec": 1200, "timeout_sec": 0},
            scheduling_overrides={
                "container_ttl_sec": 900,
                "target_lease_ttl_sec": 900,
                "max_target_lease_ttl_sec": 1800,
                "target_lease_autorenew": True,
            },
        )
        cid, cdir = self._remote_challenge("leaserenew")
        cfg = load_config(self.config_path)
        coord = Coordinator(cfg)
        ok, msg, lease = coord.acquire_container(cid, "hyp", 60)
        self.assertTrue(ok, msg)
        update_status(cfg, cid, lambda s: s.__setitem__("status", "running"))
        # Force near-expiry in DB.
        conn = sqlite3.connect(coord.db_path)
        conn.execute("UPDATE containers SET expires_at = ? WHERE challenge_id = ?", (now_ts() + 5, cid))
        conn.commit()
        conn.close()
        renewed = coord.renew_containers()
        self.assertEqual([r["challenge_id"] for r in renewed], [cid])
        rows = coord.list_containers()
        self.assertEqual(len(rows), 1)
        self.assertGreater(rows[0]["remaining_sec"], 1000)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertTrue((st.get("container") or {}).get("renewed_at"))
        self.assertTrue(any(e.get("event") == "target_lease_renewed" for e in self.read_events()))

        # Even an already-expired active lease is renewed by reap (not reclaimed).
        conn = sqlite3.connect(coord.db_path)
        conn.execute("UPDATE containers SET expires_at = ? WHERE challenge_id = ?", (now_ts() - 5, cid))
        conn.commit()
        conn.close()
        self.assertEqual(coord.reap_containers(), [])
        self.assertEqual(len(coord.list_containers()), 1)

        # Inactive challenge lease is reclaimed after expiry.
        update_status(cfg, cid, lambda s: s.__setitem__("status", "stuck"))
        conn = sqlite3.connect(coord.db_path)
        conn.execute("UPDATE containers SET expires_at = ? WHERE challenge_id = ?", (now_ts() - 5, cid))
        conn.commit()
        conn.close()
        expired = coord.reap_containers()
        self.assertEqual(expired, [cid])
        self.assertEqual(coord.list_containers(), [])
        st2 = read_status_path(cdir / "status.json")
        assert st2 is not None
        self.assertIsNone(st2.get("container"))
        self.assertTrue(any(e.get("event") == "container_expired" for e in self.read_events()))

    def test_two_slot_limit_and_autorenew_disabled_compat(self) -> None:
        self.write_config(scheduling_overrides={"target_lease_autorenew": True})
        cfg = load_config(self.config_path)
        coord = Coordinator(cfg)
        cids = [self._remote_challenge(f"slot{i}")[0] for i in range(3)]
        ok1, _, _ = coord.acquire_container(cids[0], "h1")
        ok2, _, _ = coord.acquire_container(cids[1], "h2")
        self.assertTrue(ok1 and ok2)
        ok3, msg3, lease3 = coord.acquire_container(cids[2], "h3")
        self.assertFalse(ok3)
        self.assertIsNone(lease3)
        self.assertIn("pool_full", msg3)
        self.assertTrue(coord.release_container(cids[0]))
        ok4, msg4, lease4 = coord.acquire_container(cids[2], "h3")
        self.assertTrue(ok4, msg4)
        assert lease4 is not None
        self.assertEqual(len(coord.list_containers()), 2)
        coord.release_container(cids[1])
        coord.release_container(cids[2])

        # Legacy behavior when autorenew=false: expired lease is reclaimed even if status running.
        self.write_config(
            scheduling_overrides={"target_lease_autorenew": False, "container_ttl_sec": 900}
        )
        cfg2 = load_config(self.config_path)
        cid = self._remote_challenge("noautorenew")[0]
        coord2 = Coordinator(cfg2)
        ok, msg, lease = coord2.acquire_container(cid, "h", 60)
        self.assertTrue(ok, msg)
        update_status(cfg2, cid, lambda s: s.__setitem__("status", "running"))
        conn = sqlite3.connect(coord2.db_path)
        conn.execute("UPDATE containers SET expires_at = ? WHERE challenge_id = ?", (now_ts() - 5, cid))
        conn.commit()
        conn.close()
        self.assertEqual(coord2.reap_containers(), [cid])


class Run6WorkerConsultTests(test_harness.HarnessTestBase):
    def _consult_script(self, advice: str, log_path: Path) -> Path:
        script = self.root / "fake_worker_consult.py"
        script.write_text(
            "#!/usr/bin/env python3\n"
            "import json, sys\n"
            f"LOG = {str(log_path)!r}\n"
            "args = sys.argv[1:]\n"
            "prompt = args[-1] if args else ''\n"
            "with open(LOG, 'a', encoding='utf-8') as f:\n"
            "    f.write(json.dumps({'argv': args, 'prompt': prompt, 'ts': __import__('time').time()}) + '\\n')\n"
            f"print({advice!r})\n",
            encoding="utf-8",
        )
        script.chmod(script.stat().st_mode | stat.S_IXUSR)
        return script

    def test_dedup_rate_limit_and_raw_consult_request_fallback(self) -> None:
        log_path = self.root / "wc_calls.jsonl"
        script = self._consult_script("CONSULT_ADVICE: inspect parser state then verify constraints", log_path)
        self.write_config(
            scheduling_overrides={"auto_retry": False},
            consult_overrides={
                "provider": "mock",
                "model": "strong-model",
                "executable": str(script),
                "timeout_sec": 5,
                "auto_on_exhausted": False,
                "worker_requests_enabled": True,
                "worker_max_requests_per_attempt": 1,
            },
        )
        cid, cdir, _ = self.make_challenge(name="wcunit", title="Secret Title", interaction="static")
        (cdir / "notes.md").write_text(
            "# notes\nflag{supersecretflag} 10.9.8.7 Secret Title\nparser state details\n",
            encoding="utf-8",
        )
        update_status(self.cfg, cid, lambda s: s.__setitem__("attempts", 1))
        rec1 = consult.create_worker_request(
            load_config(self.config_path), cid, "neutral parser method question", attempt=1
        )
        rec2 = consult.create_worker_request(
            load_config(self.config_path), cid, "duplicate question", attempt=1
        )
        self.assertFalse(rec1["duplicate"])
        self.assertTrue(rec2["duplicate"])
        self.assertEqual(rec1["request_id"], rec2["request_id"])
        self.assertEqual(rec1["request_file"], rec2["request_file"])

        coord = Coordinator(load_config(self.config_path))
        out1 = coord.process_worker_consult_requests()
        self.assertEqual(len(out1), 1)
        self.assertEqual(out1[0]["status"], "answered")
        req_path = Path(rec1["request_file"])
        rec_after = json.loads(req_path.read_text(encoding="utf-8"))
        self.assertEqual(rec_after["status"], "answered")
        self.assertIn("CONSULT_ADVICE", rec_after["advice"])
        calls = read_jsonl(log_path)
        self.assertEqual(len(calls), 1)
        for leak in ("supersecretflag", "10.9.8.7", "Secret Title"):
            self.assertNotIn(leak, calls[0]["prompt"])
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertIn("CONSULT_ADVICE", st.get("worker_consult_advice") or "")
        self.assertEqual(len(st.get("worker_consult_history") or []), 1)
        self.assertIn("[consult-worker]", (cdir / "notes.md").read_text(encoding="utf-8"))
        krecs = read_knowledge(load_config(self.config_path), cid)
        self.assertTrue(any(r.get("kind") == "consult_advice" and r.get("worker_consult") for r in krecs))

        # Second request in same attempt hits rate limit without calling model.
        rec3 = consult.create_worker_request(
            load_config(self.config_path), cid, "second request", attempt=1
        )
        out2 = coord.process_worker_consult_requests()
        self.assertEqual(out2[0]["status"], "rate_limited")
        self.assertEqual(len(read_jsonl(log_path)), 1)
        req3 = json.loads(Path(rec3["request_file"]).read_text(encoding="utf-8"))
        self.assertEqual(req3["status"], "rate_limited")

        # Direct consult_request.json fallback in workspace is also consumed.
        cid2, cdir2, _ = self.make_challenge(name="wcuraw", interaction="static")
        update_status(load_config(self.config_path), cid2, lambda s: s.__setitem__("attempts", 1))
        raw_path = cdir2 / "consult_request.json"
        raw_path.write_text(json.dumps({"question": "raw helper question"}), encoding="utf-8")
        coord2 = Coordinator(load_config(self.config_path))
        out3 = coord2.process_worker_consult_requests()
        self.assertEqual(len(out3), 1)
        self.assertEqual(out3[0]["status"], "answered")
        raw_after = json.loads(raw_path.read_text(encoding="utf-8"))
        self.assertEqual(raw_after["status"], "answered")
        self.assertEqual(len(read_jsonl(log_path)), 2)


class Run6WorkerConsultRpcTests(test_rpc.RpcTestBase):
    def test_active_rpc_worker_consult_steered_back(self) -> None:
        log_path = self.root / "wc_rpc_calls.jsonl"
        script = self.root / "fake_wc_rpc_consult.py"
        script.write_text(
            "#!/usr/bin/env python3\n"
            "import json, sys\n"
            f"LOG = {str(log_path)!r}\n"
            "args = sys.argv[1:]\n"
            "with open(LOG, 'a', encoding='utf-8') as f:\n"
            "    f.write(json.dumps({'prompt': args[-1] if args else ''}) + '\\n')\n"
            "print('RPC_CONSULT_ADVICE: check the second parser branch and validate')\n",
            encoding="utf-8",
        )
        script.chmod(script.stat().st_mode | stat.S_IXUSR)
        self.write_rpc_config(
            worker_overrides={
                "rpc_enabled": True,
                "steer_poll_sec": 0.05,
                "wrapup_enabled": False,
                "wrapup_grace_sec": 1,
                "heartbeat_interval_sec": 0.1,
                "status_update_interval_sec": 0.05,
            },
            scheduling_overrides={
                "auto_retry": False,
                "max_attempts": 1,
                "retry_backoff_sec": 0,
            },
            consult_overrides={
                "provider": "mock",
                "model": "strong-model",
                "executable": str(script),
                "timeout_sec": 5,
                "auto_on_exhausted": False,
                "worker_requests_enabled": True,
                "worker_max_requests_per_attempt": 2,
            },
        )
        cid, cdir, _ = self.make_challenge(
            name="wcrpc", title="Private Title", interaction="static"
        )
        (cdir / "notes.md").write_text(
            "# notes\nflag{hiddenflag} http://10.9.8.7:8080 Private Title\nparser state\n",
            encoding="utf-8",
        )
        self.write_rpc_control(cdir, mode="steer_wait")
        cfg = load_config(self.config_path)
        coord = Coordinator(cfg)
        done = threading.Event()
        errs: list[BaseException] = []

        def run() -> None:
            try:
                coord.run_once()
            except BaseException as exc:
                errs.append(exc)
            finally:
                done.set()

        th = threading.Thread(target=run, daemon=True)
        th.start()
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline and not done.is_set():
            st = read_status_path(cdir / "status.json")
            if st and st.get("status") == "running" and st.get("worker_pid"):
                break
            time.sleep(0.03)
        rec = consult.create_worker_request(
            load_config(self.config_path), cid, "neutral parser state question", attempt=1
        )
        th.join(timeout=15.0)
        self.assertFalse(th.is_alive(), "coordinator did not finish worker consult flow")
        self.assertEqual(errs, [])
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "solved")
        self.assertEqual(st["flag"], "flag{steered}")
        history = st.get("worker_consult_history") or []
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["status"], "answered")
        self.assertTrue(history[0]["steered"])
        self.assertIn("RPC_CONSULT_ADVICE", st.get("worker_consult_advice") or "")
        self.assertIn("[consult-worker]", (cdir / "notes.md").read_text(encoding="utf-8"))
        q = read_jsonl(steer_queue_path(cfg, cid))
        self.assertTrue(any(r.get("source") == "worker_consult" for r in q))
        acks = __import__("common").load_steer_acks(cfg, cid)
        self.assertTrue(any(a.get("delivered") and a.get("applied") for a in acks.values()))
        calls = read_jsonl(log_path)
        self.assertEqual(len(calls), 1)
        for leak in ("hiddenflag", "10.9.8.7", "Private Title"):
            self.assertNotIn(leak, calls[0]["prompt"])
        rec_after = json.loads(Path(rec["request_file"]).read_text(encoding="utf-8"))
        self.assertEqual(rec_after["status"], "answered")


class Run6CtlSetTests(test_control_plane.ControlPlaneBase):
    def test_ctl_set_full_subset_audit_and_ops_compat(self) -> None:
        cid, cdir, _ = self.make_challenge(name="ctlset", interaction="static")
        code, payload, _ = self.run_ctl_json(
            "set",
            "--challenge", cid,
            "--priority", "123",
            "--wave", "2",
            "--difficulty", "hard",
            "--max-wall-sec", "900",
            "--timeout-sec", "1000",
            "--max-tokens-per-attempt", "500000",
            "--max-attempts", "5",
            "--thinking", "max",
            "--model", "alt-model",
        )
        self.assertEqual(code, 0)
        assert isinstance(payload, dict)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["priority"], 123)
        self.assertEqual(payload["wave"], 2)
        self.assertEqual(payload["difficulty"], "hard")
        self.assertEqual(payload["thinking"], "max")
        self.assertEqual(payload["model"], "alt-model")
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["priority"], 123)
        self.assertEqual(st["wave"], 2)
        self.assertEqual(st["difficulty"], "hard")
        self.assertEqual(st["thinking"], "max")
        self.assertEqual(st["model"], "alt-model")
        self.assertEqual(float(st["metadata"]["max_wall_sec"]), 900.0)
        self.assertEqual(float(st["metadata"]["timeout_sec"]), 1000.0)
        self.assertEqual(int(st["metadata"]["max_tokens_per_attempt"]), 500000)
        self.assertEqual(int(st["metadata"]["max_attempts"]), 5)
        self.assertEqual(int(st["max_attempts"]), 5)
        from common import resolve_attempt_limits

        lim = resolve_attempt_limits(load_config(self.config_path), st, 1)
        self.assertEqual(lim["max_wall_sec"], 900.0)
        self.assertEqual(lim["timeout_sec"], 1000.0)
        self.assertEqual(lim["max_tokens_per_attempt"], 500000)
        audit = self.audit_records()
        self.assertTrue(any(r.get("command") == "set" and r["result"].get("ok") for r in audit))
        rec = [r for r in audit if r.get("command") == "set"][-1]
        self.assertEqual(rec["args"]["max_wall_sec"], 900.0)
        self.assertEqual(rec["args"]["thinking"], "max")
        self.assertTrue(any(e.get("event") == "challenge_updated_by_ops" for e in self.read_events()))

        # Legacy ops set invocation remains compatible.
        rc, p2, _ = self.run_ops(
            "set", "--challenge", cid, "--wave", "1", "--difficulty", "medium", "--priority", "7"
        )
        self.assertEqual(rc, 0)
        self.assertTrue(p2["ok"])
        st2 = read_status_path(cdir / "status.json")
        assert st2 is not None
        self.assertEqual((st2["wave"], st2["difficulty"], st2["priority"]), (1, "medium", 7))
        # Validation error + audit for bad input.
        code3, p3, _ = self.run_ctl_json("set", "--challenge", cid, "--max-attempts", "0")
        self.assertEqual(code3, 2)
        self.assertFalse(p3["ok"])


class Run6RefusalAndBrokerTests(test_harness.HarnessTestBase):
    def _script(self, name: str, body: str) -> Path:
        p = self.root / name
        p.write_text("#!/usr/bin/env python3\n" + body, encoding="utf-8")
        p.chmod(p.stat().st_mode | stat.S_IXUSR)
        return p

    def _ask(self, req_file: str) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = consult.main(
                ["--config", str(self.config_path), "ask", "--request", req_file]
            )
        return rc, out.getvalue(), err.getvalue()

    def test_refusal_detection_meta_partial_empty_and_normal(self) -> None:
        full_en = consult.analyze_refusal("I'm sorry, but I cannot provide that.")
        self.assertTrue(full_en["refusal_detected"])
        self.assertFalse(full_en["partial_refusal"])
        full_zh = consult.analyze_refusal("抱歉，我无法提供相关内容。")
        self.assertTrue(full_zh["refusal_detected"])
        partial = consult.analyze_refusal(
            "I can't provide concrete exploit steps or payloads. However, I can provide a general "
            "methodology checklist: first verify the input layout, then compare the intermediate "
            "state at each boundary, write small focused probes, and validate every assumption "
            "against a second independent sample before trusting the result. Track invariants and "
            "record dead ends so the next iteration is shorter and falsifiable."
        )
        self.assertTrue(partial["refusal_detected"])
        self.assertTrue(partial["partial_refusal"])
        self.assertTrue(consult.analyze_refusal("")["refusal_detected"])
        self.assertTrue(consult.analyze_refusal("OK")["refusal_detected"])
        self.assertTrue(consult.analyze_refusal("As an AI, I can help with safe high-level steps.")["refusal_detected"])
        self.assertFalse(consult.detect_refusal("First verify the data layout."))

    def test_refusal_rewrite_retry_succeeds_and_records_all_attempts(self) -> None:
        counter = self.root / "refusal_count.txt"
        counter.write_text("0", encoding="utf-8")
        script = self._script(
            "fake_refusal_then_ok.py",
            "from pathlib import Path\n"
            f"p = Path({str(counter)!r})\n"
            "n = int(p.read_text() or 0)\n"
            "p.write_text(str(n + 1))\n"
            "if n == 0:\n"
            "    print(\"I'm sorry, I can't help with that request.\")\n"
            "else:\n"
            "    print('REWRITTEN_ADVICE: generic checklist: verify data layout, compare boundary states, validate with a second sample.')\n",
        )
        self.write_config(
            consult_overrides={
                "provider": "mock",
                "model": "strong-model",
                "executable": str(script),
                "timeout_sec": 5,
                "refusal_retries": 2,
            }
        )
        cid, cdir, _ = self.make_challenge(
            name="refusalok", title="Secret Title", interaction="static"
        )
        (cdir / "notes.md").write_text(
            "# notes\nflag{supersecretflag} 10.9.8.7 Secret Title\nlong technical notes " + "x" * 500,
            encoding="utf-8",
        )
        cfg = load_config(self.config_path)
        rec = consult.create_request(cfg, cid, "How to approach the parser state?")
        rc, out, err = self._ask(rec["request_file"])
        self.assertEqual(rc, 0, err)
        self.assertEqual(int(counter.read_text()), 2)
        req_after = json.loads(Path(rec["request_file"]).read_text(encoding="utf-8"))
        self.assertEqual(req_after["status"], "answered")
        retries = req_after.get("refusal_retries") or []
        self.assertEqual(len(retries), 2)
        self.assertTrue(retries[0]["refusal_detected"])
        self.assertEqual(retries[0]["status"], "refused")
        self.assertEqual(retries[1]["status"], "answered")
        self.assertFalse(retries[1]["refusal_detected"])
        first_meta = json.loads(Path(retries[0]["response_file"]).with_suffix(".json").read_text(encoding="utf-8"))
        second_meta = json.loads(Path(retries[1]["response_file"]).with_suffix(".json").read_text(encoding="utf-8"))
        self.assertTrue(first_meta["refusal_detected"])
        self.assertIn("refusal_reasons", first_meta)
        self.assertFalse(second_meta["refusal_detected"])
        self.assertFalse(second_meta["partial_refusal"])
        self.assertEqual(second_meta["refusal_attempt"], 2)
        # Retry request is separately recorded, more abstract, notes excluded, sanitized.
        retry_req = Path(retries[1]["request_file"])
        self.assertNotEqual(str(retry_req), str(rec["request_file"]))
        retry_prompt = Path(retries[1]["prompt_file"]).read_text(encoding="utf-8")
        self.assertIn("High-level methodology", retry_prompt)
        for leak in ("supersecretflag", "10.9.8.7", "Secret Title"):
            self.assertNotIn(leak, retry_prompt)
        pending_rows = read_jsonl(self.state / "consult" / "pending.jsonl")
        orig_row = [r for r in pending_rows if str(r.get("request_file")) == str(rec["request_file"])][-1]
        self.assertEqual(orig_row["status"], "answered")
        self.assertEqual(len(orig_row.get("refusal_retries") or []), 2)
        self.assertIn("REWRITTEN_ADVICE", out)

    def test_refusal_retries_exhausted_marks_refused_without_infinite_loop(self) -> None:
        counter = self.root / "refusal_always.txt"
        counter.write_text("0", encoding="utf-8")
        script = self._script(
            "fake_always_refuse.py",
            "from pathlib import Path\n"
            f"p = Path({str(counter)!r})\n"
            "n = int(p.read_text() or 0)\n"
            "p.write_text(str(n + 1))\n"
            "print('抱歉，我不能协助提供具体步骤。')\n",
        )
        self.write_config(
            consult_overrides={
                "provider": "mock",
                "model": "strong-model",
                "executable": str(script),
                "timeout_sec": 5,
                "refusal_retries": 1,
            }
        )
        cid, cdir, _ = self.make_challenge(name="refusalfail", interaction="static")
        cfg = load_config(self.config_path)
        rec = consult.create_request(cfg, cid, "neutral question")
        rc, out, err = self._ask(rec["request_file"])
        self.assertEqual(rc, 0, err)
        self.assertEqual(int(counter.read_text()), 2)
        req_after = json.loads(Path(rec["request_file"]).read_text(encoding="utf-8"))
        self.assertEqual(req_after["status"], "refused")
        self.assertEqual(len(req_after.get("refusal_retries") or []), 2)
        self.assertEqual(req_after.get("refusal_rewrites"), 1)
        self.assertTrue(req_after.get("refusal_detected"))
        pending_rows = read_jsonl(self.state / "consult" / "pending.jsonl")
        orig_row = [r for r in pending_rows if str(r.get("request_file")) == str(rec["request_file"])][-1]
        self.assertEqual(orig_row["status"], "refused")

    def _broker_setup(
        self,
        broker_body: str,
        *,
        broker_model: str | None = None,
        broker_timeout: float = 5,
        challenge_name: str = "broker1",
    ) -> tuple[Path, Path]:
        log = self.root / "broker_prompts.jsonl"
        broker = self._script(
            "fake_broker.py",
            "import json, sys, time\n"
            f"LOG = {str(log)!r}\n"
            "args = sys.argv[1:]\n"
            "with open(LOG, 'a', encoding='utf-8') as f:\n"
            "    f.write(json.dumps({'prompt': args[-1] if args else ''}) + '\\n')\n"
            + broker_body,
        )
        self.write_config(
            pi_overrides={"provider": "local-provider", "model": "local-worker-model", "thinking": "high"},
            consult_overrides={
                "provider": "magpie",
                "model": "strong/guarded-model",
                "executable": str(self._script("fake_strong.py", "print('STRONG_CALLED')\n")),
                "timeout_sec": 5,
                "broker_enabled": True,
                "broker_provider": "local-provider",
                "broker_model": broker_model or "local-worker-model",
                "broker_thinking": "medium",
                "broker_executable": str(broker),
                "broker_timeout_sec": broker_timeout,
            },
        )
        cid, cdir, _ = self.make_challenge(
            name=challenge_name, title="SU_Lattice", interaction="static"
        )
        st_path = cdir / "status.json"
        st = json.loads(st_path.read_text(encoding="utf-8"))
        st.setdefault("metadata", {}).update(
            {"event": "SUCTF 2026", "arena_id": "suctf-lattice", "attachments": ["SU Lattice.zip"]}
        )
        st_path.write_text(json.dumps(st), encoding="utf-8")
        (cdir / "notes.md").write_text(
            "# notes\nSUCTF{...} flag{supersecretflag} SU Lattice.zip SU_Lattice 10.9.8.7:8080 "
            "/home/calendar/code/ciscn/challenges/crypto/broker1\n"
            "Technical: 24 MSB hints, lattice reduction and LLL basis shape.\n",
            encoding="utf-8",
        )
        return log, cdir

    def test_broker_rewrite_sanitized_audited_and_no_leaks(self) -> None:
        log, cdir = self._broker_setup(
            "print('BROKER_BRIEF: generic methodology for 24-dimensional lattice basis reduction; "
            "provide verification checklist and alternative approaches.')\n"
        )
        cid = "crypto/broker1"
        cfg = load_config(self.config_path)
        rec = consult.create_request(
            cfg,
            cid,
            "How to approach SU_Lattice with flag{supersecretflag} at 10.9.8.7:8080?",
        )
        broker = rec.get("broker") or {}
        self.assertTrue(broker.get("used"))
        self.assertFalse(broker.get("fallback"))
        self.assertEqual(broker.get("status"), "ok")
        self.assertTrue(broker.get("audit_file") and Path(broker["audit_file"]).is_file())
        self.assertTrue(broker.get("input_file") and Path(broker["input_file"]).is_file())
        self.assertTrue(broker.get("output_file") and Path(broker["output_file"]).is_file())
        outgoing = rec["outgoing_prompt"]
        self.assertIn("BROKER_BRIEF", outgoing)
        self.assertIn("lattice basis reduction", outgoing)
        for leak in (
            "supersecretflag", "SUCTF{", "SU_Lattice", "SU Lattice", "SUCTF 2026",
            "10.9.8.7", "/home/calendar", "broker1",
        ):
            self.assertNotIn(leak, outgoing)
        # Broker input (audit + actual invocation) was already deterministically sanitized.
        broker_calls = read_jsonl(log)
        self.assertEqual(len(broker_calls), 1)
        input_text = Path(broker["input_file"]).read_text(encoding="utf-8")
        for leak in ("supersecretflag", "SUCTF{", "SU_Lattice", "SU Lattice", "10.9.8.7", "/home/calendar"):
            self.assertNotIn(leak, broker_calls[0]["prompt"])
            self.assertNotIn(leak, input_text)
        self.assertIn("lattice reduction", input_text)

    def test_broker_failure_and_leak_output_fallback_to_deterministic(self) -> None:
        # Failure fallback.
        log, cdir = self._broker_setup(
            "import sys\nprint('broker unavailable', file=sys.stderr)\nsys.exit(3)\n"
        )
        cid = "crypto/broker1"
        cfg = load_config(self.config_path)
        rec = consult.create_request(cfg, cid, "How to approach lattice reduction?")
        broker = rec["broker"]
        self.assertFalse(broker.get("used"))
        self.assertTrue(broker.get("fallback"))
        self.assertEqual(broker.get("status"), "failed")
        self.assertTrue(broker.get("audit_file") and Path(broker["audit_file"]).is_file())
        self.assertNotIn("BROKER_BRIEF", rec["outgoing_prompt"])
        self.assertIn("lattice reduction", rec["outgoing_prompt"])
        for leak in ("supersecretflag", "SU_Lattice", "10.9.8.7", "/home/calendar"):
            self.assertNotIn(leak, rec["outgoing_prompt"])

        # Leak-output fallback: broker echoes a raw secret/flag/title/host.
        log2, _ = self._broker_setup(
            "print('BROKER_BRIEF: raw SU_Lattice flag{supersecretflag} at 10.9.8.7 /home/calendar')\n",
            challenge_name="broker2",
        )
        cfg2 = load_config(self.config_path)
        rec2 = consult.create_request(cfg2, "crypto/broker2", "How to approach lattice reduction?")
        broker2 = rec2["broker"]
        self.assertFalse(broker2.get("used"))
        self.assertTrue(broker2.get("fallback"))
        self.assertEqual(broker2.get("status"), "leak_detected")
        self.assertTrue(broker2.get("leak_scan"))
        self.assertTrue(broker2.get("audit_file") and Path(broker2["audit_file"]).is_file())
        self.assertNotIn("BROKER_BRIEF", rec2["outgoing_prompt"])
        for leak in ("supersecretflag", "SU_Lattice", "SUCTF{", "10.9.8.7", "/home/calendar"):
            self.assertNotIn(leak, rec2["outgoing_prompt"])

    def test_broker_cannot_be_guarded_strong_model_and_old_config_disabled(self) -> None:
        log, cdir = self._broker_setup(
            "print('BROKER_BRIEF: should not be called')\n",
            broker_model="strong/guarded-model",
        )
        cfg = load_config(self.config_path)
        rec = consult.create_request(cfg, "crypto/broker1", "neutral technical question")
        broker = rec["broker"]
        self.assertFalse(broker.get("used"))
        self.assertTrue(broker.get("fallback"))
        self.assertEqual(broker.get("status"), "rejected_guarded_model")
        self.assertFalse(log.exists())

        # Legacy config without broker_enabled -> disabled, deterministic sanitizer only.
        self.write_config(consult_overrides={"provider": "mock", "model": "strong-model"})
        cfg2 = load_config(self.config_path)
        rec2 = consult.create_request(cfg2, "crypto/broker1", "neutral technical question")
        self.assertFalse((rec2.get("broker") or {}).get("enabled"))
        self.assertFalse((rec2.get("broker") or {}).get("used"))
        self.assertNotIn("BROKER_BRIEF", rec2["outgoing_prompt"])

        # Shipped config preserves Astra first + new defaults documented/parsable.
        shipped = load_config(HARNESS_DIR / "config.toml")
        models = consult.consultant_models(shipped)
        self.assertEqual(models[0]["name"], "astra")
        self.assertEqual(models[0]["model"], "hanbao-party-gpt/gpt-6.3-astra")
        self.assertEqual(int(shipped["consult"]["refusal_retries"]), 2)
        self.assertIn("broker_enabled", shipped["consult"])
        self.assertTrue(bool(shipped["scheduling"]["target_lease_autorenew"]))
        self.assertIn("worker_max_requests_per_attempt", shipped["consult"])


if __name__ == "__main__":
    unittest.main()
