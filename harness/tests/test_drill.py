"""Pre-competition stability / fault-injection drills (offline, temp dirs only).

Covers coordinator singleton lock + crash takeover, provider/RPC failure modes,
host disk guard + safe prune, concurrent state writes, operator state cleanup,
signal handling, and control-plane / skill / dashboard resilience.
"""

from __future__ import annotations

import contextlib
import io
import json
import multiprocessing
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock

HARNESS_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = HARNESS_DIR.parent
sys.path.insert(0, str(HARNESS_DIR))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_harness  # noqa: E402
import test_rpc  # noqa: E402
import test_sandbox  # noqa: E402
from test_control_plane import ControlPlaneBase  # noqa: E402
from test_harness import HarnessTestBase  # noqa: E402
from test_rpc import RpcTestBase  # noqa: E402
from test_sandbox import SandboxTestBase  # noqa: E402

import common  # noqa: E402
import coordinator  # noqa: E402
import ctl  # noqa: E402
import dashboard  # noqa: E402
import doctor  # noqa: E402
import monitor  # noqa: E402
import ops  # noqa: E402
import worker  # noqa: E402
from common import (  # noqa: E402
    append_activity,
    append_jsonl,
    atomic_write_json,
    challenge_dir,
    clear_wrapup_request,
    clear_steer_state,
    instance_lock_path,
    load_config,
    now_iso,
    read_jsonl,
    read_status_path,
    save_steer_ack,
    load_steer_acks,
    load_steer_queue,
    steer_ack_path,
    steer_queue_path,
    update_status,
    worker_session_dir,
    wrapup_request_path,
    write_wrapup_request,
)
from coordinator import Coordinator  # noqa: E402


# ---------------------------------------------------------------------------
# Multiprocessing helpers (must be module-level for spawn safety)
# ---------------------------------------------------------------------------


def _mp_update_status_worker(config_path: str, cid: str, prefix: str, count: int, q: Any) -> None:
    try:
        if str(HARNESS_DIR) not in sys.path:
            sys.path.insert(0, str(HARNESS_DIR))
        import common as c

        cfg = c.load_config(config_path)
        for i in range(count):
            def mut(st: dict[str, Any], _i: int = i) -> None:
                items = st.get("test_items")
                if not isinstance(items, list):
                    items = []
                    st["test_items"] = items
                items.append(f"{prefix}-{_i}")
                st["test_counter"] = int(st.get("test_counter") or 0) + 1
            c.update_status(cfg, cid, mut)
            c.append_activity(cfg, cid, "worker", f"{prefix}-{i} update", update=False)
        q.put(None)
    except Exception as exc:  # pragma: no cover - surfaced by assertion
        q.put(f"{type(exc).__name__}: {exc}")


def _mp_steer_ack_worker(config_path: str, cid: str, prefix: str, count: int, q: Any) -> None:
    try:
        if str(HARNESS_DIR) not in sys.path:
            sys.path.insert(0, str(HARNESS_DIR))
        import common as c

        cfg = c.load_config(config_path)
        for i in range(count):
            key = f"{prefix}-{i}"
            c.save_steer_ack(cfg, cid, key, {"delivered": True, "applied": True, "status": "applied"})
            c.append_jsonl(c.steer_queue_path(cfg, cid), {"id": key, "ts": c.now_iso(), "challenge_id": cid, "text": key})
        q.put(None)
    except Exception as exc:  # pragma: no cover
        q.put(f"{type(exc).__name__}: {exc}")


class WaitMixin:
    def wait_until(self, pred: Any, timeout: float = 8.0, interval: float = 0.05) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if pred():
                return True
            time.sleep(interval)
        return bool(pred())


class DrillBase(WaitMixin, ControlPlaneBase):
    def wait_lock_pid(self, pid: int, timeout: float = 5.0) -> dict[str, Any] | None:
        path = instance_lock_path(self.cfg, "coordinator")
        info: dict[str, Any] | None = None

        def check() -> bool:
            nonlocal info
            if not path.exists():
                return False
            data = common.read_instance_lock_info(path)
            if data.get("pid") == pid:
                info = data
                return True
            return False

        self.wait_until(check, timeout=timeout)
        return info


# ---------------------------------------------------------------------------
# 1. Coordinator singleton lock + crash takeover
# ---------------------------------------------------------------------------


class CoordinatorLockAndRecoveryTests(DrillBase):
    def test_coordinator_lock_blocks_second_and_force_stops_verified_holder(self) -> None:
        # Idle coordinator (no challenges) so run_forever stays alive.
        cmd = [
            sys.executable,
            str(HARNESS_DIR / "coordinator.py"),
            "--config",
            str(self.config_path),
            "run",
        ]
        first = subprocess.Popen(
            cmd,
            cwd=str(HARNESS_DIR),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            info = self.wait_lock_pid(first.pid)
            self.assertIsNotNone(info, "coordinator lock file was not written with holder pid")
            self.assertTrue(instance_lock_path(self.cfg, "coordinator").exists())

            second = subprocess.run(
                cmd + ["--once"],
                cwd=str(HARNESS_DIR),
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertNotEqual(second.returncode, 0)
            self.assertIn("already running", second.stderr + second.stdout)
            self.assertIsNone(first.poll())
            denied = [e for e in self.read_events() if e.get("event") == "coordinator_lock_denied"]
            self.assertTrue(denied)
            self.assertEqual(denied[-1].get("holder", {}).get("pid"), first.pid)

            # --force stops the verified coordinator, acquires the lock and exits cleanly.
            forced = subprocess.run(
                cmd + ["--once", "--force"],
                cwd=str(HARNESS_DIR),
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(forced.returncode, 0, forced.stderr + forced.stdout)
            first.wait(timeout=8)
            self.assertIsNotNone(first.poll())
            # Lock auto-releases with process exit; another run succeeds.
            third = subprocess.run(
                cmd + ["--once"],
                cwd=str(HARNESS_DIR),
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(third.returncode, 0, third.stderr + third.stdout)
        finally:
            if first.poll() is None:
                first.terminate()
                try:
                    first.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    first.kill()
                    first.wait(timeout=5)
            for pipe in (first.stdout, first.stderr):
                if pipe:
                    with contextlib.suppress(Exception):
                        pipe.close()

    def test_force_refuses_unrelated_lock_holder_cmdline(self) -> None:
        # Simulate a lock held by a non-coordinator process (e.g. accidental test lock):
        # --force must refuse rather than kill an unrelated process.
        lock_path = instance_lock_path(self.cfg, "coordinator")
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        script = (
            "import fcntl, json, os, time\n"
            f"f=open(r'{lock_path}','a+')\n"
            "fcntl.flock(f, fcntl.LOCK_EX)\n"
            "f.seek(0); f.truncate(); f.write(json.dumps({'pid': os.getpid()})+'\\n'); f.flush()\n"
            "time.sleep(30)\n"
        )
        holder = subprocess.Popen(
            [sys.executable, "-c", script],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            self.wait_until(lambda: holder.poll() is None and lock_path.exists() and bool(common.read_instance_lock_info(lock_path).get("pid")), timeout=3)
            res = subprocess.run(
                [
                    sys.executable,
                    str(HARNESS_DIR / "coordinator.py"),
                    "--config",
                    str(self.config_path),
                    "run",
                    "--once",
                    "--force",
                ],
                cwd=str(HARNESS_DIR),
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("refusing --force", res.stderr + res.stdout)
            self.assertIsNone(holder.poll())
        finally:
            if holder.poll() is None:
                holder.kill()
                holder.wait(timeout=5)

    def test_repeated_recovery_is_idempotent_and_cleans_artifacts(self) -> None:
        self.write_config(
            scheduling_overrides={"auto_retry": True, "max_attempts": 4, "retry_backoff_sec": 0},
            consult_overrides={"auto_on_exhausted": False},
        )
        cid, cdir, _ = self.make_challenge(name="recov1", interaction="static")
        self.write_fake_control(
            cdir,
            final={"status": "solved", "flag": "flag{recovered_ok}", "summary": "ok", "next_steps": ""},
        )
        # Leftover temp pi-config dir + wrapup request + partial event usage.
        agent_dir = self.root / "ciscn-sbx-pi-recover"
        agent_dir.mkdir()
        (agent_dir / "settings.json").write_text("{}", encoding="utf-8")
        write_wrapup_request(self.cfg, cid, "stale wrapup", trigger="stall")
        logs_dir = self.state / "logs"
        logs_dir.mkdir(parents=True, exist_ok=True)
        (logs_dir / f"{common.slug_of(cid)}.events.jsonl").write_text(
            json.dumps(
                {
                    "type": "message_end",
                    "message": {
                        "role": "assistant",
                        "content": [{"type": "text", "text": "partial"}],
                        "stopReason": "toolUse",
                        "usage": {"input": 200, "output": 100, "cacheRead": 21, "totalTokens": 321},
                    },
                }
            )
            + "\n",
            encoding="utf-8",
        )

        def seed(st: dict[str, Any]) -> None:
            st["status"] = "running"
            st["worker_pid"] = 99999999
            st["attempts"] = 1
            st["max_attempts"] = 4
            st["started_at"] = now_iso()
            st["last_error"] = "stale old error"
            st["sandbox_agent_dir"] = str(agent_dir)
            st["attempt_history"] = [
                {
                    "attempt": 1,
                    "started_at": now_iso(),
                    "finished_at": None,
                    "status": "running",
                    "failure_type": None,
                    "tokens": 0,
                }
            ]
            st["tokens_total"] = 0

        update_status(self.cfg, cid, seed)
        coord = Coordinator(load_config(self.config_path))
        coord.recover_stale_running()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "stuck")
        self.assertEqual(st["last_failure_type"], "host_crash")
        self.assertTrue(st["auto_retry_scheduled"])
        self.assertFalse(agent_dir.exists())
        self.assertNotIn("sandbox_agent_dir", st)
        self.assertFalse(wrapup_request_path(self.cfg, cid).exists())
        self.assertEqual(len(st["attempt_history"]), 1)
        self.assertEqual(st["attempt_history"][0]["failure_type"], "host_crash")
        self.assertEqual(int(st["tokens_total"]), 321)
        self.assertEqual(int(st["attempt_history"][0]["tokens"]), 321)

        # Repeated recovery is idempotent: no extra history entries/events/tokens.
        coord.recover_stale_running()
        coord2 = Coordinator(load_config(self.config_path))
        coord2.recover_stale_running()
        coord3 = Coordinator(load_config(self.config_path))
        coord3.recover_stale_running()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(len(st["attempt_history"]), 1)
        self.assertEqual(int(st["tokens_total"]), 321)
        rec_events = [e for e in self.read_events() if e.get("event") == "worker_recovered_stale"]
        self.assertEqual(len(rec_events), 1)

        # Auto-retry then runs exactly once and preserves the recovered history.
        coord3.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "solved")
        self.assertEqual(st["attempts"], 2)
        self.assertEqual(len(st["attempt_history"]), 2)
        self.assertEqual(int(st["attempt_history"][0]["attempt"]), 1)
        self.assertEqual(st["attempt_history"][0]["failure_type"], "host_crash")
        self.assertEqual(int(st["attempt_history"][1]["attempt"]), 2)
        self.assertEqual(st["attempt_history"][1]["status"], "solved")
        self.assertEqual(int(st["tokens_total"]), 351)
        self.assertEqual(sum(1 for e in self.read_events() if e.get("event") == "worker_spawned"), 1)


# ---------------------------------------------------------------------------
# 1b. SIGKILL coordinator restart adoption with a live RPC worker
# ---------------------------------------------------------------------------


class RpcAdoptionDrillTests(WaitMixin, RpcTestBase):
    def test_sigkill_restart_adopts_live_rpc_worker_no_duplicate_spawn(self) -> None:
        self.write_rpc_config(
            worker_overrides={"rpc_enabled": True, "wrapup_grace_sec": 1.0, "timeout_sec": 20, "max_wall_sec": 0, "stall_sec": 0, "steer_poll_sec": 0.1},
            scheduling_overrides={"auto_retry": False},
            consult_overrides={"auto_on_exhausted": False},
        )
        cid, cdir, _ = self.make_challenge(name="adopt1", interaction="static")
        self.write_rpc_control(
            cdir,
            mode="steer_wait",
            final={"status": "solved", "flag": "flag{adopted_rpc}", "summary": "solved after adoption", "next_steps": ""},
        )
        first = subprocess.Popen(
            [
                sys.executable,
                str(HARNESS_DIR / "coordinator.py"),
                "--config",
                str(self.config_path),
                "run",
            ],
            cwd=str(HARNESS_DIR),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        worker_pid: int | None = None
        try:
            def ready() -> bool:
                st = read_status_path(cdir / "status.json")
                if not st or st.get("status") != "running" or not st.get("worker_pid"):
                    return False
                log_path = cdir / "fake_rpc_log.jsonl"
                if not log_path.exists():
                    return False
                try:
                    recs = read_jsonl(log_path)
                except Exception:
                    return False
                return any(r.get("event") == "command" and r.get("type") == "prompt" for r in recs)

            self.assertTrue(self.wait_until(ready, timeout=10), "worker did not reach RPC prompt before kill")
            st = read_status_path(cdir / "status.json")
            assert st is not None
            worker_pid = int(st["worker_pid"])
            first.kill()  # SIGKILL coordinator (worker survives in own session)
            first.wait(timeout=5)
            self.assertTrue(coordinator._pid_alive(worker_pid))

            # Queue steer before restart; adopted worker consumes it via files.
            append_jsonl(
                steer_queue_path(self.cfg, cid),
                {
                    "id": "steer-after-restart",
                    "ts": now_iso(),
                    "challenge_id": cid,
                    "text": "continue and finish",
                    "status": "pending_worker_rpc",
                    "delivered": False,
                    "applied": False,
                },
            )
            coord2 = Coordinator(load_config(self.config_path))
            coord2.run_once()
            st = read_status_path(cdir / "status.json")
            assert st is not None
            self.assertEqual(st["status"], "solved")
            self.assertEqual(st["attempts"], 1)
            self.assertEqual(st.get("flag"), "flag{adopted_rpc}")
            events = self.read_events()
            self.assertEqual(sum(1 for e in events if e.get("event") == "worker_spawned"), 1)
            self.assertTrue(any(e.get("event") == "worker_adopted" and e.get("pid") == worker_pid for e in events))
            self.assertEqual(coord2.children, {})
            self.assertTrue(any(a.get("kind") == "steer" for a in read_jsonl(cdir / "activity.jsonl")))
        finally:
            if first.poll() is None:
                first.kill()
                first.wait(timeout=5)
            for pipe in (first.stdout, first.stderr):
                if pipe:
                    with contextlib.suppress(Exception):
                        pipe.close()
            if worker_pid and coordinator._pid_alive(worker_pid):
                with contextlib.suppress(Exception):
                    os.kill(worker_pid, 9)

    def test_sigterm_coordinator_leaves_worker_alive_and_next_run_adopts(self) -> None:
        self.write_rpc_config(
            worker_overrides={"rpc_enabled": True, "wrapup_grace_sec": 1.0, "timeout_sec": 20, "max_wall_sec": 0, "stall_sec": 0, "steer_poll_sec": 0.1},
            scheduling_overrides={"auto_retry": False},
            consult_overrides={"auto_on_exhausted": False},
        )
        cid, cdir, _ = self.make_challenge(name="sigtermcoord", interaction="static")
        self.write_rpc_control(
            cdir,
            mode="steer_wait",
            final={"status": "solved", "flag": "flag{sigterm_adopt}", "summary": "ok", "next_steps": ""},
        )
        first = subprocess.Popen(
            [
                sys.executable,
                str(HARNESS_DIR / "coordinator.py"),
                "--config",
                str(self.config_path),
                "run",
            ],
            cwd=str(HARNESS_DIR),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        worker_pid: int | None = None
        try:
            def ready() -> bool:
                st = read_status_path(cdir / "status.json")
                if not st or st.get("status") != "running" or not st.get("worker_pid"):
                    return False
                log_path = cdir / "fake_rpc_log.jsonl"
                if not log_path.exists():
                    return False
                return any(
                    r.get("event") == "command" and r.get("type") == "prompt"
                    for r in read_jsonl(log_path)
                )

            self.assertTrue(self.wait_until(ready, timeout=10))
            st = read_status_path(cdir / "status.json")
            assert st is not None
            worker_pid = int(st["worker_pid"])
            first.terminate()  # SIGTERM -> graceful shutdown leaves worker alive
            first.wait(timeout=8)
            self.assertEqual(first.returncode, 0, first.stderr.read() if first.stderr else "")
            self.assertTrue(coordinator._pid_alive(worker_pid))
            shutdown = [e for e in self.read_events() if e.get("event") == "coordinator_shutdown"]
            self.assertTrue(shutdown)
            self.assertIn(cid, shutdown[-1].get("left_running") or {})

            append_jsonl(
                steer_queue_path(self.cfg, cid),
                {
                    "id": "steer-after-sigterm",
                    "ts": now_iso(),
                    "challenge_id": cid,
                    "text": "finish now",
                    "delivered": False,
                    "applied": False,
                },
            )
            coord2 = Coordinator(load_config(self.config_path))
            coord2.run_once()
            st = read_status_path(cdir / "status.json")
            assert st is not None
            self.assertEqual(st["status"], "solved")
            self.assertEqual(st["attempts"], 1)
            self.assertEqual(sum(1 for e in self.read_events() if e.get("event") == "worker_spawned"), 1)
        finally:
            if first.poll() is None:
                first.kill()
                first.wait(timeout=5)
            for pipe in (first.stdout, first.stderr):
                if pipe:
                    with contextlib.suppress(Exception):
                        pipe.close()
            if worker_pid and coordinator._pid_alive(worker_pid):
                with contextlib.suppress(Exception):
                    os.kill(worker_pid, 9)


# ---------------------------------------------------------------------------
# 2. Provider / RPC / pi failures
# ---------------------------------------------------------------------------


class ProviderFailureDrillTests(RpcTestBase):
    def test_prompt_transport_timeout_is_rpc_infra_and_cleans_up(self) -> None:
        self.write_rpc_config(
            worker_overrides={
                "rpc_enabled": True,
                "rpc_handshake_timeout_sec": 0.3,
                "wrapup_grace_sec": 0.3,
            },
            scheduling_overrides={"auto_retry": False},
            consult_overrides={"auto_on_exhausted": False},
        )
        cid, cdir, _ = self.make_challenge(name="prompthang", interaction="static")
        self.write_rpc_control(cdir, mode="prompt_hang")
        t0 = time.monotonic()
        rc = worker.run_challenge(self.cfg, cid)
        self.assertLess(time.monotonic() - t0, 6.0)
        self.assertEqual(rc, 1)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "stuck")
        self.assertEqual(st["last_failure_type"], "rpc_infra")
        self.assertIn("rpc prompt failed", st["last_error"])
        self.assertEqual(int(st.get("infra_failures") or 0), 1)
        result = json.loads((self.state / "results" / f"{common.slug_of(cid)}.json").read_text(encoding="utf-8"))
        self.assertIn("rpc prompt failed", str(result.get("rpc_failure")))

    def test_prompt_accepted_no_events_hard_timeout_no_hang(self) -> None:
        self.write_rpc_config(
            worker_overrides={
                "rpc_enabled": True,
                "timeout_sec": 0.6,
                "max_wall_sec": 0,
                "max_tokens_per_attempt": 0,
                "wrapup_enabled": True,
                "wrapup_grace_sec": 0.3,
            },
            scheduling_overrides={"auto_retry": False},
            consult_overrides={"auto_on_exhausted": False},
        )
        cid, cdir, _ = self.make_challenge(name="noevents", interaction="static")
        self.write_rpc_control(cdir, mode="accepted_no_events")
        t0 = time.monotonic()
        rc = worker.run_challenge(self.cfg, cid)
        self.assertLess(time.monotonic() - t0, 4.0)
        self.assertEqual(rc, 1)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "stuck")
        self.assertEqual(st["last_failure_type"], "wall_timeout")
        self.assertIn("timeout", str(st["last_error"]).lower())
        result = json.loads((self.state / "results" / f"{common.slug_of(cid)}.json").read_text(encoding="utf-8"))
        self.assertTrue(result.get("timed_out"))
        self.assertEqual(st["phase"], "finished")

    def test_disconnect_midway_preserves_partial_usage_and_auto_retries(self) -> None:
        self.write_rpc_config(
            worker_overrides={"rpc_enabled": True, "wrapup_enabled": False},
            scheduling_overrides={
                "auto_retry": True,
                "max_attempts": 2,
                "retry_backoff_sec": 0,
            },
            consult_overrides={"auto_on_exhausted": False},
        )
        cid, cdir, _ = self.make_challenge(name="disconnect1", interaction="static")
        self.write_rpc_control(
            cdir,
            attempts=[
                {"mode": "disconnect_midway", "usage": {"input": 120, "output": 30, "totalTokens": 150}},
                {"mode": "solve", "final": {"status": "solved", "flag": "flag{after_disconnect}", "summary": "ok", "next_steps": ""}},
            ],
        )
        coord = Coordinator(load_config(self.config_path))
        coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "solved")
        self.assertEqual(st["attempts"], 2)
        hist = {int(e["attempt"]): e for e in st["attempt_history"]}
        self.assertEqual(hist[1]["status"], "stuck")
        self.assertEqual(hist[1]["failure_type"], "pi_error")
        self.assertEqual(int(hist[1]["tokens"]), 150)
        self.assertEqual(int(st["tokens_total"]), 165)
        self.assertEqual(coord.children, {})

    def test_provider_error_event_classified_pi_error_with_partial_usage(self) -> None:
        self.write_rpc_config(
            worker_overrides={"rpc_enabled": True, "wrapup_enabled": False},
            scheduling_overrides={"auto_retry": False},
            consult_overrides={"auto_on_exhausted": False},
        )
        cid, cdir, _ = self.make_challenge(name="providererr", interaction="static")
        self.write_rpc_control(
            cdir,
            mode="provider_error",
            usage={"input": 55, "output": 22, "totalTokens": 77},
            error_message="provider error: upstream HTTP 500",
        )
        worker.run_challenge(self.cfg, cid)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "stuck")
        self.assertEqual(st["last_failure_type"], "pi_error")
        self.assertEqual(int(st["last_usage"]["totalTokens"]), 77)
        self.assertEqual(int(st["tokens_total"]), 77)
        self.assertIn("upstream HTTP 500", str(st["last_error"]))
        hist = st["attempt_history"][-1]
        self.assertEqual(hist["failure_type"], "pi_error")
        self.assertEqual(int(hist["tokens"]), 77)

    def test_long_streaming_no_new_token_stalls_and_kills_with_partial_usage(self) -> None:
        self.write_rpc_config(
            worker_overrides={
                "rpc_enabled": True,
                "stall_sec": 0.4,
                "inflight_tool_max_sec": 300,
                "timeout_sec": 20,
                "max_wall_sec": 0,
                "max_tokens_per_attempt": 0,
                "wrapup_grace_sec": 0.5,
                "heartbeat_interval_sec": 0.2,
            },
            scheduling_overrides={"auto_retry": False, "max_attempts": 1, "kill_on_stall": True},
            consult_overrides={"auto_on_exhausted": False},
        )
        cid, cdir, _ = self.make_challenge(name="streamstall", interaction="static")
        self.write_rpc_control(cdir, mode="stream_hang", usage={"input": 60, "output": 28, "totalTokens": 88})
        coord = Coordinator(load_config(self.config_path))
        t0 = time.monotonic()
        coord.run_once()
        self.assertLess(time.monotonic() - t0, 6.0)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "stuck")
        self.assertEqual(st["last_failure_type"], "stall")
        self.assertEqual(int(st["tokens_total"]), 88)
        self.assertEqual(coord.children, {})
        result = json.loads((self.state / "results" / f"{common.slug_of(cid)}.json").read_text(encoding="utf-8"))
        self.assertEqual(result.get("reason"), "stall")
        self.assertEqual(int(result["usage"]["totalTokens"]), 88)
        hist = st["attempt_history"][-1]
        self.assertEqual(hist["failure_type"], "stall")
        self.assertEqual(int(hist["tokens"]), 88)
        self.assertTrue(any(e.get("event") == "worker_stalled" for e in self.read_events()))

    def test_missing_pi_executable_clear_error_not_silent_fallback(self) -> None:
        self.write_config(
            pi_overrides={"executable": str(self.root / "definitely-missing-pi")},
            worker_overrides={"rpc_enabled": False},
            scheduling_overrides={"auto_retry": False, "max_attempts": 2},
            consult_overrides={"auto_on_exhausted": False},
        )
        cid, cdir, _ = self.make_challenge(name="missingpi", interaction="static")
        rc = worker.run_challenge(load_config(self.config_path), cid)
        self.assertEqual(rc, 1)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "stuck")
        self.assertEqual(st["last_failure_type"], "pi_error")
        self.assertIn("pi start failed", str(st["last_error"]))
        self.assertIn("missing-pi", str(st["last_error"]))
        result = json.loads((self.state / "results" / f"{common.slug_of(cid)}.json").read_text(encoding="utf-8"))
        self.assertTrue(result.get("start_error"))
        self.assertEqual(len(st["attempt_history"]), 1)
        self.assertEqual(st["attempt_history"][0]["failure_type"], "pi_error")
        coord = Coordinator(load_config(self.config_path))
        can, _reason = coord._can_retry_status(cid, st)
        self.assertTrue(can)
        self.assertEqual(coord.children, {})


# ---------------------------------------------------------------------------
# 3. Disk / resource guards + safe prune
# ---------------------------------------------------------------------------


class DiskAndResourceDrillTests(DrillBase):
    def test_disk_guard_pauses_spawns_and_recovers(self) -> None:
        self.write_config(
            scheduling_overrides={
                "min_free_disk_mb": 2048,
                "disk_check_interval_sec": 0.0,
            },
            consult_overrides={"auto_on_exhausted": False},
        )
        cid, cdir, _ = self.make_challenge(name="disk1", interaction="static")
        self.write_fake_control(
            cdir,
            final={"status": "solved", "flag": "flag{disk_ok}", "summary": "ok", "next_steps": ""},
        )
        coord = Coordinator(load_config(self.config_path))
        with mock.patch("coordinator.read_disk_free_mb", return_value=512.0):
            self.assertEqual(coord.schedule(), 0)
            self.assertEqual(coord.children, {})
            st = read_status_path(cdir / "status.json")
            assert st is not None
            self.assertEqual(st["status"], "queued")
            self.assertEqual(coord.schedule(), 0)
        low = [e for e in self.read_events() if e.get("event") == "host_disk_low"]
        self.assertEqual(len(low), 1)
        self.assertEqual(low[0]["free_mb"], 512.0)
        self.assertEqual(low[0]["threshold_mb"], 2048.0)
        with mock.patch("coordinator.read_disk_free_mb", return_value=4096.0):
            self.assertEqual(coord.schedule(), 1)
            self.assertIn(cid, coord.children)
            coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "solved")
        self.assertTrue(any(e.get("event") == "host_disk_recovered" for e in self.read_events()))

    def test_disk_guard_run_once_waits_for_recovery(self) -> None:
        self.write_config(
            scheduling_overrides={
                "min_free_disk_mb": 2048,
                "disk_check_interval_sec": 0.05,
            },
            consult_overrides={"auto_on_exhausted": False},
        )
        cid, cdir, _ = self.make_challenge(name="diskwait", interaction="static")
        self.write_fake_control(
            cdir,
            final={"status": "solved", "flag": "flag{disk_wait_ok}", "summary": "ok", "next_steps": ""},
        )
        coord = Coordinator(load_config(self.config_path))
        state = {"free": 256.0}

        def restore() -> None:
            time.sleep(0.25)
            state["free"] = 4096.0

        import threading

        th = threading.Thread(target=restore, daemon=True)
        th.start()
        with mock.patch.object(coord, "_disk_available_mb", side_effect=lambda: state["free"]):
            t0 = time.monotonic()
            coord.run_once()
            self.assertLess(time.monotonic() - t0, 6)
        th.join(timeout=2)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "solved")

    def test_memory_and_disk_helpers_fail_open_on_missing_or_malformed_data(self) -> None:
        self.assertIsNone(common.read_meminfo_available_mb(self.root / "missing-meminfo"))
        bad = self.root / "bad-meminfo"
        bad.write_text("not a meminfo file\nMemAvailable: not-a-number kB\n", encoding="utf-8")
        self.assertIsNone(common.read_meminfo_available_mb(bad))
        fallback = self.root / "fallback-meminfo"
        fallback.write_text(
            "MemFree: 102400 kB\nBuffers: 51200 kB\nCached: 51200 kB\n",
            encoding="utf-8",
        )
        self.assertAlmostEqual(common.read_meminfo_available_mb(fallback) or 0.0, 200.0, places=2)
        with mock.patch("common.shutil.disk_usage", side_effect=OSError("no stat")):
            self.assertIsNone(common.read_disk_free_mb(self.root))

        # Missing meminfo configured for coordinator -> fail open and spawn normally.
        self.write_config(
            scheduling_overrides={
                "min_free_mem_mb": 2048,
                "mem_check_interval_sec": 0.0,
                "meminfo_path": str(self.root / "missing-meminfo"),
                "min_free_disk_mb": 0,
            },
            consult_overrides={"auto_on_exhausted": False},
        )
        cid, cdir, _ = self.make_challenge(name="failopen", interaction="static")
        self.write_fake_control(
            cdir,
            final={"status": "solved", "flag": "flag{fail_open}", "summary": "ok", "next_steps": ""},
        )
        coord = Coordinator(load_config(self.config_path))
        self.assertEqual(coord.schedule(), 1)
        self.assertIn(cid, coord.children)
        coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "solved")

    def test_ctl_prune_safe_terminal_only_dry_run_and_sessions(self) -> None:
        logs_dir = self.state / "logs"
        results_dir = self.state / "results"
        logs_dir.mkdir(parents=True, exist_ok=True)
        results_dir.mkdir(parents=True, exist_ok=True)

        def seed(cid: str, cdir: Path, status: str) -> tuple[str, Path]:
            slug = common.slug_of(cid)
            update_status(self.cfg, cid, lambda s: s.__setitem__("status", status))
            ev = logs_dir / f"{slug}.events.jsonl"
            ev.write_text('{"type":"message_end"}\n' * 20, encoding="utf-8")
            (logs_dir / f"{slug}.stderr.log").write_text("stderr\n", encoding="utf-8")
            (logs_dir / f"{slug}.worker.log").write_text("worker\n", encoding="utf-8")
            (logs_dir / f"{slug}.prompt.md").write_text("prompt\n", encoding="utf-8")
            (results_dir / f"{slug}.json").write_text('{"latest": true}\n', encoding="utf-8")
            (results_dir / f"{slug}.attempt1.json").write_text('{"attempt": 1}\n', encoding="utf-8")
            (results_dir / f"{slug}.attempt2.json").write_text('{"attempt": 2}\n', encoding="utf-8")
            sdir = worker_session_dir(self.cfg, cid)
            sdir.mkdir(parents=True, exist_ok=True)
            (sdir / "session.json").write_text("{}", encoding="utf-8")
            return slug, ev

        cid_solved, cdir_s, _ = self.make_challenge(name="prunesolved", interaction="static")
        slug_s, ev_s = seed(cid_solved, cdir_s, "solved")
        cid_stuck, cdir_k, _ = self.make_challenge(name="prunestuck", interaction="static")
        slug_k, ev_k = seed(cid_stuck, cdir_k, "stuck")
        cid_run, cdir_r, _ = self.make_challenge(name="prunerun", interaction="static")
        slug_r, ev_r = seed(cid_run, cdir_r, "running")

        code, dry, _ = self.run_ctl_json("prune", "--dry-run")
        self.assertEqual(code, 0)
        assert isinstance(dry, dict)
        self.assertTrue(dry["ok"])
        self.assertTrue(dry["dry_run"])
        cand_paths = {c["path"] for c in dry["candidates"]}
        self.assertIn(str(ev_s), cand_paths)
        self.assertIn(str(results_dir / f"{slug_s}.attempt1.json"), cand_paths)
        self.assertIn(str(results_dir / f"{slug_s}.attempt2.json"), cand_paths)
        self.assertNotIn(str(results_dir / f"{slug_s}.json"), cand_paths)
        self.assertNotIn(str(ev_k), cand_paths)
        self.assertNotIn(str(ev_r), cand_paths)
        self.assertEqual(dry["deleted_count"], 0)
        self.assertTrue(ev_s.exists())
        self.assertTrue((results_dir / f"{slug_s}.attempt1.json").exists())
        self.assertTrue(worker_session_dir(self.cfg, cid_solved).exists())

        code, pruned, _ = self.run_ctl_json("prune")
        self.assertEqual(code, 0)
        assert isinstance(pruned, dict)
        self.assertFalse(pruned["dry_run"])
        self.assertGreater(pruned["deleted_count"], 0)
        self.assertFalse(ev_s.exists())
        self.assertFalse((logs_dir / f"{slug_s}.stderr.log").exists())
        self.assertFalse((results_dir / f"{slug_s}.attempt1.json").exists())
        self.assertFalse((results_dir / f"{slug_s}.attempt2.json").exists())
        self.assertTrue((results_dir / f"{slug_s}.json").exists())  # latest preserved
        # Non-terminal challenge data untouched.
        self.assertTrue(ev_k.exists())
        self.assertTrue((results_dir / f"{slug_k}.attempt1.json").exists())
        self.assertTrue(ev_r.exists())
        self.assertTrue(worker_session_dir(self.cfg, cid_stuck).exists())
        # Sessions only removed with --sessions.
        self.assertTrue(worker_session_dir(self.cfg, cid_solved).exists())
        audits = self.audit_records()
        self.assertTrue(any(a["command"] == "prune" and a["result"].get("ok") for a in audits))
        self.assertTrue(any(e.get("event") == "prune_completed" for e in self.read_events()))

        code, sess, _ = self.run_ctl_json("prune", "--sessions")
        self.assertEqual(code, 0)
        assert isinstance(sess, dict)
        self.assertFalse(worker_session_dir(self.cfg, cid_solved).exists())
        self.assertTrue(worker_session_dir(self.cfg, cid_stuck).exists())

    def test_monitor_reports_disk_low_resource_alert(self) -> None:
        self.write_config(
            scheduling_overrides={"min_free_disk_mb": 2048, "disk_check_interval_sec": 0.0},
            consult_overrides={"auto_on_exhausted": False},
        )
        self.make_challenge(name="diskmon", interaction="static")
        with mock.patch("monitor.read_disk_free_mb", return_value=128.0):
            code, digest, _ = self.run_monitor_json("watch", "--json", "--once")
        self.assertEqual(code, 0)
        assert digest is not None
        res = digest["board"]["resources"]
        self.assertEqual(res["disk_free_mb"], 128.0)
        self.assertEqual(res["min_free_disk_mb"], 2048.0)
        self.assertTrue(res["disk_low"])
        disk_alerts = [a for a in digest["alerts"]["resource"] if a.get("type") == "host_disk_low"]
        self.assertEqual(len(disk_alerts), 1)
        self.assertIn("ctl prune", disk_alerts[0]["suggestion"])

    def test_doctor_disk_guard_threshold_and_prune_hint(self) -> None:
        self.write_config(
            pi_overrides={"executable": str(self.root / "no-pi-for-doctor")},
            scheduling_overrides={"min_free_disk_mb": 4096},
            doctor_overrides={"disk_warn_free_gb": 1.0, "disk_fail_free_gb": 0.1},
        )
        cfg = load_config(self.config_path)
        low = SimpleNamespace(free=1 * 1024 ** 3, total=20 * 1024 ** 3, used=19 * 1024 ** 3)
        with mock.patch("doctor.shutil.disk_usage", return_value=low):
            res = doctor.run_doctor(cfg, check_local_targets=False)
        disk = next(c for c in res["checks"] if c["name"] == "disk")
        self.assertEqual(disk["status"], "fail")
        self.assertIn("min_free_disk_mb", disk["message"])
        self.assertIn("ctl prune", disk["suggestion"])
        ok = SimpleNamespace(free=10 * 1024 ** 3, total=20 * 1024 ** 3, used=10 * 1024 ** 3)
        with mock.patch("doctor.shutil.disk_usage", return_value=ok):
            res2 = doctor.run_doctor(cfg, check_local_targets=False)
        disk2 = next(c for c in res2["checks"] if c["name"] == "disk")
        self.assertEqual(disk2["status"], "pass")


# ---------------------------------------------------------------------------
# 4. Concurrent state writes / operator transitions / history
# ---------------------------------------------------------------------------


class StateConcurrencyAndTransitionTests(DrillBase):
    def test_concurrent_status_and_jsonl_writes_no_loss_no_half_json(self) -> None:
        cid, cdir, _ = self.make_challenge(name="race1", interaction="static")
        status_path = cdir / "status.json"
        update_status(
            self.cfg,
            cid,
            lambda s: (s.__setitem__("test_items", []), s.__setitem__("test_counter", 0)),
        )
        ctx = multiprocessing.get_context("fork")
        q: Any = ctx.Queue()
        procs = [
            ctx.Process(
                target=_mp_update_status_worker,
                args=(str(self.config_path), cid, f"p{i}", 15, q),
            )
            for i in range(4)
        ]
        for p in procs:
            p.start()
        parse_errors: list[str] = []
        reads = 0
        while any(p.is_alive() for p in procs):
            try:
                json.loads(status_path.read_text(encoding="utf-8"))
                reads += 1
            except FileNotFoundError:
                pass
            except Exception as exc:
                parse_errors.append(f"{type(exc).__name__}: {exc}")
            time.sleep(0.001)
        for p in procs:
            p.join(timeout=15)
            self.assertEqual(p.exitcode, 0)
        self.assertEqual(parse_errors, [])
        self.assertGreater(reads, 0)
        results = [q.get(timeout=2) for _ in procs]
        self.assertEqual(results, [None, None, None, None])
        st = read_status_path(status_path)
        assert st is not None
        self.assertEqual(int(st["test_counter"]), 60)
        items = st["test_items"]
        self.assertEqual(len(items), 60)
        self.assertEqual(len(set(items)), 60)
        activity = read_jsonl(cdir / "activity.jsonl")
        self.assertEqual(len(activity), 60)
        self.assertEqual(len({a.get("summary") for a in activity}), 60)

    def test_concurrent_steer_ack_writes_no_loss(self) -> None:
        cid, _cdir, _ = self.make_challenge(name="ackrace", interaction="static")
        ctx = multiprocessing.get_context("fork")
        q: Any = ctx.Queue()
        procs = [
            ctx.Process(
                target=_mp_steer_ack_worker,
                args=(str(self.config_path), cid, f"k{i}", 5, q),
            )
            for i in range(4)
        ]
        for p in procs:
            p.start()
        for p in procs:
            p.join(timeout=15)
            self.assertEqual(p.exitcode, 0)
        self.assertEqual([q.get(timeout=2) for _ in procs], [None, None, None, None])
        acks = load_steer_acks(self.cfg, cid)
        self.assertEqual(len(acks), 20)
        self.assertTrue(all(v.get("delivered") and v.get("applied") for v in acks.values()))
        # Raw ack JSON is complete/valid and queue JSONL has all lines.
        json.loads(steer_ack_path(self.cfg, cid).read_text(encoding="utf-8"))
        queue = [ln for ln in steer_queue_path(self.cfg, cid).read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(queue), 20)
        self.assertEqual(len({json.loads(ln)["id"] for ln in queue}), 20)

    def test_concurrent_ctl_note_and_steer_processes_no_loss(self) -> None:
        cid, cdir, _ = self.make_challenge(name="ctlrace", interaction="static")
        procs: list[tuple[subprocess.Popen[str], str]] = []
        for i in range(4):
            procs.append(
                (
                    subprocess.Popen(
                        [
                            sys.executable,
                            str(HARNESS_DIR / "ctl.py"),
                            "--config",
                            str(self.config_path),
                            "note",
                            "--challenge",
                            cid,
                            "--text",
                            f"concurrent note {i}",
                        ],
                        cwd=str(REPO_ROOT),
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                    ),
                    f"note-{i}",
                )
            )
            procs.append(
                (
                    subprocess.Popen(
                        [
                            sys.executable,
                            str(HARNESS_DIR / "ctl.py"),
                            "--config",
                            str(self.config_path),
                            "steer",
                            "--challenge",
                            cid,
                            "--text",
                            f"concurrent steer {i}",
                        ],
                        cwd=str(REPO_ROOT),
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                    ),
                    f"steer-{i}",
                )
            )
        for proc, label in procs:
            out, err = proc.communicate(timeout=20)
            self.assertEqual(proc.returncode, 0, f"{label}: {out} {err}")
            payload = json.loads(out)
            self.assertTrue(payload.get("ok"), f"{label}: {payload}")
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "todo")  # ctl note/steer do not change lifecycle status
        notes = (cdir / "notes.md").read_text(encoding="utf-8")
        for i in range(4):
            self.assertIn(f"concurrent note {i}", notes)
        queue = load_steer_queue(self.cfg, cid)
        self.assertEqual(len(queue), 4)
        self.assertEqual(len({r["id"] for r in queue}), 4)
        self.assertTrue(all((not r.get("delivered")) for r in queue))
        self.assertEqual(len(read_jsonl(cdir / "activity.jsonl")), 8)
        # Audit JSONL has all 8 mutating actions valid.
        audits = self.audit_records()
        self.assertGreaterEqual(len([a for a in audits if a.get("command") in ("note", "steer")]), 8)

    def test_requeue_stop_abandon_clear_wrapup_and_steer_state(self) -> None:
        cid, cdir, _ = self.make_challenge(name="clean1", interaction="static")

        def seed_transient() -> None:
            write_wrapup_request(self.cfg, cid, "stale wrapup", trigger="stall")
            append_jsonl(
                steer_queue_path(self.cfg, cid),
                {"id": "old-steer", "ts": now_iso(), "challenge_id": cid, "text": "old", "delivered": False},
            )
            save_steer_ack(self.cfg, cid, "old-steer", {"delivered": True, "applied": True})
            update_status(
                self.cfg,
                cid,
                lambda s: (
                    s.__setitem__("wrapup", {"triggered": True}),
                    s.__setitem__("wrapup_reason", "stale"),
                    s.__setitem__("steer_delivered_count", 1),
                    s.__setitem__("steer_last_delivered_at", now_iso()),
                ),
            )

        def assert_cleared() -> None:
            self.assertFalse(wrapup_request_path(self.cfg, cid).exists())
            self.assertFalse(steer_queue_path(self.cfg, cid).exists())
            self.assertFalse(steer_ack_path(self.cfg, cid).exists())
            st = read_status_path(cdir / "status.json")
            assert st is not None
            self.assertIsNone(st.get("wrapup"))
            self.assertIsNone(st.get("wrapup_reason"))
            self.assertEqual(int(st.get("steer_delivered_count") or 0), 0)
            self.assertIsNone(st.get("steer_last_delivered_at"))

        seed_transient()
        rc, payload, _ = self.run_ops("requeue", "--challenge", cid)
        self.assertEqual(rc, 0)
        self.assertTrue(payload["steer_state_cleaned"]["queue_removed"])
        assert_cleared()

        seed_transient()
        rc, payload, _ = self.run_ops("stop", "--challenge", cid, "--reason", "clean stop")
        self.assertEqual(rc, 0)
        assert_cleared()

        seed_transient()
        rc, payload, _ = self.run_ops("abandon", "--challenge", cid, "--reason", "clean abandon")
        self.assertEqual(rc, 0)
        assert_cleared()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "abandoned")

    def test_multi_attempt_history_preserved_across_retries(self) -> None:
        self.write_config(
            scheduling_overrides={
                "auto_retry": True,
                "max_attempts": 4,
                "retry_backoff_sec": 0,
            },
            consult_overrides={"auto_on_exhausted": False},
        )
        cid, cdir, _ = self.make_challenge(name="hist3", interaction="static")
        self.write_fake_control(
            cdir,
            attempts=[
                {"mode": "solve", "final": {"status": "stuck", "summary": "attempt1", "next_steps": "try 2"}},
                {"mode": "solve", "final": {"status": "stuck", "summary": "attempt2", "next_steps": "try 3"}},
                {"mode": "solve", "final": {"status": "solved", "flag": "flag{third_time}", "summary": "attempt3", "next_steps": ""}},
            ],
        )
        coord = Coordinator(load_config(self.config_path))
        coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "solved")
        self.assertEqual(st["attempts"], 3)
        hist = st["attempt_history"]
        self.assertEqual(len(hist), 3)
        self.assertEqual([int(e["attempt"]) for e in hist], [1, 2, 3])
        self.assertEqual([e["status"] for e in hist], ["stuck", "stuck", "solved"])
        self.assertEqual(int(st["tokens_total"]), 90)
        for n in (1, 2, 3):
            self.assertTrue((self.state / "results" / f"{common.slug_of(cid)}.attempt{n}.json").exists())

    def test_flag_result_transitions_idempotent_needs_review_ok_fail_ok(self) -> None:
        cid, cdir, _ = self.make_challenge(name="reviewidem", interaction="static")
        self.write_fake_control(
            cdir,
            final={
                "status": "solved",
                "flag": "flag{review_me}",
                "flag_confidence": "low",
                "evidence": "exp/solve.py output",
                "summary": "low confidence",
                "next_steps": "",
            },
        )
        rc = worker.run_challenge(load_config(self.config_path), cid)
        self.assertEqual(rc, 0)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "needs_review")

        rc, p_ok, _ = self.run_ops(
            "flag-result", "--challenge", cid, "--sub", "main", "--flag", "flag{review_me}", "--ok"
        )
        self.assertEqual(rc, 0)
        self.assertEqual(p_ok["status"], "solved")
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(len(st["flags"]), 1)
        first_verified_at = st["flags"][0].get("verified_at")
        self.assertEqual(st["flags"][0].get("review_status"), "confirmed")
        self.assertFalse(st["flags"][0].get("needs_review"))

        # Repeated ok is idempotent for status/flags (verified_at stable).
        rc, p_ok2, _ = self.run_ops(
            "flag-result", "--challenge", cid, "--sub", "main", "--flag", "flag{review_me}", "--ok"
        )
        self.assertEqual(rc, 0)
        self.assertEqual(p_ok2["status"], "solved")
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(len(st["flags"]), 1)
        self.assertEqual(st["flags"][0].get("verified_at"), first_verified_at)

        rc, p_fail, _ = self.run_ops(
            "flag-result", "--challenge", cid, "--sub", "main", "--flag", "flag{review_me}", "--fail", "--reason", "wrong"
        )
        self.assertEqual(rc, 0)
        self.assertEqual(p_fail["status"], "stuck")
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(len(st["flags"]), 1)
        self.assertFalse(st["flags"][0]["verified"])
        self.assertEqual(st["flags"][0].get("review_status"), "rejected")

        rc, p_ok3, _ = self.run_ops(
            "flag-result", "--challenge", cid, "--sub", "main", "--flag", "flag{review_me}", "--ok"
        )
        self.assertEqual(rc, 0)
        self.assertEqual(p_ok3["status"], "solved")
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(len(st["flags"]), 1)
        self.assertTrue(st["flags"][0]["verified"])
        self.assertEqual(st["flags"][0].get("review_status"), "confirmed")


# ---------------------------------------------------------------------------
# 5. Worker signal handling + sandbox cleanup
# ---------------------------------------------------------------------------


class WorkerSignalDrillTests(WaitMixin, SandboxTestBase):
    def test_worker_sigterm_cleans_sandbox_agent_dir_and_writes_result(self) -> None:
        self.write_config(
            worker_overrides={"rpc_enabled": False, "timeout_sec": 30},
            sandbox_overrides={
                "enabled": True,
                "host_pi_config_dir": str(self.host_pi_agent),
                "start_timeout_sec": 5,
                "stop_timeout_sec": 2,
            },
            scheduling_overrides={"auto_retry": False},
            consult_overrides={"auto_on_exhausted": False},
        )
        self.cfg = load_config(self.config_path)
        cid, cdir, _ = self.make_challenge(category="crypto", name="sigterm1", interaction="static")
        self.write_fake_control(cdir, mode="sleep")
        proc = subprocess.Popen(
            [
                sys.executable,
                str(HARNESS_DIR / "worker.py"),
                "--challenge",
                cid,
                "--config",
                str(self.config_path),
            ],
            cwd=str(HARNESS_DIR),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        agent_dir: Path | None = None
        try:
            def running_with_agent_dir() -> bool:
                nonlocal agent_dir
                st = read_status_path(cdir / "status.json")
                if not st or st.get("status") != "running":
                    return False
                raw = st.get("sandbox_agent_dir")
                if not raw or not Path(raw).exists():
                    return False
                agent_dir = Path(raw)
                return True

            self.assertTrue(self.wait_until(running_with_agent_dir, timeout=10), "sandbox worker did not start")
            proc.terminate()
            proc.wait(timeout=10)
            st = read_status_path(cdir / "status.json")
            assert st is not None
            self.assertEqual(st["status"], "stuck")
            self.assertIn("interrupted by signal", str(st["last_error"]))
            self.assertEqual(st["last_failure_type"], "pi_error")
            self.assertIsNotNone(agent_dir)
            self.assertFalse(agent_dir.exists())
            result = json.loads((self.state / "results" / f"{common.slug_of(cid)}.json").read_text(encoding="utf-8"))
            self.assertEqual(result.get("signal"), "SIGTERM")
            self.assertIn("interrupted by signal", str(result.get("error_message")))
            hist = st["attempt_history"][-1]
            self.assertEqual(hist["failure_type"], "pi_error")
            calls = self.docker_calls()
            self.assertTrue(
                any(len(c) >= 3 and c[0] == "rm" and c[1] == "-f" and c[-1] == f"ciscn-sbx-{common.slug_of(cid)}" for c in calls),
                f"docker rm -f not called: {calls}",
            )
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
            for pipe in (proc.stdout, proc.stderr):
                if pipe:
                    with contextlib.suppress(Exception):
                        pipe.close()
            if agent_dir is not None and agent_dir.exists():
                import shutil

                shutil.rmtree(agent_dir, ignore_errors=True)


# ---------------------------------------------------------------------------
# 6. Control plane / skill contract / dashboard+monitor corruption tolerance
# ---------------------------------------------------------------------------


class ControlPlaneDrillTests(DrillBase):
    def test_skill_commands_and_paths_exist_and_usable(self) -> None:
        skill = REPO_ROOT / ".pi" / "skills" / "ctf-orchestrator" / "SKILL.md"
        mirror = HARNESS_DIR / "ORCHESTRATOR.md"
        self.assertTrue(skill.is_file())
        self.assertTrue(mirror.is_file())
        text = skill.read_text(encoding="utf-8")
        self.assertEqual(text, mirror.read_text(encoding="utf-8"))
        self.assertNotIn("当前占位，未消费", text)
        self.assertNotIn("当前仅入队，delivered=false", text)

        scripts = sorted(set(re.findall(r"harness/([A-Za-z0-9_]+\.py)", text)))
        self.assertTrue(scripts)
        for name in scripts:
            self.assertTrue((HARNESS_DIR / name).is_file(), name)
        for rel in (
            "harness/config.toml",
            "harness/prompts/base.md",
            "harness/ORCHESTRATOR.md",
            ".pi/skills/ctf-orchestrator/SKILL.md",
            "benchmark/2025-quals/targets/targets.json",
            "benchmark/2025-quals/targets/start_target.sh",
            "benchmark/2025-quals/targets/stop_target.sh",
            "benchmark/2025-quals/targets/restart_target.sh",
        ):
            self.assertTrue((REPO_ROOT / rel).exists(), rel)

        # Every referenced script accepts --help (no model / docker mutation).
        for name in scripts:
            proc = subprocess.run(
                [sys.executable, str(HARNESS_DIR / name), "--help"],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(proc.returncode, 0, f"{name} --help failed: {proc.stderr[:300]}")

        # Every ctl subcommand used by the skill exists in the parser/schema.
        schema = ctl.schema_document()
        schema_keys = set(schema["commands"].keys())
        known = {
            "policy", "consult", "target", "retry", "requeue", "pause", "resume",
            "abandon", "stop", "note", "steer", "parallel", "flag-result",
            "target-grant", "target-release", "status", "doctor", "prune",
            "intake", "schema", "help",
        }
        referenced: set[str] = set()
        for line in text.splitlines():
            for m in re.finditer(r"harness/ctl\.py((?:\s+(?:--?[A-Za-z0-9_=-]+))*?)\s+([a-z][a-z-]*)", line):
                token = m.group(2)
                if token in known:
                    referenced.add(token)
        self.assertTrue({"doctor", "policy", "steer", "parallel", "consult", "prune"}.issubset(referenced), referenced)
        for cmd in referenced:
            self.assertIn(cmd, known)
        self.assertIn("prune", schema_keys)
        self.assertIn("consult", schema_keys)

        # Read-only command surface runs on temp state (no real model calls).
        code, schem, _ = self.run_ctl_json("schema")
        self.assertEqual(code, 0)
        assert isinstance(schem, dict) and schem["ok"]
        code, pol, _ = self.run_ctl_json("policy", "get")
        self.assertEqual(code, 0)
        assert isinstance(pol, dict) and pol["ok"]
        code, st, _ = self.run_ctl_json("status")
        self.assertEqual(code, 0)
        assert isinstance(st, dict) and st["ok"]
        # Use a side-effect-free fake pi for doctor (base fake pi writes notes when invoked).
        doctor_pi = self.root / "fake_pi_doctor_models"
        doctor_pi.write_text(
            "#!/usr/bin/env python3\n"
            "import sys\n"
            "if '--list-models' in sys.argv:\n"
            "    print('provider  model             context')\n"
            "    print('mock      mock-model        100K')\n"
            "    sys.exit(0)\n"
            "sys.exit(1)\n",
            encoding="utf-8",
        )
        doctor_pi.chmod(doctor_pi.stat().st_mode | stat.S_IXUSR)
        self.write_config(
            pi_overrides={
                "executable": str(doctor_pi),
                "provider": "mock",
                "model": "mock-model",
            },
            consult_overrides={"provider": "", "model": ""},
            scheduling_overrides={"min_free_mem_mb": 0, "min_free_disk_mb": 0},
        )
        code, doc, _ = self.run_ctl_json("doctor")
        self.assertEqual(code, 0)
        assert isinstance(doc, dict) and doc["ok"] and "checks" in doc
        code, dig, _ = self.run_monitor_json("watch", "--json", "--once")
        self.assertEqual(code, 0)
        assert isinstance(dig, dict)
        self.assertIn("board", dig)
        rc, pend, _ = self.run_ops("pending")
        self.assertEqual(rc, 0)
        self.assertIsInstance(pend, list)

    def test_ctl_json_errors_and_corrupt_state_status(self) -> None:
        self.make_challenge(name="good1", interaction="static")
        bad_dir = self.challenges / "crypto" / "corrupt"
        bad_dir.mkdir(parents=True, exist_ok=True)
        (bad_dir / "status.json").write_text("{not valid json", encoding="utf-8")
        list_dir = self.challenges / "crypto" / "listjson"
        list_dir.mkdir(parents=True, exist_ok=True)
        (list_dir / "status.json").write_text("[1, 2, 3]\n", encoding="utf-8")
        weird_cid, weird_dir, _ = self.make_challenge(name="weird1", interaction="static")
        update_status(
            self.cfg,
            weird_cid,
            lambda s: s.update(
                {
                    "attempts": "oops",
                    "max_attempts": "bad",
                    "wave": {"x": 1},
                    "tokens_total": "n/a",
                    "infra_failures": "bad",
                    "context_tokens": "x",
                    "cumulative_tokens": "y",
                    "flags": "not-a-list",
                    "subquestions": "single-sub",
                    "started_at": "not-iso",
                    "last_error": 123,
                }
            ),
        )
        code, payload, raw = self.run_ctl_json("retry", "--challenge", "crypto/does-not-exist")
        self.assertNotEqual(code, 0)
        assert isinstance(payload, dict)
        self.assertFalse(payload["ok"])
        self.assertTrue(payload.get("error"))
        code, badarg, _ = self.run_ctl_json("retry", "--challenge")
        self.assertNotEqual(code, 0)
        assert isinstance(badarg, dict) and badarg["ok"] is False and badarg.get("error")

        code, st, _ = self.run_ctl_json("status")
        self.assertEqual(code, 0)
        assert isinstance(st, dict) and st["ok"]
        ids = {c["id"] for c in st["challenges"]}
        self.assertIn("crypto/good1", ids)
        self.assertIn(weird_cid, ids)
        self.assertNotIn("crypto/corrupt", ids)
        self.assertNotIn("crypto/listjson", ids)

    def test_monitor_and_dashboard_tolerate_corrupt_status_and_huge_logs(self) -> None:
        cid, cdir, _ = self.make_challenge(name="huge1", interaction="static")
        bad_dir = self.challenges / "crypto" / "corrupt2"
        bad_dir.mkdir(parents=True, exist_ok=True)
        (bad_dir / "status.json").write_text("{broken", encoding="utf-8")
        # Huge event log + huge global events.jsonl, plus a very long single line.
        logs_dir = self.state / "logs"
        logs_dir.mkdir(parents=True, exist_ok=True)
        slug = common.slug_of(cid)
        huge_log = logs_dir / f"{slug}.events.jsonl"
        with huge_log.open("w", encoding="utf-8") as f:
            for i in range(18000):
                f.write(json.dumps({"type": "message_update", "i": i, "delta": "x" * 80}) + "\n")
            f.write(json.dumps({"type": "message_end", "blob": "z" * 12000}) + "\n")
        self.assertGreater(huge_log.stat().st_size, 1024 * 1024)
        with (self.state / "events.jsonl").open("a", encoding="utf-8") as f:
            for i in range(2000):
                f.write(json.dumps({"ts": now_iso(), "event": "heartbeat", "i": i, "pad": "y" * 120}) + "\n")

        code, digest, _ = self.run_monitor_json("watch", "--json", "--once")
        self.assertEqual(code, 0)
        assert digest is not None
        ids = {c["id"] for c in digest["challenges"]}
        self.assertIn(cid, ids)
        self.assertNotIn("crypto/corrupt2", ids)
        self.assertIn("disk_free_mb", digest["board"]["resources"])

        app = dashboard.DashboardState(load_config(self.config_path))
        snap = app.build_snapshot()
        self.assertTrue(snap["ok"])
        snap_ids = {c["id"] for c in snap["challenges"]}
        self.assertIn(cid, snap_ids)
        self.assertNotIn("crypto/corrupt2", snap_ids)
        detail = app.get_challenge_detail(cid)
        assert detail is not None
        self.assertTrue(detail["raw_events"]["exists"])
        raw = app.get_raw_events(cid, lines=5)
        self.assertTrue(raw["ok"])
        self.assertLessEqual(len(raw["lines"]), 5)
        self.assertTrue(any(len(line) > 4000 for line in raw["lines"]) or raw.get("any_line_truncated"))
        self.assertIsNone(app.get_challenge_detail("crypto/corrupt2"))

        # Empty challenges dir does not crash snapshot/monitor.
        empty_challenges = self.root / "empty_challenges"
        empty_challenges.mkdir()
        cfg_empty = load_config(self.config_path)
        cfg_empty["paths"]["challenges_dir"] = str(empty_challenges)
        empty_snap = dashboard.DashboardState(cfg_empty).build_snapshot()
        self.assertTrue(empty_snap["ok"])
        self.assertEqual(empty_snap["challenges"], [])
        digest_empty, _cur = monitor.compute_digest(cfg_empty, {}, initial=True)
        self.assertEqual(digest_empty["challenges"], [])

    def test_doctor_missing_targets_and_consult_are_warnings_not_failures(self) -> None:
        bin_dir = self.root / "fakebin2"
        bin_dir.mkdir()
        docker = bin_dir / "docker"
        docker.write_text(
            f"""#!{sys.executable}
import sys
args = sys.argv[1:]
if args and args[0] == "info":
    print("29.9.0-fake")
    sys.exit(0)
if args and args[0] == "image" and len(args) >= 2 and args[1] == "inspect":
    sys.exit(0)
sys.exit(0)
""",
            encoding="utf-8",
        )
        docker.chmod(docker.stat().st_mode | stat.S_IXUSR)
        fake_pi = self.root / "fake_pi_models2"
        fake_pi.write_text(
            f"""#!{sys.executable}
import sys
if "--list-models" in sys.argv:
    print("provider  model             context")
    print("mock      mock-model        100K")
    sys.exit(0)
sys.exit(1)
""",
            encoding="utf-8",
        )
        fake_pi.chmod(fake_pi.stat().st_mode | stat.S_IXUSR)
        meminfo = self.root / "meminfo_good2"
        meminfo.write_text("MemTotal: 32000000 kB\nMemAvailable: 8192000 kB\n", encoding="utf-8")
        self.write_config(
            pi_overrides={"executable": str(fake_pi), "provider": "mock", "model": "mock-model"},
            consult_overrides={"provider": "", "model": "", "auto_on_exhausted": True},
            scheduling_overrides={"min_free_mem_mb": 2048, "meminfo_path": str(meminfo), "min_free_disk_mb": 0},
            orchestrator_overrides={"targets_dir": str(self.root / "no-targets-here")},
        )
        cfg = load_config(self.config_path)
        with mock.patch.dict(os.environ, {"PATH": str(bin_dir)}):
            res = doctor.run_doctor(cfg)
        checks = {c["name"]: c for c in res["checks"]}
        self.assertEqual(checks["worker_model"]["status"], "pass")
        self.assertEqual(checks["consult_model"]["status"], "warn")
        self.assertEqual(checks["target_images"]["status"], "warn")
        self.assertEqual(checks["local_targets"]["status"], "warn")
        self.assertEqual(res["counts"]["fail"], 0, res)
        self.assertTrue(res["healthy"])

        # Production static/local worker still runs with missing benchmark helper dir.
        self.assertFalse((self.root / "no-targets-here").exists())
        self.write_config(
            pi_overrides={"executable": str(self.fake_pi)},
            scheduling_overrides={"min_free_mem_mb": 0, "min_free_disk_mb": 0},
            orchestrator_overrides={"targets_dir": str(self.root / "no-targets-here")},
            consult_overrides={"auto_on_exhausted": False},
        )
        cid, cdir, _ = self.make_challenge(name="nohelper", interaction="static")
        self.write_fake_control(
            cdir,
            final={"status": "solved", "flag": "flag{no_helper_ok}", "summary": "ok", "next_steps": ""},
        )
        coord = Coordinator(load_config(self.config_path))
        coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "solved")


if __name__ == "__main__":
    unittest.main()
