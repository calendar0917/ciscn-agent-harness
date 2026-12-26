"""Offline regression tests for RUN5 fixes (pending updates, consult rounds,
wrapup deadline consistency/cap, flaky-test robustness). No real models/tokens."""

from __future__ import annotations

import concurrent.futures
import contextlib
import io
import json
import os
import stat
import subprocess
import sys
import threading
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

HARNESS_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HARNESS_DIR))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_control_plane  # noqa: E402
import test_harness  # noqa: E402
import test_rpc  # noqa: E402
import consult  # noqa: E402
import monitor  # noqa: E402
import worker  # noqa: E402
from common import (  # noqa: E402
    atomic_write_json,
    challenge_dir,
    load_config,
    now_iso,
    parse_iso,
    path_cfg,
    read_jsonl,
    read_status_path,
    update_status,
    wrapup_request_path,
)
from coordinator import Coordinator  # noqa: E402


def _parse_iso_epoch(value: Any) -> float | None:
    return parse_iso(value)


class ConsultPendingTests(test_control_plane.ControlPlaneBase):
    def _write_script(self, name: str, body: str) -> Path:
        path = self.root / name
        path.write_text("#!/usr/bin/env python3\n" + body, encoding="utf-8")
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
        return path

    def _pending_rows(self) -> list[dict[str, Any]]:
        return read_jsonl(self.state / "consult" / "pending.jsonl")

    def test_manual_ctl_and_direct_ask_update_pending_and_monitor(self) -> None:
        script = self._write_script(
            "fake_consult_ok.py",
            "import sys\nprint('CONSULT_OK_ADVICE: inspect the second branch')\nsys.exit(0)\n",
        )
        self.write_config(
            consult_overrides={
                "provider": "mock",
                "model": "strong-model",
                "executable": str(script),
                "timeout_sec": 5,
            }
        )
        cid, cdir, _ = self.make_challenge(
            name="secretname", title="Secret Title", interaction="static"
        )
        (cdir / "notes.md").write_text(
            "# notes\nflag{supersecretflag} http://10.9.8.7:8080 192.168.1.5 secretname\n"
            "technical note: padding oracle on CBC block 2\n",
            encoding="utf-8",
        )
        code, p, _ = self.run_ctl_json(
            "consult", "request", "--challenge", cid,
            "--question", "How to approach flag{supersecretflag} at 10.9.8.7:8080?",
        )
        self.assertEqual(code, 0)
        assert isinstance(p, dict)
        req1 = p["request_file"]
        rows = self._pending_rows()
        self.assertEqual(rows[-1]["status"], "pending")

        code, p2, _ = self.run_ctl_json("consult", "ask", "--request", str(req1))
        self.assertEqual(code, 0)
        assert isinstance(p2, dict)
        self.assertEqual(p2["status"], "answered")
        self.assertFalse(p2["pending"])
        rows = self._pending_rows()
        row1 = [r for r in rows if r.get("request_file") == str(req1)][-1]
        self.assertEqual(row1["status"], "answered")
        self.assertTrue(row1.get("response_file") and Path(row1["response_file"]).exists())
        self.assertTrue(row1.get("answered_at"))
        self.assertEqual(row1.get("returncode"), 0)
        self.assertIn("duration_sec", row1)
        self.assertEqual(row1.get("model"), "strong-model")
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["consult_request"]["status"], "answered")
        self.assertTrue(Path(st["consult_request"]["response_file"]).exists())
        # Answered consult must not remain in monitor pending alerts.
        digest, _ = monitor.compute_digest(load_config(self.config_path), {}, initial=True)
        self.assertNotIn(cid, [a.get("challenge_id") for a in digest["alerts"]["consult_pending"]])

        # Direct consult.py ask (without ctl) also updates pending/status.
        proc = subprocess.run(
            [
                sys.executable,
                str(HARNESS_DIR / "consult.py"),
                "--config",
                str(self.config_path),
                "ask",
                "--challenge",
                cid,
                "--question",
                "neutral follow-up technical question",
            ],
            cwd=str(HARNESS_DIR),
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        rows = self._pending_rows()
        answered = [r for r in rows if r.get("status") == "answered"]
        self.assertEqual(len(answered), 2)
        self.assertTrue(all(r.get("response_file") for r in answered))
        # Request prompt remains sanitized.
        prompt_files = [str(Path(str(r["request_file"])).with_suffix(".prompt.txt")) for r in answered]
        for pf in prompt_files:
            text = Path(pf).read_text(encoding="utf-8")
            for leak in ("supersecretflag", "10.9.8.7", "192.168.1.5", "secretname", "Secret Title"):
                self.assertNotIn(leak, text)

    def test_consult_failure_and_timeout_mark_pending_failed(self) -> None:
        failing = self._write_script(
            "fake_consult_fail.py",
            "import sys\nprint('provider unavailable', file=sys.stderr)\nsys.exit(3)\n",
        )
        self.write_config(
            consult_overrides={
                "provider": "mock",
                "model": "strong-model",
                "executable": str(failing),
                "timeout_sec": 5,
            }
        )
        cid, cdir, _ = self.make_challenge(name="failconsult", interaction="static")
        code, p, _ = self.run_ctl_json(
            "consult", "ask", "--challenge", cid, "--question", "neutral question"
        )
        self.assertNotEqual(code, 0)
        rows = self._pending_rows()
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["status"], "failed")
        self.assertEqual(row.get("returncode"), 3)
        self.assertTrue(row.get("response_file") and Path(row["response_file"]).exists())
        self.assertTrue(row.get("answered_at"))
        self.assertIn("duration_sec", row)
        self.assertEqual(row.get("model"), "strong-model")
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["consult_request"]["status"], "failed")

        slow = self._write_script(
            "fake_consult_slow.py",
            "import time\ntime.sleep(4)\nprint('late advice')\n",
        )
        self.write_config(
            consult_overrides={
                "provider": "mock",
                "model": "strong-model",
                "executable": str(slow),
                "timeout_sec": 1,
            }
        )
        cfg = load_config(self.config_path)
        req = consult.create_request(cfg, cid, "neutral timeout question")
        t0 = time.monotonic()
        proc = subprocess.run(
            [
                sys.executable,
                str(HARNESS_DIR / "consult.py"),
                "--config",
                str(self.config_path),
                "ask",
                "--request",
                req["request_file"],
            ],
            cwd=str(HARNESS_DIR),
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertLess(time.monotonic() - t0, 4.0)
        self.assertNotEqual(proc.returncode, 0)
        rows = self._pending_rows()
        row2 = [r for r in rows if r.get("request_file") == req["request_file"]][-1]
        self.assertEqual(row2["status"], "failed")
        self.assertTrue(row2.get("timed_out"))
        self.assertTrue(row2.get("answered_at"))
        self.assertIn("timed out", str(row2.get("error") or ""))
        self.assertIn("duration_sec", row2)
        st2 = read_status_path(cdir / "status.json")
        assert st2 is not None
        self.assertEqual(st2["consult_request"]["status"], "failed")

    def test_concurrent_pending_updates_are_locked_and_lossless(self) -> None:
        self.write_config(consult_overrides={"provider": "mock", "model": "m"})
        cfg = load_config(self.config_path)
        cid, cdir, _ = self.make_challenge(name="concord", interaction="static")
        reqs = []
        for i in range(3):
            reqs.append(consult.create_request(cfg, cid, f"question {i}")["request_file"])
        rows = self._pending_rows()
        self.assertEqual(len(rows), 3)

        def upd(i: int) -> None:
            for n in range(15):
                consult.update_pending_record(
                    cfg,
                    reqs[i],
                    {
                        "status": "answered",
                        "response_file": f"/tmp/resp-{i}.md",
                        "answered_at": now_iso(),
                        "returncode": 0,
                        "duration_sec": 0.1 + n * 0.001,
                        "model": "m",
                        "n": n,
                    },
                )

        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
            list(ex.map(upd, range(3)))
        rows = self._pending_rows()
        self.assertEqual(len(rows), 3)
        by_req = {r["request_file"]: r for r in rows}
        for i, req in enumerate(reqs):
            self.assertEqual(by_req[req]["status"], "answered")
            self.assertEqual(by_req[req]["n"], 14)


class ConsultRoundPolicyTests(test_harness.HarnessTestBase):
    def _write_advice_script(self, marker: str = "ADVICE_ROUND_MARKER") -> Path:
        script = self.root / "fake_consult_round.py"
        script.write_text(
            "#!/usr/bin/env python3\n"
            "import sys\n"
            f"print({marker!r} + ': try a different algebra/placement verification')\n",
            encoding="utf-8",
        )
        script.chmod(script.stat().st_mode | stat.S_IXUSR)
        return script

    def _new_policy_overrides(self, script: Path | None = None, **extra: Any) -> dict[str, Any]:
        out: dict[str, Any] = {
            "auto_on_attempt_failure": True,
            "first_consult_after_failed_attempts": 1,
            "failed_attempts_between_consults": 1,
            "max_consult_rounds": 3,
            "extra_attempts_per_consult": 1,
            "provider": "mock" if script else "",
            "model": "strong-model" if script else "",
        }
        if script is not None:
            out["executable"] = str(script)
        out.update(extra)
        return out

    def _pending_rows(self) -> list[dict[str, Any]]:
        return read_jsonl(self.state / "consult" / "pending.jsonl")

    def test_first_failed_attempt_triggers_sanitized_consult_and_injects_advice(self) -> None:
        script = self._write_advice_script("FIRST_ROUND_ADVICE")
        self.write_config(
            scheduling_overrides={"auto_retry": True, "max_attempts": 3, "retry_backoff_sec": 0},
            consult_overrides=self._new_policy_overrides(script),
        )
        cid, cdir, _ = self.make_challenge(
            name="consultone", title="SecretTitle", interaction="static"
        )
        (cdir / "notes.md").write_text(
            "# notes\nflag{SECRET_FLAG_VALUE} http://10.9.8.7:8080 consultone SecretTitle\n"
            "technical finding: suspected tcache safe-linking bypass missing\n",
            encoding="utf-8",
        )
        self.write_fake_control(
            cdir,
            attempts=[
                {"final": {"status": "stuck", "summary": "dead end A", "next_steps": "try new idea"}},
                {
                    "final": {
                        "status": "solved",
                        "flag": "flag{consult_round_ok}",
                        "summary": "solved with advice",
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
        hist = st.get("consult_history") or []
        self.assertEqual(len(hist), 1)
        r1 = hist[0]
        self.assertEqual(r1["round"], 1)
        self.assertEqual(r1["status"], "answered")
        self.assertTrue(r1["used_for_retry"])
        self.assertEqual(r1["used_by_attempt"], 2)
        self.assertTrue(Path(r1["request_file"]).exists())
        self.assertTrue(Path(r1["response_file"]).exists())
        self.assertEqual(int(st.get("consult_rounds") or 0), 1)
        self.assertIn("FIRST_ROUND_ADVICE", str(st.get("consult_advice") or ""))
        self.assertEqual(int(st.get("consult_extra_attempts_left") or 0), 0)
        self.assertIs(st.get("retry_uses_extra_attempt"), False)
        notes = (cdir / "notes.md").read_text(encoding="utf-8")
        self.assertIn("[consult]", notes)
        self.assertIn("FIRST_ROUND_ADVICE", notes)
        prompt = (self.state / "logs" / "crypto__consultone.prompt.md").read_text(encoding="utf-8")
        self.assertIn("## Consultant advice", prompt)
        self.assertIn("FIRST_ROUND_ADVICE", prompt)
        self.assertIn("### Consult round 1", prompt)
        attempt_hist = st.get("attempt_history") or []
        self.assertEqual(attempt_hist[1].get("source"), "consult")
        self.assertEqual(attempt_hist[1].get("consult_round"), 1)
        # Outgoing consult prompt must be sanitized.
        outgoing = Path(r1["request_file"]).with_suffix(".prompt.txt").read_text(encoding="utf-8")
        for leak in ("SECRET_FLAG_VALUE", "10.9.8.7", "consultone", "SecretTitle"):
            self.assertNotIn(leak, outgoing)
        self.assertTrue((self._pending_rows() or [])[-1]["status"] == "answered")

    def test_multi_round_consult_capped_and_extra_attempts_bounded(self) -> None:
        script = self._write_advice_script("MULTI_ADVICE")
        self.write_config(
            scheduling_overrides={"auto_retry": True, "max_attempts": 1, "retry_backoff_sec": 0},
            consult_overrides=self._new_policy_overrides(
                script, max_consult_rounds=3, extra_attempts_per_consult=1
            ),
        )
        cid, cdir, _ = self.make_challenge(name="consultmulti", interaction="static")
        self.write_fake_control(
            cdir,
            final={"status": "stuck", "summary": "still stuck", "next_steps": "new direction"},
        )
        coord = Coordinator(load_config(self.config_path))
        coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "stuck")
        self.assertEqual(st["attempts"], 4)
        hist = st.get("consult_history") or []
        self.assertEqual(len(hist), 3)
        self.assertEqual([h["round"] for h in hist], [1, 2, 3])
        self.assertEqual([h["used_by_attempt"] for h in hist], [2, 3, 4])
        self.assertTrue(all(h["status"] == "answered" for h in hist))
        self.assertEqual(len({h["request_file"] for h in hist}), 3)
        self.assertEqual(int(st.get("consult_rounds") or 0), 3)
        self.assertEqual(int(st.get("consult_extra_attempts_left") or 0), 0)
        self.assertFalse(st.get("auto_retry_scheduled"))
        self.assertTrue(st.get("auto_retry_exhausted"))
        prompt = (self.state / "logs" / "crypto__consultmulti.prompt.md").read_text(encoding="utf-8")
        self.assertIn("### Consult round 1", prompt)
        self.assertIn("### Consult round 2", prompt)
        self.assertIn("### Consult round 3", prompt)
        rows = [r for r in self._pending_rows() if r.get("challenge_id") == cid]
        self.assertEqual(len(rows), 3)
        self.assertTrue(all(r["status"] == "answered" and r.get("response_file") for r in rows))
        events = self.read_events()
        self.assertEqual(
            len([e for e in events if e.get("event") == "consult_extra_attempt_scheduled"]), 3
        )
        # No pending alert after all requests were answered.
        digest, _ = monitor.compute_digest(load_config(self.config_path), {}, initial=True)
        self.assertNotIn(cid, [a.get("challenge_id") for a in digest["alerts"]["consult_pending"]])

    def test_between_consults_threshold_and_normal_attempts_do_not_grant_extra(self) -> None:
        script = self._write_advice_script("BETWEEN_ADVICE")
        self.write_config(
            scheduling_overrides={"auto_retry": True, "max_attempts": 4, "retry_backoff_sec": 0},
            consult_overrides=self._new_policy_overrides(
                script,
                first_consult_after_failed_attempts=1,
                failed_attempts_between_consults=2,
                max_consult_rounds=2,
                extra_attempts_per_consult=1,
            ),
        )
        cid, cdir, _ = self.make_challenge(name="consultbetween", interaction="static")
        self.write_fake_control(
            cdir,
            final={"status": "stuck", "summary": "stuck", "next_steps": "none"},
        )
        coord = Coordinator(load_config(self.config_path))
        coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["attempts"], 4)
        hist = st.get("consult_history") or []
        self.assertEqual([h["round"] for h in hist], [1, 2])
        self.assertEqual([h["trigger_attempt"] for h in hist], [1, 3])
        self.assertEqual([h["used_by_attempt"] for h in hist], [2, 4])
        self.assertEqual(int(st.get("consult_extra_attempts_left") or 0), 0)

    def test_no_model_creates_single_pending_request_without_infinite_retries(self) -> None:
        self.write_config(
            scheduling_overrides={"auto_retry": True, "max_attempts": 2, "retry_backoff_sec": 0},
            consult_overrides=self._new_policy_overrides(None),
        )
        cid, cdir, _ = self.make_challenge(name="consultnomodel", interaction="static")
        self.write_fake_control(
            cdir,
            final={"status": "stuck", "summary": "need idea", "next_steps": "consult"},
        )
        coord = Coordinator(load_config(self.config_path))
        coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["attempts"], 2)
        self.assertEqual(st["status"], "stuck")
        self.assertTrue(st.get("auto_retry_exhausted"))
        hist = st.get("consult_history") or []
        self.assertEqual(len(hist), 1)
        self.assertEqual(hist[0]["status"], "pending")
        self.assertEqual(hist[0]["round"], 1)
        self.assertEqual(int(st.get("consult_extra_attempts_left") or 0), 0)
        rows = [r for r in self._pending_rows() if r.get("challenge_id") == cid]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["status"], "pending")
        events = self.read_events()
        self.assertEqual(len([e for e in events if e.get("event") == "consult_pending"]), 1)
        digest, _ = monitor.compute_digest(load_config(self.config_path), {}, initial=True)
        pending_ids = [a.get("challenge_id") for a in digest["alerts"]["consult_pending"]]
        self.assertIn(cid, pending_ids)

    def test_consult_failure_does_not_block_normal_retry_schedule(self) -> None:
        failing = self.root / "fake_consult_fail_round.py"
        failing.write_text(
            "#!/usr/bin/env python3\nimport sys\nprint('boom', file=sys.stderr)\nsys.exit(3)\n",
            encoding="utf-8",
        )
        failing.chmod(failing.stat().st_mode | stat.S_IXUSR)
        self.write_config(
            scheduling_overrides={"auto_retry": True, "max_attempts": 2, "retry_backoff_sec": 0},
            consult_overrides=self._new_policy_overrides(failing),
        )
        cid, cdir, _ = self.make_challenge(name="consultfail", interaction="static")
        self.write_fake_control(
            cdir,
            attempts=[
                {"final": {"status": "stuck", "summary": "first fail", "next_steps": "try another"}},
                {
                    "final": {
                        "status": "solved",
                        "flag": "flag{after_failed_consult}",
                        "summary": "solved on normal retry",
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
        hist = st.get("consult_history") or []
        self.assertEqual(len(hist), 1)
        self.assertEqual(hist[0]["status"], "failed")
        self.assertFalse(hist[0]["used_for_retry"])
        self.assertEqual(int(st.get("consult_extra_attempts_left") or 0), 0)
        rows = [r for r in self._pending_rows() if r.get("challenge_id") == cid]
        self.assertEqual(rows[-1]["status"], "failed")
        self.assertTrue(any(e.get("event") == "consult_error" for e in self.read_events()))
        prompt = (self.state / "logs" / "crypto__consultfail.prompt.md").read_text(encoding="utf-8")
        self.assertNotIn("## Consultant advice", prompt)

    def test_consult_timeout_does_not_block_normal_retry_schedule(self) -> None:
        slow = self.root / "fake_consult_timeout_round.py"
        slow.write_text(
            "#!/usr/bin/env python3\nimport time\ntime.sleep(4)\nprint('late')\n",
            encoding="utf-8",
        )
        slow.chmod(slow.stat().st_mode | stat.S_IXUSR)
        self.write_config(
            scheduling_overrides={"auto_retry": True, "max_attempts": 2, "retry_backoff_sec": 0},
            consult_overrides=self._new_policy_overrides(slow, timeout_sec=1),
        )
        cid, cdir, _ = self.make_challenge(name="consulttimeout", interaction="static")
        self.write_fake_control(
            cdir,
            attempts=[
                {"final": {"status": "stuck", "summary": "first fail", "next_steps": "other"}},
                {
                    "final": {
                        "status": "solved",
                        "flag": "flag{after_timeout_consult}",
                        "summary": "solved after timeout consult",
                        "next_steps": "",
                    }
                },
            ],
        )
        coord = Coordinator(load_config(self.config_path))
        t0 = time.monotonic()
        coord.run_once()
        self.assertLess(time.monotonic() - t0, 8.0)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "solved")
        self.assertEqual(st["attempts"], 2)
        hist = st.get("consult_history") or []
        self.assertEqual(len(hist), 1)
        self.assertEqual(hist[0]["status"], "failed")
        self.assertFalse(hist[0]["used_for_retry"])
        self.assertIn("timed out", str(hist[0].get("error") or "").lower())
        rows = [r for r in self._pending_rows() if r.get("challenge_id") == cid]
        self.assertEqual(rows[-1]["status"], "failed")
        self.assertTrue(rows[-1].get("timed_out"))

    def test_extra_attempts_per_consult_two_is_consumed_and_bounded(self) -> None:
        script = self._write_advice_script("EXTRA_TWO_ADVICE")
        self.write_config(
            scheduling_overrides={"auto_retry": True, "max_attempts": 1, "retry_backoff_sec": 0},
            consult_overrides=self._new_policy_overrides(
                script,
                first_consult_after_failed_attempts=1,
                failed_attempts_between_consults=1,
                max_consult_rounds=2,
                extra_attempts_per_consult=2,
            ),
        )
        cid, cdir, _ = self.make_challenge(name="consultextra2", interaction="static")
        self.write_fake_control(
            cdir,
            final={"status": "stuck", "summary": "stuck", "next_steps": "none"},
        )
        coord = Coordinator(load_config(self.config_path))
        coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertLessEqual(int(st["attempts"]), 1 + 2 * 2)
        self.assertGreater(int(st["attempts"]), 1)
        self.assertFalse(st.get("auto_retry_scheduled"))
        self.assertTrue(st.get("auto_retry_exhausted"))
        self.assertEqual(int(st.get("consult_extra_attempts_left") or 0), 0)
        self.assertEqual(len(st.get("consult_history") or []), 2)
    def test_legacy_config_only_triggers_at_exhaustion(self) -> None:
        script = self._write_advice_script("LEGACY_ADVICE")
        self.write_config(
            scheduling_overrides={"auto_retry": True, "max_attempts": 2, "retry_backoff_sec": 0},
            consult_overrides={
                "auto_on_exhausted": True,
                "consult_extra_attempts": 1,
                "provider": "mock",
                "model": "strong-model",
                "executable": str(script),
            },
        )
        cid, cdir, _ = self.make_challenge(name="consultlegacy", interaction="static")
        self.write_fake_control(
            cdir,
            final={"status": "stuck", "summary": "legacy stuck", "next_steps": "none"},
        )
        coord = Coordinator(load_config(self.config_path))
        coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        # Legacy policy: attempts 1..2 run normally, consult only after attempt 2,
        # then one consult extra attempt (attempt 3).
        self.assertEqual(st["attempts"], 3)
        self.assertTrue(st.get("consult_auto_attempted"))
        hist = st.get("consult_history") or []
        self.assertEqual(len(hist), 1)
        self.assertEqual(hist[0]["trigger_attempt"], 2)
        self.assertEqual(hist[0]["used_by_attempt"], 3)
        self.assertFalse(st.get("auto_retry_scheduled"))
        self.assertTrue(st.get("auto_retry_exhausted"))

    def test_shipped_config_consult_defaults_and_model_preserved(self) -> None:
        cfg = load_config(HARNESS_DIR / "config.toml")
        self.assertEqual(cfg["consult"]["provider"], "magpie")
        self.assertEqual(cfg["consult"]["model"], "hanbao-party-gpt/gpt-6.3-astra")
        self.assertEqual(cfg["consult"]["thinking"], "high")
        self.assertTrue(cfg["consult"]["auto_on_attempt_failure"])
        self.assertEqual(int(cfg["consult"]["first_consult_after_failed_attempts"]), 1)
        self.assertEqual(int(cfg["consult"]["failed_attempts_between_consults"]), 1)
        self.assertEqual(int(cfg["consult"]["max_consult_rounds"]), 3)
        self.assertEqual(int(cfg["consult"]["extra_attempts_per_consult"]), 1)
        self.assertEqual(int(cfg["worker"]["wrapup_tool_extend_max_sec"]), 240)


class Run5WrapupTests(test_rpc.RpcTestBase):
    def test_soft_budget_wrapup_deadline_and_abort_fields_consistent(self) -> None:
        self.write_rpc_config(
            worker_overrides={
                "rpc_enabled": True,
                "max_wall_sec": 0.3,
                "max_tokens_per_attempt": 0,
                "timeout_sec": 10,
                "wrapup_grace_sec": 0.5,
            },
            consult_overrides={"auto_on_attempt_failure": False},
        )
        cid, cdir, _ = self.make_challenge(name="r5wrapto", interaction="static")
        self.write_rpc_control(cdir, mode="hang_ignore_steer")
        rc = worker.run_challenge(self.cfg, cid)
        self.assertEqual(rc, 1)
        result = json.loads((self.state / "results" / "crypto__r5wrapto.json").read_text(encoding="utf-8"))
        w = result["wrapup"]
        self.assertTrue(w["triggered"])
        self.assertTrue(w["timed_out"])
        self.assertTrue(w["aborted"])
        self.assertIn("abort_reason", w)
        self.assertIn("aborted_at", w)
        started = float(w["started_epoch"])
        deadline_epoch = float(w["deadline_epoch"])
        aborted_epoch = _parse_iso_epoch(w["aborted_at"])
        self.assertIsNotNone(aborted_epoch)
        self.assertAlmostEqual(deadline_epoch - started, 0.5, delta=0.25)
        self.assertGreaterEqual(aborted_epoch, deadline_epoch - 1.0)
        # The final deadline must reflect the deadline that actually fired, not
        # a late event processed after abort.
        self.assertLessEqual(deadline_epoch, aborted_epoch + 1.1)
        self.assertEqual(result.get("aborted_at"), w["aborted_at"])
        self.assertEqual(result.get("abort_reason"), w["abort_reason"])
        st = read_status_path(cdir / "status.json")
        assert st is not None
        sw = st.get("wrapup") or {}
        self.assertEqual(sw.get("deadline"), w["deadline"])
        self.assertEqual(sw.get("deadline_epoch"), w["deadline_epoch"])
        self.assertEqual(sw.get("aborted_at"), w["aborted_at"])
        self.assertEqual(sw.get("abort_reason"), w["abort_reason"])

    def test_hard_timeout_wrapup_deadline_and_abort_fields(self) -> None:
        self.write_rpc_config(
            worker_overrides={
                "rpc_enabled": True,
                "timeout_sec": 0.5,
                "max_wall_sec": 0,
                "max_tokens_per_attempt": 0,
                "wrapup_grace_sec": 0.4,
            },
            consult_overrides={"auto_on_attempt_failure": False},
        )
        cid, cdir, _ = self.make_challenge(name="r5hardto", interaction="static")
        self.write_rpc_control(cdir, mode="accepted_no_events")
        t0 = time.monotonic()
        rc = worker.run_challenge(self.cfg, cid)
        self.assertLess(time.monotonic() - t0, 4.0)
        self.assertEqual(rc, 1)
        result = json.loads((self.state / "results" / "crypto__r5hardto.json").read_text(encoding="utf-8"))
        w = result["wrapup"]
        self.assertEqual(w["trigger"], "hard_timeout")
        self.assertTrue(w["timed_out"])
        self.assertIn("aborted_at", w)
        self.assertIn("abort_reason", w)
        self.assertAlmostEqual(
            float(w["deadline_epoch"]) - float(w["started_epoch"]), 0.4, delta=0.25
        )

    def test_wrapup_tool_extend_cap_aborts_long_tool(self) -> None:
        self.write_rpc_config(
            worker_overrides={
                "rpc_enabled": True,
                "max_wall_sec": 0.15,
                "max_tokens_per_attempt": 0,
                "timeout_sec": 10,
                "wrapup_grace_sec": 0.3,
                "wrapup_tool_extend_max_sec": 0.4,
                "heartbeat_interval_sec": 0.1,
                "status_update_interval_sec": 0.05,
            },
            consult_overrides={"auto_on_attempt_failure": False},
        )
        cid, cdir, _ = self.make_challenge(name="r5wrapcap", interaction="static")
        self.write_rpc_control(
            cdir,
            mode="long_tool_updates",
            tool_duration=5.0,
            update_interval=0.06,
            final={"status": "solved", "flag": "flag{too_late}", "summary": "late", "next_steps": ""},
        )
        t0 = time.monotonic()
        rc = worker.run_challenge(self.cfg, cid)
        elapsed = time.monotonic() - t0
        self.assertEqual(rc, 1)
        self.assertLess(elapsed, 4.0)
        result = json.loads((self.state / "results" / "crypto__r5wrapcap.json").read_text(encoding="utf-8"))
        w = result["wrapup"]
        self.assertTrue(w["triggered"])
        self.assertTrue(w["timed_out"])
        self.assertGreaterEqual(int(w["deadline_extended"]), 1)
        self.assertEqual(w["abort_kind"], "tool_extend_cap")
        self.assertIn("cap", str(w["abort_reason"]).lower())
        self.assertIn("max_wait", str(w["abort_reason"]))
        started = float(w["started_epoch"])
        deadline_epoch = float(w["deadline_epoch"])
        aborted_epoch = _parse_iso_epoch(w["aborted_at"])
        # max total wrapping_up wait = grace 0.3 + extend_max 0.4 = 0.7s
        self.assertLessEqual(deadline_epoch - started, 0.75)
        self.assertGreaterEqual(aborted_epoch, deadline_epoch - 1.0)
        self.assertLessEqual(deadline_epoch, aborted_epoch + 1.1)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        sw = st.get("wrapup") or {}
        self.assertEqual(sw.get("deadline_epoch"), w["deadline_epoch"])
        self.assertEqual(sw.get("abort_kind"), "tool_extend_cap")
        self.assertEqual(st["status"], "stuck")

    def test_wrapup_without_tool_activity_unaffected_by_tool_cap(self) -> None:
        self.write_rpc_config(
            worker_overrides={
                "rpc_enabled": True,
                "max_wall_sec": 0.25,
                "max_tokens_per_attempt": 0,
                "timeout_sec": 10,
                "wrapup_grace_sec": 0.6,
                "wrapup_tool_extend_max_sec": 0.1,
            },
            consult_overrides={"auto_on_attempt_failure": False},
        )
        cid, cdir, _ = self.make_challenge(name="r5wrapnotool", interaction="static")
        self.write_rpc_control(cdir, mode="wrapup_stuck")
        t0 = time.monotonic()
        rc = worker.run_challenge(self.cfg, cid)
        self.assertLess(time.monotonic() - t0, 3.0)
        self.assertEqual(rc, 1)
        result = json.loads((self.state / "results" / "crypto__r5wrapnotool.json").read_text(encoding="utf-8"))
        w = result["wrapup"]
        self.assertTrue(w["completed"])
        self.assertFalse(w["timed_out"])
        self.assertIsNone(w.get("aborted_at"))
        self.assertEqual(int(w["deadline_extended"]), 0)

    def test_coordinator_stall_wrapup_uses_shared_wall_deadline(self) -> None:
        self.write_rpc_config(
            worker_overrides={
                "rpc_enabled": True,
                "stall_sec": 0.35,
                "timeout_sec": 25,
                "coordinator_grace_sec": 2,
                "wrapup_grace_sec": 1.5,
                "wrapup_tool_extend_max_sec": 5,
                "heartbeat_interval_sec": 0.1,
            },
            scheduling_overrides={"kill_on_stall": True, "poll_interval_sec": 0.1},
            consult_overrides={"auto_on_attempt_failure": False},
        )
        cid, cdir, _ = self.make_challenge(name="r5coordsync", interaction="static")
        self.write_rpc_control(cdir, mode="wait_for_wrapup_solve")
        coord = Coordinator(self.cfg)
        coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "solved")
        result = json.loads((self.state / "results" / "crypto__r5coordsync.json").read_text(encoding="utf-8"))
        w = result["wrapup"]
        self.assertTrue(w["recovered_with_flag"])
        self.assertIn(w["deadline_epoch"], (float(w["deadline_epoch"]),))
        events = self.read_events()
        req = [e for e in events if e.get("event") == "worker_wrapup_requested"][-1]
        self.assertIn("deadline_epoch", req)
        self.assertAlmostEqual(float(req["deadline_epoch"]), float(w["deadline_epoch"]), delta=0.01)
        sw = st.get("wrapup") or {}
        self.assertEqual(sw.get("deadline"), w["deadline"])
        self.assertEqual(sw.get("deadline_epoch"), w["deadline_epoch"])

    def test_coordinator_sync_respects_tool_cap_and_shared_request_deadline(self) -> None:
        self.write_config(
            worker_overrides={
                "rpc_enabled": True,
                "wrapup_grace_sec": 0.5,
                "wrapup_tool_extend_max_sec": 0.2,
            },
            consult_overrides={"auto_on_attempt_failure": False},
        )
        cfg = load_config(self.config_path)
        cid, cdir, _ = self.make_challenge(name="r5capsync", interaction="static")
        coord = Coordinator(cfg)
        now_wall = time.time()
        now_m = time.monotonic()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        st["phase"] = "wrapping_up"
        st["started_at"] = now_iso()
        st["wrapup"] = {
            "triggered": True,
            "started_at": now_iso(),
            "started_epoch": now_wall,
            "deadline": "2099-01-01T00:00:00+00:00",
            "deadline_epoch": now_wall + 1000.0,
            "deadline_extended": 9,
        }
        child = {
            "started_epoch": now_wall - 1,
            "wrapup_requested": "worker stalled",
            "wrapup_started_epoch": now_wall,
            "wrapup_deadline": now_m + 1000.0,
            "wrapup_deadline_epoch": now_wall + 1000.0,
        }
        coord._sync_wrapup_deadline(cid, child, st, now_m, 0.5)
        self.assertLessEqual(float(child["wrapup_deadline_epoch"]), now_wall + 0.75)
        self.assertLessEqual(float(child["wrapup_deadline"]), now_m + 0.8)
        # Coordinator-requested wrapup writes the exact same deadline/start into
        # the request file consumed by the worker.
        cid2, cdir2, _ = self.make_challenge(name="r5reqsync", interaction="static")
        child2: dict[str, Any] = {}
        ok = coord._request_graceful_wrapup(cid2, child2, "worker stalled: test", trigger="stall")
        self.assertTrue(ok)
        req = json.loads(wrapup_request_path(cfg, cid2).read_text(encoding="utf-8"))
        self.assertIn("deadline_epoch", req)
        self.assertIn("started_epoch", req)
        self.assertAlmostEqual(float(req["deadline_epoch"]), float(child2["wrapup_deadline_epoch"]), delta=0.05)
        self.assertAlmostEqual(float(req["deadline_epoch"]) - float(req["started_epoch"]), 0.5, delta=0.15)


if __name__ == "__main__":
    unittest.main()
