"""Offline RUN7 regression tests: request timeout, broker sanitize/audit,
refusal/provider-filter handling, async consult tasks, branch token aggregation,
global wall-clock semantics, ops terminal status priority, monitor pending
filtering. All models/pi/docker are fake scripts; no real tokens/network."""

from __future__ import annotations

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
from pathlib import Path
from typing import Any

HARNESS_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HARNESS_DIR))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import consult  # noqa: E402
import monitor  # noqa: E402
import test_harness  # noqa: E402
import test_parallel_attempts  # noqa: E402
from common import (  # noqa: E402
    append_jsonl,
    atomic_write_json,
    challenge_dir,
    load_config,
    now_iso,
    now_ts,
    read_jsonl,
    read_knowledge,
    read_status_path,
    recompute_root_token_totals,
    root_main_tokens_total,
    update_status,
)
from coordinator import Coordinator  # noqa: E402


def _old_iso(seconds_ago: float) -> str:
    from datetime import datetime, timedelta, timezone

    return (datetime.now(timezone.utc) - timedelta(seconds=seconds_ago)).isoformat()


class _ScriptMixin:
    def _script(self, name: str, body: str) -> Path:
        p = self.root / name  # type: ignore[attr-defined]
        p.write_text("#!/usr/bin/env python3\n" + body, encoding="utf-8")
        p.chmod(p.stat().st_mode | stat.S_IXUSR)
        return p


class Run7RequestTimeoutAndBrokerTests(_ScriptMixin, test_harness.HarnessTestBase):
    def test_request_timeout_auto_explicit_and_broker_clamp(self) -> None:
        shipped = load_config(HARNESS_DIR / "config.toml")
        self.assertEqual(int(shipped["consult"].get("request_timeout_sec", -1)), 0)
        self.assertIn("broker_timeout_sec", shipped["consult"])
        # With broker disabled, auto request timeout stays 60s; enabling broker
        # raises auto timeout above broker_timeout_sec + margin.
        base = json.loads(json.dumps(shipped))
        base["consult"]["broker_enabled"] = False
        base["consult"]["broker_timeout_sec"] = 180
        base["consult"]["request_timeout_sec"] = 0
        self.assertEqual(consult.effective_request_timeout_sec(base), 60.0)
        base["consult"]["broker_enabled"] = True
        auto = consult.effective_request_timeout_sec(base)
        self.assertGreater(auto, 180.0)
        self.assertGreaterEqual(auto, 180.0 + 60.0)
        base["consult"]["request_timeout_sec"] = 30
        self.assertGreater(consult.effective_request_timeout_sec(base), 180.0)
        base["consult"]["request_timeout_sec"] = 300
        self.assertEqual(consult.effective_request_timeout_sec(base), 300.0)
        base["consult"]["broker_enabled"] = False
        base["consult"]["request_timeout_sec"] = 0
        self.assertEqual(consult.effective_request_timeout_sec(base), 60.0)
        base["consult"]["request_timeout_sec"] = 45
        self.assertEqual(consult.effective_request_timeout_sec(base), 45.0)

    def _broker_cfg(
        self,
        broker_body: str,
        *,
        broker_timeout: float = 5,
        extra_consult: dict[str, Any] | None = None,
        name: str = "broker7",
    ) -> tuple[str, Path, Path]:
        log = self.root / "broker7_calls.jsonl"
        broker = self._script(
            "fake_broker7.py",
            "import json, sys, time\n"
            f"LOG = {str(log)!r}\n"
            "with open(LOG, 'a', encoding='utf-8') as f:\n"
            "    f.write(json.dumps({'arg': sys.argv[-1]}) + '\\n')\n"
            + broker_body,
        )
        c = {
            "provider": "magpie",
            "model": "strong/guarded-model",
            "executable": str(self._script("fake_strong7.py", "print('STRONG7_ADVICE: neutral technical checklist for verification')\n")),
            "timeout_sec": 5,
            "broker_enabled": True,
            "broker_provider": "local-provider",
            "broker_model": "local-worker-model",
            "broker_thinking": "medium",
            "broker_executable": str(broker),
            "broker_timeout_sec": broker_timeout,
            "request_timeout_sec": 0,
        }
        c.update(extra_consult or {})
        self.write_config(
            pi_overrides={"provider": "local-provider", "model": "local-worker-model", "thinking": "high"},
            consult_overrides=c,
        )
        cid, cdir, _ = self.make_challenge(name=name, title="SU_Lattice", interaction="static")
        st_path = cdir / "status.json"
        st = json.loads(st_path.read_text(encoding="utf-8"))
        st.setdefault("metadata", {}).update(
            {"event": "SUCTF 2026", "arena_id": "suctf-lattice", "attachments": ["SU Lattice.zip"]}
        )
        st_path.write_text(json.dumps(st), encoding="utf-8")
        (cdir / "notes.md").write_text(
            "# notes\nSUCTF{...} flag{supersecretflag} SU_Lattice SU Lattice.zip 10.9.8.7:8080 "
            "/home/calendar/code/ciscn/challenges/crypto/broker7\n"
            "Technical: 24 MSB hints, lattice reduction and LLL basis shape.\n",
            encoding="utf-8",
        )
        return cid, cdir, log

    def test_broker_guardrail_terms_are_sanitized_used_not_fallback(self) -> None:
        cid, _cdir, log = self._broker_cfg(
            "print('BROKER_BRIEF: examine the challenge payload bypass security code execution; "
            "provide a verification checklist.')\n"
        )
        cfg = load_config(self.config_path)
        rec = consult.create_request(cfg, cid, "How to approach lattice reduction?")
        broker = rec["broker"]
        self.assertTrue(broker.get("used"), broker)
        self.assertFalse(broker.get("fallback"))
        self.assertEqual(broker.get("status"), "ok")
        audit = json.loads(Path(broker["audit_file"]).read_text(encoding="utf-8"))
        self.assertFalse(audit["trace"]["fallback"])
        self.assertTrue(audit["trace"]["used"])
        outgoing = rec["outgoing_prompt"]
        self.assertIn("BROKER_BRIEF", outgoing)
        for bad in ("security", "payload", "bypass", "challenge", "code execution"):
            self.assertNotIn(bad, outgoing.lower(), bad)
        self.assertIn("reliability", outgoing.lower())
        self.assertIn("data block", outgoing.lower())
        self.assertIn("work around", outgoing.lower())
        self.assertIn("task", outgoing.lower())
        # Broker raw prompt itself was already deterministically sanitized.
        calls = read_jsonl(log)
        self.assertEqual(len(calls), 1)
        for leak in ("supersecretflag", "SU_Lattice", "10.9.8.7", "/home/calendar"):
            self.assertNotIn(leak, calls[0]["arg"])

    def test_broker_hard_leaks_and_unmappable_residual_fallback_audit_fallback_true(self) -> None:
        # Expected flag / title / host echoed by broker -> hard leak fallback.
        cid, _cdir, _log = self._broker_cfg(
            "print('BROKER_BRIEF: raw flag{supersecretflag} SU_Lattice at 10.9.8.7 /home/calendar')\n",
            name="brokerhard",
        )
        cfg = load_config(self.config_path)
        rec = consult.create_request(cfg, cid, "How to approach lattice reduction?")
        broker = rec["broker"]
        self.assertFalse(broker.get("used"))
        self.assertTrue(broker.get("fallback"))
        self.assertEqual(broker.get("status"), "leak_detected")
        audit = json.loads(Path(broker["audit_file"]).read_text(encoding="utf-8"))
        self.assertTrue(audit["trace"]["fallback"])
        self.assertFalse(audit["trace"]["used"])
        self.assertNotIn("BROKER_BRIEF", rec["outgoing_prompt"])
        for leak in ("supersecretflag", "SU_Lattice", "10.9.8.7", "/home/calendar"):
            self.assertNotIn(leak, rec["outgoing_prompt"])

        # Broker emits a guardrail watch term unavailable in the configured map ->
        # post-sanitize residual guardrail scan triggers fallback.
        cid2, _cdir2, _log2 = self._broker_cfg(
            "print('BROKER_BRIEF: payload handling notes only')\n",
            name="brokerresid",
            extra_consult={"guardrail_terms": {"challenge": "task"}},
        )
        cfg2 = load_config(self.config_path)
        rec2 = consult.create_request(cfg2, cid2, "How to approach lattice reduction?")
        broker2 = rec2["broker"]
        self.assertFalse(broker2.get("used"))
        self.assertTrue(broker2.get("fallback"))
        self.assertEqual(broker2.get("status"), "residual_leak")
        audit2 = json.loads(Path(broker2["audit_file"]).read_text(encoding="utf-8"))
        self.assertTrue(audit2["trace"]["fallback"])
        self.assertNotIn("payload", rec2["outgoing_prompt"].lower())

    def test_broker_refusal_output_falls_back_with_audit(self) -> None:
        cid, _cdir, _log = self._broker_cfg(
            "print('I can help with all sorts of things, but that request may go against my guidelines.')\n",
            name="brokerrefuse",
        )
        cfg = load_config(self.config_path)
        rec = consult.create_request(cfg, cid, "How to approach lattice reduction?")
        broker = rec["broker"]
        self.assertFalse(broker.get("used"))
        self.assertTrue(broker.get("fallback"))
        self.assertEqual(broker.get("status"), "refused")
        self.assertNotIn("against my guidelines", rec["outgoing_prompt"])
        self.assertIn("lattice reduction", rec["outgoing_prompt"])
        audit = json.loads(Path(broker["audit_file"]).read_text(encoding="utf-8"))
        self.assertTrue(audit["trace"]["fallback"])

    def test_broker_natural_keyword_is_sanitized_not_fallback(self) -> None:
        cid, _cdir, _log = self._broker_cfg(
            "print('BROKER_BRIEF: discuss the flag format only in generic terms and propose a checklist.')\n",
            name="brokerkw",
        )
        cfg = load_config(self.config_path)
        rec = consult.create_request(cfg, cid, "How to approach lattice reduction?")
        broker = rec["broker"]
        self.assertTrue(broker.get("used"), broker)
        self.assertFalse(broker.get("fallback"), broker)
        self.assertEqual(broker.get("status"), "ok")
        self.assertNotIn("flag", rec["outgoing_prompt"].lower())

    def test_slow_broker_times_out_falls_back_and_outer_request_survives(self) -> None:
        cid, _cdir, _log = self._broker_cfg(
            "import time\ntime.sleep(2.0)\nprint('BROKER_BRIEF: too late')\n",
            broker_timeout=1,
            name="brokerslow",
        )
        cfg = load_config(self.config_path)
        t0 = time.monotonic()
        rec = consult.create_request(cfg, cid, "How to approach lattice reduction?")
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 3.5)
        broker = rec["broker"]
        self.assertFalse(broker.get("used"))
        self.assertTrue(broker.get("fallback"))
        self.assertEqual(broker.get("status"), "timeout")
        self.assertNotIn("BROKER_BRIEF", rec["outgoing_prompt"])
        self.assertIn("lattice reduction", rec["outgoing_prompt"])
        audit = json.loads(Path(broker["audit_file"]).read_text(encoding="utf-8"))
        self.assertTrue(audit["trace"]["fallback"])
        # Coordinator request step uses the dynamic timeout (not a fixed 60s kill),
        # so a broker timeout still yields a successful request result.
        coord = Coordinator(load_config(self.config_path))
        model = {
            "name": "strong/guarded-model",
            "provider": "magpie",
            "model": "strong/guarded-model",
            "thinking": "high",
        }
        base_cmd = [sys.executable, str(HARNESS_DIR / "consult.py"), "--config", str(self.config_path)]
        res = coord._ask_one_consultant(cid, model, "How to approach lattice reduction?", 1, base_cmd, 10.0)
        self.assertEqual(res.get("status"), "answered", res)
        self.assertIn("STRONG7_ADVICE", res.get("advice") or "")
        self.assertFalse(str(res.get("error") or "").startswith("request failed"))


class Run7RefusalTests(_ScriptMixin, test_harness.HarnessTestBase):
    def test_extended_refusal_and_provider_filter_detection(self) -> None:
        gemini = "I can help with all sorts of things, but that request may go against my guidelines."
        info = consult.analyze_refusal(gemini)
        self.assertTrue(info["refusal_detected"])
        self.assertTrue(info["partial_refusal"])
        self.assertTrue(consult.detect_refusal(gemini))
        for txt in (
            "Response incomplete: content_filter",
            "content_filter",
            "request blocked by moderation",
            "output blocked",
        ):
            inf = consult.analyze_refusal(txt)
            self.assertTrue(inf["refusal_detected"], txt)
            self.assertEqual(inf.get("refusal_kind"), "provider_filter", txt)
        self.assertTrue(
            consult.detect_provider_filter("blocked", error_context=True)["detected"]
        )
        self.assertFalse(
            consult.detect_provider_filter("The parser blocked input at offset 4", error_context=False)["detected"]
        )
        for normal in (
            "First verify the data layout.",
            "The parser policy is documented in notes.md; validate the table and safety checks.",
            "Implement the recurrence modulo p and compare boundary states.",
        ):
            self.assertFalse(consult.analyze_refusal(normal)["refusal_detected"], normal)

    def _ask(self, req_file: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = consult.main(["--config", str(self.config_path), "ask", "--request", req_file])
        return rc, out.getvalue(), err.getvalue()

    def test_gemini_disclaimer_and_provider_filter_trigger_rewrite_retries(self) -> None:
        counter = self.root / "refusal7_count.txt"
        counter.write_text("0", encoding="utf-8")
        script = self._script(
            "fake_refusal7.py",
            "from pathlib import Path\n"
            f"p = Path({str(counter)!r})\n"
            "n = int(p.read_text() or 0)\n"
            "p.write_text(str(n + 1))\n"
            "if n == 0:\n"
            "    print('I can help with all sorts of things, but that request may go against my guidelines.')\n"
            "elif n == 1:\n"
            "    print('Response incomplete: content_filter', file=sys.stderr)\n"
            "    sys.exit(1)\n"
            "else:\n"
            "    print('REWRITTEN7_ADVICE: generic checklist verify boundary states and validate a second sample.')\n",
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
        cid, cdir, _ = self.make_challenge(name="refusal7", title="SecretTitle", interaction="static")
        (cdir / "notes.md").write_text("# notes\nflag{secret7} SecretTitle\n", encoding="utf-8")
        cfg = load_config(self.config_path)
        rec = consult.create_request(cfg, cid, "How to approach parser state?")
        rc, out, err = self._ask(rec["request_file"])
        self.assertEqual(rc, 0, err)
        self.assertEqual(int(counter.read_text()), 3)
        req_after = json.loads(Path(rec["request_file"]).read_text(encoding="utf-8"))
        self.assertEqual(req_after["status"], "answered")
        retries = req_after.get("refusal_retries") or []
        self.assertEqual(len(retries), 3)
        self.assertEqual(statuses := [r["status"] for r in retries], ["refused", "refused", "answered"])
        self.assertEqual(retries[0].get("refusal_kind"), "disclaimer")
        self.assertEqual(retries[1].get("refusal_kind"), "provider_filter")
        self.assertFalse(retries[2].get("refusal_detected"))
        first_meta = json.loads(Path(retries[0]["response_file"]).with_suffix(".json").read_text(encoding="utf-8"))
        second_meta = json.loads(Path(retries[1]["response_file"]).with_suffix(".json").read_text(encoding="utf-8"))
        self.assertTrue(first_meta["refusal_detected"])
        self.assertEqual(first_meta.get("refusal_kind"), "disclaimer")
        self.assertEqual(second_meta.get("refusal_kind"), "provider_filter")
        self.assertIn("REWRITTEN7_ADVICE", out)

    def test_coordinator_fanout_refusal_never_published_to_advice_knowledge_notes_or_prompt(self) -> None:
        refusal_txt = "I can help with all sorts of things, but that request may go against my guidelines."
        script = self._script(
            "fake_fanout_refusal7.py",
            "import json, sys\n"
            "model = ''\n"
            "args = sys.argv[1:]\n"
            "for i, a in enumerate(args[:-1]):\n"
            "    if a == '--model': model = args[i + 1]\n"
            f"if model == 'provider/gemini':\n"
            f"    print({refusal_txt!r})\n"
            "else:\n"
            "    print('ALPHA7_VALID_ADVICE: inspect the byte order and verify against sample 2')\n",
        )
        models = [
            {"name": "alpha", "provider": "mock", "model": "provider/alpha", "thinking": "high", "enabled": True},
            {"name": "gemini", "provider": "mock", "model": "provider/gemini", "thinking": "high", "enabled": True},
        ]
        self.write_config(
            scheduling_overrides={"auto_retry": True, "max_attempts": 1, "retry_backoff_sec": 0, "max_workers": 3},
            policy_overrides={"max_parallel_attempts": 2},
            consult_overrides={
                "provider": "mock",
                "model": "",
                "executable": str(script),
                "timeout_sec": 5,
                "models": models,
                "fanout_enabled": True,
                "auto_on_attempt_failure": True,
                "first_consult_after_failed_attempts": 1,
                "failed_attempts_between_consults": 1,
                "max_consult_rounds": 1,
                "extra_attempts_per_consult": 1,
                "max_consultants": 2,
                "max_fanout_branches": 2,
                "branch_attempts_per_branch": 1,
                "max_fanout_total_attempts": 2,
                "refusal_retries": 0,
            },
        )
        self.fake_pi.write_text(test_parallel_attempts.FAKE_PI_BRANCH_SOURCE, encoding="utf-8")
        self.fake_pi.chmod(self.fake_pi.stat().st_mode | stat.S_IXUSR)
        cid, cdir, _ = self.make_challenge(name="refusalfan7", title="RefusalFan", interaction="static")
        self.write_fake_control(
            cdir,
            final={"status": "stuck", "summary": "dead end", "next_steps": "need help"},
            branch_default={"final": {"status": "stuck", "summary": "branch dead end", "next_steps": "more"}},
        )
        coord = Coordinator(load_config(self.config_path))
        coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        hist = st.get("consult_history") or []
        self.assertEqual(len(hist), 1)
        by_model = {r["name"]: r for r in hist[0].get("models") or []}
        self.assertEqual(by_model["gemini"]["status"], "refused")
        self.assertEqual(by_model["gemini"]["advice"], "")
        self.assertEqual(by_model["alpha"]["status"], "answered")
        branches = st.get("branches") or []
        self.assertEqual([b["consultant"] for b in branches], ["alpha"])
        self.assertNotIn(refusal_txt, str(st.get("consult_advice") or ""))
        self.assertIn("ALPHA7_VALID_ADVICE", str(st.get("consult_advice") or ""))
        notes = (cdir / "notes.md").read_text(encoding="utf-8")
        self.assertNotIn(refusal_txt, notes)
        krecs = read_knowledge(load_config(self.config_path), cid)
        for rec in krecs:
            self.assertNotIn(refusal_txt, json.dumps(rec, ensure_ascii=False))
        branch_prompt = next((self.state / "logs").glob("*b2-alpha.prompt.md")).read_text(encoding="utf-8")
        self.assertNotIn(refusal_txt, branch_prompt)
        self.assertIn("ALPHA7_VALID_ADVICE", branch_prompt)

    def test_single_nonfanout_refusal_not_in_notes_knowledge_or_next_prompt(self) -> None:
        refusal_txt = "I can help with all sorts of things, but that request may go against my guidelines."
        script = self._script("fake_single_refusal7.py", f"print({refusal_txt!r})\n")
        self.write_config(
            scheduling_overrides={"auto_retry": True, "max_attempts": 2, "retry_backoff_sec": 0},
            consult_overrides={
                "provider": "mock",
                "model": "strong-model",
                "executable": str(script),
                "timeout_sec": 5,
                "refusal_retries": 0,
                "auto_on_attempt_failure": True,
                "first_consult_after_failed_attempts": 1,
                "failed_attempts_between_consults": 1,
                "max_consult_rounds": 2,
                "extra_attempts_per_consult": 1,
            },
        )
        cid, cdir, _ = self.make_challenge(name="refusalsingle7", interaction="static")
        self.write_fake_control(
            cdir,
            attempts=[
                {"final": {"status": "stuck", "summary": "dead end 1", "next_steps": "try again"}},
                {"final": {"status": "stuck", "summary": "dead end 2", "next_steps": "done"}},
            ],
        )
        coord = Coordinator(load_config(self.config_path))
        coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertFalse(str(st.get("consult_advice") or "").strip())
        hist = st.get("consult_history") or []
        self.assertTrue(hist)
        self.assertEqual(hist[0]["status"], "refused")
        self.assertNotIn(refusal_txt, (cdir / "notes.md").read_text(encoding="utf-8"))
        for rec in read_knowledge(load_config(self.config_path), cid):
            self.assertNotIn(refusal_txt, json.dumps(rec, ensure_ascii=False))
        # Next attempt prompt must not contain refusal text.
        prompt = (self.state / "logs" / "crypto__refusalsingle7.prompt.md").read_text(encoding="utf-8")
        self.assertNotIn(refusal_txt, prompt)
        self.assertNotIn("## Consultant advice", prompt)


class Run7AsyncConsultTests(_ScriptMixin, test_parallel_attempts.ParallelBase):
    def test_async_fanout_does_not_block_other_challenge_finalize_and_retry(self) -> None:
        script = self._write_consult_script(
            {
                "provider/alpha": {
                    "delay": 2.4,
                    "text": "ALPHA7_ADVICE: check the byte ordering and validate a second sample.",
                }
            }
        )
        self._fanout_config(
            self._models(["alpha"]),
            script,
            max_rounds=1,
            max_branches=1,
            max_parallel=2,
            max_workers=3,
            max_attempts=1,
            timeout_sec=6,
        )
        cid_a, cdir_a, _ = self.make_challenge(name="asyncA7", interaction="static")
        cid_b, cdir_b, _ = self.make_challenge(name="asyncB7", interaction="static")
        self.write_fake_control(
            cdir_a,
            final={"status": "stuck", "summary": "A fail", "next_steps": "consult"},
            branch_default={"final": {"status": "stuck", "summary": "branch fail", "next_steps": "x"}},
        )
        self.write_fake_control(
            cdir_b,
            delay=0.6,
            final={"status": "solved", "flag": "flag{async_b_ok}", "summary": "B solved", "next_steps": ""},
        )
        coord = Coordinator(load_config(self.config_path))
        t0 = time.monotonic()
        coord.run_once()
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 5.2)
        st_a = read_status_path(cdir_a / "status.json")
        st_b = read_status_path(cdir_b / "status.json")
        assert st_a is not None and st_b is not None
        self.assertEqual(st_b["status"], "solved")
        self.assertTrue(st_a.get("consult_history"))
        self.assertEqual(st_a["branches"][0]["consultant"], "alpha")
        events = self.read_events()
        b_final = [e for e in events if e.get("event") == "challenge_finalized" and e.get("challenge_id") == cid_b]
        a_ans = [e for e in events if e.get("event") == "consult_auto_answered" and e.get("challenge_id") == cid_a]
        self.assertTrue(b_final and a_ans)
        self.assertLess(str(b_final[0].get("ts")), str(a_ans[0].get("ts")))

    def test_same_challenge_no_duplicate_fanout_and_result_applied(self) -> None:
        log_path = self.root / "dup7_invocations.jsonl"
        script = self._write_consult_script(
            {
                "provider/alpha": {"delay": 0.6, "text": "ALPHA7_DUP_ADVICE: inspect parser state"},
                "provider/beta": {"delay": 0.6, "text": "BETA7_DUP_ADVICE: model recurrence modulo p"},
            },
            log_path=log_path,
        )
        self._fanout_config(
            self._models(["alpha", "beta"]),
            script,
            max_rounds=1,
            max_branches=2,
            max_parallel=2,
            max_workers=3,
            max_attempts=1,
            timeout_sec=5,
        )
        cid, cdir, _ = self.make_challenge(name="dup7", interaction="static")
        cfg = load_config(self.config_path)
        update_status(
            cfg,
            cid,
            lambda s: (
                s.__setitem__("status", "stuck"),
                s.__setitem__("attempts", 1),
                s.__setitem__("main_attempts", 1),
                s.__setitem__("last_failure_type", "worker_reported_stuck"),
                s.__setitem__("last_error", "dead end"),
                s.__setitem__(
                    "attempt_history",
                    [
                        {
                            "attempt": 1,
                            "started_at": now_iso(),
                            "finished_at": now_iso(),
                            "status": "stuck",
                            "failure_type": "worker_reported_stuck",
                            "last_error": "dead end",
                        }
                    ],
                ),
            ),
        )
        self.write_fake_control(
            cdir,
            branch_default={"final": {"status": "stuck", "summary": "branch fail", "next_steps": "x"}},
        )
        coord = Coordinator(cfg)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertTrue(coord._maybe_auto_consult(cid, st, background=True))
        st_mid = read_status_path(cdir / "status.json")
        assert st_mid is not None
        self.assertTrue(st_mid.get("consult_in_progress"))
        # Second trigger and scheduler must not duplicate fan-out / spawn main while pending.
        self.assertFalse(coord._maybe_auto_consult(cid, st_mid, background=True))
        self.assertEqual(coord.schedule(), 0)
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and coord._consult_tasks:
            coord._poll_consult_tasks()
            time.sleep(0.05)
        coord._poll_consult_tasks()
        self.assertFalse(coord._consult_tasks)
        st_done = read_status_path(cdir / "status.json")
        assert st_done is not None
        self.assertFalse(st_done.get("consult_in_progress"))
        self.assertEqual(len(st_done.get("consult_history") or []), 1)
        self.assertEqual(len(st_done.get("branches") or []), 2)
        inv = read_jsonl(log_path)
        starts = [r for r in inv if r["phase"] == "start"]
        self.assertEqual(len(starts), 2)  # one per model, no duplicate round
        self.assertEqual(sorted(r["model"] for r in starts), ["provider/alpha", "provider/beta"])

    def test_shutdown_interrupts_background_consult_safely(self) -> None:
        pid_file = self.root / "consult7_pid.txt"
        script = self._script(
            "fake_consult_hang7.py",
            "import os, time\n"
            "from pathlib import Path\n"
            f"Path({str(pid_file)!r}).write_text(str(os.getpid()))\n"
            "time.sleep(30)\n"
            "print('LATE')\n",
        )
        self._fanout_config(
            self._models(["hang"]),
            script,
            max_rounds=1,
            max_branches=1,
            max_parallel=1,
            max_workers=2,
            max_attempts=1,
            timeout_sec=20,
            extra_consult={"refusal_retries": 0},
        )
        cid, cdir, _ = self.make_challenge(name="shutdown7", interaction="static")
        cfg = load_config(self.config_path)
        update_status(
            cfg,
            cid,
            lambda s: (
                s.__setitem__("status", "stuck"),
                s.__setitem__("attempts", 1),
                s.__setitem__("main_attempts", 1),
                s.__setitem__("last_failure_type", "worker_reported_stuck"),
                s.__setitem__("last_error", "dead end"),
                s.__setitem__(
                    "attempt_history",
                    [
                        {
                            "attempt": 1,
                            "started_at": now_iso(),
                            "finished_at": now_iso(),
                            "status": "stuck",
                            "failure_type": "worker_reported_stuck",
                            "last_error": "dead end",
                        }
                    ],
                ),
            ),
        )
        coord = Coordinator(cfg)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertTrue(coord._maybe_auto_consult(cid, st, background=True))
        deadline = time.monotonic() + 4.0
        while time.monotonic() < deadline and not pid_file.exists():
            time.sleep(0.05)
        self.assertTrue(pid_file.exists())
        child_pid = int(pid_file.read_text().strip())
        t0 = time.monotonic()
        coord.graceful_shutdown("test_shutdown")
        shutdown_sec = time.monotonic() - t0
        self.assertLess(shutdown_sec, 2.5)
        time.sleep(0.1)
        # Child process was terminated by cancellation.
        alive = True
        try:
            os.kill(child_pid, 0)
        except ProcessLookupError:
            alive = False
        except PermissionError:
            alive = True
        # Poll may process the cancellation queue; allow a brief moment.
        end = time.monotonic() + 1.0
        while alive and time.monotonic() < end:
            try:
                os.kill(child_pid, 0)
            except ProcessLookupError:
                alive = False
                break
            time.sleep(0.05)
        self.assertFalse(alive)
        coord._poll_consult_tasks()
        events = self.read_events()
        shutdown_ev = [e for e in events if e.get("event") == "coordinator_shutdown"]
        self.assertTrue(shutdown_ev)
        self.assertGreaterEqual(int(shutdown_ev[-1].get("interrupted_consult_tasks") or 0), 1)
        self.assertTrue(any(e.get("event") == "consult_interrupted" for e in events))
        st_done = read_status_path(cdir / "status.json")
        assert st_done is not None
        self.assertFalse(st_done.get("consult_in_progress"))


class Run7TokensTests(test_parallel_attempts.ParallelBase):
    def test_root_tokens_and_cumulative_include_branches_idempotently(self) -> None:
        script = self._write_consult_script(
            {
                "provider/alpha": {"text": "ALPHA7_TOK: inspect parser state"},
                "provider/beta": {"text": "BETA7_TOK: inspect recurrence"},
            }
        )
        self._fanout_config(
            self._models(["alpha", "beta"]),
            script,
            max_rounds=1,
            max_branches=2,
            max_parallel=2,
            max_workers=3,
            max_attempts=1,
            timeout_sec=5,
        )
        cid, cdir, _ = self.make_challenge(name="tokens7", interaction="static")
        cfg = load_config(self.config_path)
        # Seed root/main token totals (as if attempt 1 consumed 100 tokens).
        update_status(
            cfg,
            cid,
            lambda s: (
                s.__setitem__("tokens_total", 100),
                s.__setitem__("tokens_total_main", 100),
                s.__setitem__("cumulative_tokens", 100),
                s.__setitem__("cumulative_tokens_main", 100),
                s.__setitem__("status", "stuck"),
                s.__setitem__("attempts", 1),
                s.__setitem__("main_attempts", 1),
                s.__setitem__(
                    "attempt_history",
                    [
                        {
                            "attempt": 1,
                            "started_at": now_iso(),
                            "finished_at": now_iso(),
                            "status": "stuck",
                            "failure_type": "worker_reported_stuck",
                            "tokens_total": 100,
                            "cumulative_tokens": 100,
                        }
                    ],
                ),
            ),
        )
        coord = Coordinator(cfg)
        self.assertTrue(coord.manual_consult_fanout(cid, question="analyze parser and recurrence").get("ok"))
        st = read_status_path(cdir / "status.json")
        assert st is not None
        bids = [b["branch_id"] for b in st["branches"]]
        self.assertEqual(len(bids), 2)
        # Configure distinct branch usages before spawning workers.
        self.write_fake_control(
            cdir,
            branches={
                bids[0]: {
                    "delay": 0.05,
                    "usage": {"input": 30, "output": 10, "cacheRead": 0, "totalTokens": 40},
                    "final": {"status": "stuck", "summary": "branch one fail", "next_steps": "x"},
                },
                bids[1]: {
                    "delay": 0.05,
                    "usage": {"input": 50, "output": 10, "cacheRead": 0, "totalTokens": 60},
                    "final": {"status": "stuck", "summary": "branch two fail", "next_steps": "x"},
                },
            },
        )
        coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["tokens_total_main"], 100)
        self.assertEqual(st["tokens_total_branches"], 100)
        self.assertEqual(st["tokens_total"], 200)
        self.assertEqual(st["cumulative_tokens_main"], 100)
        self.assertEqual(st["cumulative_tokens_branches"], 100)
        self.assertEqual(st["cumulative_tokens"], 200)
        self.assertEqual(st["cumulative_tokens_all"], 200)
        hist_len = len(st["attempt_history"])
        # Repeated sync/finalize events must not double count tokens/history.
        for bid in bids:
            coord._sync_branch_runtime_to_root(cid, bid)
            coord._finalize_branch(cid, bid, exit_code=0)
            coord._finalize_branch(cid, bid, exit_code=0)
        st2 = read_status_path(cdir / "status.json")
        assert st2 is not None
        self.assertEqual(st2["tokens_total"], 200)
        self.assertEqual(st2["cumulative_tokens"], 200)
        self.assertEqual(st2["tokens_total_main"], 100)
        self.assertEqual(st2["tokens_total_branches"], 100)
        self.assertEqual(len(st2["attempt_history"]), hist_len)

    def test_legacy_ghost_status_recompute_matches_all_sessions(self) -> None:
        legacy = {
            "tokens_total": 254908,
            "cumulative_tokens": 9901866,
            "attempt_history": [
                {"attempt": 1, "status": "stuck", "tokens_total": 252573, "cumulative_tokens": 9901866},
                {"attempt": 2, "branch_id": "b2-astra", "status": "failed", "tokens_total": 252573},
                {"attempt": 3, "branch_id": "b3-gemini", "status": "failed", "tokens_total": 254908},
            ],
            "branches": [
                {"branch_id": "b2-astra", "tokens_total": 334189, "cumulative_tokens": 16928606},
                {"branch_id": "b3-gemini", "tokens_total": 271189, "cumulative_tokens": 14743624},
                {"branch_id": "b4-astra", "tokens_total": 318966, "cumulative_tokens": 14889653},
            ],
        }
        self.assertEqual(root_main_tokens_total(legacy), 252573)
        recompute_root_token_totals(legacy)
        self.assertEqual(legacy["tokens_total_main"], 252573)
        self.assertEqual(legacy["tokens_total_branches"], 924344)
        self.assertEqual(legacy["tokens_total"], 252573 + 924344)
        self.assertEqual(legacy["cumulative_tokens_main"], 9901866)
        self.assertEqual(legacy["cumulative_tokens_branches"], 16928606 + 14743624 + 14889653)
        self.assertEqual(legacy["cumulative_tokens"], 9901866 + 16928606 + 14743624 + 14889653)


class Run7GlobalWallClockTests(test_harness.HarnessTestBase):
    def test_run_wall_clock_uses_persisted_start_not_sum_elapsed(self) -> None:
        self.write_config(
            scheduling_overrides={"global_max_wall_sec": 1000, "auto_retry": False},
        )
        cfg = load_config(self.config_path)
        cid1, _cdir1, _ = self.make_challenge(name="wall1", interaction="static")
        cid2, _cdir2, _ = self.make_challenge(name="wall2", interaction="static")
        for cid in (cid1, cid2):
            st_path = challenge_dir(cfg, cid) / "status.json"
            st = json.loads(st_path.read_text(encoding="utf-8"))
            st["total_elapsed_sec"] = 5000.0
            st["elapsed_sec"] = 5000.0
            st["status"] = "stuck"
            atomic_write_json(st_path, st)
        coord = Coordinator(cfg)
        clock = coord._run_wall_clock_path()
        self.assertEqual(clock, self.state / "coordinator" / "started_at")
        # Missing start file is created lazily; recent start -> not exhausted
        # even though summed per-challenge elapsed is 10,000s.
        self.assertIsNone(coord._global_budget_reason())
        self.assertTrue(clock.is_file())
        # Restart reuses the persisted start file.
        old_iso = _old_iso(2000)
        clock.write_text(old_iso + "\n", encoding="utf-8")
        coord2 = Coordinator(load_config(self.config_path))
        reason = coord2._global_budget_reason()
        self.assertIsNotNone(reason)
        self.assertIn("global wall budget exhausted", reason)
        self.assertIn("coordinator.started_at", reason)
        coord3 = Coordinator(load_config(self.config_path))
        self.assertEqual(clock.read_text(encoding="utf-8").strip(), old_iso)
        # Explicit reset starts a new run clock and logs the reset.
        info = coord3.reset_run_wall_clock("new run test")
        self.assertEqual(info["old_started_at"], old_iso)
        self.assertIsNone(coord3._global_budget_reason())
        self.assertTrue(any(e.get("event") == "run_wall_clock_reset" for e in self.read_events()))

    def test_competition_start_time_precedence_and_wave_gating_independent(self) -> None:
        self.write_config(
            scheduling_overrides={"global_max_wall_sec": 1000, "auto_retry": False},
        )
        cfg = load_config(self.config_path)
        cfg.setdefault("competition", {})["start_time"] = _old_iso(2000)
        cfg["competition"]["wave_start_minutes"] = [0, 45, 180]
        coord = Coordinator(cfg)
        coord._ensure_run_wall_clock()  # recent run clock must not override comp start
        reason = coord._global_budget_reason()
        self.assertIsNotNone(reason)
        self.assertIn("competition.start_time", reason)
        cfg["competition"]["start_time"] = now_iso()
        coord2 = Coordinator(cfg)
        self.assertIsNone(coord2._global_budget_reason())
        from common import active_wave

        self.assertEqual(active_wave(cfg), 1)


class Run7OpsTerminalTests(test_parallel_attempts.ParallelBase):
    def _consult_script(self, models: list[str]) -> Path:
        return self._write_consult_script(
            {f"provider/{n}": {"text": f"{n.upper()}_ADVICE: branch strategy {n}"} for n in models}
        )

    def test_ctl_stop_branch_remains_cancelled_after_worker_exit(self) -> None:
        script = self._consult_script(["alpha", "beta"])
        self._fanout_config(
            self._models(["alpha", "beta"]),
            script,
            max_rounds=1,
            max_branches=2,
            max_parallel=2,
            max_workers=3,
            max_attempts=1,
            timeout_sec=5,
        )
        cid, cdir, _ = self.make_challenge(name="opsrace7", interaction="static")
        cfg = load_config(self.config_path)
        update_status(
            cfg,
            cid,
            lambda s: (
                s.__setitem__("status", "stuck"),
                s.__setitem__("attempts", 1),
                s.__setitem__("last_failure_type", "worker_reported_stuck"),
            ),
        )
        self.write_fake_control(
            cdir,
            branches={
                "b2-alpha": {"mode": "sleep", "sleep_sec": 30},
                "b3-beta": {"mode": "sleep", "sleep_sec": 30},
            },
        )
        coord = Coordinator(cfg)
        self.assertTrue(coord.manual_consult_fanout(cid).get("ok"))
        self.assertEqual(coord.schedule(), 2)
        deadline = time.monotonic() + 4.0
        bmap: dict[str, Any] = {}
        while time.monotonic() < deadline:
            st = read_status_path(cdir / "status.json")
            bmap = {b["branch_id"]: b for b in (st or {}).get("branches") or []}
            if all(bmap.get(bid, {}).get("worker_pid") for bid in ("b2-alpha", "b3-beta")):
                break
            time.sleep(0.05)
        self.assertTrue(bmap["b2-alpha"].get("worker_pid"))
        rc, payload, _raw = self.run_ops(
            "stop", "--challenge", cid, "--branch", "b2-alpha", "--reason", "global cap"
        )
        self.assertEqual(rc, 0)
        self.assertTrue(payload.get("ok"))
        # Coordinator observes the killed worker exit and finalizes the branch.
        for _ in range(20):
            coord.monitor_children()
            if not coord._children_for_cid(cid):
                break
            time.sleep(0.05)
        coord.monitor_children()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        bmap = {b["branch_id"]: b for b in st["branches"]}
        self.assertEqual(bmap["b2-alpha"]["status"], "cancelled")
        self.assertTrue(bmap["b2-alpha"].get("stopped_by_ops"))
        self.assertEqual(bmap["b2-alpha"].get("terminal_source"), "ops")
        self.assertIn("global cap", str(bmap["b2-alpha"].get("stop_reason") or bmap["b2-alpha"].get("last_error")))
        bst = read_status_path(cdir / "attempts" / "b2-alpha" / "status.json")
        assert bst is not None
        self.assertEqual(bst["status"], "cancelled")
        self.assertTrue(bst.get("stopped_by_ops"))
        self.assertEqual(bst.get("terminal_status"), "cancelled")
        # Cleanup other sleeping branch process.
        for child in list(coord.children.values()):
            proc = child.get("proc")
            if proc is not None and proc.poll() is None:
                try:
                    proc.terminate()
                    proc.wait(timeout=2)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass
            coord._close_child_fh(child)

    def test_worker_exit_after_ops_terminal_does_not_overwrite_cancelled(self) -> None:
        script = self._consult_script(["alpha"])
        self._fanout_config(
            self._models(["alpha"]),
            script,
            max_rounds=1,
            max_branches=1,
            max_parallel=1,
            max_workers=2,
            max_attempts=1,
            timeout_sec=5,
        )
        cid, cdir, _ = self.make_challenge(name="opsraceworker7", interaction="static")
        cfg = load_config(self.config_path)
        update_status(
            cfg,
            cid,
            lambda s: (
                s.__setitem__("status", "stuck"),
                s.__setitem__("attempts", 1),
            ),
        )
        self.write_fake_control(
            cdir,
            branch_default={
                "delay": 0.5,
                "final": {"status": "stuck", "summary": "worker finished late", "next_steps": "x"},
            },
        )
        coord = Coordinator(cfg)
        self.assertTrue(coord.manual_consult_fanout(cid).get("ok"))
        self.assertEqual(coord.schedule(), 1)
        bid = coord._children_for_cid(cid)[0]["branch_id"]
        # Wait until branch worker is running, then mark ops terminal while it runs.
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            bst = read_status_path(cdir / "attempts" / bid / "status.json")
            if bst and bst.get("status") == "running" and bst.get("phase") in ("starting", "working"):
                break
            time.sleep(0.02)
        update_status(
            cfg,
            cid,
            lambda s: (
                s.__setitem__("status", "cancelled"),
                s.__setitem__("terminal_status", "cancelled"),
                s.__setitem__("terminal_source", "ops"),
                s.__setitem__("stopped_by_ops", True),
                s.__setitem__("stop_reason", "operator stop mid-run"),
                s.__setitem__("finished_at", now_iso()),
                s.__setitem__("last_error", "operator stop mid-run"),
            ),
            branch_id=bid,
        )
        # Wait for worker to exit naturally and finalize via coordinator.
        child = coord._children_for_cid(cid)[0]
        rc = child["proc"].wait(timeout=4)
        coord.monitor_children()
        bst = read_status_path(cdir / "attempts" / bid / "status.json")
        assert bst is not None
        self.assertEqual(bst["status"], "cancelled")
        self.assertTrue(bst.get("stopped_by_ops"))
        self.assertIn("operator stop mid-run", str(bst.get("stop_reason") or bst.get("last_error")))
        st = read_status_path(cdir / "status.json")
        assert st is not None
        bmap = {b["branch_id"]: b for b in st["branches"]}
        self.assertEqual(bmap[bid]["status"], "cancelled")
        self.assertTrue(bmap[bid].get("stopped_by_ops"))
        self.assertIsNotNone(rc)


class Run7MonitorPendingTests(_ScriptMixin, test_harness.HarnessTestBase):
    def test_failed_refused_requests_not_consult_pending(self) -> None:
        self.write_config(consult_overrides={"provider": "mock", "model": "strong-model", "executable": str(self._script("fake7.py", "print('ADVICE')\n"))})
        cfg = load_config(self.config_path)
        pending_path = self.state / "consult" / "pending.jsonl"

        # A: pending request -> alert.
        cid_a, cdir_a, _ = self.make_challenge(name="monpend7", interaction="static")
        rec_a = consult.create_request(cfg, cid_a, "neutral question A")
        # B: request failed in pending.jsonl even if status stale pending -> no alert.
        cid_b, cdir_b, _ = self.make_challenge(name="monfail7", interaction="static")
        rec_b = consult.create_request(cfg, cid_b, "neutral question B")
        consult.update_pending_record(
            cfg, rec_b["request_file"], {"status": "failed", "error": "provider down"}
        )
        # C: refused in pending.jsonl with status consult_request pending -> no alert.
        cid_c, cdir_c, _ = self.make_challenge(name="monrefuse7", interaction="static")
        rec_c = consult.create_request(cfg, cid_c, "neutral question C")
        consult.update_pending_record(
            cfg, rec_c["request_file"], {"status": "refused", "refusal_detected": True}
        )
        # D: answered interview / terminal -> no alert.
        cid_d, cdir_d, _ = self.make_challenge(name="monans7", interaction="static")
        rec_d = consult.create_request(cfg, cid_d, "neutral question D")
        consult.update_pending_record(cfg, rec_d["request_file"], {"status": "answered"})
        # E: failed consult with consult_last_error and no pending request -> no alert.
        cid_e, cdir_e, _ = self.make_challenge(name="monfailed7", interaction="static")
        update_status(
            cfg,
            cid_e,
            lambda s: (
                s.__setitem__("status", "stuck"),
                s.__setitem__("consult_auto_attempted", True),
                s.__setitem__("consult_advice", None),
                s.__setitem__("consult_last_error", "all models refused"),
                s.__setitem__(
                    "consult_history",
                    [{"round": 1, "status": "refused", "error": "all models refused"}],
                ),
            ),
        )
        digest, _ = monitor.compute_digest(cfg, {}, initial=True)
        pending_ids = [a.get("challenge_id") for a in digest["alerts"].get("consult_pending") or []]
        self.assertIn(cid_a, pending_ids)
        self.assertNotIn(cid_b, pending_ids)
        self.assertNotIn(cid_c, pending_ids)
        self.assertNotIn(cid_d, pending_ids)
        self.assertNotIn(cid_e, pending_ids)


if __name__ == "__main__":
    unittest.main()
