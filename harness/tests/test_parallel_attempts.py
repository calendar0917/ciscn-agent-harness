"""Phase 1 tests: multi-model consult fan-out, static isolated branches,
shared challenge knowledge, fresh branch sessions, winner cancellation and
scheduling/control/dashboard compatibility. All offline (fake pi/consult)."""

from __future__ import annotations

import concurrent.futures
import contextlib
import io
import json
import os
import stat
import subprocess
import sys
import time
import unittest
from pathlib import Path
from typing import Any

HARNESS_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HARNESS_DIR))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_harness  # noqa: E402
import test_rpc  # noqa: E402
import consult  # noqa: E402
import coordinator  # noqa: E402
import ctl  # noqa: E402
import dashboard  # noqa: E402
import monitor  # noqa: E402
import worker  # noqa: E402
from common import (  # noqa: E402
    append_knowledge,
    artifact_slug,
    atomic_write_json,
    challenge_dir,
    knowledge_paths,
    knowledge_summary,
    load_config,
    normalize_status,
    read_jsonl,
    read_knowledge,
    read_status_path,
    root_challenge_dir,
    set_active_branch,
    reset_active_branch,
    update_status,
    worker_session_dir,
    worker_session_id,
)
from coordinator import Coordinator  # noqa: E402


FAKE_PI_BRANCH_SOURCE = r'''#!/usr/bin/env python3
import json, os, sys, time
from pathlib import Path

def emit(obj):
    print(json.dumps(obj), flush=True)

emit({"type": "session", "version": 3, "id": "fake", "timestamp": "2026-01-01T00:00:00Z", "cwd": str(Path.cwd())})
emit({"type": "agent_start"})

ctrl = {}
p = Path("fake_pi.json")
if p.exists():
    ctrl = json.loads(p.read_text(encoding="utf-8"))
elif Path.cwd().parent.name == "attempts":
    root = Path.cwd().parent.parent
    branch_id = Path.cwd().name
    try:
        rc = json.loads((root / "fake_pi.json").read_text(encoding="utf-8"))
        ctrl = (rc.get("branches") or {}).get(branch_id, rc.get("branch_default", {}))
    except Exception:
        ctrl = {}
try:
    _st = json.loads(Path("status.json").read_text(encoding="utf-8"))
    _attempt = max(1, int(_st.get("attempts") or 1))
except Exception:
    _attempt = 1
_seq = ctrl.get("attempts")
if _seq:
    _override = None
    if isinstance(_seq, list) and _seq:
        _override = _seq[min(_attempt - 1, len(_seq) - 1)]
    elif isinstance(_seq, dict):
        _override = _seq.get(str(_attempt))
    if isinstance(_override, dict):
        _merged = dict(ctrl)
        _merged.update(_override)
        ctrl = _merged
if ctrl.get("record_prompt"):
    try:
        Path(ctrl.get("prompt_out") or "prompt_seen.txt").write_text(
            sys.argv[-1] if sys.argv else "", encoding="utf-8"
        )
    except Exception:
        pass
delay = float(ctrl.get("delay") or 0)
if delay > 0:
    time.sleep(delay)
for rel, content in (ctrl.get("write_files") or {}).items():
    target = Path(rel)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(str(content), encoding="utf-8")
if ctrl.get("log_path"):
    rec = {"branch_id": Path.cwd().name, "pid": os.getpid(), "phase": "start", "ts": time.time()}
    with open(ctrl["log_path"], "a", encoding="utf-8") as f:
        f.write(json.dumps(rec) + "\n")
mode = ctrl.get("mode", "solve")
if mode in ("sleep", "budget_wall"):
    time.sleep(float(ctrl.get("sleep_sec") or 60))
    sys.exit(0)
if ctrl.get("log_path"):
    rec = {"branch_id": Path.cwd().name, "pid": os.getpid(), "phase": "end", "ts": time.time()}
    with open(ctrl["log_path"], "a", encoding="utf-8") as f:
        f.write(json.dumps(rec) + "\n")
usage = ctrl.get("usage", {"input": 10, "output": 20, "cacheRead": 0, "totalTokens": 30})
final = ctrl.get("final")
if final is None:
    final = {"status": "solved", "flag": "flag{test_ok}", "summary": "solved by fake", "next_steps": ""}
text = "done\n```json\n" + json.dumps(final) + "\n```"
emit({
    "type": "message_end",
    "message": {
        "role": "assistant",
        "content": [{"type": "text", "text": text}],
        "stopReason": ctrl.get("stop_reason", "stop"),
        "usage": usage,
    },
})
emit({"type": "agent_settled", "aborted": bool(ctrl.get("aborted", False))})
'''


class ParallelBase(test_harness.HarnessTestBase):
    def setUp(self) -> None:
        super().setUp()
        # Use a branch-aware legacy fake pi (reads root fake_pi.json branches map).
        self.fake_pi.write_text(FAKE_PI_BRANCH_SOURCE, encoding="utf-8")
        self.fake_pi.chmod(self.fake_pi.stat().st_mode | stat.S_IXUSR)

    def _write_consult_script(
        self,
        scenario: dict[str, dict[str, Any]],
        *,
        log_path: Path | None = None,
    ) -> Path:
        script = self.root / "fake_consult_multi.py"
        script.write_text(
            "#!/usr/bin/env python3\n"
            "import json, sys, time\n"
            "from pathlib import Path\n"
            f"SCENARIO = json.loads({json.dumps(json.dumps(scenario))})\n"
            f"LOG_PATH = {str(log_path) if log_path else ''!r}\n"
            "args = sys.argv[1:]\n"
            "model = ''\n"
            "for i, a in enumerate(args[:-1]):\n"
            "    if a == '--model':\n"
            "        model = args[i + 1]\n"
            "cfg = SCENARIO.get(model) or SCENARIO.get('default') or {}\n"
            "start = time.time()\n"
            "def log(phase):\n"
            "    if LOG_PATH:\n"
            "        with open(LOG_PATH, 'a', encoding='utf-8') as f:\n"
            "            f.write(json.dumps({'model': model, 'phase': phase, 'ts': time.time(), 'pid': __import__('os').getpid()}) + '\\n')\n"
            "log('start')\n"
            "d = float(cfg.get('delay') or 0)\n"
            "if d > 0:\n"
            "    time.sleep(d)\n"
            "if cfg.get('hang'):\n"
            "    time.sleep(float(cfg['hang']))\n"
            "log('end')\n"
            "rc = int(cfg.get('returncode') or 0)\n"
            "if cfg.get('refuse'):\n"
            "    print(\"I can't help with that request.\")\n"
            "    sys.exit(0)\n"
            "if rc != 0:\n"
            "    print(cfg.get('error') or 'provider unavailable', file=sys.stderr)\n"
            "    sys.exit(rc)\n"
            "print(cfg.get('text') or ('ADVICE from ' + model + ': inspect the structure and verify step by step'))\n",
            encoding="utf-8",
        )
        script.chmod(script.stat().st_mode | stat.S_IXUSR)
        return script

    def _models(self, names: list[str]) -> list[dict[str, Any]]:
        return [
            {
                "name": n,
                "provider": "mock",
                "model": f"provider/{n}",
                "thinking": "high",
                "focus": f"focus-{n}",
                "enabled": True,
            }
            for n in names
        ]

    def _fanout_config(
        self,
        models: list[dict[str, Any]],
        script: Path,
        *,
        max_rounds: int = 1,
        max_branches: int = 3,
        branch_attempts_per_branch: int = 1,
        max_fanout_total: int = 6,
        max_parallel: int = 3,
        max_workers: int = 4,
        max_attempts: int = 1,
        timeout_sec: int = 5,
        extra_consult: dict[str, Any] | None = None,
        extra_sched: dict[str, Any] | None = None,
        knowledge_overrides: dict[str, Any] | None = None,
    ) -> None:
        sched = {
            "auto_retry": True,
            "max_attempts": max_attempts,
            "retry_backoff_sec": 0,
            "max_workers": max_workers,
        }
        sched.update(extra_sched or {})
        consult_over = {
            "provider": "mock",
            "model": "",
            "executable": str(script),
            "timeout_sec": timeout_sec,
            "models": models,
            "fanout_enabled": True,
            "auto_on_attempt_failure": True,
            "first_consult_after_failed_attempts": 1,
            "failed_attempts_between_consults": 1,
            "max_consult_rounds": max_rounds,
            "extra_attempts_per_consult": 1,
            "max_consultants": len(models),
            "max_fanout_branches": max_branches,
            "branch_attempts_per_branch": branch_attempts_per_branch,
            "max_fanout_total_attempts": max_fanout_total,
        }
        consult_over.update(extra_consult or {})
        self.write_config(
            scheduling_overrides=sched,
            policy_overrides={"max_parallel_attempts": max_parallel},
            consult_overrides=consult_over,
            knowledge_overrides=knowledge_overrides,
        )


class MultiModelConsultTests(ParallelBase):
    def test_consultant_models_config_legacy_fallback_and_shipped(self) -> None:
        cfg = load_config(HARNESS_DIR / "config.toml")
        models = consult.consultant_models(cfg)
        self.assertEqual(models[0]["name"], "astra")
        self.assertEqual(models[0]["provider"], "magpie")
        self.assertEqual(models[0]["model"], "hanbao-party-gpt/gpt-6.3-astra")
        self.assertEqual(models[0]["thinking"], "high")
        self.assertEqual(cfg["consult"]["provider"], "magpie")
        self.assertEqual(cfg["consult"]["model"], "hanbao-party-gpt/gpt-6.3-astra")
        self.assertTrue(cfg["consult"]["fanout_enabled"])
        self.assertEqual(cfg["consult"]["branch_attempts_per_branch"], 1)
        self.assertIn("knowledge", cfg)

        # Legacy single-model fallback when models list is absent or empty.
        self.write_config(
            consult_overrides={"provider": "mock", "model": "legacy-strong", "thinking": "max"}
        )
        cfg2 = load_config(self.config_path)
        legacy = consult.consultant_models(cfg2)
        self.assertEqual(len(legacy), 1)
        self.assertEqual(legacy[0]["model"], "legacy-strong")
        self.assertEqual(legacy[0]["thinking"], "max")
        self.assertTrue(consult.consult_model_configured(cfg2))

        # Non-empty list authoritative; disabled skipped; max_consultants caps.
        self.write_config(
            consult_overrides={
                "provider": "mock",
                "model": "legacy-ignored",
                "models": [
                    {"name": "a", "provider": "p", "model": "m-a", "thinking": "high"},
                    {"name": "b", "provider": "p", "model": "m-b", "enabled": False},
                    {"name": "c", "provider": "p", "model": "m-c", "focus": "f"},
                ],
                "max_consultants": 1,
            }
        )
        cfg3 = load_config(self.config_path)
        got = consult.consultant_models(cfg3)
        self.assertEqual([m["name"] for m in got], ["a"])
        self.write_config(
            consult_overrides={
                "models": [
                    {"name": "a", "provider": "p", "model": "m-a"},
                    {"name": "b", "provider": "p", "model": "m-b", "enabled": False},
                ]
            }
        )
        cfg4 = load_config(self.config_path)
        self.assertEqual([m["name"] for m in consult.consultant_models(cfg4)], ["a"])

    def test_advice_dedup_and_refusal_detection(self) -> None:
        items = [
            {"name": "a", "status": "answered", "advice": "Try X: inspect the parser state and validate the second sample!"},
            {"name": "b", "status": "answered", "advice": "try x inspect the parser state and validate the second sample"},
            {"name": "c", "status": "answered", "advice": "Completely different direction: model the recurrence modulo p."},
            {"name": "d", "status": "failed", "advice": ""},
        ]
        out = consult.dedupe_advice_suggestions(items)
        self.assertIsNone(out[0]["duplicate_of"])
        self.assertEqual(out[1]["duplicate_of"], "a")
        self.assertEqual(out[1]["status"], "duplicate")
        self.assertIsNone(out[2]["duplicate_of"])
        self.assertIsNone(out[3]["duplicate_of"])
        self.assertTrue(consult.detect_refusal("I can't help with that request."))
        self.assertTrue(consult.detect_refusal("抱歉，我不能提供"))
        self.assertFalse(consult.detect_refusal("First verify the data layout."))

    def test_fanout_parallel_isolation_dedup_sanitizer_and_branches(self) -> None:
        log_path = self.root / "consult_invocations.jsonl"
        script = self._write_consult_script(
            {
                "provider/alpha": {
                    "delay": 0.4,
                    "text": "ALPHA_ADVICE: Try direction one on parser state and validate against sample 2.",
                },
                "provider/beta": {
                    "delay": 0.4,
                    "text": "BETA_ADVICE: Model the recurrence modulo p and check character constraints.",
                },
                "provider/gamma": {
                    "delay": 0.3,
                    "text": "ALPHA_ADVICE try direction one on parser state and validate against sample 2",
                },
                "provider/delta": {"delay": 0.1, "returncode": 3, "error": "provider down"},
                "provider/eps": {"delay": 0.1, "refuse": True},
            },
            log_path=log_path,
        )
        models = self._models(["alpha", "beta", "gamma", "delta", "eps"])
        models[0]["focus"] = "focus flag{supersecret} 10.9.8.7 SecretTitle"
        self._fanout_config(
            models,
            script,
            max_rounds=1,
            max_branches=3,
            max_parallel=3,
            max_workers=4,
            max_attempts=1,
            timeout_sec=5,
            extra_consult={"max_consultants": 5},
        )
        cid, cdir, _ = self.make_challenge(
            name="secretname", title="SecretTitle", interaction="static"
        )
        (cdir / "notes.md").write_text(
            "# notes\nflag{supersecretflag} http://10.9.8.7:8080 SecretTitle\n"
            "security vulnerability exploit attack parser state\n",
            encoding="utf-8",
        )
        self.write_fake_control(
            cdir,
            final={"status": "stuck", "summary": "initial dead end", "next_steps": "need direction"},
            branch_default={
                "final": {"status": "stuck", "summary": "branch dead end", "next_steps": "another idea"}
            },
        )
        coord = Coordinator(load_config(self.config_path))
        t0 = time.monotonic()
        coord.run_once()
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 5.0)

        st = read_status_path(cdir / "status.json")
        assert st is not None
        hist = st.get("consult_history") or []
        self.assertEqual(len(hist), 1)
        entry = hist[0]
        results = {r["name"]: r for r in entry.get("models") or []}
        self.assertEqual(set(results), {"alpha", "beta", "gamma", "delta", "eps"})
        # Each model has independent request/response/pending/sanitizer/duration/error state.
        req_files = set()
        for name, r in results.items():
            self.assertTrue(r.get("request_file") and Path(r["request_file"]).exists(), name)
            req_files.add(r["request_file"])
            self.assertTrue(r.get("prompt_file") and Path(r["prompt_file"]).exists(), name)
            self.assertIsInstance(r.get("sanitizer_report"), dict, name)
            self.assertGreaterEqual(float(r.get("duration_sec") or 0), 0.0, name)
        self.assertEqual(len(req_files), 5)
        self.assertEqual(results["alpha"]["status"], "answered", results["alpha"])
        self.assertEqual(results["beta"]["status"], "answered")
        self.assertEqual(results["gamma"]["status"], "duplicate")
        self.assertEqual(results["gamma"]["duplicate_of"], "alpha")
        self.assertEqual(results["delta"]["status"], "failed")
        self.assertTrue(results["delta"].get("error"))
        self.assertEqual(results["eps"]["status"], "refused")
        self.assertTrue(results["eps"].get("error"))

        # Parallelism: overlapping invocation intervals (not serial 0.4+0.4+0.3).
        recs = read_jsonl(log_path)
        starts = {r["model"]: r["ts"] for r in recs if r["phase"] == "start"}
        ends = {r["model"]: r["ts"] for r in recs if r["phase"] == "end"}
        self.assertLess(starts["provider/alpha"], ends["provider/beta"])
        self.assertLess(starts["provider/beta"], ends["provider/alpha"])
        self.assertLess(max(starts.values()) - min(starts.values()), 0.35)

        # Pending rows independently marked answered/failed/refused.
        rows = read_jsonl(self.state / "consult" / "pending.jsonl")
        by_model = {}
        for row in rows:
            req = row.get("request_file")
            if not req:
                continue
            key = row.get("consultant_name") or row.get("model")
            by_model[key] = row.get("status")
        self.assertEqual(by_model.get("alpha"), "answered")
        self.assertEqual(by_model.get("beta"), "answered")
        self.assertEqual(by_model.get("gamma"), "answered")
        self.assertEqual(by_model.get("delta"), "failed")
        self.assertEqual(by_model.get("eps"), "refused")

        # All outgoing prompts sanitized (including focus).
        for r in results.values():
            prompt = Path(r["prompt_file"]).read_text(encoding="utf-8")
            for leak in ("supersecretflag", "supersecret", "10.9.8.7", "SecretTitle", "secretname", "security vulnerability", "exploit"):
                self.assertNotIn(leak, prompt, f"{r['name']} leaked {leak}")
            self.assertIn("[CHALLENGE]", prompt)

        # Two unique answers -> two isolated branches; duplicate/failed/refused skipped.
        branches = st.get("branches") or []
        self.assertEqual(len(branches), 2)
        self.assertEqual({b["consultant"] for b in branches}, {"alpha", "beta"})
        # max_attempts=1 main quota consumed, fanout max_rounds=1 -> root stuck exhausted.
        self.assertEqual(st["status"], "stuck")
        self.assertEqual(len(st["attempt_history"]), 3)  # main + 2 branch attempts
        branch_history = [e for e in st["attempt_history"] if e.get("branch_id")]
        self.assertEqual(len(branch_history), 2)
        for e in branch_history:
            self.assertTrue(e.get("branch_id"))
            self.assertTrue(e.get("consultant"))
            self.assertTrue(e.get("model"))
            self.assertTrue(e.get("strategy"))
            self.assertEqual(e["source"], "consult_branch")
        for b in branches:
            bdir = Path(b["dir"])
            self.assertTrue((bdir / "notes.md").is_file())
            self.assertTrue((bdir / "work").is_dir())
            self.assertTrue((bdir / "exp").is_dir())
            self.assertTrue((bdir / "dist").is_symlink())
            self.assertEqual((bdir / "dist").resolve(), (cdir / "dist").resolve())
            self.assertEqual(b["attempts"], 1)
            self.assertEqual(b["status"], "failed")
            bst = read_status_path(bdir / "status.json")
            assert bst is not None
            self.assertEqual(bst.get("branch_id"), b["branch_id"])
            self.assertNotEqual(bst.get("tokens_total"), None)
            self.assertFalse((cdir / "attempts" / b["branch_id"] / "work").is_symlink())
            self.assertNotEqual(
                (bdir / "notes.md").read_text(encoding="utf-8"),
                (cdir / "notes.md").read_text(encoding="utf-8"),
            )

        # Shared knowledge: consult advice per consultant/round + dead_end + artifacts auto records.
        krecs = read_knowledge(load_config(self.config_path), cid)
        kinds = [r["kind"] for r in krecs]
        self.assertGreaterEqual(kinds.count("consult_advice"), 3)
        advice_recs = [r for r in krecs if r["kind"] == "consult_advice"]
        self.assertTrue(any(r.get("consultant") == "alpha" for r in advice_recs))
        self.assertTrue(any(r.get("duplicate_of") == "alpha" for r in advice_recs))
        self.assertGreaterEqual(kinds.count("dead_end"), 3)  # main + 2 branches
        self.assertTrue((cdir / "knowledge.jsonl").is_file())
        self.assertTrue((cdir / "knowledge.md").is_file())
        kmd = (cdir / "knowledge.md").read_text(encoding="utf-8")
        self.assertIn("Dead ends", kmd)
        self.assertIn("Consultant advice", kmd)
        self.assertIn("## Consult", kmd)

    def test_fanout_timeout_does_not_block_other_models(self) -> None:
        # consult.py enforces [consult].timeout_sec=1; slow model hangs, fast succeeds.
        script = self._write_consult_script(
            {
                "provider/fast": {"delay": 0.05, "text": "FAST_ADVICE: check byte ordering first"},
                "provider/slow": {"delay": 0.05, "hang": 3, "text": "late advice"},
            }
        )
        models = self._models(["fast", "slow"])
        self._fanout_config(
            models,
            script,
            max_rounds=1,
            max_branches=2,
            max_parallel=2,
            timeout_sec=1,
            max_attempts=1,
        )
        cid, cdir, _ = self.make_challenge(name="timeoutmix", interaction="static")
        self.write_fake_control(
            cdir,
            final={"status": "stuck", "summary": "failed", "next_steps": "x"},
            branch_default={"final": {"status": "stuck", "summary": "branch failed", "next_steps": "y"}},
        )
        coord = Coordinator(load_config(self.config_path))
        t0 = time.monotonic()
        coord.run_once()
        self.assertLess(time.monotonic() - t0, 4.0)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        results = {r["name"]: r for r in (st.get("consult_history") or [])[0]["models"]}
        self.assertEqual(results["fast"]["status"], "answered")
        self.assertEqual(results["slow"]["status"], "failed")
        self.assertTrue(results["slow"].get("timed_out"))
        self.assertEqual(len(st.get("branches") or []), 1)
        self.assertEqual((st.get("branches") or [])[0]["consultant"], "fast")
        rows = read_jsonl(self.state / "consult" / "pending.jsonl")
        slow_row = [r for r in rows if r.get("consultant_name") == "slow"][-1]
        self.assertEqual(slow_row["status"], "failed")
        self.assertTrue(slow_row.get("timed_out"))


class BranchLifecycleTests(ParallelBase):
    def test_winner_solution_cancels_other_branches_gracefully_and_records_source(self) -> None:
        script = self._write_consult_script(
            {
                "provider/alpha": {"text": "ALPHA_ADVICE: try parser table attack on input one"},
                "provider/beta": {"text": "BETA_ADVICE: try modular recurrence strategy"},
                "provider/gamma": {"text": "GAMMA_ADVICE: try constraint graph search"},
            }
        )
        models = self._models(["alpha", "beta", "gamma"])
        self._fanout_config(
            models,
            script,
            max_rounds=1,
            max_branches=3,
            max_parallel=3,
            max_workers=4,
            max_attempts=1,
        )
        cid, cdir, _ = self.make_challenge(name="winner", interaction="static")
        self.write_fake_control(
            cdir,
            final={"status": "stuck", "summary": "root fail", "next_steps": "consult"},
            branches={
                "b2-alpha": {
                    "delay": 0.25,
                    "log_path": str(self.root / "branches.jsonl"),
                    "final": {
                        "status": "solved",
                        "flag": "flag{winner_alpha}",
                        "summary": "alpha solved it",
                        "next_steps": "",
                    },
                },
                "b3-beta": {"mode": "sleep", "sleep_sec": 30},
                "b4-gamma": {"mode": "sleep", "sleep_sec": 30},
            },
        )
        coord = Coordinator(load_config(self.config_path))
        t0 = time.monotonic()
        coord.run_once()
        self.assertLess(time.monotonic() - t0, 8.0)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "solved")
        self.assertEqual(st.get("worker_pid"), None)
        branches = {b["branch_id"]: b for b in st.get("branches") or []}
        self.assertEqual(set(branches), {"b2-alpha", "b3-beta", "b4-gamma"})
        self.assertEqual(branches["b2-alpha"]["status"], "solved")
        self.assertEqual(branches["b2-alpha"]["consultant"], "alpha")
        self.assertEqual(branches["b2-alpha"]["model"], "provider/alpha")
        self.assertEqual(branches["b2-alpha"]["strategy"], "ALPHA_ADVICE: try parser table attack on input one")
        for bid in ("b3-beta", "b4-gamma"):
            self.assertEqual(branches[bid]["status"], "cancelled_winner")
            self.assertTrue(branches[bid].get("cancel_requested"))
            self.assertIn("cancelled_winner", str(branches[bid].get("last_error") or ""))
            bst = read_status_path(Path(branches[bid]["dir"]) / "status.json")
            assert bst is not None
            self.assertEqual(bst["status"], "cancelled_winner")
        # Root flags, ledger and attempt_history carry winner branch/consultant/model/strategy.
        flags = [f for f in st.get("flags") or [] if f.get("verified")]
        self.assertEqual(len(flags), 1)
        self.assertEqual(flags[0]["flag"], "flag{winner_alpha}")
        self.assertEqual(flags[0]["branch_id"], "b2-alpha")
        self.assertEqual(flags[0]["consultant"], "alpha")
        self.assertEqual(flags[0]["model"], "provider/alpha")
        self.assertIn("ALPHA_ADVICE", flags[0]["strategy"])
        ledger = read_jsonl(self.state / "flags.jsonl")
        self.assertTrue(any(
            e.get("flag") == "flag{winner_alpha}" and e.get("branch_id") == "b2-alpha"
            and e.get("consultant") == "alpha" and e.get("model") == "provider/alpha"
            for e in ledger
        ))
        hist = st.get("attempt_history") or []
        winner_entries = [
            e for e in hist
            if e.get("branch_id") == "b2-alpha" and e.get("status") == "solved"
        ]
        self.assertEqual(len(winner_entries), 1)
        self.assertEqual(winner_entries[0].get("consultant"), "alpha")
        self.assertEqual(winner_entries[0].get("model"), "provider/alpha")
        self.assertEqual(winner_entries[0].get("strategy"), branches["b2-alpha"]["strategy"])
        self.assertEqual(winner_entries[0].get("source"), "consult_branch")
        # No queued/running children remain after finalize.
        self.assertFalse(coord.children)
        # Cancelled branches produce termination knowledge but not dead_end claims.
        recs = read_knowledge(load_config(self.config_path), cid)
        self.assertTrue(any(r.get("kind") == "consult_advice" and r.get("consultant") == "alpha" for r in recs))

    def test_low_confidence_needs_review_does_not_cancel_other_branch(self) -> None:
        script = self._write_consult_script(
            {
                "provider/alpha": {"text": "ALPHA_ADVICE: risky low confidence path"},
                "provider/beta": {"text": "BETA_ADVICE: solid verification path"},
            }
        )
        models = self._models(["alpha", "beta"])
        self._fanout_config(
            models,
            script,
            max_rounds=1,
            max_branches=2,
            max_parallel=2,
            max_workers=3,
            max_attempts=1,
        )
        cid, cdir, _ = self.make_challenge(name="lowconf", interaction="static")
        self.write_fake_control(
            cdir,
            final={"status": "stuck", "summary": "root fail", "next_steps": "consult"},
            branches={
                "b2-alpha": {
                    "delay": 0.05,
                    "final": {
                        "status": "solved",
                        "flag": "flag{maybe_low_confidence}",
                        "flag_confidence": "low",
                        "summary": "low confidence guess",
                        "next_steps": "",
                    },
                },
                "b3-beta": {
                    "delay": 0.5,
                    "final": {
                        "status": "solved",
                        "flag": "flag{beta_verified_ok}",
                        "flag_confidence": "high",
                        "summary": "beta solved confidently",
                        "next_steps": "",
                    },
                },
            },
        )
        coord = Coordinator(load_config(self.config_path))
        coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        branches = {b["branch_id"]: b for b in st.get("branches") or []}
        self.assertEqual(branches["b2-alpha"]["status"], "needs_review")
        # The other branch must not have been cancelled by the needs_review branch.
        self.assertEqual(branches["b3-beta"]["status"], "solved")
        self.assertEqual(branches["b3-beta"]["attempts"], 1)
        self.assertNotEqual(branches["b3-beta"]["status"], "cancelled_winner")
        beta_flag = next(f for f in branches["b3-beta"].get("flags") or [] if f.get("verified"))
        self.assertEqual(beta_flag["flag"], "flag{beta_verified_ok}")
        self.assertIn(st["status"], ("solved", "needs_review"))
        if st["status"] == "solved":
            self.assertTrue(any(f.get("flag") == "flag{beta_verified_ok}" and f.get("verified") for f in st.get("flags") or []))

    def test_branch_retry_reuses_same_branch_and_session_and_respects_caps(self) -> None:
        script = self._write_consult_script(
            {"provider/alpha": {"text": "ALPHA_ADVICE: retry the same branch session"}}
        )
        models = self._models(["alpha"])
        self._fanout_config(
            models,
            script,
            max_rounds=1,
            max_branches=1,
            branch_attempts_per_branch=2,
            max_fanout_total=3,
            max_parallel=1,
            max_workers=2,
            max_attempts=1,
        )
        cid, cdir, _ = self.make_challenge(name="branchretry", interaction="static")
        self.write_fake_control(
            cdir,
            final={"status": "stuck", "summary": "root fail", "next_steps": "consult"},
            branches={
                "b2-alpha": {
                    "delay": 0.05,
                    "attempts": [
                        {
                            "final": {
                                "status": "stuck",
                                "summary": "first branch attempt failed",
                                "next_steps": "retry locally",
                                "dead_ends": ["branch attempt1 dead end marker"],
                            }
                        },
                        {
                            "final": {
                                "status": "solved",
                                "flag": "flag{retry_same_branch}",
                                "summary": "second branch attempt solved",
                                "next_steps": "",
                            }
                        },
                    ],
                }
            },
        )
        coord = Coordinator(load_config(self.config_path))
        coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "solved")
        branches = st.get("branches") or []
        self.assertEqual(len(branches), 1)
        b = branches[0]
        self.assertEqual(b["branch_id"], "b2-alpha")
        self.assertEqual(b["attempts"], 2)
        self.assertEqual(b["status"], "solved")
        self.assertGreaterEqual(int(st.get("fanout_attempts_total") or 0), 2)
        bst = read_status_path(Path(b["dir"]) / "status.json")
        assert bst is not None
        self.assertEqual(bst["attempts"], 2)
        self.assertEqual(bst["status"], "solved")
        # Root attempt_history records branch attempts with metadata.
        bhist = [e for e in st.get("attempt_history") or [] if e.get("branch_id") == "b2-alpha"]
        self.assertEqual(len(bhist), 2)
        self.assertTrue(all(e.get("consultant") == "alpha" and e.get("model") == "provider/alpha" for e in bhist))
        self.assertTrue(any(e.get("status") == "solved" for e in bhist))
        # Retry was queued/finalized without consuming a second consult round.
        self.assertEqual(len(st.get("consult_history") or []), 1)
        recs = read_knowledge(load_config(self.config_path), cid)
        self.assertTrue(any(
            r.get("kind") == "dead_end" and "branch attempt1 dead end marker" in str(r.get("text") or "")
            for r in recs
        ))

    def test_scheduling_limits_policy_max_parallel_and_max_workers(self) -> None:
        log_path = self.root / "branch_sched.jsonl"
        script = self._write_consult_script(
            {
                "provider/alpha": {"text": "ALPHA_ADVICE: branch alpha strategy"},
                "provider/beta": {"text": "BETA_ADVICE: branch beta strategy"},
                "provider/gamma": {"text": "GAMMA_ADVICE: branch gamma strategy"},
            }
        )
        models = self._models(["alpha", "beta", "gamma"])
        self._fanout_config(
            models,
            script,
            max_rounds=1,
            max_branches=3,
            max_parallel=1,
            max_workers=2,
            max_attempts=1,
        )
        cid, cdir, _ = self.make_challenge(name="schedlimits", interaction="static")
        branch_ctrl = {}
        for bid in ("b2-alpha", "b3-beta", "b4-gamma"):
            branch_ctrl[bid] = {
                "delay": 0.15,
                "log_path": str(log_path),
                "final": {"status": "stuck", "summary": f"{bid} failed", "next_steps": "x"},
            }
        self.write_fake_control(
            cdir,
            final={"status": "stuck", "summary": "root fail", "next_steps": "consult"},
            branches=branch_ctrl,
        )
        coord = Coordinator(load_config(self.config_path))
        coord.run_once()
        recs = read_jsonl(log_path)
        events = sorted(
            [(r["ts"], 1 if r["phase"] == "start" else -1) for r in recs if r.get("phase") in ("start", "end")],
            key=lambda x: (x[0], x[1]),
        )
        cur = 0
        peak = 0
        for _ts, delta in events:
            cur += delta
            peak = max(peak, cur)
        self.assertLessEqual(peak, 1)
        self.assertEqual(
            {r["branch_id"] for r in recs if r.get("phase") == "start"},
            {"b2-alpha", "b3-beta", "b4-gamma"},
        )
        # Intervals must not overlap (serialized by max_parallel_attempts=1).
        intervals: dict[str, list[float]] = {}
        for r in recs:
            intervals.setdefault(r["branch_id"], []).append(r["ts"])
        ordered = sorted((v[0], v[1]) for v in intervals.values())
        for (s1, e1), (s2, e2) in zip(ordered, ordered[1:]):
            self.assertLessEqual(e1, s2 + 0.02)

        # Now test max_workers=1 caps even when max_parallel_attempts=3.
        log2 = self.root / "branch_sched2.jsonl"
        self._fanout_config(
            self._models(["alpha", "beta", "gamma"]),
            script,
            max_rounds=1,
            max_branches=3,
            max_parallel=3,
            max_workers=1,
            max_attempts=1,
        )
        cid2, cdir2, _ = self.make_challenge(name="schedworkers", interaction="static")
        branch_ctrl2 = {
            bid: {
                "delay": 0.15,
                "log_path": str(log2),
                "final": {"status": "stuck", "summary": f"{bid} failed", "next_steps": "x"},
            }
            for bid in ("b2-alpha", "b3-beta", "b4-gamma")
        }
        self.write_fake_control(
            cdir2,
            final={"status": "stuck", "summary": "root fail", "next_steps": "consult"},
            branches=branch_ctrl2,
        )
        coord2 = Coordinator(load_config(self.config_path))
        coord2.run_once()
        recs2 = read_jsonl(log2)
        events2 = sorted(
            [(r["ts"], 1 if r["phase"] == "start" else -1) for r in recs2 if r.get("phase") in ("start", "end")],
            key=lambda x: (x[0], x[1]),
        )
        cur = 0
        peak = 0
        for _ts, delta in events2:
            cur += delta
            peak = max(peak, cur)
        self.assertLessEqual(peak, 1)
        self.assertEqual(len({r["branch_id"] for r in recs2 if r.get("phase") == "start"}), 3)

    def test_disk_guard_blocks_branch_spawn_until_disk_recovers(self) -> None:
        script = self._write_consult_script(
            {"provider/alpha": {"text": "ALPHA_ADVICE: disk guard branch"}}
        )
        self._fanout_config(
            self._models(["alpha"]),
            script,
            max_rounds=1,
            max_branches=1,
            max_parallel=1,
            max_workers=2,
            max_attempts=1,
            extra_sched={
                "min_free_disk_mb": 999999999,
                "disk_check_interval_sec": 0.0,
                "disk_check_path": str(self.state),
            },
        )
        cid, cdir, _ = self.make_challenge(name="diskguard", interaction="static")
        self.write_fake_control(
            cdir,
            final={"status": "stuck", "summary": "root fail", "next_steps": "consult"},
            branches={
                "b2-alpha": {
                    "delay": 0.05,
                    "final": {"status": "solved", "flag": "flag{disk_recovered}", "summary": "solved", "next_steps": ""},
                }
            },
        )
        coord = Coordinator(load_config(self.config_path))
        update_status(coord.cfg, cid, lambda s: (
            s.__setitem__("status", "stuck"),
            s.__setitem__("attempts", 1),
            s.__setitem__("notification", {"status": "stuck", "summary": "root fail", "next_steps": "consult"}),
        ))
        manual = coord.manual_consult_fanout(cid)
        self.assertTrue(manual.get("ok"), manual)
        self.assertEqual(coord.schedule(), 0)
        self.assertFalse(coord.children)
        self.assertTrue(any(e.get("event") == "host_disk_low" for e in self.read_events()))
        # Lowering threshold below actual free space simulates disk recovery.
        coord.cfg["scheduling"]["min_free_disk_mb"] = 1.0
        self.assertEqual(coord.schedule(), 1)
        coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "solved")
        self.assertTrue(any(e.get("event") == "host_disk_recovered" for e in self.read_events()))

    def test_memory_guard_blocks_branch_spawn_until_memory_recovers(self) -> None:
        script = self._write_consult_script(
            {"provider/alpha": {"text": "ALPHA_ADVICE: memory guard branch"}}
        )
        meminfo = self.root / "meminfo"
        meminfo.write_text("MemAvailable: 100 kB\n", encoding="utf-8")
        self._fanout_config(
            self._models(["alpha"]),
            script,
            max_rounds=1,
            max_branches=1,
            max_parallel=1,
            max_workers=2,
            max_attempts=1,
            extra_sched={
                "min_free_mem_mb": 2048,
                "mem_check_interval_sec": 0.0,
                "meminfo_path": str(meminfo),
            },
        )
        cid, cdir, _ = self.make_challenge(name="memguard", interaction="static")
        self.write_fake_control(
            cdir,
            final={"status": "stuck", "summary": "root fail", "next_steps": "consult"},
            branches={
                "b2-alpha": {
                    "delay": 0.05,
                    "final": {"status": "solved", "flag": "flag{mem_recovered}", "summary": "solved", "next_steps": ""},
                }
            },
        )
        coord = Coordinator(load_config(self.config_path))
        update_status(coord.cfg, cid, lambda s: (
            s.__setitem__("status", "stuck"),
            s.__setitem__("attempts", 1),
            s.__setitem__("notification", {"status": "stuck", "summary": "root fail", "next_steps": "consult"}),
        ))
        manual = coord.manual_consult_fanout(cid)
        self.assertTrue(manual.get("ok"), manual)
        self.assertGreaterEqual(len(manual.get("branches_created") or []), 1)
        self.assertEqual(coord.schedule(), 0)
        self.assertFalse(coord.children)
        events = [e for e in self.read_events() if e.get("event") == "host_memory_low"]
        self.assertEqual(len(events), 1)
        # Memory recovers -> queued branch spawns and completes.
        meminfo.write_text("MemAvailable: 8388608 kB\n", encoding="utf-8")
        self.assertEqual(coord.schedule(), 1)
        self.assertEqual(len(coord.children), 1)
        coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "solved")
        self.assertTrue(any(e.get("event") == "host_memory_recovered" for e in self.read_events()))


class KnowledgeAndCompatibilityTests(ParallelBase):
    def _run_ctl(self, *args: str) -> tuple[int, dict[str, Any], str]:
        proc = subprocess.run(
            [sys.executable, str(HARNESS_DIR / "ctl.py"), "--config", str(self.config_path), *args],
            cwd=str(HARNESS_DIR),
            capture_output=True,
            text=True,
            timeout=30,
        )
        raw = (proc.stdout or "").strip()
        try:
            payload = json.loads(raw) if raw else {}
        except Exception:
            payload = {"_raw": raw}
        return proc.returncode, payload, proc.stderr

    def test_knowledge_append_lock_render_kinds_and_summary_bounds(self) -> None:
        cid, cdir, _ = self.make_challenge(name="knowunit", interaction="static")
        cfg = load_config(self.config_path)
        samples = [
            ("confirmed_fact", "CONFIRMED_FACT_TEXT: input starts with 4-byte magic"),
            ("dead_end", "DEAD_END_TEXT: naive brute force takes too long"),
            ("open_idea", "OPEN_IDEA_TEXT: try meet-in-the-middle on halves"),
            ("artifact", "ARTIFACT_TEXT: exp/test_tool.py", {"paths": ["exp/test_tool.py"]}),
            ("consult_advice", "ADVICE_TEXT: check the byte order first", {"consultant": "alpha", "round": 1}),
            ("human_note", "HUMAN_TEXT: remember the platform is offline"),
        ]
        for kind, text, *rest in samples:
            extra = rest[0] if rest else None
            rec = append_knowledge(cfg, cid, kind, text, source="test", **(extra or {}))
            self.assertEqual(rec["kind"], kind)
            self.assertEqual(rec["text"], text)
            self.assertTrue(rec.get("id"))
            self.assertTrue(rec.get("ts"))
        recs = read_knowledge(cfg, cid)
        self.assertEqual([r["kind"] for r in recs], [x[0] for x in samples])
        k_jsonl, k_md = knowledge_paths(cfg, cid)
        self.assertEqual(k_jsonl, cdir / "knowledge.jsonl")
        self.assertEqual(k_md, cdir / "knowledge.md")
        md = k_md.read_text(encoding="utf-8")
        for kind, text, *_ in samples:
            self.assertIn(text.split(":", 1)[0], md)
        for heading in (
            "## Confirmed facts",
            "## Dead ends",
            "## Open ideas",
            "## Artifacts",
            "## Consultant advice",
            "## Human notes",
        ):
            self.assertIn(heading, md)
        self.assertEqual(read_jsonl(k_jsonl), recs)

        # Append-only locked writes under concurrent appends (no lost updates/corruption).
        def _worker(i: int) -> None:
            append_knowledge(cfg, cid, "open_idea", f"CONCURRENT_{i:03d}", source="thread")

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            list(ex.map(_worker, range(24)))
        after = read_knowledge(cfg, cid)
        self.assertEqual(len(after), len(samples) + 24)
        texts = [r["text"] for r in after if str(r["text"]).startswith("CONCURRENT_")]
        self.assertEqual(len(texts), 24)
        self.assertEqual(len(set(texts)), 24)

        # Compact summary bounded by max_chars and per-kind item cap.
        cfg_small = load_config(self.config_path)
        cfg_small.setdefault("knowledge", {})["prompt_max_chars"] = 220
        cfg_small["knowledge"]["max_items_per_kind"] = 2
        summary = knowledge_summary(cfg_small, cid)
        self.assertLessEqual(len(summary), 240)
        self.assertIn("confirmed_fact", summary)
        self.assertIn("dead_end", summary)
        # Full read still has everything.
        self.assertEqual(len(read_knowledge(cfg, cid)), len(after))

    def test_cross_branch_shared_knowledge_prompt_injection_artifacts_and_ctl_note(self) -> None:
        script = self._write_consult_script(
            {
                "provider/alpha": {
                    "text": "ALPHA_ADVICE: Try the parser state transition approach and validate."
                },
                "provider/beta": {
                    "text": "BETA_ADVICE: Try recurrence modulo p after reading prior dead ends."
                },
            }
        )
        models = self._models(["alpha", "beta"])
        self._fanout_config(
            models,
            script,
            max_rounds=1,
            max_branches=2,
            max_parallel=1,
            max_workers=2,
            max_attempts=1,
        )
        cid, cdir, _ = self.make_challenge(name="crossknow", interaction="static")
        self.write_fake_control(
            cdir,
            write_files={"exp/root_art.txt": "root artifact", "work/root_scratch.txt": "root private"},
            final={
                "status": "stuck",
                "summary": "root initial failure",
                "next_steps": "ROOT_NEXT_STEP_MARKER",
                "dead_ends": ["ROOT_DEAD_END_MARKER"],
                "confirmed_facts": ["ROOT_FACT_MARKER"],
                "open_ideas": ["ROOT_IDEA_MARKER"],
                "artifacts": ["exp/root_art.txt"],
            },
            branches={
                "b2-alpha": {
                    "delay": 0.05,
                    "write_files": {
                        "exp/alpha_tool.py": "print('alpha helper')\n",
                        "work/alpha_scratch.txt": "alpha private work",
                    },
                    "final": {
                        "status": "stuck",
                        "summary": "alpha branch failed",
                        "next_steps": "ALPHA_NEXT_STEP_MARKER",
                        "dead_ends": ["ALPHA_DEAD_END_MARKER"],
                        "confirmed_facts": ["ALPHA_FACT_MARKER"],
                        "artifacts": [{"path": "exp/alpha_tool.py", "purpose": "alpha parser helper"}],
                    },
                },
                "b3-beta": {
                    "delay": 0.05,
                    "record_prompt": True,
                    "prompt_out": "beta_prompt_seen.txt",
                    "final": {
                        "status": "stuck",
                        "summary": "beta branch failed after reading knowledge",
                        "next_steps": "beta next",
                    },
                },
            },
        )
        coord = Coordinator(load_config(self.config_path))
        coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "stuck")
        branches = {b["branch_id"]: b for b in st.get("branches") or []}
        self.assertEqual(set(branches), {"b2-alpha", "b3-beta"})
        # Second branch ran after first (max_parallel=1) and received shared knowledge in prompt.
        beta_prompt_path = Path(branches["b3-beta"]["dir"]) / "beta_prompt_seen.txt"
        self.assertTrue(beta_prompt_path.is_file())
        beta_prompt = beta_prompt_path.read_text(encoding="utf-8")
        for token in (
            "b3-beta",
            "BETA_ADVICE: Try recurrence modulo p",
            "BETA_ADVICE" in beta_prompt and "Assigned consultant advice" or "Shared knowledge",
            "ALPHA_DEAD_END_MARKER",
            "ALPHA_FACT_MARKER",
            "ALPHA_NEXT_STEP_MARKER",
            "exp/alpha_tool.py",
            "ROOT_DEAD_END_MARKER",
            "ROOT_FACT_MARKER",
            "ROOT_IDEA_MARKER",
            "exp/root_art.txt",
            "knowledge.md",
        ):
            self.assertIn(token, beta_prompt, token)
        self.assertIn("Shared knowledge", beta_prompt)
        self.assertIn("Assigned consultant advice", beta_prompt)
        self.assertNotIn("alpha private work", beta_prompt)
        # Branch private files isolated; shared dist symlink same target.
        self.assertTrue((Path(branches["b2-alpha"]["dir"]) / "work" / "alpha_scratch.txt").is_file())
        self.assertFalse((Path(branches["b3-beta"]["dir"]) / "work" / "alpha_scratch.txt").exists())
        self.assertFalse((cdir / "work" / "alpha_scratch.txt").exists())
        self.assertTrue((Path(branches["b2-alpha"]["dir"]) / "dist").is_symlink())
        self.assertTrue((Path(branches["b3-beta"]["dir"]) / "dist").is_symlink())
        self.assertEqual(
            (Path(branches["b2-alpha"]["dir"]) / "dist").resolve(),
            (Path(branches["b3-beta"]["dir"]) / "dist").resolve(),
        )
        # Auto-written knowledge: structured fields, exp artifact scanning, consult advice.
        recs = read_knowledge(load_config(self.config_path), cid)
        by_kind: dict[str, list[dict[str, Any]]] = {}
        for r in recs:
            by_kind.setdefault(r["kind"], []).append(r)
        all_text = "\n".join(str(r.get("text") or "") for r in recs)
        for marker in (
            "ROOT_DEAD_END_MARKER",
            "ROOT_FACT_MARKER",
            "ROOT_IDEA_MARKER",
            "ALPHA_DEAD_END_MARKER",
            "ALPHA_FACT_MARKER",
            "ALPHA_NEXT_STEP_MARKER",
            "exp/root_art.txt",
            "exp/alpha_tool.py",
            "ALPHA_ADVICE",
            "BETA_ADVICE",
        ):
            self.assertIn(marker, all_text, marker)
        self.assertTrue(any(r["kind"] == "artifact" and r.get("branch_id") == "b2-alpha" for r in by_kind.get("artifact", [])))
        self.assertTrue(any(r["kind"] == "confirmed_fact" and r.get("branch_id") == "b2-alpha" for r in by_kind.get("confirmed_fact", [])))
        self.assertTrue(any(r["kind"] == "open_idea" and r.get("branch_id") == "b2-alpha" for r in by_kind.get("open_idea", [])))
        self.assertTrue(any(r["kind"] == "dead_end" and r.get("branch_id") == "b2-alpha" for r in by_kind.get("dead_end", [])))
        self.assertTrue(any(r["kind"] == "consult_advice" and "BETA_ADVICE" in r.get("text", "") for r in by_kind.get("consult_advice", [])))
        # Human note via ops/ctl writes human_note + knowledge.md.
        rc, payload, raw = self._run_ctl("note", "--challenge", cid, "--text", "HUMAN_NOTE_MARKER: check provided dist symbols")
        self.assertEqual(rc, 0, raw)
        self.assertTrue(payload.get("ok"))
        self.assertTrue(Path(payload["knowledge_file"]).is_file())
        recs2 = read_knowledge(load_config(self.config_path), cid)
        self.assertTrue(any(
            r["kind"] == "human_note" and "HUMAN_NOTE_MARKER" in r.get("text", "")
            for r in recs2
        ))
        self.assertIn("HUMAN_NOTE_MARKER", (cdir / "knowledge.md").read_text(encoding="utf-8"))

    def test_local_and_remote_keep_single_sequential_path_no_branches(self) -> None:
        for interaction in ("local", "remote"):
            script = self._write_consult_script(
                {
                    "provider/alpha": {"text": "ALPHA_ADVICE: local remote strategy one"},
                    "provider/beta": {"text": "BETA_ADVICE: local remote strategy two"},
                }
            )
            self._fanout_config(
                self._models(["alpha", "beta"]),
                script,
                max_rounds=1,
                max_branches=2,
                max_parallel=3,
                max_workers=3,
                max_attempts=2,
                extra_sched={"auto_retry": True, "max_attempts": 2, "retry_backoff_sec": 0},
            )
            cid, cdir, _ = self.make_challenge(name=f"seq{interaction}", interaction=interaction)
            if interaction == "remote":
                rc, payload, raw = self.run_ops(
                    "target-grant", "--challenge", cid, "--host", "10.1.2.3", "--port", "9999"
                )
                self.assertEqual(rc, 0, raw)
            self.write_fake_control(
                cdir,
                record_prompt=True,
                attempts=[
                    {"final": {"status": "stuck", "summary": "first seq fail", "next_steps": "consult"}},
                    {"final": {"status": "solved", "flag": f"flag{{{interaction}_seq_ok}}", "summary": "solved seq", "next_steps": ""}},
                ],
            )
            coord = Coordinator(load_config(self.config_path))
            coord.run_once()
            st = read_status_path(cdir / "status.json")
            assert st is not None
            self.assertEqual(st["status"], "solved", interaction)
            self.assertEqual(int(st["attempts"]), 2, interaction)
            self.assertEqual(st.get("branches") or [], [], interaction)
            self.assertFalse((cdir / "attempts").exists(), interaction)
            hist = st.get("consult_history") or []
            self.assertEqual(len(hist), 1, interaction)
            results = hist[0].get("models") or []
            self.assertEqual({r["name"] for r in results}, {"alpha", "beta"}, interaction)
            advice = str(st.get("consult_advice") or "")
            self.assertIn("ALPHA_ADVICE", advice)
            self.assertIn("BETA_ADVICE", advice)
            prompt_seen = (cdir / "prompt_seen.txt").read_text(encoding="utf-8")
            self.assertIn("ALPHA_ADVICE", prompt_seen)
            self.assertIn("BETA_ADVICE", prompt_seen)
            if interaction == "remote":
                self.assertEqual((st.get("target") or {}).get("host"), "10.1.2.3")

    def test_all_branch_failure_cycles_to_next_consult_round_and_respects_fanout_caps(self) -> None:
        script = self._write_consult_script(
            {
                "provider/alpha": {"text": "ALPHA_ADVICE: strategy alpha round"},
                "provider/beta": {"text": "BETA_ADVICE: strategy beta round"},
                "provider/gamma": {"text": "GAMMA_ADVICE: strategy gamma round"},
            }
        )
        models = self._models(["alpha", "beta", "gamma"])
        self._fanout_config(
            models,
            script,
            max_rounds=2,
            max_branches=2,
            max_fanout_total=3,
            max_parallel=3,
            max_workers=4,
            max_attempts=1,
        )
        cid, cdir, _ = self.make_challenge(name="allfail", interaction="static")
        self.write_fake_control(
            cdir,
            final={"status": "stuck", "summary": "root fail", "next_steps": "consult"},
            branch_default={
                "delay": 0.03,
                "final": {"status": "stuck", "summary": "branch failed", "next_steps": "next idea"},
            },
        )
        coord = Coordinator(load_config(self.config_path))
        coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "stuck")
        hist = st.get("consult_history") or []
        self.assertEqual(len(hist), 2)
        self.assertEqual([h["round"] for h in hist], [1, 2])
        branches = st.get("branches") or []
        self.assertEqual(len(branches), 3)  # max_fanout_branches=2 in round1 + 1 remaining cap in round2
        self.assertLessEqual(len(branches), int(st.get("fanout_attempts_total") or 0))
        self.assertLessEqual(int(st.get("fanout_attempts_total") or 0), 3)
        self.assertTrue(all(b["status"] == "failed" for b in branches))
        self.assertTrue(st.get("auto_retry_exhausted"))
        self.assertEqual(len(st.get("attempt_history") or []), 4)  # main + 3 branch attempts
        # No further consult round or queued branch remains.
        self.assertEqual(coord.schedule(), 0)
        self.assertEqual(coord.children, {})
        # Duplicate/failed model scenarios never create extra branches from capped advice.
        recs = read_knowledge(load_config(self.config_path), cid)
        self.assertEqual(len([r for r in recs if r["kind"] == "consult_advice"]), 6)  # 3 unique per round


class ControlPlaneAndDisplayTests(ParallelBase):
    def _make_fanout_challenge(self, name: str, models: list[str] | None = None, **kwargs: Any):
        script = self._write_consult_script(
            {
                f"provider/{n}": {"text": f"{n.upper()}_ADVICE: strategy for {name} branch {n}"}
                for n in (models or ["alpha", "beta"])
            }
        )
        self._fanout_config(
            self._models(models or ["alpha", "beta"]),
            script,
            max_rounds=1,
            max_branches=len(models or ["alpha", "beta"]),
            max_parallel=2,
            max_workers=3,
            max_attempts=1,
            **kwargs,
        )
        cid, cdir, _ = self.make_challenge(name=name, interaction="static")
        update_status(
            load_config(self.config_path),
            cid,
            lambda s: (
                s.__setitem__("status", "stuck"),
                s.__setitem__("attempts", 1),
                s.__setitem__("notification", {"status": "stuck", "summary": "seeded fail", "next_steps": "consult"}),
            ),
        )
        return cid, cdir, Coordinator(load_config(self.config_path))

    def _run_ctl(self, *args: str) -> tuple[int, dict[str, Any], str]:
        proc = subprocess.run(
            [sys.executable, str(HARNESS_DIR / "ctl.py"), "--config", str(self.config_path), *args],
            cwd=str(HARNESS_DIR),
            capture_output=True,
            text=True,
            timeout=30,
        )
        raw = (proc.stdout or "").strip()
        try:
            payload = json.loads(raw) if raw else {}
        except Exception:
            payload = {"_raw": raw}
        return proc.returncode, payload, proc.stderr

    def test_ctl_consult_skip_auto_manual_fanout_and_audit(self) -> None:
        script = self._write_consult_script(
            {
                "provider/alpha": {"text": "ALPHA_ADVICE: override test one"},
                "provider/beta": {"text": "BETA_ADVICE: override test two"},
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
        )
        cid, cdir, _ = self.make_challenge(name="override", interaction="static")
        self.write_fake_control(
            cdir,
            final={"status": "stuck", "summary": "override fail", "next_steps": "consult"},
            branch_default={"delay": 0.02, "final": {"status": "stuck", "summary": "branch fail", "next_steps": "x"}},
        )
        rc, payload, raw = self._run_ctl("consult", "skip", "--challenge", cid)
        self.assertEqual(rc, 0, raw)
        self.assertTrue(payload.get("ok"))
        self.assertTrue(payload.get("consult_disabled"))
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st.get("consult_override"), "skip")
        self.assertTrue(st.get("consult_disabled"))
        coord = Coordinator(load_config(self.config_path))
        coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "stuck")
        self.assertEqual(st.get("consult_history") or [], [])
        self.assertEqual(st.get("branches") or [], [])
        rc, payload, raw = self._run_ctl("consult", "auto", "--challenge", cid)
        self.assertEqual(rc, 0, raw)
        self.assertTrue(payload.get("ok"))
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertNotIn("consult_override", st)
        self.assertFalse(st.get("consult_disabled", False))
        rc, payload, raw = self._run_ctl("consult", "fanout", "--challenge", cid)
        self.assertEqual(rc, 0, raw)
        self.assertTrue(payload.get("ok"))
        self.assertEqual(payload.get("action"), "consult-fanout")
        self.assertEqual(len(payload.get("branches_created") or []), 2)
        self.assertTrue(payload.get("advice_available"))
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(len(st.get("branches") or []), 2)
        self.assertEqual(st["status"], "queued")
        audit = read_jsonl(self.state / "control" / "actions.jsonl")
        commands = [r.get("command") for r in audit]
        self.assertIn("consult-skip", commands)
        self.assertIn("consult-auto", commands)
        self.assertIn("consult-fanout", commands)
        fan = next(r for r in audit if r.get("command") == "consult-fanout")
        self.assertTrue(fan.get("result", {}).get("ok"))
        events = [e.get("event") for e in self.read_events()]
        for ev in (
            "consult_skipped_by_ops",
            "consult_auto_restored_by_ops",
            "consult_fanout_manual",
            "branch_created",
        ):
            self.assertIn(ev, events)

    def test_branch_pause_resume_stop_requeue_abandon_ops_ctl(self) -> None:
        cid, cdir, coord = self._make_fanout_challenge("opslife")
        self.write_fake_control(
            cdir,
            branch_default={"delay": 0.03, "final": {"status": "stuck", "summary": "branch fail", "next_steps": "x"}},
            branches={
                "b2-alpha": {"delay": 0.03, "final": {"status": "solved", "flag": "flag{pause_resume_alpha}", "summary": "alpha solved", "next_steps": ""}},
                "b3-beta": {"delay": 0.03, "final": {"status": "stuck", "summary": "beta fail", "next_steps": "x"}},
            },
        )
        manual = coord.manual_consult_fanout(cid)
        self.assertTrue(manual.get("ok"))
        rc, payload, raw = self._run_ctl("pause", "--challenge", cid, "--branch", "b2-alpha")
        self.assertEqual(rc, 0, raw)
        self.assertTrue(payload.get("paused"))
        st = read_status_path(cdir / "status.json")
        assert st is not None
        bmap = {b["branch_id"]: b for b in st["branches"]}
        self.assertTrue(bmap["b2-alpha"].get("paused"))
        self.assertFalse(bmap["b3-beta"].get("paused"))
        self.assertEqual(coord.schedule(), 1)
        self.assertEqual([c.get("branch_id") for c in coord.children.values()], ["b3-beta"])
        coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        bmap = {b["branch_id"]: b for b in st["branches"]}
        self.assertEqual(bmap["b3-beta"]["status"], "failed")
        self.assertEqual(bmap["b2-alpha"].get("attempts", 0), 0)
        self.assertTrue(bmap["b2-alpha"].get("paused"))
        rc, payload, raw = self._run_ctl("resume", "--challenge", cid, "--branch", "b2-alpha")
        self.assertEqual(rc, 0, raw)
        coord2 = Coordinator(load_config(self.config_path))
        coord2.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "solved")
        bmap = {b["branch_id"]: b for b in st["branches"]}
        self.assertEqual(bmap["b2-alpha"]["status"], "solved")
        self.assertEqual(bmap["b2-alpha"]["attempts"], 1)

        cid2, _, _ = self._make_fanout_challenge("opsstop")
        coord2 = Coordinator(load_config(self.config_path))
        self.assertTrue(coord2.manual_consult_fanout(cid2).get("ok"))
        rc, payload, raw = self._run_ctl("stop", "--challenge", cid2, "--branch", "b2-alpha", "--reason", "operator drop one")
        self.assertEqual(rc, 0, raw)
        self.assertTrue(payload.get("ok"))
        self.assertEqual(payload.get("branch"), "b2-alpha")
        st = read_status_path(challenge_dir(load_config(self.config_path), cid2) / "status.json")
        assert st is not None
        bmap = {b["branch_id"]: b for b in st["branches"]}
        self.assertEqual(bmap["b2-alpha"]["status"], "cancelled")
        self.assertEqual(bmap["b3-beta"]["status"], "queued")
        self.assertEqual(st["status"], "queued")
        rc, payload, raw = self._run_ctl("stop", "--challenge", cid2, "--reason", "operator stop all")
        self.assertEqual(rc, 0, raw)
        self.assertTrue(payload.get("ok"))
        self.assertTrue(payload.get("all_branches"))
        self.assertIn("b3-beta", payload.get("branches_stopped") or [])
        st = read_status_path(challenge_dir(load_config(self.config_path), cid2) / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "stuck")
        self.assertTrue(all(b["status"] == "cancelled" for b in st["branches"]))
        rc, payload, raw = self._run_ctl("requeue", "--challenge", cid2)
        self.assertEqual(rc, 0, raw)
        self.assertTrue(payload.get("ok"))
        self.assertTrue(payload.get("branch_state_cleaned"))
        st = read_status_path(challenge_dir(load_config(self.config_path), cid2) / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "queued")
        self.assertEqual(st.get("branches") or [], [])
        self.assertEqual(int(st.get("fanout_attempts_total") or 0), 0)
        coord3 = Coordinator(load_config(self.config_path))
        self.assertTrue(coord3.manual_consult_fanout(cid2).get("ok"))
        rc, payload, raw = self._run_ctl("abandon", "--challenge", cid2, "--reason", "operator abandon")
        self.assertEqual(rc, 0, raw)
        self.assertTrue(payload.get("ok"))
        st = read_status_path(challenge_dir(load_config(self.config_path), cid2) / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "abandoned")
        self.assertTrue(all(b["status"] == "abandoned" for b in st["branches"]))
        self.assertEqual(len(payload.get("branch_results") or []), 2)

    def test_stop_running_branch_kills_only_that_branch(self) -> None:
        cid, cdir, coord = self._make_fanout_challenge("opsrun")
        self.write_fake_control(
            cdir,
            branches={
                "b2-alpha": {"mode": "sleep", "sleep_sec": 30},
                "b3-beta": {"mode": "sleep", "sleep_sec": 30},
            },
        )
        self.assertTrue(coord.manual_consult_fanout(cid).get("ok"))
        self.assertEqual(coord.schedule(), 2)
        self.assertEqual(len(coord.children), 2)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            st = read_status_path(cdir / "status.json")
            bmap = {b["branch_id"]: b for b in (st or {}).get("branches") or []}
            if all(bmap.get(bid, {}).get("worker_pid") for bid in ("b2-alpha", "b3-beta")):
                break
            time.sleep(0.05)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        bmap = {b["branch_id"]: b for b in st["branches"]}
        alpha_pid = int(bmap["b2-alpha"]["worker_pid"])
        beta_pid = int(bmap["b3-beta"]["worker_pid"])
        rc, payload, raw = self._run_ctl("stop", "--challenge", cid, "--branch", "b2-alpha", "--reason", "kill alpha only")
        self.assertEqual(rc, 0, raw)
        self.assertTrue(payload.get("ok"))
        self.assertTrue(payload.get("branch_result", {}).get("kill", {}).get("killed"))
        # Reap the killed worker in the test's coordinator parent (in production the
        # coordinator monitor loop observes the exit and finalizes the branch).
        for key, child in list(coord.children.items()):
            if child.get("branch_id") == "b2-alpha":
                rc_a = child["proc"].wait(timeout=3)
                self.assertNotEqual(rc_a, 0)
                coord._close_child_fh(child)
                coord.children.pop(key, None)
        self.assertFalse(os.path.exists(f"/proc/{alpha_pid}"))
        self.assertTrue(os.path.exists(f"/proc/{beta_pid}"))
        st = read_status_path(cdir / "status.json")
        assert st is not None
        bmap = {b["branch_id"]: b for b in st["branches"]}
        self.assertEqual(bmap["b2-alpha"]["status"], "cancelled")
        self.assertEqual(bmap["b3-beta"]["status"], "running")
        rc, payload, raw = self._run_ctl("stop", "--challenge", cid, "--reason", "cleanup")
        self.assertEqual(rc, 0, raw)
        for child in list(coord.children.values()):
            proc = child["proc"]
            try:
                proc.wait(timeout=3)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
            coord._close_child_fh(child)
        self.assertFalse(os.path.exists(f"/proc/{beta_pid}"))

    def test_board_monitor_dashboard_show_branches_and_knowledge_and_stop_action(self) -> None:
        cid, cdir, coord = self._make_fanout_challenge("display")
        self.write_fake_control(cdir, branch_default={"delay": 0.02, "final": {"status": "stuck", "summary": "fail", "next_steps": "x"}})
        self.assertTrue(coord.manual_consult_fanout(cid).get("ok"))
        append_knowledge(load_config(self.config_path), cid, "human_note", "DISPLAY_KNOWLEDGE_MARKER", source="test")
        def mut(s: dict[str, Any]) -> None:
            for b in s.get("branches") or []:
                if b.get("branch_id") == "b2-alpha":
                    b["status"] = "running"
                    b["phase"] = "testing"
                    b["attempts"] = 1
                    b["tokens_total"] = 42
        update_status(load_config(self.config_path), cid, mut)
        cfg = load_config(self.config_path)
        board = Coordinator(cfg).board_data()
        ch = next(c for c in board["challenges"] if c["id"] == cid)
        self.assertEqual(ch["branch_count"], 2)
        self.assertEqual(ch["branches_active"], 2)
        self.assertEqual({b["branch_id"] for b in ch["branches"]}, {"b2-alpha", "b3-beta"})
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            Coordinator(cfg).print_board()
        printed = buf.getvalue()
        self.assertIn("branch b2-alpha", printed)
        self.assertIn("consultant=alpha", printed)
        self.assertIn("strategy=", printed)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        info = monitor._build_challenge_info(cfg, cdir / "status.json", st, time.time())
        self.assertEqual(len(info.get("branches") or []), 2)
        binfo = next(b for b in info["branches"] if b["branch_id"] == "b2-alpha")
        self.assertEqual(binfo["consultant"], "alpha")
        self.assertEqual(binfo["model"], "provider/alpha")
        self.assertEqual(binfo["tokens_total"], 42)
        self.assertIn("strategy", binfo)
        digest, _cur = monitor.compute_digest(cfg, {}, initial=True)
        self.assertGreaterEqual(digest["board"]["branches_total"], 2)
        self.assertGreaterEqual(digest["board"]["branches_running"], 1)
        app = dashboard.DashboardState(cfg, config_path=str(self.config_path), ops_path=str(HARNESS_DIR / "ops.py"))
        snap = app.build_snapshot()
        self.assertTrue(snap["ok"])
        sch = next(c for c in snap["challenges"] if c["id"] == cid)
        self.assertEqual(len(sch.get("branches") or []), 2)
        detail = app.get_challenge_detail(cid)
        assert detail is not None
        self.assertEqual(len(detail["branches"]), 2)
        self.assertTrue(detail["knowledge"]["exists"])
        self.assertGreaterEqual(detail["knowledge"]["count"], 1)
        self.assertIn("DISPLAY_KNOWLEDGE_MARKER", detail["knowledge"]["text"])
        code, bad = app.execute_action("stop", {"challenge": cid, "branch": "../bad"})
        self.assertEqual(code, 400)
        self.assertFalse(bad.get("ok"))
        code, ok = app.execute_action("stop", {"challenge": cid, "branch": "b2-alpha"})
        self.assertEqual(code, 200)
        self.assertTrue(ok.get("ok"))
        self.assertEqual(ok.get("action"), "stop")
        st = read_status_path(cdir / "status.json")
        assert st is not None
        bmap = {b["branch_id"]: b for b in st["branches"]}
        self.assertEqual(bmap["b2-alpha"]["status"], "cancelled")
        app_js = (HARNESS_DIR / "static" / "app.js").read_text(encoding="utf-8")
        self.assertIn("branch-item", app_js)
        self.assertIn("共享知识", app_js)
        self.assertIn("branches", app_js)
        app_css = (HARNESS_DIR / "static" / "app.css").read_text(encoding="utf-8")
        self.assertIn(".branch-item", app_css)


class RpcBranchSessionTests(ParallelBase):
    def test_branch_uses_fresh_isolated_pi_session_directory_and_id(self) -> None:
        fake = self.fake_pi
        source = test_rpc.FAKE_RPC_PI
        old = '''def load_ctrl():
    try:
        c = json.loads(CTRL.read_text(encoding="utf-8"))
        return c if isinstance(c, dict) else {}
    except Exception:
        return {}'''
        new = '''def load_ctrl():
    try:
        c = json.loads(CTRL.read_text(encoding="utf-8"))
        return c if isinstance(c, dict) else {}
    except Exception:
        if Path.cwd().parent.name == "attempts":
            try:
                root = Path.cwd().parent.parent
                rc = json.loads((root / "fake_rpc.json").read_text(encoding="utf-8"))
                bid = Path.cwd().name
                return (rc.get("branches") or {}).get(bid, rc.get("branch_default", {}))
            except Exception:
                return {}
        return {}'''
        self.assertIn(old, source)
        source = source.replace(old, new, 1)
        fake.write_text(source, encoding="utf-8")
        fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
        script = self._write_consult_script(
            {"provider/alpha": {"text": "ALPHA_ADVICE: isolated rpc branch session"}}
        )
        self.write_config(
            worker_overrides={
                "rpc_enabled": True,
                "wrapup_enabled": False,
                "wrapup_grace_sec": 0,
                "session_dir": str(self.state / "sessions"),
            },
            scheduling_overrides={
                "auto_retry": True,
                "max_attempts": 1,
                "retry_backoff_sec": 0,
                "max_workers": 2,
            },
            policy_overrides={"max_parallel_attempts": 1},
            consult_overrides={
                "provider": "mock",
                "model": "",
                "executable": str(script),
                "timeout_sec": 5,
                "models": self._models(["alpha"]),
                "fanout_enabled": True,
                "auto_on_attempt_failure": True,
                "first_consult_after_failed_attempts": 1,
                "failed_attempts_between_consults": 1,
                "max_consult_rounds": 1,
                "extra_attempts_per_consult": 1,
                "max_consultants": 1,
                "max_fanout_branches": 1,
                "branch_attempts_per_branch": 1,
                "max_fanout_total_attempts": 2,
            },
        )
        cid, cdir, _ = self.make_challenge(name="rpcsession", interaction="static")
        (cdir / "fake_rpc.json").write_text(
            json.dumps(
                {
                    "attempts": [
                        {"final": {"status": "stuck", "summary": "rpc root fail", "next_steps": "consult"}}
                    ],
                    "branches": {
                        "b2-alpha": {
                            "final": {
                                "status": "solved",
                                "flag": "flag{rpc_branch_session_ok}",
                                "summary": "rpc branch solved",
                                "next_steps": "",
                            }
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        coord = Coordinator(load_config(self.config_path))
        coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "solved")
        branches = st.get("branches") or []
        self.assertEqual(len(branches), 1)
        b = branches[0]
        self.assertEqual(b["branch_id"], "b2-alpha")
        main_slug = f"{cid.replace('/', '__')}"
        main_session_dir = self.state / "sessions" / main_slug
        branch_session_dir = self.state / "sessions" / main_slug / "b2-alpha"
        self.assertNotEqual(main_session_dir.resolve(), branch_session_dir.resolve())
        branch_log = Path(b["dir"]) / "fake_rpc_log.jsonl"
        main_log = cdir / "fake_rpc_log.jsonl"
        self.assertTrue(branch_log.is_file())
        self.assertTrue(main_log.is_file())
        branch_starts = [r for r in read_jsonl(branch_log) if r.get("event") == "start"]
        main_starts = [r for r in read_jsonl(main_log) if r.get("event") == "start"]
        self.assertEqual(len(branch_starts), 1)
        self.assertEqual(len(main_starts), 1)
        self.assertEqual(Path(branch_starts[0]["session_dir"]).resolve(), branch_session_dir.resolve())
        self.assertEqual(Path(main_starts[0]["session_dir"]).resolve(), main_session_dir.resolve())
        self.assertNotEqual(branch_starts[0]["session_id"], main_starts[0]["session_id"])
        self.assertEqual(branch_starts[0]["session_id"], worker_session_id(cid, "b2-alpha"))
        self.assertEqual(main_starts[0]["session_id"], worker_session_id(cid))
        self.assertEqual(b["session_dir"], str(branch_session_dir))
        self.assertEqual(b["session_id"], worker_session_id(cid, "b2-alpha"))
        branch_sess_file = branch_session_dir / f"{worker_session_id(cid, 'b2-alpha')}.json"
        main_sess_file = main_session_dir / f"{worker_session_id(cid)}.json"
        self.assertTrue(branch_sess_file.is_file())
        self.assertTrue(main_sess_file.is_file())
        b_sess = json.loads(branch_sess_file.read_text(encoding="utf-8"))
        m_sess = json.loads(main_sess_file.read_text(encoding="utf-8"))
        self.assertEqual(b_sess.get("invocations"), 1)
        self.assertEqual(m_sess.get("invocations"), 1)
        self.assertNotEqual(b_sess, m_sess)
        self.assertNotIn(worker_session_id(cid), [r["session_id"] for r in branch_starts])

    def test_rpc_winner_cancels_other_branch_gracefully_with_wrapup_request(self) -> None:
        fake = self.fake_pi
        source = test_rpc.FAKE_RPC_PI
        old = """def load_ctrl():
    try:
        c = json.loads(CTRL.read_text(encoding="utf-8"))
        return c if isinstance(c, dict) else {}
    except Exception:
        return {}"""
        new = """def load_ctrl():
    try:
        c = json.loads(CTRL.read_text(encoding="utf-8"))
        return c if isinstance(c, dict) else {}
    except Exception:
        if Path.cwd().parent.name == "attempts":
            try:
                root = Path.cwd().parent.parent
                rc = json.loads((root / "fake_rpc.json").read_text(encoding="utf-8"))
                bid = Path.cwd().name
                return (rc.get("branches") or {}).get(bid, rc.get("branch_default", {}))
            except Exception:
                return {}
        return {}"""
        self.assertIn(old, source)
        source = source.replace(old, new, 1)
        fake.write_text(source, encoding="utf-8")
        fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
        script = self._write_consult_script(
            {
                "provider/alpha": {"text": "ALPHA_ADVICE: rpc winner branch"},
                "provider/beta": {"text": "BETA_ADVICE: rpc graceful loser branch"},
            }
        )
        self.write_config(
            worker_overrides={
                "rpc_enabled": True,
                "wrapup_enabled": True,
                "wrapup_grace_sec": 3.0,
                "session_dir": str(self.state / "sessions"),
            },
            scheduling_overrides={
                "auto_retry": True,
                "max_attempts": 1,
                "retry_backoff_sec": 0,
                "max_workers": 3,
            },
            policy_overrides={"max_parallel_attempts": 2},
            consult_overrides={
                "provider": "mock",
                "model": "",
                "executable": str(script),
                "timeout_sec": 5,
                "models": self._models(["alpha", "beta"]),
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
            },
        )
        cid, cdir, _ = self.make_challenge(name="rpcgrace", interaction="static")
        (cdir / "fake_rpc.json").write_text(
            json.dumps(
                {
                    "attempts": [
                        {"final": {"status": "stuck", "summary": "rpc root fail", "next_steps": "consult"}}
                    ],
                    "branches": {
                        "b2-alpha": {
                            "mode": "status_race",
                            "race_flag": "flag{race_intermediate}",
                            "hold_sec": 0.35,
                            "final": {
                                "status": "solved",
                                "flag": "flag{rpc_winner_alpha}",
                                "summary": "rpc alpha winner",
                                "next_steps": "",
                            },
                        },
                        "b3-beta": {"mode": "wrapup_stuck"},
                    },
                }
            ),
            encoding="utf-8",
        )
        coord = Coordinator(load_config(self.config_path))
        coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "solved")
        bmap = {b["branch_id"]: b for b in st["branches"]}
        self.assertEqual(bmap["b2-alpha"]["status"], "solved")
        self.assertEqual(bmap["b3-beta"]["status"], "cancelled_winner")
        self.assertIn("cancelled_winner", str(bmap["b3-beta"].get("last_error") or ""))
        events = self.read_events()
        wrap_events = [
            e for e in events
            if e.get("event") in ("worker_wrapup_requested", "worker_wrapup_started", "worker_wrapup_completed")
            and e.get("branch_id") == "b3-beta"
        ]
        self.assertTrue(
            any(e.get("event") == "worker_wrapup_requested" for e in wrap_events),
            [e for e in events if "wrapup" in str(e.get("event")) or e.get("branch_id") == "b3-beta"],
        )
        # No lingering child processes after graceful cancellation.
        self.assertFalse(coord.children)


if __name__ == "__main__":
    unittest.main()
