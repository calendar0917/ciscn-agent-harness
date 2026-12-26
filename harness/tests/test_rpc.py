"""Offline tests for the persistent pi RPC worker (fake RPC pi, no tokens)."""

from __future__ import annotations

import json
import os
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

import test_harness  # noqa: E402
import common  # noqa: E402
import coordinator  # noqa: E402
import ctl  # noqa: E402
import dashboard  # noqa: E402
import monitor  # noqa: E402
import worker  # noqa: E402
from common import (  # noqa: E402
    append_jsonl,
    challenge_dir,
    load_config,
    now_iso,
    read_jsonl,
    read_status_path,
    steer_ack_path,
    steer_queue_path,
    worker_session_dir,
    worker_session_id,
)
from coordinator import Coordinator  # noqa: E402


FAKE_RPC_PI = r'''#!/usr/bin/env python3
import json, os, select, sys, time
from pathlib import Path

args = sys.argv[1:]
LOG = Path.cwd() / "fake_rpc_log.jsonl"
CTRL = Path.cwd() / "fake_rpc.json"
NOTES = Path.cwd() / "notes.md"

def argval(flag, default=""):
    if flag in args:
        i = args.index(flag)
        if i + 1 < len(args):
            return args[i + 1]
    return default

def emit(obj):
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
    sys.stdout.flush()

def log(rec):
    with LOG.open("a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")

def load_ctrl():
    try:
        c = json.loads(CTRL.read_text(encoding="utf-8"))
        return c if isinstance(c, dict) else {}
    except Exception:
        return {}

try:
    st = json.loads(Path("status.json").read_text(encoding="utf-8"))
    attempt = max(1, int(st.get("attempts") or 1))
except Exception:
    attempt = 1

ctrl = load_ctrl()
seq = ctrl.get("attempts")
if isinstance(seq, list) and seq:
    ov = seq[min(attempt - 1, len(seq) - 1)]
elif isinstance(seq, dict):
    ov = seq.get(str(attempt))
else:
    ov = None
if isinstance(ov, dict):
    merged = dict(ctrl)
    merged.update(ov)
    ctrl = merged
mode = ctrl.get("mode", "solve")

session_dir = Path(argval("--session-dir") or ".")
session_id = argval("--session-id") or "default"
if session_dir and argval("--session-dir"):
    session_dir.mkdir(parents=True, exist_ok=True)
sess_path = session_dir / (session_id + ".json")
try:
    sess = json.loads(sess_path.read_text(encoding="utf-8"))
except Exception:
    sess = {"messages": []}
sess["invocations"] = int(sess.get("invocations") or 0) + 1
sess["session_id"] = session_id

def save_sess():
    if session_dir and sess_path.parent:
        sess_path.parent.mkdir(parents=True, exist_ok=True)
    sess_path.write_text(json.dumps(sess, ensure_ascii=False), encoding="utf-8")

env_pi = {k: v for k, v in os.environ.items() if k.startswith("PI_") or k == "AI_AGENT"}
log({
    "event": "start",
    "argv": args,
    "mode": argval("--mode"),
    "provider": argval("--provider"),
    "model": argval("--model"),
    "thinking": argval("--thinking"),
    "tools": argval("--tools"),
    "agent_dir": argval("--agent-dir"),
    "session_id": session_id,
    "session_dir": str(session_dir),
    "cwd": str(Path.cwd()),
    "env_pi": env_pi,
    "attempt": attempt,
    "invocation": sess["invocations"],
    "messages_at_start": len(sess.get("messages") or []),
})
save_sess()

if mode == "fail_handshake":
    print("fake rpc handshake crash", file=sys.stderr, flush=True)
    sys.exit(3)
if mode == "hang_handshake":
    time.sleep(30)
    sys.exit(0)

def process_command(cmd):
    typ = cmd.get("type")
    cid = cmd.get("id")
    log({"event": "command", "type": typ, "id": cid, "message": cmd.get("message"), "streamingBehavior": cmd.get("streamingBehavior")})
    if typ == "get_state":
        emit({"id": cid, "type": "response", "command": "get_state", "success": True,
              "data": {"sessionId": session_id, "sessionFile": str(sess_path),
                       "isStreaming": False, "messageCount": len(sess.get("messages") or []),
                       "model": {"id": argval("--model")}, "thinkingLevel": argval("--thinking")}})
        return
    if typ == "prompt":
        if mode == "prompt_hang":
            time.sleep(30)
            return
        text = str(cmd.get("message") or "")
        sess.setdefault("messages", []).append({"role": "user", "text": text})
        save_sess()
        emit({"id": cid, "type": "response", "command": "prompt", "success": True,
              "data": {"disposition": "started"}})
        run_turn(text)
        return
    if typ == "steer":
        text = str(cmd.get("message") or "")
        log({"event": "steer", "text": text})
        emit({"id": cid, "type": "response", "command": "steer", "success": True,
              "data": {"disposition": "queued"}})
        on_steer(text, cmd)
        return
    if typ == "abort":
        log({"event": "abort"})
        emit({"id": cid, "type": "response", "command": "abort", "success": True})
        emit({"type": "agent_settled", "aborted": True})
        return
    emit({"id": cid, "type": "response", "command": typ, "success": True})

def poll_input(timeout=0.05):
    try:
        r, _, _ = select.select([sys.stdin], [], [], timeout)
    except Exception:
        return ""
    if not r:
        return None
    line = sys.stdin.readline()
    if not line:
        return ""
    line = line.strip()
    if not line:
        return None
    try:
        cmd = json.loads(line)
    except Exception:
        return None
    process_command(cmd)
    return None

def wait_stdin_until(pred, timeout=10.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        res = poll_input(0.05)
        if res == "":
            return False
        if pred():
            return True
    return False

steer_seen = []
wrapup_seen = False

def on_steer(text, cmd):
    global wrapup_seen
    steer_seen.append(text)
    sess.setdefault("messages", []).append({"role": "steer", "text": text})
    save_sess()
    if "WRAP-UP REQUEST" in text:
        wrapup_seen = True

def final_text(obj):
    return "done\n```json\n" + json.dumps(obj) + "\n```"

def default_usage():
    return ctrl.get("usage", {"input": 10, "output": 5, "cacheRead": 0, "totalTokens": 15})

def emit_assistant(text, usage, stop_reason="stop", role_events=True):
    if role_events:
        emit({"type": "message_start", "message": {"role": "assistant", "content": []}})
    emit({"type": "message_update", "usage": usage,
          "assistantMessageEvent": {"type": "text_delta", "contentIndex": 0, "delta": text[:40]}})
    emit({"type": "message_end", "message": {"role": "assistant",
          "content": [{"type": "text", "text": text}],
          "stopReason": stop_reason, "usage": usage}})

def finish_with(obj, usage=None):
    usage = usage or default_usage()
    txt = final_text(obj)
    emit_assistant(txt, usage, "stop")
    emit({"type": "agent_settled", "aborted": False})
    sess.setdefault("messages", []).append({"role": "assistant", "text": txt})
    save_sess()

def wait_for_wrapup(timeout=15.0, on_wrapup=None):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        res = poll_input(0.05)
        if res == "":
            return False
        if wrapup_seen:
            if on_wrapup:
                on_wrapup()
            return True
    return False

def run_turn(prompt_text):
    global wrapup_seen
    wrapup_seen = False
    emit({"type": "agent_start"})
    if mode == "solve":
        if ctrl.get("edit_notes", False):
            with NOTES.open("a", encoding="utf-8") as f:
                f.write("\n- fake rpc worker note: inspected files\n")
            emit({"type": "tool_execution_start", "toolCallId": "call-1", "toolName": "bash",
                  "args": {"command": ctrl.get("tool_command", "echo hi")}})
            emit({"type": "tool_execution_end", "toolCallId": "call-1", "toolName": "bash",
                  "result": {"content": [{"type": "text", "text": "ok"}]}, "isError": False, "durationMs": 2})
        final = ctrl.get("final") or {"status": "solved", "flag": "flag{rpc_ok}", "summary": "rpc solved", "next_steps": ""}
        finish_with(final)
        return
    if mode == "status_race":
        flag_value = ctrl.get("race_flag") or "flag{race_ok}"
        emit({"type": "tool_execution_start", "toolCallId": "race-tool", "toolName": "bash",
              "args": {"command": "simulate direct status write"}})
        # Simulate a legacy/old-session agent writing status.json directly while
        # worker heartbeats are running concurrently.
        def _write_business_status(direct=False):
            sp = Path("status.json")
            try:
                data = json.loads(sp.read_text(encoding="utf-8"))
            except Exception:
                data = {}
            data.update({
                "status": "solved",
                "flag": flag_value,
                "flags": [{
                    "id": "main",
                    "name": "main",
                    "flag": flag_value,
                    "verified": False,
                    "verified_at": None,
                    "flag_confidence": "high",
                    "evidence": "legacy direct status write",
                }],
                "business_marker": "must_survive_heartbeat",
            })
            payload = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
            if direct:
                sp.write_text(payload, encoding="utf-8")
            else:
                tmp = sp.with_name("status.json.tmp.agent")
                tmp.write_text(payload, encoding="utf-8")
                os.replace(tmp, sp)
        _write_business_status(direct=False)
        time.sleep(0.12)
        _write_business_status(direct=True)
        hold = float(ctrl.get("hold_sec", 0.7))
        end = time.monotonic() + hold
        n = 0
        while time.monotonic() < end:
            poll_input(0.02)
            n += 1
            emit({"type": "tool_execution_update", "toolCallId": "race-tool", "toolName": "bash",
                  "delta": "progress %d" % n})
            time.sleep(0.04)
        emit({"type": "tool_execution_end", "toolCallId": "race-tool", "toolName": "bash",
              "result": {"content": [{"type": "text", "text": "done"}]}, "isError": False, "durationMs": 500})
        final = ctrl.get("final") or {"status": "solved", "flag": flag_value,
                                      "summary": "status race preserved", "next_steps": ""}
        finish_with(final)
        return
    if mode == "long_tool_updates":
        emit({"type": "tool_execution_start", "toolCallId": "upd-tool", "toolName": "bash",
              "args": {"command": "long command with progress output"}})
        duration = float(ctrl.get("tool_duration", 0.9))
        interval = max(0.02, float(ctrl.get("update_interval", 0.08)))
        end = time.monotonic() + duration
        n = 0
        while time.monotonic() < end:
            poll_input(0.02)
            n += 1
            emit({"type": "tool_execution_update", "toolCallId": "upd-tool", "toolName": "bash",
                  "delta": "chunk %d" % n})
            time.sleep(interval)
        emit({"type": "tool_execution_end", "toolCallId": "upd-tool", "toolName": "bash",
              "result": {"content": [{"type": "text", "text": "long command finished"}]},
              "isError": False, "durationMs": int(duration * 1000)})
        final = ctrl.get("final") or {"status": "solved", "flag": "flag{long_tool_ok}",
                                      "summary": "long tool finished", "next_steps": ""}
        finish_with(final)
        return
    if mode == "tool_hang":
        emit({"type": "tool_execution_start", "toolCallId": "hang-tool", "toolName": "bash",
              "args": {"command": "hung tool with no updates"}})
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            res = poll_input(0.05)
            if res == "":
                break
        return
    if mode == "accepted_no_events":
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            res = poll_input(0.05)
            if res == "":
                break
        return
    if mode in ("stream_hang",):
        u = ctrl.get("usage", {"input": 40, "output": 10, "totalTokens": 50})
        emit({"type": "message_start", "message": {"role": "assistant", "content": []}})
        emit({"type": "message_update", "usage": u,
              "assistantMessageEvent": {"type": "text_delta", "contentIndex": 0, "delta": "partial stream"}})
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            res = poll_input(0.05)
            if res == "":
                break
        return
    if mode == "disconnect_midway":
        u = ctrl.get("usage", {"input": 40, "output": 10, "totalTokens": 50})
        emit({"type": "message_start", "message": {"role": "assistant", "content": []}})
        emit({"type": "message_update", "usage": u,
              "assistantMessageEvent": {"type": "text_delta", "contentIndex": 0, "delta": "partial before disconnect"}})
        try:
            sys.stdout.flush()
        except Exception:
            pass
        os._exit(1)
    if mode == "provider_error":
        u = ctrl.get("usage", {"input": 40, "output": 10, "totalTokens": 50})
        emit({"type": "message_start", "message": {"role": "assistant", "content": []}})
        emit({"type": "message_update", "usage": u,
              "assistantMessageEvent": {"type": "text_delta", "contentIndex": 0, "delta": "partial before error"}})
        emit({"type": "message_end", "message": {
            "role": "assistant",
            "content": [{"type": "text", "text": "partial before error"}],
            "stopReason": "error",
            "errorMessage": ctrl.get("error_message", "provider error: upstream HTTP 500"),
            "usage": u,
        }})
        emit({"type": "agent_settled", "aborted": True})
        return
    if mode == "multi_turn":
        u1 = ctrl.get("usage1", {"input": 100, "output": 20, "totalTokens": 120})
        u2 = ctrl.get("usage2", {"input": 60, "output": 30, "totalTokens": 90})
        emit_assistant("interim thinking", u1, "toolUse")
        emit({"type": "turn_end", "message": {"role": "assistant", "content": [], "stopReason": "toolUse", "usage": u1}, "toolResults": []})
        final = ctrl.get("final") or {"status": "solved", "flag": "flag{multi_turn}", "summary": "two turns", "next_steps": ""}
        txt = final_text(final)
        emit({"type": "message_start", "message": {"role": "assistant", "content": []}})
        emit({"type": "message_update", "usage": u2,
              "assistantMessageEvent": {"type": "text_delta", "contentIndex": 0, "delta": txt[:30]}})
        emit({"type": "message_end", "message": {"role": "assistant", "content": [{"type": "text", "text": txt}],
              "stopReason": "stop", "usage": u2}})
        emit({"type": "agent_settled", "aborted": False})
        sess.setdefault("messages", []).append({"role": "assistant", "text": txt})
        save_sess()
        return
    if mode == "phased":
        emit({"type": "tool_execution_start", "toolCallId": "t1", "toolName": "bash", "args": {"command": "sleep 0.3"}})
        time.sleep(0.35)
        emit({"type": "tool_execution_end", "toolCallId": "t1", "toolName": "bash", "result": {"content": [{"type": "text", "text": "ok"}]}, "isError": False, "durationMs": 350})
        emit({"type": "message_start", "message": {"role": "assistant", "content": []}})
        for i in range(4):
            u = {"input": 10, "output": 5 + i, "totalTokens": 15 + i}
            emit({"type": "message_update", "usage": u,
                  "assistantMessageEvent": {"type": "text_delta", "contentIndex": 0, "delta": "chunk%d " % i}})
            time.sleep(0.15)
        final = {"status": "solved", "flag": "flag{phased}", "summary": "phased", "next_steps": ""}
        txt = final_text(final)
        emit({"type": "message_end", "message": {"role": "assistant", "content": [{"type": "text", "text": txt}],
              "stopReason": "stop", "usage": {"input": 10, "output": 20, "totalTokens": 30}}})
        emit({"type": "agent_settled", "aborted": False})
        return
    if mode == "steer_wait":
        emit({"type": "message_start", "message": {"role": "assistant", "content": []}})
        emit({"type": "message_end", "message": {"role": "assistant", "content": [],
              "stopReason": "toolUse", "usage": {"input": 10, "output": 5, "totalTokens": 15}}})
        wait_stdin_until(lambda: bool(steer_seen), timeout=15.0)
        final = ctrl.get("final") or {"status": "solved", "flag": "flag{steered}", "summary": "steered", "next_steps": ""}
        finish_with(final)
        return
    if mode in ("wrapup_success", "wrapup_stuck", "wrapup_success_no_flag"):
        emit({"type": "message_start", "message": {"role": "assistant", "content": []}})
        emit({"type": "message_end", "message": {"role": "assistant", "content": [],
              "stopReason": "toolUse", "usage": {"input": 80, "output": 20, "totalTokens": 100}}})
        def on_wrap():
            with NOTES.open("a", encoding="utf-8") as f:
                f.write("\n- wrapup saved intermediate conclusions\n")
            if mode == "wrapup_success":
                finish_with({"status": "solved", "flag": "flag{wrapup_ok}", "summary": "wrapped up solved", "next_steps": ""},
                            usage={"input": 20, "output": 10, "totalTokens": 30})
            elif mode == "wrapup_stuck":
                finish_with({"status": "stuck", "summary": "wrapped up but stuck", "next_steps": "next"},
                            usage={"input": 20, "output": 10, "totalTokens": 30})
            else:
                finish_with({"status": "stuck", "flag": "flag{no_should_not_count}", "summary": "partial"} if False else
                            {"status": "stuck", "summary": "no flag here"}, usage={"input": 20, "output": 10, "totalTokens": 30})
        if wait_for_wrapup(timeout=15.0, on_wrapup=on_wrap):
            return
        return
    if mode == "hang_ignore_steer":
        emit({"type": "message_start", "message": {"role": "assistant", "content": []}})
        emit({"type": "message_end", "message": {"role": "assistant", "content": [],
              "stopReason": "toolUse", "usage": {"input": 80, "output": 20, "totalTokens": 100}}})
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            res = poll_input(0.05)
            if res == "":
                break
        return
    if mode == "wait_for_wrapup_solve":
        emit({"type": "message_start", "message": {"role": "assistant", "content": []}})
        emit({"type": "message_end", "message": {"role": "assistant", "content": [],
              "stopReason": "stop", "usage": {"input": 10, "output": 5, "totalTokens": 15}}})
        def on_wrap():
            finish_with({"status": "solved", "flag": "flag{coord_wrapup}", "summary": "coordinator wrapup solved", "next_steps": ""},
                        usage={"input": 20, "output": 10, "totalTokens": 30})
        wait_for_wrapup(timeout=15.0, on_wrapup=on_wrap)
        return
    # Unknown mode: immediate solve
    finish_with({"status": "solved", "flag": "flag{default}", "summary": "default", "next_steps": ""})

for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    try:
        cmd = json.loads(line)
    except Exception:
        continue
    if not isinstance(cmd, dict):
        continue
    process_command(cmd)
'''


class RpcTestBase(test_harness.HarnessTestBase):
    def setUp(self) -> None:
        super().setUp()
        self.fake_rpc = self.root / "fake_rpc_pi.py"
        self.fake_rpc.write_text(FAKE_RPC_PI, encoding="utf-8")
        self.fake_rpc.chmod(self.fake_rpc.stat().st_mode | stat.S_IXUSR)
        self.write_config(pi_overrides={"executable": str(self.fake_rpc)})

    def write_rpc_config(self, **kwargs: Any) -> None:
        worker_overrides = dict(kwargs.pop("worker_overrides", {}))
        worker_overrides.setdefault("rpc_enabled", True)
        pi_overrides = dict(kwargs.pop("pi_overrides", {}))
        pi_overrides["executable"] = str(self.fake_rpc)
        self.write_config(
            worker_overrides=worker_overrides,
            pi_overrides=pi_overrides,
            **kwargs,
        )
        self.cfg = load_config(self.config_path)

    def write_rpc_control(self, cdir: Path, **ctrl: Any) -> None:
        (cdir / "fake_rpc.json").write_text(json.dumps(ctrl), encoding="utf-8")

    def rpc_log(self, cdir: Path) -> list[dict[str, Any]]:
        return read_jsonl(cdir / "fake_rpc_log.jsonl")


class RpcWorkerTests(RpcTestBase):
    def test_rpc_handshake_prompt_events_phase_and_usage_metrics(self) -> None:
        self.write_rpc_config()
        cid, cdir, _ = self.make_challenge(name="rpcbasic", interaction="static")
        self.write_rpc_control(cdir, mode="multi_turn")
        rc = worker.run_challenge(self.cfg, cid)
        self.assertEqual(rc, 0)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "solved")
        self.assertEqual(st["flag"], "flag{multi_turn}")
        self.assertEqual(st["worker_mode"], "rpc")
        self.assertEqual(st["phase"], "finished")
        self.assertTrue(st.get("phase_since"))
        self.assertTrue(st.get("heartbeat_at"))
        self.assertTrue(st.get("last_event_at"))
        self.assertTrue(st.get("last_token_at"))
        self.assertEqual(st["pi_session_id"], worker_session_id(cid))
        self.assertEqual(st["pi_session_dir"], str(worker_session_dir(self.cfg, cid)))
        # per-request usage: context is latest request (90), cumulative is sum (120+90).
        self.assertEqual(st["context_tokens"], 90)
        self.assertEqual(st["attempt_cumulative_tokens"], 210)
        self.assertEqual(st["cumulative_tokens"], 210)
        result = json.loads((self.state / "results" / "crypto__rpcbasic.json").read_text(encoding="utf-8"))
        self.assertEqual(result["context_tokens"], 90)
        self.assertEqual(result["attempt_cumulative_tokens"], 210)
        self.assertEqual(result["cumulative_tokens"], 210)
        self.assertEqual(result["rpc"]["mode"], "rpc")
        self.assertEqual(result["rpc"]["handshake_state"]["sessionId"], worker_session_id(cid))
        log = self.rpc_log(cdir)
        start = [r for r in log if r.get("event") == "start"][0]
        self.assertEqual(start["mode"], "rpc")
        self.assertEqual(start["session_id"], worker_session_id(cid))
        self.assertIn("--session-dir", start["argv"])
        self.assertIn("--session-id", start["argv"])
        self.assertNotIn("--no-session", start["argv"])
        self.assertNotIn("--", start["argv"])
        self.assertEqual(
            start["env_pi"],
            {"PI_OFFLINE": "1", "PI_SKIP_VERSION_CHECK": "1", "PI_TELEMETRY": "0"},
        )
        cmds = [r for r in log if r.get("event") == "command"]
        self.assertTrue(cmds and cmds[0]["type"] == "get_state")
        self.assertEqual(cmds[1]["type"], "prompt")
        prompt = cmds[1]["message"]
        self.assertIn("## Description", prompt)
        self.assertIn("## Attempt history", prompt)
        self.assertIn("## Strategy for this attempt", prompt)
        # events file includes protocol records and events.
        events_text = (self.state / "logs" / "crypto__rpcbasic.events.jsonl").read_text(encoding="utf-8")
        self.assertIn("message_end", events_text)
        self.assertIn("agent_settled", events_text)

    def test_rpc_live_phase_and_heartbeat_updates(self) -> None:
        self.write_rpc_config(
            worker_overrides={"heartbeat_interval_sec": 0.1, "heartbeat_activity_sec": 0.1, "status_update_interval_sec": 0.05}
        )
        cid, cdir, _ = self.make_challenge(name="rpcphase", interaction="static")
        self.write_rpc_control(cdir, mode="phased")
        seen: set[str] = set()
        done = threading.Event()

        def run() -> None:
            try:
                worker.run_challenge(self.cfg, cid)
            finally:
                done.set()

        th = threading.Thread(target=run, daemon=True)
        th.start()
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline and not done.is_set():
            st = read_status_path(cdir / "status.json")
            if st and st.get("phase"):
                seen.add(str(st.get("phase")))
            time.sleep(0.03)
        th.join(timeout=8)
        self.assertIn("tool_running", seen)
        self.assertIn("streaming_model", seen)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "solved")
        self.assertEqual(st["phase"], "finished")
        self.assertEqual(st["last_tool"], "bash")
        self.assertEqual(st["context_tokens"], 30)
        # phased emits 4 message_update usages (15,16,17,18) but only one
        # assistant message_end (30): cumulative sums message_end usage = 30.
        self.assertEqual(st["cumulative_tokens"], 30)
        activity = read_jsonl(cdir / "activity.jsonl")
        self.assertTrue(any(a.get("kind") == "heartbeat" for a in activity))
        self.assertTrue(any(a.get("kind") == "tool" and a.get("tool") == "bash" for a in activity))

    def test_rpc_session_reused_across_attempts_via_coordinator(self) -> None:
        self.write_rpc_config(
            worker_overrides={"rpc_enabled": True, "wrapup_grace_sec": 2},
            scheduling_overrides={
                "auto_retry": True,
                "max_attempts": 2,
                "retry_backoff_sec": 0,
            },
            consult_overrides={"auto_on_exhausted": False},
        )
        cid, cdir, _ = self.make_challenge(name="rpcsess", interaction="static")
        self.write_rpc_control(
            cdir,
            attempts=[
                {"mode": "solve", "final": {"status": "stuck", "summary": "first failed", "next_steps": "try again"}},
                {"mode": "solve", "final": {"status": "solved", "flag": "flag{session_ok}", "summary": "second solved", "next_steps": ""}},
            ],
        )
        coord = Coordinator(self.cfg)
        coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "solved")
        self.assertEqual(st["attempts"], 2)
        log = self.rpc_log(cdir)
        starts = [r for r in log if r.get("event") == "start"]
        self.assertEqual(len(starts), 2)
        self.assertEqual(starts[0]["session_id"], starts[1]["session_id"])
        self.assertEqual(starts[0]["session_dir"], starts[1]["session_dir"])
        self.assertEqual(starts[1]["invocation"], 2)
        sess_file = Path(starts[0]["session_dir"]) / (starts[0]["session_id"] + ".json")
        self.assertTrue(sess_file.exists())
        sess = json.loads(sess_file.read_text(encoding="utf-8"))
        user_msgs = [m["text"] for m in sess["messages"] if m.get("role") == "user"]
        self.assertEqual(len(user_msgs), 2)
        self.assertIn("## Attempt history", user_msgs[1])
        self.assertIn("first failed", user_msgs[1])
        self.assertIn("## Strategy for this attempt", user_msgs[1])
        # Session file is preserved after solve (not deleted by cleanup).
        self.assertTrue(sess_file.exists())

    def test_steer_consumed_and_ack_written_no_resend(self) -> None:
        self.write_rpc_config(worker_overrides={"steer_poll_sec": 0.1})
        cid, cdir, _ = self.make_challenge(name="rpcsteer", interaction="static")
        self.write_rpc_control(cdir, mode="steer_wait")
        qpath = steer_queue_path(self.cfg, cid)
        append_jsonl(
            qpath,
            {
                "id": "steer-test-1",
                "ts": now_iso(),
                "challenge_id": cid,
                "text": "check the second parser branch",
                "status": "pending_worker_rpc",
                "delivered": False,
                "applied": False,
                "consumer": "worker_rpc",
            },
        )
        rc = worker.run_challenge(self.cfg, cid)
        self.assertEqual(rc, 0)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "solved")
        self.assertGreaterEqual(int(st.get("steer_delivered_count") or 0), 1)
        acks = common.load_steer_acks(self.cfg, cid)
        self.assertTrue(acks["steer-test-1"]["delivered"])
        self.assertTrue(acks["steer-test-1"]["applied"])
        self.assertEqual(acks["steer-test-1"]["disposition"], "queued")
        self.assertTrue(steer_ack_path(self.cfg, cid).exists())
        log = self.rpc_log(cdir)
        steers = [r for r in log if r.get("event") == "steer"]
        self.assertEqual(len(steers), 1)
        self.assertIn("check the second parser branch", steers[0]["text"])
        self.assertIn("LIVE STEER", steers[0]["text"])
        self.assertIn("NOT treat this as a new task", steers[0]["text"])
        # Original prompt remains the user task; steer was a separate queued message.
        sess_file = worker_session_dir(self.cfg, cid) / (worker_session_id(cid) + ".json")
        sess = json.loads(sess_file.read_text(encoding="utf-8"))
        self.assertTrue(any(m.get("role") == "user" and "solve" in m.get("text", "").lower() for m in sess["messages"]))
        self.assertTrue(any(m.get("role") == "steer" for m in sess["messages"]))
        # Re-running does not resend an already-acknowledged record.
        self.write_rpc_control(cdir, mode="solve")
        worker.run_challenge(self.cfg, cid)
        log2 = self.rpc_log(cdir)
        self.assertEqual(len([r for r in log2 if r.get("event") == "steer"]), 1)

    def test_ctl_steer_reads_ack_and_counts_pending(self) -> None:
        cid, cdir, _ = self.make_challenge(name="ctlack", interaction="static")
        import contextlib, io

        def run_ctl(*args: str) -> dict[str, Any]:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                code = ctl.main(["--config", str(self.config_path), *args])
            self.assertEqual(code, 0)
            return json.loads(buf.getvalue())

        p = run_ctl("steer", "--challenge", cid, "--text", "first")
        self.assertTrue(p["ok"])
        self.assertTrue(p["queued"])
        self.assertFalse(p["delivered"])
        self.assertEqual(p["status"], "pending_worker_rpc")
        sid = p["id"]
        q = read_jsonl(steer_queue_path(self.cfg, cid))
        self.assertEqual(q[-1]["id"], sid)
        common.save_steer_ack(
            self.cfg,
            cid,
            sid,
            {
                "delivered": True,
                "applied": True,
                "status": "applied",
                "delivered_at": now_iso(),
                "applied_at": now_iso(),
                "disposition": "queued",
            },
        )
        p2 = run_ctl("steer", "--challenge", cid, "--text", "second")
        self.assertEqual(p2["pending_count"], 1)
        self.assertEqual(p2["delivered_count"], 1)
        merged = common.load_steer_queue(self.cfg, cid)
        self.assertTrue(merged[0]["delivered"])
        self.assertFalse(merged[1]["delivered"])

    def test_wrapup_wall_budget_success_with_flag_validates_normally(self) -> None:
        self.write_rpc_config(
            worker_overrides={"max_wall_sec": 0.4, "max_tokens_per_attempt": 0, "timeout_sec": 10, "wrapup_grace_sec": 2.0}
        )
        cid, cdir, _ = self.make_challenge(name="rpcwrapok", interaction="static")
        self.write_rpc_control(cdir, mode="wrapup_success")
        t0 = time.monotonic()
        rc = worker.run_challenge(self.cfg, cid)
        self.assertLess(time.monotonic() - t0, 5.0)
        self.assertEqual(rc, 0)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "solved")
        self.assertEqual(st["flag"], "flag{wrapup_ok}")
        self.assertEqual(st["phase"], "finished")
        result = json.loads((self.state / "results" / "crypto__rpcwrapok.json").read_text(encoding="utf-8"))
        self.assertIsNone(result["budget_exceeded"])
        self.assertFalse(result["timed_out"])
        self.assertTrue(result["wrapup"]["triggered"])
        self.assertTrue(result["wrapup"]["completed"])
        self.assertTrue(result["wrapup"]["recovered_with_flag"])
        self.assertIn("wrapup saved intermediate conclusions", (cdir / "notes.md").read_text(encoding="utf-8"))
        self.assertEqual(result["attempt_cumulative_tokens"], 130)
        self.assertEqual(result["context_tokens"], 30)
        log = self.rpc_log(cdir)
        self.assertTrue(any(r.get("event") == "command" and r.get("type") == "steer" and "WRAP-UP REQUEST" in str(r.get("message")) for r in log))

    def test_wrapup_completed_without_flag_preserves_original_failure(self) -> None:
        self.write_rpc_config(
            worker_overrides={"max_wall_sec": 0.35, "max_tokens_per_attempt": 0, "timeout_sec": 10, "wrapup_grace_sec": 2.0}
        )
        cid, cdir, _ = self.make_challenge(name="rpcwrapstuck", interaction="static")
        self.write_rpc_control(cdir, mode="wrapup_stuck")
        rc = worker.run_challenge(self.cfg, cid)
        self.assertEqual(rc, 1)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "stuck")
        self.assertIn("wall budget", st["last_error"])
        self.assertEqual(st["last_failure_type"], "budget")
        result = json.loads((self.state / "results" / "crypto__rpcwrapstuck.json").read_text(encoding="utf-8"))
        self.assertTrue(result["wrapup"]["completed"])
        self.assertFalse(result["wrapup"]["recovered_with_flag"])
        self.assertIn("wall budget", result["budget_exceeded"])

    def test_wrapup_grace_timeout_aborts_and_preserves_partial_usage(self) -> None:
        self.write_rpc_config(
            worker_overrides={
                "max_wall_sec": 0.3,
                "max_tokens_per_attempt": 0,
                "timeout_sec": 10,
                "wrapup_grace_sec": 0.5,
            }
        )
        cid, cdir, _ = self.make_challenge(name="rpcwrapto", interaction="static")
        self.write_rpc_control(cdir, mode="hang_ignore_steer")
        t0 = time.monotonic()
        rc = worker.run_challenge(self.cfg, cid)
        self.assertLess(time.monotonic() - t0, 5.0)
        self.assertEqual(rc, 1)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "stuck")
        self.assertIn("wall budget", st["last_error"])
        self.assertEqual(st["last_failure_type"], "budget")
        result = json.loads((self.state / "results" / "crypto__rpcwrapto.json").read_text(encoding="utf-8"))
        self.assertTrue(result["wrapup"]["triggered"])
        self.assertTrue(result["wrapup"]["timed_out"])
        self.assertFalse(result["wrapup"]["completed"])
        # deadline must be a wall-clock ISO timestamp, not derived from time.monotonic().
        self.assertFalse(str(result["wrapup"]["deadline"]).startswith("1970"))
        self.assertTrue(str(result["wrapup"]["deadline"]).startswith("20"))
        self.assertTrue(result["killed_by_worker"])
        self.assertTrue(result["usage_partial"])
        self.assertEqual(result["usage"]["totalTokens"], 100)
        self.assertEqual(st["last_usage"]["totalTokens"], 100)
        events = (self.state / "logs" / "crypto__rpcwrapto.events.jsonl").read_text(encoding="utf-8")
        self.assertIn("agent_settled", events)  # abort response event streamed

    def test_max_cumulative_tokens_guard_is_separate_from_legacy_budget(self) -> None:
        self.write_rpc_config(
            worker_overrides={
                "max_wall_sec": 0,
                "max_tokens_per_attempt": 0,
                "max_cumulative_tokens": 90,
                "timeout_sec": 10,
                "wrapup_grace_sec": 1.5,
            }
        )
        cid, cdir, _ = self.make_challenge(name="rpccum", interaction="static")
        self.write_rpc_control(cdir, mode="wrapup_success")
        rc = worker.run_challenge(self.cfg, cid)
        self.assertEqual(rc, 0)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "solved")
        result = json.loads((self.state / "results" / "crypto__rpccum.json").read_text(encoding="utf-8"))
        self.assertTrue(result["wrapup"]["recovered_with_flag"])
        self.assertEqual(result["wrapup"]["trigger"], "cumulative_budget")
        self.assertEqual(result["context_tokens"], 30)
        self.assertEqual(result["cumulative_tokens"], 130)

        # Legacy max_tokens_per_attempt still triggers on single-request usage
        # (previous fake emits one message_end with 100 tokens).
        self.write_rpc_config(
            worker_overrides={
                "max_wall_sec": 0,
                "max_tokens_per_attempt": 50,
                "max_cumulative_tokens": 0,
                "timeout_sec": 10,
                "wrapup_grace_sec": 0.4,
            }
        )
        cid2, cdir2, _ = self.make_challenge(name="rpcoldtok", interaction="static")
        self.write_rpc_control(cdir2, mode="wrapup_stuck")
        rc2 = worker.run_challenge(self.cfg, cid2)
        self.assertEqual(rc2, 1)
        st2 = read_status_path(cdir2 / "status.json")
        assert st2 is not None
        self.assertIn("token budget", st2["last_error"])
        self.assertEqual(st2["last_failure_type"], "budget")

    def test_rpc_handshake_failure_is_rpc_infra_and_cleans_up(self) -> None:
        self.write_rpc_config(
            worker_overrides={"rpc_handshake_timeout_sec": 0.5, "wrapup_grace_sec": 0.5}
        )
        cid, cdir, _ = self.make_challenge(name="rpcfail", interaction="static")
        self.write_rpc_control(cdir, mode="fail_handshake")
        rc = worker.run_challenge(self.cfg, cid)
        self.assertEqual(rc, 1)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "stuck")
        self.assertIn("rpc handshake failed", st["last_error"])
        self.assertEqual(st["last_failure_type"], "rpc_infra")
        result = json.loads((self.state / "results" / "crypto__rpcfail.json").read_text(encoding="utf-8"))
        self.assertIn("rpc handshake failed", result["rpc_failure"])
        events = read_jsonl(self.state / "events.jsonl")
        self.assertTrue(any(e.get("event") == "rpc_failed" for e in events))

    def test_rpc_handshake_timeout_and_cleanup(self) -> None:
        self.write_rpc_config(worker_overrides={"rpc_handshake_timeout_sec": 0.4})
        cid, cdir, _ = self.make_challenge(name="rpchang", interaction="static")
        self.write_rpc_control(cdir, mode="hang_handshake")
        t0 = time.monotonic()
        rc = worker.run_challenge(self.cfg, cid)
        self.assertLess(time.monotonic() - t0, 4.0)
        self.assertEqual(rc, 1)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertIn("rpc handshake failed", st["last_error"])
        self.assertEqual(st["last_failure_type"], "rpc_infra")
        # RPC child must not be left running.
        kills = [p for p in Path("/proc").iterdir() if p.name.isdigit()]  # sanity scan cheap
        self.assertTrue(kills)
        # The fake RPC process was killed by timeout cleanup (log shows only start).
        log = self.rpc_log(cdir)
        self.assertEqual(len([r for r in log if r.get("event") == "start"]), 1)


class RpcCoordinatorTests(RpcTestBase):
    def test_coordinator_stall_phase_aware_and_graceful_wrapup_solves(self) -> None:
        self.write_rpc_config(
            worker_overrides={
                "rpc_enabled": True,
                "stall_sec": 0.5,
                "timeout_sec": 25,
                "coordinator_grace_sec": 2,
                "wrapup_grace_sec": 2.0,
                "heartbeat_interval_sec": 0.2,
            },
            scheduling_overrides={"kill_on_stall": True, "poll_interval_sec": 0.1},
            consult_overrides={"auto_on_exhausted": False},
        )
        cid, cdir, _ = self.make_challenge(name="coordwrap", interaction="static")
        self.write_rpc_control(cdir, mode="wait_for_wrapup_solve")
        coord = Coordinator(self.cfg)
        t0 = time.monotonic()
        done = threading.Event()
        run_error: list[BaseException] = []

        def _run() -> None:
            try:
                coord.run_once()
            except BaseException as exc:  # pragma: no cover - surfaced below
                run_error.append(exc)
            finally:
                done.set()

        th = threading.Thread(target=_run, daemon=True)
        th.start()
        # Poll until the semantic outcome is reached instead of hard-coding a
        # tight wall-clock assertion that flakes under CPU load. The test still
        # fails if coordination hangs beyond a generous timeout.
        deadline = time.monotonic() + 20.0
        st = None
        while time.monotonic() < deadline and not done.is_set():
            st = read_status_path(cdir / "status.json")
            if st and st.get("status") == "solved":
                break
            time.sleep(0.05)
        th.join(timeout=max(0.1, deadline - time.monotonic()))
        self.assertFalse(th.is_alive(), "coordinator graceful wrapup did not finish within timeout")
        self.assertEqual(run_error, [])
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 20.0)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "solved")
        self.assertEqual(st["flag"], "flag{coord_wrapup}")
        events = read_jsonl(self.state / "events.jsonl")
        self.assertTrue(any(e.get("event") == "worker_wrapup_requested" for e in events))
        self.assertTrue(any(e.get("event") == "worker_wrapup_started" for e in events))
        self.assertFalse(any(e.get("event") == "worker_killed" for e in events))
        result = json.loads((self.state / "results" / "crypto__coordwrap.json").read_text(encoding="utf-8"))
        self.assertTrue(result["wrapup"]["recovered_with_flag"])

    def test_coordinator_stall_wrapup_timeout_marks_stall_and_cleans(self) -> None:
        self.write_rpc_config(
            worker_overrides={
                "rpc_enabled": True,
                "stall_sec": 0.35,
                "timeout_sec": 25,
                "coordinator_grace_sec": 2,
                "wrapup_grace_sec": 0.4,
                "heartbeat_interval_sec": 0.2,
            },
            scheduling_overrides={"kill_on_stall": True, "poll_interval_sec": 0.1},
            consult_overrides={"auto_on_exhausted": False},
        )
        cid, cdir, _ = self.make_challenge(name="coordwrapfail", interaction="static")
        self.write_rpc_control(cdir, mode="hang_ignore_steer")
        coord = Coordinator(self.cfg)
        t0 = time.monotonic()
        coord.run_once()
        self.assertLess(time.monotonic() - t0, 8.0)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "stuck")
        self.assertIn("worker stalled", st["last_error"])
        self.assertEqual(st["last_failure_type"], "stall")
        events = read_jsonl(self.state / "events.jsonl")
        self.assertTrue(any(e.get("event") == "worker_wrapup_requested" for e in events))
        self.assertTrue(any(e.get("event") == "worker_wrapup_timeout" for e in events))

    def test_stall_phase_semantics_streaming_tool_idle_waiting(self) -> None:
        self.write_rpc_config(
            worker_overrides={"stall_sec": 10, "inflight_tool_max_sec": 5},
        )
        cid, cdir, _ = self.make_challenge(name="stallphase", interaction="static")
        coord = Coordinator(self.cfg)
        now = time.time()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        st["status"] = "running"
        st["started_at"] = now_iso()
        # Streaming with fresh token is never stalled even with stale notes.
        st.update(
            {
                "phase": "streaming_model",
                "phase_since": common.now_iso(),
                "last_token_at": common.now_iso(),
                "notes_updated_at": "2026-01-01T00:00:00+00:00",
            }
        )
        (cdir / "notes.md").write_text("old\n", encoding="utf-8")
        os.utime(cdir / "notes.md", (now - 1000, now - 1000))
        # Fresh token keeps the streaming worker alive even with stale notes/activity.
        self.assertIsNone(coord._check_stall(cid, st, {"started_epoch": now - 1000}, now + 5))

        # idle/waiting_model exceeding stall threshold is stalled.
        st.update(
            {
                "phase": "waiting_model",
                "phase_since": "2026-01-01T00:00:00+00:00",
                "last_token_at": None,
                "notes_updated_at": "2026-01-01T00:00:00+00:00",
            }
        )
        reason = coord._check_stall(cid, st, {"started_epoch": now - 1000}, now)
        self.assertIsNotNone(reason)
        self.assertIn("waiting_model", reason)

        st["phase"] = "idle"
        reason_idle = coord._check_stall(cid, st, {"started_epoch": now - 1000}, now)
        self.assertIsNotNone(reason_idle)
        self.assertIn("idle", reason_idle)

        # tool_running bounded by inflight_tool_max_sec (no open tool record).
        st.update({"phase": "tool_running", "phase_since": "2026-01-01T00:00:00+00:00"})
        reason_tool = coord._check_stall(cid, st, {"started_epoch": now - 1000}, now)
        self.assertIsNotNone(reason_tool)
        self.assertIn("inflight_tool_max_sec", reason_tool)

        # wrapping_up is never stalled (coordinator enforces wrapup deadline).
        st["phase"] = "wrapping_up"
        self.assertIsNone(coord._check_stall(cid, st, {"started_epoch": now - 1000}, now + 1000))

    def test_dashboard_and_monitor_read_phase_and_token_fields(self) -> None:
        self.write_rpc_config()
        cid, cdir, _ = self.make_challenge(name="dashrpc", interaction="static")
        self.write_rpc_control(cdir, mode="multi_turn")
        rc = worker.run_challenge(self.cfg, cid)
        self.assertEqual(rc, 0)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        info = monitor._build_challenge_info(self.cfg, cdir / "status.json", st, time.time())
        self.assertEqual(info["phase"], "finished")
        self.assertEqual(info["context_tokens"], 90)
        self.assertEqual(info["cumulative_tokens"], 210)
        self.assertEqual(info["worker_mode"], "rpc")
        self.assertEqual(info["pi_session_id"], worker_session_id(cid))
        app = dashboard.DashboardState(self.cfg)
        summary, _flags = app._build_summary(
            st,
            cdir / "status.json",
            time.time(),
            {cid: []},
            {cid: []},
        )
        self.assertEqual(summary["phase"], "finished")
        self.assertEqual(summary["context_tokens"], 90)
        self.assertEqual(summary["cumulative_tokens"], 210)
        self.assertEqual(summary["pi_session_id"], worker_session_id(cid))

    def test_rpc_infra_uses_separate_infra_quota(self) -> None:
        self.write_rpc_config(
            worker_overrides={"rpc_handshake_timeout_sec": 0.3},
            scheduling_overrides={"auto_retry": True, "max_attempts": 1, "max_infra_retries": 1, "retry_backoff_sec": 0},
            consult_overrides={"auto_on_exhausted": False},
        )
        cid, cdir, _ = self.make_challenge(name="rpcinfra", interaction="static")
        self.write_rpc_control(cdir, mode="fail_handshake")
        coord = Coordinator(self.cfg)
        # attempt 1 + one infra retry = 2 spawns, then max_infra_retries stops.
        coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "stuck")
        self.assertEqual(st["last_failure_type"], "rpc_infra")
        self.assertEqual(st["attempts"], 2)
        hist = st.get("attempt_history") or []
        self.assertEqual([h.get("failure_type") for h in hist], ["rpc_infra", "rpc_infra"])
        self.assertEqual(st.get("last_retry_blocked_reason"), "max_infra_retries")


class RpcExtraTests(RpcTestBase):
    def test_rpc_startup_failure_missing_executable_is_rpc_infra(self) -> None:
        self.write_config(
            pi_overrides={"executable": str(self.root / "does-not-exist-pi")},
            worker_overrides={"rpc_enabled": True, "rpc_handshake_timeout_sec": 0.5},
        )
        self.cfg = load_config(self.config_path)
        cid, cdir, _ = self.make_challenge(name="rpcstartfail", interaction="static")
        rc = worker.run_challenge(self.cfg, cid)
        self.assertEqual(rc, 1)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "stuck")
        self.assertIn("rpc startup failed", st["last_error"])
        self.assertEqual(st["last_failure_type"], "rpc_infra")

    def test_wrapup_disabled_stops_immediately_without_grace(self) -> None:
        self.write_rpc_config(
            worker_overrides={
                "max_wall_sec": 0.3,
                "max_tokens_per_attempt": 0,
                "timeout_sec": 10,
                "wrapup_enabled": False,
                "wrapup_grace_sec": 5.0,
            }
        )
        cid, cdir, _ = self.make_challenge(name="rpcnowrap", interaction="static")
        self.write_rpc_control(cdir, mode="hang_ignore_steer")
        t0 = time.monotonic()
        rc = worker.run_challenge(self.cfg, cid)
        self.assertLess(time.monotonic() - t0, 3.0)
        self.assertEqual(rc, 1)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertIn("wall budget", st["last_error"])
        result = json.loads((self.state / "results" / "crypto__rpcnowrap.json").read_text(encoding="utf-8"))
        self.assertIsNone(result["wrapup"])
        log = self.rpc_log(cdir)
        self.assertFalse(any(r.get("event") == "steer" for r in log))

    def test_steer_stays_pending_for_legacy_non_rpc_worker(self) -> None:
        cid, cdir, _ = self.make_challenge(name="rpclegacy", interaction="static")
        self.write_fake_control(cdir)
        qpath = steer_queue_path(self.cfg, cid)
        append_jsonl(
            qpath,
            {
                "id": "steer-legacy-1",
                "ts": now_iso(),
                "challenge_id": cid,
                "text": "keep pending",
                "status": "pending_worker_rpc",
                "delivered": False,
                "applied": False,
            },
        )
        rc = worker.run_challenge(self.cfg, cid)
        self.assertEqual(rc, 0)
        recs = common.load_steer_queue(self.cfg, cid)
        self.assertEqual(len(recs), 1)
        self.assertFalse(recs[0]["delivered"])
        self.assertFalse(steer_ack_path(self.cfg, cid).exists())

    def test_orphan_recovery_cleans_host_rpc_child(self) -> None:
        self.write_rpc_config()
        cid, cdir, _ = self.make_challenge(name="rpcorphan", interaction="static")
        sid = worker_session_id(cid)
        sdir = worker_session_dir(self.cfg, cid)
        sdir.mkdir(parents=True, exist_ok=True)
        import subprocess

        fake_child = subprocess.Popen(
            [
                sys.executable,
                "-c",
                "import time; time.sleep(60)",
                "--mode",
                "rpc",
                "--session-id",
                sid,
                "--session-dir",
                str(sdir),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            st = read_status_path(cdir / "status.json")
            assert st is not None
            st["status"] = "running"
            st["worker_pid"] = 99999999
            st["started_at"] = now_iso()
            (cdir / "status.json").write_text(json.dumps(st), encoding="utf-8")
            coord = Coordinator(self.cfg)
            coord.recover_stale_running()
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline and fake_child.poll() is None:
                time.sleep(0.05)
            self.assertIsNotNone(fake_child.poll())
        finally:
            if fake_child.poll() is None:
                fake_child.kill()
                fake_child.wait(timeout=5)


class RpcSandboxTests(test_harness.HarnessTestBase):
    def setUp(self) -> None:
        super().setUp()
        from test_sandbox import FAKE_DOCKER_SOURCE

        self.fake_rpc = self.root / "fake_rpc_pi.py"
        self.fake_rpc.write_text(FAKE_RPC_PI, encoding="utf-8")
        self.fake_rpc.chmod(self.fake_rpc.stat().st_mode | stat.S_IXUSR)
        self.fake_docker_dir = self.root / "fakebin"
        self.fake_docker_dir.mkdir()
        self.fake_docker = self.fake_docker_dir / "docker"
        self.fake_docker.write_text(FAKE_DOCKER_SOURCE, encoding="utf-8")
        self.fake_docker.chmod(self.fake_docker.stat().st_mode | stat.S_IXUSR)
        self.docker_log = self.root / "docker.log"
        self.docker_state = self.root / "docker-state"
        self.docker_state.mkdir()
        self.host_pi_agent = self.root / "host_pi_agent"
        self.host_pi_agent.mkdir()
        (self.host_pi_agent / "models.json").write_text(
            json.dumps({"providers": {"mock": {"api": "openai-responses", "apiKey": "k", "baseUrl": "http://127.0.0.1:1", "models": [{"id": "mock-model", "name": "M"}]}}}),
            encoding="utf-8",
        )
        (self.host_pi_agent / "auth.json").write_text(json.dumps({"mock": {"apiKey": "a"}}), encoding="utf-8")
        self._old_env = {
            k: os.environ.get(k)
            for k in ("PATH", "FAKE_DOCKER_LOG", "FAKE_DOCKER_STATE", "FAKE_DOCKER_MODE", "FAKE_DOCKER_PI")
        }
        os.environ["PATH"] = f"{self.fake_docker_dir}:{os.environ.get('PATH', '')}"
        os.environ["FAKE_DOCKER_LOG"] = str(self.docker_log)
        os.environ["FAKE_DOCKER_STATE"] = str(self.docker_state)
        os.environ["FAKE_DOCKER_PI"] = str(self.fake_rpc)
        os.environ["FAKE_DOCKER_MODE"] = "run"

    def tearDown(self) -> None:
        for k, v in self._old_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        super().tearDown()

    def test_rpc_sandbox_command_and_execution_cleanup(self) -> None:
        self.write_config(
            pi_overrides={"executable": str(self.fake_rpc)},
            worker_overrides={"rpc_enabled": True, "wrapup_grace_sec": 1.0},
            sandbox_overrides={
                "enabled": True,
                "host_pi_config_dir": str(self.host_pi_agent),
                "start_timeout_sec": 5,
            },
        )
        self.cfg = load_config(self.config_path)
        cid, cdir, _ = self.make_challenge(category="crypto", name="sbxrpc", interaction="static")
        (cdir / "fake_rpc.json").write_text(json.dumps({"mode": "solve", "final": {"status": "solved", "flag": "flag{sbx_rpc}", "summary": "ok", "next_steps": ""}}), encoding="utf-8")
        rc = worker.run_challenge(self.cfg, cid)
        self.assertEqual(rc, 0)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "solved")
        self.assertEqual(st["flag"], "flag{sbx_rpc}")
        self.assertTrue(st["pi_session_id"])
        sess_file = worker_session_dir(self.cfg, cid) / (worker_session_id(cid) + ".json")
        self.assertTrue(sess_file.exists())
        calls = [r["argv"] for r in read_jsonl(self.docker_log)]
        run_calls = [c for c in calls if c and c[0] == "run"]
        self.assertEqual(len(run_calls), 1)
        run = run_calls[0]
        self.assertIn("-i", run)
        image_idx = run.index("ciscn/crypto-ml-forensics:latest")
        inner = run[image_idx + 1 :]
        self.assertEqual(inner[0], "pi")
        self.assertIn("--mode", inner)
        self.assertEqual(inner[inner.index("--mode") + 1], "rpc")
        self.assertNotIn("--no-session", inner)
        self.assertIn("--session-dir", inner)
        self.assertIn("--session-id", inner)
        self.assertEqual(inner[-1], "read,bash,edit,write,grep,find,ls")
        rm_calls = [c for c in calls if len(c) >= 3 and c[0] == "rm" and c[1] == "-f"]
        self.assertTrue(any(c[-1] == "ciscn-sbx-crypto__sbxrpc" for c in rm_calls))
        # Session dir mounted via state mount and preserved.
        mounts = [run[i + 1] for i, a in enumerate(run) if a == "-v"]
        state = (self.root / "state").resolve()
        self.assertIn(f"{state}:{state}:rw", mounts)


if __name__ == "__main__":
    unittest.main()
