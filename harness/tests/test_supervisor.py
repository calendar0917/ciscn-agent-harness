"""Offline tests for harness/supervisor.py using a fake pi RPC process (no tokens)."""

from __future__ import annotations

import json
import os
import sqlite3
import stat
import sys
import tempfile
import time
import unittest
from datetime import datetime
from pathlib import Path

HARNESS_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = HARNESS_DIR.parent
if str(HARNESS_DIR) not in sys.path:
    sys.path.insert(0, str(HARNESS_DIR))

import supervisor  # noqa: E402
from common import append_jsonl, load_config  # noqa: E402


def iso(epoch: float | None = None) -> str:
    ts = time.time() if epoch is None else epoch
    return datetime.fromtimestamp(ts).astimezone().isoformat(timespec="seconds")


def write_json(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


FAKE_RPC_TEMPLATE = r'''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path

LOG = Path(__log_file__)
CTRL = Path(__ctrl_file__)
args = sys.argv[1:]

def argval(flag):
    if flag in args:
        i = args.index(flag)
        if i + 1 < len(args):
            return args[i + 1]
    return ""

def log(rec):
    with LOG.open("a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")

def emit(obj):
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
    sys.stdout.flush()

session_dir = Path(argval("--session-dir") or ".")
session_id = argval("--session-id") or "default"
session_dir.mkdir(parents=True, exist_ok=True)
sess_path = session_dir / (session_id + ".json")
if sess_path.exists():
    try:
        sess = json.loads(sess_path.read_text(encoding="utf-8"))
    except Exception:
        sess = {"messages": []}
else:
    sess = {"messages": []}
sess["invocations"] = int(sess.get("invocations") or 0) + 1

def save_sess():
    sess_path.write_text(json.dumps(sess, ensure_ascii=False), encoding="utf-8")

def load_ctrl():
    try:
        return json.loads(CTRL.read_text(encoding="utf-8"))
    except Exception:
        return {}

def save_ctrl(c):
    CTRL.parent.mkdir(parents=True, exist_ok=True)
    CTRL.write_text(json.dumps(c, ensure_ascii=False), encoding="utf-8")

env_pi = {k: v for k, v in os.environ.items() if k.startswith("PI_") or k in ("AI_AGENT",)}
log({
    "event": "start",
    "argv": args,
    "pid": os.getpid(),
    "cwd": str(Path.cwd()),
    "mode": argval("--mode"),
    "provider": argval("--provider"),
    "model": argval("--model"),
    "thinking": argval("--thinking"),
    "tools": argval("--tools"),
    "session_id": session_id,
    "session_dir": str(session_dir),
    "system_prompt": argval("--append-system-prompt"),
    "env_pi": env_pi,
    "invocation": sess["invocations"],
    "messages_at_start": len(sess.get("messages") or []),
})
save_sess()

hanging = False
for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    try:
        cmd = json.loads(line)
    except Exception:
        continue
    typ = cmd.get("type")
    cid = cmd.get("id")
    if typ == "get_state":
        log({"event": "get_state"})
        emit({"id": cid, "type": "response", "command": "get_state", "success": True,
              "data": {"sessionId": session_id, "sessionFile": str(sess_path),
                       "isStreaming": False, "messageCount": len(sess.get("messages") or [])}})
    elif typ == "prompt":
        text = str(cmd.get("message") or "")
        log({"event": "prompt", "text": text, "invocation": sess["invocations"]})
        ctrl = load_ctrl()
        sess.setdefault("messages", []).append({"role": "user", "text": text})
        save_sess()
        if ctrl.get("crash_first_prompt"):
            ctrl["crash_first_prompt"] = False
            save_ctrl(ctrl)
            log({"event": "crash"})
            os._exit(17)
        if hanging:
            emit({"id": cid, "type": "response", "command": "prompt", "success": False, "error": "already streaming"})
            continue
        disposition = ctrl.get("disposition", "started")
        emit({"id": cid, "type": "response", "command": "prompt", "success": True,
              "data": {"disposition": disposition}})
        if disposition == "handled":
            continue
        if ctrl.get("hang_first_prompt"):
            ctrl["hang_first_prompt"] = False
            save_ctrl(ctrl)
            hanging = True
            log({"event": "hang"})
            continue
        reply = ctrl.get("reply") or (
            "## 全局判断\n测试巡检正常\n## 发现的异常\n- 无\n"
            "## 已执行动作\n- 无\n## 需要人工处理\n- 无"
        )
        emit({"type": "agent_start"})
        tool_command = ctrl.get("tool_command")
        if tool_command:
            emit({"type": "tool_execution_start", "toolCallId": "call-1", "toolName": "bash",
                  "args": {"command": tool_command}})
            emit({"type": "tool_execution_end", "toolCallId": "call-1", "toolName": "bash",
                  "result": {"content": [{"type": "text", "text": "ok"}]}, "isError": False})
        emit({"type": "message_start", "message": {"role": "assistant", "content": []}})
        emit({"type": "message_update",
              "assistantMessageEvent": {"type": "text_delta", "contentIndex": 0, "delta": reply}})
        emit({"type": "message_end",
              "message": {"role": "assistant", "content": [{"type": "text", "text": reply}],
                          "stopReason": "stop"}})
        emit({"type": "agent_settled", "aborted": False})
        sess["messages"].append({"role": "assistant", "text": reply})
        save_sess()
        log({"event": "settled", "reply": reply})
    elif typ == "abort":
        log({"event": "abort"})
        emit({"id": cid, "type": "response", "command": "abort", "success": True})
        if hanging:
            hanging = False
            emit({"type": "agent_settled", "aborted": True})
            log({"event": "settled_aborted"})
    else:
        emit({"id": cid, "type": "response", "command": typ, "success": True})
'''


FAKE_OPS_TEMPLATE = r'''#!/usr/bin/env python3
import json, sys
from pathlib import Path
LOG = Path(__log_file__)
PENDING = Path(__pending_file__)
args = sys.argv[1:]
with LOG.open("a", encoding="utf-8") as f:
    f.write(json.dumps(args, ensure_ascii=False) + "\n")
clean = list(args)
if clean and clean[0] == "--config" and len(clean) > 1:
    clean = clean[2:]
if "--config" in clean:
    i = clean.index("--config")
    del clean[i:i + 2]
cmd = clean[0] if clean else ""
if cmd == "pending":
    try:
        data = json.loads(PENDING.read_text(encoding="utf-8")) if PENDING.exists() else []
    except Exception:
        data = []
    print(json.dumps(data, ensure_ascii=False))
else:
    print(json.dumps({"ok": True, "cmd": cmd, "args": clean}, ensure_ascii=False))
'''


class SupervisorTestBase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.state = self.root / "state"
        self.challenges = self.root / "challenges"
        for d in (
            self.state / "logs",
            self.state / "results",
            self.state / "consult",
            self.state / "locks",
            self.challenges,
        ):
            d.mkdir(parents=True, exist_ok=True)
        self.fake_log = self.root / "fake_rpc.jsonl"
        self.ctrl_file = self.root / "fake_ctrl.json"
        self.ops_log = self.root / "fake_ops.jsonl"
        self.ops_pending_file = self.root / "fake_pending.json"
        self.fake_pi = self.root / "fake_pi.py"
        self.fake_pi.write_text(
            FAKE_RPC_TEMPLATE.replace("__log_file__", repr(str(self.fake_log)))
            .replace("__ctrl_file__", repr(str(self.ctrl_file))),
            encoding="utf-8",
        )
        self.fake_pi.chmod(self.fake_pi.stat().st_mode | stat.S_IXUSR)
        self.fake_ops = self.root / "fake_ops.py"
        self.fake_ops.write_text(
            FAKE_OPS_TEMPLATE.replace("__log_file__", repr(str(self.ops_log)))
            .replace("__pending_file__", repr(str(self.ops_pending_file))),
            encoding="utf-8",
        )
        self.config_path = self.root / "config.toml"
        self.write_config()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def write_config(self, **sup_overrides) -> None:
        sup = {
            "enabled": True,
            "provider": "mock",
            "model": "sup-model",
            "thinking": "high",
            "extra_args": [],
            "patrol_interval_sec": 300,
            "max_events_per_wake": 50,
            "max_wake_retries": 1,
            "poll_interval_sec": 0.05,
            "heartbeat_interval_sec": 0.2,
            "timeout_sec": 3,
            "abort_grace_sec": 0.4,
            "restart_backoff_sec": 0.01,
            "restart_backoff_max_sec": 0.05,
            "session_id": "test-supervisor",
            "wake_events": [],
            "ignore_events": [],
        }
        sup.update(sup_overrides)
        lines = [
            "[paths]",
            f'challenges_dir = "{self.challenges}"',
            f'state_dir = "{self.state}"',
            f'logs_dir = "{self.state / "logs"}"',
            f'results_dir = "{self.state / "results"}"',
            f'flags_ledger = "{self.state / "flags.jsonl"}"',
            f'events_log = "{self.state / "events.jsonl"}"',
            f'inbox_dir = "{self.state / "inbox"}"',
            f'prompts_dir = "{HARNESS_DIR / "prompts"}"',
            f'consultant_dir = "{self.state / "consult"}"',
            "",
            "[pi]",
            f'executable = "{self.fake_pi}"',
            'provider = "mock"',
            'model = "worker-model"',
            'thinking = "high"',
            "extra_args = []",
            "",
            "[supervisor]",
        ]
        for key, val in sup.items():
            if isinstance(val, str):
                lines.append(f"{key} = {json.dumps(val)}")
            elif isinstance(val, bool):
                lines.append(f"{key} = {'true' if val else 'false'}")
            elif isinstance(val, (int, float)):
                lines.append(f"{key} = {val}")
            elif isinstance(val, list):
                lines.append(f"{key} = {json.dumps(val)}")
        lines += [
            "",
            "[competition]",
            'start_time = ""',
            "wave_start_minutes = [0, 45, 180]",
            "",
            "[scheduling]",
            "max_workers = 4",
            "max_containers = 2",
            "container_ttl_sec = 900",
            "max_container_ttl_sec = 1800",
            "poll_interval_sec = 0.1",
            'priority_fn = "wave_first"',
            "max_attempts = 2",
            "attempt_thinking = [\"high\", \"max\"]",
            "",
            "[flag]",
            "regex = '[A-Za-z0-9_]+\\\\{[^}]+\\\\}'",
            'prefix = ""',
            "",
            "[intake]",
            "wave_by_difficulty = { triage = 1, easy = 1, medium = 2, hard = 3 }",
            "",
            "[consult]",
            'provider = ""',
            'model = ""',
            'thinking = "high"',
            "timeout_sec = 30",
            'keywords = ["flag"]',
            "",
            "[proxy]",
            'http = ""',
            'https = ""',
        ]
        self.config_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    def config(self) -> dict:
        return load_config(self.config_path)

    def make_sup(self, **kwargs) -> supervisor.Supervisor:
        return supervisor.Supervisor(
            self.config(),
            config_path=str(self.config_path),
            ops_path=str(self.fake_ops),
            **kwargs,
        )

    def add_challenge(self, cid: str, *, status: str, **extra) -> Path:
        cat, name = cid.split("/")
        cdir = self.challenges / cat / name
        cdir.mkdir(parents=True, exist_ok=True)
        base = {
            "id": cid,
            "title": extra.pop("title", f"Title {cid}"),
            "category": cat,
            "name": name,
            "description": "demo",
            "status": status,
            "interaction": extra.pop("interaction", "static"),
            "wave": extra.pop("wave", 1),
            "difficulty": extra.pop("difficulty", "easy"),
            "attempts": extra.pop("attempts", 0),
            "max_attempts": extra.pop("max_attempts", 2),
            "elapsed_sec": extra.pop("elapsed_sec", 12.0),
            "updated_at": iso(),
            "flags": extra.pop("flags", []),
            "subquestions": extra.pop("subquestions", []),
            "target": extra.pop("target", None),
            "metadata": extra.pop("metadata", {}),
            "last_error": extra.pop("last_error", None),
            "last_summary": extra.pop("last_summary", None),
            "last_next_steps": extra.pop("last_next_steps", None),
        }
        base.update(extra)
        write_json(cdir / "status.json", base)
        (cdir / "notes.md").write_text(f"# {base['title']}\n", encoding="utf-8")
        return cdir

    def append_event(self, rec: dict) -> None:
        append_jsonl(self.state / "events.jsonl", rec)

    def set_control(self, **ctrl) -> None:
        write_json(self.ctrl_file, ctrl)

    def read_fake_log(self) -> list[dict]:
        if not self.fake_log.exists():
            return []
        return [
            json.loads(line)
            for line in self.fake_log.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    def fake_prompts(self) -> list[str]:
        return [rec["text"] for rec in self.read_fake_log() if rec.get("event") == "prompt"]

    def read_jsonl(self, path: Path) -> list[dict]:
        if not path.exists():
            return []
        return [
            json.loads(line)
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    def wait_until(self, predicate, timeout: float = 3.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return True
            time.sleep(0.03)
        return bool(predicate())


class SupervisorTests(SupervisorTestBase):
    def test_rpc_handshake_event_wake_and_no_direct_status_edit(self) -> None:
        cdir = self.add_challenge(
            "crypto/c1", status="running", tokens_total=100, notes_updated_at=iso()
        )
        status_before = (cdir / "status.json").read_bytes()
        # Dirty outer environment must be scrubbed before spawning the RPC child.
        old_env = {k: os.environ.get(k) for k in ("PI_SESSION_ID", "PI_MODEL", "PI_PROVIDER", "AI_AGENT")}
        os.environ["PI_SESSION_ID"] = "outer-session-must-not-leak"
        os.environ["PI_MODEL"] = "outer-model"
        os.environ["PI_PROVIDER"] = "outer-provider"
        os.environ["AI_AGENT"] = "1"
        sup = self.make_sup()
        try:
            sup.start()
            self.assertTrue(sup.rpc is not None and sup.rpc.is_alive())
            self.assertEqual(sup.rpc_state.get("sessionId"), "test-supervisor")
            starts = [r for r in self.read_fake_log() if r.get("event") == "start"]
            self.assertEqual(len(starts), 1)
            st = starts[0]
            self.assertEqual(st["cwd"], str(REPO_ROOT))
            self.assertEqual(st["mode"], "rpc")
            self.assertEqual(st["provider"], "mock")
            self.assertEqual(st["model"], "sup-model")
            self.assertEqual(st["thinking"], "high")
            self.assertEqual(st["tools"], "read,bash,grep,find,ls")
            self.assertNotIn("edit", st["tools"])
            self.assertNotIn("write", st["tools"])
            self.assertIn("--session-dir", st["argv"])
            self.assertIn("--session-id", st["argv"])
            self.assertIn("test-supervisor", st["argv"])
            env_pi = st["env_pi"]
            self.assertEqual(env_pi.get("PI_OFFLINE"), "1")
            self.assertNotIn("PI_SESSION_ID", env_pi)
            self.assertNotIn("PI_MODEL", env_pi)
            self.assertNotIn("PI_PROVIDER", env_pi)
            self.assertNotIn("AI_AGENT", env_pi)
            rendered = Path(st["system_prompt"]).read_text(encoding="utf-8")
            self.assertIn("不可以直接编辑", rendered)
            self.assertIn(str(self.fake_ops), rendered)
            self.assertNotIn("{{CONFIG_PATH}}", rendered)

            # Append meaningful + noisy events after start (cursor baseline is at start).
            self.append_event(
                {"ts": iso(), "event": "worker_stalled", "challenge_id": "crypto/c1", "reason": "notes stale"}
            )
            self.append_event({"ts": iso(), "event": "totally_noise_event", "challenge_id": "crypto/c1"})
            self.set_control(
                tool_command="python3 harness/ops.py --config harness/config.toml note --challenge crypto/c1 --text hi"
            )
            self.assertTrue(sup.cycle())
            prompts = self.fake_prompts()
            self.assertEqual(len(prompts), 1)
            self.assertIn("worker_stalled", prompts[0])
            self.assertIn("crypto/c1", prompts[0])
            self.assertIn("notes stale", prompts[0])
            self.assertNotIn("totally_noise_event", prompts[0])

            chat = self.read_jsonl(sup.paths["chat_path"])
            self.assertEqual(chat[-1]["role"], "supervisor")
            self.assertIn("测试巡检正常", chat[-1]["text"])
            decisions = self.read_jsonl(sup.paths["decisions_path"])
            self.assertEqual(len(decisions), 1)
            self.assertTrue(decisions[0]["ok"])
            self.assertEqual(decisions[0]["events_total"], 1)
            self.assertTrue(decisions[0]["actions"])
            self.assertIn("ops.py", decisions[0]["actions"][0]["summary"])
            self.assertEqual((cdir / "status.json").read_bytes(), status_before)

            # Same event is not processed twice.
            self.assertFalse(sup.cycle())
            self.assertEqual(len(self.fake_prompts()), 1)
        finally:
            sup.shutdown()
            for k, v in old_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def test_inbox_consumed_cleared_and_human_chat_deduped(self) -> None:
        sup = self.make_sup()
        sup.start()
        try:
            # One dashboard-style message (already in chat + inbox) and one external inbox-only.
            ts1 = "2026-12-27T10:00:00+08:00"
            ts2 = "2026-12-27T10:00:05+08:00"
            append_jsonl(sup.paths["chat_path"], {"ts": ts1, "role": "human", "text": "看板总结", "kind": "chat", "from": "队友"})
            append_jsonl(sup.paths["inbox_path"], {"ts": ts1, "from": "队友", "text": "看板总结"})
            append_jsonl(sup.paths["inbox_path"], {"ts": ts2, "from": "外部", "text": "这题什么情况"})
            self.assertTrue(sup.cycle())
            self.assertEqual(sup.paths["inbox_path"].read_text(encoding="utf-8"), "")
            prompts = self.fake_prompts()
            self.assertEqual(len(prompts), 1)
            self.assertIn("看板总结", prompts[0])
            self.assertIn("这题什么情况", prompts[0])
            chat = self.read_jsonl(sup.paths["chat_path"])
            human = [m for m in chat if m.get("role") == "human"]
            self.assertEqual(len(human), 2)  # dashboard message not duplicated
            self.assertTrue(any(m.get("text") == "这题什么情况" and m.get("ts") == ts2 for m in human))
            self.assertTrue(any(m.get("role") == "supervisor" for m in chat))
            decisions = self.read_jsonl(sup.paths["decisions_path"])
            self.assertEqual(decisions[-1]["humans_count"], 2)
            self.assertEqual(decisions[-1]["kind"], "human")
            # No new inbox -> no duplicate wake.
            self.assertFalse(sup.cycle())
            self.assertEqual(len(self.fake_prompts()), 1)
        finally:
            sup.shutdown()

    def test_patrol_snapshot_calls_board_ops_pending_and_keeps_status(self) -> None:
        self.add_challenge(
            "web/wait",
            status="waiting_target",
            interaction="remote",
            target_request={"hypothesis": "SQLi login bypass", "status": "pending"},
            wave=2,
        )
        self.add_challenge("rev/bad", status="stuck", attempts=2, last_error="cannot decode table")
        self.add_challenge(
            "crypto/part",
            status="partial",
            subquestions=[{"id": "1", "name": "a"}, {"id": "2", "name": "b"}],
            flags=[
                {"id": "1", "flag": "flag{a}", "verified": True},
                {"id": "2", "flag": "", "verified": False},
            ],
        )
        self.add_challenge("pwn/run", status="running", attempts=1, elapsed_sec=33, tokens_total=500)
        status_bytes = {
            p: p.read_bytes()
            for p in self.challenges.glob("*/*/status.json")
        }
        write_json(
            self.ops_pending_file,
            [
                {
                    "type": "waiting_target",
                    "challenge_id": "web/wait",
                    "hypothesis": "SQLi login bypass",
                }
            ],
        )
        self.append_event(
            {"ts": iso(), "event": "flag_verified", "challenge_id": "crypto/part", "sub_id": "1"}
        )
        # Create a lease row so the board snapshot reports slot occupancy.
        db = self.state / "harness.db"
        conn = sqlite3.connect(db)
        conn.execute(
            "CREATE TABLE containers (challenge_id TEXT PRIMARY KEY, acquired_at REAL, "
            "acquired_at_iso TEXT, expires_at REAL, ttl_sec INTEGER, hypothesis TEXT)"
        )
        conn.execute(
            "INSERT INTO containers VALUES (?,?,?,?,?,?)",
            ("web/wait", time.time() - 10, iso(time.time() - 10), time.time() + 300, 900, "SQLi login bypass"),
        )
        conn.commit()
        conn.close()

        sup = self.make_sup()
        sup.start()
        try:
            self.assertTrue(sup.cycle(force_patrol=True))
            prompts = self.fake_prompts()
            self.assertEqual(len(prompts), 1)
            p = prompts[0]
            self.assertIn("巡检快照", p)
            self.assertIn("active_wave=all", p)
            self.assertIn("counts=", p)
            self.assertIn("slots=1/2", p)
            self.assertIn("slot: web/wait", p)
            self.assertIn("stuck", p)
            self.assertIn("cannot decode table", p)
            self.assertIn("running", p)
            self.assertIn("pwn/run", p)
            self.assertIn("partial", p)
            self.assertIn("waiting_target", p)
            self.assertIn("SQLi login bypass", p)
            self.assertIn("待办", p)
            self.assertIn("近期事件尾", p)
            self.assertIn("flag_verified", p)

            # pending was read through ops.py CLI with --config.
            ops_calls = [
                json.loads(line)
                for line in self.ops_log.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            self.assertEqual(ops_calls[-1][:2], ["--config", str(self.config_path)])
            self.assertEqual(ops_calls[-1][2:], ["pending"])

            decisions = self.read_jsonl(sup.paths["decisions_path"])
            self.assertEqual(decisions[-1]["kind"], "patrol")
            self.assertTrue(decisions[-1]["patrol"])
            # Supervisor only reads; no challenge status.json is touched.
            for path, before in status_bytes.items():
                self.assertEqual(path.read_bytes(), before)
        finally:
            sup.shutdown()

    def test_periodic_patrol_timer_triggers_without_events(self) -> None:
        self.write_config(patrol_interval_sec=0.12)
        sup = self.make_sup()
        sup.start()
        try:
            self.add_challenge("web/idle", status="todo")
            self.assertFalse(sup.cycle())
            self.assertEqual(len(self.fake_prompts()), 0)
            self.assertTrue(self.wait_until(lambda: time.time() - (sup.last_patrol_epoch or 0) > 0.15))
            self.assertTrue(sup.cycle())
            prompts = self.fake_prompts()
            self.assertEqual(len(prompts), 1)
            self.assertIn("巡检快照", prompts[0])
            self.assertIn("web/idle", prompts[0])
            decisions = self.read_jsonl(sup.paths["decisions_path"])
            self.assertEqual(decisions[-1]["kind"], "patrol")
        finally:
            sup.shutdown()

    def test_event_filter_merge_and_max_events(self) -> None:
        self.write_config(max_events_per_wake=2)
        sup = self.make_sup()
        sup.start()
        try:
            for i in range(4):
                self.append_event(
                    {"ts": iso(), "event": "worker_stalled", "challenge_id": f"web/q{i}", "reason": f"r{i}"}
                )
            self.append_event({"ts": iso(), "event": "noise_event", "challenge_id": "web/q0"})
            self.assertTrue(sup.cycle())
            prompts = self.fake_prompts()
            self.assertEqual(len(prompts), 1)
            p = prompts[0]
            self.assertIn("共 4 条", p)
            self.assertIn("web/q0", p)
            self.assertIn("web/q1", p)
            self.assertNotIn("web/q2", p)
            self.assertIn("另有 2 条事件未展开", p)
            self.assertNotIn("noise_event", p)
            decisions = self.read_jsonl(sup.paths["decisions_path"])
            self.assertEqual(decisions[-1]["events_total"], 4)
            self.assertEqual(decisions[-1]["trigger"]["events_included"], 2)
        finally:
            sup.shutdown()

        # Custom filter: wake_events + ignore_events.
        self.write_config(wake_events=["flag_verified"], ignore_events=[])
        sup2 = self.make_sup()
        sup2.start()
        try:
            self.append_event({"ts": iso(), "event": "worker_stalled", "challenge_id": "web/q9", "reason": "x"})
            self.assertFalse(sup2.cycle())
            self.append_event({"ts": iso(), "event": "flag_verified", "challenge_id": "web/q9", "sub_id": "1"})
            self.assertTrue(sup2.cycle())
            p = self.fake_prompts()[-1]
            self.assertIn("flag_verified", p)
            self.assertNotIn("worker_stalled", p)
        finally:
            sup2.shutdown()

    def test_crash_restart_resumes_same_session_and_retries_once(self) -> None:
        self.write_config(restart_backoff_sec=0.01, restart_backoff_max_sec=0.02)
        sup = self.make_sup()
        sup.start()
        try:
            self.set_control(crash_first_prompt=True)
            self.append_event({"ts": iso(), "event": "flag_verified", "challenge_id": "web/crash", "sub_id": "1"})
            self.assertFalse(sup.cycle())
            # Error decision scheduled a retry; RPC is dropped and will be restarted.
            self.assertIsNone(sup.rpc)
            wait_ok = self.wait_until(lambda: sup.ensure_rpc(), timeout=3.0)
            self.assertTrue(wait_ok)
            # Wait for retry backoff/wake to process the queued retry message.
            deadline = time.monotonic() + 4.0
            woke = False
            while time.monotonic() < deadline:
                if sup.cycle():
                    woke = True
                    break
                time.sleep(0.05)
            self.assertTrue(woke)
            starts = [r for r in self.read_fake_log() if r.get("event") == "start"]
            self.assertEqual(len(starts), 2)
            self.assertEqual(starts[0]["session_id"], starts[1]["session_id"])
            self.assertEqual(starts[0]["session_dir"], starts[1]["session_dir"])
            self.assertGreaterEqual(sup.rpc_restarts, 1)
            # The persisted fake session saw both the crashed prompt and the retry prompt.
            sess_path = Path(starts[0]["session_dir"]) / (starts[0]["session_id"] + ".json")
            sess = json.loads(sess_path.read_text(encoding="utf-8"))
            self.assertGreaterEqual(sess["invocations"], 2)
            self.assertGreaterEqual(len(sess["messages"]), 2)
            decisions = self.read_jsonl(sup.paths["decisions_path"])
            self.assertFalse(decisions[0]["ok"])
            self.assertTrue(decisions[0]["retry_scheduled"])
            self.assertTrue(any(d.get("ok") for d in decisions[1:]))
            chat = self.read_jsonl(sup.paths["chat_path"])
            self.assertTrue(any(m["role"] == "system" and "已重启" in m["text"] for m in chat))
            self.assertTrue(any(m["role"] == "supervisor" for m in chat))
        finally:
            sup.shutdown()

    def test_timeout_aborts_and_rpc_recovers_for_next_wake(self) -> None:
        self.write_config(timeout_sec=0.35, abort_grace_sec=0.25, restart_backoff_sec=0.0)
        sup = self.make_sup()
        sup.start()
        try:
            self.set_control(hang_first_prompt=True)
            self.append_event({"ts": iso(), "event": "worker_stalled", "challenge_id": "web/hang", "reason": "stuck"})
            t0 = time.monotonic()
            self.assertFalse(sup.cycle())
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 3.0)
            log = self.read_fake_log()
            self.assertTrue(any(r.get("event") == "abort" for r in log))
            decisions = self.read_jsonl(sup.paths["decisions_path"])
            self.assertFalse(decisions[-1]["ok"])
            self.assertIn("timed out", decisions[-1]["error"])

            # Next wake should work after the aborted turn.
            self.set_control(reply="## 全局判断\n恢复后正常\n## 发现的异常\n- 无\n## 已执行动作\n- 无\n## 需要人工处理\n- 无")
            self.append_event({"ts": iso(), "event": "flag_verified", "challenge_id": "web/ok", "sub_id": "1"})
            self.assertTrue(sup.cycle())
            chat = self.read_jsonl(sup.paths["chat_path"])
            self.assertTrue(any("恢复后正常" in m["text"] for m in chat))

            # Concurrency guard: a second simultaneous prompt is rejected.
            assert sup.rpc is not None
            sup.rpc._prompt_lock.acquire()
            try:
                with self.assertRaises(supervisor.RPCBusy):
                    sup.rpc.prompt_and_wait("should be rejected", timeout=0.2)
            finally:
                sup.rpc._prompt_lock.release()
        finally:
            sup.shutdown()

    def test_lock_prevents_second_instance(self) -> None:
        sup1 = self.make_sup()
        sup1.start()
        try:
            sup2 = self.make_sup()
            with self.assertRaises(RuntimeError):
                sup2.start()
        finally:
            sup1.shutdown()


if __name__ == "__main__":
    unittest.main()
