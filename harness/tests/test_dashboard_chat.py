"""Stdlib tests for dashboard supervisor chat panel/API (no external deps)."""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path

HARNESS_DIR = Path(__file__).resolve().parents[1]
if str(HARNESS_DIR) not in sys.path:
    sys.path.insert(0, str(HARNESS_DIR))

import dashboard  # noqa: E402


def iso(epoch: float | None = None) -> str:
    ts = time.time() if epoch is None else epoch
    return datetime.fromtimestamp(ts).astimezone().isoformat(timespec="seconds")


def write_json(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def write_jsonl(path: Path, rows) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")


def read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def make_env(root: Path, *, chat_max_len: int = 4000, unanswered: int = 20) -> Path:
    state = root / "state"
    challenges = root / "challenges"
    for d in [state / "logs", state / "results", state / "consult", state / "locks", challenges]:
        d.mkdir(parents=True, exist_ok=True)
    cfg_path = root / "config.toml"
    cfg_path.write_text(
        f'''[paths]
challenges_dir = "{challenges}"
state_dir = "{state}"
logs_dir = "{state / 'logs'}"
results_dir = "{state / 'results'}"
flags_ledger = "{state / 'flags.jsonl'}"
events_log = "{state / 'events.jsonl'}"
inbox_dir = "{state / 'inbox'}"
prompts_dir = "{HARNESS_DIR / 'prompts'}"
consultant_dir = "{state / 'consult'}"

[competition]
start_time = ""
wave_start_minutes = [0, 45, 180]

[scheduling]
max_workers = 4
max_containers = 2
container_ttl_sec = 900
max_attempts = 2

[flag]
regex = '[A-Za-z0-9_]+\\{{[^}}]+\\}}'
prefix = ""

[dashboard]
pending_cache_ttl_sec = 0.1
chat_limit = 50
chat_max_len = {chat_max_len}
chat_unanswered_sec = {unanswered}
supervisor_stale_sec = 5
''',
        encoding="utf-8",
    )
    return cfg_path


class DashboardChatUnitTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.cfg_path = make_env(self.root)
        self.state = self.root / "state"
        self.cfg = dashboard.load_config(self.cfg_path)

    def tearDown(self):
        self.tmp.cleanup()

    def make_app(self, cfg=None):
        return dashboard.DashboardState(
            cfg or self.cfg,
            config_path=str(self.cfg_path),
            ops_path=str(self.root / "missing_ops.py"),
        )

    def test_chat_defaults_and_snapshot_contract(self):
        app = self.make_app()
        chat = app.build_chat_payload()
        self.assertEqual(chat["messages"], [])
        self.assertEqual(chat["version"], "0")
        self.assertFalse(chat["alive"])
        self.assertIn("未启动", chat["notice"])
        self.assertFalse(chat["needs_human"])
        snap = app.build_snapshot()
        self.assertIn("chat", snap)
        self.assertEqual(snap["chat"]["version"], "0")
        snap1, sig1 = app.snapshot_with_signature()
        snap2, sig2 = app.snapshot_with_signature()
        self.assertEqual(sig1, sig2)

    def test_send_chat_writes_chat_and_inbox_and_validates(self):
        app = self.make_app()
        res = app.send_chat({"text": "  看板总结  ", "from": "队友"})
        self.assertTrue(res["ok"])
        self.assertEqual(res["message"]["text"], "看板总结")
        self.assertEqual(res["from"], "队友")
        chat = read_jsonl(app.chat_path)
        inbox = read_jsonl(app.inbox_path)
        self.assertEqual(len(chat), 1)
        self.assertEqual(len(inbox), 1)
        self.assertEqual(chat[0]["role"], "human")
        self.assertEqual(chat[0]["text"], "看板总结")
        self.assertEqual(chat[0]["from"], "队友")
        self.assertEqual(chat[0]["ts"], inbox[0]["ts"])
        self.assertEqual(inbox[0]["from"], "队友")

        # Second message defaults from to "human"; XSS payload stays plain text.
        payload = "<script>alert('x')</script>"
        app.send_chat({"text": payload})
        chat = read_jsonl(app.chat_path)
        inbox = read_jsonl(app.inbox_path)
        self.assertEqual(chat[-1]["text"], payload)
        self.assertEqual(chat[-1]["from"], "human")
        self.assertEqual(inbox[-1]["text"], payload)

        for bad in (
            {},
            {"text": "   "},
            {"text": 123},
            {"text": "x" * 4001},
            {"text": "ok", "from": 123},
            {"text": "ok", "from": "y" * 65},
        ):
            with self.assertRaises(ValueError):
                app.send_chat(bad)

    def test_needs_human_extraction_and_unanswered_notice(self):
        app = self.make_app()
        now = time.time()
        write_jsonl(
            app.chat_path,
            [
                {"ts": iso(now - 40), "role": "human", "text": "看下情况", "kind": "chat", "from": "队友"},
                {
                    "ts": iso(now - 30),
                    "role": "supervisor",
                    "text": (
                        "## 全局判断\n正常\n\n## 发现的异常\n- 无\n\n"
                        "## 已执行动作\n- 无\n\n## 需要人工处理\n- web/wait 需要申请靶机\n- 平台提交 flag{x}"
                    ),
                    "kind": "patrol",
                },
            ],
        )
        write_json(
            app.supervisor_status_path,
            {
                "running": True,
                "pid": os.getpid(),
                "updated_at": iso(),
                "heartbeat_epoch": now,
                "session_id": "sup",
                "rpc_alive": True,
                "rpc_restarts": 1,
                "last_wake_at": iso(now - 30),
                "last_error": None,
                "started_at": iso(now - 100),
            },
        )
        chat = app.build_chat_payload()
        self.assertTrue(chat["alive"])
        self.assertTrue(chat["needs_human"])
        self.assertIn("web/wait", chat["needs_human_text"])
        self.assertIn("平台提交", chat["needs_human_text"])
        self.assertFalse(chat["waiting_reply"])
        self.assertEqual(chat["notice"], "")
        self.assertEqual(chat["supervisor"]["rpc_restarts"], 1)

        # "需要人工处理 - 无" should not be treated as actionable.
        write_jsonl(
            app.chat_path,
            [
                {
                    "ts": iso(now - 10),
                    "role": "supervisor",
                    "text": "## 全局判断\nok\n## 需要人工处理\n- 无",
                    "kind": "patrol",
                }
            ],
        )
        chat = app.build_chat_payload()
        self.assertFalse(chat["needs_human"])

        # Human message after supervisor reply, supervisor stale + old -> unanswered notice.
        write_jsonl(
            app.chat_path,
            [
                {"ts": iso(now - 100), "role": "supervisor", "text": "旧回复", "kind": "patrol"},
                {"ts": iso(now - 60), "role": "human", "text": "在吗", "kind": "chat", "from": "队友"},
            ],
        )
        write_json(
            app.supervisor_status_path,
            {
                "running": True,
                "pid": os.getpid(),
                "updated_at": iso(now - 100),
                "heartbeat_epoch": now - 100,
                "session_id": "sup",
            },
        )
        chat = app.build_chat_payload()
        self.assertFalse(chat["alive"])
        self.assertTrue(chat["waiting_reply"])
        self.assertTrue(chat["unanswered"])
        self.assertIn("状态异常", chat["notice"])

        # Not running -> "未启动或已离线".
        write_json(
            app.supervisor_status_path,
            {
                "running": False,
                "pid": None,
                "updated_at": iso(now),
                "heartbeat_epoch": now,
            },
        )
        chat = app.build_chat_payload()
        self.assertFalse(chat["alive"])
        self.assertIn("未启动或已离线", chat["notice"])

    def test_snapshot_signature_changes_on_chat_append_and_limit(self):
        app = self.make_app()
        _, sig1 = app.snapshot_with_signature()
        app.send_chat({"text": "hello", "from": "队友"})
        snap2, sig2 = app.snapshot_with_signature()
        self.assertNotEqual(sig1, sig2)
        self.assertNotEqual(snap2["chat"]["version"], "0")
        self.assertEqual(snap2["chat"]["messages"][-1]["text"], "hello")
        # Recent limit slices tail chronologically.
        app.send_chat({"text": "second", "from": "队友"})
        chat = app.build_chat_payload(1)
        self.assertEqual(len(chat["messages"]), 1)
        self.assertEqual(chat["messages"][0]["text"], "second")

    def test_build_config_overrides_supervisor_paths(self):
        other_state = self.root / "other_state"
        args = argparse.Namespace(
            config=str(self.cfg_path), state_dir=str(other_state), challenges_dir=None
        )
        cfg = dashboard.build_config(args)
        self.assertEqual(
            Path(cfg["supervisor"]["chat_path"]), (other_state / "supervisor" / "chat.jsonl").resolve()
        )
        app = self.make_app(cfg)
        self.assertEqual(app.chat_path, (other_state / "supervisor" / "chat.jsonl").resolve())


class DashboardChatHTTPTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        cfg_path = make_env(self.root, chat_max_len=100)
        self.cfg = dashboard.load_config(cfg_path)
        self.app = dashboard.DashboardState(
            self.cfg, config_path=str(cfg_path), ops_path=str(self.root / "missing_ops.py")
        )
        self.server = dashboard.DashboardHTTPServer(
            ("127.0.0.1", 0), dashboard.DashboardHandler, self.app
        )
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.port}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.tmp.cleanup()

    def get(self, path):
        try:
            with urllib.request.urlopen(self.base + path, timeout=5) as r:
                return r.status, dict(r.headers), r.read()
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers), e.read()

    def post(self, path, payload):
        req = urllib.request.Request(
            self.base + path,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode("utf-8"))

    def test_chat_api_get_post_and_snapshot(self):
        status, headers, body = self.get("/api/chat")
        data = json.loads(body)
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])
        self.assertEqual(data["messages"], [])
        self.assertFalse(data["alive"])
        self.assertIn("no-store", headers.get("Cache-Control", ""))

        for bad in ("limit=0", "limit=999", "limit=abc"):
            status, _, body = self.get("/api/chat?" + bad)
            self.assertEqual(status, 400, bad)
            self.assertFalse(json.loads(body)["ok"])

        status, payload = self.post("/api/chat/send", {"text": "请总结", "from": "队友"})
        self.assertEqual(status, 200)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["message"]["text"], "请总结")
        inbox = read_jsonl(self.app.inbox_path)
        self.assertEqual(inbox[-1]["text"], "请总结")

        status, _, body = self.get("/api/chat?limit=1")
        chat = json.loads(body)
        self.assertEqual(status, 200)
        self.assertEqual(len(chat["messages"]), 1)
        self.assertEqual(chat["messages"][0]["text"], "请总结")

        status, _, body = self.get("/api/snapshot")
        snap = json.loads(body)
        self.assertEqual(status, 200)
        self.assertEqual(snap["chat"]["messages"][-1]["text"], "请总结")
        self.assertNotEqual(snap["chat"]["version"], "0")

        # Validation: empty / too long -> 400; unknown paths -> 404.
        status, payload = self.post("/api/chat/send", {"text": "  "})
        self.assertEqual(status, 400)
        self.assertFalse(payload["ok"])
        status, payload = self.post("/api/chat/send", {"text": "x" * 200})
        self.assertEqual(status, 400)
        self.assertIn("过长", payload["error"])
        status, payload = self.post("/api/chat/send", {"text": 42})
        self.assertEqual(status, 400)
        status, _, _ = self.get("/api/chat/nope")
        self.assertEqual(status, 404)

    def test_frontend_has_chat_panel_and_safe_text_rendering(self):
        status, _, body = self.get("/")
        html = body.decode("utf-8")
        self.assertEqual(status, 200)
        self.assertIn("总管", html)
        self.assertIn('id="chat-form"', html)
        self.assertIn('id="chat-messages"', html)
        self.assertIn('id="chat-needs-human"', html)

        status, _, body = self.get("/static/app.js")
        js = body.decode("utf-8")
        self.assertEqual(status, 200)
        self.assertIn("renderChat", js)
        self.assertIn("/api/chat/send", js)
        self.assertIn("text: bubbleText", js)
        self.assertIn("EventSource", js)
        # Chat bubbles must not insert untrusted message HTML via innerHTML.
        self.assertNotIn("innerHTML = msg.text", js)

        status, _, body = self.get("/static/app.css")
        css = body.decode("utf-8")
        self.assertEqual(status, 200)
        self.assertIn(".chat-panel", css)
        self.assertIn(".chat-messages", css)
        self.assertIn(".chat-bubble", css)


if __name__ == "__main__":
    unittest.main()
