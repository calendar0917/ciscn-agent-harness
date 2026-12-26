"""Offline tests for platform_cli.py (local mock HTTP server only).

Covers:
  * credential import (header/json/netscape), 0700/0600 perms, redaction
  * adapter validation + show/set
  * probe from HTML/JS and HAR (candidate endpoints, params, CSRF)
  * challenges list/pull (--no-intake + intake into isolated state)
  * container request/status/release, host:port parsing, idempotency,
    2-slot global limit, target-grant/target-release integration, errors
  * submit/submit-pending eligibility, dry-run vs --apply, receipt parsing,
    ops flag-result ledger/status integration, dedupe, CSRF refresh once,
    non-JSON/network errors, redaction of echoed cookies/tokens
  * sync/doctor JSON output

No real network, no real model calls, no real platform access.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import stat
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from unittest import mock
from urllib.parse import parse_qs, urlsplit

HARNESS_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = HARNESS_DIR.parent
sys.path.insert(0, str(HARNESS_DIR))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import common  # noqa: E402
import platform_cli  # noqa: E402
import test_harness  # noqa: E402
import worker  # noqa: E402

SECRET_COOKIE = "SECRET_SESSION_VALUE_9f8e7d6c5b4a"
SECRET_COOKIE2 = "SECRET_SECOND_COOKIE_112233"
SECRET_CSRF = "SECRET_CSRF_TOKEN_abcdef123456"
SECRET_FLAG = "flag{secret_test_flag_123456}"


# ---------------------------------------------------------------------------
# Local mock HTTP platform
# ---------------------------------------------------------------------------


class MockPlatform:
    def __init__(self) -> None:
        self.routes: dict[tuple[str, str], Callable[[dict[str, Any]], Any]] = {}
        self.requests: list[dict[str, Any]] = []
        self.lock = threading.Lock()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:  # silence test stderr
                pass

            def _handle(self) -> None:
                parsed = urlsplit(self.path)
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                headers = {str(k).lower(): str(v) for k, v in self.headers.items()}
                req = {
                    "method": self.command,
                    "path": parsed.path,
                    "raw_query": parsed.query,
                    "query": parse_qs(parsed.query, keep_blank_values=True),
                    "headers": headers,
                    "body": body,
                    "text": body.decode("utf-8", errors="replace"),
                }
                try:
                    req["json"] = json.loads(req["text"]) if req["text"] else None
                except Exception:
                    req["json"] = None
                with outer.lock:
                    outer.requests.append(req)
                handler = outer.routes.get((self.command, parsed.path))
                if handler is None:
                    res: Any = (404, {"Content-Type": "application/json"}, {"ok": False, "error": "not found"})
                else:
                    try:
                        res = handler(req)
                    except Exception as exc:  # pragma: no cover - defensive
                        res = (500, {"Content-Type": "application/json"}, {"ok": False, "error": str(exc)})
                if isinstance(res, dict):
                    status = 200
                    resp_headers = {"Content-Type": "application/json"}
                    payload = json.dumps(res).encode("utf-8")
                elif isinstance(res, tuple):
                    status = int(res[0])
                    resp_headers = dict(res[1] or {})
                    payload = res[2]
                    if isinstance(payload, (dict, list)):
                        payload = json.dumps(payload).encode("utf-8")
                    elif isinstance(payload, str):
                        payload = payload.encode("utf-8")
                elif isinstance(res, str):
                    status = 200
                    resp_headers = {"Content-Type": "text/plain; charset=utf-8"}
                    payload = res.encode("utf-8")
                else:
                    status = 200
                    resp_headers = {"Content-Type": "application/octet-stream"}
                    payload = bytes(res)
                self.send_response(status)
                for k, v in resp_headers.items():
                    self.send_header(str(k), str(v))
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(payload)

            do_GET = _handle
            do_POST = _handle
            do_PUT = _handle
            do_PATCH = _handle
            do_DELETE = _handle
            do_HEAD = _handle

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def url(self, path: str) -> str:
        return self.base_url + path

    def route(self, method: str, path: str, handler: Callable[[dict[str, Any]], Any]) -> None:
        self.routes[(method.upper(), path)] = handler

    def requests_for(self, method: str, path: str) -> list[dict[str, Any]]:
        with self.lock:
            return [r for r in self.requests if r["method"] == method.upper() and r["path"] == path]

    def count(self, method: str, path: str) -> int:
        return len(self.requests_for(method, path))

    def close(self) -> None:
        with contextlib.suppress(Exception):
            self.httpd.shutdown()
        with contextlib.suppress(Exception):
            self.httpd.server_close()
        with contextlib.suppress(Exception):
            self.thread.join(timeout=2)


# ---------------------------------------------------------------------------
# Base test helpers
# ---------------------------------------------------------------------------


class PlatformBase(test_harness.HarnessTestBase):
    def setUp(self) -> None:
        super().setUp()
        self.server = MockPlatform()

    def tearDown(self) -> None:
        self.server.close()
        super().tearDown()

    def cli(self, *args: str, input_text: str | None = None) -> tuple[int, Any, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        stdin = io.StringIO(input_text or "")
        with mock.patch("sys.stdin", stdin), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = platform_cli.main(["--config", str(self.config_path), *args])
        raw = out.getvalue().strip()
        try:
            payload = json.loads(raw) if raw else None
        except Exception:
            payload = None
        return code, payload, raw, err.getvalue().strip()

    @property
    def platform_dir(self) -> Path:
        return self.state / "platform"

    def actions_text(self) -> str:
        p = self.platform_dir / "actions.jsonl"
        return p.read_text(encoding="utf-8") if p.exists() else ""

    def import_cookie(self, header: str = f"Cookie: session={SECRET_COOKIE}; other={SECRET_COOKIE2}") -> None:
        code, payload, raw, err = self.cli("cookie", "import", "--file", "-", "--format", "header", input_text=header + "\n")
        self.assertEqual(code, 0, payload or raw)
        self.assertTrue(payload and payload.get("ok"))

    def set_adapter(self, adapter: dict[str, Any]) -> None:
        code, payload, raw, err = self.cli("adapter", "import", "--file", "-", input_text=json.dumps(adapter))
        self.assertEqual(code, 0, payload or raw)
        self.assertTrue(payload and payload.get("ok"), payload)

    def set_flags(self, cid: str, flags: list[dict[str, Any]], *, status: str = "queued") -> None:
        def mut(st: dict[str, Any]) -> None:
            st["status"] = status
            st["flags"] = flags

        common.update_status(self.cfg, cid, mut)

    def base_adapter(self, operations: dict[str, Any], **extra: Any) -> dict[str, Any]:
        adapter: dict[str, Any] = {
            "version": 1,
            "base_url": self.server.base_url,
            "allow_auto_submit": False,
            "auth": {"use_cookie": True},
            "operations": operations,
        }
        adapter.update(extra)
        return adapter

    def flag_adapter(self, **extra: Any) -> dict[str, Any]:
        ops = {
            "flag_submit": {
                "method": "POST",
                "path": "/api/flag/submit",
                "params": {
                    "location": "json",
                    "fields": {
                        "challenge_id": "{challenge_id}",
                        "flag": "{flag}",
                        "sub_id": "{sub_id}",
                    },
                },
                "success": {"json_path": "ok", "equals": True},
                "result": {"message": "msg", "receipt_id": "receipt_id"},
            }
        }
        return self.base_adapter(ops, **extra)


# ---------------------------------------------------------------------------
# Cookie tests
# ---------------------------------------------------------------------------


class CookieSecurityTests(PlatformBase):
    def test_header_import_permissions_status_redaction_and_audit(self) -> None:
        header_path = self.root / "cookies.txt"
        header_path.write_text(f"Cookie: session={SECRET_COOKIE}; theme=dark\n", encoding="utf-8")
        code, payload, raw, err = self.cli("cookie", "import", "--file", str(header_path), "--format", "header")
        self.assertEqual(code, 0, raw)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["imported_count"], 2)
        self.assertNotIn(SECRET_COOKIE, raw)
        self.assertNotIn(SECRET_COOKIE, err)

        cpath = self.platform_dir / "cookies.json"
        self.assertTrue(cpath.exists())
        self.assertEqual(stat.S_IMODE(cpath.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.platform_dir.stat().st_mode) & 0o777, 0o700)
        stored = json.loads(cpath.read_text(encoding="utf-8"))
        self.assertTrue(any(c["value"] == SECRET_COOKIE for c in stored["cookies"]))
        self.assertEqual(stat.S_IMODE((self.platform_dir / "actions.jsonl").stat().st_mode), 0o600)

        code, status_payload, status_raw, status_err = self.cli("cookie", "status")
        self.assertEqual(code, 0)
        self.assertTrue(status_payload["credentials"]["configured"])
        self.assertEqual(status_payload["credentials"]["count"], 2)
        self.assertTrue(status_payload["credentials"]["file_mode_ok"])
        self.assertTrue(status_payload["credentials"]["dir_mode_ok"])
        self.assertNotIn(SECRET_COOKIE, status_raw)
        self.assertNotIn(SECRET_COOKIE, status_err)
        for c in status_payload["credentials"]["cookies"]:
            self.assertNotIn("value", c)
            self.assertGreater(c["value_len"], 0)

        code, doc_payload, doc_raw, doc_err = self.cli("doctor")
        self.assertEqual(code, 0)
        self.assertNotIn(SECRET_COOKIE, doc_raw)
        self.assertNotIn(SECRET_COOKIE, doc_err)
        self.assertTrue(doc_payload["credentials"]["configured"])

        code, doc2_payload, doc2_raw, _ = self.cli("status")
        self.assertEqual(code, 0)
        self.assertNotIn(SECRET_COOKIE, doc2_raw)

        actions = self.actions_text()
        self.assertNotIn(SECRET_COOKIE, actions)
        self.assertNotIn("dark", actions)

    def test_json_and_netscape_formats_and_argv_warning(self) -> None:
        cookies_json = {
            "cookies": [
                {"name": "session", "value": SECRET_COOKIE, "domain": "example.test", "path": "/", "expires": 4102444800},
                {"name": "old", "value": "expiredval", "domain": "example.test", "expires": 1},
            ]
        }
        code, payload, raw, err = self.cli(
            "cookie", "import", "--file", "-", "--format", "json", input_text=json.dumps(cookies_json)
        )
        self.assertEqual(code, 0, raw)
        self.assertEqual(payload["imported_count"], 2)
        self.assertEqual(payload["credentials"]["expired_count"], 1)
        self.assertNotIn(SECRET_COOKIE, raw)
        self.assertNotIn("expiredval", raw)

        netscape = (
            "# Netscape HTTP Cookie File\n"
            f".example.test\tTRUE\t/\tFALSE\t4102444800\tsession\t{SECRET_COOKIE}\n"
            f"#HttpOnly_.example.test\tTRUE\t/\tTRUE\t4102444800\tother\t{SECRET_COOKIE2}\n"
        )
        code, payload, raw, err = self.cli(
            "cookie", "import", "--file", "-", "--format", "netscape", input_text=netscape
        )
        self.assertEqual(code, 0, raw)
        self.assertEqual(payload["imported_count"], 2)
        self.assertNotIn(SECRET_COOKIE, raw)

        # --header works but warns and never echoes the value.
        code, payload, raw, err = self.cli(
            "cookie", "import", "--header", f"session={SECRET_COOKIE}", "--format", "header"
        )
        self.assertEqual(code, 0, raw)
        self.assertTrue(any("discouraged" in w for w in payload["warnings"]))
        self.assertNotIn(SECRET_COOKIE, raw)
        self.assertNotIn(SECRET_COOKIE, err)
        self.assertNotIn(SECRET_COOKIE, self.actions_text())

        code, payload, raw, _ = self.cli("cookie", "clear")
        self.assertEqual(code, 0)
        self.assertTrue(payload["removed"])
        self.assertFalse((self.platform_dir / "cookies.json").exists())
        self.assertFalse(self.cli("cookie", "status")[1]["credentials"]["configured"])


# ---------------------------------------------------------------------------
# Adapter + probe tests
# ---------------------------------------------------------------------------


class AdapterAndProbeTests(PlatformBase):
    def test_adapter_validation_show_set(self) -> None:
        bad = {"base_url": "not-a-url", "operations": {}}
        code, payload, raw, _ = self.cli("adapter", "import", "--file", "-", input_text=json.dumps(bad))
        self.assertNotEqual(code, 0)
        self.assertFalse(payload["ok"])
        self.assertTrue(payload["errors"])

        with_cookie = self.flag_adapter(cookies={"session": SECRET_COOKIE})
        code, payload, raw, _ = self.cli("adapter", "import", "--file", "-", input_text=json.dumps(with_cookie))
        self.assertNotEqual(code, 0)
        self.assertIn("cookie", " ".join(payload["errors"]).lower())
        self.assertNotIn(SECRET_COOKIE, raw)
        self.assertFalse((self.platform_dir / "adapter.json").exists())

        good = self.flag_adapter()
        self.set_adapter(good)
        apath = self.platform_dir / "adapter.json"
        self.assertEqual(stat.S_IMODE(apath.stat().st_mode), 0o600)
        code, payload, raw, _ = self.cli("adapter", "show")
        self.assertEqual(code, 0)
        self.assertTrue(payload["valid"])
        self.assertEqual(payload["adapter"]["base_url"], self.server.base_url)
        self.assertNotIn(SECRET_COOKIE, raw)
        # adapter file must never contain cookies
        self.assertNotIn(SECRET_COOKIE, apath.read_text(encoding="utf-8"))

        code, payload, raw, _ = self.cli("doctor")
        self.assertEqual(code, 0)
        self.assertTrue(payload["adapter"]["valid"])
        self.assertFalse(payload["ready_for_auto_submit"])

    def test_probe_html_js_extracts_candidates_csrf_and_redacts(self) -> None:
        page = f"""<!doctype html>
<html><head>
<meta name="csrf-token" content="META_CSRF_SECRET_999">
<title>Challenge Platform</title>
<script src="/static/app.js"></script>
</head><body>
<form action="/api/flag/submit" method="post">
  <input name="challenge_id" value="p1">
  <input name="flag" value="">
  <input type="hidden" name="csrf_token" value="FORM_CSRF_SECRET_888">
</form>
<a href="/api/container/request">request container</a>
<a href="https://other.example/external">external</a>
</body></html>"""
        js = """
        function submitFlag(){
          fetch('/api/flag/submit', {method: 'POST', body: JSON.stringify({challenge_id, flag})});
        }
        async function reqContainer(){
          return fetch('/api/container/request', {method: 'POST', body: JSON.stringify({challenge_id})});
        }
        async function releaseContainer(){
          return fetch('/api/container/release', {method: 'POST', body: JSON.stringify({container_id})});
        }
        async function listChallenges(){
          return fetch('/api/challenges', {method: 'GET'});
        }
        async function downloadAttachment(id){
          return fetch('/api/attachments/' + id, {method: 'GET'});
        }
        const header = 'X-CSRF-Token';
        """
        self.server.route("GET", "/challenges", lambda req: (200, {"Content-Type": "text/html"}, page))
        self.server.route("GET", "/static/app.js", lambda req: (200, {"Content-Type": "application/javascript"}, js))
        self.import_cookie()

        code, payload, raw, err = self.cli("probe", "--url", self.server.url("/challenges"))
        self.assertEqual(code, 0, raw)
        self.assertTrue(payload["ok"])
        self.assertNotIn(SECRET_COOKIE, raw)
        self.assertNotIn(SECRET_COOKIE, err)
        self.assertNotIn(SECRET_COOKIE, self.actions_text())

        endpoints = {(e["method"], e["path"].split("?")[0]): e for e in payload["endpoints"]}
        self.assertIn(("POST", "/api/flag/submit"), endpoints)
        self.assertIn(("POST", "/api/container/request"), endpoints)
        self.assertIn(("POST", "/api/container/release"), endpoints)
        self.assertIn(("GET", "/api/challenges"), endpoints)
        self.assertIn(("GET", "/api/attachments/{id}"), endpoints)
        flag_ep = endpoints[("POST", "/api/flag/submit")]
        self.assertIn("flag", flag_ep["params"])
        self.assertIn("challenge_id", flag_ep["params"])
        self.assertTrue(any("form" in s for s in flag_ep["sources"]))

        csrf_locs = {(c["location"], c.get("name")) for c in payload["csrf_candidates"]}
        self.assertIn(("meta", "csrf-token"), csrf_locs)
        self.assertIn(("form_input", "csrf_token"), csrf_locs)
        self.assertTrue(any(loc == "header" for loc, _ in csrf_locs))
        self.assertIn("flag", payload["param_candidates"])
        self.assertIn("challenge_id", payload["param_candidates"])
        self.assertTrue(payload["adapter_draft"]["operations"].get("flag_submit"))
        self.assertEqual(payload["adapter_draft"]["allow_auto_submit"], False)

        # Page get sent cookies; same-origin script fetch deliberately did not.
        page_reqs = self.server.requests_for("GET", "/challenges")
        self.assertEqual(len(page_reqs), 1)
        self.assertIn(SECRET_COOKIE, page_reqs[0]["headers"].get("cookie", ""))
        script_reqs = self.server.requests_for("GET", "/static/app.js")
        self.assertEqual(len(script_reqs), 1)
        self.assertNotIn("cookie", script_reqs[0]["headers"])

        # Saved discovery summary is 0600, redacted, and contains no cookie values.
        saved_path = Path(payload["saved_to"])
        self.assertTrue(saved_path.exists())
        self.assertEqual(stat.S_IMODE(saved_path.stat().st_mode), 0o600)
        saved_text = saved_path.read_text(encoding="utf-8")
        self.assertNotIn(SECRET_COOKIE, saved_text)
        self.assertNotIn("META_CSRF_SECRET_999", saved_text)
        self.assertNotIn("FORM_CSRF_SECRET_888", saved_text)
        self.assertIn("/api/flag/submit", saved_text)

    def test_probe_har_candidates_and_no_cookie_or_token_leak(self) -> None:
        har = {
            "log": {
                "version": "1.2",
                "entries": [
                    {
                        "request": {"method": "GET", "url": "http://platform.test/challenges", "headers": []},
                        "_resourceType": "document",
                        "response": {"status": 200},
                    },
                    {
                        "request": {
                            "method": "GET",
                            "url": "http://platform.test/api/challenges?page=1&size=50",
                            "headers": [{"name": "Cookie", "value": f"session={SECRET_COOKIE}"}],
                        },
                        "_resourceType": "xhr",
                        "response": {"status": 200},
                    },
                    {
                        "request": {
                            "method": "POST",
                            "url": "http://platform.test/api/flag/submit",
                            "headers": [
                                {"name": "Cookie", "value": f"session={SECRET_COOKIE}"},
                                {"name": "X-CSRF-Token", "value": SECRET_CSRF},
                            ],
                            "postData": {
                                "mimeType": "application/json",
                                "text": json.dumps({"challenge_id": "p1", "flag": SECRET_FLAG}),
                            },
                        },
                        "_resourceType": "fetch",
                        "response": {"status": 200},
                    },
                    {
                        "request": {"method": "GET", "url": "http://evil.example/track?x=1", "headers": []},
                        "_resourceType": "xhr",
                        "response": {"status": 200},
                    },
                ],
            }
        }
        har_path = self.root / "capture.har"
        har_path.write_text(json.dumps(har), encoding="utf-8")
        code, payload, raw, err = self.cli("probe", "--har", str(har_path))
        self.assertEqual(code, 0, raw)
        self.assertTrue(payload["ok"])
        endpoints = {(e["method"], e["path"].split("?")[0]): e for e in payload["endpoints"]}
        self.assertIn(("GET", "/api/challenges"), endpoints)
        self.assertIn(("POST", "/api/flag/submit"), endpoints)
        self.assertNotIn(("GET", "/track"), endpoints)
        self.assertIn("page", endpoints[("GET", "/api/challenges")]["params"])
        self.assertIn("flag", endpoints[("POST", "/api/flag/submit")]["params"])
        csrf_names = {c.get("name") for c in payload["csrf_candidates"]}
        self.assertIn("X-CSRF-Token", csrf_names)
        # Never leak values from HAR (cookie, csrf header value, postData flag).
        for secret in (SECRET_COOKIE, SECRET_CSRF, SECRET_FLAG):
            self.assertNotIn(secret, raw)
            self.assertNotIn(secret, err)
            self.assertNotIn(secret, Path(payload["saved_to"]).read_text(encoding="utf-8"))
        self.assertNotIn(SECRET_COOKIE, self.actions_text())
        self.assertNotIn(SECRET_CSRF, self.actions_text())


# ---------------------------------------------------------------------------
# Challenges pull / intake tests
# ---------------------------------------------------------------------------


class ChallengesPullTests(PlatformBase):
    def _setup_routes(self) -> None:
        self.server.route(
            "GET",
            "/api/challenges",
            lambda req: {
                "ok": True,
                "data": [
                    {
                        "id": "p1",
                        "category": "web",
                        "name": "demo",
                        "title": "Demo Web",
                        "difficulty": "easy",
                        "attachments": [{"id": "a1", "name": "readme.txt"}],
                    }
                ],
            },
        )
        self.server.route(
            "GET",
            "/api/challenges/p1",
            lambda req: {
                "ok": True,
                "data": {
                    "id": "p1",
                    "title": "Demo Web Full",
                    "description": "Solve the demo challenge.",
                    "difficulty": "easy",
                    "attachments": [
                        {"id": "a1", "name": "readme.txt"},
                        {"id": "a2", "name": "src.bin"},
                    ],
                },
            },
        )
        self.server.route("GET", "/api/attachments/a1", lambda req: "hello attachment\n")
        self.server.route("GET", "/api/attachments/a2", lambda req: b"\x00BINARYDATA\x01")

    def _adapter(self) -> dict[str, Any]:
        mapping = {
            "id": "id",
            "category": "category",
            "name": "name",
            "title": "title",
            "description": "description",
            "difficulty": "difficulty",
            "attachments": "attachments",
        }
        return self.base_adapter(
            {
                "challenge_list": {
                    "method": "GET",
                    "path": "/api/challenges",
                    "success": {"json_path": "ok", "equals": True},
                    "items_path": "data",
                    "mapping": mapping,
                },
                "challenge_detail": {
                    "method": "GET",
                    "path": "/api/challenges/{challenge_id}",
                    "success": {"json_path": "ok", "equals": True},
                    "item_path": "data",
                    "mapping": mapping,
                },
                "attachment_download": {
                    "method": "GET",
                    "path": "/api/attachments/{attachment_id}",
                },
            },
            challenge_defaults={"interaction": "remote"},
        )

    def test_list_and_no_intake_download_to_inbox_without_cookie_leak(self) -> None:
        self._setup_routes()
        self.import_cookie()
        self.set_adapter(self._adapter())

        code, payload, raw, err = self.cli("challenges", "list")
        self.assertEqual(code, 0, raw)
        self.assertEqual(payload["count"], 1)
        item = payload["items"][0]
        self.assertEqual(item["harness_id"], "web/demo")
        self.assertEqual(item["platform_id"], "p1")
        self.assertEqual(item["attachments"], 1)
        self.assertNotIn(SECRET_COOKIE, raw)
        self.assertNotIn(SECRET_COOKIE, err)
        self.assertEqual(self.server.count("GET", "/api/challenges"), 1)
        self.assertIn(SECRET_COOKIE, self.server.requests_for("GET", "/api/challenges")[0]["headers"].get("cookie", ""))

        code, payload, raw, err = self.cli("challenges", "pull", "--no-intake")
        self.assertEqual(code, 0, raw)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["summary"]["imported"], 0)
        self.assertEqual(payload["summary"]["attachments_downloaded"], 2)
        self.assertFalse((self.challenges / "web" / "demo" / "status.json").exists())
        bundle = self.state / "inbox" / "web" / "demo"
        self.assertTrue((bundle / "meta.json").exists())
        self.assertEqual((bundle / "readme.txt").read_text(encoding="utf-8"), "hello attachment\n")
        self.assertEqual((bundle / "src.bin").read_bytes(), b"\x00BINARYDATA\x01")
        meta = json.loads((bundle / "meta.json").read_text(encoding="utf-8"))
        self.assertEqual(meta["title"], "Demo Web Full")
        self.assertEqual(meta["interaction"], "remote")
        # No cookie value in downloaded bundle or stdout.
        for p in bundle.rglob("*"):
            if p.is_file():
                self.assertNotIn(SECRET_COOKIE, p.read_text(encoding="utf-8", errors="ignore"))
        self.assertNotIn(SECRET_COOKIE, raw)
        self.assertNotIn(SECRET_COOKIE, err)

    def test_pull_calls_intake_and_copies_attachments(self) -> None:
        self._setup_routes()
        self.import_cookie()
        self.set_adapter(self._adapter())

        code, payload, raw, err = self.cli("challenges", "pull")
        self.assertEqual(code, 0, raw)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["summary"]["imported"], 1)
        entry = payload["items"][0]
        self.assertTrue(entry["imported"])
        # Staging inbox bundle removed after successful intake by default.
        self.assertFalse((self.state / "inbox" / "web" / "demo").exists())
        st = common.read_status(self.cfg, "web/demo")
        assert st is not None
        self.assertEqual(st["title"], "Demo Web Full")
        self.assertEqual(st["description"], "Solve the demo challenge.")
        self.assertEqual(st["interaction"], "remote")
        self.assertEqual(st["metadata"]["platform_id"], "p1")
        cdir = self.challenges / "web" / "demo"
        self.assertEqual((cdir / "dist" / "readme.txt").read_text(encoding="utf-8"), "hello attachment\n")
        self.assertEqual((cdir / "dist" / "src.bin").read_bytes(), b"\x00BINARYDATA\x01")
        # No cookie leak anywhere in challenge files/output/actions.
        for p in cdir.rglob("*"):
            if p.is_file():
                self.assertNotIn(SECRET_COOKIE, p.read_text(encoding="utf-8", errors="ignore"))
        self.assertNotIn(SECRET_COOKIE, raw)
        self.assertNotIn(SECRET_COOKIE, err)
        self.assertNotIn(SECRET_COOKIE, self.actions_text())


# ---------------------------------------------------------------------------
# Container / target tests
# ---------------------------------------------------------------------------


class ContainerOpsTests(PlatformBase):
    def _adapter(self) -> dict[str, Any]:
        return self.base_adapter(
            {
                "container_request": {
                    "method": "POST",
                    "path": "/api/container/request",
                    "params": {"location": "json", "fields": {"challenge_id": "{challenge_id}"}},
                    "success": {"json_path": "ok", "equals": True},
                    "result": {
                        "host_port": "data.address",
                        "container_id": "data.container_id",
                        "expires_at": "data.expires_at",
                        "message": "msg",
                    },
                },
                "container_status": {
                    "method": "GET",
                    "path": "/api/container/status",
                    "params": {"location": "query", "fields": {"challenge_id": "{challenge_id}"}},
                    "success": {"json_path": "ok", "equals": True},
                    "result": {
                        "host_port": "data.address",
                        "expires_at": "data.expires_at",
                    },
                },
                "container_release": {
                    "method": "POST",
                    "path": "/api/container/release",
                    "params": {
                        "location": "json",
                        "fields": {"challenge_id": "{challenge_id}", "container_id": "{container_id}"},
                    },
                    "success": {"json_path": "ok", "equals": True},
                    "result": {"message": "msg"},
                },
            }
        )

    def _setup_routes(self) -> None:
        self.server.route(
            "POST",
            "/api/container/request",
            lambda req: {
                "ok": True,
                "msg": "created",
                "data": {
                    "container_id": "ctr-" + str(req["json"].get("challenge_id")),
                    "address": "10.0.0.5:31337",
                    "expires_at": "2099-01-01T00:00:00+00:00",
                },
            },
        )
        self.server.route(
            "GET",
            "/api/container/status",
            lambda req: {
                "ok": True,
                "data": {
                    "address": "10.0.0.5:31337",
                    "expires_at": "2099-01-01T00:00:00+00:00",
                },
            },
        )
        self.server.route(
            "POST",
            "/api/container/release",
            lambda req: {"ok": True, "msg": "released"},
        )

    def test_request_status_release_grant_idempotency_and_redaction(self) -> None:
        self._setup_routes()
        self.import_cookie()
        self.set_adapter(self._adapter())
        cid, cdir, _ = self.make_challenge(interaction="remote", name="dyn1")

        code, payload, raw, err = self.cli("container", "request", "--challenge", cid)
        self.assertEqual(code, 0, raw)
        self.assertTrue(payload["ok"])
        self.assertFalse(payload["reused"])
        self.assertTrue(payload["platform_request_sent"])
        cont = payload["container"]
        self.assertEqual(cont["host"], "10.0.0.5")
        self.assertEqual(cont["port"], 31337)
        self.assertEqual(cont["expires_at"], "2099-01-01T00:00:00+00:00")
        self.assertTrue(payload["grant"]["ok"])
        self.assertEqual(self.server.count("POST", "/api/container/request"), 1)
        req = self.server.requests_for("POST", "/api/container/request")[0]
        self.assertIn(SECRET_COOKIE, req["headers"].get("cookie", ""))
        self.assertEqual(req["json"]["challenge_id"], cid)

        # target-grant updated challenge status + events.
        st = common.read_status(self.cfg, cid)
        assert st is not None
        self.assertEqual(st["target"]["host"], "10.0.0.5")
        self.assertEqual(st["target"]["port"], 31337)
        self.assertIn(st["status"], ("queued",))
        # tracker file perms + no cookie
        cpath = self.platform_dir / "containers.json"
        self.assertEqual(stat.S_IMODE(cpath.stat().st_mode), 0o600)
        self.assertNotIn(SECRET_COOKIE, cpath.read_text(encoding="utf-8"))
        self.assertNotIn(SECRET_COOKIE, raw)
        self.assertNotIn(SECRET_COOKIE, err)
        self.assertNotIn(SECRET_COOKIE, self.actions_text())

        # Second request is idempotent: no additional HTTP call, same address.
        code, payload2, raw2, _ = self.cli("container", "request", "--challenge", cid)
        self.assertEqual(code, 0, raw2)
        self.assertTrue(payload2["reused"])
        self.assertFalse(payload2["platform_request_sent"])
        self.assertEqual(self.server.count("POST", "/api/container/request"), 1)
        self.assertEqual(payload2["container"]["host"], "10.0.0.5")

        # Status queries remote endpoint and reports slots.
        code, status_payload, raw3, _ = self.cli("container", "status", "--challenge", cid)
        self.assertEqual(code, 0, raw3)
        self.assertEqual(status_payload["slots"]["used"], 1)
        self.assertEqual(status_payload["slots"]["max"], 2)
        self.assertEqual(len(status_payload["active"]), 1)
        self.assertTrue(status_payload["remote"]["ok"])
        self.assertEqual(status_payload["remote"]["host"], "10.0.0.5")
        self.assertEqual(self.server.count("GET", "/api/container/status"), 1)

        # Release calls platform release + ops target-release.
        code, rel_payload, raw4, _ = self.cli("container", "release", "--challenge", cid)
        self.assertEqual(code, 0, raw4)
        self.assertTrue(rel_payload["ok"])
        self.assertTrue(rel_payload["released"])
        self.assertTrue(rel_payload["target_release"]["ok"])
        self.assertEqual(self.server.count("POST", "/api/container/release"), 1)
        st = common.read_status(self.cfg, cid)
        assert st is not None
        self.assertIsNone(st["target"])
        recs = json.loads((self.platform_dir / "containers.json").read_text(encoding="utf-8"))["containers"]
        self.assertEqual(recs[cid]["status"], "released")

        # Second release is idempotent.
        code, rel2, raw5, _ = self.cli("container", "release", "--challenge", cid)
        self.assertEqual(code, 0, raw5)
        self.assertTrue(rel2["already_released"])
        self.assertEqual(self.server.count("POST", "/api/container/release"), 1)

    def test_two_slot_limit_blocks_third_request(self) -> None:
        self._setup_routes()
        self.import_cookie()
        self.set_adapter(self._adapter())
        cids = [self.make_challenge(interaction="remote", name=f"slot{i}")[0] for i in range(3)]
        for cid in cids[:2]:
            code, payload, raw, _ = self.cli("container", "request", "--challenge", cid)
            self.assertEqual(code, 0, raw)
            self.assertTrue(payload["ok"])
        self.assertEqual(self.server.count("POST", "/api/container/request"), 2)
        self.assertFalse(common.challenge_dir(self.cfg, cids[2]).joinpath("target_request.json").exists())

        code, payload, raw, _ = self.cli("container", "request", "--challenge", cids[2])
        self.assertNotEqual(code, 0)
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["error"]["code"], "container_slot_limit")
        self.assertEqual(payload["error"]["details"]["max_slots"], 2)
        self.assertEqual(self.server.count("POST", "/api/container/request"), 2)
        st3 = common.read_status(self.cfg, cids[2])
        assert st3 is not None
        self.assertIsNone(st3["target"])

        # Release one slot -> third request succeeds.
        code, _, raw, _ = self.cli("container", "release", "--challenge", cids[0])
        self.assertEqual(code, 0, raw)
        code, payload, raw, _ = self.cli("container", "request", "--challenge", cids[2])
        self.assertEqual(code, 0, raw)
        self.assertTrue(payload["ok"])
        self.assertEqual(self.server.count("POST", "/api/container/request"), 3)

    def test_container_rejection_and_bad_address_errors(self) -> None:
        self.server.route(
            "POST",
            "/api/container/request",
            lambda req: {"ok": False, "msg": "quota exceeded"},
        )
        self.import_cookie()
        self.set_adapter(self._adapter())
        cid, _, _ = self.make_challenge(interaction="remote", name="rej")
        code, payload, raw, _ = self.cli("container", "request", "--challenge", cid)
        self.assertNotEqual(code, 0)
        self.assertEqual(payload["error"]["code"], "container_request_rejected")
        st = common.read_status(self.cfg, cid)
        assert st is not None
        self.assertIsNone(st["target"])
        cpath = self.platform_dir / "containers.json"
        store = json.loads(cpath.read_text(encoding="utf-8")) if cpath.exists() else {"containers": {}}
        self.assertEqual(store["containers"], {})

        self.server.route(
            "POST",
            "/api/container/request",
            lambda req: {"ok": True, "data": {"address": "no-address-here"}},
        )
        code, payload, raw, _ = self.cli("container", "request", "--challenge", cid)
        self.assertNotEqual(code, 0)
        self.assertEqual(payload["error"]["code"], "container_address_parse_failed")
        # No target granted on parse failure.
        st = common.read_status(self.cfg, cid)
        assert st is not None
        self.assertIsNone(st["target"])

    def test_non_remote_challenge_rejected(self) -> None:
        self.import_cookie()
        self.set_adapter(self._adapter())
        cid, _, _ = self.make_challenge(interaction="static", name="static1")
        code, payload, raw, _ = self.cli("container", "request", "--challenge", cid)
        self.assertNotEqual(code, 0)
        self.assertEqual(payload["error"]["code"], "not_remote_challenge")
        self.assertEqual(self.server.count("POST", "/api/container/request"), 0)


# ---------------------------------------------------------------------------
# Submit tests
# ---------------------------------------------------------------------------


class SubmitTests(PlatformBase):
    def _setup_flag_route(self) -> None:
        def handler(req: dict[str, Any]) -> dict[str, Any]:
            data = req["json"] or {}
            flag = str(data.get("flag") or "")
            if flag.startswith("flag{ok"):
                return {"ok": True, "msg": "accepted", "receipt_id": "r-123"}
            if "echo" in flag:
                cookie_header = req["headers"].get("cookie", "")
                return {"ok": False, "msg": f"bad cookie: {cookie_header}"}
            return {"ok": False, "msg": "wrong flag"}

        self.server.route("POST", "/api/flag/submit", handler)

    def _make_verified(self, name: str, flag: str, *, confidence: str = "high", verified: bool = True, needs_review: bool = False, status: str = "queued") -> str:
        cid, _, _ = self.make_challenge(category="web", name=name, interaction="static")
        item: dict[str, Any] = {
            "id": "main",
            "name": "main",
            "flag": flag,
            "verified": verified,
            "flag_confidence": confidence,
            "confidence": confidence,
        }
        if needs_review:
            item["needs_review"] = True
        self.set_flags(cid, [item], status=status)
        return cid

    def test_pending_eligibility_dry_run_apply_receipt_dedupe(self) -> None:
        self._setup_flag_route()
        self.import_cookie()
        self.set_adapter(self.flag_adapter())
        c_ok = self._make_verified("ok1", "flag{ok_one}")
        c_low = self._make_verified("low1", "flag{ok_low}", confidence="low")
        c_review = self._make_verified("rev1", "flag{ok_review}", needs_review=True, status="needs_review", )
        c_unver = self._make_verified("unv1", "flag{ok_unver}", verified=False)

        # Default safe mode / --dry-run must not send anything.
        for extra in ((), ("--dry-run",)):
            code, payload, raw, err = self.cli("submit-pending", *extra)
            self.assertEqual(code, 0, raw)
            self.assertEqual(payload["mode"], "dry_run")
            self.assertFalse(payload["apply"])
            self.assertFalse(payload["adapter_allow_auto_submit"])
            self.assertEqual(payload["summary"]["planned"], 1)
            self.assertFalse(payload["summary"]["apply"] if "apply" in payload["summary"] else False)
            self.assertEqual(len(payload["items"]), 1)
            self.assertEqual(payload["items"][0]["challenge_id"], c_ok)
            self.assertEqual(payload["items"][0]["verdict"], "planned")
            self.assertFalse(payload["items"][0]["sent"])
            skipped = {s["challenge_id"]: s["reasons"] for s in payload["skipped"]}
            self.assertIn("low_confidence", skipped[c_low])
            self.assertIn("needs_review", skipped[c_review])
            self.assertIn("not_locally_verified", skipped[c_unver])
            self.assertEqual(self.server.count("POST", "/api/flag/submit"), 0)
            self.assertFalse((self.platform_dir / "submissions.json").exists())
            self.assertFalse((self.state / "submissions.jsonl").exists())
            self.assertNotIn(SECRET_COOKIE, raw)
            self.assertNotIn(SECRET_COOKIE, err)

        # Doctor shows pending count = 1 and no cookie values.
        code, doc, raw, _ = self.cli("doctor")
        self.assertEqual(code, 0)
        self.assertEqual(doc["pending_submissions"]["count"], 1)
        self.assertNotIn(SECRET_COOKIE, raw)

        # --apply sends only the eligible verified high-confidence flag.
        code, payload, raw, err = self.cli("submit-pending", "--apply")
        self.assertEqual(code, 0, raw)
        self.assertEqual(payload["mode"], "apply")
        self.assertTrue(payload["apply"])
        self.assertEqual(payload["summary"]["sent"], 1)
        self.assertEqual(payload["summary"]["accepted"], 1)
        self.assertEqual(payload["summary"]["errors"], 0)
        item = payload["items"][0]
        self.assertEqual(item["challenge_id"], c_ok)
        self.assertTrue(item["accepted"])
        self.assertEqual(item["verdict"], "confirmed")
        self.assertTrue(item["recorded"])
        self.assertEqual(item["receipt"]["receipt_id"], "r-123")
        self.assertEqual(self.server.count("POST", "/api/flag/submit"), 1)
        posted = self.server.requests_for("POST", "/api/flag/submit")[0]
        self.assertEqual(posted["json"]["flag"], "flag{ok_one}")
        self.assertEqual(posted["json"]["challenge_id"], c_ok)
        self.assertIn(SECRET_COOKIE, posted["headers"].get("cookie", ""))

        # ops.py flag-result updated status + submissions ledger.
        st = common.read_status(self.cfg, c_ok)
        assert st is not None
        self.assertEqual(st["status"], "solved")
        self.assertTrue(st["flag_verified"])
        sub_records = common.read_jsonl(self.state / "submissions.jsonl")
        self.assertEqual(len(sub_records), 1)
        self.assertTrue(sub_records[0]["ok"])
        self.assertEqual(sub_records[0]["challenge_id"], c_ok)
        self.assertEqual(sub_records[0]["flag"], "flag{ok_one}")
        # Platform tracker stores only flag hash, never cookie.
        pstore = json.loads((self.platform_dir / "submissions.json").read_text(encoding="utf-8"))
        self.assertEqual(len(pstore["submissions"]), 1)
        self.assertTrue(pstore["submissions"][0]["accepted"])
        self.assertNotIn("flag", pstore["submissions"][0])
        self.assertNotIn(SECRET_COOKIE, raw)
        self.assertNotIn(SECRET_COOKIE, err)
        self.assertNotIn(SECRET_COOKIE, self.actions_text())
        self.assertEqual(stat.S_IMODE((self.platform_dir / "submissions.json").stat().st_mode), 0o600)

        # Second run dedupes: no additional HTTP POST.
        code, payload2, raw2, _ = self.cli("submit-pending", "--apply")
        self.assertEqual(code, 0, raw2)
        self.assertEqual(payload2["summary"]["sent"], 0)
        self.assertEqual(self.server.count("POST", "/api/flag/submit"), 1)
        skipped2 = {s["challenge_id"]: s["reasons"] for s in payload2["skipped"]}
        self.assertIn("already_submitted_ok", skipped2[c_ok])

    def test_rejected_flag_records_fail_and_is_deduped(self) -> None:
        self._setup_flag_route()
        self.import_cookie()
        self.set_adapter(self.flag_adapter())
        cid = self._make_verified("bad1", "flag{bad_one}")

        code, payload, raw, err = self.cli("submit", "--challenge", cid, "--flag", "flag{bad_one}", "--apply")
        self.assertEqual(code, 0, raw)
        self.assertTrue(payload["ok"])
        item = payload["item"]
        self.assertTrue(item["sent"])
        self.assertFalse(item["accepted"])
        self.assertEqual(item["verdict"], "rejected")
        self.assertTrue(item["recorded"])
        self.assertEqual(item["receipt"]["message"], "wrong flag")
        st = common.read_status(self.cfg, cid)
        assert st is not None
        self.assertEqual(st["flags"][0]["platform_status"], "fail")
        self.assertFalse(st["flags"][0]["verified"])
        self.assertEqual(st["status"], "stuck")
        subs = common.read_jsonl(self.state / "submissions.jsonl")
        self.assertEqual(len(subs), 1)
        self.assertFalse(subs[0]["ok"])
        self.assertIn("wrong flag", subs[0]["reason"])
        self.assertNotIn(SECRET_COOKIE, raw)
        self.assertNotIn(SECRET_COOKIE, err)

        # Dedupe failed submission by default.
        code, payload2, raw2, _ = self.cli("submit-pending", "--apply")
        self.assertEqual(code, 0, raw2)
        self.assertEqual(payload2["summary"]["sent"], 0)
        skipped2 = {s["challenge_id"]: s["reasons"] for s in payload2["skipped"]}
        self.assertIn("already_submitted_fail", skipped2[cid])
        self.assertEqual(self.server.count("POST", "/api/flag/submit"), 1)

    def test_explicit_submit_enforces_eligibility_unless_force(self) -> None:
        self._setup_flag_route()
        self.import_cookie()
        self.set_adapter(self.flag_adapter())
        c_low = self._make_verified("lowx", "flag{ok_lowx}", confidence="low")
        code, payload, raw, _ = self.cli("submit", "--challenge", c_low, "--flag", "flag{ok_lowx}", "--apply")
        self.assertNotEqual(code, 0)
        self.assertEqual(payload["error"]["code"], "flag_not_eligible")
        self.assertIn("low_confidence", payload["error"]["reasons"])
        self.assertEqual(self.server.count("POST", "/api/flag/submit"), 0)

        # --force + --dry-run plans without sending.
        code, payload, raw, _ = self.cli("submit", "--challenge", c_low, "--flag", "flag{ok_lowx}", "--force", "--dry-run")
        self.assertEqual(code, 0, raw)
        self.assertEqual(payload["mode"], "dry_run")
        self.assertEqual(payload["item"]["verdict"], "planned")
        self.assertEqual(self.server.count("POST", "/api/flag/submit"), 0)

    def test_adapter_allow_auto_submit_enables_send_without_apply(self) -> None:
        self._setup_flag_route()
        self.import_cookie()
        self.set_adapter(self.flag_adapter(allow_auto_submit=True))
        cid = self._make_verified("auto1", "flag{ok_auto}")
        code, payload, raw, _ = self.cli("submit-pending")
        self.assertEqual(code, 0, raw)
        self.assertEqual(payload["mode"], "adapter_auto")
        self.assertTrue(payload["apply"])
        self.assertTrue(payload["adapter_allow_auto_submit"])
        self.assertEqual(payload["summary"]["sent"], 1)
        self.assertEqual(payload["items"][0]["accepted"], True)
        self.assertEqual(self.server.count("POST", "/api/flag/submit"), 1)
        # --dry-run still overrides adapter auto mode.
        cid2 = self._make_verified("auto2", "flag{ok_auto2}")
        code, payload2, raw2, _ = self.cli("submit-pending", "--dry-run")
        self.assertEqual(code, 0, raw2)
        self.assertEqual(payload2["mode"], "dry_run")
        self.assertEqual(payload2["summary"]["sent"], 0)
        self.assertEqual(self.server.count("POST", "/api/flag/submit"), 1)

    def test_failure_receipt_echoing_cookie_is_redacted_everywhere(self) -> None:
        self._setup_flag_route()
        self.import_cookie()
        self.set_adapter(self.flag_adapter())
        cid = self._make_verified("echo1", "flag{echo_cookie}")
        code, payload, raw, err = self.cli("submit", "--challenge", cid, "--flag", "flag{echo_cookie}", "--apply")
        self.assertEqual(code, 0, raw)
        self.assertFalse(payload["item"]["accepted"])
        self.assertEqual(payload["item"]["verdict"], "rejected")
        for blob_name, blob in (
            ("stdout", raw),
            ("stderr", err),
            ("actions", self.actions_text()),
            ("platform_submissions", (self.platform_dir / "submissions.json").read_text(encoding="utf-8")),
            ("ops_submissions", (self.state / "submissions.jsonl").read_text(encoding="utf-8")),
        ):
            self.assertNotIn(SECRET_COOKIE, blob, f"cookie leaked in {blob_name}")
            self.assertNotIn(SECRET_COOKIE2, blob, f"cookie leaked in {blob_name}")
        self.assertIn("[REDACTED]", raw)


class CSRFAndErrorTests(PlatformBase):
    def _csrf_adapter(self, base_url: str | None = None) -> dict[str, Any]:
        return self.base_adapter(
            {
                "flag_submit": {
                    "method": "POST",
                    "path": "/api/flag/submit",
                    "params": {
                        "location": "json",
                        "fields": {"challenge_id": "{challenge_id}", "flag": "{flag}"},
                    },
                    "success": {"json_path": "ok", "equals": True},
                    "result": {"message": "msg", "receipt_id": "receipt_id"},
                }
            },
            base_url=base_url or self.server.base_url,
            auth={
                "use_cookie": True,
                "csrf": {
                    "enabled": True,
                    "header": "X-CSRF-Token",
                    "fetch": {
                        "method": "GET",
                        "path": "/api/csrf",
                        "extract": {"from": "json", "path": "data.csrf"},
                    },
                    "refresh_on_status": [401, 403],
                },
            },
        )

    def test_csrf_refresh_once_and_token_not_leaked(self) -> None:
        state = {"n": 0, "issued": None, "posts": 0}

        def csrf_route(req: dict[str, Any]) -> dict[str, Any]:
            state["n"] += 1
            token = f"CSRF_TOKEN_SECRET_{state['n']}_abcdef"
            state["issued"] = token
            return {"ok": True, "data": {"csrf": token}}

        def submit_route(req: dict[str, Any]) -> dict[str, Any]:
            state["posts"] += 1
            if state["posts"] == 1:
                return (403, {"Content-Type": "application/json"}, {"ok": False, "msg": "token expired"})
            token = req["headers"].get("x-csrf-token")
            if token != state["issued"]:
                return (403, {"Content-Type": "application/json"}, {"ok": False, "msg": "still invalid"})
            return {"ok": True, "msg": "accepted", "receipt_id": "csrf-r1"}

        self.server.route("GET", "/api/csrf", csrf_route)
        self.server.route("POST", "/api/flag/submit", submit_route)
        self.import_cookie()
        self.set_adapter(self._csrf_adapter())
        cid, _, _ = self.make_challenge(category="web", name="csrf1", interaction="static")
        self.set_flags(
            cid,
            [{"id": "main", "name": "main", "flag": "flag{ok_csrf}", "verified": True, "flag_confidence": "high"}],
        )

        code, payload, raw, err = self.cli("submit", "--challenge", cid, "--flag", "flag{ok_csrf}", "--apply")
        self.assertEqual(code, 0, raw)
        self.assertTrue(payload["ok"])
        item = payload["item"]
        self.assertTrue(item["sent"])
        self.assertTrue(item["accepted"])
        self.assertEqual(item["verdict"], "confirmed")
        self.assertEqual(self.server.count("GET", "/api/csrf"), 2)
        self.assertEqual(self.server.count("POST", "/api/flag/submit"), 2)
        self.assertTrue(item["request"]["csrf_refreshed"])
        self.assertEqual(item["request"]["attempts"], 2)
        # CSRF tokens never leak in output/audit/state.
        for blob in (raw, err, self.actions_text(), (self.platform_dir / "submissions.json").read_text(encoding="utf-8")):
            self.assertNotIn("CSRF_TOKEN_SECRET_", blob)
            self.assertNotIn(SECRET_COOKIE, blob)

    def test_csrf_still_forbidden_needs_human_and_does_not_record_fail(self) -> None:
        self.server.route("GET", "/api/csrf", lambda req: {"ok": True, "data": {"csrf": "CSRF_TOKEN_SECRET_static_123"}})
        self.server.route(
            "POST",
            "/api/flag/submit",
            lambda req: (403, {"Content-Type": "application/json"}, {"ok": False, "msg": "please sign in"}),
        )
        self.import_cookie()
        self.set_adapter(self._csrf_adapter())
        cid, _, _ = self.make_challenge(category="web", name="csrf2", interaction="static")
        self.set_flags(
            cid,
            [{"id": "main", "name": "main", "flag": "flag{ok_csrf2}", "verified": True, "flag_confidence": "high"}],
        )
        code, payload, raw, err = self.cli("submit", "--challenge", cid, "--flag", "flag{ok_csrf2}", "--apply")
        self.assertNotEqual(code, 0)
        self.assertFalse(payload["ok"])
        item = payload["item"]
        self.assertFalse(item["accepted"])
        self.assertFalse(item["recorded"])
        self.assertEqual(item["verdict"], "needs_human")
        self.assertTrue(item["needs_human"])
        self.assertEqual(item["error"]["code"], "platform_auth_or_challenge_required")
        self.assertEqual(self.server.count("GET", "/api/csrf"), 2)
        self.assertEqual(self.server.count("POST", "/api/flag/submit"), 2)
        self.assertFalse((self.state / "submissions.jsonl").exists())
        st = common.read_status(self.cfg, cid)
        assert st is not None
        self.assertTrue(st["flags"][0]["verified"])
        for blob in (raw, err, self.actions_text()):
            self.assertNotIn("CSRF_TOKEN_SECRET_", blob)
            self.assertNotIn(SECRET_COOKIE, blob)

    def test_non_json_response_clear_error(self) -> None:
        self.server.route("POST", "/api/flag/submit", lambda req: (200, {"Content-Type": "text/html"}, "<html>login page</html>"))
        self.import_cookie()
        self.set_adapter(self.flag_adapter())
        cid, _, _ = self.make_challenge(category="web", name="html1", interaction="static")
        self.set_flags(
            cid,
            [{"id": "main", "name": "main", "flag": "flag{ok_html}", "verified": True, "flag_confidence": "high"}],
        )
        code, payload, raw, err = self.cli("submit", "--challenge", cid, "--flag", "flag{ok_html}", "--apply")
        self.assertNotEqual(code, 0)
        self.assertFalse(payload["ok"])
        item = payload["item"]
        self.assertEqual(item["verdict"], "error")
        self.assertTrue(item["needs_human"])
        self.assertFalse(item["recorded"])
        # HTML login page is classified as auth/challenge or invalid JSON; either
        # is a clear needs_human error and never records a fail receipt.
        self.assertIn(item["error"]["code"], ("platform_auth_or_challenge_required", "invalid_json_response"))
        self.assertTrue(item["error"]["message"])
        self.assertFalse((self.state / "submissions.jsonl").exists())
        self.assertNotIn(SECRET_COOKIE, raw)
        self.assertNotIn(SECRET_COOKIE, err)

    def test_network_error_is_json_and_does_not_crash(self) -> None:
        self.import_cookie()
        # Port 1 on localhost is closed -> connection refused immediately.
        self.set_adapter(self.flag_adapter(base_url="http://127.0.0.1:1"))
        cid, _, _ = self.make_challenge(category="web", name="net1", interaction="static")
        self.set_flags(
            cid,
            [{"id": "main", "name": "main", "flag": "flag{ok_net}", "verified": True, "flag_confidence": "high"}],
        )
        code, payload, raw, err = self.cli("submit", "--challenge", cid, "--flag", "flag{ok_net}", "--apply")
        self.assertNotEqual(code, 0)
        self.assertFalse(payload["ok"])
        item = payload["item"]
        self.assertEqual(item["verdict"], "error")
        self.assertFalse(item["recorded"])
        self.assertTrue(item["needs_human"])
        self.assertEqual(item["error"]["code"], "network_error")
        self.assertNotIn(SECRET_COOKIE, raw)
        self.assertNotIn(SECRET_COOKIE, err)
        self.assertNotIn(SECRET_COOKIE, self.actions_text())
        self.assertFalse((self.state / "submissions.jsonl").exists())


class PendingAliasAndIsolationTests(PlatformBase):
    def test_submit_pending_and_from_ledger_aliases_dry_run(self) -> None:
        self.import_cookie()
        self.set_adapter(self.flag_adapter())
        cid = self.make_challenge(category="web", name="alias1", interaction="static")[0]
        self.set_flags(
            cid,
            [{"id": "main", "name": "main", "flag": "flag{ok_alias}", "verified": True, "flag_confidence": "high"}],
        )
        for args in (
            ("submit", "--pending", "--dry-run"),
            ("submit", "--from-ledger", "--dry-run"),
            ("submit", "--challenge", cid, "--dry-run"),
        ):
            code, payload, raw, err = self.cli(*args)
            self.assertEqual(code, 0, raw)
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["mode"], "dry_run")
            self.assertEqual(payload["summary"]["planned"], 1)
            self.assertNotIn(SECRET_COOKIE, raw)
            self.assertEqual(self.server.count("POST", "/api/flag/submit"), 0)

    def test_worker_sandbox_masks_host_platform_dir(self) -> None:
        self.import_cookie()
        cid, cdir, st = self.make_challenge(category="web", name="mask1", interaction="static")
        cmd, name, image = worker.build_sandbox_command(self.cfg, cid, st, "prompt")
        plat = (self.platform_dir).resolve()
        tmpfs_args = [cmd[i + 1] for i, a in enumerate(cmd) if a == "--tmpfs"]
        self.assertTrue(
            any(a.startswith(f"{plat}:") and "mode=000" in a for a in tmpfs_args),
            f"platform dir not masked in sandbox cmd: {tmpfs_args}",
        )
        mounts = [cmd[i + 1] for i, a in enumerate(cmd) if a == "-v"]
        joined = " ".join(mounts)
        # The secret file itself is never mounted into the sandbox.
        self.assertNotIn("cookies.json", joined)
        self.assertIn(f"{(self.state).resolve()}:{(self.state).resolve()}:rw", mounts)


class SyncTests(PlatformBase):
    def test_sync_combines_pending_and_container_status(self) -> None:
        self.import_cookie()
        self.set_adapter(self.flag_adapter())
        cid = self.make_challenge(category="web", name="sync1", interaction="static")[0]
        self.set_flags(
            cid,
            [{"id": "main", "name": "main", "flag": "flag{ok_sync}", "verified": True, "flag_confidence": "high"}],
        )
        code, payload, raw, err = self.cli("sync", "--dry-run")
        self.assertEqual(code, 0, raw)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["mode"], "dry_run")
        self.assertEqual(payload["submissions"]["summary"]["planned"], 1)
        self.assertEqual(payload["containers"]["slots"]["max"], 2)
        self.assertIn("active", payload["containers"])
        self.assertNotIn(SECRET_COOKIE, raw)
        self.assertNotIn(SECRET_COOKIE, err)
        self.assertNotIn(SECRET_COOKIE, self.actions_text())


if __name__ == "__main__":
    unittest.main()
