#!/usr/bin/env python3
"""Long-lived supervisor ("总管") agent for the CTF harness.

The supervisor is an advisory / human-interaction layer built on a persistent
pi RPC session. It is deliberately *not* on the critical path: coordinator and
workers keep running if the supervisor crashes, is slow, or is not started.

State changes are only made through ``ops.py`` (invoked by the model via bash)
or read via coordinator/ops CLIs. This module never edits challenge
``status.json`` files.

Runtime files under ``state/supervisor/`` (all overridable in cfg):
  - inbox.jsonl      human messages appended by the dashboard / operators
  - chat.jsonl       human <-> supervisor <-> system transcript
  - decisions.jsonl  audit log of each wake / judgement / action
  - status.json      heartbeat + RPC/session status for the dashboard
  - cursor.json      events.jsonl byte cursor (avoid duplicate processing)
  - system_prompt.md rendered prompts/supervisor.md with concrete paths
  - pi-sessions/     persisted pi RPC session (resumed after restart)
  - pi-stderr.log    pi stderr diagnostics (never parsed as protocol)
"""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import json
import os
import queue
import re
import signal
import subprocess
import sys
import threading
import time
import traceback
from collections import deque
from pathlib import Path
from typing import Any

HARNESS_DIR = Path(__file__).resolve().parent
REPO_ROOT = HARNESS_DIR.parent
DEFAULT_CONFIG_PATH = HARNESS_DIR / "config.toml"

if str(HARNESS_DIR) not in sys.path:
    sys.path.insert(0, str(HARNESS_DIR))

from common import (  # noqa: E402
    append_jsonl,
    atomic_write_json,
    load_config,
    now_iso,
    parse_iso,
    path_cfg,
    resolve_path,
)

# Events that are worth waking the supervisor for by default.
DEFAULT_WAKE_EVENTS = {
    "challenge_created",
    "challenge_added",
    "challenge_finalized",
    "challenge_requeued",
    "challenge_updated_by_ops",
    "challenge_abandoned",
    "worker_spawned",
    "worker_started",
    "worker_finished",
    "worker_stalled",
    "worker_killed",
    "worker_stopped_by_ops",
    "worker_adopted",
    "worker_recovered_stale",
    "flag_verified",
    "flag_rejected",
    "flag_submission_result",
    "waiting_target",
    "target_requested",
    "target_granted",
    "target_released_by_ops",
    "target_released",
    "target_acquire_denied",
    "container_acquired",
    "container_released",
    "container_expired",
    "container_denied",
    "container_lease_renewed",
    "human_note",
    "consult_request_created",
    "consult_response",
    "consult_answered",
    "coordinator_shutdown",
}

SYSTEM_PROMPT_FALLBACK = """# 总管 Supervisor

你是 CTF harness 的总管（supervisor），负责全局判断、异常发现与人机交互。
你不在关键路径上：coordinator/worker 会独立运行。

## 能力边界
- 只能通过 `python3 {ops_path} --config {config_path} <subcommand>` 修改状态：
  requeue / note / set / abandon / stop / pending。
- 可以运行 `python3 {coordinator_path} --config {config_path} board --json` 或
  `python3 {harness_dir}/intake.py --list` 读取状态。
- 可以用 read/grep/find/ls 查看 notes/activity 摘要。
- 禁止直接编辑 status.json，禁止自称已验证 flag，禁止编造靶机地址，
  禁止运行额外 pi 实例，禁止删除/修改文件，禁止把完整题目/flag/靶机地址发到外部。
- 工具集：read,bash,grep,find,ls；工作目录是仓库根目录。

## 回复格式（中文，简洁，面向队友）
## 全局判断
...
## 发现的异常
- ...
## 已执行动作
- ...
## 需要人工处理
- ...（没有则写“无”）
"""


# ---------------------------------------------------------------------------
# Path / config helpers (shared with dashboard.py)
# ---------------------------------------------------------------------------


def supervisor_paths(cfg: dict[str, Any]) -> dict[str, Path]:
    """Resolve supervisor runtime paths from cfg with state_dir defaults."""
    sup = cfg.get("supervisor") if isinstance(cfg.get("supervisor"), dict) else {}
    state_dir = path_cfg(cfg, "state_dir")
    base = state_dir / "supervisor"

    def pick(key: str, default: Path) -> Path:
        raw = sup.get(key)
        if raw:
            return resolve_path(cfg, str(raw))
        return default

    return {
        "base_dir": base,
        "inbox_path": pick("inbox_path", base / "inbox.jsonl"),
        "chat_path": pick("chat_path", base / "chat.jsonl"),
        "decisions_path": pick("decisions_path", base / "decisions.jsonl"),
        "session_dir": pick("session_dir", base / "pi-sessions"),
        "status_path": pick("status_path", base / "status.json"),
        "cursor_path": pick("cursor_path", base / "cursor.json"),
        "system_prompt_path": pick("system_prompt_path", base / "system_prompt.md"),
        "stderr_log": pick("stderr_log", base / "pi-stderr.log"),
        "lock_path": pick("lock_path", base / "supervisor.lock"),
    }


def _clean_env(cfg: dict[str, Any]) -> dict[str, str]:
    """Strip inherited PI_* / agent env so nested RPC sessions stay isolated."""
    env = dict(os.environ)
    for key in list(env):
        if key in (
            "AI_AGENT",
            "PI_SESSION_ID",
            "PI_SESSION_FILE",
            "PI_PROVIDER",
            "PI_MODEL",
            "PI_REASONING_LEVEL",
            "PI_CODING_AGENT",
        ) or key.startswith("PI_"):
            env.pop(key, None)
    env["PI_OFFLINE"] = "1"
    env["PI_SKIP_VERSION_CHECK"] = "1"
    env["PI_TELEMETRY"] = "0"
    proxy = cfg.get("proxy") or {}
    if proxy.get("http"):
        env["HTTP_PROXY"] = proxy["http"]
        env["http_proxy"] = proxy["http"]
    if proxy.get("https"):
        env["HTTPS_PROXY"] = proxy["https"]
        env["https_proxy"] = proxy["https"]
    return env


def _tail_jsonl(path: Path, max_lines: int) -> list[dict[str, Any]]:
    """Read at most max_lines JSON objects from the tail of a JSONL file."""
    if max_lines <= 0 or not path.is_file():
        return []
    try:
        size = path.stat().st_size
    except OSError:
        return []
    if size <= 0:
        return []
    read_size = min(size, 256 * 1024)
    lines: list[bytes] = []
    while True:
        try:
            with path.open("rb") as f:
                f.seek(max(0, size - read_size))
                data = f.read(read_size)
        except OSError:
            return []
        if read_size < size:
            nl = data.find(b"\n")
            lines = data[nl + 1 :].splitlines() if nl != -1 else []
        else:
            lines = data.splitlines()
        if len(lines) >= max_lines or read_size >= size or read_size >= 4 * 1024 * 1024:
            break
        read_size = min(size, read_size * 2, 4 * 1024 * 1024)
    out: list[dict[str, Any]] = []
    for raw in lines[-max_lines:]:
        line = raw.decode("utf-8", "replace").strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        if isinstance(obj, dict):
            out.append(obj)
    return out


def _read_json_file(path: Path) -> Any:
    try:
        with path.open("r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def _truncate(text: Any, limit: int) -> str:
    if text is None:
        return ""
    if not isinstance(text, str):
        try:
            text = json.dumps(text, ensure_ascii=False)
        except Exception:
            text = str(text)
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 1)] + "…"


def _format_args(args: Any, limit: int = 900) -> str:
    if isinstance(args, dict) and "command" in args and len(args) == 1:
        return _truncate(str(args.get("command")), limit)
    return _truncate(args, limit)


def _extract_message_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for block in content:
            if isinstance(block, str):
                parts.append(block)
            elif isinstance(block, dict):
                if block.get("type") == "text" and isinstance(block.get("text"), str):
                    parts.append(block["text"])
                elif isinstance(block.get("text"), str) and not block.get("type"):
                    parts.append(block["text"])
        return "".join(parts)
    if isinstance(content, dict) and isinstance(content.get("text"), str):
        return content["text"]
    return ""


def _run_script(
    script: Path,
    config_path: Path,
    args: list[str],
    timeout: float = 20.0,
) -> dict[str, Any]:
    cmd = [sys.executable, str(script), "--config", str(config_path), *args]
    if not script.is_file():
        return {"ok": False, "error": f"script not found: {script}", "command": cmd}
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            cwd=str(REPO_ROOT),
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"timeout after {timeout}s", "command": cmd}
    except Exception as exc:
        return {"ok": False, "error": str(exc), "command": cmd}
    data: Any = None
    stdout = (proc.stdout or "").strip()
    if stdout:
        try:
            data = json.loads(stdout)
        except Exception:
            data = None
    if proc.returncode != 0:
        err = (proc.stderr or "").strip() or stdout[:500] or f"exit {proc.returncode}"
        return {
            "ok": False,
            "error": err,
            "returncode": proc.returncode,
            "stdout": proc.stdout,
            "stderr": proc.stderr,
            "data": data,
            "command": cmd,
        }
    return {
        "ok": True,
        "returncode": proc.returncode,
        "stdout": proc.stdout,
        "stderr": proc.stderr,
        "data": data,
        "command": cmd,
    }


# ---------------------------------------------------------------------------
# RPC protocol client
# ---------------------------------------------------------------------------


class RPCError(RuntimeError):
    pass


class RPCProcessError(RPCError):
    pass


class RPCCommandError(RPCError):
    pass


class RPCTimeout(RPCError):
    pass


class RPCBusy(RPCError):
    pass


class TurnResult:
    def __init__(
        self,
        text: str = "",
        *,
        aborted: bool = False,
        tool_calls: list[dict[str, Any]] | None = None,
        usage: dict[str, Any] | None = None,
        disposition: str | None = None,
    ):
        self.text = text
        self.aborted = aborted
        self.tool_calls = tool_calls or []
        self.usage = usage
        self.disposition = disposition

    def as_dict(self) -> dict[str, Any]:
        return {
            "text": self.text,
            "aborted": self.aborted,
            "tool_calls": self.tool_calls,
            "usage": self.usage,
            "disposition": self.disposition,
        }


class _Turn:
    def __init__(self) -> None:
        self.settled = threading.Event()
        self.text = ""
        self.stream = ""
        self.aborted = False
        self.error: str | None = None
        self.tool_calls: list[dict[str, Any]] = []
        self.usage: dict[str, Any] | None = None


class SupervisorRPC:
    """Strict JSONL client for ``pi --mode rpc`` (one active prompt at a time)."""

    def __init__(
        self,
        cmd: list[str],
        *,
        cwd: str,
        env: dict[str, str],
        stderr_path: Path,
        handshake_timeout: float = 15.0,
    ):
        self.cmd = cmd
        self.cwd = cwd
        self.env = env
        self.stderr_path = stderr_path
        self.handshake_timeout = handshake_timeout
        self.proc: subprocess.Popen[bytes] | None = None
        self.state: dict[str, Any] = {}
        self._stderr_fh = None
        self._reader: threading.Thread | None = None
        self._lock = threading.Lock()
        self._write_lock = threading.Lock()
        self._prompt_lock = threading.Lock()
        self._pending: dict[str, queue.Queue[dict[str, Any]]] = {}
        self._turn: _Turn | None = None
        self._seq = 0
        self._stopping = False

    def is_alive(self) -> bool:
        proc = self.proc
        return proc is not None and proc.poll() is None

    def _next_id(self, prefix: str = "req") -> str:
        with self._lock:
            self._seq += 1
            n = self._seq
        return f"{prefix}-{n}"

    def start(self) -> None:
        self.stderr_path.parent.mkdir(parents=True, exist_ok=True)
        self._stderr_fh = self.stderr_path.open("ab", buffering=0)
        self._stopping = False
        self.proc = subprocess.Popen(
            self.cmd,
            cwd=self.cwd,
            env=self.env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=self._stderr_fh,
            start_new_session=True,
            bufsize=0,
        )
        self._reader = threading.Thread(
            target=self._reader_loop, name="supervisor-rpc-reader", daemon=True
        )
        self._reader.start()

    def handshake(self) -> dict[str, Any]:
        rec = self.send_command({"type": "get_state"}, timeout=self.handshake_timeout)
        data = rec.get("data")
        self.state = data if isinstance(data, dict) else {}
        return self.state

    def _reader_loop(self) -> None:
        proc = self.proc
        if proc is None or proc.stdout is None:
            return
        try:
            while True:
                raw = proc.stdout.readline()
                if not raw:
                    break
                line = raw.rstrip(b"\r\n")
                if not line:
                    continue
                try:
                    rec = json.loads(line.decode("utf-8", "replace"))
                except Exception:
                    continue
                if isinstance(rec, dict):
                    self._handle_record(rec)
        except Exception:
            pass
        finally:
            proc.poll()
            err = f"pi rpc process exited (returncode={proc.returncode})"
            with self._lock:
                pending = list(self._pending.values())
                self._pending.clear()
                turn = self._turn
            for q in pending:
                with contextlib.suppress(queue.Full):
                    q.put_nowait({"type": "__closed__", "error": err})
            if turn is not None and not turn.settled.is_set():
                turn.error = err
                turn.settled.set()

    def _handle_record(self, rec: dict[str, Any]) -> None:
        rtype = rec.get("type")
        if rtype == "response":
            rid = rec.get("id")
            if rid is not None:
                with self._lock:
                    q = self._pending.get(str(rid))
                if q is not None:
                    with contextlib.suppress(queue.Full):
                        q.put_nowait(rec)
            return
        with self._lock:
            turn = self._turn
        if turn is None:
            return
        if rtype == "message_update":
            event = rec.get("assistantMessageEvent")
            if isinstance(event, dict) and event.get("type") == "text_delta":
                turn.stream += str(event.get("delta") or "")
            if isinstance(rec.get("usage"), dict):
                turn.usage = rec.get("usage")
        elif rtype == "message_end":
            msg = rec.get("message")
            if isinstance(msg, dict) and msg.get("role") == "assistant":
                text = _extract_message_text(msg.get("content"))
                if text.strip():
                    turn.text = text
                if isinstance(msg.get("usage"), dict):
                    turn.usage = msg.get("usage")
        elif rtype == "tool_execution_start":
            name = str(rec.get("toolName") or rec.get("tool") or "tool")
            args = rec.get("args")
            summary = _format_args(args)
            turn.tool_calls.append(
                {
                    "tool": name,
                    "args": args if isinstance(args, dict) else {"value": args},
                    "summary": summary,
                }
            )
        elif rtype == "agent_settled":
            turn.aborted = bool(rec.get("aborted"))
            if not turn.text and turn.stream:
                turn.text = turn.stream
            turn.settled.set()

    def send_command(self, payload: dict[str, Any], timeout: float) -> dict[str, Any]:
        proc = self.proc
        if proc is None or proc.poll() is not None or proc.stdin is None:
            raise RPCProcessError("pi rpc process is not running")
        cmd = dict(payload)
        cid = str(cmd.get("id") or self._next_id(str(cmd.get("type") or "req")))
        cmd["id"] = cid
        q: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=4)
        with self._lock:
            self._pending[cid] = q
        try:
            raw = (json.dumps(cmd, ensure_ascii=False) + "\n").encode("utf-8")
            with self._write_lock:
                proc.stdin.write(raw)
                proc.stdin.flush()
        except Exception as exc:
            with self._lock:
                self._pending.pop(cid, None)
            raise RPCProcessError(f"failed to write RPC command: {exc}") from exc
        try:
            rec = q.get(timeout=max(0.05, float(timeout)))
        except queue.Empty:
            raise RPCTimeout(f"RPC command {cmd.get('type')} timed out after {timeout}s")
        finally:
            with self._lock:
                self._pending.pop(cid, None)
        if rec.get("type") == "__closed__":
            raise RPCProcessError(str(rec.get("error") or "pi rpc process closed"))
        if not rec.get("success"):
            raise RPCCommandError(
                f"RPC command {rec.get('command') or cmd.get('type')} failed: "
                f"{rec.get('error') or 'unknown error'}"
            )
        return rec

    def prompt_and_wait(
        self,
        message: str,
        *,
        timeout: float,
        abort_grace: float = 5.0,
    ) -> TurnResult:
        if not self._prompt_lock.acquire(blocking=False):
            raise RPCBusy("supervisor is already handling another wake")
        try:
            deadline = time.monotonic() + max(0.1, float(timeout))
            turn = _Turn()
            with self._lock:
                self._turn = turn
            try:
                resp = self.send_command(
                    {"type": "prompt", "message": message},
                    timeout=min(30.0, max(0.1, deadline - time.monotonic())),
                )
                disposition = (resp.get("data") or {}).get("disposition")
                if disposition == "handled":
                    return TurnResult(
                        text="", tool_calls=list(turn.tool_calls), disposition=disposition
                    )
                remaining = max(0.05, deadline - time.monotonic())
                if not turn.settled.wait(timeout=remaining):
                    self._abort_turn(turn, abort_grace)
                    raise RPCTimeout(f"supervisor prompt timed out after {timeout}s")
                if turn.error:
                    raise RPCProcessError(turn.error)
                return TurnResult(
                    text=(turn.text or turn.stream).strip(),
                    aborted=turn.aborted,
                    tool_calls=list(turn.tool_calls),
                    usage=turn.usage,
                    disposition=disposition,
                )
            finally:
                with self._lock:
                    if self._turn is turn:
                        self._turn = None
        finally:
            self._prompt_lock.release()

    def _abort_turn(self, turn: _Turn, grace: float) -> None:
        with contextlib.suppress(Exception):
            self.send_command({"type": "abort"}, timeout=max(0.1, grace))
        if not turn.settled.wait(timeout=max(0.05, grace)):
            self.stop(grace=max(0.2, grace))
        elif not self.is_alive():
            self.stop(grace=0.2)

    def stop(self, grace: float = 2.0) -> None:
        self._stopping = True
        proc = self.proc
        if proc is None:
            return
        with contextlib.suppress(Exception):
            if proc.stdin is not None:
                proc.stdin.close()
        if proc.poll() is None:
            try:
                proc.wait(timeout=max(0.1, grace))
            except subprocess.TimeoutExpired:
                with contextlib.suppress(Exception):
                    os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
                try:
                    proc.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    with contextlib.suppress(Exception):
                        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                    with contextlib.suppress(Exception):
                        proc.wait(timeout=1.5)
        with contextlib.suppress(Exception):
            if proc.stdout is not None:
                proc.stdout.close()
        if self._reader is not None:
            self._reader.join(timeout=1.0)
        if self._stderr_fh is not None:
            with contextlib.suppress(Exception):
                self._stderr_fh.close()
            self._stderr_fh = None
        self.proc = None


# ---------------------------------------------------------------------------
# Supervisor orchestration
# ---------------------------------------------------------------------------


class Supervisor:
    def __init__(
        self,
        cfg: dict[str, Any],
        *,
        config_path: str | None = None,
        ops_path: str | None = None,
        coordinator_path: str | None = None,
    ):
        self.cfg = cfg
        self.config_path = Path(
            config_path or cfg.get("_config_path") or DEFAULT_CONFIG_PATH
        ).resolve()
        self.sup = dict(cfg.get("supervisor") or {})
        pi_cfg = cfg.get("pi") or {}
        self.enabled = bool(self.sup.get("enabled", True))
        self.paths = supervisor_paths(cfg)

        self.provider = str(self.sup.get("provider") or pi_cfg.get("provider") or "")
        self.model = str(self.sup.get("model") or pi_cfg.get("model") or "")
        self.thinking = str(self.sup.get("thinking") or pi_cfg.get("thinking") or "")
        self.executable = str(
            self.sup.get("executable") or pi_cfg.get("executable") or "pi"
        )
        self.extra_args = [str(x) for x in (self.sup.get("extra_args") or [])]

        self.patrol_interval = float(self.sup.get("patrol_interval_sec", 300) or 0)
        self.max_events = max(1, int(self.sup.get("max_events_per_wake", 50) or 50))
        self.poll_interval = max(0.05, float(self.sup.get("poll_interval_sec", 1.0) or 1.0))
        self.timeout = max(0.2, float(self.sup.get("timeout_sec", 240) or 240))
        self.abort_grace = max(0.1, float(self.sup.get("abort_grace_sec", 10) or 10))
        self.restart_backoff = max(0.0, float(self.sup.get("restart_backoff_sec", 2) or 0))
        self.restart_backoff_max = max(
            self.restart_backoff, float(self.sup.get("restart_backoff_max_sec", 60) or 60)
        )
        self.heartbeat_interval = max(
            0.1, float(self.sup.get("heartbeat_interval_sec", 2) or 2)
        )
        self.max_wake_retries = max(0, int(self.sup.get("max_wake_retries", 1) or 0))
        self.session_id = str(self.sup.get("session_id") or "ciscn-supervisor")
        self.wake_events = {
            str(x) for x in (self.sup.get("wake_events") or []) if str(x).strip()
        }
        self.ignore_events = {
            str(x) for x in (self.sup.get("ignore_events") or []) if str(x).strip()
        }

        self.ops_path = (
            Path(ops_path).expanduser().resolve()
            if ops_path
            else (HARNESS_DIR / "ops.py").resolve()
        )
        self.coordinator_path = (
            Path(coordinator_path).expanduser().resolve()
            if coordinator_path
            else (HARNESS_DIR / "coordinator.py").resolve()
        )
        self.events_path = path_cfg(cfg, "events_log")

        self.rpc: SupervisorRPC | None = None
        self.rpc_state: dict[str, Any] = {}
        self.rpc_restarts = 0
        self._had_rpc = False
        self._current_backoff = self.restart_backoff
        self._rpc_backoff_until = 0.0
        self.last_error: str | None = None
        self.started_at: str | None = None
        self.last_wake_at: str | None = None
        self.last_patrol_epoch: float | None = None
        self.last_cycle_woke = False

        self.events_offset = 0
        self._cursor_loaded = False
        self._cursor_dirty = False
        self.pending_events: deque[dict[str, Any]] = deque()
        self._retry_message: str | None = None
        self._retry_meta: dict[str, Any] | None = None
        self._wake_retry_count = 0

        self._stop_event = threading.Event()
        self._status_running = False
        self._in_cycle = False
        self._lock_fh = None
        self._last_status_mono = 0.0
        self._started = False
        self._status_lock = threading.Lock()
        self._heartbeat_thread: threading.Thread | None = None
        self._heartbeat_stop = threading.Event()

    # ---- lifecycle ------------------------------------------------------

    def _acquire_lock(self) -> None:
        lock_path = self.paths["lock_path"]
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        fh = lock_path.open("a+")
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            fh.close()
            raise RuntimeError(f"another supervisor is already running ({lock_path})") from exc
        with contextlib.suppress(Exception):
            fh.seek(0)
            fh.truncate()
            fh.write(str(os.getpid()) + "\n")
            fh.flush()
        self._lock_fh = fh

    def _release_lock(self) -> None:
        if self._lock_fh is not None:
            with contextlib.suppress(Exception):
                fcntl.flock(self._lock_fh.fileno(), fcntl.LOCK_UN)
            with contextlib.suppress(Exception):
                self._lock_fh.close()
            self._lock_fh = None

    def _render_system_prompt(self) -> Path:
        prompt_path = path_cfg(self.cfg, "prompts_dir") / "supervisor.md"
        try:
            text = prompt_path.read_text(encoding="utf-8")
        except Exception:
            text = SYSTEM_PROMPT_FALLBACK
        replacements = {
            "{{REPO_ROOT}}": str(REPO_ROOT),
            "{{HARNESS_DIR}}": str(HARNESS_DIR),
            "{{CONFIG_PATH}}": str(self.config_path),
            "{{STATE_DIR}}": str(path_cfg(self.cfg, "state_dir")),
            "{{CHALLENGES_DIR}}": str(path_cfg(self.cfg, "challenges_dir")),
            "{{OPS_PATH}}": str(self.ops_path),
            "{{COORDINATOR_PATH}}": str(self.coordinator_path),
            "{{CHAT_PATH}}": str(self.paths["chat_path"]),
            "{{DECISIONS_PATH}}": str(self.paths["decisions_path"]),
            "{{INBOX_PATH}}": str(self.paths["inbox_path"]),
        }
        for needle, value in replacements.items():
            text = text.replace(needle, value)
        out = self.paths["system_prompt_path"]
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
        return out

    def _build_rpc_command(self) -> list[str]:
        cmd = [self.executable]
        if self.provider:
            cmd += ["--provider", self.provider]
        if self.model:
            cmd += ["--model", self.model]
        if self.thinking:
            cmd += ["--thinking", self.thinking]
        cmd += [
            "--mode",
            "rpc",
            "--session-dir",
            str(self.paths["session_dir"]),
            "--session-id",
            self.session_id,
            "--no-extensions",
            "--no-skills",
            "--no-prompt-templates",
            "--no-context-files",
            "--no-mcp",
            "--no-approve",
            "--offline",
            "--tools",
            "read,bash,grep,find,ls",
            "--append-system-prompt",
            str(self.paths["system_prompt_path"]),
        ]
        cmd.extend(self.extra_args)
        return cmd

    def start(self) -> None:
        if self._started:
            return
        for key in ("base_dir", "session_dir"):
            self.paths[key].mkdir(parents=True, exist_ok=True)
        self._acquire_lock()
        self._started = True
        self._stop_event.clear()
        self._render_system_prompt()
        self._load_cursor()
        self.started_at = now_iso()
        if self.last_patrol_epoch is None:
            self.last_patrol_epoch = time.time()
        self._status_running = True
        self._write_status(force=True)
        self._start_heartbeat()
        self.ensure_rpc()

    def _start_heartbeat(self) -> None:
        if self._heartbeat_thread is not None and self._heartbeat_thread.is_alive():
            return
        self._heartbeat_stop.clear()

        def _beat() -> None:
            while not self._heartbeat_stop.wait(self.heartbeat_interval):
                self._write_status(force=True)

        self._heartbeat_thread = threading.Thread(
            target=_beat, name="supervisor-heartbeat", daemon=True
        )
        self._heartbeat_thread.start()

    def shutdown(self) -> None:
        self._heartbeat_stop.set()
        if self._heartbeat_thread is not None:
            self._heartbeat_thread.join(timeout=1.5)
            self._heartbeat_thread = None
        self._status_running = False
        self._write_status(force=True)
        if self.rpc is not None:
            with contextlib.suppress(Exception):
                self.rpc.stop(grace=2.0)
            self.rpc = None
        self._release_lock()
        self._started = False

    def _schedule_backoff(self) -> None:
        delay = self._current_backoff
        self._rpc_backoff_until = time.time() + delay
        if self.restart_backoff_max > 0:
            self._current_backoff = min(
                self.restart_backoff_max,
                max(self.restart_backoff, self._current_backoff * 2),
            )

    def _drop_rpc(self, error: str) -> None:
        self.last_error = error
        if self.rpc is not None:
            with contextlib.suppress(Exception):
                self.rpc.stop(grace=0.5)
            self.rpc = None
        self._schedule_backoff()

    def ensure_rpc(self, force: bool = False) -> bool:
        if self.rpc is not None and self.rpc.is_alive():
            return True
        if self.rpc is not None and not self.rpc.is_alive():
            self._drop_rpc("pi rpc process died")
        now = time.time()
        if not force and now < self._rpc_backoff_until:
            return False
        self.paths["session_dir"].mkdir(parents=True, exist_ok=True)
        rpc = SupervisorRPC(
            self._build_rpc_command(),
            cwd=str(REPO_ROOT),
            env=_clean_env(self.cfg),
            stderr_path=self.paths["stderr_log"],
            handshake_timeout=min(20.0, max(1.0, self.timeout)),
        )
        try:
            rpc.start()
            state = rpc.handshake()
        except Exception as exc:
            with contextlib.suppress(Exception):
                rpc.stop(grace=0.3)
            self.last_error = f"rpc start/handshake failed: {exc}"
            self._schedule_backoff()
            return False
        if self._had_rpc:
            self.rpc_restarts += 1
            self._append_chat(
                "system",
                f"总管 RPC 已重启（累计 {self.rpc_restarts} 次），继续使用已保存会话。",
                "lifecycle",
            )
        self._had_rpc = True
        self.rpc = rpc
        self.rpc_state = state
        self._rpc_backoff_until = 0.0
        self._current_backoff = self.restart_backoff
        self.last_error = None
        self._write_status(force=True)
        return True

    # ---- status / audit / chat -----------------------------------------

    def _write_status(self, force: bool = False) -> None:
        with self._status_lock:
            now_mono = time.monotonic()
            if not force and now_mono - self._last_status_mono < self.heartbeat_interval:
                return
            self._last_status_mono = now_mono
            data = {
                "running": self._status_running,
                "pid": os.getpid(),
                "started_at": self.started_at,
                "updated_at": now_iso(),
                "heartbeat_epoch": time.time(),
                "busy": self._in_cycle,
                "session_id": self.session_id,
                "session_dir": str(self.paths["session_dir"]),
                "rpc_alive": bool(self.rpc is not None and self.rpc.is_alive()),
                "rpc_restarts": self.rpc_restarts,
                "last_wake_at": self.last_wake_at,
                "last_patrol_at": (
                    time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(self.last_patrol_epoch))
                    if self.last_patrol_epoch
                    else None
                ),
                "last_error": self.last_error,
                "patrol_interval_sec": self.patrol_interval,
                "pending_events": len(self.pending_events),
            }
            self.paths["status_path"].parent.mkdir(parents=True, exist_ok=True)
            with contextlib.suppress(Exception):
                atomic_write_json(self.paths["status_path"], data)

    def _append_chat(self, role: str, text: str, kind: str = "chat", **extra: Any) -> dict[str, Any]:
        rec: dict[str, Any] = {
            "ts": now_iso(),
            "role": role,
            "text": str(text or ""),
            "kind": str(kind or "chat"),
        }
        for k, v in extra.items():
            if v is not None:
                rec[k] = v
        append_jsonl(self.paths["chat_path"], rec)
        return rec

    def _append_decision(self, record: dict[str, Any]) -> None:
        rec = {"ts": now_iso()}
        rec.update(record)
        append_jsonl(self.paths["decisions_path"], rec)

    # ---- cursor / events / inbox ---------------------------------------

    def _save_cursor(self) -> None:
        payload = {"events_offset": int(self.events_offset), "updated_at": now_iso()}
        self.paths["cursor_path"].parent.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(Exception):
            atomic_write_json(self.paths["cursor_path"], payload)
        self._cursor_dirty = False

    def _load_cursor(self) -> None:
        data = _read_json_file(self.paths["cursor_path"])
        if isinstance(data, dict) and data.get("events_offset") is not None:
            try:
                self.events_offset = max(0, int(data.get("events_offset") or 0))
            except Exception:
                self.events_offset = 0
        else:
            # Baseline existing events on first ever start (avoid replaying history).
            with contextlib.suppress(Exception):
                self.events_offset = self.events_path.stat().st_size
            self._cursor_dirty = True
            self._save_cursor()
        self._cursor_loaded = True

    def _is_meaningful_event(self, rec: dict[str, Any]) -> bool:
        name = str(rec.get("event") or "")
        if not name:
            return False
        if name in self.ignore_events:
            return False
        if self.wake_events:
            return name in self.wake_events
        return name in DEFAULT_WAKE_EVENTS

    def _scan_events(self) -> list[dict[str, Any]]:
        if not self.events_path.is_file():
            return []
        try:
            size = self.events_path.stat().st_size
        except OSError:
            return []
        if size < self.events_offset:
            self.events_offset = 0
            self._cursor_dirty = True
        if size == self.events_offset:
            return []
        try:
            with self.events_path.open("rb") as f:
                f.seek(self.events_offset)
                chunk = f.read()
        except OSError:
            return []
        last_nl = chunk.rfind(b"\n")
        if last_nl == -1:
            return []
        complete = chunk[: last_nl + 1]
        self.events_offset += len(complete)
        self._cursor_dirty = True
        meaningful: list[dict[str, Any]] = []
        for raw in complete.split(b"\n"):
            raw = raw.strip()
            if not raw:
                continue
            try:
                rec = json.loads(raw.decode("utf-8", "replace"))
            except Exception:
                continue
            if isinstance(rec, dict) and self._is_meaningful_event(rec):
                meaningful.append(rec)
        return meaningful

    def _consume_inbox(self) -> list[dict[str, Any]]:
        path = self.paths["inbox_path"]
        if not path.is_file():
            return []
        path.parent.mkdir(parents=True, exist_ok=True)
        lock_path = path.parent / ".jsonl.lock"
        raw = ""
        with lock_path.open("a+") as lf:
            fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
            try:
                if path.is_file():
                    raw = path.read_text(encoding="utf-8", errors="replace")
                    path.write_text("", encoding="utf-8")
            finally:
                fcntl.flock(lf.fileno(), fcntl.LOCK_UN)
        messages: list[dict[str, Any]] = []
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except Exception:
                continue
            if not isinstance(rec, dict):
                continue
            text = str(rec.get("text") or "").strip()
            if not text:
                continue
            msg = {
                "ts": str(rec.get("ts") or now_iso()),
                "from": str(rec.get("from") or "human"),
                "text": text,
            }
            self._ensure_human_chat(msg)
            messages.append(msg)
        return messages

    def _ensure_human_chat(self, msg: dict[str, Any]) -> None:
        recent = _tail_jsonl(self.paths["chat_path"], 200)
        for rec in reversed(recent):
            if rec.get("role") != "human":
                continue
            if str(rec.get("text") or "") == msg["text"] and str(rec.get("ts") or "") == msg["ts"]:
                return
        rec: dict[str, Any] = {
            "ts": msg["ts"],
            "role": "human",
            "text": msg["text"],
            "kind": "chat",
        }
        if msg.get("from"):
            rec["from"] = msg["from"]
        append_jsonl(self.paths["chat_path"], rec)

    # ---- board / patrol summaries --------------------------------------

    def _run_board(self) -> dict[str, Any]:
        res = _run_script(
            self.coordinator_path, self.config_path, ["board", "--json"], timeout=20.0
        )
        data = res.get("data")
        if res.get("ok") and isinstance(data, dict):
            return data
        return {"error": res.get("error") or "invalid board output"}

    def _run_pending(self) -> tuple[list[dict[str, Any]], str | None]:
        res = _run_script(self.ops_path, self.config_path, ["pending"], timeout=20.0)
        data = res.get("data")
        if res.get("ok") and isinstance(data, list):
            return [x for x in data if isinstance(x, dict)], None
        if res.get("ok") and data is None:
            return [], None
        return [], str(res.get("error") or "invalid pending output")

    @staticmethod
    def _board_challenge_line(st: dict[str, Any], extra_bits: list[str] | None = None) -> str:
        cid = st.get("id") or "?"
        bits = [str(cid), f"wave={st.get('wave', '-')}"]
        if st.get("attempts") is not None:
            bits.append(f"attempts={st.get('attempts')}/{st.get('max_attempts', '?')}")
        if st.get("flag_progress"):
            fp = st.get("flag_progress") or {}
            if isinstance(fp, dict) and fp.get("progress"):
                bits.append(f"flags={fp.get('progress')}")
        for b in extra_bits or []:
            if b:
                bits.append(b)
        return " ".join(bits)

    def _build_patrol_survey(self) -> str:
        board = self._run_board()
        pending_items, pending_err = self._run_pending()
        lines: list[str] = []
        if board.get("error"):
            lines.append(f"看板获取失败: {board['error']}")
            challenges: list[dict[str, Any]] = []
        else:
            wave = board.get("active_wave")
            counts = board.get("counts") or {}
            counts_txt = ", ".join(f"{k}={counts[k]}" for k in sorted(counts))
            containers = board.get("containers") or []
            limit = board.get("container_limit", "?")
            lines.append(
                f"active_wave={wave if wave is not None else 'all'} | counts={counts_txt} | "
                f"verified_flags={board.get('verified_flags', 0)} | "
                f"slots={len(containers)}/{limit}"
            )
            for lease in containers[:4]:
                hyp = _truncate(lease.get("hypothesis") or "", 100)
                lines.append(
                    f"  slot: {lease.get('challenge_id')} remaining={lease.get('remaining_sec')}s "
                    f"hyp={hyp}"
                )
            challenges = board.get("challenges") or []

        by_status: dict[str, list[dict[str, Any]]] = {}
        for st in challenges:
            by_status.setdefault(str(st.get("status") or "?"), []).append(st)

        stuck = by_status.get("stuck") or []
        if stuck:
            lines.append(f"stuck ({len(stuck)}, 最多列 8 条):")
            for st in stuck[:8]:
                reason = _truncate(st.get("last_error") or st.get("last_summary") or "", 150)
                lines.append(
                    "  - "
                    + self._board_challenge_line(st, [f"err={reason}"])
                )
        running = by_status.get("running") or []
        if running:
            lines.append(f"running ({len(running)}, 最多列 8 条):")
            for st in running[:8]:
                lines.append(
                    "  - "
                    + self._board_challenge_line(
                        st,
                        [
                            f"elapsed={st.get('elapsed_sec', '-')}",
                            f"tokens={st.get('tokens_total', 0)}",
                            f"last_error={_truncate(st.get('last_error') or '', 80)}",
                        ],
                    )
                )
        partial = by_status.get("partial") or []
        if partial:
            lines.append(f"partial ({len(partial)}, 最多列 8 条):")
            for st in partial[:8]:
                lines.append("  - " + self._board_challenge_line(st))
        waiting = by_status.get("waiting_target") or []
        if waiting:
            lines.append(f"waiting_target ({len(waiting)}, 最多列 8 条):")
            for st in waiting[:8]:
                tr = st.get("target_request") if isinstance(st.get("target_request"), dict) else {}
                hyp = _truncate(tr.get("hypothesis") or st.get("last_summary") or "", 140)
                lines.append("  - " + self._board_challenge_line(st, [f"hyp={hyp}"]))
        active_other = [
            st
            for st in (by_status.get("queued") or []) + (by_status.get("todo") or [])
        ]
        if active_other:
            lines.append(
                "queued/todo: "
                + ", ".join(str(st.get("id")) for st in active_other[:12])
            )

        if pending_err:
            lines.append(f"待办获取失败: {pending_err}")
        elif pending_items:
            lines.append(f"待办 ({len(pending_items)}, 最多列 10 条):")
            for item in pending_items[:10]:
                typ = item.get("type") or item.get("kind") or "?"
                cid = item.get("challenge_id") or item.get("challenge") or "?"
                detail = (
                    item.get("hypothesis")
                    or item.get("last_error")
                    or item.get("last_summary")
                    or item.get("name")
                    or item.get("sub_id")
                    or ""
                )
                lines.append(f"  - {typ} {cid}: {_truncate(detail, 140)}")
        else:
            lines.append("待办: 无")

        recent = _tail_jsonl(self.events_path, 12)
        if recent:
            lines.append(f"近期事件尾 ({len(recent)} 条):")
            for rec in recent:
                lines.append("  - " + self._format_event(rec))
        return "\n".join(lines)

    @staticmethod
    def _format_event(rec: dict[str, Any]) -> str:
        ts = str(rec.get("ts") or "")
        ev = str(rec.get("event") or "event")
        cid = rec.get("challenge_id") or rec.get("challenge") or ""
        bits: list[str] = []
        for key in ("status", "reason", "sub_id", "profile", "ok"):
            val = rec.get(key)
            if val not in (None, ""):
                bits.append(f"{key}={val}")
        if rec.get("hypothesis") not in (None, ""):
            bits.append(f"hyp={_truncate(rec.get('hypothesis'), 120)}")
        if rec.get("budget_exceeded") not in (None, ""):
            bits.append(f"budget={_truncate(rec.get('budget_exceeded'), 120)}")
        if rec.get("timed_out"):
            bits.append("timed_out=true")
        if rec.get("waiting_target"):
            bits.append("waiting_target=true")
        # Keep target addresses out of model-facing summaries (consult-style
        # sanitization); only note that a target was granted/released.
        if isinstance(rec.get("target"), dict) and (rec["target"].get("host") or rec["target"].get("port")):
            bits.append("target=granted")
        if ev == "human_note" and rec.get("text"):
            bits.append(f"text={_truncate(rec.get('text'), 220)}")
        return f"{ts} {ev}" + (f" {cid}" if cid else "") + (" " + " ".join(bits) if bits else "")

    # ---- wake message / one cycle --------------------------------------

    def _build_wake_message(
        self,
        *,
        events: list[dict[str, Any]],
        events_total: int,
        humans: list[dict[str, Any]],
        patrol: bool,
        patrol_survey: str | None = None,
    ) -> tuple[str, str]:
        kind = "patrol" if patrol else ("human" if humans else "event")
        if humans and events:
            kind = "mixed"
        parts: list[str] = []
        reason_bits: list[str] = []
        if patrol:
            reason_bits.append("定时巡检")
        if events_total:
            reason_bits.append(f"新事件 {events_total} 条")
        if humans:
            reason_bits.append(f"人类消息 {len(humans)} 条")
        parts.append(
            f"[唤醒] 原因={' / '.join(reason_bits) or '手动'} 时间={now_iso()}\n"
            "请按系统提示中的职责与输出格式，给出简洁、面向队友的中文回复："
            "全局判断、发现的异常、已执行动作、需要人工处理。"
            "只能在确有必要时通过 ops.py 执行动作；不确定就写进“需要人工处理”。"
        )
        if humans:
            section = ["## 人类消息"]
            for msg in humans[:20]:
                text = _truncate(msg.get("text") or "", 4000)
                section.append(f"- [{msg.get('ts', '')}] {msg.get('from', 'human')}: {text}")
            if len(humans) > 20:
                section.append(f"- …另有 {len(humans) - 20} 条消息已省略")
            parts.append("\n".join(section))
        if events_total:
            section = [f"## 新事件（合并摘要，共 {events_total} 条）"]
            for rec in events:
                section.append("- " + self._format_event(rec))
            omitted = events_total - len(events)
            if omitted > 0:
                section.append(f"- …另有 {omitted} 条事件未展开（可运行 board/pending 查看全局）")
            parts.append("\n".join(section))
        if patrol:
            survey = patrol_survey
            if survey is None:
                survey = self._build_patrol_survey()
            parts.append(
                "## 巡检快照（coordinator board --json 精简 + ops pending + 近期事件尾）\n"
                + survey
            )
        return "\n\n".join(parts), kind

    def _cycle(self, *, force_patrol: bool = False) -> bool:
        self.last_cycle_woke = False
        if not self.ensure_rpc():
            self._maybe_save_cursor()
            self._write_status()
            return False

        new_events = self._scan_events()
        if new_events:
            self.pending_events.extend(new_events)
        humans = self._consume_inbox()

        now_wall = time.time()
        if self.last_patrol_epoch is None:
            self.last_patrol_epoch = now_wall
        patrol_due = bool(force_patrol)
        if self.patrol_interval > 0 and now_wall - self.last_patrol_epoch >= self.patrol_interval:
            patrol_due = True

        retry_message = self._retry_message
        retry_meta = self._retry_meta or {}
        events_batch: list[dict[str, Any]] = []
        events_total = 0
        if retry_message is not None and not humans and not self.pending_events and not patrol_due:
            message = retry_message
            meta = dict(retry_meta)
            self._retry_message = None
            self._retry_meta = None
            kind = str(meta.get("kind") or "retry")
            events_total = int(meta.get("events_total") or 0)
            patrol_included = bool(meta.get("patrol"))
            humans_batch = meta.get("humans") or []
        else:
            events_list = list(self.pending_events)
            self.pending_events.clear()
            events_total = len(events_list)
            events_batch = events_list[: self.max_events]
            if not humans and not events_batch and not patrol_due and retry_message is None:
                self._maybe_save_cursor()
                self._write_status()
                return False
            if patrol_due:
                self.last_patrol_epoch = now_wall
            patrol_survey = self._build_patrol_survey() if patrol_due else None
            message, kind = self._build_wake_message(
                events=events_batch,
                events_total=events_total,
                humans=humans,
                patrol=patrol_due,
                patrol_survey=patrol_survey,
            )
            meta = {
                "kind": kind,
                "patrol": bool(patrol_due),
                "events_total": events_total,
                "humans": humans,
                "events_included": len(events_batch),
            }
            patrol_included = bool(patrol_due)
            humans_batch = humans

        started = time.monotonic()
        self._in_cycle = True
        try:
            assert self.rpc is not None
            result = self.rpc.prompt_and_wait(
                message, timeout=self.timeout, abort_grace=self.abort_grace
            )
        except Exception as exc:
            elapsed = round(time.monotonic() - started, 3)
            err_text = str(exc)
            self.last_error = err_text
            is_process_error = isinstance(exc, RPCProcessError)
            if is_process_error or (self.rpc is not None and not self.rpc.is_alive()):
                self._drop_rpc(err_text)
            retry_allowed = (
                is_process_error and self._wake_retry_count < self.max_wake_retries
            )
            retry_scheduled = False
            if retry_allowed:
                self._wake_retry_count += 1
                self._retry_message = message
                self._retry_meta = meta
                retry_scheduled = True
            else:
                self._wake_retry_count = 0
                self._retry_message = None
                self._retry_meta = None
            self._append_decision(
                {
                    "kind": kind,
                    "trigger": meta,
                    "ok": False,
                    "error": err_text,
                    "retry_scheduled": retry_scheduled,
                    "events_total": events_total,
                    "humans_count": len(humans_batch or []),
                    "patrol": patrol_included,
                    "duration_sec": elapsed,
                    "prompt_chars": len(message),
                }
            )
            self._maybe_save_cursor()
            self._write_status(force=True)
            return False
        finally:
            self._in_cycle = False

        elapsed = round(time.monotonic() - started, 3)
        reply = (result.text or "").strip() or "（总管未返回文本）"
        chat_rec = self._append_chat("supervisor", reply, kind)
        actions = result.tool_calls or []
        self._append_decision(
            {
                "kind": kind,
                "trigger": meta,
                "ok": True,
                "reply": reply,
                "actions": actions,
                "events_total": events_total,
                "humans_count": len(humans_batch or []),
                "patrol": patrol_included,
                "aborted": bool(result.aborted),
                "duration_sec": elapsed,
                "prompt_chars": len(message),
                "session_id": self.session_id,
                "reply_ts": chat_rec.get("ts"),
                "usage": result.usage,
            }
        )
        self.last_wake_at = chat_rec.get("ts")
        self.last_error = None
        self._wake_retry_count = 0
        self._retry_message = None
        self._retry_meta = None
        self.last_cycle_woke = True
        self._maybe_save_cursor()
        self._write_status(force=True)
        return True

    def cycle(self, *, force_patrol: bool = False) -> bool:
        """Run one supervisor cycle (scan events/inbox, maybe patrol, wake once)."""
        return self._cycle(force_patrol=force_patrol)

    def _maybe_save_cursor(self) -> None:
        if self._cursor_dirty:
            self._save_cursor()

    # ---- main loop ------------------------------------------------------

    def _install_signals(self) -> None:
        def _handler(_signum, _frame):
            self._stop_event.set()

        for sig in (signal.SIGINT, signal.SIGTERM):
            with contextlib.suppress(Exception):
                signal.signal(sig, _handler)

    def run(self, *, once: bool = False) -> int:
        self.start()
        self._install_signals()
        try:
            if once:
                self.cycle(force_patrol=True)
                return 0
            last_error_log = 0.0
            while not self._stop_event.is_set():
                try:
                    self.cycle()
                except Exception as exc:  # pragma: no cover - defensive
                    self.last_error = f"cycle error: {exc}"
                    if time.monotonic() - last_error_log > 30:
                        traceback.print_exc()
                        last_error_log = time.monotonic()
                    self._write_status(force=True)
                self._write_status()
                self._stop_event.wait(self.poll_interval)
            return 0
        finally:
            self.shutdown()


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="CISCN CTF harness long-lived supervisor agent")
    ap.add_argument("--config", default=None, help="path to harness config.toml")
    ap.add_argument(
        "--once",
        action="store_true",
        help="run one immediate patrol/cycle and exit (for smoke testing)",
    )
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    cfg = load_config(args.config)
    sup_cfg = cfg.get("supervisor") or {}
    if not bool(sup_cfg.get("enabled", True)):
        print("[supervisor] disabled by config: [supervisor].enabled = false")
        return 0
    sup = Supervisor(cfg, config_path=args.config or cfg.get("_config_path"))
    try:
        return sup.run(once=args.once)
    except RuntimeError as exc:
        print(f"[supervisor] {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
