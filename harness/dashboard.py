#!/usr/bin/env python3
"""Local realtime web dashboard for the CISCN CTF harness.

Zero third-party dependencies (Python stdlib + vanilla HTML/CSS/JS).
Run:
    python3 harness/dashboard.py [--port 8765] [--host 0.0.0.0] [--config ...]
                                 [--state-dir ...] [--challenges-dir ...]
                                 [--ops-script ...]

The dashboard reads the on-disk harness state (challenges/<cat>/<name>/status.json,
notes.md, activity.jsonl, state/*.jsonl, state/logs, state/results) and exposes
read-only JSON/SSE APIs plus write APIs that shell out to harness/ops.py.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import mimetypes
import os
import re
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.parse
from collections import defaultdict, deque
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

# Import common.py from the harness directory regardless of the caller's cwd.
HARNESS_DIR = Path(__file__).resolve().parent
if str(HARNESS_DIR) not in sys.path:
    sys.path.insert(0, str(HARNESS_DIR))

from common import (  # noqa: E402
    DEFAULT_CONFIG_PATH,
    active_wave,
    append_jsonl,
    iter_challenge_status_paths,
    load_config,
    parse_iso,
    path_cfg,
    read_status_path,
    slug_of,
    split_cid,
)
from supervisor import supervisor_paths  # noqa: E402

STATIC_DIR = HARNESS_DIR / "static"

STATUS_KEYS = [
    "todo",
    "queued",
    "running",
    "solved",
    "partial",
    "stuck",
    "needs_review",
    "waiting_target",
    "abandoned",
]

STATUS_LABELS_CN = {
    "todo": "待办",
    "queued": "排队",
    "running": "运行中",
    "solved": "已解",
    "partial": "部分",
    "stuck": "卡住",
    "needs_review": "待复核",
    "waiting_target": "等靶机",
    "abandoned": "放弃",
}

KIND_RANK = {"target": 0, "flag": 1, "decision": 2, "other": 3}

ALLOWED_ACTIONS = {
    "target-grant",
    "target-release",
    "flag-result",
    "stop",
    "requeue",
    "note",
    "abandon",
    "set",
}


# ---------------------------------------------------------------------------
# Small utilities
# ---------------------------------------------------------------------------


def _iso_from_epoch(epoch: float | None) -> str | None:
    if epoch is None:
        return None
    try:
        return datetime.fromtimestamp(float(epoch)).astimezone().isoformat(timespec="seconds")
    except Exception:
        return None


def _now_iso(now: float | None = None) -> str:
    return _iso_from_epoch(now if now is not None else time.time()) or ""


def _epoch_from_iso(value: Any) -> float | None:
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    try:
        num = float(text)
        if num > 1e12:
            num /= 1000.0
        return num
    except ValueError:
        pass
    return parse_iso(text)


def _epoch_from_any(value: Any) -> float | None:
    if isinstance(value, (int, float)):
        num = float(value)
        if num > 1e12:
            num /= 1000.0
        return num
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            num = float(text)
            if num > 1e12:
                num /= 1000.0
            return num
        except ValueError:
            pass
        return parse_iso(text)
    return None


def _as_int(value: Any, default: int | None = None) -> int | None:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float)):
        return int(value)
    if isinstance(value, str):
        try:
            return int(float(value.strip()))
        except Exception:
            return default
    return default


def _as_float(value: Any, default: float | None = None) -> float | None:
    if isinstance(value, bool):
        return float(value)
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value.strip())
        except Exception:
            return default
    return default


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


def fmt_duration_short(seconds: Any) -> str:
    sec = _as_float(seconds)
    if sec is None:
        return "-"
    total = max(0, int(sec))
    if total >= 3600:
        return f"{total // 3600}h{(total % 3600) // 60:02d}m"
    if total >= 60:
        return f"{total // 60}m{total % 60:02d}s"
    return f"{total}s"


def tail_lines(
    path: Path,
    max_lines: int,
    initial_bytes: int = 128 * 1024,
    hard_max_bytes: int = 4 * 1024 * 1024,
) -> list[str]:
    """Read at most max_lines tail lines without loading huge files entirely."""
    if max_lines <= 0:
        return []
    try:
        st = path.stat()
        size = st.st_size
    except OSError:
        return []
    if size <= 0:
        return []
    read_size = min(size, max(1024, initial_bytes))
    lines: list[bytes] = []
    while True:
        try:
            with path.open("rb") as f:
                f.seek(max(0, size - read_size))
                data = f.read(read_size)
        except OSError:
            return []
        chunk = data
        if read_size < size:
            nl = chunk.find(b"\n")
            if nl == -1:
                lines = []
            else:
                lines = chunk[nl + 1 :].splitlines()
        else:
            lines = chunk.splitlines()
        if len(lines) >= max_lines or read_size >= size or read_size >= hard_max_bytes:
            break
        read_size = min(size, read_size * 2, hard_max_bytes)
    return [ln.decode("utf-8", "replace") for ln in lines[-max_lines:]]


def tail_json_lines(path: Path, max_lines: int) -> list[dict[str, Any]]:
    if max_lines <= 0 or not path.is_file():
        return []
    raw_lines = tail_lines(path, max(max_lines * 2, max_lines + 10))
    out: list[dict[str, Any]] = []
    for line in reversed(raw_lines):
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        if isinstance(obj, dict):
            out.append(obj)
        if len(out) >= max_lines:
            break
    out.reverse()
    return out


def safe_read_json(path: Path) -> Any:
    try:
        with path.open("r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


class FileCache:
    """Tiny mtime+size keyed cache safe for threaded HTTP requests."""

    def __init__(self, max_entries: int = 4096):
        self._lock = threading.Lock()
        self._store: dict[str, tuple[tuple[int, int], Any]] = {}
        self._max_entries = max_entries

    def get(self, path: Path | str, loader: Callable[[Path], Any]) -> Any:
        p = Path(path)
        try:
            st = os.stat(p)
        except OSError:
            return None
        sig = (st.st_mtime_ns, st.st_size)
        key = str(p)
        with self._lock:
            ent = self._store.get(key)
            if ent is not None and ent[0] == sig:
                return ent[1]
        value = loader(p)
        with self._lock:
            self._store[key] = (sig, value)
            if len(self._store) > self._max_entries:
                with contextlib.suppress(Exception):
                    self._store.pop(next(iter(self._store)))
        return value


# ---------------------------------------------------------------------------
# Config / path helpers
# ---------------------------------------------------------------------------


def _cfg_path(cfg: dict[str, Any], key: str, fallback_rel: str) -> Path:
    paths = cfg.get("paths") or {}
    if key in paths and paths.get(key):
        return path_cfg(cfg, key)
    return (HARNESS_DIR / fallback_rel).resolve()


def build_config(args: argparse.Namespace) -> dict[str, Any]:
    cfg = load_config(getattr(args, "config", None))
    paths = cfg.setdefault("paths", {})
    state_dir_override = getattr(args, "state_dir", None)
    challenges_override = getattr(args, "challenges_dir", None)
    if state_dir_override:
        sd = Path(state_dir_override).expanduser().resolve()
        paths["state_dir"] = str(sd)
        paths["logs_dir"] = str(sd / "logs")
        paths["results_dir"] = str(sd / "results")
        paths["flags_ledger"] = str(sd / "flags.jsonl")
        paths["events_log"] = str(sd / "events.jsonl")
        paths["consultant_dir"] = str(sd / "consult")
        if paths.get("inbox_dir"):
            paths["inbox_dir"] = str(sd / "inbox")
        sup = cfg.setdefault("supervisor", {})
        if isinstance(sup, dict):
            sup["inbox_path"] = str(sd / "supervisor" / "inbox.jsonl")
            sup["chat_path"] = str(sd / "supervisor" / "chat.jsonl")
            sup["decisions_path"] = str(sd / "supervisor" / "decisions.jsonl")
            sup["session_dir"] = str(sd / "supervisor" / "pi-sessions")
            sup["status_path"] = str(sd / "supervisor" / "status.json")
            sup["cursor_path"] = str(sd / "supervisor" / "cursor.json")
    if challenges_override:
        paths["challenges_dir"] = str(Path(challenges_override).expanduser().resolve())
    return cfg


# ---------------------------------------------------------------------------
# Normalization helpers
# ---------------------------------------------------------------------------


def _norm_activity(rec: dict[str, Any]) -> dict[str, Any]:
    ts = rec.get("ts") or rec.get("timestamp") or rec.get("time") or ""
    ts_str = str(ts) if ts else ""
    epoch = _epoch_from_any(ts) if ts is not None and ts != "" else None
    kind = rec.get("kind") or rec.get("type") or "activity"
    tool = rec.get("tool") or rec.get("name") or ""
    summary = rec.get("summary")
    if summary is None:
        summary = rec.get("message") or rec.get("text") or rec.get("note") or ""
    if not isinstance(summary, str):
        try:
            summary = json.dumps(summary, ensure_ascii=False)
        except Exception:
            summary = str(summary)
    summary = _truncate(summary, 4000)
    tokens = rec.get("tokens")
    if tokens is None:
        usage = rec.get("usage")
        if isinstance(usage, dict):
            tokens = usage.get("totalTokens") or usage.get("total_tokens")
    tokens_num = _as_int(tokens)
    return {
        "ts": ts_str,
        "ts_epoch": epoch,
        "kind": str(kind),
        "tool": str(tool),
        "summary": summary,
        "tokens": tokens_num,
        "raw": {k: v for k, v in rec.items() if k not in ("ts", "summary")},
    }


def _extract_target(st: dict[str, Any]) -> dict[str, Any] | None:
    target = st.get("target")
    source = "target"
    if not isinstance(target, dict) or not (target.get("host") or target.get("port")):
        legacy = st.get("container")
        if isinstance(legacy, dict) and (legacy.get("host") or legacy.get("port")):
            target = legacy
            source = "container"
        else:
            return None
    host = target.get("host") or target.get("addr") or target.get("address") or ""
    port = target.get("port")
    if port is None:
        port = target.get("port_number")
    granted_at = target.get("granted_at") or target.get("acquired_at") or st.get("dispatched_at")
    expires_at = target.get("expires_at")
    ttl_sec = _as_int(target.get("ttl_sec"))
    granted_epoch = _epoch_from_any(granted_at)
    expires_epoch = _epoch_from_any(expires_at)
    return {
        "host": str(host) if host is not None else "",
        "port": port,
        "granted_at": granted_at,
        "granted_epoch": granted_epoch,
        "expires_at": expires_at,
        "expires_epoch": expires_epoch,
        "ttl_sec": ttl_sec,
        "source": source,
    }


def _normalize_subquestions(raw: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if not raw:
        return out
    if isinstance(raw, dict):
        items: list[Any] = [
            {"id": str(k), "name": str(v)} if not isinstance(v, dict) else {"id": str(k), **v}
            for k, v in raw.items()
        ]
    elif isinstance(raw, list):
        items = raw
    else:
        items = [raw]
    for idx, item in enumerate(items, start=1):
        if isinstance(item, str):
            out.append({"id": str(idx), "name": item, "status": None})
        elif isinstance(item, dict):
            d = dict(item)
            d.setdefault("id", d.get("sub_id") or f"sub{idx}")
            d.setdefault("name", d.get("title") or d.get("label") or d.get("id"))
            out.append(d)
    return out


def _submission_ok(rec: dict[str, Any]) -> bool | None:
    for key in ("ok", "accepted", "success", "valid", "correct"):
        if key in rec and isinstance(rec.get(key), bool):
            return rec[key]
    for key in ("status", "result", "outcome"):
        v = rec.get(key)
        if isinstance(v, bool):
            return v
        if isinstance(v, str):
            lv = v.strip().lower()
            if lv in ("ok", "accepted", "success", "confirmed", "correct", "true", "yes", "1"):
                return True
            if lv in ("fail", "failed", "rejected", "wrong", "invalid", "false", "no", "0"):
                return False
    return None


def _match_records(
    records: list[dict[str, Any]],
    cid: str,
    flag: str,
    sub_id: str,
    entry_id: str,
) -> list[dict[str, Any]]:
    out = []
    for rec in records:
        rcid = rec.get("challenge_id") or rec.get("challenge") or rec.get("cid") or ""
        if rcid and rcid != cid:
            continue
        rflag = rec.get("flag") or rec.get("candidate_flag") or ""
        rsub = rec.get("sub_id") or rec.get("sub") or ""
        if (flag and rflag and rflag == flag) or (
            rsub and str(rsub) in (str(sub_id), str(entry_id))
        ):
            out.append(rec)
    return out


# ---------------------------------------------------------------------------
# Dashboard state / data assembly
# ---------------------------------------------------------------------------


class DashboardState:
    def __init__(
        self,
        cfg: dict[str, Any],
        *,
        config_path: str | None = None,
        ops_path: str | None = None,
    ):
        self.cfg = cfg
        self.config_path = config_path or cfg.get("_config_path") or str(DEFAULT_CONFIG_PATH)
        self.challenges_dir = _cfg_path(cfg, "challenges_dir", "../challenges")
        self.state_dir = _cfg_path(cfg, "state_dir", "../state")
        self.logs_dir = _cfg_path(cfg, "logs_dir", "../state/logs")
        self.results_dir = _cfg_path(cfg, "results_dir", "../state/results")
        self.flags_ledger = _cfg_path(cfg, "flags_ledger", "../state/flags.jsonl")
        self.events_log = _cfg_path(cfg, "events_log", "../state/events.jsonl")
        self.submissions_path = self.state_dir / "submissions.jsonl"
        self.ops_path = (
            Path(ops_path).expanduser().resolve() if ops_path else (HARNESS_DIR / "ops.py").resolve()
        )
        dash_cfg = cfg.get("dashboard") or {}
        self.notes_warn_sec = float(dash_cfg.get("notes_warn_sec", 300))
        self.notes_stale_sec = float(dash_cfg.get("notes_stale_sec", 900))
        self.decision_stale_sec = float(dash_cfg.get("decision_stale_sec", 900))
        self.pending_cache_ttl = float(dash_cfg.get("pending_cache_ttl_sec", 1.5))
        self.events_limit = max(20, int(dash_cfg.get("events_limit", 120)))
        self.activity_limit = max(5, int(dash_cfg.get("activity_limit", 20)))

        spaths = supervisor_paths(cfg)
        self.supervisor_dir = spaths["base_dir"]
        self.chat_path = spaths["chat_path"]
        self.inbox_path = spaths["inbox_path"]
        self.decisions_path = spaths["decisions_path"]
        self.supervisor_status_path = spaths["status_path"]
        self.chat_limit = max(1, int(dash_cfg.get("chat_limit", 100) or 100))
        self.chat_max_len = max(1, int(dash_cfg.get("chat_max_len", 4000) or 4000))
        self.chat_unanswered_sec = float(dash_cfg.get("chat_unanswered_sec", 20) or 20)
        sup_cfg = cfg.get("supervisor") or {}
        default_stale = max(
            15.0, 4.0 * float(sup_cfg.get("heartbeat_interval_sec", 2) or 2)
        )
        self.supervisor_stale_sec = float(
            dash_cfg.get("supervisor_stale_sec", default_stale) or default_stale
        )

        sched = cfg.get("scheduling") or {}
        self.max_containers = int(sched.get("max_containers", 2) or 2)
        self.max_workers = int(sched.get("max_workers", 6) or 6)
        self.container_ttl_sec = int(sched.get("container_ttl_sec", 900) or 900)
        self.default_max_attempts = int(sched.get("max_attempts", 2) or 2)

        self.cache = FileCache()
        self._pending_lock = threading.Lock()
        self._pending_cache: tuple[float, dict[str, Any]] | None = None
        self._status_lock = threading.Lock()
        self._last_status_map: dict[str, tuple[str, str]] | None = None
        self._synthetic_events: deque[dict[str, Any]] = deque(maxlen=max(120, self.events_limit))
        self._synth_seq = 0

    # ---- cached loaders -------------------------------------------------

    def _load_jsonl(self, path: Path) -> list[dict[str, Any]]:
        p = Path(path)

        def loader(fp: Path) -> list[dict[str, Any]]:
            try:
                size = fp.stat().st_size
            except OSError:
                return []
            try:
                if size > 8 * 1024 * 1024:
                    lines = tail_lines(fp, 5000)
                else:
                    lines = fp.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                return []
            out: list[dict[str, Any]] = []
            for line in lines:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except Exception:
                    continue
                if isinstance(obj, dict):
                    out.append(obj)
            return out

        return self.cache.get(p, loader) or []

    def _load_json_file(self, path: Path) -> Any:
        return self.cache.get(path, safe_read_json)

    def _last_activity(self, activity_path: Path) -> dict[str, Any] | None:
        def loader(fp: Path) -> dict[str, Any] | None:
            recs = tail_json_lines(fp, 1)
            return _norm_activity(recs[-1]) if recs else None

        return self.cache.get(activity_path, loader)

    def _ledger_and_submissions(self) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        ledger = self._load_jsonl(self.flags_ledger)
        subs = self._load_jsonl(self.submissions_path)
        return ledger, subs

    @staticmethod
    def _group_records(records: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
        grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for rec in records:
            cid = rec.get("challenge_id") or rec.get("challenge") or rec.get("cid") or ""
            if cid:
                grouped[str(cid)].append(rec)
        return grouped

    # ---- flags ----------------------------------------------------------

    def _build_flags(
        self,
        st: dict[str, Any],
        cid: str,
        ledger_by_cid: dict[str, list[dict[str, Any]]],
        submissions_by_cid: dict[str, list[dict[str, Any]]],
    ) -> list[dict[str, Any]]:
        meta = st.get("metadata") if isinstance(st.get("metadata"), dict) else {}
        entries: list[dict[str, Any]] = []
        raw_flags = st.get("flags")
        if isinstance(raw_flags, list):
            for idx, item in enumerate(raw_flags):
                if isinstance(item, str):
                    item = {"flag": item}
                if not isinstance(item, dict):
                    continue
                sub_id = str(
                    item.get("id")
                    or item.get("sub_id")
                    or item.get("key")
                    or f"sub{idx + 1}"
                )
                name = item.get("name") or item.get("title") or item.get("label") or sub_id
                flag = item.get("flag") or item.get("value") or item.get("flag_string") or ""
                if not isinstance(flag, str):
                    flag = str(flag)
                flag = flag.strip()
                verified = bool(item.get("verified") or item.get("local_verified"))
                entries.append(
                    {
                        "id": sub_id,
                        "sub_id": sub_id,
                        "name": str(name),
                        "flag": flag,
                        "verified": verified,
                        "verified_at": item.get("verified_at"),
                        "reason": item.get("reason"),
                        "source": item.get("source"),
                        "confidence": item.get("confidence") or item.get("flag_confidence"),
                        "evidence": item.get("evidence"),
                        "needs_review": bool(item.get("needs_review")),
                        "review_reason": item.get("review_reason"),
                        "platform_verified_field": bool(item.get("platform_verified")),
                        "platform_status_field": item.get("platform_status"),
                        "platform_checked_at": item.get("platform_checked_at"),
                    }
                )

        legacy = st.get("flag") or st.get("candidate_flag") or ""
        if not isinstance(legacy, str):
            legacy = str(legacy)
        legacy = legacy.strip()
        if legacy and not any(e.get("flag") == legacy for e in entries):
            entries.insert(
                0,
                {
                    "id": "main",
                    "sub_id": "main",
                    "name": "主 flag",
                    "flag": legacy,
                    "verified": bool(st.get("flag_verified")),
                    "verified_at": st.get("flag_verified_at"),
                    "reason": None,
                    "source": "legacy",
                    "confidence": st.get("flag_confidence"),
                    "platform_verified_field": False,
                    "platform_status_field": None,
                    "platform_checked_at": None,
                },
            )
        if legacy and st.get("flag_verified"):
            for entry in entries:
                if entry.get("flag") == legacy and not entry.get("verified"):
                    entry["verified"] = True
                    if not entry.get("verified_at"):
                        entry["verified_at"] = st.get("flag_verified_at")

        ledger = ledger_by_cid.get(cid, [])
        subs = submissions_by_cid.get(cid, [])

        for entry in entries:
            flag = entry.get("flag") or ""
            sub_id = str(entry.get("sub_id") or entry.get("id") or "main")
            entry_id = str(entry.get("id") or sub_id)
            ledger_matches = _match_records(ledger, cid, flag, sub_id, entry_id)
            entry["ledger"] = [
                {
                    "ts": r.get("ts"),
                    "valid": bool(r.get("valid")),
                    "verified": r.get("verified"),
                    "reason": r.get("reason"),
                    "source": r.get("source"),
                    "sub_id": r.get("sub_id"),
                }
                for r in ledger_matches[-3:]
            ]
            if ledger_matches:
                last = ledger_matches[-1]
                if last.get("valid") and flag:
                    entry["verified"] = True
                    if not entry.get("verified_at"):
                        entry["verified_at"] = last.get("ts")
                if not entry.get("reason") and last.get("reason"):
                    entry["reason"] = last.get("reason")

            sub_matches = _match_records(subs, cid, flag, sub_id, entry_id)
            platform = None
            if sub_matches:
                last = sub_matches[-1]
                ok = _submission_ok(last)
                platform = {
                    "status": "confirmed"
                    if ok is True
                    else ("rejected" if ok is False else "submitted"),
                    "ok": ok,
                    "ts": last.get("ts") or last.get("timestamp") or last.get("time"),
                    "flag": last.get("flag") or flag,
                    "sub_id": last.get("sub_id") or last.get("sub") or sub_id,
                    "reason": last.get("reason") or last.get("message") or last.get("error"),
                }
            else:
                pstatus = str(entry.get("platform_status_field") or "").strip().lower()
                if entry.get("platform_verified_field") or pstatus in (
                    "ok",
                    "confirmed",
                    "accepted",
                    "success",
                    "true",
                ):
                    platform = {
                        "status": "confirmed",
                        "ok": True,
                        "ts": entry.get("platform_checked_at"),
                        "flag": flag,
                        "sub_id": sub_id,
                        "reason": entry.get("reason"),
                    }
                elif pstatus in ("fail", "failed", "rejected", "invalid", "wrong", "false"):
                    platform = {
                        "status": "rejected",
                        "ok": False,
                        "ts": entry.get("platform_checked_at"),
                        "flag": flag,
                        "sub_id": sub_id,
                        "reason": entry.get("reason"),
                    }
                elif pstatus:
                    platform = {
                        "status": "submitted",
                        "ok": None,
                        "ts": entry.get("platform_checked_at"),
                        "flag": flag,
                        "sub_id": sub_id,
                        "reason": entry.get("reason"),
                    }
            entry["platform"] = platform
            entry["platform_confirmed"] = bool(platform and platform.get("status") == "confirmed")
            entry["platform_rejected"] = bool(platform and platform.get("status") == "rejected")
            entry["verified"] = bool(entry.get("verified"))
        return entries

    # ---- challenge summary ---------------------------------------------

    def _build_summary(
        self,
        st: dict[str, Any],
        path: Path,
        now: float,
        ledger_by_cid: dict[str, list[dict[str, Any]]],
        submissions_by_cid: dict[str, list[dict[str, Any]]],
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        meta = st.get("metadata") if isinstance(st.get("metadata"), dict) else {}
        dir_cat = path.parent.parent.name
        dir_name = path.parent.name
        cid = st.get("id") or f"{dir_cat}/{dir_name}"
        if not isinstance(cid, str) or "/" not in cid:
            cid = f"{dir_cat}/{dir_name}"
        category = st.get("category") or meta.get("category") or dir_cat
        title = st.get("title") or meta.get("title") or dir_name
        status = st.get("status") or "todo"

        flags = self._build_flags(st, cid, ledger_by_cid, submissions_by_cid)
        target = _extract_target(st)
        interaction = st.get("interaction") or meta.get("interaction") or meta.get("challenge_type")
        if not interaction:
            interaction = "remote" if (target or status == "waiting_target") else "static"
        if isinstance(interaction, str):
            low = interaction.lower()
            if "dynamic" in low or "remote" in low:
                interaction = "remote"
            elif "local" in low:
                interaction = "local"
            elif "static" in low:
                interaction = "static"
        else:
            interaction = str(interaction)

        attempts = _as_int(st.get("attempts"), 0) or 0
        max_attempts = _as_int(st.get("max_attempts"), self.default_max_attempts)
        if max_attempts is None:
            max_attempts = self.default_max_attempts

        elapsed = _as_float(st.get("elapsed_sec"), 0.0) or 0.0
        total_elapsed = _as_float(st.get("total_elapsed_sec"))
        if total_elapsed is None:
            total_elapsed = elapsed
        started_epoch = _epoch_from_any(st.get("started_at"))
        if status == "running" and started_epoch is not None:
            live = max(0.0, now - started_epoch)
            if live > elapsed:
                elapsed = live

        activity_path = path.parent / "activity.jsonl"
        activity_stat = None
        with contextlib.suppress(OSError):
            activity_stat = os.stat(activity_path)
        last_act = self._last_activity(activity_path) if activity_stat else None
        if last_act:
            act_summary = last_act.get("summary") or ""
            act_kind = last_act.get("kind") or ""
            act_tool = last_act.get("tool") or ""
            act_epoch = last_act.get("ts_epoch")
            act_ts = last_act.get("ts")
        else:
            act_summary = ""
            act_kind = ""
            act_tool = ""
            act_epoch = None
            act_ts = ""

        last_activity_at = st.get("last_activity_at") or act_ts or None
        last_activity_epoch = _epoch_from_any(last_activity_at) if last_activity_at else act_epoch
        if not last_activity_at and last_activity_epoch is not None:
            last_activity_at = _iso_from_epoch(last_activity_epoch)
        if last_activity_epoch is None and activity_stat:
            last_activity_epoch = activity_stat.st_mtime
        if last_activity_at is None and last_activity_epoch is not None:
            last_activity_at = _iso_from_epoch(last_activity_epoch)

        notes_path = path.parent / "notes.md"
        notes_stat = None
        with contextlib.suppress(OSError):
            notes_stat = os.stat(notes_path)
        notes_updated_at = st.get("notes_updated_at")
        notes_epoch = _epoch_from_any(notes_updated_at) if notes_updated_at else None
        if notes_epoch is None and notes_stat:
            notes_epoch = notes_stat.st_mtime
            notes_updated_at = _iso_from_epoch(notes_epoch)
        if notes_updated_at is None and st.get("updated_at"):
            notes_updated_at = st.get("updated_at")
            notes_epoch = _epoch_from_any(notes_updated_at)
        notes_age_sec = max(0.0, now - notes_epoch) if notes_epoch is not None else None

        usage = st.get("last_usage") if isinstance(st.get("last_usage"), dict) else {}
        tokens_total = _as_int(st.get("tokens_total"))
        if tokens_total is None:
            tokens_total = _as_int(usage.get("totalTokens") or usage.get("total_tokens"))
        if tokens_total is None:
            tokens_total = 0

        hypothesis = (
            st.get("hypothesis")
            or meta.get("hypothesis")
            or st.get("last_hypothesis")
            or st.get("container_hypothesis")
        )
        if not hypothesis and isinstance(st.get("target"), dict):
            hypothesis = st["target"].get("hypothesis")
        if not hypothesis and isinstance(st.get("container"), dict):
            hypothesis = st["container"].get("hypothesis")
        if not hypothesis and isinstance(st.get("target_request"), dict):
            tr = st["target_request"]
            hypothesis = tr.get("hypothesis") or tr.get("reason")
        hypothesis = str(hypothesis) if hypothesis else ""

        reason_summary = ""
        if status in ("stuck", "waiting_target", "partial", "abandoned") or st.get("last_error"):
            reason = st.get("last_error") or st.get("last_summary") or act_summary
            reason_summary = _truncate(reason, 260)

        subquestions = _normalize_subquestions(
            st.get("subquestions") or meta.get("subquestions") or meta.get("sub_challenges")
        )
        candidate_entries = [e for e in flags if e.get("flag")]
        flag_total = len(candidate_entries)
        flag_verified_count = sum(1 for e in candidate_entries if e.get("verified"))
        flag_platform_count = sum(1 for e in candidate_entries if e.get("platform_confirmed"))

        version_parts = [
            st.get("updated_at") or "",
            str(status),
            st.get("last_activity_at") or "",
            st.get("notes_updated_at") or "",
            str(notes_stat.st_mtime_ns if notes_stat else ""),
            str(notes_stat.st_size if notes_stat else ""),
            str(activity_stat.st_mtime_ns if activity_stat else ""),
            str(activity_stat.st_size if activity_stat else ""),
            str(len(flags)),
            str(flag_verified_count),
            str(flag_platform_count),
            str(tokens_total),
            str(attempts),
            str(len(st.get("branches") or [])),
            json.dumps(
                [
                    [b.get("branch_id"), b.get("status"), b.get("attempts"), b.get("tokens_total")]
                    for b in (st.get("branches") or [])
                    if isinstance(b, dict)
                ],
                ensure_ascii=False,
            ),
        ]
        detail_version = hashlib.sha1("|".join(version_parts).encode()).hexdigest()[:16]

        priority = _as_int(st.get("priority"), _as_int(meta.get("priority")))
        summary = {
            "id": cid,
            "title": str(title),
            "category": str(category),
            "name": dir_name,
            "status": str(status),
            "interaction": interaction,
            "wave": _as_int(st.get("wave")),
            "difficulty": st.get("difficulty"),
            "points": _as_int(st.get("points")),
            "priority": priority,
            "attempts": attempts,
            "max_attempts": max_attempts,
            "elapsed_sec": round(elapsed, 1),
            "total_elapsed_sec": round(total_elapsed, 1),
            "started_at": st.get("started_at"),
            "started_epoch": started_epoch,
            "finished_at": st.get("finished_at"),
            "updated_at": st.get("updated_at"),
            "notes_updated_at": notes_updated_at,
            "notes_updated_epoch": notes_epoch,
            "notes_age_sec": round(notes_age_sec, 1) if notes_age_sec is not None else None,
            "last_activity_at": last_activity_at,
            "last_activity_epoch": last_activity_epoch,
            "last_activity_summary": _truncate(act_summary, 500),
            "last_activity_kind": act_kind,
            "last_activity_tool": act_tool,
            "tokens_total": tokens_total,
            "phase": st.get("phase"),
            "phase_since": st.get("phase_since"),
            "heartbeat_at": st.get("heartbeat_at"),
            "last_event_at": st.get("last_event_at"),
            "last_token_at": st.get("last_token_at"),
            "last_tool": st.get("last_tool"),
            "context_tokens": _as_int(st.get("context_tokens")),
            "cumulative_tokens": _as_int(st.get("cumulative_tokens")),
            "worker_mode": st.get("worker_mode"),
            "pi_session_id": st.get("pi_session_id"),
            "wrapup_reason": st.get("wrapup_reason"),
            "flag_total": flag_total,
            "flag_verified_count": flag_verified_count,
            "flag_platform_count": flag_platform_count,
            "reason_summary": reason_summary,
            "hypothesis": hypothesis,
            "target": target,
            "has_target": bool(target and (target.get("host") or target.get("port"))),
            "subquestions_count": len(subquestions),
            "branches": [
                {
                    "branch_id": b.get("branch_id"),
                    "consultant": b.get("consultant"),
                    "model": b.get("model"),
                    "strategy": b.get("strategy"),
                    "strategy_brief": b.get("strategy_brief"),
                    "focus": b.get("focus"),
                    "status": b.get("status"),
                    "phase": b.get("phase"),
                    "attempts": _as_int(b.get("attempts"), 0) or 0,
                    "max_attempts": _as_int(b.get("max_attempts"), 1) or 1,
                    "elapsed_sec": _as_float(b.get("elapsed_sec"), 0.0) or 0.0,
                    "tokens_total": _as_int(b.get("tokens_total"), 0) or 0,
                    "last_error": b.get("last_error"),
                    "failure_type": b.get("failure_type"),
                    "consult_round": b.get("consult_round"),
                    "flags": b.get("flags") if isinstance(b.get("flags"), list) else [],
                }
                for b in (st.get("branches") or [])
                if isinstance(b, dict)
            ],
            "branch_count": len([b for b in (st.get("branches") or []) if isinstance(b, dict)]),
            "detail_version": detail_version,
            "metadata": {
                "tags": meta.get("tags") or st.get("tags") or [],
                "sub_challenges": meta.get("sub_challenges") or [],
                "attachments": meta.get("attachments") or [],
            },
        }
        return summary, flags

    # ---- leases / overview ---------------------------------------------

    def _collect_leases(
        self, summary_by_id: dict[str, dict[str, Any]], now: float
    ) -> list[dict[str, Any]]:
        leases: dict[str, dict[str, Any]] = {}
        db_path = self.state_dir / "harness.db"
        if db_path.is_file():
            conn = None
            try:
                conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=1.0)
                conn.row_factory = sqlite3.Row
                rows = conn.execute(
                    "SELECT challenge_id, acquired_at_iso, expires_at, ttl_sec, hypothesis "
                    "FROM containers"
                ).fetchall()
                for row in rows:
                    cid = str(row["challenge_id"])
                    expires_at = _as_float(row["expires_at"], 0.0) or 0.0
                    if expires_at <= now:
                        continue
                    s = summary_by_id.get(cid, {})
                    target = s.get("target") or {}
                    leases[cid] = {
                        "challenge_id": cid,
                        "title": s.get("title") or cid,
                        "host": target.get("host") or "",
                        "port": target.get("port"),
                        "hypothesis": row["hypothesis"] or s.get("hypothesis") or "",
                        "acquired_at": row["acquired_at_iso"],
                        "expires_at": _iso_from_epoch(expires_at),
                        "expires_epoch": expires_at,
                        "remaining_sec": max(0, int(expires_at - now)),
                        "ttl_sec": _as_int(row["ttl_sec"]) or self.container_ttl_sec,
                        "source": "db",
                    }
            except Exception:
                leases = {}
            finally:
                if conn is not None:
                    with contextlib.suppress(Exception):
                        conn.close()

        for cid, summary in summary_by_id.items():
            target = summary.get("target")
            if not isinstance(target, dict):
                continue
            if not (target.get("host") or target.get("port")):
                continue
            if cid in leases:
                if not leases[cid].get("host") and target.get("host"):
                    leases[cid]["host"] = target.get("host")
                if leases[cid].get("port") is None and target.get("port") is not None:
                    leases[cid]["port"] = target.get("port")
                continue
            granted_epoch = target.get("granted_epoch")
            ttl_sec = target.get("ttl_sec") or self.container_ttl_sec
            expires_epoch = target.get("expires_epoch")
            if expires_epoch is None:
                if granted_epoch is None:
                    granted_epoch = now
                expires_epoch = granted_epoch + float(ttl_sec)
            if expires_epoch <= now:
                continue
            leases[cid] = {
                "challenge_id": cid,
                "title": summary.get("title") or cid,
                "host": target.get("host") or "",
                "port": target.get("port"),
                "hypothesis": summary.get("hypothesis") or "",
                "acquired_at": target.get("granted_at"),
                "expires_at": _iso_from_epoch(expires_epoch),
                "expires_epoch": expires_epoch,
                "remaining_sec": max(0, int(expires_epoch - now)),
                "ttl_sec": _as_int(ttl_sec) or self.container_ttl_sec,
                "source": "status",
            }

        return sorted(leases.values(), key=lambda x: x.get("expires_epoch") or 0.0)

    def _compute_elapsed(
        self, raw_entries: list[tuple[Path, dict[str, Any]]], now: float
    ) -> dict[str, Any]:
        comp = self.cfg.get("competition") or {}
        start_str = comp.get("start_time") or ""
        start_ts = parse_iso(start_str) if start_str else None
        anchor_ts: float | None = None
        source = "none"
        elapsed = 0.0
        before_start = False
        if start_ts is not None:
            anchor_ts = start_ts
            source = "competition"
            diff = now - start_ts
            if diff < 0:
                before_start = True
                elapsed = 0.0
            else:
                elapsed = diff
        else:
            candidates: list[float] = []
            for _path, st in raw_entries:
                for key in ("started_at", "created_at", "dispatched_at"):
                    ep = _epoch_from_any(st.get(key))
                    if ep is not None:
                        candidates.append(ep)
            if candidates:
                anchor_ts = min(candidates)
                source = "session"
                elapsed = max(0.0, now - anchor_ts)
        aw = active_wave(self.cfg)
        waves = comp.get("wave_start_minutes") or [0, 45, 180]
        return {
            "start_time": start_str,
            "start_ts": start_ts,
            "anchor_ts": anchor_ts,
            "elapsed_sec": round(elapsed, 1),
            "elapsed_source": source,
            "before_start": before_start,
            "active_wave": aw,
            "wave_start_minutes": waves,
            "max_workers": self.max_workers,
            "max_containers": self.max_containers,
        }

    def _build_overview(
        self,
        summaries: list[dict[str, Any]],
        ledger: list[dict[str, Any]],
        submissions: list[dict[str, Any]],
        leases: list[dict[str, Any]],
        elapsed_sec: float,
    ) -> dict[str, Any]:
        counts = {k: 0 for k in STATUS_KEYS}
        for summary in summaries:
            st = summary.get("status") or "todo"
            counts[st] = counts.get(st, 0) + 1

        if self.flags_ledger.is_file():
            valid_keys = set()
            for rec in ledger:
                if rec.get("valid"):
                    cid = rec.get("challenge_id") or rec.get("challenge") or rec.get("cid") or ""
                    ident = rec.get("sub_id") or rec.get("flag") or ""
                    valid_keys.add((str(cid), str(ident)))
            verified_flags = len(valid_keys)
        else:
            verified_flags = sum(s.get("flag_verified_count", 0) for s in summaries)

        confirmed_keys = set()
        for rec in submissions:
            if _submission_ok(rec) is True:
                cid = rec.get("challenge_id") or rec.get("challenge") or rec.get("cid") or ""
                ident = rec.get("sub_id") or rec.get("sub") or rec.get("flag") or ""
                confirmed_keys.add((str(cid), str(ident)))
        platform_confirmed = len(confirmed_keys)

        active_workers = sum(1 for s in summaries if s.get("status") == "running")
        tokens_total = sum(int(s.get("tokens_total") or 0) for s in summaries)
        if elapsed_sec > 0:
            tokens_per_min = tokens_total / (elapsed_sec / 60.0)
            tokens_per_sec = tokens_total / elapsed_sec
        else:
            tokens_per_min = 0.0
            tokens_per_sec = 0.0
        return {
            "counts": counts,
            "total_challenges": len(summaries),
            "verified_flags": verified_flags,
            "platform_confirmed": platform_confirmed,
            "active_workers": active_workers,
            "tokens_total": tokens_total,
            "tokens_per_min": round(tokens_per_min, 1),
            "tokens_per_sec": round(tokens_per_sec, 1),
            "lease_used": len(leases),
            "lease_limit": self.max_containers,
        }

    # ---- pending --------------------------------------------------------

    def invalidate_pending_cache(self) -> None:
        with self._pending_lock:
            self._pending_cache = None

    @staticmethod
    def _parse_json_output(text: str) -> Any:
        text = (text or "").strip()
        if not text:
            raise ValueError("empty output")
        try:
            return json.loads(text)
        except Exception:
            pass
        decoder = json.JSONDecoder()
        for idx, ch in enumerate(text):
            if ch in "[{":
                try:
                    obj, _end = decoder.raw_decode(text[idx:])
                    return obj
                except Exception:
                    continue
        raise ValueError("no JSON object found in output")

    def _run_ops(self, args: list[str], timeout: float = 15.0) -> dict[str, Any]:
        ops_path = self.ops_path
        if not ops_path.is_file():
            return {
                "ok": False,
                "returncode": None,
                "stdout": "",
                "stderr": "",
                "error": f"ops.py 未找到：{ops_path}（等待 ops 子模块就绪，或检查 --ops-script）",
                "command": None,
            }
        custom_config = False
        with contextlib.suppress(Exception):
            custom_config = Path(self.config_path).resolve() != DEFAULT_CONFIG_PATH.resolve()
        variants: list[list[str]]
        if custom_config:
            variants = [
                ["--config", str(self.config_path)] + args,
                args + ["--config", str(self.config_path)],
                args,
            ]
        else:
            variants = [args]

        last: dict[str, Any] | None = None
        for idx, variant in enumerate(variants):
            cmd = [sys.executable, str(ops_path)] + variant
            try:
                proc = subprocess.run(
                    cmd,
                    cwd=str(HARNESS_DIR),
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                )
            except subprocess.TimeoutExpired:
                return {
                    "ok": False,
                    "returncode": None,
                    "stdout": "",
                    "stderr": "",
                    "error": f"ops.py 执行超时（{timeout:.0f}s）",
                    "command": cmd,
                }
            except Exception as exc:  # pragma: no cover - defensive
                return {
                    "ok": False,
                    "returncode": None,
                    "stdout": "",
                    "stderr": "",
                    "error": f"无法启动 ops.py：{exc}",
                    "command": cmd,
                }
            ok = proc.returncode == 0
            out = {
                "ok": ok,
                "returncode": proc.returncode,
                "stdout": (proc.stdout or "")[-8000:],
                "stderr": (proc.stderr or "")[-8000:],
                "error": None,
                "command": cmd,
            }
            if not ok:
                errtext = ((proc.stderr or "") + "\n" + (proc.stdout or "")).strip()
                out["error"] = _truncate(errtext, 1200) or f"ops.py 退出码 {proc.returncode}"
            if custom_config and idx < len(variants) - 1 and not ok:
                low = ((proc.stderr or "") + " " + (proc.stdout or "")).lower()
                if "--config" in low and any(
                    needle in low
                    for needle in ("unrecognized", "no such option", "invalid choice", "usage:")
                ):
                    last = out
                    continue
            return out
        return last or {
            "ok": False,
            "returncode": None,
            "stdout": "",
            "stderr": "",
            "error": "ops.py 调用失败",
            "command": None,
        }

    def _ops_pending_result(self) -> dict[str, Any]:
        nowm = time.monotonic()
        with self._pending_lock:
            if self._pending_cache is not None and nowm - self._pending_cache[0] < self.pending_cache_ttl:
                return self._pending_cache[1]

        if not self.ops_path.is_file():
            res = {
                "ok": False,
                "raw_items": None,
                "error": f"ops.py 未找到：{self.ops_path}",
                "command": None,
            }
        else:
            run = self._run_ops(["pending"], timeout=6.0)
            if not run["ok"]:
                res = {
                    "ok": False,
                    "raw_items": None,
                    "error": run.get("error") or "ops.py pending 调用失败",
                    "command": run.get("command"),
                }
            else:
                try:
                    data = self._parse_json_output(run.get("stdout") or "")
                    if isinstance(data, list):
                        raw_items = data
                    elif isinstance(data, dict):
                        raw_items = None
                        for key in ("items", "pending", "queue", "data"):
                            if isinstance(data.get(key), list):
                                raw_items = data[key]
                                break
                        if raw_items is None:
                            raw_items = (
                                [data]
                                if any(
                                    k in data
                                    for k in ("challenge_id", "challenge", "kind", "type")
                                )
                                else []
                            )
                    else:
                        raise ValueError("expected a JSON list")
                    res = {
                        "ok": True,
                        "raw_items": raw_items,
                        "error": None,
                        "command": run.get("command"),
                    }
                except Exception as exc:
                    res = {
                        "ok": False,
                        "raw_items": None,
                        "error": f"ops.py pending 输出不是有效 JSON：{exc}",
                        "command": run.get("command"),
                    }
        with self._pending_lock:
            self._pending_cache = (nowm, res)
        return res

    def _normalize_ops_items(
        self,
        raw_items: list[Any],
        summary_by_id: dict[str, dict[str, Any]],
        raw_by_cid: dict[str, dict[str, Any]],
        now: float,
    ) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        for idx, raw_item in enumerate(raw_items):
            if not isinstance(raw_item, dict):
                continue
            merged = dict(raw_item)
            for nested_key in ("flag_entry", "subquestion", "sub"):
                nested = raw_item.get(nested_key)
                if isinstance(nested, dict):
                    for k, v in nested.items():
                        merged.setdefault(k, v)
            challenge_obj = raw_item.get("challenge")
            if isinstance(challenge_obj, dict):
                merged.setdefault("challenge_id", challenge_obj.get("id"))
                merged.setdefault("title", challenge_obj.get("title"))
                merged.setdefault("category", challenge_obj.get("category"))
            elif isinstance(challenge_obj, str):
                merged.setdefault("challenge_id", challenge_obj)
            raw = merged

            cid = str(
                raw.get("challenge_id")
                or raw.get("challenge")
                or raw.get("cid")
                or raw.get("challengeId")
                or ""
            )
            if not cid:
                maybe_id = raw.get("id")
                if isinstance(maybe_id, str) and maybe_id in summary_by_id:
                    cid = maybe_id
                elif isinstance(raw.get("task"), str):
                    cid = raw["task"]
            if not cid and isinstance(raw.get("id"), str) and "/" in raw["id"]:
                cid = raw["id"]

            kind_raw = str(
                raw.get("kind")
                or raw.get("type")
                or raw.get("action")
                or raw.get("pending_kind")
                or raw.get("reason_type")
                or ""
            ).lower()
            if not kind_raw and raw.get("action_name"):
                kind_raw = str(raw.get("action_name")).lower()

            def _map_kind(text: str) -> str | None:
                if any(w in text for w in ("target", "container", "instance", "靶机")):
                    return "target"
                if any(w in text for w in ("flag", "submit")):
                    return "flag"
                if any(
                    w in text
                    for w in ("decision", "stuck", "stalled", "requeue", "decide", "timeout")
                ):
                    return "decision"
                if text in ("other", "info"):
                    return "other"
                return None

            kind = _map_kind(kind_raw)
            if kind is None:
                if raw.get("flag") or raw.get("candidate_flag") or raw.get("flag_string"):
                    kind = "flag"
                elif raw.get("hypothesis") and not raw.get("last_error"):
                    kind = "target"
                elif (
                    raw.get("last_error") is not None
                    or raw.get("last_summary") is not None
                    or raw.get("last_next_steps") is not None
                    or kind_raw in ("stuck", "running_stalled")
                ):
                    kind = "decision"
                else:
                    kind = "other"

            if kind == "flag":
                sub_id = str(
                    raw.get("sub_id")
                    or raw.get("sub")
                    or raw.get("flag_id")
                    or raw.get("subquestion_id")
                    or raw.get("item_id")
                    or "main"
                )
                if not any(
                    raw.get(k) for k in ("sub_id", "sub", "flag_id", "subquestion_id")
                ):
                    maybe = raw.get("id")
                    if isinstance(maybe, str) and maybe not in summary_by_id:
                        sub_id = maybe
                sub_name = (
                    raw.get("sub_name")
                    or raw.get("sub_title")
                    or raw.get("label")
                    or raw.get("name")
                    or ""
                )
                flag = (
                    raw.get("flag")
                    or raw.get("candidate_flag")
                    or raw.get("flag_string")
                    or raw.get("value")
                    or ""
                )
                if not isinstance(flag, str):
                    flag = str(flag)
                flag = flag.strip()
                platform_status = raw.get("platform_status")
                if platform_status is None and isinstance(raw.get("platform"), dict):
                    platform_status = raw["platform"].get("status")
                item = {
                    "kind": "flag",
                    "challenge_id": cid,
                    "sub_id": sub_id,
                    "sub_name": str(sub_name) if sub_name and str(sub_name) != cid else "",
                    "flag": flag,
                    "verified": bool(raw.get("verified") or raw.get("local_verified")),
                    "verified_at": raw.get("verified_at"),
                    "confidence": raw.get("confidence")
                    if raw.get("confidence") is not None
                    else raw.get("score"),
                    "source": raw.get("source"),
                    "evidence": raw.get("evidence"),
                    "needs_review": bool(raw.get("needs_review")),
                    "reason": raw.get("reason") or raw.get("note"),
                    "platform_status": platform_status,
                    "ts": raw.get("ts") or raw.get("created_at") or raw.get("updated_at"),
                    "key": raw.get("key")
                    or raw.get("item_key")
                    or f"flag:{cid}:{sub_id}:{flag}",
                    "raw": raw,
                }
                items.append(item)
            elif kind == "target":
                hypothesis = (
                    raw.get("hypothesis")
                    or raw.get("reason")
                    or raw.get("summary")
                    or raw.get("note")
                    or raw.get("description")
                    or ""
                )
                item = {
                    "kind": "target",
                    "challenge_id": cid,
                    "hypothesis": str(hypothesis) if hypothesis else "",
                    "ts": raw.get("ts") or raw.get("created_at") or raw.get("updated_at"),
                    "key": raw.get("key") or f"target:{cid}",
                    "raw": raw,
                }
                items.append(item)
            elif kind == "decision":
                last_error = raw.get("last_error") or raw.get("error")
                last_summary = raw.get("last_summary") or raw.get("summary")
                last_next_steps = raw.get("last_next_steps") or raw.get("next_steps")
                reason = (
                    raw.get("reason")
                    or raw.get("decision_reason")
                    or raw.get("stuck_reason")
                    or last_error
                    or last_summary
                    or ""
                )
                item = {
                    "kind": "decision",
                    "challenge_id": cid,
                    "reason_code": raw.get("reason_code")
                    or raw.get("kind")
                    or kind_raw
                    or "needs_decision",
                    "reason": str(reason) if reason else "",
                    "last_error": last_error,
                    "last_summary": last_summary,
                    "last_next_steps": last_next_steps,
                    "stalled_sec": _as_float(raw.get("stalled_sec")),
                    "ts": raw.get("ts") or raw.get("created_at") or raw.get("updated_at"),
                    "key": raw.get("key")
                    or f"decision:{cid}:{raw.get('reason_code') or kind_raw or 'decision'}",
                    "raw": raw,
                }
                items.append(item)
            else:
                summary_text = (
                    raw.get("summary")
                    or raw.get("message")
                    or raw.get("reason")
                    or raw.get("description")
                )
                if not summary_text:
                    with contextlib.suppress(Exception):
                        summary_text = json.dumps(
                            {k: v for k, v in raw.items() if k != "raw"},
                            ensure_ascii=False,
                            sort_keys=True,
                        )
                item = {
                    "kind": "other",
                    "challenge_id": cid,
                    "summary": str(summary_text or "(无描述)"),
                    "ts": raw.get("ts") or raw.get("created_at") or raw.get("updated_at"),
                    "key": raw.get("key") or f"other:{cid}:{idx}",
                    "raw": raw,
                }
                items.append(item)

            if not item.get("challenge_id"):
                item["challenge_id"] = ""
            summary = summary_by_id.get(item.get("challenge_id") or "")
            if summary:
                for key in ("title", "category", "wave", "status", "difficulty"):
                    if item.get(key) in (None, ""):
                        item[key] = summary.get(key)
                if item.get("kind") == "target" and not item.get("hypothesis"):
                    item["hypothesis"] = summary.get("hypothesis") or ""
                if item.get("kind") == "decision":
                    raw_st = raw_by_cid.get(item["challenge_id"], {})
                    if item.get("last_error") is None:
                        item["last_error"] = raw_st.get("last_error")
                    if item.get("last_summary") is None:
                        item["last_summary"] = raw_st.get("last_summary")
                    if item.get("last_next_steps") is None:
                        item["last_next_steps"] = raw_st.get("last_next_steps")
                for key in ("attempts", "max_attempts", "elapsed_sec", "last_activity_at"):
                    if key not in item:
                        item[key] = summary.get(key)
            else:
                item.setdefault("title", item.get("title") or (item.get("challenge_id") or "未知题目"))
                item.setdefault("category", item.get("category") or "")
            ts_epoch = _epoch_from_any(item.get("ts"))
            if ts_epoch is None and summary:
                ts_epoch = summary.get("last_activity_epoch") or summary.get("notes_updated_epoch")
            item["ts_epoch"] = ts_epoch
            if item.get("kind") == "decision":
                if item.get("last_error") is None and summary:
                    item["last_error"] = summary.get("reason_summary")
        return items

    def _derive_pending(
        self,
        summary_by_id: dict[str, dict[str, Any]],
        raw_by_cid: dict[str, dict[str, Any]],
        flags_map: dict[str, list[dict[str, Any]]],
        now: float,
    ) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        for cid, summary in sorted(summary_by_id.items()):
            st = raw_by_cid.get(cid, {})
            status = summary.get("status")
            common_fields = {
                "challenge_id": cid,
                "title": summary.get("title") or cid,
                "category": summary.get("category") or "",
                "wave": summary.get("wave"),
                "status": status,
                "attempts": summary.get("attempts"),
                "max_attempts": summary.get("max_attempts"),
                "elapsed_sec": summary.get("elapsed_sec"),
                "last_activity_at": summary.get("last_activity_at"),
            }

            if status == "waiting_target" and not summary.get("has_target"):
                items.append(
                    {
                        "kind": "target",
                        "key": f"target:{cid}",
                        **common_fields,
                        "hypothesis": summary.get("hypothesis") or "",
                        "ts": st.get("updated_at") or summary.get("last_activity_at"),
                        "ts_epoch": summary.get("last_activity_epoch")
                        or _epoch_from_any(st.get("updated_at")),
                        "source": "derived",
                    }
                )

            for entry in flags_map.get(cid, []):
                flag = entry.get("flag") or ""
                if not flag:
                    continue
                if entry.get("platform_confirmed") or entry.get("platform_rejected"):
                    continue
                sub_id = str(entry.get("sub_id") or entry.get("id") or "main")
                items.append(
                    {
                        "kind": "flag",
                        "key": f"flag:{cid}:{sub_id}:{flag}",
                        **common_fields,
                        "sub_id": sub_id,
                        "sub_name": entry.get("name") or "",
                        "flag": flag,
                        "verified": bool(entry.get("verified")),
                        "verified_at": entry.get("verified_at"),
                        "confidence": entry.get("confidence"),
                        "evidence": entry.get("evidence"),
                        "needs_review": entry.get("needs_review"),
                        "source": entry.get("source"),
                        "reason": entry.get("reason"),
                        "platform_status": (entry.get("platform") or {}).get("status")
                        if entry.get("platform")
                        else None,
                        "ts": entry.get("verified_at")
                        or st.get("updated_at")
                        or summary.get("last_activity_at"),
                        "ts_epoch": _epoch_from_any(
                            entry.get("verified_at")
                            or st.get("updated_at")
                            or summary.get("last_activity_at")
                        ),
                        "derived": True,
                    }
                )

            stalled_sec: float | None = None
            if status == "running":
                markers = [
                    x
                    for x in (
                        summary.get("last_activity_epoch"),
                        summary.get("notes_updated_epoch"),
                        summary.get("started_epoch"),
                    )
                    if x is not None
                ]
                if markers:
                    stalled_sec = max(0.0, now - max(markers))
                    if stalled_sec < self.decision_stale_sec:
                        stalled_sec = None
            if status in ("stuck", "needs_review") or stalled_sec is not None:
                reason_text = (
                    st.get("last_error")
                    or st.get("last_summary")
                    or summary.get("reason_summary")
                    or (
                        "需要人工复核 flag 候选"
                        if status == "needs_review"
                        else ("运行停滞，超过阈值未更新" if stalled_sec is not None else "题目卡住")
                    )
                )
                reason_code = (
                    "stuck"
                    if status == "stuck"
                    else ("needs_review" if status == "needs_review" else "running_stalled")
                )
                items.append(
                    {
                        "kind": "decision",
                        "key": f"decision:{cid}:{reason_code}:{summary.get('attempts')}",
                        **common_fields,
                        "reason_code": reason_code,
                        "reason": str(reason_text),
                        "last_error": st.get("last_error"),
                        "last_summary": st.get("last_summary"),
                        "last_next_steps": st.get("last_next_steps"),
                        "stalled_sec": round(stalled_sec, 1) if stalled_sec is not None else None,
                        "notes_updated_at": summary.get("notes_updated_at"),
                        "ts": st.get("finished_at")
                        or st.get("updated_at")
                        or summary.get("last_activity_at"),
                        "ts_epoch": _epoch_from_any(
                            st.get("finished_at")
                            or st.get("updated_at")
                            or summary.get("last_activity_at")
                        ),
                        "derived": True,
                    }
                )
        return items

    def _resolve_pending(
        self,
        summary_by_id: dict[str, dict[str, Any]],
        raw_by_cid: dict[str, dict[str, Any]],
        flags_map: dict[str, list[dict[str, Any]]],
        now: float,
    ) -> dict[str, Any]:
        ops_res = self._ops_pending_result()
        if ops_res.get("ok"):
            items = self._normalize_ops_items(
                ops_res.get("raw_items") or [], summary_by_id, raw_by_cid, now
            )
            # Enrich ops items with status flag metadata (confidence/source/verified_at).
            flag_lookup: dict[tuple[str, str], dict[str, Any]] = {}
            for cid_key, entries in flags_map.items():
                for entry in entries:
                    fl = entry.get("flag") or ""
                    sub = str(entry.get("sub_id") or entry.get("id") or "main")
                    if fl:
                        flag_lookup[(cid_key, fl)] = entry
                        flag_lookup[(cid_key, f"{sub}:{fl}")] = entry
            for item in items:
                if item.get("kind") == "flag":
                    entry = flag_lookup.get((item.get("challenge_id") or "", item.get("flag") or "")) or flag_lookup.get(
                        (item.get("challenge_id") or "", f"{item.get('sub_id') or 'main'}:{item.get('flag') or ''}")
                    )
                    if entry:
                        if item.get("confidence") in (None, ""):
                            item["confidence"] = entry.get("confidence")
                        if not item.get("source"):
                            item["source"] = entry.get("source")
                        if not item.get("reason"):
                            item["reason"] = entry.get("reason")
                        if not item.get("verified_at"):
                            item["verified_at"] = entry.get("verified_at")
                        item["verified"] = bool(item.get("verified") or entry.get("verified"))
                        if not item.get("platform_status") and entry.get("platform"):
                            item["platform_status"] = entry["platform"].get("status")
            # ops.py pending may not emit stalled running challenges; add those
            # from local derivation so "需要决策" covers stalled workers too.
            derived = self._derive_pending(summary_by_id, raw_by_cid, flags_map, now)
            existing_decisions = {
                it.get("challenge_id") for it in items if it.get("kind") == "decision"
            }
            for d_item in derived:
                if (
                    d_item.get("kind") == "decision"
                    and d_item.get("reason_code") == "running_stalled"
                    and d_item.get("challenge_id") not in existing_decisions
                ):
                    items.append(d_item)
                    existing_decisions.add(d_item.get("challenge_id"))
            source = "ops"
            ops_error = None
        else:
            items = self._derive_pending(summary_by_id, raw_by_cid, flags_map, now)
            source = "derived"
            ops_error = ops_res.get("error")

        counts: dict[str, int] = {"target": 0, "flag": 0, "decision": 0, "other": 0, "total": 0}
        for item in items:
            kind = item.get("kind") or "other"
            counts[kind] = counts.get(kind, 0) + 1
            counts["total"] += 1
        items.sort(
            key=lambda it: (
                KIND_RANK.get(it.get("kind") or "other", 9),
                it.get("challenge_id") or "",
                it.get("sub_id") or "",
                it.get("flag") or "",
                it.get("ts_epoch") or 0,
            )
        )
        return {
            "source": source,
            "ops_error": ops_error,
            "ops_path": str(self.ops_path),
            "ops_exists": self.ops_path.is_file(),
            "items": items,
            "counts": counts,
        }

    # ---- supervisor chat ------------------------------------------------

    @staticmethod
    def _norm_chat_message(rec: dict[str, Any]) -> dict[str, Any]:
        ts = str(rec.get("ts") or rec.get("time") or "")
        role = str(rec.get("role") or "system")
        if role not in ("human", "supervisor", "system"):
            role = "system"
        text = rec.get("text")
        if not isinstance(text, str):
            text = "" if text is None else str(text)
        out: dict[str, Any] = {
            "ts": ts,
            "ts_epoch": _epoch_from_any(ts) if ts else None,
            "role": role,
            "text": text,
            "kind": str(rec.get("kind") or "chat"),
        }
        if rec.get("from") is not None:
            out["from"] = str(rec.get("from"))
        return out

    def _load_chat_messages(self, limit: int) -> list[dict[str, Any]]:
        raw = tail_json_lines(self.chat_path, max(1, int(limit)))
        return [self._norm_chat_message(rec) for rec in raw]

    @staticmethod
    def _path_version(path: Path) -> str:
        try:
            st = os.stat(path)
        except OSError:
            return "0"
        return hashlib.sha1(f"{st.st_mtime_ns}:{st.st_size}".encode()).hexdigest()[:16]

    def _read_supervisor_status(self, now: float) -> dict[str, Any]:
        data = self._load_json_file(self.supervisor_status_path)
        if not isinstance(data, dict):
            return {
                "exists": False,
                "running": False,
                "alive": False,
                "busy": False,
                "pid": None,
                "session_id": None,
                "rpc_alive": False,
                "rpc_restarts": 0,
                "last_wake_at": None,
                "last_error": None,
                "started_at": None,
            }
        updated = data.get("heartbeat_epoch") or data.get("updated_at")
        updated_epoch = _epoch_from_any(updated)
        age = max(0.0, now - updated_epoch) if updated_epoch is not None else None
        running = bool(data.get("running"))
        pid = _as_int(data.get("pid"))
        pid_alive = True
        if pid:
            try:
                os.kill(pid, 0)
                pid_alive = True
            except ProcessLookupError:
                pid_alive = False
            except PermissionError:
                pid_alive = True
            except Exception:
                pid_alive = True
        alive = bool(
            running
            and pid_alive
            and age is not None
            and age <= self.supervisor_stale_sec
        )
        return {
            "exists": True,
            "running": running,
            "alive": alive,
            "busy": bool(data.get("busy")),
            "pid": pid,
            "session_id": data.get("session_id"),
            "rpc_alive": bool(data.get("rpc_alive")),
            "rpc_restarts": _as_int(data.get("rpc_restarts"), 0) or 0,
            "last_wake_at": data.get("last_wake_at"),
            "last_error": data.get("last_error"),
            "started_at": data.get("started_at"),
        }

    @staticmethod
    def _extract_human_needs(text: str) -> str:
        lines = text.splitlines()
        items: list[str] = []
        in_section = False
        kw = re.compile(r"需要人工|需人工|人工处理|人工介入")
        ignore = {"无", "暂无", "没有", "none", "n/a", "-", "—"}
        for line in lines:
            s = line.strip()
            if re.match(r"^#{1,6}\s*", s):
                in_section = bool(kw.search(s))
                continue
            if in_section:
                cleaned = re.sub(r"^[-*•]\s*", "", s).strip()
                if cleaned and cleaned.lower() not in ignore and cleaned not in ignore:
                    items.append(s)
            elif kw.search(s) and "无需人工" not in s:
                items.append(s)
        if not items:
            return ""
        return _truncate(" | ".join(items[:6]), 600)

    def _pending_inbox_count(self) -> int:
        try:
            lines = self.inbox_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except Exception:
            return 0
        return sum(1 for ln in lines if ln.strip())

    def build_chat_payload(self, limit: int | None = None) -> dict[str, Any]:
        lim = self.chat_limit if limit is None else max(1, min(500, int(limit)))
        messages = self._load_chat_messages(lim)
        now = time.time()
        sup = self._read_supervisor_status(now)
        alive = bool(sup.get("alive"))
        last_human_epoch: float | None = None
        last_sup_epoch: float | None = None
        for msg in messages:
            ep = msg.get("ts_epoch")
            if ep is None:
                continue
            if msg["role"] == "human":
                last_human_epoch = ep if last_human_epoch is None else max(last_human_epoch, ep)
            elif msg["role"] == "supervisor":
                last_sup_epoch = ep if last_sup_epoch is None else max(last_sup_epoch, ep)
        waiting_reply = bool(
            last_human_epoch is not None
            and (last_sup_epoch is None or last_human_epoch > last_sup_epoch)
        )
        unanswered = bool(
            waiting_reply
            and (
                not alive
                or (now - last_human_epoch) >= self.chat_unanswered_sec  # type: ignore[operator]
            )
        )
        needs_human_text = ""
        for msg in reversed(messages):
            if msg["role"] == "supervisor":
                needs_human_text = self._extract_human_needs(msg["text"])
                if needs_human_text:
                    break
        notice = ""
        if not alive:
            if sup.get("exists") and sup.get("running"):
                notice = "总管状态异常（心跳超时或进程已退出）；消息会保存在 inbox，启动 supervisor.py 后处理。"
            else:
                notice = "总管未启动或已离线；消息会保存在 inbox，启动 supervisor.py 后处理。"
        elif waiting_reply and unanswered:
            notice = "总管尚未回复（可能正在处理或巡检中，请稍候）。"
        return {
            "messages": messages,
            "version": self._path_version(self.chat_path),
            "limit": lim,
            "supervisor": sup,
            "alive": alive,
            "pending_inbox": self._pending_inbox_count(),
            "waiting_reply": waiting_reply,
            "unanswered": unanswered,
            "needs_human": bool(needs_human_text),
            "needs_human_text": needs_human_text,
            "notice": notice,
        }

    def send_chat(self, body: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(body, dict):
            raise ValueError("request body must be a JSON object")
        raw_text = body.get("text")
        if not isinstance(raw_text, str):
            raise ValueError("text 必须是字符串")
        text = raw_text.replace("\x00", "").strip()
        if not text:
            raise ValueError("消息内容不能为空")
        if len(text) > self.chat_max_len:
            raise ValueError(f"消息过长（最多 {self.chat_max_len} 字符）")
        from_raw = body.get("from")
        from_ = "human"
        if from_raw is not None:
            if not isinstance(from_raw, str):
                raise ValueError("from 必须是字符串")
            from_ = from_raw.strip() or "human"
            if len(from_) > 64:
                raise ValueError("from 过长（最多 64 字符）")
        ts = _now_iso()
        chat_rec = {"ts": ts, "role": "human", "text": text, "kind": "chat", "from": from_}
        inbox_rec = {"ts": ts, "from": from_, "text": text}
        # Write chat first so supervisor's inbox consumer can de-duplicate.
        append_jsonl(self.chat_path, chat_rec)
        append_jsonl(self.inbox_path, inbox_rec)
        return {"ok": True, "ts": ts, "from": from_, "message": chat_rec}

    # ---- events ---------------------------------------------------------

    def _update_status_changes(
        self, summary_by_id: dict[str, dict[str, Any]], now: float, now_iso: str
    ) -> None:
        current = {
            cid: (str(s.get("status") or ""), str(s.get("title") or cid))
            for cid, s in summary_by_id.items()
        }
        changes: list[tuple[str, str, dict[str, Any], str]] = []
        with self._status_lock:
            prev = self._last_status_map
            if prev is None:
                self._last_status_map = current
                return
            for cid, (status, title) in current.items():
                if cid not in prev:
                    changes.append(("challenge_added", cid, {"status": status}, title))
                elif prev[cid][0] != status:
                    changes.append(
                        (
                            "status_changed",
                            cid,
                            {"from_status": prev[cid][0], "to_status": status},
                            title,
                        )
                    )
            for cid, (status, title) in prev.items():
                if cid not in current:
                    changes.append(("challenge_removed", cid, {"from_status": status}, title))
            self._last_status_map = current
            for event, cid, fields, title in changes:
                self._synth_seq += 1
                rec = {
                    "ts": now_iso,
                    "ts_epoch": now,
                    "event": event,
                    "challenge_id": cid,
                    "title": title,
                    "_id": f"synth:{self._synth_seq}",
                }
                rec.update(fields)
                self._synthetic_events.append(rec)

    @staticmethod
    def _event_message(event: str, rec: dict[str, Any], ok: bool | None = None) -> str:
        flag = rec.get("flag") or rec.get("candidate_flag") or ""
        reason = rec.get("reason") or rec.get("error") or rec.get("message") or ""
        if event == "worker_started":
            return f"Worker 启动（PID {rec.get('pid', '?')}，profile={rec.get('profile', '?')}）"
        if event == "worker_spawned":
            return f"派生 worker 进程（PID {rec.get('pid', '?')}）"
        if event == "worker_finished":
            timed = "，超时" if rec.get("timed_out") else ""
            dur = fmt_duration_short(rec.get("duration_sec"))
            return f"Worker 结束：{rec.get('status', '?')}，耗时 {dur}{timed}"
        if event == "challenge_finalized":
            err = _truncate(rec.get("last_error") or "", 120)
            extra = f" · {err}" if err else ""
            return (
                f"题目定稿：{rec.get('status', '?')}，耗时 "
                f"{fmt_duration_short(rec.get('elapsed_sec'))}{extra}"
            )
        if event == "flag_verified":
            return f"Flag 通过本地验证：{_truncate(flag, 120)}"
        if event == "flag_ledger":
            valid = rec.get("valid")
            label = "有效" if valid else "无效"
            sub = rec.get("sub_id")
            sub_txt = f"（{sub}）" if sub else ""
            extra = f" · {_truncate(reason, 100)}" if reason else ""
            return f"Flag 账本：{label}{sub_txt} {_truncate(flag, 120)}{extra}"
        if event == "submission":
            label = "确认成功" if ok is True else ("失败" if ok is False else "已记录")
            extra = f" · {_truncate(reason, 100)}" if reason else ""
            return f"平台提交回执：{label} {_truncate(flag, 120)}{extra}"
        if event == "status_changed":
            return f"状态变化：{rec.get('from_status', '?')} → {rec.get('to_status', '?')}"
        if event == "challenge_added":
            return f"新题目入库（状态 {rec.get('status', '?')}）"
        if event == "challenge_removed":
            return f"题目目录消失（原状态 {rec.get('from_status', '?')}）"
        if event == "challenge_requeued":
            extra = f"（{reason}）" if reason else ""
            return f"人工重新排队{extra}"
        if event == "container_acquired":
            hypothesis = _truncate(rec.get("hypothesis") or "", 100)
            extra = f" · {hypothesis}" if hypothesis else ""
            return f"申请靶机槽位：TTL {rec.get('ttl_sec', '?')}s{extra}"
        if event == "container_released":
            return "释放靶机槽位"
        if event == "container_expired":
            extra = f"（{reason}）" if reason else ""
            return f"靶机租约过期自动释放{extra}"
        if event == "container_denied":
            extra = f"：{reason}" if reason else ""
            return f"靶机申请被拒绝{extra}"
        if event == "consult_request_created":
            return "创建顾问请求（等待人工/顾问模型）"
        if event == "consult_answered":
            return "顾问请求已回复"
        extras = []
        for key, value in rec.items():
            if key in {
                "ts",
                "ts_epoch",
                "event",
                "challenge_id",
                "title",
                "_id",
                "flag",
                "reason",
                "message",
                "raw",
            }:
                continue
            if isinstance(value, (str, int, float, bool)) and value not in ("", None):
                extras.append(f"{key}={value}")
            if len(extras) >= 4:
                break
        return event + (" · " + ", ".join(extras) if extras else "")

    def _norm_event(
        self,
        source: str,
        rec: dict[str, Any],
        *,
        event: str | None = None,
        summary_by_id: dict[str, dict[str, Any]] | None = None,
        fixed_id: str | None = None,
    ) -> dict[str, Any]:
        raw_ts = rec.get("ts")
        if raw_ts is None:
            raw_ts = rec.get("timestamp") or rec.get("time")
        ts_epoch = _epoch_from_any(raw_ts)
        if isinstance(raw_ts, (int, float)):
            ts = _iso_from_epoch(ts_epoch)
        elif raw_ts is not None:
            ts = str(raw_ts)
        else:
            ts = None
        cid = rec.get("challenge_id") or rec.get("challenge") or rec.get("cid") or ""
        if isinstance(cid, dict):
            cid = cid.get("id") or ""
        cid = str(cid)
        ev = event or rec.get("event") or rec.get("kind") or "event"
        if source == "submissions" and not event:
            ev = "submission"
        if source == "flags_ledger" and not event:
            ev = "flag_ledger"
        title = rec.get("title")
        if not title and summary_by_id and cid in summary_by_id:
            title = summary_by_id[cid].get("title")
        flag = rec.get("flag") or rec.get("candidate_flag") or ""
        status = rec.get("status") or rec.get("result") or rec.get("to_status") or ""
        ok = _submission_ok(rec) if ev == "submission" else None
        if ev == "flag_verified" and ok is None:
            ok = True
        valid = rec.get("valid")
        if valid is None and ev == "flag_verified":
            valid = True
        if ev == "submission":
            if ok is True:
                status = "confirmed"
            elif ok is False:
                status = "rejected"
            elif not status:
                status = "recorded"
        if ev == "flag_ledger" and valid is None:
            valid = bool(rec.get("verified"))
        sub_id = rec.get("sub_id") or rec.get("sub") or ""
        reason = rec.get("reason") or rec.get("error") or ""
        message = self._event_message(ev, rec, ok=ok)
        if fixed_id:
            eid = fixed_id
        else:
            digest = hashlib.sha1(
                json.dumps([source, rec], ensure_ascii=False, sort_keys=True, default=str).encode()
            ).hexdigest()[:16]
            eid = f"{source}:{digest}"
        return {
            "id": eid,
            "source": source,
            "ts": ts,
            "ts_epoch": ts_epoch,
            "event": str(ev),
            "challenge_id": cid,
            "title": title or "",
            "flag": str(flag) if flag else "",
            "status": str(status) if status else "",
            "sub_id": str(sub_id) if sub_id else "",
            "reason": _truncate(reason, 300),
            "ok": ok,
            "valid": valid,
            "message": message,
        }

    def _collect_events(
        self,
        summary_by_id: dict[str, dict[str, Any]],
        now: float,
        now_iso: str,
    ) -> list[dict[str, Any]]:
        events: list[dict[str, Any]] = []
        raw_events = self._load_jsonl(self.events_log)
        recent_events = raw_events[-400:]
        for rec in recent_events:
            events.append(self._norm_event("events", rec, summary_by_id=summary_by_id))

        verified_markers: list[tuple[str, str, float]] = []
        for rec in recent_events:
            ev = rec.get("event")
            if ev in ("flag_verified", "flag_ledger") and rec.get("flag"):
                verified_markers.append(
                    (
                        str(rec.get("challenge_id") or ""),
                        str(rec.get("flag") or ""),
                        _epoch_from_any(rec.get("ts")) or 0.0,
                    )
                )
        ledger = self._load_jsonl(self.flags_ledger)
        for rec in ledger[-250:]:
            cid = str(rec.get("challenge_id") or rec.get("challenge") or "")
            flag = str(rec.get("flag") or "")
            ts_ep = _epoch_from_any(rec.get("ts")) or 0.0
            if rec.get("valid"):
                duplicate = any(
                    vcid == cid and vflag == flag and abs(vts - ts_ep) <= 5.0
                    for vcid, vflag, vts in verified_markers
                )
                if duplicate:
                    continue
            events.append(
                self._norm_event(
                    "flags_ledger", rec, event="flag_ledger", summary_by_id=summary_by_id
                )
            )

        subs = self._load_jsonl(self.submissions_path)
        for rec in subs[-250:]:
            events.append(
                self._norm_event(
                    "submissions", rec, event="submission", summary_by_id=summary_by_id
                )
            )

        with self._status_lock:
            synthetic = list(self._synthetic_events)
        for rec in synthetic:
            events.append(
                self._norm_event(
                    "status",
                    rec,
                    event=rec.get("event"),
                    summary_by_id=summary_by_id,
                    fixed_id=rec.get("_id"),
                )
            )

        events.sort(key=lambda e: (e.get("ts_epoch") or 0.0, e.get("id") or ""), reverse=True)
        return events[: self.events_limit]

    # ---- snapshots ------------------------------------------------------

    def build_snapshot(self) -> dict[str, Any]:
        now = time.time()
        now_iso = _now_iso(now)
        ledger, subs = self._ledger_and_submissions()
        ledger_by_cid = self._group_records(ledger)
        submissions_by_cid = self._group_records(subs)

        raw_entries: list[tuple[Path, dict[str, Any]]] = []
        for path in iter_challenge_status_paths(self.cfg):
            st = self.cache.get(path, read_status_path)
            if isinstance(st, dict):
                raw_entries.append((path, st))

        summaries: list[dict[str, Any]] = []
        summary_by_id: dict[str, dict[str, Any]] = {}
        raw_by_cid: dict[str, dict[str, Any]] = {}
        flags_map: dict[str, list[dict[str, Any]]] = {}
        for path, st in raw_entries:
            summary, flags = self._build_summary(
                st, path, now, ledger_by_cid, submissions_by_cid
            )
            cid = summary["id"]
            summaries.append(summary)
            summary_by_id[cid] = summary
            raw_by_cid[cid] = st
            flags_map[cid] = flags
        summaries.sort(key=lambda s: s.get("id", ""))

        self._update_status_changes(summary_by_id, now, now_iso)
        competition = self._compute_elapsed(raw_entries, now)
        leases = self._collect_leases(summary_by_id, now)
        overview = self._build_overview(
            summaries, ledger, subs, leases, float(competition["elapsed_sec"])
        )
        pending = self._resolve_pending(summary_by_id, raw_by_cid, flags_map, now)
        events = self._collect_events(summary_by_id, now, now_iso)
        chat = self.build_chat_payload(self.chat_limit)

        return {
            "ok": True,
            "now": now_iso,
            "now_epoch": round(now, 3),
            "thresholds": {
                "notes_warn_sec": self.notes_warn_sec,
                "notes_stale_sec": self.notes_stale_sec,
                "decision_stale_sec": self.decision_stale_sec,
                "container_ttl_sec": self.container_ttl_sec,
            },
            "competition": competition,
            "overview": overview,
            "leases": leases,
            "challenges": summaries,
            "pending": pending,
            "events": events,
            "chat": chat,
            "meta": {
                "config_path": self.config_path,
                "state_dir": str(self.state_dir),
                "challenges_dir": str(self.challenges_dir),
                "logs_dir": str(self.logs_dir),
                "results_dir": str(self.results_dir),
                "ops_path": str(self.ops_path),
                "ops_exists": self.ops_path.is_file(),
                "status_labels": STATUS_LABELS_CN,
            },
        }

    def snapshot_with_signature(self) -> tuple[dict[str, Any], str]:
        snap = self.build_snapshot()
        stable = dict(snap)
        for key in ("now", "now_epoch"):
            stable.pop(key, None)
        comp = dict(stable.get("competition") or {})
        comp.pop("elapsed_sec", None)
        stable["competition"] = comp
        overview = dict(stable.get("overview") or {})
        overview.pop("tokens_per_min", None)
        overview.pop("tokens_per_sec", None)
        stable["overview"] = overview
        stable["leases"] = [
            {k: v for k, v in lease.items() if k != "remaining_sec"}
            for lease in stable.get("leases") or []
        ]
        stable["challenges"] = [
            {k: v for k, v in ch.items() if k != "notes_age_sec"}
            for ch in stable.get("challenges") or []
        ]
        sig = hashlib.sha1(
            json.dumps(stable, ensure_ascii=False, sort_keys=True, default=str).encode()
        ).hexdigest()
        return snap, sig

    # ---- detail / raw events -------------------------------------------

    def _status_path_for_cid(self, cid: str) -> Path | None:
        try:
            cat, name = split_cid(cid)
        except Exception:
            return None
        if cat in (".", "..") or name in (".", "..") or "/" in name or "\\" in name or "\\" in cat:
            return None
        root = self.challenges_dir.resolve()
        candidate = (self.challenges_dir / cat / name / "status.json").resolve()
        try:
            candidate.relative_to(root)
        except Exception:
            return None
        return candidate

    def get_challenge_detail(self, cid: str) -> dict[str, Any] | None:
        path = self._status_path_for_cid(cid)
        if path is None:
            return None
        st = self.cache.get(path, read_status_path)
        if not isinstance(st, dict):
            return None
        now = time.time()
        ledger, subs = self._ledger_and_submissions()
        ledger_by_cid = self._group_records(ledger)
        submissions_by_cid = self._group_records(subs)
        summary, flags = self._build_summary(
            st, path, now, ledger_by_cid, submissions_by_cid
        )
        cdir = path.parent
        meta = st.get("metadata") if isinstance(st.get("metadata"), dict) else {}

        notes_path = cdir / "notes.md"
        notes_text = ""
        notes_exists = notes_path.is_file()
        notes_truncated = False
        notes_size = 0
        notes_mtime_epoch = None
        if notes_exists:
            try:
                notes_size = notes_path.stat().st_size
                notes_mtime_epoch = notes_path.stat().st_mtime
                with notes_path.open("rb") as f:
                    raw = f.read(512 * 1024)
                notes_text = raw.decode("utf-8", "replace")
                if notes_size > len(raw):
                    notes_truncated = True
            except OSError:
                notes_exists = False

        activity_path = cdir / "activity.jsonl"
        act_recs = tail_json_lines(activity_path, max(self.activity_limit * 2, 60))
        activity = [_norm_activity(r) for r in act_recs][-self.activity_limit :]
        activity.reverse()  # newest first
        if activity_path.is_file():
            try:
                act_mtime = activity_path.stat().st_mtime
            except OSError:
                act_mtime = None
        else:
            act_mtime = None

        result_path: Path | None = None
        lr = st.get("last_result_file")
        if isinstance(lr, str) and lr:
            p = Path(lr)
            if not p.is_absolute():
                p = (HARNESS_DIR / p).resolve()
            if p.is_file():
                result_path = p
        if result_path is None:
            cand = self.results_dir / f"{slug_of(cid)}.json"
            if cand.is_file():
                result_path = cand
        result_data = self._load_json_file(result_path) if result_path else None
        result: dict[str, Any] = {"exists": False}
        if isinstance(result_data, dict):
            result = {
                "exists": True,
                "ts": result_data.get("ts"),
                "duration_sec": result_data.get("duration_sec"),
                "timed_out": result_data.get("timed_out"),
                "returncode": result_data.get("returncode"),
                "stop_reason": result_data.get("stop_reason"),
                "error_message": result_data.get("error_message"),
                "usage": result_data.get("usage"),
                "tool_counts": result_data.get("tool_counts"),
                "final_text": _truncate(result_data.get("final_text") or "", 12000),
                "structured_result": result_data.get("structured_result"),
                "settled_aborted": result_data.get("settled_aborted"),
                "retry_errors": result_data.get("retry_errors"),
                "stderr_tail": _truncate(result_data.get("stderr_tail") or "", 2000),
                "prompt_profile": result_data.get("prompt_profile"),
            }

        raw_log_path = self.logs_dir / f"{slug_of(cid)}.events.jsonl"
        if not raw_log_path.is_file():
            events_file = result_data.get("events_file") if isinstance(result_data, dict) else None
            if isinstance(events_file, str) and events_file:
                p = Path(events_file)
                if not p.is_absolute():
                    p = (HARNESS_DIR / p).resolve()
                if p.is_file():
                    raw_log_path = p
        raw_log_info = {
            "exists": raw_log_path.is_file(),
            "size": raw_log_path.stat().st_size if raw_log_path.is_file() else 0,
        }
        k_jsonl = cdir / "knowledge.jsonl"
        k_md = cdir / "knowledge.md"
        k_text = ""
        k_count = 0
        if k_md.is_file():
            try:
                raw_k = k_md.read_bytes()[:512 * 1024]
                k_text = raw_k.decode("utf-8", "replace")
            except OSError:
                k_text = ""
        if k_jsonl.is_file():
            try:
                k_count = sum(1 for line in k_jsonl.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip())
            except OSError:
                k_count = 0
        knowledge_info = {
            "exists": k_md.is_file() or k_jsonl.is_file(),
            "count": k_count,
            "text": k_text,
        }

        subquestions = _normalize_subquestions(
            st.get("subquestions") or meta.get("subquestions") or meta.get("sub_challenges")
        )
        tags = st.get("tags") or meta.get("tags") or []
        return {
            "challenge": summary,
            "description": st.get("description") or "",
            "tags": tags if isinstance(tags, list) else [],
            "metadata": meta,
            "notes": {
                "exists": notes_exists,
                "text": notes_text,
                "truncated": notes_truncated,
                "size": notes_size,
                "mtime_epoch": notes_mtime_epoch,
                "updated_at": summary.get("notes_updated_at"),
                "updated_epoch": summary.get("notes_updated_epoch"),
                "age_sec": summary.get("notes_age_sec"),
            },
            "activity": activity,
            "activity_mtime_epoch": act_mtime,
            "flags": flags,
            "subquestions": subquestions,
            "result": result,
            "last_summary": st.get("last_summary"),
            "last_next_steps": st.get("last_next_steps"),
            "last_error": st.get("last_error"),
            "last_stop_reason": st.get("last_stop_reason"),
            "last_usage": st.get("last_usage"),
            "last_duration_sec": st.get("last_duration_sec"),
            "phase": st.get("phase"),
            "phase_since": st.get("phase_since"),
            "heartbeat_at": st.get("heartbeat_at"),
            "last_event_at": st.get("last_event_at"),
            "last_token_at": st.get("last_token_at"),
            "last_tool": st.get("last_tool"),
            "context_tokens": _as_int(st.get("context_tokens")),
            "cumulative_tokens": _as_int(st.get("cumulative_tokens")),
            "wrapup": st.get("wrapup"),
            "pi_session_id": st.get("pi_session_id"),
            "pi_session_dir": st.get("pi_session_dir"),
            "branches": summary.get("branches") or [],
            "knowledge": knowledge_info,
            "raw_events": raw_log_info,
        }

    def get_raw_events(self, cid: str, lines: int = 120) -> dict[str, Any]:
        path = self._status_path_for_cid(cid)
        if path is None:
            raise ValueError("invalid challenge id")
        lines = max(1, min(500, int(lines)))
        log_path = self.logs_dir / f"{slug_of(cid)}.events.jsonl"
        if not log_path.is_file():
            st = self.cache.get(path, read_status_path)
            if isinstance(st, dict):
                res_file = st.get("last_result_file")
                if isinstance(res_file, str) and res_file:
                    p = Path(res_file)
                    if not p.is_absolute():
                        p = (HARNESS_DIR / p).resolve()
                    data = self._load_json_file(p) if p.is_file() else None
                    if isinstance(data, dict) and isinstance(data.get("events_file"), str):
                        p2 = Path(data["events_file"])
                        if not p2.is_absolute():
                            p2 = (HARNESS_DIR / p2).resolve()
                        if p2.is_file():
                            log_path = p2
        if not log_path.is_file():
            return {
                "ok": True,
                "exists": False,
                "path": str(log_path),
                "lines": [],
                "requested_lines": lines,
                "size": 0,
            }
        stat = log_path.stat()
        raw_lines = tail_lines(log_path, lines, initial_bytes=256 * 1024)
        out_lines = []
        any_truncated = False
        for line in raw_lines:
            if len(line) > 4000:
                any_truncated = True
                out_lines.append(line[:4000] + f" … [单行截断，原长 {len(line)} 字符]")
            else:
                out_lines.append(line)
        return {
            "ok": True,
            "exists": True,
            "path": str(log_path),
            "size": stat.st_size,
            "mtime_epoch": stat.st_mtime,
            "lines": out_lines,
            "requested_lines": lines,
            "any_line_truncated": any_truncated,
        }

    # ---- ops actions ----------------------------------------------------

    def _validate_cid(self, value: Any) -> str:
        cid = str(value or "").strip()
        try:
            cat, name = split_cid(cid)
        except Exception as exc:
            raise ValueError(str(exc))
        if (
            cat in (".", "..")
            or name in (".", "..")
            or "/" in name
            or "\\" in cat
            or "\\" in name
        ):
            raise ValueError(f"invalid challenge id: {cid!r}")
        if cat.startswith("-") or name.startswith("-"):
            raise ValueError(f"invalid challenge id: {cid!r}")
        return cid

    def execute_action(self, action: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        if action not in ALLOWED_ACTIONS:
            return 404, {"ok": False, "error": f"unknown action: {action}"}
        if not isinstance(body, dict):
            return 400, {"ok": False, "error": "request body must be a JSON object"}
        try:
            cid = self._validate_cid(body.get("challenge") or body.get("challenge_id"))
        except ValueError as exc:
            return 400, {"ok": False, "error": str(exc)}

        args: list[str] = [action, "--challenge", cid]
        if action == "target-grant":
            host = str(body.get("host") or "").strip()
            port_raw = body.get("port")
            if not host or any(ch.isspace() for ch in host):
                return 400, {"ok": False, "error": "host 不能为空且不能包含空白字符"}
            port = _as_int(port_raw)
            if port is None or not (1 <= port <= 65535):
                return 400, {"ok": False, "error": "port 必须是 1-65535 的整数"}
            args += ["--host", host, "--port", str(port)]
        elif action == "flag-result":
            sub = str(body.get("sub") or body.get("sub_id") or "main").strip() or "main"
            flag = str(body.get("flag") or "").strip()
            if not flag:
                return 400, {"ok": False, "error": "flag 不能为空"}
            if flag.startswith("-"):
                return 400, {"ok": False, "error": "flag 格式不合法"}
            ok_val = body.get("ok")
            if ok_val is None:
                result_val = body.get("result")
                if isinstance(result_val, bool):
                    ok_val = result_val
                elif isinstance(result_val, str):
                    low = result_val.strip().lower()
                    if low in ("ok", "success", "true", "confirmed", "accepted", "1"):
                        ok_val = True
                    elif low in ("fail", "failed", "rejected", "false", "0"):
                        ok_val = False
            if not isinstance(ok_val, bool):
                return 400, {"ok": False, "error": "需要 ok 布尔值，或 result='ok'/'fail'"}
            args += ["--sub", sub, "--flag", flag, "--ok" if ok_val else "--fail"]
        elif action == "note":
            text = body.get("text")
            if not isinstance(text, str) or not text.strip():
                return 400, {"ok": False, "error": "text 不能为空"}
            args += ["--text", text]
        elif action == "requeue":
            thinking = body.get("thinking")
            if thinking is not None and str(thinking).strip():
                thinking_s = str(thinking).strip()
                if thinking_s.startswith("-"):
                    return 400, {"ok": False, "error": "thinking 取值不合法"}
                args += ["--thinking", thinking_s]
            priority = body.get("priority")
            if priority is not None and str(priority).strip() != "":
                prio = _as_int(priority)
                if prio is None:
                    return 400, {"ok": False, "error": "priority 必须是整数"}
                args += ["--priority", str(prio)]
        elif action == "set":
            changed = False
            wave = body.get("wave")
            if wave is not None and str(wave).strip() != "":
                wave_int = _as_int(wave)
                if wave_int is None:
                    return 400, {"ok": False, "error": "wave 必须是整数"}
                args += ["--wave", str(wave_int)]
                changed = True
            difficulty = body.get("difficulty")
            if difficulty is not None and str(difficulty).strip():
                diff_s = str(difficulty).strip()
                if diff_s.startswith("-"):
                    return 400, {"ok": False, "error": "difficulty 取值不合法"}
                args += ["--difficulty", diff_s]
                changed = True
            priority = body.get("priority")
            if priority is not None and str(priority).strip() != "":
                prio = _as_int(priority)
                if prio is None:
                    return 400, {"ok": False, "error": "priority 必须是整数"}
                args += ["--priority", str(prio)]
                changed = True
            if not changed:
                return 400, {"ok": False, "error": "至少需要 wave / difficulty / priority 之一"}
        elif action in ("stop", "abandon", "target-release"):
            if action == "stop" and body.get("branch") not in (None, ""):
                branch = str(body.get("branch")).strip()
                if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", branch):
                    return 400, {"ok": False, "error": "branch id 不合法"}
                args += ["--branch", branch]
        else:  # pragma: no cover - guarded by ALLOWED_ACTIONS
            return 404, {"ok": False, "error": f"unknown action: {action}"}

        run = self._run_ops(args, timeout=20.0)
        self.invalidate_pending_cache()
        if not run["ok"]:
            payload: dict[str, Any] = {
                "ok": False,
                "action": action,
                "challenge": cid,
                "error": run.get("error") or "ops.py 调用失败",
                "returncode": run.get("returncode"),
                "stdout": run.get("stdout"),
                "stderr": run.get("stderr"),
                "command": run.get("command"),
            }
            if run.get("returncode") is None and "未找到" in (run.get("error") or ""):
                return 503, payload
            return 502, payload
        return 200, {
            "ok": True,
            "action": action,
            "challenge": cid,
            "returncode": run.get("returncode"),
            "stdout": run.get("stdout"),
            "stderr": run.get("stderr"),
        }


# ---------------------------------------------------------------------------
# HTTP server / SSE
# ---------------------------------------------------------------------------


class DashboardHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address, handler_cls, app: DashboardState):
        super().__init__(server_address, handler_cls)
        self.app = app


class DashboardHandler(BaseHTTPRequestHandler):
    server_version = "CISCNHarnessDashboard/1.0"
    protocol_version = "HTTP/1.1"

    @property
    def app(self) -> DashboardState:
        return self.server.app  # type: ignore[attr-defined]

    def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A003
        # Keep stdout/stderr quiet; startup banner is printed by main().
        return

    # ---- response helpers ----------------------------------------------

    def _send_json(self, status: int, payload: Any) -> None:
        data = json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _send_error_json(self, status: int, message: str, **extra: Any) -> None:
        payload = {"ok": False, "error": message}
        payload.update(extra)
        self._send_json(status, payload)

    def _send_file(self, path: Path) -> None:
        if not path.is_file():
            self._send_error_json(404, "file not found")
            return
        try:
            data = path.read_bytes()
        except OSError as exc:
            self._send_error_json(500, f"cannot read file: {exc}")
            return
        ctype, _encoding = mimetypes.guess_type(str(path))
        if not ctype:
            ctype = "application/octet-stream"
        if ctype.startswith("text/") or ctype in ("application/javascript", "application/json"):
            ctype = f"{ctype}; charset=utf-8"
        try:
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-cache")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _read_json_body(self) -> dict[str, Any]:
        length_raw = self.headers.get("Content-Length") or "0"
        try:
            length = int(length_raw)
        except ValueError:
            raise ValueError("invalid Content-Length")
        if length > 1024 * 1024:
            raise ValueError("request body too large")
        raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            data = json.loads(raw.decode("utf-8") or "{}")
        except Exception as exc:
            raise ValueError(f"invalid JSON body: {exc}")
        if not isinstance(data, dict):
            raise ValueError("request body must be a JSON object")
        return data

    def _serve_static(self, rel_path: str) -> None:
        rel_path = urllib.parse.unquote(rel_path)
        if not rel_path or rel_path == "/":
            rel_path = "index.html"
        rel_path = rel_path.lstrip("/")
        if rel_path.startswith("static/"):
            rel_path = rel_path[len("static/") :]
        if rel_path in ("", ".", "..") or ".." in Path(rel_path).parts:
            self._send_error_json(404, "not found")
            return
        root = STATIC_DIR.resolve()
        target = (STATIC_DIR / rel_path).resolve()
        try:
            target.relative_to(root)
        except Exception:
            self._send_error_json(404, "not found")
            return
        self._send_file(target)

    def _handle_stream(self) -> None:
        self.close_connection = True
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache, no-transform")
            self.send_header("Connection", "keep-alive")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()
        except (BrokenPipeError, ConnectionResetError):
            return

        last_sig: str | None = None
        last_ping = time.monotonic()
        try:
            while True:
                snap, sig = self.app.snapshot_with_signature()
                if sig != last_sig:
                    payload = json.dumps(snap, ensure_ascii=False, default=str)
                    chunk = f"event: snapshot\ndata: {payload}\n\n".encode("utf-8")
                    try:
                        self.wfile.write(chunk)
                        self.wfile.flush()
                    except (BrokenPipeError, ConnectionResetError, OSError):
                        break
                    last_sig = sig
                    last_ping = time.monotonic()
                elif time.monotonic() - last_ping >= 10.0:
                    try:
                        self.wfile.write(b": keepalive\n\n")
                        self.wfile.flush()
                    except (BrokenPipeError, ConnectionResetError, OSError):
                        break
                    last_ping = time.monotonic()
                time.sleep(0.75)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass

    # ---- routing --------------------------------------------------------

    def do_GET(self) -> None:  # noqa: N802
        try:
            parsed = urllib.parse.urlsplit(self.path)
            path = urllib.parse.unquote(parsed.path)
            query = urllib.parse.parse_qs(parsed.query)

            if path == "/" or path == "/index.html":
                self._serve_static("index.html")
                return
            if path.startswith("/static/"):
                self._serve_static(path)
                return
            if path == "/favicon.ico":
                self.send_response(204)
                self.end_headers()
                return
            if path == "/api/health":
                self._send_json(200, {"ok": True, "ts": _now_iso(), "service": "ciscn-dashboard"})
                return
            if path == "/api/snapshot":
                self._send_json(200, self.app.build_snapshot())
                return
            if path == "/api/pending":
                snap = self.app.build_snapshot()
                self._send_json(200, snap["pending"])
                return
            if path == "/api/events":
                snap = self.app.build_snapshot()
                limit = _as_int((query.get("limit") or [""])[0])
                events = snap["events"]
                if limit is not None and limit > 0:
                    events = events[: min(limit, len(events))]
                self._send_json(200, {"ok": True, "events": events})
                return
            if path == "/api/chat":
                raw_limit = (query.get("limit") or [""])[0]
                parsed_limit = _as_int(raw_limit) if raw_limit != "" else self.app.chat_limit
                if raw_limit != "" and (
                    parsed_limit is None or parsed_limit < 1 or parsed_limit > 500
                ):
                    self._send_error_json(400, "limit 必须是 1-500 的整数")
                    return
                payload = self.app.build_chat_payload(parsed_limit)
                payload["ok"] = True
                self._send_json(200, payload)
                return
            if path == "/api/stream":
                self._handle_stream()
                return
            if path.startswith("/api/challenge/"):
                rest = path[len("/api/challenge/") :].strip("/")
                if rest.endswith("/raw-events"):
                    cid = rest[: -len("/raw-events")].strip("/")
                    lines = _as_int((query.get("lines") or ["120"])[0], 120) or 120
                    try:
                        data = self.app.get_raw_events(cid, lines)
                    except ValueError as exc:
                        self._send_error_json(400, str(exc))
                        return
                    self._send_json(200, data)
                    return
                cid = rest
                if not cid:
                    self._send_error_json(404, "challenge id missing")
                    return
                detail = self.app.get_challenge_detail(cid)
                if detail is None:
                    self._send_error_json(404, f"challenge not found: {cid}")
                    return
                self._send_json(200, detail)
                return
            self._send_error_json(404, f"not found: {path}")
        except Exception as exc:  # pragma: no cover - defensive
            traceback.print_exc()
            self._send_error_json(500, f"internal error: {exc}")

    def do_POST(self) -> None:  # noqa: N802
        try:
            parsed = urllib.parse.urlsplit(self.path)
            path = urllib.parse.unquote(parsed.path)
            if path == "/api/chat/send":
                try:
                    body = self._read_json_body()
                    payload = self.app.send_chat(body)
                except ValueError as exc:
                    self._send_error_json(400, str(exc))
                    return
                self._send_json(200, payload)
                return
            if path.startswith("/api/ops/"):
                action = path[len("/api/ops/") :].strip("/")
                if not action or "/" in action:
                    self._send_error_json(404, f"not found: {path}")
                    return
                try:
                    body = self._read_json_body()
                except ValueError as exc:
                    self._send_error_json(400, str(exc))
                    return
                status, payload = self.app.execute_action(action, body)
                self._send_json(status, payload)
                return
            self._send_error_json(404, f"not found: {path}")
        except Exception as exc:  # pragma: no cover - defensive
            traceback.print_exc()
            self._send_error_json(500, f"internal error: {exc}")

    def do_HEAD(self) -> None:  # noqa: N802
        # Minimal HEAD support for static assets / health checks.
        try:
            parsed = urllib.parse.urlsplit(self.path)
            path = urllib.parse.unquote(parsed.path)
            if path in ("/", "/index.html"):
                target = STATIC_DIR / "index.html"
            elif path.startswith("/static/"):
                rel = path[len("/static/") :].lstrip("/")
                if ".." in Path(rel).parts:
                    self.send_response(404)
                    self.end_headers()
                    return
                target = STATIC_DIR / rel
            else:
                self.send_response(200 if path == "/api/health" else 404)
                self.end_headers()
                return
            if not target.is_file():
                self.send_response(404)
                self.end_headers()
                return
            ctype, _ = mimetypes.guess_type(str(target))
            self.send_response(200)
            self.send_header("Content-Type", ctype or "application/octet-stream")
            self.send_header("Content-Length", str(target.stat().st_size))
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
        except Exception:
            with contextlib.suppress(Exception):
                self.send_response(500)
                self.end_headers()


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="CISCN CTF harness local web dashboard")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--config", default=None, help="path to harness config.toml")
    ap.add_argument("--state-dir", default=None, help="override state directory")
    ap.add_argument("--challenges-dir", default=None, help="override challenges directory")
    ap.add_argument("--ops-script", default=None, help="override path to ops.py")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    cfg = build_config(args)
    app = DashboardState(
        cfg,
        config_path=cfg.get("_config_path"),
        ops_path=args.ops_script,
    )
    try:
        server = DashboardHTTPServer((args.host, args.port), DashboardHandler, app)
    except OSError as exc:
        print(f"[dashboard] 无法监听 {args.host}:{args.port}: {exc}", file=sys.stderr)
        return 2
    actual_port = server.server_address[1]
    print(f"[dashboard] CISCN Harness Dashboard listening on http://{args.host}:{actual_port}/", flush=True)
    print(
        f"[dashboard] config={app.config_path} state={app.state_dir} challenges={app.challenges_dir} "
        f"ops={'ok: ' + str(app.ops_path) if app.ops_path.is_file() else 'missing: ' + str(app.ops_path)}",
        flush=True,
    )
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        print("\n[dashboard] shutting down", file=sys.stderr)
    finally:
        with contextlib.suppress(Exception):
            server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
