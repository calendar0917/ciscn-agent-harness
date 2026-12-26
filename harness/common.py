"""Shared filesystem/config helpers for the CTF harness (stdlib only).

Terminology used across the harness:
  * sandbox — the execution container that runs an agent/worker (future Docker).
  * target  — a challenge instance/address granted by the platform (remote only).
The legacy "container" names/fields are kept as compatibility aliases for the
target lease pool and existing status/config data.
"""

from __future__ import annotations

import contextlib
import contextvars
import copy
import fcntl
import json
import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator

import tomllib

HARNESS_DIR = Path(__file__).resolve().parent
DEFAULT_CONFIG_PATH = HARNESS_DIR / "config.toml"

REPO_ROOT = HARNESS_DIR.parent

CATEGORIES = ("pwn", "web", "crypto", "rev", "forensics", "ml", "misc", "test")
DIFFICULTIES = ("triage", "easy", "medium", "hard")
INTERACTIONS = ("static", "local", "remote")

TERMINAL_STATUSES = ("solved", "partial", "stuck", "abandoned", "needs_review")
INFRA_FAILURE_TYPES = ("sandbox_infra", "rpc_infra")


def load_config(path: str | os.PathLike[str] | None = None) -> dict[str, Any]:
    cfg_path = Path(path).resolve() if path else DEFAULT_CONFIG_PATH
    with cfg_path.open("rb") as f:
        cfg = tomllib.load(f)
    cfg["_config_path"] = str(cfg_path)
    cfg["_harness_dir"] = str(HARNESS_DIR)
    return cfg


def resolve_path(cfg: dict[str, Any], value: str | os.PathLike[str]) -> Path:
    p = Path(value)
    if not p.is_absolute():
        p = HARNESS_DIR / p
    return p.resolve()


def path_cfg(cfg: dict[str, Any], key: str) -> Path:
    return resolve_path(cfg, cfg["paths"][key])


def ensure_runtime_dirs(cfg: dict[str, Any]) -> None:
    for key in ("state_dir", "logs_dir", "results_dir", "consultant_dir"):
        path_cfg(cfg, key).mkdir(parents=True, exist_ok=True)
    state_dir = path_cfg(cfg, "state_dir")
    (state_dir / "locks").mkdir(parents=True, exist_ok=True)


# ---------------------------------------------------------------------------
# Host resource / instance-lock helpers
# ---------------------------------------------------------------------------


def read_disk_free_mb(path: str | os.PathLike[str]) -> float | None:
    """Return free disk space (MiB) for the filesystem holding ``path``.

    Walks up to the nearest existing parent for paths not created yet. Returns
    None on any error so callers fail open (never crash scheduling/preflight).
    """
    try:
        p = Path(path).expanduser()
        if not p.is_absolute():
            p = (HARNESS_DIR / p).resolve()
        probe = p
        while not probe.exists() and probe != probe.parent:
            probe = probe.parent
        if not probe.exists():
            probe = Path("/")
        usage = shutil.disk_usage(str(probe))
        return float(usage.free) / (1024.0 * 1024.0)
    except Exception:
        return None


def dir_size_bytes(path: str | os.PathLike[str]) -> int:
    """Best-effort recursive size of a directory (0 when missing/unreadable)."""
    total = 0
    try:
        root = Path(path)
        if not root.exists():
            return 0
        if root.is_file():
            return root.stat().st_size
        for entry in root.rglob("*"):
            try:
                if entry.is_file() and not entry.is_symlink():
                    total += entry.stat().st_size
            except Exception:
                continue
    except Exception:
        return total
    return total


class InstanceLockError(RuntimeError):
    """Raised when a singleton instance lock is already held by another process."""

    def __init__(self, message: str, *, path: Path | None = None, holder: dict[str, Any] | None = None):
        super().__init__(message)
        self.path = path
        self.holder = holder or {}


def instance_lock_path(cfg: dict[str, Any], name: str) -> Path:
    """Path for a singleton process lock under state/locks/<name>.lock."""
    sched = cfg.get("scheduling") if isinstance(cfg.get("scheduling"), dict) else {}
    if name == "coordinator" and sched.get("coordinator_lock_path"):
        return resolve_path(cfg, str(sched["coordinator_lock_path"]))
    return path_cfg(cfg, "state_dir") / "locks" / f"{name}.lock"


def read_instance_lock_info(path: Path) -> dict[str, Any]:
    """Best-effort read of lock metadata (never raises)."""
    try:
        raw = path.read_text(encoding="utf-8", errors="replace").strip()
    except Exception:
        return {}
    if not raw:
        return {}
    try:
        data = json.loads(raw)
        if isinstance(data, dict):
            return data
    except Exception:
        pass
    # Legacy plain-pid lock file.
    first = raw.splitlines()[0].strip()
    try:
        return {"pid": int(first)}
    except Exception:
        return {}


class InstanceLock:
    """OS-backed singleton lock (flock) with pid/config metadata in the file.

    flock is automatically released by the kernel when the holder crashes or is
    SIGKILLed, so a stale lock file never blocks a legitimate restart. The file
    content is written in-place (never atomically replaced) so the flock stays
    associated with the same inode.
    """

    def __init__(self, cfg: dict[str, Any], name: str, *, path: Path | None = None):
        self.cfg = cfg
        self.name = name
        self.path = Path(path).resolve() if path else instance_lock_path(cfg, name)
        self._fh: Any = None
        self.info: dict[str, Any] = {}

    def acquire(self) -> dict[str, Any]:
        if self._fh is not None:
            return self.info
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fh = self.path.open("a+", encoding="utf-8")
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            holder = read_instance_lock_info(self.path)
            with contextlib.suppress(Exception):
                fh.close()
            pid = holder.get("pid")
            detail = f"pid={pid}" if pid else "unknown holder"
            if holder.get("started_at"):
                detail += f", started_at={holder.get('started_at')}"
            raise InstanceLockError(
                f"another {self.name} instance is already running ({self.path}; {detail})",
                path=self.path,
                holder=holder,
            ) from exc
        except Exception:
            with contextlib.suppress(Exception):
                fh.close()
            raise
        info = {
            "name": self.name,
            "pid": os.getpid(),
            "started_at": now_iso(),
            "config": self.cfg.get("_config_path"),
            "host": os.uname().nodename if hasattr(os, "uname") else "",
        }
        with contextlib.suppress(Exception):
            fh.seek(0)
            fh.truncate()
            fh.write(json.dumps(info, ensure_ascii=False) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        self._fh = fh
        self.info = info
        return info

    def release(self) -> None:
        fh = self._fh
        self._fh = None
        if fh is None:
            return
        with contextlib.suppress(Exception):
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        with contextlib.suppress(Exception):
            fh.close()

    def __enter__(self) -> "InstanceLock":
        self.acquire()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.release()


# ---------------------------------------------------------------------------
# Dynamic control-plane policy (state/policy.json overrides config defaults)
# ---------------------------------------------------------------------------

THINKING_LEVELS = ("off", "minimal", "low", "medium", "high", "xhigh", "max")
POLICY_KEYS = (
    "max_workers",
    "max_parallel_attempts",
    "default_thinking",
    "pause_all",
    "min_free_mem_mb",
)


class PolicyError(ValueError):
    """Raised when the dynamic policy file has unknown keys or invalid values."""


def policy_path(cfg: dict[str, Any]) -> Path:
    """Path to the dynamic policy override file (state/policy.json by default)."""
    raw = (cfg.get("policy") or {}).get("path")
    if raw:
        return resolve_path(cfg, str(raw))
    return path_cfg(cfg, "state_dir") / "policy.json"


def control_dir(cfg: dict[str, Any]) -> Path:
    return path_cfg(cfg, "state_dir") / "control"


def orchestrator_dir(cfg: dict[str, Any]) -> Path:
    return path_cfg(cfg, "state_dir") / "orchestrator"


# ---------------------------------------------------------------------------
# Parallel branch context (Phase 1: static fan-out branch attempts)
# ---------------------------------------------------------------------------

_ACTIVE_BRANCH: contextvars.ContextVar[tuple[str, str] | None] = contextvars.ContextVar(
    "ciscn_active_branch", default=None
)


def set_active_branch(cid: str, branch_id: str | None) -> Any:
    """Bind the current worker context to an isolated branch attempt."""
    if not branch_id:
        return _ACTIVE_BRANCH.set(None)
    return _ACTIVE_BRANCH.set((str(cid), str(branch_id)))


def reset_active_branch(token: Any) -> None:
    try:
        _ACTIVE_BRANCH.reset(token)
    except Exception:
        pass


def active_branch_id(cid: str | None = None) -> str | None:
    cur = _ACTIVE_BRANCH.get()
    if not cur:
        return None
    if cid is not None and cur[0] != str(cid):
        return None
    return cur[1] or None


def _resolve_branch_id(cid: str, branch_id: str | None = None) -> str | None:
    if branch_id is not None:
        b = str(branch_id).strip()
        return b or None
    return active_branch_id(cid)


def root_challenge_dir(cfg: dict[str, Any], cid: str) -> Path:
    """Challenge root directory (never branch-isolated)."""
    cat, name = split_cid(cid)
    return path_cfg(cfg, "challenges_dir") / cat / name


def challenge_dir(cfg: dict[str, Any], cid: str, branch_id: str | None = None) -> Path:
    root = root_challenge_dir(cfg, cid)
    b = _resolve_branch_id(cid, branch_id)
    if not b:
        return root
    return root / "attempts" / safe_component(b, "branch_id")


def branch_state_suffix(branch_id: str | None) -> str:
    if not branch_id:
        return ""
    safe = re.sub(r"[^A-Za-z0-9_.-]", "-", str(branch_id)).strip("-")
    return f"__{safe}" if safe else ""


def artifact_slug(cid: str, branch_id: str | None = None) -> str:
    return slug_of(cid) + branch_state_suffix(branch_id)


# ---------------------------------------------------------------------------
# Shared challenge knowledge (Phase 1: cross-attempt/branch knowledge base)
# ---------------------------------------------------------------------------

KNOWLEDGE_KINDS = (
    "confirmed_fact",
    "dead_end",
    "open_idea",
    "artifact",
    "consult_advice",
    "human_note",
)

_KNOWLEDGE_HEADINGS = {
    "confirmed_fact": "Confirmed facts",
    "dead_end": "Dead ends (do not repeat)",
    "open_idea": "Open ideas",
    "artifact": "Artifacts",
    "consult_advice": "Consultant advice",
    "human_note": "Human notes",
}


def knowledge_paths(cfg: dict[str, Any], cid: str) -> tuple[Path, Path]:
    root = root_challenge_dir(cfg, cid)
    return root / "knowledge.jsonl", root / "knowledge.md"


def _compact_knowledge_text(value: Any, limit: int = 4000) -> str:
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        text = "; ".join(str(x) for x in value if x is not None)
    elif isinstance(value, dict):
        try:
            text = json.dumps(value, ensure_ascii=False, sort_keys=True)
        except Exception:
            text = str(value)
    else:
        text = str(value)
    return re.sub(r"\s+", " ", text).strip()[:limit]


def render_knowledge_md(records: list[dict[str, Any]]) -> str:
    lines = ["# Shared challenge knowledge", ""]
    lines.append(
        "Append-only structured notes shared by the main attempt and all isolated branches. "
        "Read-only for workers; updated by the coordinator at branch/attempt boundaries."
    )
    lines.append("")
    by_kind: dict[str, list[dict[str, Any]]] = {k: [] for k in KNOWLEDGE_KINDS}
    for rec in records:
        if not isinstance(rec, dict):
            continue
        kind = str(rec.get("kind") or "open_idea")
        if kind not in by_kind:
            by_kind.setdefault(kind, [])
        by_kind[kind].append(rec)
    for kind in list(KNOWLEDGE_KINDS) + [k for k in by_kind if k not in KNOWLEDGE_KINDS]:
        items = by_kind.get(kind) or []
        if not items:
            continue
        lines.append(f"## {_KNOWLEDGE_HEADINGS.get(kind, kind)} ({len(items)})")
        for rec in items:
            src = rec.get("source") or "harness"
            br = rec.get("branch_id")
            tag = f"{br or 'main'}/{src}"
            ts = rec.get("ts") or ""
            summary = _compact_knowledge_text(rec.get("summary") or rec.get("text"), 600)
            detail = _compact_knowledge_text(rec.get("text"), 1200)
            body = summary
            if detail and detail != summary:
                body = f"{summary} -- {detail}" if summary else detail
            extras: list[str] = []
            if rec.get("failure_type"):
                extras.append(f"failure_type={rec.get('failure_type')}")
            if rec.get("next_steps"):
                extras.append(f"next_steps={_compact_knowledge_text(rec.get('next_steps'), 240)}")
            ev = rec.get("evidence")
            if ev:
                extras.append(f"evidence={_compact_knowledge_text(ev, 240)}")
            paths = rec.get("paths")
            if paths:
                if isinstance(paths, (list, tuple)):
                    extras.append("paths=" + ", ".join(str(p) for p in paths)[:300])
                else:
                    extras.append(f"paths={_compact_knowledge_text(paths, 300)}")
            if rec.get("duplicate_of"):
                extras.append(f"duplicate_of={rec.get('duplicate_of')}")
            suffix = (" [" + "; ".join(extras) + "]") if extras else ""
            lines.append(f"- [{ts}] ({tag}) {body}{suffix}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def read_knowledge(cfg: dict[str, Any], cid: str) -> list[dict[str, Any]]:
    path, _ = knowledge_paths(cfg, cid)
    return read_jsonl(path)


def append_knowledge(
    cfg: dict[str, Any],
    cid: str,
    kind: str,
    text: str = "",
    *,
    summary: str | None = None,
    source: str | None = None,
    branch_id: str | None = None,
    evidence: Any = None,
    paths: Any = None,
    ts: str | None = None,
    **extra: Any,
) -> dict[str, Any]:
    """Atomically append one structured knowledge record and re-render knowledge.md."""
    if kind not in KNOWLEDGE_KINDS:
        raise ValueError(f"invalid knowledge kind: {kind!r}; allowed: {', '.join(KNOWLEDGE_KINDS)}")
    root = root_challenge_dir(cfg, cid)
    root.mkdir(parents=True, exist_ok=True)
    jpath, mpath = knowledge_paths(cfg, cid)
    rec: dict[str, Any] = {
        "id": f"k-{time.time_ns()}-{os.urandom(4).hex()}",
        "ts": ts or now_iso(),
        "kind": kind,
        "branch_id": branch_id,
        "source": source or "harness",
    }
    summary_val = _compact_knowledge_text(summary if summary is not None else text, 600)
    text_val = _compact_knowledge_text(text, 4000)
    if summary_val:
        rec["summary"] = summary_val
    if text_val:
        rec["text"] = text_val
    if evidence is not None:
        rec["evidence"] = _compact_knowledge_text(evidence, 1200)
    if paths is not None:
        if isinstance(paths, (list, tuple)):
            rec["paths"] = [str(p) for p in paths if str(p).strip()]
        else:
            rec["paths"] = [str(paths)] if str(paths).strip() else []
    for k, v in extra.items():
        if v is not None:
            rec[k] = v
    lock_name = f"knowledge_{slug_of(cid)}"
    with file_lock(cfg, lock_name):
        line = json.dumps(rec, ensure_ascii=False, sort_keys=True) + "\n"
        with jpath.open("a", encoding="utf-8") as f:
            f.write(line)
            f.flush()
            try:
                os.fsync(f.fileno())
            except Exception:
                pass
        records: list[dict[str, Any]] = []
        try:
            for raw in jpath.read_text(encoding="utf-8", errors="replace").splitlines():
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    obj = json.loads(raw)
                except Exception:
                    continue
                if isinstance(obj, dict):
                    records.append(obj)
        except Exception:
            records = [rec]
        md = render_knowledge_md(records)
        fd, tmp_name = tempfile.mkstemp(prefix=".knowledge.md.", dir=str(root))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(md)
                f.flush()
                try:
                    os.fsync(f.fileno())
                except Exception:
                    pass
            os.replace(tmp_name, mpath)
        finally:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(tmp_name)
    return rec


def knowledge_summary(
    cfg: dict[str, Any],
    cid: str,
    *,
    max_chars: int | None = None,
    max_items_per_kind: int | None = None,
) -> str:
    """Compact, length-bounded shared knowledge summary for worker prompts."""
    kcfg = cfg.get("knowledge") if isinstance(cfg.get("knowledge"), dict) else {}
    if kcfg.get("enabled") is False:
        return ""
    try:
        limit = int(max_chars if max_chars is not None else kcfg.get("prompt_max_chars", 4000) or 4000)
    except (TypeError, ValueError):
        limit = 4000
    try:
        per_kind = int(
            max_items_per_kind
            if max_items_per_kind is not None
            else kcfg.get("max_items_per_kind", 6) or 6
        )
    except (TypeError, ValueError):
        per_kind = 6
    records = read_knowledge(cfg, cid)
    if not records:
        return ""
    by_kind: dict[str, list[dict[str, Any]]] = {}
    for rec in records:
        by_kind.setdefault(str(rec.get("kind") or "open_idea"), []).append(rec)
    lines: list[str] = []
    for kind in KNOWLEDGE_KINDS:
        items = by_kind.get(kind) or []
        if not items:
            continue
        lines.append(f"### {kind} ({len(items)})")
        # Keep the most recent items per kind (highest signal for next attempt/branch).
        for rec in items[-max(1, per_kind):]:
            src = rec.get("source") or "harness"
            br = rec.get("branch_id") or "main"
            body = _compact_knowledge_text(rec.get("summary") or rec.get("text"), 260)
            detail = _compact_knowledge_text(rec.get("text"), 260)
            if detail and detail != body:
                body = f"{body} ({detail})" if body else detail
            extra_bits: list[str] = []
            if rec.get("failure_type"):
                extra_bits.append(str(rec.get("failure_type")))
            if rec.get("next_steps"):
                extra_bits.append("next: " + _compact_knowledge_text(rec.get("next_steps"), 120))
            if rec.get("paths"):
                paths = rec.get("paths")
                if isinstance(paths, (list, tuple)):
                    extra_bits.append("paths: " + ", ".join(str(p) for p in paths)[:160])
            if rec.get("duplicate_of"):
                extra_bits.append("dup_of=" + str(rec.get("duplicate_of")))
            tail = (" | " + "; ".join(extra_bits)) if extra_bits else ""
            lines.append(f"- [{br}/{src}] {body}{tail}")
    out = "\n".join(lines).strip()
    if len(out) > limit:
        out = out[: max(0, limit - 20)].rstrip() + "\n...[truncated]"
    return out


# ---------------------------------------------------------------------------
# Worker RPC session / steer / wrapup control-plane helpers
# ---------------------------------------------------------------------------


def worker_session_dir(cfg: dict[str, Any], cid: str, branch_id: str | None = None) -> Path:
    """Per-challenge (or per-branch) persistent pi session directory."""
    worker_cfg = cfg.get("worker") or {}
    raw = str(worker_cfg.get("session_dir") or "../state/sessions")
    base = resolve_path(cfg, raw)
    b = _resolve_branch_id(cid, branch_id)
    if b:
        return base / slug_of(cid) / safe_component(b, "branch_id")
    return base / slug_of(cid)


def worker_session_id(cid: str, branch_id: str | None = None) -> str:
    """Stable, valid pi --session-id for one challenge (or isolated branch)."""
    b = _resolve_branch_id(cid, branch_id)
    slug = slug_of(cid)
    if b:
        slug = slug + "__" + b
    safe = re.sub(r"[^A-Za-z0-9._-]", "-", slug).strip("._-")
    if not safe:
        import hashlib

        safe = hashlib.sha1((cid + (":" + b if b else "")).encode("utf-8")).hexdigest()[:12]
    sid = f"ciscn-{safe}"
    if len(sid) > 90:
        import hashlib

        digest = hashlib.sha1((cid + (":" + b if b else "")).encode("utf-8")).hexdigest()[:10]
        sid = f"ciscn-{safe[:70]}-{digest}"
    # pi requires session IDs to start and end with a letter or number.
    sid = re.sub(r"^[^A-Za-z0-9]+", "", sid)
    sid = re.sub(r"[^A-Za-z0-9]+$", "", sid)
    return sid or "ciscn-challenge"


def steer_queue_path(cfg: dict[str, Any], cid: str, branch_id: str | None = None) -> Path:
    b = _resolve_branch_id(cid, branch_id)
    return control_dir(cfg) / "steer" / f"{artifact_slug(cid, b)}.jsonl"


def steer_ack_path(cfg: dict[str, Any], cid: str, branch_id: str | None = None) -> Path:
    b = _resolve_branch_id(cid, branch_id)
    return control_dir(cfg) / "steer" / f"{artifact_slug(cid, b)}.ack.json"


def worker_consult_dir(cfg: dict[str, Any]) -> Path:
    return control_dir(cfg) / "worker_consult"


def worker_consult_path(cfg: dict[str, Any], cid: str, branch_id: str | None = None) -> Path:
    b = _resolve_branch_id(cid, branch_id)
    return worker_consult_dir(cfg) / f"{artifact_slug(cid, b)}.json"


def steer_entry_key(record: dict[str, Any], index: int) -> str:
    rid = record.get("id") if isinstance(record, dict) else None
    if rid not in (None, ""):
        return str(rid)
    ts = record.get("ts") if isinstance(record, dict) else ""
    return f"line-{index + 1}:{ts or ''}"


def load_steer_acks(cfg: dict[str, Any], cid: str, branch_id: str | None = None) -> dict[str, Any]:
    path = steer_ack_path(cfg, cid, branch_id)
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}
    entries = data.get("entries") if isinstance(data, dict) else None
    return entries if isinstance(entries, dict) else {}


def load_steer_queue(cfg: dict[str, Any], cid: str, branch_id: str | None = None) -> list[dict[str, Any]]:
    """Return queue records merged with their ack sidecar state."""
    qpath = steer_queue_path(cfg, cid, branch_id)
    if not qpath.exists():
        return []
    acks = load_steer_acks(cfg, cid, branch_id)
    out: list[dict[str, Any]] = []
    try:
        lines = qpath.read_text(encoding="utf-8", errors="replace").splitlines()
    except Exception:
        return []
    for idx, line in enumerate(lines):
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except Exception:
            continue
        if not isinstance(rec, dict):
            continue
        key = steer_entry_key(rec, idx)
        ack = acks.get(key) if isinstance(acks.get(key), dict) else {}
        merged = dict(rec)
        merged["_key"] = key
        merged["_index"] = idx
        if ack:
            if ack.get("delivered"):
                merged["delivered"] = True
                merged["applied"] = bool(ack.get("applied"))
                merged["status"] = ack.get("status") or ("applied" if ack.get("applied") else "delivered")
                if ack.get("delivered_at"):
                    merged["delivered_at"] = ack.get("delivered_at")
                if ack.get("applied_at"):
                    merged["applied_at"] = ack.get("applied_at")
                if ack.get("disposition") is not None:
                    merged["disposition"] = ack.get("disposition")
            elif ack.get("last_error"):
                merged["last_error"] = ack.get("last_error")
        out.append(merged)
    return out


def save_steer_ack(
    cfg: dict[str, Any], cid: str, key: str, patch: dict[str, Any], branch_id: str | None = None
) -> dict[str, Any]:
    b = _resolve_branch_id(cid, branch_id)
    path = steer_ack_path(cfg, cid, b)
    path.parent.mkdir(parents=True, exist_ok=True)
    with file_lock(cfg, f"steer_ack_{artifact_slug(cid, b)}"):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                data = {}
        except Exception:
            data = {}
        entries = data.get("entries")
        if not isinstance(entries, dict):
            entries = {}
        cur = entries.get(key)
        cur = dict(cur) if isinstance(cur, dict) else {}
        cur.update(patch)
        cur["key"] = key
        entries[key] = cur
        data = {
            "challenge_id": cid,
            "updated_at": now_iso(),
            "entries": entries,
        }
        atomic_write_json(path, data)
        return data


def wrapup_request_path(cfg: dict[str, Any], cid: str, branch_id: str | None = None) -> Path:
    b = _resolve_branch_id(cid, branch_id)
    return control_dir(cfg) / "wrapup" / f"{artifact_slug(cid, b)}.json"


def write_wrapup_request(
    cfg: dict[str, Any],
    cid: str,
    reason: str,
    *,
    trigger: str = "coordinator",
    deadline_epoch: float | None = None,
    started_epoch: float | None = None,
    branch_id: str | None = None,
) -> Path:
    b = _resolve_branch_id(cid, branch_id)
    path = wrapup_request_path(cfg, cid, b)
    path.parent.mkdir(parents=True, exist_ok=True)
    rec: dict[str, Any] = {
        "challenge_id": cid,
        "branch_id": b,
        "reason": str(reason or "wrapup requested"),
        "trigger": str(trigger or "coordinator"),
        "requested_at": now_iso(),
    }
    if deadline_epoch is not None:
        try:
            rec["deadline_epoch"] = float(deadline_epoch)
            rec["deadline"] = (
                datetime.fromtimestamp(float(deadline_epoch), timezone.utc)
                .astimezone()
                .isoformat(timespec="seconds")
            )
        except Exception:
            pass
    if started_epoch is not None:
        try:
            rec["started_epoch"] = float(started_epoch)
        except Exception:
            pass
    atomic_write_json(path, rec)
    return path


def read_wrapup_request(cfg: dict[str, Any], cid: str, branch_id: str | None = None) -> dict[str, Any] | None:
    b = _resolve_branch_id(cid, branch_id)
    path = wrapup_request_path(cfg, cid, b)
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            if data.get("challenge_id") not in (None, cid):
                return None
            if b and data.get("branch_id") not in (None, b):
                return None
            return data
    except Exception:
        return None
    return None


def clear_wrapup_request(cfg: dict[str, Any], cid: str, branch_id: str | None = None) -> bool:
    b = _resolve_branch_id(cid, branch_id)
    path = wrapup_request_path(cfg, cid, b)
    try:
        path.unlink()
        return True
    except FileNotFoundError:
        return False
    except Exception:
        return False


def clear_steer_state(cfg: dict[str, Any], cid: str, branch_id: str | None = None) -> dict[str, bool]:
    """Remove queued/acked steer state for a challenge (operator requeue/abandon/stop).

    Safe to call when no files exist. Pending steer entries are intentionally
    cleared on explicit operator transitions (requeue/stop/abandon) so stale
    instructions cannot leak into a later attempt.
    """
    b = _resolve_branch_id(cid, branch_id)
    qpath = steer_queue_path(cfg, cid, b)
    apath = steer_ack_path(cfg, cid, b)
    removed_queue = False
    removed_ack = False
    for path, flag in ((qpath, "q"), (apath, "a")):
        if path.exists():
            try:
                path.unlink()
                if flag == "q":
                    removed_queue = True
                else:
                    removed_ack = True
            except Exception:
                pass
    return {"queue_removed": removed_queue, "ack_removed": removed_ack}


def kill_orphan_worker_rpc_children(
    cfg: dict[str, Any], cid: str, *, sig: int = signal.SIGKILL, branch_id: str | None = None
) -> list[int]:
    """Best-effort cleanup of host pi --mode rpc children for one challenge.

    Only matches processes whose cmdline has ``--mode rpc`` and this challenge's
    persistent ``--session-id`` (or its session dir). Sandboxed pi processes die
    with docker rm -f and are not visible/matched on the host.
    """
    b = _resolve_branch_id(cid, branch_id)
    sid = worker_session_id(cid, b)
    sdir = str(worker_session_dir(cfg, cid, b).resolve())
    killed: list[int] = []
    me = os.getpid()
    try:
        entries = list(Path("/proc").iterdir())
    except Exception:
        return killed
    for entry in entries:
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        if pid == me:
            continue
        try:
            raw = (entry / "cmdline").read_bytes()
        except Exception:
            continue
        parts = [p.decode("utf-8", "replace") for p in raw.split(b"\x00") if p]
        if not parts:
            continue
        has_rpc = False
        for i, part in enumerate(parts[:-1]):
            if part == "--mode" and parts[i + 1] == "rpc":
                has_rpc = True
                break
        if not has_rpc:
            continue
        matches = False
        for i, part in enumerate(parts[:-1]):
            if part == "--session-id" and parts[i + 1] == sid:
                matches = True
                break
            if part == "--session-dir" and str(Path(parts[i + 1]).resolve()) == sdir:
                matches = True
                break
        if not matches:
            continue
        try:
            os.kill(pid, sig)
            killed.append(pid)
        except Exception:
            pass
    return killed


def _validate_policy_value(key: str, value: Any) -> Any:
    if key in ("max_workers", "max_parallel_attempts"):
        if isinstance(value, bool):
            raise PolicyError(f"policy {key} must be an integer >= 1, got bool")
        try:
            ival = int(value)
        except (TypeError, ValueError):
            raise PolicyError(f"policy {key} must be an integer >= 1, got {value!r}")
        if ival < 1:
            raise PolicyError(f"policy {key} must be >= 1, got {ival}")
        return ival
    if key == "min_free_mem_mb":
        if isinstance(value, bool):
            raise PolicyError("policy min_free_mem_mb must be a number >= 0, got bool")
        try:
            fval = float(value)
        except (TypeError, ValueError):
            raise PolicyError(f"policy min_free_mem_mb must be a number >= 0, got {value!r}")
        if fval < 0:
            raise PolicyError(f"policy min_free_mem_mb must be >= 0, got {fval:g}")
        return int(fval) if fval.is_integer() else fval
    if key == "default_thinking":
        if not isinstance(value, str) or not value.strip():
            raise PolicyError("policy default_thinking must be a non-empty string")
        level = value.strip().lower()
        if level not in THINKING_LEVELS:
            raise PolicyError(
                f"policy default_thinking must be one of {list(THINKING_LEVELS)}, got {value!r}"
            )
        return level
    if key == "pause_all":
        if not isinstance(value, bool):
            raise PolicyError(f"policy pause_all must be a boolean, got {value!r}")
        return value
    raise PolicyError(f"unknown policy key: {key!r}")


def validate_policy_overrides(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise PolicyError("policy file must contain a JSON object")
    unknown = sorted(k for k in data if k not in POLICY_KEYS)
    if unknown:
        raise PolicyError(
            f"unknown policy key(s): {', '.join(unknown)}; allowed: {', '.join(POLICY_KEYS)}"
        )
    return {k: _validate_policy_value(k, v) for k, v in data.items()}


def load_policy_overrides(cfg: dict[str, Any], *, strict: bool = True) -> tuple[dict[str, Any], Path]:
    """Load + validate state/policy.json overrides. Missing file = no overrides."""
    path = policy_path(cfg)
    if not path.exists():
        return {}, path
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        if strict:
            raise PolicyError(f"cannot parse policy file {path}: {exc}")
        return {}, path
    return validate_policy_overrides(raw), path


def config_policy_defaults(cfg: dict[str, Any]) -> dict[str, Any]:
    sched = cfg.get("scheduling") or {}
    pi_cfg = cfg.get("pi") or {}
    pol_cfg = cfg.get("policy") or {}
    try:
        max_workers = max(1, int(sched.get("max_workers", 6)))
    except (TypeError, ValueError):
        max_workers = 6
    try:
        max_parallel = max(1, int(pol_cfg.get("max_parallel_attempts", 1) or 1))
    except (TypeError, ValueError):
        max_parallel = 1
    try:
        min_mem_raw = sched.get("min_free_mem_mb", 2048)
        min_mem_f = max(0.0, float(min_mem_raw if min_mem_raw is not None else 2048))
    except (TypeError, ValueError):
        min_mem_f = 2048.0
    min_mem: Any = int(min_mem_f) if min_mem_f.is_integer() else min_mem_f
    thinking = str(pi_cfg.get("thinking") or "high").strip().lower() or "high"
    return {
        "max_workers": max_workers,
        "max_parallel_attempts": max_parallel,
        "default_thinking": thinking,
        "pause_all": bool(pol_cfg.get("pause_all", False)),
        "min_free_mem_mb": min_mem,
    }


def get_effective_policy(cfg: dict[str, Any], *, strict: bool = True) -> dict[str, Any]:
    """Return merged effective policy (config defaults + state/policy.json)."""
    defaults = dict(cfg.get("_policy_base_defaults") or config_policy_defaults(cfg))
    overrides, path = load_policy_overrides(cfg, strict=strict)
    effective = dict(defaults)
    effective.update(overrides)
    return {
        "effective": effective,
        "defaults": defaults,
        "overrides": overrides,
        "path": str(path),
        "exists": path.exists(),
    }


def apply_policy_to_config(cfg: dict[str, Any], *, strict: bool = False) -> dict[str, Any]:
    """Overlay dynamic policy onto an in-memory config dict.

    Returns the effective policy description (see get_effective_policy). When
    strict=False an invalid policy file is recorded under cfg['_policy_error']
    and ignored (callers such as coordinator can log it without crashing).
    """
    if "_policy_base_defaults" not in cfg:
        cfg["_policy_base_defaults"] = config_policy_defaults(cfg)
    base_defaults = dict(cfg["_policy_base_defaults"])
    try:
        info = get_effective_policy(cfg, strict=strict)
        err = None
    except PolicyError as exc:
        info = {
            "effective": base_defaults,
            "defaults": base_defaults,
            "overrides": {},
            "path": str(policy_path(cfg)),
            "exists": policy_path(cfg).exists(),
        }
        err = str(exc)
    eff = dict(info["effective"])
    sched = cfg.setdefault("scheduling", {})
    sched["max_workers"] = int(eff["max_workers"])
    sched["min_free_mem_mb"] = eff["min_free_mem_mb"]
    pi_cfg = cfg.setdefault("pi", {})
    pi_cfg["thinking"] = str(eff["default_thinking"])
    levels = sched.get("attempt_thinking")
    if isinstance(levels, list) and levels:
        levels = list(levels)
        levels[0] = str(eff["default_thinking"])
        sched["attempt_thinking"] = levels
    elif isinstance(levels, str) and levels.strip():
        sched["attempt_thinking"] = [str(eff["default_thinking"])]
    cfg["_policy_effective"] = eff
    cfg["_policy_overrides"] = dict(info.get("overrides") or {})
    cfg["_policy_path"] = info.get("path")
    if err is None:
        cfg.pop("_policy_error", None)
    else:
        cfg["_policy_error"] = err
    return {"effective": eff, "defaults": info.get("defaults") or {}, "overrides": info.get("overrides") or {}, "path": info.get("path"), "exists": info.get("exists"), "error": err}


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def now_ts() -> float:
    return time.time()


def parse_iso(ts: str | None) -> float | None:
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(ts)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except Exception:
        return None


def slug_of(cid: str) -> str:
    return cid.replace("/", "__")


def split_cid(cid: str) -> tuple[str, str]:
    if "/" not in cid:
        raise ValueError(f"challenge id must be '<category>/<name>', got {cid!r}")
    cat, name = cid.split("/", 1)
    if not cat or not name:
        raise ValueError(f"challenge id must be '<category>/<name>', got {cid!r}")
    return cat, name


def safe_component(value: str, label: str = "name") -> str:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", value or ""):
        raise ValueError(f"invalid {label}: {value!r}")
    return value


def iter_challenge_status_paths(cfg: dict[str, Any]) -> list[Path]:
    root = path_cfg(cfg, "challenges_dir")
    if not root.exists():
        return []
    paths = []
    for cat_dir in sorted(root.iterdir()):
        if not cat_dir.is_dir() or cat_dir.name.startswith("_"):
            continue
        for chal_dir in sorted(cat_dir.iterdir()):
            status_path = chal_dir / "status.json"
            if chal_dir.is_dir() and status_path.is_file():
                paths.append(status_path)
    return paths


# ---------------------------------------------------------------------------
# Docker sandbox helpers (worker execution containers)
# ---------------------------------------------------------------------------

DEFAULT_SANDBOX_IMAGE = "ciscn/crypto-ml-forensics:latest"
DEFAULT_SANDBOX_IMAGES = {
    "pwn": "ciscn/pwn-rev:latest",
    "rev": "ciscn/pwn-rev:latest",
    "web": "ciscn/web:latest",
    "crypto": "ciscn/crypto-ml-forensics:latest",
    "ml": "ciscn/crypto-ml-forensics:latest",
    "forensics": "ciscn/crypto-ml-forensics:latest",
    "misc": "ciscn/crypto-ml-forensics:latest",
}


def get_sandbox_config(cfg: dict[str, Any]) -> dict[str, Any]:
    """Return normalized [sandbox] settings (with backward-compatible defaults)."""
    raw = cfg.get("sandbox") if isinstance(cfg.get("sandbox"), dict) else {}
    images = dict(DEFAULT_SANDBOX_IMAGES)
    user_images = raw.get("image_by_category")
    if isinstance(user_images, dict):
        images.update({str(k).lower(): str(v) for k, v in user_images.items()})
    on_failure = str(raw.get("on_failure") or "stuck").strip().lower()
    if on_failure not in ("stuck", "fallback_host"):
        on_failure = "stuck"
    try:
        pids_limit = int(raw.get("pids_limit", 512))
    except (TypeError, ValueError):
        pids_limit = 512
    try:
        disk_limit_mb = int(raw.get("disk_limit_mb", 4096))
    except (TypeError, ValueError):
        disk_limit_mb = 4096
    try:
        start_timeout = float(raw.get("start_timeout_sec", 30))
    except (TypeError, ValueError):
        start_timeout = 30.0
    try:
        stop_timeout = float(raw.get("stop_timeout_sec", 10))
    except (TypeError, ValueError):
        stop_timeout = 10.0
    return {
        # Default to enabled=true when [sandbox] is absent; shipped config.toml
        # explicitly sets enabled=true. Tests/legacy configs can set false.
        "enabled": bool(raw.get("enabled", True)),
        "on_failure": on_failure,
        "image_by_category": images,
        "default_image": str(raw.get("default_image") or DEFAULT_SANDBOX_IMAGE),
        "network": str(raw.get("network") or "bridge"),
        "add_host_gateway": bool(raw.get("add_host_gateway", True)),
        "cpu": str(raw.get("cpu", "2")),
        "memory": str(raw.get("memory", "2g")),
        "pids_limit": pids_limit,
        "tmpfs_size": str(raw.get("tmpfs_size", "1g")),
        "disk_limit_mb": disk_limit_mb,
        "container_prefix": str(raw.get("container_prefix") or "ciscn-sbx"),
        "start_timeout_sec": start_timeout,
        "stop_timeout_sec": stop_timeout,
        "remove_on_exit": bool(raw.get("remove_on_exit", True)),
        "user": str(raw.get("user") or "host"),
        "pi_executable": str(raw.get("pi_executable") or "pi"),
        "host_pi_config_dir": str(raw.get("host_pi_config_dir") or "~/.pi/agent"),
        "extra_args": [str(x) for x in (raw.get("extra_args") or [])],
    }


def sandbox_enabled(cfg: dict[str, Any]) -> bool:
    return bool(get_sandbox_config(cfg).get("enabled"))


def sandbox_image_for_category(cfg: dict[str, Any], category: str | None) -> str:
    sb = get_sandbox_config(cfg)
    cat = str(category or "").strip().lower()
    images = sb.get("image_by_category") or {}
    return str(images.get(cat) or sb.get("default_image") or DEFAULT_SANDBOX_IMAGE)


def sandbox_container_name(cfg: dict[str, Any], cid: str, branch_id: str | None = None) -> str:
    sb = get_sandbox_config(cfg)
    prefix = re.sub(r"[^A-Za-z0-9_.-]", "-", str(sb.get("container_prefix") or "ciscn-sbx")).strip("-")
    prefix = prefix or "ciscn-sbx"
    b = _resolve_branch_id(cid, branch_id)
    slug = re.sub(r"[^A-Za-z0-9_.-]", "-", slug_of(cid))
    if b:
        slug = slug + "-" + re.sub(r"[^A-Za-z0-9_.-]", "-", b).strip("-")
    name = f"{prefix}-{slug}"
    # Docker names are generous but keep them bounded; preserve uniqueness.
    if len(name) > 120:
        import hashlib

        digest = hashlib.sha1(cid.encode("utf-8")).hexdigest()[:8]
        name = name[:111] + "-" + digest
    return name


def docker_rm_force(
    cfg: dict[str, Any], name: str, *, timeout: float | None = None, quiet: bool = True
) -> tuple[bool, str]:
    """Best-effort `docker rm -f <name>` (never raises)."""
    if not name:
        return False, "empty container name"
    sb = get_sandbox_config(cfg)
    tmo = float(timeout if timeout is not None else sb.get("stop_timeout_sec", 10))
    try:
        res = subprocess.run(
            ["docker", "rm", "-f", name],
            capture_output=True,
            text=True,
            timeout=max(1.0, tmo),
        )
        ok = res.returncode == 0
        detail = (res.stdout or "").strip() or (res.stderr or "").strip()
        if not ok and ("No such container" in detail or "no such container" in detail.lower()):
            return True, detail
        return ok, detail
    except FileNotFoundError:
        return False, "docker executable not found"
    except subprocess.TimeoutExpired:
        return False, f"docker rm -f {name} timed out after {tmo:g}s"
    except Exception as exc:
        return False, str(exc)


def cleanup_sandbox(
    cfg: dict[str, Any], cid: str, *, force: bool = False, branch_id: str | None = None
) -> tuple[bool, str]:
    """Remove the sandbox container for one challenge/branch (idempotent)."""
    if not force and not sandbox_enabled(cfg):
        return True, "sandbox disabled"
    return docker_rm_force(cfg, sandbox_container_name(cfg, cid, branch_id))


def list_sandbox_containers(cfg: dict[str, Any], *, timeout: float = 10.0) -> list[str]:
    """List names of containers labelled as harness sandboxes."""
    sb = get_sandbox_config(cfg)
    prefix = str(sb.get("container_prefix") or "ciscn-sbx")
    try:
        res = subprocess.run(
            [
                "docker",
                "ps",
                "-a",
                "--filter",
                "label=ciscn.sandbox=1",
                "--format",
                "{{.Names}}",
            ],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except Exception:
        return []
    if res.returncode != 0:
        return []
    names: list[str] = []
    for line in (res.stdout or "").splitlines():
        name = line.strip()
        if name and name.startswith(prefix + "-"):
            names.append(name)
    return names


def cleanup_orphan_sandboxes(
    cfg: dict[str, Any],
    keep_cids: list[str] | set[str],
    *,
    timeout: float | None = None,
    keep_names: list[str] | set[str] | None = None,
) -> list[str]:
    """Remove sandbox containers not belonging to currently live workers."""
    if not sandbox_enabled(cfg):
        return []
    keep = {sandbox_container_name(cfg, cid) for cid in keep_cids}
    if keep_names:
        keep |= {str(n) for n in keep_names}
    removed: list[str] = []
    for name in list_sandbox_containers(cfg):
        if name in keep:
            continue
        ok, _ = docker_rm_force(cfg, name, timeout=timeout)
        if ok:
            removed.append(name)
    return removed


def _rewrite_loopback_url(value: str, replacement_host: str = "host.docker.internal") -> str:
    """Rewrite http(s)://localhost|127.0.0.1|[::1]:port/... to container host gateway."""
    return re.sub(
        r"^(https?://)(localhost|127\.0\.0\.1|\[::1\])(?=[:/]|$)",
        lambda m: m.group(1) + replacement_host,
        str(value),
        flags=re.IGNORECASE,
    )


def _rewrite_base_urls(obj: Any, replacement_host: str = "host.docker.internal") -> Any:
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if k in ("baseUrl", "base_url", "url", "endpoint") and isinstance(v, str):
                out[k] = _rewrite_loopback_url(v, replacement_host)
            else:
                out[k] = _rewrite_base_urls(v, replacement_host)
        return out
    if isinstance(obj, list):
        return [_rewrite_base_urls(x, replacement_host) for x in obj]
    return obj


def prepare_pi_agent_dir(
    cfg: dict[str, Any],
    dest: Path,
    *,
    rewrite_loopback: bool = True,
    replacement_host: str = "host.docker.internal",
) -> Path:
    """Create a minimal per-container pi config dir (filtered credentials).

    Only the selected [pi].provider entry is copied from host models.json/auth.json;
    unrelated providers/credentials are not mounted into the sandbox.
    """
    dest.mkdir(parents=True, exist_ok=True)
    sb = get_sandbox_config(cfg)
    pi_cfg = cfg.get("pi") or {}
    provider = str(pi_cfg.get("provider") or "").strip()
    model = str(pi_cfg.get("model") or "").strip()
    src = Path(os.path.expanduser(str(sb.get("host_pi_config_dir") or "~/.pi/agent")))
    if not src.is_absolute():
        src = (HARNESS_DIR / src).resolve()

    # models.json: keep only the configured provider; rewrite loopback endpoints.
    models_src = src / "models.json"
    if models_src.is_file():
        try:
            data = json.loads(models_src.read_text(encoding="utf-8"))
        except Exception:
            data = None
        if isinstance(data, dict):
            providers = data.get("providers")
            if isinstance(providers, dict) and provider:
                selected = providers.get(provider)
                if isinstance(selected, dict):
                    selected = _rewrite_base_urls(selected, replacement_host) if rewrite_loopback else selected
                    data = dict(data)
                    data["providers"] = {provider: selected}
                else:
                    data = dict(data)
                    data["providers"] = {}
            elif rewrite_loopback:
                data = _rewrite_base_urls(data, replacement_host)
            atomic_write_json(dest / "models.json", data)
            try:
                os.chmod(dest / "models.json", 0o600)
            except Exception:
                pass

    # auth.json: keep only the selected provider's credential (if mapping).
    auth_src = src / "auth.json"
    if auth_src.is_file():
        try:
            auth = json.loads(auth_src.read_text(encoding="utf-8"))
        except Exception:
            auth = None
        if isinstance(auth, dict):
            if provider:
                filtered = {k: v for k, v in auth.items() if k == provider}
            else:
                filtered = {}
            atomic_write_json(dest / "auth.json", filtered)
            try:
                os.chmod(dest / "auth.json", 0o600)
            except Exception:
                pass

    # Minimal settings: do not copy host packages/extensions/other preferences.
    settings: dict[str, Any] = {}
    if provider:
        settings["defaultProvider"] = provider
    if model:
        settings["defaultModel"] = model
    atomic_write_json(dest / "settings.json", settings)
    try:
        os.chmod(dest / "settings.json", 0o600)
    except Exception:
        pass
    return dest


def sandbox_env_vars(cfg: dict[str, Any], *, user: str | None = None) -> dict[str, str]:
    """Build a minimal, explicit container environment (no host PI_*/credentials)."""
    sb = get_sandbox_config(cfg)
    env: dict[str, str] = {
        "TZ": "Asia/Shanghai",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "HOME": "/tmp",
        "TERM": "xterm",
        "PI_OFFLINE": "1",
        "PI_SKIP_VERSION_CHECK": "1",
        "PI_TELEMETRY": "0",
    }
    user_mode = str(user if user is not None else sb.get("user") or "host")
    if user_mode == "host":
        env["CISCN_SANDBOX_UID"] = str(os.getuid())
        env["CISCN_SANDBOX_GID"] = str(os.getgid())
    elif user_mode not in ("root", "0", "0:0"):
        # explicit uid:gid (entrypoint only drops when uid != 0)
        if ":" in user_mode:
            uid_part, gid_part = user_mode.split(":", 1)
        else:
            uid_part, gid_part = user_mode, user_mode
        env["CISCN_SANDBOX_UID"] = uid_part
        env["CISCN_SANDBOX_GID"] = gid_part
    proxy = cfg.get("proxy") or {}
    rewrite = bool(
        sb.get("add_host_gateway") and str(sb.get("network") or "bridge") not in ("host", "none")
    )
    proxy_keys = []
    for key in ("http", "https"):
        val = str(proxy.get(key) or "").strip()
        if not val:
            continue
        if rewrite:
            val = _rewrite_loopback_url(val, "host.docker.internal")
        if key == "http":
            env["HTTP_PROXY"] = val
            env["http_proxy"] = val
        else:
            env["HTTPS_PROXY"] = val
            env["https_proxy"] = val
        proxy_keys.append(key)
    if proxy_keys:
        env["NO_PROXY"] = "localhost,127.0.0.1,::1,host.docker.internal"
        env["no_proxy"] = "localhost,127.0.0.1,::1,host.docker.internal"
    return env


# ---------------------------------------------------------------------------
# Metadata / multi-flag normalization
# ---------------------------------------------------------------------------


def normalize_interaction(value: Any = None, metadata: dict[str, Any] | None = None) -> str:
    """Return one of static/local/remote. Unknown/absent defaults to static."""
    raw = value
    if not raw and isinstance(metadata, dict):
        raw = metadata.get("interaction") or metadata.get("challenge_type")
    if isinstance(raw, str):
        v = raw.strip().lower()
        if v in INTERACTIONS:
            return v
        if v in ("dynamic", "dynamic-container", "dynamic_container", "container", "live"):
            return "remote"
        if v in ("local-container", "local_container", "offline-local"):
            return "local"
        if v in ("static-container", "offline", "none"):
            return "static"
    return "static"


def get_interaction(st: dict[str, Any]) -> str:
    meta = st.get("metadata") if isinstance(st.get("metadata"), dict) else {}
    return normalize_interaction(st.get("interaction") or meta.get("interaction"), meta)


def normalize_subquestions(value: Any) -> list[dict[str, Any]]:
    """Normalize subquestion metadata into a list of {id, name, ...} dicts.

    Accepts a list of dicts (id/name/points), a list of strings (a trailing
    number becomes the id, otherwise the 1-based index), or a mapping id->name.
    """
    if not value:
        return []
    items: list[Any]
    if isinstance(value, dict):
        items = [{"id": str(k), "name": str(v)} if not isinstance(v, dict) else {"id": str(k), **v} for k, v in value.items()]
    elif isinstance(value, (list, tuple)):
        items = list(value)
    else:
        items = [value]

    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for idx, item in enumerate(items, start=1):
        if isinstance(item, dict):
            name = str(item.get("name") or item.get("title") or item.get("id") or idx)
            raw_id = item.get("id", item.get("sub_id"))
            if raw_id is None:
                m = re.search(r"(\d+)\s*$", name)
                raw_id = m.group(1) if m else str(idx)
            sid = str(raw_id)
            entry: dict[str, Any] = {"id": sid, "name": name}
            if item.get("points") is not None:
                entry["points"] = item.get("points")
            elif item.get("solved_count") is not None:
                entry["points"] = item.get("solved_count")
        else:
            name = str(item)
            m = re.search(r"(\d+)\s*$", name)
            sid = m.group(1) if m else str(idx)
            entry = {"id": sid, "name": name}
        if sid in seen:
            base = sid
            n = 2
            while f"{base}_{n}" in seen:
                n += 1
            sid = f"{base}_{n}"
            entry["id"] = sid
        seen.add(sid)
        out.append(entry)
    return out


def get_subquestions(st: dict[str, Any]) -> list[dict[str, Any]]:
    meta = st.get("metadata") if isinstance(st.get("metadata"), dict) else {}
    raw = st.get("subquestions")
    if not raw:
        raw = meta.get("subquestions")
    if not raw:
        raw = meta.get("sub_challenges")
    return normalize_subquestions(raw)


def match_subquestion_id(st: dict[str, Any], raw: Any) -> str | None:
    """Map a worker-provided subquestion id/name to the canonical metadata id."""
    subs = get_subquestions(st)
    if not subs:
        return str(raw).strip() if raw not in (None, "") else "main"
    if raw is None or str(raw).strip() == "":
        return None
    s = str(raw).strip()
    for sq in subs:
        if s == sq["id"] or s == sq["name"]:
            return sq["id"]
    m = re.search(r"(\d+)\s*$", s)
    if m:
        for sq in subs:
            if sq["id"] == m.group(1):
                return sq["id"]
    return None


def _subquestion_name(st: dict[str, Any], sid: str) -> str:
    for sq in get_subquestions(st):
        if sq["id"] == sid:
            return sq.get("name") or sid
    return sid


def default_sub_id(st: dict[str, Any]) -> str:
    """Default id for a single candidate flag without an explicit id."""
    subs = get_subquestions(st)
    if not subs:
        return "main"
    # Prefer the first subquestion that does not yet have a candidate.
    taken = set()
    for item in st.get("flags") or []:
        if isinstance(item, dict) and item.get("flag"):
            sid = match_subquestion_id(st, item.get("id") or item.get("sub_id"))
            if sid:
                taken.add(sid)
    for sq in subs:
        if sq["id"] not in taken:
            return sq["id"]
    return subs[0]["id"]


def normalize_flag_confidence(value: Any, default: str = "high") -> str:
    """Normalize worker-reported flag confidence to high/medium/low."""
    if value is None or str(value).strip() == "":
        return default
    v = str(value).strip().lower()
    if v in ("high", "medium", "med", "low"):
        return "medium" if v == "med" else v
    return default


def normalize_evidence(value: Any, limit: int = 2000) -> str:
    """Normalize structured flag evidence into a bounded string."""
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        text = "; ".join(str(x) for x in value if x is not None)
    elif isinstance(value, dict):
        try:
            text = json.dumps(value, ensure_ascii=False, sort_keys=True)
        except Exception:
            text = str(value)
    else:
        text = str(value)
    return text.replace("\n", " ").strip()[:limit]


def extract_flag_inner(flag: str) -> str | None:
    """Return the inner payload of a wrapped flag like prefix{inner}, else None."""
    m = re.fullmatch(r"[A-Za-z0-9_]{2,32}\{(.*)\}", str(flag or "").strip(), re.DOTALL)
    if m:
        return m.group(1)
    return None


def detect_flag_wrapping(flag: str, rejected_flags: list[dict[str, Any]] | list[str] | None) -> str | None:
    """Detect a candidate that merely wraps a previously rejected plaintext."""
    candidate = str(flag or "").strip()
    inner = extract_flag_inner(candidate)
    if not inner:
        return None
    for raw in rejected_flags or []:
        if isinstance(raw, dict):
            rej = str(raw.get("flag") or "").strip()
        else:
            rej = str(raw or "").strip()
        if not rej or rej == candidate:
            continue
        if rej == inner:
            return f"candidate wraps previously rejected value {rej!r}"
        rej_inner = extract_flag_inner(rej)
        if rej_inner and rej_inner == inner:
            return f"candidate wraps previously rejected flag {rej!r}"
    return None


def read_meminfo_available_mb(path: str | os.PathLike[str] = "/proc/meminfo") -> float | None:
    """Read MemAvailable (MiB) from a Linux /proc/meminfo-like file.

    Falls back to MemFree+Buffers+Cached if MemAvailable is absent. Returns
    None when the file cannot be read/parsed (callers should fail open).
    """
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except Exception:
        return None
    fields: dict[str, float] = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, rest = line.split(":", 1)
        parts = rest.strip().split()
        if not parts:
            continue
        try:
            kb = float(parts[0])
        except (TypeError, ValueError):
            continue
        fields[key.strip()] = kb
    avail_kb = fields.get("MemAvailable")
    if avail_kb is None:
        if not fields:
            return None
        avail_kb = (
            fields.get("MemFree", 0.0)
            + fields.get("Buffers", 0.0)
            + fields.get("Cached", 0.0)
            + fields.get("SReclaimable", 0.0)
        )
    return avail_kb / 1024.0


def effective_max_attempts(cfg: dict[str, Any], st: dict[str, Any]) -> int:
    """Per-challenge max attempts: metadata.max_attempts > status.max_attempts > config."""
    meta = st.get("metadata") if isinstance(st.get("metadata"), dict) else {}
    raw = None
    if meta.get("max_attempts") is not None:
        raw = meta.get("max_attempts")
    elif st.get("max_attempts") is not None:
        raw = st.get("max_attempts")
    if raw is None:
        raw = (cfg.get("scheduling") or {}).get("max_attempts", 4)
    try:
        return max(1, int(raw))
    except (TypeError, ValueError):
        try:
            return max(1, int((cfg.get("scheduling") or {}).get("max_attempts", 4)))
        except (TypeError, ValueError):
            return 4


def _meta_has(meta: dict[str, Any], key: str) -> bool:
    return key in meta and meta.get(key) is not None


def resolve_wrapup_limits(cfg: dict[str, Any]) -> dict[str, Any]:
    """Resolve wrapup grace and tool-extension limits from [worker].

    The effective total wrapup wait is measured from wrapup start:
      max_wait_sec = wrapup_max_wait_sec (if configured > 0)
                     else grace_sec + wrapup_tool_extend_max_sec
    Tool activity may extend the deadline to last_tool_activity + grace_sec,
    but never past started_at + max_wait_sec.  A value of 0 for
    wrapup_tool_extend_max_sec disables tool-driven extension (only the
    initial grace applies).
    """
    worker_cfg = cfg.get("worker") or {}
    try:
        grace = max(0.0, float(worker_cfg.get("wrapup_grace_sec", 90) or 0))
    except (TypeError, ValueError):
        grace = 90.0
    if "wrapup_tool_extend_max_sec" in worker_cfg:
        try:
            extend_max = max(0.0, float(worker_cfg.get("wrapup_tool_extend_max_sec")))
        except (TypeError, ValueError):
            extend_max = 240.0
    else:
        extend_max = 240.0
    max_wait: float | None = None
    raw_max_wait = worker_cfg.get("wrapup_max_wait_sec")
    if raw_max_wait is not None:
        try:
            val = float(raw_max_wait)
            if val > 0:
                max_wait = val
        except (TypeError, ValueError):
            max_wait = None
    if max_wait is None:
        max_wait = grace + extend_max
    return {
        "grace_sec": grace,
        "tool_extend_max_sec": extend_max,
        "max_wait_sec": max(0.0, float(max_wait)),
    }


def resolve_attempt_limits(cfg: dict[str, Any], st: dict[str, Any], attempt: int | None = None) -> dict[str, Any]:
    """Resolve per-attempt budgets/timeouts with challenge metadata overrides.

    Precedence: challenge metadata > config. timeout_sec=0 (or negative) means
    auto: effective hard timeout = effective max_wall_sec + hard timeout grace.
    Legacy positive timeout_sec values are honored as-is.
    """
    worker_cfg = cfg.get("worker") or {}
    sched_cfg = cfg.get("scheduling") or {}
    meta = st.get("metadata") if isinstance(st.get("metadata"), dict) else {}
    try:
        att = max(1, int(attempt if attempt is not None else (st.get("attempts") or 1)))
    except (TypeError, ValueError):
        att = 1

    def _float(v: Any, default: float) -> float:
        try:
            return float(v)
        except (TypeError, ValueError):
            return default

    def _int(v: Any, default: int) -> int:
        try:
            return int(v)
        except (TypeError, ValueError):
            return default

    if _meta_has(meta, "budget_multiplier_per_attempt"):
        multiplier_raw = meta.get("budget_multiplier_per_attempt")
    elif "budget_multiplier_per_attempt" in worker_cfg:
        multiplier_raw = worker_cfg.get("budget_multiplier_per_attempt")
    else:
        multiplier_raw = sched_cfg.get("budget_multiplier_per_attempt", 1.0)
    multiplier = _float(multiplier_raw, 1.0)
    if multiplier <= 0:
        multiplier = 1.0

    if _meta_has(meta, "max_wall_sec"):
        max_wall_base = _float(meta.get("max_wall_sec"), 0.0)
        wall_source = "metadata"
    else:
        max_wall_base = _float(worker_cfg.get("max_wall_sec") or 0.0, 0.0)
        wall_source = "config"
    max_wall = effective_budget(max_wall_base, multiplier, att)

    if _meta_has(meta, "max_tokens_per_attempt"):
        max_tokens_base = max(0, _int(meta.get("max_tokens_per_attempt"), 0))
        tokens_source = "metadata"
    else:
        raw_tok = worker_cfg.get("max_tokens_per_attempt", 1000000)
        max_tokens_base = max(0, _int(raw_tok if raw_tok is not None else 1000000, 1000000))
        tokens_source = "config"
    max_tokens = int(effective_budget(max_tokens_base, multiplier, att))

    if _meta_has(meta, "timeout_sec"):
        timeout_base = _float(meta.get("timeout_sec"), 0.0)
        timeout_source = "metadata"
    else:
        timeout_base = _float(worker_cfg.get("timeout_sec", 1800), 1800.0)
        timeout_source = "config"
    if "hard_timeout_grace_sec" in worker_cfg:
        grace = _float(worker_cfg.get("hard_timeout_grace_sec"), 45.0)
    else:
        grace = _float(worker_cfg.get("coordinator_grace_sec", 45.0), 45.0)
    if grace < 0:
        grace = 0.0
    timeout_auto = timeout_base <= 0
    if timeout_auto:
        timeout = (max_wall + grace) if max_wall > 0 else 1800.0
    else:
        timeout = timeout_base
    return {
        "attempt": att,
        "timeout_sec": timeout,
        "timeout_base_sec": timeout_base,
        "timeout_auto": timeout_auto,
        "timeout_source": timeout_source,
        "hard_timeout_grace_sec": grace,
        "max_wall_sec": max_wall,
        "max_wall_base_sec": max_wall_base,
        "wall_source": wall_source,
        "max_tokens_per_attempt": max_tokens,
        "max_tokens_base": max_tokens_base,
        "tokens_source": tokens_source,
        "budget_multiplier_per_attempt": multiplier,
    }


def usage_total(usage: dict[str, Any] | None) -> int:
    """Total tokens from a pi usage object (totalTokens incl. cacheRead)."""
    if not isinstance(usage, dict):
        return 0
    total = usage.get("totalTokens")
    if isinstance(total, (int, float)) and total > 0:
        return int(total)
    return (
        int(usage.get("input") or 0)
        + int(usage.get("output") or 0)
        + int(usage.get("cacheRead") or 0)
    )


def normalize_flag_item(item: Any, st: dict[str, Any] | None = None, *, source_default: str = "worker") -> dict[str, Any]:
    if not isinstance(item, dict):
        item = {"flag": item}
    out = dict(item)
    raw_id = item.get("id", item.get("sub_id"))
    if st is not None and raw_id not in (None, ""):
        matched = match_subquestion_id(st, raw_id)
        sid = matched if matched else str(raw_id)
    else:
        sid = str(raw_id) if raw_id not in (None, "") else "main"
    name = item.get("name")
    if not name:
        name = _subquestion_name(st, sid) if st is not None else sid
    verified = bool(item.get("verified", item.get("flag_verified", False)))
    verified_at = item.get("verified_at", item.get("flag_verified_at"))
    flag = str(item.get("flag") or item.get("candidate_flag") or "").strip()
    reason = item.get("reason")
    source = item.get("source") or source_default
    out.update(
        {
            "id": sid,
            "name": str(name),
            "flag": flag,
            "verified": verified,
            "verified_at": verified_at if verified else None,
            "reason": reason,
            "source": source,
        }
    )
    # Confidence/evidence/review fields (worker structured result contract).
    conf = item.get("flag_confidence", item.get("confidence"))
    if conf is not None and str(conf).strip():
        conf_s = normalize_flag_confidence(conf)
        out["flag_confidence"] = conf_s
        out["confidence"] = conf_s
    ev = item.get("evidence")
    if ev is not None:
        out["evidence"] = normalize_evidence(ev)
    # Keep optional platform confirmation metadata if present.
    if not verified:
        out.pop("platform_verified", None) if item.get("platform_verified") is not True else None
    return out


def normalize_flags(st: dict[str, Any]) -> list[dict[str, Any]]:
    """Migrate legacy single `flag`/`flag_verified` fields into `flags`."""
    items: list[dict[str, Any]] = []
    existing = st.get("flags")
    if isinstance(existing, dict):
        existing = [dict(v, id=k) if isinstance(v, dict) else {"id": k, "flag": v} for k, v in existing.items()]
    if isinstance(existing, list):
        for raw in existing:
            if isinstance(raw, dict):
                items.append(normalize_flag_item(raw, st))

    # Legacy list field occasionally used before the flags contract.
    legacy_list = st.get("sub_flags")
    if isinstance(legacy_list, list):
        for raw in legacy_list:
            if isinstance(raw, dict):
                items.append(normalize_flag_item(raw, st, source_default="legacy"))

    legacy_flag = str(st.get("flag") or st.get("candidate_flag") or "").strip()
    if legacy_flag and not any(it.get("flag") == legacy_flag for it in items):
        subs = get_subquestions(st)
        sid = subs[0]["id"] if subs else "main"
        legacy_verified = bool(st.get("flag_verified"))
        items.append(
            normalize_flag_item(
                {
                    "id": sid,
                    "name": _subquestion_name(st, sid),
                    "flag": legacy_flag,
                    "verified": legacy_verified,
                    "verified_at": st.get("flag_verified_at") if legacy_verified else None,
                    "reason": "ok" if legacy_verified else None,
                    "source": "legacy",
                },
                st,
                source_default="legacy",
            )
        )

    # Deduplicate exact (sub id, flag) pairs, merging verification conservatively.
    deduped: list[dict[str, Any]] = []
    index: dict[tuple[str, str], dict[str, Any]] = {}
    for it in items:
        key = (str(it.get("id") or "main"), str(it.get("flag") or ""))
        if key in index:
            prev = index[key]
            if it.get("verified") and not prev.get("verified"):
                prev["verified"] = True
                prev["verified_at"] = it.get("verified_at")
                prev["reason"] = it.get("reason")
            if it.get("platform_verified"):
                prev["platform_verified"] = True
            continue
        index[key] = it
        deduped.append(it)
    st["flags"] = deduped
    if deduped:
        if not st.get("flag"):
            st["flag"] = deduped[0].get("flag")
    return deduped


def sync_legacy_from_flags(st: dict[str, Any]) -> None:
    flags = st.get("flags") if isinstance(st.get("flags"), list) else normalize_flags(st)
    if flags:
        first = flags[0]
        st["flag"] = first.get("flag")
        st["candidate_flag"] = first.get("flag")
        st["flag_verified"] = bool(first.get("verified"))
        st["flag_verified_at"] = first.get("verified_at") if first.get("verified") else None
    else:
        st["flag"] = None
        st["flag_verified"] = False
        st["flag_verified_at"] = None


def compute_flag_progress(st: dict[str, Any]) -> dict[str, Any]:
    flags = st.get("flags")
    if not isinstance(flags, list):
        flags = normalize_flags(st)
    subs = get_subquestions(st)
    if subs:
        valid_ids = {sq["id"] for sq in subs}
        verified_ids: set[str] = set()
        for it in flags:
            if it.get("verified") and str(it.get("flag") or "").strip():
                sid = match_subquestion_id(st, it.get("id") or it.get("sub_id"))
                if sid in valid_ids:
                    verified_ids.add(sid)
        top = max(0, min(len(verified_ids), len(subs)))
        return {
            "verified": top,
            "total": len(subs),
            "complete": top == len(subs),
            "partial": 0 < top < len(subs),
            "progress": f"{top}/{len(subs)}",
        }
    any_verified = any(it.get("verified") and str(it.get("flag") or "").strip() for it in flags)
    return {
        "verified": 1 if any_verified else 0,
        "total": 1,
        "complete": any_verified,
        "partial": False,
        "progress": "1/1" if any_verified else "0/1",
    }


def apply_flag_outcome_status(st: dict[str, Any], *, stuck_reason: str | None = None) -> str:
    """Recompute solved/partial/stuck from the flags array (keeps abandoned/waiting)."""
    progress = compute_flag_progress(st)
    sync_legacy_from_flags(st)
    current = st.get("status")
    if current in ("abandoned", "waiting_target", "blocked"):
        return str(current)
    if progress["complete"]:
        st["status"] = "solved"
        st["last_error"] = None
        return "solved"
    if progress["partial"]:
        st["status"] = "partial"
        st["last_error"] = f"partial: {progress['progress']} subquestions verified"
        return "partial"
    if current in ("solved", "solved_candidate", "partial") or stuck_reason:
        st["status"] = "stuck"
        if stuck_reason:
            st["last_error"] = stuck_reason
    return str(st.get("status"))


BLOCKED_REASON_ALIASES = {
    "missing_runtime_data": "missing_runtime_data",
    "missing_data": "missing_runtime_data",
    "missing_runtime": "missing_runtime_data",
    "missing_deployment": "missing_runtime_data",
    "missing_files": "missing_runtime_data",
    "missing_oracle": "missing_oracle",
    "no_oracle": "missing_oracle",
    "needs_live_target": "needs_live_target",
    "missing_live_target": "needs_live_target",
    "missing_service": "needs_live_target",
    "missing_target": "needs_live_target",
    "needs_live_service": "needs_live_target",
    "incomplete_attachment": "incomplete_attachment",
    "missing_attachment": "incomplete_attachment",
    "attachment_incomplete": "incomplete_attachment",
    "missing_deployment_data": "incomplete_attachment",
}


def normalize_blocked_reason(value: Any) -> str | None:
    """Normalize worker-reported blocked reason into a stable snake_case key."""
    if value is None:
        return None
    raw = str(value).strip().lower()
    if not raw:
        return None
    raw = re.sub(r"[^a-z0-9_\-\u4e00-\u9fff]+", "_", raw).strip("_-")
    if not raw:
        return None
    if raw in BLOCKED_REASON_ALIASES:
        return BLOCKED_REASON_ALIASES[raw]
    return raw[:80]


def _nonneg_int(value: Any) -> int:
    try:
        return max(0, int(value or 0))
    except (TypeError, ValueError):
        return 0


def root_main_tokens_total(st: dict[str, Any]) -> int:
    """Root/main-attempt token total, excluding static fan-out branches.

    New statuses persist `tokens_total_main`; legacy statuses without it fall
    back to non-branch attempt_history entries (then to tokens_total when no
    branches exist), so branch aggregation never double counts.
    """
    if st.get("tokens_total_main") is not None:
        return _nonneg_int(st.get("tokens_total_main"))
    branches = [b for b in (st.get("branches") or []) if isinstance(b, dict)]
    if branches:
        vals: list[int] = []
        for e in st.get("attempt_history") or []:
            if not isinstance(e, dict) or e.get("branch_id"):
                continue
            if e.get("tokens_total") is not None:
                vals.append(_nonneg_int(e.get("tokens_total")))
        if vals:
            return max(vals)
    return _nonneg_int(st.get("tokens_total"))


def root_main_cumulative_tokens(st: dict[str, Any]) -> int:
    """Root/main session cumulative tokens, excluding static branches."""
    if st.get("cumulative_tokens_main") is not None:
        return _nonneg_int(st.get("cumulative_tokens_main"))
    branches = [b for b in (st.get("branches") or []) if isinstance(b, dict)]
    if branches:
        vals: list[int] = []
        for e in st.get("attempt_history") or []:
            if not isinstance(e, dict) or e.get("branch_id"):
                continue
            if e.get("cumulative_tokens") is not None:
                vals.append(_nonneg_int(e.get("cumulative_tokens")))
        if vals:
            return max(vals)
    return _nonneg_int(st.get("cumulative_tokens"))


def recompute_root_token_totals(st: dict[str, Any]) -> dict[str, Any]:
    """Aggregate branch tokens/cumulative into root status idempotently.

    Root `tokens_total`/`cumulative_tokens` include ALL attempts/sessions
    (main + static fan-out branches). The split fields preserve compatibility
    and make the composition explicit:
      tokens_total_main + tokens_total_branches == tokens_total
      cumulative_tokens_main + cumulative_tokens_branches == cumulative_tokens
    """
    main_t = root_main_tokens_total(st)
    branch_t = 0
    main_c = root_main_cumulative_tokens(st)
    branch_c = 0
    branches = [b for b in (st.get("branches") or []) if isinstance(b, dict)]
    for b in branches:
        branch_t += _nonneg_int(b.get("tokens_total"))
        branch_c += _nonneg_int(b.get("cumulative_tokens"))
    if not branches:
        # Root-only/legacy mutators may set tokens_total/cumulative_tokens
        # directly; keep them as main totals instead of clobbering with a
        # previously-normalized split field.
        main_t = max(main_t, _nonneg_int(st.get("tokens_total")))
        main_c = max(main_c, _nonneg_int(st.get("cumulative_tokens")))
    st["tokens_total_main"] = main_t
    st["tokens_total_branches"] = branch_t
    st["branches_tokens_total"] = branch_t
    st["tokens_total"] = main_t + branch_t
    st["cumulative_tokens_main"] = main_c
    st["cumulative_tokens_branches"] = branch_c
    st["cumulative_tokens_all"] = main_c + branch_c
    st["cumulative_tokens"] = main_c + branch_c
    return st


def normalize_status(st: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(st, dict):
        return st
    if not isinstance(st.get("metadata"), dict):
        st["metadata"] = {}
    normalize_flags(st)
    if "target" not in st:
        st["target"] = None
    if "target_request" not in st:
        st["target_request"] = None
    if "notes_updated_at" not in st:
        st["notes_updated_at"] = None
    if "last_activity_at" not in st:
        st["last_activity_at"] = None
    if "last_summary" not in st:
        st["last_summary"] = None
    if "last_next_steps" not in st:
        st["last_next_steps"] = None
    if not isinstance(st.get("attempt_history"), list):
        st["attempt_history"] = []
    if "last_failure_type" not in st:
        st["last_failure_type"] = None
    if "blocked_reason" not in st:
        st["blocked_reason"] = None
    else:
        st["blocked_reason"] = normalize_blocked_reason(st.get("blocked_reason"))
    if "auto_retry_scheduled" not in st:
        st["auto_retry_scheduled"] = None
    if "next_retry_at" not in st:
        st["next_retry_at"] = None
    if "infra_failures" not in st or st.get("infra_failures") is None:
        st["infra_failures"] = 0
    if "consult_extra_attempts_left" not in st or st.get("consult_extra_attempts_left") is None:
        st["consult_extra_attempts_left"] = 0
    if "next_strategy" not in st:
        st["next_strategy"] = None
    if "consult_advice" not in st:
        st["consult_advice"] = None
    if "consult_rounds" not in st or st.get("consult_rounds") is None:
        st["consult_rounds"] = 0
    if not isinstance(st.get("consult_history"), list):
        st["consult_history"] = []
    if not isinstance(st.get("branches"), list):
        st["branches"] = []
    if "fanout_attempts_total" not in st or st.get("fanout_attempts_total") is None:
        st["fanout_attempts_total"] = 0
    if "main_attempts" not in st or st.get("main_attempts") is None:
        try:
            branches_used = sum(
                1 for b in (st.get("branches") or [])
                if isinstance(b, dict) and int(b.get("attempts") or 0) > 0
            )
        except Exception:
            branches_used = 0
        st["main_attempts"] = max(0, int(st.get("attempts") or 0) - branches_used)
    if "tokens_total" not in st or st.get("tokens_total") is None:
        st["tokens_total"] = int((st.get("last_usage") or {}).get("totalTokens") or 0) if isinstance(st.get("last_usage"), dict) else 0
    # Root aggregate tokens/cumulative always include branches; recomputation
    # is idempotent so repeated normalize/update cycles never double count.
    # Branch-local status files have their own `branch_id` and must keep
    # branch-local totals untouched (their tokens_total_main is not root main).
    if not st.get("branch_id"):
        recompute_root_token_totals(st)
    return st


def target_present(st: dict[str, Any]) -> bool:
    target = st.get("target")
    if not isinstance(target, dict):
        return False
    host = str(target.get("host") or "").strip()
    port = target.get("port")
    return bool(host) and port not in (None, "")


# ---------------------------------------------------------------------------
# Status / JSONL / activity IO
# ---------------------------------------------------------------------------


def read_status_path(path: Path) -> dict[str, Any] | None:
    try:
        with path.open("r", encoding="utf-8") as f:
            data = json.load(f)
        return normalize_status(data) if isinstance(data, dict) else None
    except Exception:
        return None


def read_status(cfg: dict[str, Any], cid: str, branch_id: str | None = None) -> dict[str, Any] | None:
    return read_status_path(challenge_dir(cfg, cid, branch_id) / "status.json")


def atomic_write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, path)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp_name)


@contextlib.contextmanager
def file_lock(cfg: dict[str, Any], name: str) -> Iterator[None]:
    lock_dir = path_cfg(cfg, "state_dir") / "locks"
    lock_dir.mkdir(parents=True, exist_ok=True)
    lock_path = lock_dir / (re.sub(r"[^A-Za-z0-9_.-]", "_", name) + ".lock")
    with lock_path.open("a+") as f:
        fcntl.flock(f.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(f.fileno(), fcntl.LOCK_UN)


def update_status(
    cfg: dict[str, Any],
    cid: str,
    mutator: Callable[[dict[str, Any]], None] | None = None,
    branch_id: str | None = None,
) -> dict[str, Any]:
    """Atomically read-modify-write one challenge (or branch) status.json."""
    b = _resolve_branch_id(cid, branch_id)
    path = challenge_dir(cfg, cid, b) / "status.json"
    with file_lock(cfg, f"status_{artifact_slug(cid, b)}"):
        st = None
        for attempt in range(5):
            st = read_status_path(path)
            if st is not None:
                break
            if not path.exists():
                raise FileNotFoundError(f"status.json missing for {cid}: {path}")
            # A concurrent non-atomic external writer may momentarily leave a
            # partial file; retry briefly before failing.
            if attempt < 4:
                time.sleep(0.01)
        if st is None:
            raise FileNotFoundError(f"status.json missing for {cid}: {path}")
        if mutator is not None:
            mutator(st)
        st = normalize_status(st)
        st["updated_at"] = now_iso()
        atomic_write_json(path, st)
        return st


# Runtime-only status fields maintained by worker heartbeats / phase updates.
# Business fields (status, flags, verified, attempt_history, ...) are owned by
# coordinator/ops (or final worker result merge) and must never be overwritten
# by a heartbeat read-modify-write that raced with an external writer.
RUNTIME_STATUS_KEYS = frozenset(
    {
        "phase",
        "phase_since",
        "last_event_at",
        "last_token_at",
        "last_tool",
        "last_tool_event_at",
        "heartbeat_at",
        "context_tokens",
        "cumulative_tokens",
        "cumulative_tokens_main",
        "cumulative_tokens_branches",
        "cumulative_tokens_all",
        "attempt_cumulative_tokens",
        "tokens_total",
        "tokens_total_main",
        "tokens_total_branches",
        "branches_tokens_total",
        "last_activity_at",
        "notes_updated_at",
        "wrapup",
        "wrapup_reason",
    }
)


def update_status_runtime(
    cfg: dict[str, Any],
    cid: str,
    mutator: Callable[[dict[str, Any]], None] | None = None,
    *,
    max_retries: int = 8,
    branch_id: str | None = None,
) -> dict[str, Any]:
    """Safely merge runtime-only status updates without clobbering business fields.

    Unlike `update_status`, this helper snapshots all non-runtime keys from a
    fresh on-disk read and restores them after applying `mutator`, so heartbeat
    / phase updates can only touch runtime fields. It also detects concurrent
    external edits (e.g. a legacy agent/session writing status.json directly
    without the harness lock) and retries against the latest file content.
    """
    b = _resolve_branch_id(cid, branch_id)
    path = challenge_dir(cfg, cid, b) / "status.json"
    with file_lock(cfg, f"status_{artifact_slug(cid, b)}"):
        last_st: dict[str, Any] | None = None
        for attempt in range(max(1, int(max_retries))):
            try:
                raw_before = path.read_bytes()
            except FileNotFoundError:
                raise
            st = read_status_path(path)
            if st is None:
                if path.exists() and attempt < max(1, int(max_retries)) - 1:
                    time.sleep(0.01)
                    continue
                raise FileNotFoundError(f"status.json missing for {cid}: {path}")
            business = {
                k: copy.deepcopy(v)
                for k, v in st.items()
                if k not in RUNTIME_STATUS_KEYS and k != "updated_at"
            }
            if mutator is not None:
                mutator(st)
            # Enforce runtime-only writes: restore all business fields from the
            # latest snapshot and drop any newly introduced business keys.
            for k in list(st.keys()):
                if k not in RUNTIME_STATUS_KEYS and k != "updated_at" and k not in business:
                    st.pop(k, None)
            for k, v in business.items():
                st[k] = v
            st["updated_at"] = now_iso()
            try:
                raw_after = path.read_bytes()
            except FileNotFoundError:
                raw_after = None
            last_st = st
            if raw_after != raw_before and attempt < max(1, int(max_retries)) - 1:
                time.sleep(0.005)
                continue
            atomic_write_json(path, st)
            return st
        assert last_st is not None
        atomic_write_json(path, last_st)
        return last_st


def append_jsonl(path: Path, record: dict[str, Any], lock_name: str | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n"
    lock_path = path.parent / ".jsonl.lock"
    with lock_path.open("a+") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        try:
            with path.open("a", encoding="utf-8") as f:
                f.write(line)
                f.flush()
        finally:
            fcntl.flock(lf.fileno(), fcntl.LOCK_UN)


def log_event(cfg: dict[str, Any], event: str, **fields: Any) -> None:
    record = {"ts": now_iso(), "event": event}
    record.update(fields)
    append_jsonl(path_cfg(cfg, "events_log"), record)


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    out: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    out.append(obj)
            except Exception:
                continue
    return out


def append_activity(
    cfg: dict[str, Any],
    cid: str,
    kind: str,
    summary: str,
    *,
    tool: str | None = None,
    tokens: dict[str, Any] | None = None,
    update: bool = True,
    branch_id: str | None = None,
    **extra: Any,
) -> dict[str, Any]:
    """Append one line to <challenge>/activity.jsonl (summary truncated to 200)."""
    record: dict[str, Any] = {
        "ts": now_iso(),
        # High-resolution timestamp for precise in-flight tool/stall timing;
        # `ts` remains the human/display ISO timestamp (second resolution).
        "ts_epoch": time.time(),
        "kind": kind,
        "summary": str(summary or "").replace("\n", " ").strip()[:200],
    }
    if tool:
        record["tool"] = str(tool)
    if tokens:
        record["tokens"] = tokens
    for k, v in extra.items():
        if v is not None:
            record[k] = v
    b = _resolve_branch_id(cid, branch_id)
    cdir = challenge_dir(cfg, cid, b)
    if cdir.exists():
        append_jsonl(cdir / "activity.jsonl", record)
    if update:
        def mut(st: dict[str, Any]) -> None:
            st["last_activity_at"] = record["ts"]
            if kind == "note":
                st["notes_updated_at"] = record["ts"]

        try:
            update_status(cfg, cid, mut, branch_id=b)
        except FileNotFoundError:
            pass
    return record


def append_human_note(cfg: dict[str, Any], cid: str, text: str, *, marker: str = "[human]") -> str:
    cdir = challenge_dir(cfg, cid)
    notes_path = cdir / "notes.md"
    line = f"- [{now_iso()}] {marker} {text.strip()}\n"
    with file_lock(cfg, f"notes_{slug_of(cid)}"):
        existing = notes_path.read_text(encoding="utf-8", errors="replace") if notes_path.exists() else ""
        if existing and not existing.endswith("\n"):
            existing += "\n"
        notes_path.write_text(existing + line, encoding="utf-8")
    try:
        append_activity(cfg, cid, "note", f"{marker} {text}", update=False)
        update_status(cfg, cid, lambda st: st.__setitem__("notes_updated_at", now_iso()))
    except FileNotFoundError:
        pass
    return line


def inspect_activity(cdir: Path, since: float | None = None) -> dict[str, Any]:
    """Return the latest activity timestamp and whether a tool is still in flight.

    If `since` (epoch seconds) is given, records older than that are ignored.
    This scopes in-flight tool tracking to the current worker attempt so an
    open tool call left in activity.jsonl by a killed previous attempt does not
    immediately stall/kill its retry.

    Tool `phase=update` records (from `tool_execution_update` progress/output
    events) refresh that call's last activity timestamp. `oldest_inflight_age`
    is therefore the age since the most recent start/update event of the
    quietest open tool, not a fixed age since its start.
    """
    path = cdir / "activity.jsonl"
    last_ts: float | None = None
    open_tools: dict[str, dict[str, float | None]] = {}
    if path.exists():
        try:
            with path.open("r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except Exception:
                        continue
                    if not isinstance(rec, dict):
                        continue
                    raw_ts_epoch = rec.get("ts_epoch")
                    if isinstance(raw_ts_epoch, (int, float)):
                        ts = float(raw_ts_epoch)
                    else:
                        ts = parse_iso(rec.get("ts"))
                    if since is not None and ts is not None and ts < since:
                        continue
                    if ts is not None:
                        last_ts = ts if last_ts is None else max(last_ts, ts)
                    phase = rec.get("phase")
                    call_id = rec.get("tool_call_id")
                    if call_id:
                        key = str(call_id)
                        if phase in ("start", "update", "progress") or (
                            phase is None and rec.get("kind") == "tool"
                        ):
                            if key in open_tools:
                                if ts is not None:
                                    open_tools[key]["last"] = ts
                            else:
                                open_tools[key] = {"start": ts, "last": ts}
                        elif phase in ("end", "result"):
                            open_tools.pop(key, None)
        except Exception:
            pass
    now = time.time()
    starts = [v["start"] for v in open_tools.values() if v.get("start") is not None]
    lasts = [
        float(v["last"] if v.get("last") is not None else v["start"])
        for v in open_tools.values()
        if v.get("last") is not None or v.get("start") is not None
    ]
    oldest_start_age = max(0.0, now - min(starts)) if starts else None
    silence_ages = [max(0.0, now - ts) for ts in lasts]
    oldest_silence_age = max(silence_ages) if silence_ages else None
    newest_age = max(0.0, now - max(starts)) if starts else None
    return {
        "last_ts": last_ts,
        "in_flight": bool(open_tools),
        "open_tools": len(open_tools),
        "open_tool_starts": starts,
        "open_tool_last_activity": lasts,
        "last_tool_activity_ts": max(lasts) if lasts else None,
        "oldest_inflight_age": oldest_silence_age,
        "oldest_inflight_start_age": oldest_start_age,
        "oldest_inflight_silence_age": oldest_silence_age,
        "newest_inflight_age": newest_age,
    }

def upsert_attempt_history(st: dict[str, Any], entry: dict[str, Any]) -> dict[str, Any]:
    """Insert or update one attempt_history entry keyed by `attempt`."""
    hist = st.get("attempt_history")
    if not isinstance(hist, list):
        hist = []
    try:
        attempt = int(entry.get("attempt") or st.get("attempts") or 1)
    except (TypeError, ValueError):
        attempt = 1
    entry = dict(entry)
    entry["attempt"] = attempt
    for i, item in enumerate(hist):
        if isinstance(item, dict):
            try:
                same = int(item.get("attempt") or 0) == attempt
            except (TypeError, ValueError):
                same = False
            if same:
                merged = dict(item)
                merged.update({k: v for k, v in entry.items() if v is not None or k in (
                    "last_error", "summary", "next_steps", "flag_candidate", "finished_at",
                    "consult", "rejected_flags",
                )})
                hist[i] = merged
                st["attempt_history"] = hist
                return merged
    hist.append(entry)
    st["attempt_history"] = hist
    return entry


def extract_rejected_flags(st: dict[str, Any], ledger_records: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """Collect rejected flag candidates from status flags and/or ledger records."""
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for item in st.get("flags") or []:
        if not isinstance(item, dict):
            continue
        flag = str(item.get("flag") or "").strip()
        if not flag or item.get("verified"):
            continue
        reason = str(item.get("reason") or "")
        if reason and any(k in reason.lower() for k in ("reject", "format", "does not match", "prefix", "invalid")):
            key = (str(item.get("id") or "main"), flag)
            if key not in seen:
                seen.add(key)
                out.append({"id": key[0], "flag": flag, "reason": reason})
    for rec in ledger_records or []:
        if not isinstance(rec, dict) or rec.get("valid"):
            continue
        flag = str(rec.get("flag") or "").strip()
        if not flag:
            continue
        sid = str(rec.get("sub_id") or "main")
        key = (sid, flag)
        if key in seen:
            continue
        seen.add(key)
        out.append({"id": sid, "flag": flag, "reason": str(rec.get("reason") or "flag rejected")})
    return out


def select_attempt_thinking(cfg: dict[str, Any], st: dict[str, Any], attempt: int | None = None) -> str:
    override = st.get("thinking") or st.get("thinking_override")
    if override:
        return str(override)
    pi_thinking = str((cfg.get("pi") or {}).get("thinking") or "high")
    sched = cfg.get("scheduling") or {}
    levels = sched.get("attempt_thinking")
    if not levels:
        return pi_thinking
    if isinstance(levels, str):
        levels = [levels]
    levels = [str(x) for x in levels if str(x).strip()]
    if not levels:
        return pi_thinking
    if attempt is None:
        try:
            attempt = int(st.get("attempts") or 1)
        except (TypeError, ValueError):
            attempt = 1
    idx = min(max(1, int(attempt)) - 1, len(levels) - 1)
    return levels[idx]


def select_attempt_model(cfg: dict[str, Any], st: dict[str, Any], attempt: int | None = None) -> str:
    override = st.get("model") or st.get("model_override")
    if override:
        return str(override)
    pi_model = str((cfg.get("pi") or {}).get("model") or "")
    sched = cfg.get("scheduling") or {}
    models = sched.get("attempt_models")
    if not models:
        return pi_model
    if isinstance(models, str):
        models = [models]
    models = [str(x) for x in models if str(x).strip()]
    if not models:
        return pi_model
    if attempt is None:
        try:
            attempt = int(st.get("attempts") or 1)
        except (TypeError, ValueError):
            attempt = 1
    idx = min(max(1, int(attempt)) - 1, len(models) - 1)
    return models[idx] or pi_model


def effective_budget(base: float, multiplier: float, attempt: int) -> float:
    """Per-attempt budget = base * multiplier^(attempt-1)."""
    try:
        base_f = float(base or 0)
    except (TypeError, ValueError):
        base_f = 0.0
    if base_f <= 0:
        return 0.0
    try:
        mult = float(multiplier or 1.0)
    except (TypeError, ValueError):
        mult = 1.0
    if mult <= 0:
        mult = 1.0
    try:
        att = max(1, int(attempt or 1))
    except (TypeError, ValueError):
        att = 1
    return base_f * (mult ** (att - 1))


def classify_failure(
    st: dict[str, Any],
    *,
    result: dict[str, Any] | None = None,
    kill_reason: str | None = None,
    exit_code: int | None = None,
    rejected_flags: list[dict[str, Any]] | None = None,
) -> str:
    """Classify why the latest attempt did not fully solve (or solved/partial)."""
    result = result if isinstance(result, dict) else {}
    status = str(st.get("status") or "").lower()
    if status == "solved":
        return "solved"
    if status == "abandoned":
        return "abandoned"
    if status == "waiting_target":
        return "waiting_target"
    if status == "partial":
        return "partial_incomplete"
    if status == "needs_review":
        return "needs_review"
    structured_blk = result.get("structured_result") if isinstance(result.get("structured_result"), dict) else {}
    if (
        status == "blocked"
        or st.get("blocked_reason")
        or str(structured_blk.get("status") or "").lower() == "blocked"
        or structured_blk.get("blocked_reason")
    ):
        return "blocked"

    last_error = str(st.get("last_error") or "")
    low_err = last_error.lower()
    kr = str(kill_reason or "").lower()
    if "host_crash" in kr or "host crash" in kr or "stale running worker" in kr or "stale running worker" in low_err or "host crash" in low_err:
        return "host_crash"
    if (
        result.get("rpc_failure")
        or st.get("rpc_failure")
        or "rpc handshake failed" in low_err
        or "rpc startup failed" in low_err
        or "rpc handshake" in kr
        or "rpc startup" in kr
    ):
        return "rpc_infra"
    diag = result.get("sandbox_exit_diagnostics") or st.get("sandbox_exit_diagnostics") or {}
    sandbox = result.get("sandbox") if isinstance(result.get("sandbox"), dict) else {}
    structured = result.get("structured_result") if isinstance(result.get("structured_result"), dict) else {}
    rejected = rejected_flags
    if rejected is None:
        rejected = extract_rejected_flags(st)

    # Infrastructure / sandbox failures (do not consume normal attempt quota).
    if (
        sandbox.get("failure")
        or st.get("sandbox_failure")
        or "sandbox error:" in low_err
        or "sandbox container failed" in low_err
        or "sandbox startup timeout" in low_err
    ):
        return "sandbox_infra"
    budget_stopped = bool(result.get("budget_exceeded")) or "budget exceeded" in low_err
    timeout_stopped = bool(result.get("timed_out")) or "pi timeout" in low_err or "hard-timeout" in low_err or "hard timeout" in low_err
    killed_by_worker = bool(result.get("killed_by_worker"))
    if isinstance(diag, dict) and diag:
        if (diag.get("oom_killed") is True or diag.get("exit_code") == 137 or diag.get("error")) and not budget_stopped and not timeout_stopped:
            return "sandbox_infra"
    rc = result.get("returncode") if "returncode" in result else exit_code
    if rc == 137 and not budget_stopped and not timeout_stopped and not killed_by_worker:
        return "sandbox_infra"

    if budget_stopped or (
        "budget" in low_err and ("token" in low_err or "wall" in low_err)
    ):
        return "budget"
    if "stall" in kr or "stalled" in low_err or "stalled" in kr:
        return "stall"
    if timeout_stopped or "hard-timeout" in kr or "hard timeout" in kr or "timeout" in kr:
        return "wall_timeout"

    if (
        result.get("start_error")
        or "pi start failed" in low_err
        or "failed to start host" in low_err
        or "failed to start sandbox" in low_err
    ):
        return "pi_error"
    if result.get("signal") or "interrupted by signal" in low_err or "terminated by signal" in low_err:
        return "pi_error"

    if rejected:
        return "flag_format_rejected"
    if any(k in low_err for k in ("flag rejected", "flag does not match", "flag format", "required prefix")):
        return "flag_format_rejected"
    if str(structured.get("status") or "").lower() == "stuck":
        return "worker_reported_stuck"
    if "without structured result" in low_err or "no structured result" in low_err:
        return "no_result"
    if (
        result.get("error_message")
        or str(result.get("stop_reason") or "").lower() in ("error", "aborted")
        or result.get("settled_aborted") is True
        or result.get("retry_errors")
        or "pi error:" in low_err
    ):
        return "pi_error"
    if rc not in (None, 0) and not result.get("waiting_target_interrupted"):
        return "pi_error"
    if status == "stuck":
        return "worker_reported_stuck"
    return "unknown"


def docker_inspect(cfg: dict[str, Any], name: str, *, timeout: float | None = None) -> dict[str, Any]:
    """Best-effort `docker inspect <name>` collecting State exit/OOM diagnostics."""
    out: dict[str, Any] = {
        "container": name,
        "ok": False,
        "returncode": None,
        "exit_code": None,
        "oom_killed": None,
        "error": None,
        "status": None,
        "running": None,
    }
    if not name:
        return out
    sb = get_sandbox_config(cfg)
    tmo = float(timeout if timeout is not None else sb.get("stop_timeout_sec", 10))
    try:
        res = subprocess.run(
            ["docker", "inspect", name],
            capture_output=True,
            text=True,
            timeout=max(1.0, tmo),
        )
        out["returncode"] = res.returncode
        if res.returncode != 0:
            out["error"] = ((res.stderr or res.stdout or "").strip() or "docker inspect failed")[:500]
            return out
        data = json.loads(res.stdout or "[]")
        item = data[0] if isinstance(data, list) and data else (data if isinstance(data, dict) else {})
        state = item.get("State") if isinstance(item, dict) else {}
        state = state if isinstance(state, dict) else {}
        out.update(
            {
                "ok": True,
                "exit_code": state.get("ExitCode"),
                "oom_killed": state.get("OOMKilled"),
                "error": state.get("Error") or None,
                "status": state.get("Status"),
                "running": state.get("Running"),
                "started_at": state.get("StartedAt"),
                "finished_at": state.get("FinishedAt"),
                "raw_state": state,
            }
        )
        return out
    except FileNotFoundError:
        out["error"] = "docker executable not found"
    except subprocess.TimeoutExpired:
        out["error"] = f"docker inspect timed out after {tmo:g}s"
    except Exception as exc:
        out["error"] = str(exc)
    return out


def cleanup_agent_dir_path(path: str | os.PathLike[str] | None) -> bool:
    """Remove a per-container temporary pi config dir (ciscn-sbx-pi-*)."""
    if not path:
        return False
    try:
        p = Path(path)
        if not p.name.startswith("ciscn-sbx-pi-"):
            return False
        if p.exists() and p.is_dir() and not p.is_symlink():
            shutil.rmtree(p, ignore_errors=True)
            return True
    except Exception:
        pass
    return False


def summarize_notes(text: str, limit: int = 6000) -> str:
    """Compact long notes while preserving head, key/summary lines, and tail."""
    text = text or ""
    limit = max(400, int(limit))
    if len(text) <= limit:
        return text
    original = len(text)
    lines = text.splitlines()
    summary_block: list[str] = []
    # Preserve an explicit summary/结论 section if the worker wrote one.
    for i, line in enumerate(lines):
        if re.match(r"^\s*#{1,6}\s*(summary|摘要|结论|tl;?dr)\b", line, re.IGNORECASE):
            summary_block.append(line.rstrip())
            for nxt in lines[i + 1 :]:
                if re.match(r"^\s*#{1,6}\s+", nxt):
                    break
                summary_block.append(nxt.rstrip())
                if len("\n".join(summary_block)) > limit * 0.4 or len(summary_block) > 60:
                    break
            break
    key_pattern = re.compile(
        r"(flag\s*\{|subquestion|sub[-_ ]?\d|子题|结论|summary|found|solved|verified|stuck|blocked|next\s*step|hypothesis|assumption|TODO)",
        re.IGNORECASE,
    )
    key_lines: list[str] = []
    seen_lines = set(summary_block)
    for line in lines:
        if line in seen_lines:
            continue
        if key_pattern.search(line):
            key_lines.append(line.rstrip())
            if len(key_lines) >= 25:
                break
    marker = f"[notes summarized: original {original} chars; preserved head + key/summary lines + tail]"
    budget = max(200, limit - len(marker) - 20)
    tail_budget = int(budget * 0.38)
    head_budget = int(budget * 0.32)
    mid_budget = max(80, budget - head_budget - tail_budget)
    middle_parts: list[str] = []
    if summary_block:
        middle_parts.append("\n".join(summary_block))
    if key_lines:
        remaining = mid_budget - len("\n".join(middle_parts))
        if remaining > 40:
            middle_parts.append("\n".join(key_lines)[:remaining])
    middle = "\n".join(p for p in middle_parts if p).strip()
    if not middle:
        middle = "\n".join(lines[1:-1])[:mid_budget]
    head = text[:head_budget]
    tail = text[-tail_budget:]
    out = f"{marker}\n--- head ---\n{head}\n--- key/summary ---\n{middle}\n--- tail ---\n{tail}"
    return out[: limit + len(marker) + 80]


def load_prompt(cfg: dict[str, Any], name: str) -> str:
    path = path_cfg(cfg, "prompts_dir") / name
    return path.read_text(encoding="utf-8")


def active_wave(cfg: dict[str, Any]) -> int | None:
    """Return the currently active wave (1..3), or None when wave gating is off."""
    start = (cfg.get("competition") or {}).get("start_time") or ""
    if not start:
        return None
    start_ts = parse_iso(start)
    if start_ts is None:
        return None
    elapsed_min = max(0.0, (now_ts() - start_ts) / 60.0)
    starts = (cfg.get("competition") or {}).get("wave_start_minutes") or [0, 45, 180]
    wave = 1
    for idx, threshold in enumerate(starts, start=1):
        if elapsed_min >= float(threshold):
            wave = idx
    return wave


def verify_flag_format(cfg: dict[str, Any], flag: str, status: dict[str, Any]) -> tuple[bool, str]:
    flag = (flag or "").strip()
    if not flag:
        return False, "empty flag"
    meta = status.get("metadata") or {}
    pattern = meta.get("flag_regex") or (cfg.get("flag") or {}).get("regex")
    if not pattern:
        return False, "no flag regex configured"
    try:
        compiled = re.compile(pattern)
    except re.error as exc:
        return False, f"invalid flag regex: {exc}"
    if not compiled.fullmatch(flag):
        return False, "flag does not match configured format"
    prefix = meta.get("flag_prefix")
    if prefix is None:
        prefix = (cfg.get("flag") or {}).get("prefix") or ""
    if prefix and not flag.startswith(prefix):
        return False, f"flag does not start with required prefix {prefix!r}"
    return True, "ok"
