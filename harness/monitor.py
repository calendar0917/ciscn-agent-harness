#!/usr/bin/env python3
"""Read-only situation monitor / alert digest for the CTF harness.

`monitor.py watch` consumes append-only JSONL cursors (events, flags,
submissions, control actions) persisted in state/orchestrator/cursor.json and
produces either structured JSON (`--json`) or a concise Chinese summary.

The only file this script writes is the cursor file (atomic replace). It never
touches status.json or invokes models/workers.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from common import (
    PolicyError,
    active_wave,
    atomic_write_json,
    challenge_dir,
    compute_flag_progress,
    control_dir,
    effective_max_attempts,
    file_lock,
    get_effective_policy,
    get_interaction,
    get_subquestions,
    inspect_activity,
    iter_challenge_status_paths,
    load_config,
    normalize_flags,
    now_iso,
    now_ts,
    orchestrator_dir,
    parse_iso,
    path_cfg,
    policy_path,
    read_disk_free_mb,
    read_jsonl,
    read_meminfo_available_mb,
    read_status_path,
    resolve_path,
    target_present,
    verify_flag_format,
    worker_consult_dir,
)

EVENT_CATEGORIES: dict[str, str] = {
    "challenge_created": "challenge",
    "challenge_finalized": "challenge",
    "challenge_requeued": "challenge",
    "challenge_abandoned": "challenge",
    "challenge_updated_by_ops": "challenge",
    "challenge_paused_by_ops": "challenge",
    "challenge_resumed_by_ops": "challenge",
    "waiting_target": "challenge",
    "target_requested": "challenge",
    "target_granted": "challenge",
    "target_released": "challenge",
    "target_acquired": "challenge",
    "target_released_by_ops": "challenge",
    "target_acquire_denied": "challenge",
    "container_expired": "challenge",
    "target_lease_renewed": "challenge",
    "challenge_unblocked": "challenge",
    "worker_spawned": "worker",
    "worker_started": "worker",
    "worker_adopted": "worker",
    "worker_finished": "worker",
    "worker_killed": "worker",
    "worker_stalled": "worker",
    "worker_stopped_by_ops": "worker",
    "branch_stopped_by_ops": "worker",
    "flag_verified": "flag",
    "flag_rejected": "flag",
    "flag_submission_result": "flag",
    "consult_request_created": "consult",
    "consult_pending": "consult",
    "consult_auto_answered": "consult",
    "consult_response": "consult",
    "consult_extra_attempt_scheduled": "consult",
    "consult_error": "consult",
    "consult_broker_used": "consult",
    "consult_broker_fallback": "consult",
    "consult_broker_audit": "consult",
    "consult_interrupted": "consult",
    "worker_consult_requested": "consult",
    "worker_consult_answered": "consult",
    "worker_consult_failed": "consult",
    "worker_consult_rate_limited": "consult",
    "worker_consult_steered": "consult",
    "worker_consult_duplicate_skipped": "consult",
    "host_memory_low": "resource",
    "host_memory_recovered": "resource",
    "host_disk_low": "resource",
    "host_disk_recovered": "resource",
    "sandbox_failed": "sandbox",
    "sandbox_fallback": "sandbox",
    "sandbox_exit_diagnostics": "sandbox",
    "sandbox_orphans_cleaned": "sandbox",
    "policy_updated": "control",
    "policy_loaded": "control",
    "policy_reloaded": "control",
    "policy_invalid": "control",
    "policy_pause_active": "control",
    "policy_resumed": "control",
    "human_note": "control",
    "steer_queued": "control",
    "steer_delivered": "control",
    "worker_wrapup_requested": "worker",
    "worker_wrapup_started": "worker",
    "worker_wrapup_timeout": "worker",
    "rpc_failed": "sandbox",
    "parallel_requested": "control",
    "coordinator_shutdown": "control",
    "run_wall_clock_started": "control",
    "run_wall_clock_reset": "control",
}

# High-frequency/lifecycle noise that is counted but not expanded in digests.
NOISE_EVENTS = {"worker_started", "coordinator_poll", "heartbeat", "patrol"}

_ALERT_GROUPS = (
    "needs_review",
    "blocked",
    "stuck",
    "waiting_target",
    "slow_workers",
    "resource",
    "sandbox_infra",
    "retry_exhausted",
    "consult_pending",
    "partial",
    "todo",
    "new_challenges",
)


# ---------------------------------------------------------------------------
# Paths / config helpers
# ---------------------------------------------------------------------------


def _orch_cfg(cfg: dict[str, Any]) -> dict[str, Any]:
    return cfg.get("orchestrator") if isinstance(cfg.get("orchestrator"), dict) else {}


def cursor_path(cfg: dict[str, Any]) -> Path:
    raw = _orch_cfg(cfg).get("cursor_path")
    if raw:
        return resolve_path(cfg, str(raw))
    return orchestrator_dir(cfg) / "cursor.json"


def audit_log_path(cfg: dict[str, Any]) -> Path:
    raw = _orch_cfg(cfg).get("audit_log")
    if raw:
        return resolve_path(cfg, str(raw))
    return control_dir(cfg) / "actions.jsonl"


def submissions_path(cfg: dict[str, Any]) -> Path:
    return path_cfg(cfg, "state_dir") / "submissions.jsonl"


def _thresholds(cfg: dict[str, Any]) -> dict[str, float]:
    orch = _orch_cfg(cfg)
    worker = cfg.get("worker") or {}

    def _f(key: str, default: float, source: dict[str, Any] | None = None) -> float:
        raw = (source or orch).get(key)
        if raw is None:
            return default
        try:
            val = float(raw)
        except (TypeError, ValueError):
            return default
        return val
    long_sec = _f("long_running_sec", 1800.0)
    quiet_sec = _f("quiet_sec", 600.0)
    inflight_raw = orch.get("inflight_tool_max_sec")
    if inflight_raw is None:
        inflight_raw = worker.get("inflight_tool_max_sec", 600)
    try:
        inflight_sec = float(inflight_raw if inflight_raw is not None else 600)
    except (TypeError, ValueError):
        inflight_sec = 600.0
    poll = _f("watch_poll_sec", 0.5)
    timeout_default = _f("watch_timeout_sec", 60.0)
    return {
        "long_running_sec": max(0.0, long_sec),
        "quiet_sec": max(0.0, quiet_sec),
        "inflight_tool_max_sec": max(0.0, inflight_sec),
        "watch_poll_sec": max(0.05, poll),
        "watch_timeout_sec": max(0.0, timeout_default),
    }


def _effective_policy_safe(cfg: dict[str, Any]) -> dict[str, Any]:
    try:
        info = get_effective_policy(cfg, strict=True)
        return {
            "effective": info["effective"],
            "overrides": info["overrides"],
            "defaults": info["defaults"],
            "path": info["path"],
            "exists": info["exists"],
            "error": None,
        }
    except PolicyError as exc:
        defaults = {
            "max_workers": (cfg.get("scheduling") or {}).get("max_workers", 6),
            "max_parallel_attempts": 1,
            "default_thinking": (cfg.get("pi") or {}).get("thinking", "high"),
            "pause_all": False,
            "min_free_mem_mb": (cfg.get("scheduling") or {}).get("min_free_mem_mb", 2048),
        }
        return {
            "effective": defaults,
            "overrides": {},
            "defaults": defaults,
            "path": str(policy_path(cfg)),
            "exists": policy_path(cfg).exists(),
            "error": str(exc),
        }


# ---------------------------------------------------------------------------
# JSONL cursor helpers
# ---------------------------------------------------------------------------


def _file_identity(st: os.stat_result) -> dict[str, Any]:
    return {"inode": f"{st.st_dev}:{st.st_ino}", "size": st.st_size, "mtime_ns": st.st_mtime_ns}


def _read_new_jsonl(path: Path, entry: dict[str, Any] | None) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Read complete JSONL lines appended after entry['offset']."""
    entry = entry if isinstance(entry, dict) else {}
    try:
        st = path.stat()
    except FileNotFoundError:
        return [], {"offset": 0, "inode": None}
    except Exception:
        return [], dict(entry)
    inode = f"{st.st_dev}:{st.st_ino}"
    offset = int(entry.get("offset") or 0)
    if entry.get("inode") not in (None, inode) or offset > st.st_size or offset < 0:
        offset = 0
    if st.st_size == offset:
        return [], {"offset": offset, "inode": inode}
    try:
        with path.open("rb") as f:
            f.seek(offset)
            data = f.read()
    except Exception:
        return [], {"offset": offset, "inode": inode}
    last_nl = data.rfind(b"\n")
    if last_nl < 0:
        return [], {"offset": offset, "inode": inode}
    complete = data[: last_nl + 1]
    records: list[dict[str, Any]] = []
    for raw in complete.splitlines():
        line = raw.strip()
        if not line:
            continue
        try:
            obj = json.loads(line.decode("utf-8", "replace"))
        except Exception:
            continue
        if isinstance(obj, dict):
            records.append(obj)
    return records, {"offset": offset + len(complete), "inode": inode}


def _source_files(cfg: dict[str, Any]) -> dict[str, Path]:
    return {
        "events": path_cfg(cfg, "events_log"),
        "flags": path_cfg(cfg, "flags_ledger"),
        "submissions": submissions_path(cfg),
        "actions": audit_log_path(cfg),
    }


def _collect_new_records(cfg: dict[str, Any], cursor: dict[str, Any]) -> tuple[dict[str, list[dict[str, Any]]], dict[str, dict[str, Any]]]:
    old_files = cursor.get("files") if isinstance(cursor.get("files"), dict) else {}
    records: dict[str, list[dict[str, Any]]] = {}
    new_files: dict[str, dict[str, Any]] = {}
    for key, path in _source_files(cfg).items():
        recs, entry = _read_new_jsonl(path, old_files.get(key))
        records[key] = recs
        new_files[key] = entry
    return records, new_files


def _tail_jsonl(path: Path, max_lines: int = 5) -> list[dict[str, Any]]:
    try:
        size = path.stat().st_size
    except Exception:
        return []
    if size <= 0:
        return []
    read_len = min(size, 256 * 1024)
    try:
        with path.open("rb") as f:
            f.seek(size - read_len)
            data = f.read()
    except Exception:
        return []
    if read_len < size:
        nl = data.find(b"\n")
        if nl >= 0:
            data = data[nl + 1 :]
    lines = [ln for ln in data.splitlines() if ln.strip()]
    out: list[dict[str, Any]] = []
    for raw in lines[-max_lines:]:
        try:
            obj = json.loads(raw.decode("utf-8", "replace"))
        except Exception:
            continue
        if isinstance(obj, dict):
            out.append(obj)
    return out


def _last_note_excerpt(path: Path, limit: int = 260) -> str:
    try:
        with path.open("rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            start = max(0, size - 4096)
            f.seek(start)
            text = f.read().decode("utf-8", "replace")
    except Exception:
        return ""
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if not lines:
        return ""
    line = lines[-1]
    if len(line) > limit:
        line = line[:limit]
    return line


def _state_sig(cfg: dict[str, Any]) -> str:
    """Cheap mtime/size fingerprint of state/activity/notes/policy files."""
    items: list[tuple[str, int, int]] = []
    paths: list[Path] = list(_source_files(cfg).values())
    paths.append(path_cfg(cfg, "state_dir") / "harness.db")
    paths.append(policy_path(cfg))
    paths.append(path_cfg(cfg, "consultant_dir") / "pending.jsonl")
    for p in paths:
        try:
            st = p.stat()
            items.append((str(p), st.st_mtime_ns, st.st_size))
        except Exception:
            continue
    for status_path in iter_challenge_status_paths(cfg):
        cdir = status_path.parent
        for name in ("status.json", "activity.jsonl", "notes.md", "target_request.json"):
            p = cdir / name
            try:
                st = p.stat()
                items.append((str(p), st.st_mtime_ns, st.st_size))
            except Exception:
                continue
    items.sort()
    return hashlib.sha1(json.dumps(items, separators=(",", ":")).encode("utf-8")).hexdigest()


def _files_changed(cfg: dict[str, Any], cursor: dict[str, Any]) -> bool:
    old_files = cursor.get("files") if isinstance(cursor.get("files"), dict) else {}
    for key, path in _source_files(cfg).items():
        entry = old_files.get(key) if isinstance(old_files.get(key), dict) else {}
        try:
            st = path.stat()
        except FileNotFoundError:
            continue
        inode = f"{st.st_dev}:{st.st_ino}"
        if entry.get("inode") not in (None, inode):
            return True
        if int(entry.get("offset") or 0) != st.st_size:
            return True
    return False


# ---------------------------------------------------------------------------
# Read-only board / resource helpers
# ---------------------------------------------------------------------------


def _read_leases(cfg: dict[str, Any]) -> list[dict[str, Any]]:
    db_path = path_cfg(cfg, "state_dir") / "harness.db"
    if not db_path.is_file():
        return []
    leases: list[dict[str, Any]] = []
    now = now_ts()
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=1.0)
        try:
            rows = conn.execute(
                "SELECT challenge_id, acquired_at_iso, expires_at, ttl_sec, hypothesis FROM containers ORDER BY acquired_at"
            ).fetchall()
        finally:
            conn.close()
    except Exception:
        return []
    for r in rows:
        try:
            expires = float(r[2])
        except Exception:
            continue
        if expires <= now:
            continue
        leases.append(
            {
                "challenge_id": r[0],
                "acquired_at": r[1],
                "expires_at_epoch": expires,
                "remaining_sec": max(0, int(expires - now)),
                "ttl_sec": r[3],
                "hypothesis": r[4],
            }
        )
    return leases


def _sandbox_containers(cfg: dict[str, Any]) -> dict[str, Any]:
    exe = shutil.which("docker")
    if not exe:
        return {"count": 0, "containers": [], "error": "docker executable not found"}
    try:
        proc = subprocess.run(
            [
                exe,
                "ps",
                "-a",
                "--filter",
                "label=ciscn.sandbox=1",
                "--format",
                "{{.Names}}\t{{.State}}\t{{.Status}}",
            ],
            capture_output=True,
            text=True,
            timeout=3.0,
        )
    except Exception as exc:
        return {"count": 0, "containers": [], "error": str(exc)}
    if proc.returncode != 0:
        return {
            "count": 0,
            "containers": [],
            "error": (proc.stderr or proc.stdout or "docker ps failed").strip()[:200],
        }
    containers = []
    for line in (proc.stdout or "").splitlines():
        parts = line.split("\t")
        if parts and parts[0].strip():
            containers.append(
                {
                    "name": parts[0].strip(),
                    "state": parts[1].strip() if len(parts) > 1 else "",
                    "status": parts[2].strip() if len(parts) > 2 else "",
                }
            )
    return {"count": len(containers), "containers": containers, "error": None}


def _local_targets(cfg: dict[str, Any]) -> dict[str, Any]:
    try:
        import doctor  # local module; read-only helper

        return doctor.local_targets_status(cfg, timeout=3.0)
    except Exception as exc:
        return {
            "ok": False,
            "available": False,
            "error": str(exc),
            "targets": [],
            "running": 0,
            "unhealthy": 0,
            "expected": 0,
        }


def _competition_elapsed(cfg: dict[str, Any], now: float) -> float | None:
    comp = cfg.get("competition") or {}
    start = parse_iso(comp.get("start_time"))
    if start is None:
        return None
    return max(0.0, now - start)


# ---------------------------------------------------------------------------
# Per-challenge info and alerts
# ---------------------------------------------------------------------------


def _safe_int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool):
        return int(value)
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return default


def _safe_float(value: Any, default: float = 0.0) -> float:
    if isinstance(value, bool):
        return float(value)
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _build_challenge_info(
    cfg: dict[str, Any], path: Path, st: dict[str, Any], now: float
) -> dict[str, Any]:
    cid = st.get("id") or f"{path.parent.parent.name}/{path.parent.name}"
    cdir = path.parent
    status = st.get("status")
    flags = normalize_flags(st)
    progress = compute_flag_progress(st)
    subs = get_subquestions(st)
    interaction = get_interaction(st)
    started_ts = parse_iso(st.get("started_at"))
    if status == "running" and started_ts is not None:
        elapsed = max(0.0, now - started_ts)
    else:
        elapsed = _safe_float(st.get("total_elapsed_sec") or st.get("elapsed_sec") or 0.0)
    recent_activity = _tail_jsonl(cdir / "activity.jsonl", max_lines=5)
    latest_activity = recent_activity[-1] if recent_activity else None
    notes_excerpt = _last_note_excerpt(cdir / "notes.md")
    last_activity_ts = parse_iso(st.get("last_activity_at"))
    if last_activity_ts is None and latest_activity:
        last_activity_ts = parse_iso(latest_activity.get("ts"))
    if last_activity_ts is None:
        last_activity_ts = parse_iso(st.get("notes_updated_at"))
    if last_activity_ts is None and started_ts is not None:
        last_activity_ts = started_ts
    last_activity_age = max(0.0, now - last_activity_ts) if last_activity_ts else None
    notes_ts = parse_iso(st.get("notes_updated_at"))
    if notes_ts is None:
        try:
            notes_ts = (cdir / "notes.md").stat().st_mtime
        except Exception:
            notes_ts = None
    notes_age = max(0.0, now - notes_ts) if notes_ts else None
    last_activity_summary = ""
    if latest_activity:
        last_activity_summary = str(
            latest_activity.get("summary") or latest_activity.get("kind") or ""
        )[:200]
    last_error = st.get("last_error")
    last_token_epoch = parse_iso(st.get("last_token_at"))
    info: dict[str, Any] = {
        "id": cid,
        "title": st.get("title"),
        "category": st.get("category"),
        "status": status,
        "phase": st.get("phase"),
        "phase_since": st.get("phase_since"),
        "heartbeat_at": st.get("heartbeat_at"),
        "last_event_at": st.get("last_event_at"),
        "last_token_at": st.get("last_token_at"),
        "last_tool": st.get("last_tool"),
        "context_tokens": _safe_int(st.get("context_tokens"), 0) if st.get("context_tokens") is not None else None,
        "cumulative_tokens": _safe_int(st.get("cumulative_tokens"), 0) if st.get("cumulative_tokens") is not None else None,
        "wrapup_reason": st.get("wrapup_reason"),
        "worker_mode": st.get("worker_mode"),
        "pi_session_id": st.get("pi_session_id"),
        "wave": st.get("wave"),
        "difficulty": st.get("difficulty"),
        "interaction": interaction,
        "attempts": _safe_int(st.get("attempts"), 0),
        "max_attempts": effective_max_attempts(cfg, st),
        "elapsed_sec": round(elapsed, 1),
        "tokens_total": _safe_int(st.get("tokens_total"), 0),
        "paused": bool(st.get("paused")),
        "flags_progress": progress.get("progress"),
        "flag_progress": progress,
        "flags_verified": progress.get("verified"),
        "flags_total": progress.get("total"),
        "flags_candidates": [
            {
                "id": f.get("id"),
                "flag": f.get("flag"),
                "verified": bool(f.get("verified")),
                "needs_review": bool(f.get("needs_review")),
                "confidence": f.get("flag_confidence") or f.get("confidence"),
                "reason": f.get("reason"),
            }
            for f in flags
            if f.get("flag")
        ],
        "last_activity_at": now_iso_from_ts(last_activity_ts),
        "last_activity_age_sec": round(last_activity_age, 1) if last_activity_age is not None else None,
        "last_activity_summary": last_activity_summary,
        "notes_updated_at": st.get("notes_updated_at"),
        "notes_age_sec": round(notes_age, 1) if notes_age is not None else None,
        "notes_excerpt": notes_excerpt,
        "last_error": str(last_error)[:240] if last_error else None,
        "last_failure_type": st.get("last_failure_type"),
        "blocked_reason": st.get("blocked_reason"),
        "blocked_at": st.get("blocked_at"),
        "worker_consult_status": (
            (st.get("worker_consult") or {}).get("status")
            if isinstance(st.get("worker_consult"), dict)
            else None
        ),
        "worker_consult": st.get("worker_consult") if isinstance(st.get("worker_consult"), dict) else None,
        "infra_failures": _safe_int(st.get("infra_failures"), 0),
        "auto_retry_scheduled": bool(st.get("auto_retry_scheduled")),
        "auto_retry_exhausted": bool(st.get("auto_retry_exhausted")),
        "last_retry_blocked_reason": st.get("last_retry_blocked_reason"),
        "next_retry_at": st.get("next_retry_at") if st.get("auto_retry_scheduled") else None,
        "target": st.get("target") if target_present(st) else None,
        "target_request_hypothesis": (
            (st.get("target_request") or {}).get("hypothesis")
            if isinstance(st.get("target_request"), dict)
            else None
        ),
        "consult_request_status": (
            st.get("consult_request") or {}
        ).get("status")
        if isinstance(st.get("consult_request"), dict)
        else None,
        "consult_rounds": _safe_int(st.get("consult_rounds"), 0),
        "branches": [
            {
                "branch_id": b.get("branch_id"),
                "consultant": b.get("consultant"),
                "model": b.get("model"),
                "strategy": b.get("strategy"),
                "strategy_brief": b.get("strategy_brief"),
                "status": b.get("status"),
                "phase": b.get("phase"),
                "attempts": _safe_int(b.get("attempts"), 0),
                "max_attempts": _safe_int(b.get("max_attempts"), 1) or 1,
                "elapsed_sec": _safe_float(b.get("elapsed_sec"), 0.0),
                "tokens_total": _safe_int(b.get("tokens_total"), 0),
                "flags": b.get("flags") if isinstance(b.get("flags"), list) else [],
                "last_error": str(b.get("last_error") or "")[:200] if b.get("last_error") else None,
                "failure_type": b.get("failure_type"),
                "consult_round": b.get("consult_round"),
                "dir": b.get("dir"),
                "result_file": b.get("result_file"),
            }
            for b in (st.get("branches") or [])
            if isinstance(b, dict)
        ],
        # Private fields used by alert builders (not emitted directly).
        "_status_obj": st,
        "_flags": flags,
        "_subs": subs,
        "_recent_activity": recent_activity[-3:],
        "_latest_activity": latest_activity,
        "_notes_excerpt": notes_excerpt,
        "_notes_age_sec": notes_age,
        "_elapsed_sec": elapsed,
        "_last_activity_age_sec": last_activity_age,
        "_last_token_at_epoch": last_token_epoch,
        "_started_ts": started_ts,
        "_cdir": cdir,
    }
    return info


def now_iso_from_ts(ts: float | None) -> str | None:
    if ts is None:
        return None
    from datetime import datetime, timezone

    return datetime.fromtimestamp(ts, timezone.utc).astimezone().isoformat(timespec="seconds")


def _build_alerts(
    cfg: dict[str, Any],
    infos: list[dict[str, Any]],
    *,
    mem_available_mb: float | None,
    min_free_mem_mb: float,
    policy_info: dict[str, Any],
    new_records: dict[str, list[dict[str, Any]]],
    now: float,
    disk_free_mb: float | None = None,
    min_free_disk_mb: float = 0.0,
    disk_path: str | None = None,
) -> dict[str, list[dict[str, Any]]]:
    th = _thresholds(cfg)
    alerts: dict[str, list[dict[str, Any]]] = {k: [] for k in _ALERT_GROUPS}
    consult_cfg = cfg.get("consult") or {}
    try:
        import consult as _consult_mod

        consult_model_configured = _consult_mod.consult_model_configured(cfg)
    except Exception:
        consult_model_configured = bool(str(consult_cfg.get("model") or "").strip())

    # Host memory / resource status.
    if mem_available_mb is not None and min_free_mem_mb > 0 and mem_available_mb < min_free_mem_mb:
        alerts["resource"].append(
            {
                "type": "host_memory_low",
                "available_mb": round(mem_available_mb, 1),
                "threshold_mb": min_free_mem_mb,
                "suggestion": "coordinator pauses new spawns while memory is low; do not add concurrency; wait or reduce running containers/max_workers",
            }
        )
    if disk_free_mb is not None and min_free_disk_mb > 0 and disk_free_mb < min_free_disk_mb:
        alerts["resource"].append(
            {
                "type": "host_disk_low",
                "free_mb": round(disk_free_mb, 1),
                "threshold_mb": min_free_disk_mb,
                "path": disk_path,
                "suggestion": "coordinator pauses new spawns while disk is low; run `ctl prune --dry-run` then `ctl prune` (terminal logs/old attempt results) or `ctl prune --sessions`; free disk before adding workers",
            }
        )
    if policy_info.get("error"):
        alerts["resource"].append(
            {
                "type": "policy_invalid",
                "error": policy_info["error"],
                "path": policy_info.get("path"),
                "suggestion": "fix state/policy.json via ctl policy set/get; coordinator ignores invalid policy",
            }
        )

    for info in infos:
        st = info["_status_obj"]
        cid = info["id"]
        status = info["status"]
        if status == "abandoned":
            continue
        flags = info["_flags"]
        subs = info["_subs"]
        progress = {
            "progress": info.get("flags_progress"),
            "verified": info.get("flags_verified"),
            "total": info.get("flags_total"),
        }

        # needs_review
        review_added = False
        for f in flags:
            if not f.get("flag"):
                continue
            if f.get("needs_review") and not f.get("platform_verified"):
                review_added = True
                alerts["needs_review"].append(
                    {
                        "type": "needs_review",
                        "challenge_id": cid,
                        "sub_id": f.get("id"),
                        "flag": f.get("flag"),
                        "confidence": f.get("flag_confidence") or f.get("confidence"),
                        "evidence": str(f.get("evidence") or "")[:240],
                        "reason": f.get("review_reason") or f.get("reason"),
                        "suggestion": (
                            f"human/reviewer must confirm platform submission: "
                            f"ctl flag-result --challenge {cid} --sub {f.get('id')} "
                            f"--flag <flag> --ok|--fail (never fabricate flags)"
                        ),
                    }
                )
        if status == "needs_review" and not review_added:
            alerts["needs_review"].append(
                {
                    "type": "needs_review",
                    "challenge_id": cid,
                    "reason": info.get("last_error"),
                    "suggestion": (
                        f"inspect flags/notes for {cid}; confirm with ctl flag-result --ok|--fail or requeue/abandon"
                    ),
                }
            )

        # Blocked by missing required runtime data/service/oracle/attachments.
        if status == "blocked":
            alerts["blocked"].append(
                {
                    "type": "blocked",
                    "challenge_id": cid,
                    "status": "blocked",
                    "blocked_reason": info.get("blocked_reason") or st.get("blocked_reason"),
                    "attempts": info["attempts"],
                    "max_attempts": info["max_attempts"],
                    "last_failure_type": info.get("last_failure_type"),
                    "last_error": info.get("last_error"),
                    "last_summary": info.get("last_summary"),
                    "needs_human": True,
                    "auto_retry_scheduled": False,
                    "suggestion": (
                        f"blocked by missing runtime data/service/oracle/attachment (no auto-retry/consult): "
                        f"inspect notes/evidence, supply missing data or target, then ctl unblock {cid} "
                        f"or ctl requeue {cid}; otherwise ctl abandon {cid}"
                    ),
                }
            )

        # stuck needing human / retry exhausted
        if status == "stuck":
            scheduled = bool(st.get("auto_retry_scheduled"))
            exhausted = bool(st.get("auto_retry_exhausted")) or bool(st.get("last_retry_blocked_reason"))
            if not scheduled or exhausted:
                alerts["stuck"].append(
                    {
                        "type": "stuck",
                        "challenge_id": cid,
                        "status": status,
                        "attempts": info["attempts"],
                        "max_attempts": info["max_attempts"],
                        "last_failure_type": info.get("last_failure_type"),
                        "last_error": info.get("last_error"),
                        "auto_retry_scheduled": scheduled,
                        "auto_retry_exhausted": exhausted,
                        "needs_human": True,
                        "suggestion": (
                            f"inspect notes/activity then decide: ctl retry {cid} (optionally --thinking/--model), "
                            f"ctl note/steer for guidance, or ctl abandon {cid}"
                        ),
                    }
                )

        # waiting_target (platform remote target needed)
        if status == "waiting_target":
            alerts["waiting_target"].append(
                {
                    "type": "waiting_target",
                    "challenge_id": cid,
                    "interaction": info["interaction"],
                    "hypothesis": info.get("target_request_hypothesis") or st.get("last_summary"),
                    "last_error": info.get("last_error"),
                    "suggestion": (
                        "platform remote target needed: ask human/chat for host:port, then "
                        f"ctl target-grant --challenge {cid} --host <host> --port <port>; never invent an address"
                    ),
                }
            )

        # Partial incomplete subquestions.
        if status == "partial":
            verified_ids = {str(f.get("id")) for f in flags if f.get("verified")}
            missing = [
                {"id": sq.get("id"), "name": sq.get("name")}
                for sq in subs
                if str(sq.get("id")) not in verified_ids
            ]
            alerts["partial"].append(
                {
                    "type": "partial",
                    "challenge_id": cid,
                    "progress": progress.get("progress"),
                    "missing_subquestions": missing,
                    "auto_retry_scheduled": info["auto_retry_scheduled"],
                    "next_retry_at": info.get("next_retry_at"),
                    "suggestion": (
                        f"retry focuses missing subquestions; verify platform results via ctl flag-result; "
                        f"note/steer specific missing sub ids if needed"
                    ),
                }
            )

        # Running worker long-running / quiet / in-flight tool stall.
        if status == "running":
            reasons: list[str] = []
            elapsed = info["_elapsed_sec"]
            if th["long_running_sec"] > 0 and elapsed > th["long_running_sec"]:
                reasons.append(f"elapsed>{th['long_running_sec']:.0f}s")
            la_age = info["_last_activity_age_sec"]
            notes_age = info["_notes_age_sec"]
            token_epoch = info.get("_last_token_at_epoch")
            streaming_fresh = bool(
                info.get("phase") == "streaming_model"
                and token_epoch is not None
                and th["quiet_sec"] > 0
                and (now - token_epoch) <= th["quiet_sec"]
            )
            if (
                th["quiet_sec"] > 0
                and not streaming_fresh
                and (la_age is None or la_age > th["quiet_sec"])
                and (notes_age is None or notes_age > th["quiet_sec"])
            ):
                reasons.append(f"quiet>{th['quiet_sec']:.0f}s")
            try:
                act_state = inspect_activity(info["_cdir"], since=info["_started_ts"])
            except Exception:
                act_state = {}
            if (
                th["inflight_tool_max_sec"] > 0
                and act_state.get("in_flight")
                and (act_state.get("oldest_inflight_age") or 0) > th["inflight_tool_max_sec"]
            ):
                reasons.append(f"in_flight_tool>{th['inflight_tool_max_sec']:.0f}s")
            if reasons:
                alerts["slow_workers"].append(
                    {
                        "type": "slow_worker",
                        "challenge_id": cid,
                        "reasons": reasons,
                        "attempt": info["attempts"],
                        "elapsed_sec": round(elapsed, 1),
                        "tokens_total": info["tokens_total"],
                        "phase": info.get("phase"),
                        "phase_since": info.get("phase_since"),
                        "heartbeat_at": info.get("heartbeat_at"),
                        "last_token_at": info.get("last_token_at"),
                        "last_tool": info.get("last_tool"),
                        "context_tokens": info.get("context_tokens"),
                        "cumulative_tokens": info.get("cumulative_tokens"),
                        "last_activity_at": info.get("last_activity_at"),
                        "last_activity_age_sec": info.get("last_activity_age_sec"),
                        "last_activity_summary": info.get("last_activity_summary"),
                        "recent_activity": info["_recent_activity"],
                        "notes_excerpt": info.get("notes_excerpt"),
                        "last_error": info.get("last_error"),
                        "suggestion": (
                            "check activity/notes: if making real progress let it run; if looping/hung "
                            f"use ctl note/steer or ctl stop {cid} then retry with a changed angle/thinking"
                        ),
                    }
                )

        # Sandbox/infra failures.
        if (
            info.get("last_failure_type") == "sandbox_infra"
            or (info.get("infra_failures") or 0) > 0
        ) and status not in ("solved", "abandoned"):
            max_infra = int((cfg.get("scheduling") or {}).get("max_infra_retries", 2) or 2)
            alerts["sandbox_infra"].append(
                {
                    "type": "sandbox_infra",
                    "challenge_id": cid,
                    "status": status,
                    "infra_failures": info.get("infra_failures"),
                    "max_infra_retries": max_infra,
                    "last_failure_type": info.get("last_failure_type"),
                    "last_error": info.get("last_error"),
                    "suggestion": (
                        "run ctl doctor / inspect state/logs sandbox_exit_diagnostics; fix docker/daemon/image or "
                        f"lower memory pressure, then ctl retry {cid} if still stuck"
                    ),
                }
            )

        # Retry exhausted.
        attempts = info["attempts"]
        max_att = info["max_attempts"]
        blocked = info.get("last_retry_blocked_reason")
        exhausted = bool(info.get("auto_retry_exhausted")) or blocked in (
            "max_attempts",
            "max_infra_retries",
            "global_budget",
        )
        if not exhausted and status in ("stuck", "partial") and not info["auto_retry_scheduled"] and attempts >= max_att and max_att > 0:
            exhausted = True
        if exhausted and status in ("stuck", "partial"):
            alerts["retry_exhausted"].append(
                {
                    "type": "retry_exhausted",
                    "challenge_id": cid,
                    "status": status,
                    "attempts": attempts,
                    "max_attempts": max_att,
                    "last_retry_blocked_reason": blocked,
                    "last_failure_type": info.get("last_failure_type"),
                    "suggestion": (
                        f"change strategy: ctl retry {cid} --thinking max --model <alt> --max-attempts <N>; "
                        "or sanitized consult (ctl consult request/ask); or ctl abandon if not worth it"
                    ),
                }
            )

        # Consult pending/failed/refused: terminal requests (answered/failed/
        # refused/timeout) are never shown as pending alerts.
        terminal_consult_states = {
            "answered",
            "failed",
            "refused",
            "timeout",
            "cancelled",
            "duplicate",
            "provider_filter",
        }
        cr = st.get("consult_request") if isinstance(st.get("consult_request"), dict) else None
        if cr:
            cr_status = str(cr.get("status") or "pending")
            pending_path_chk = path_cfg(cfg, "consultant_dir") / "pending.jsonl"
            pending_state = None
            req_key = str(cr.get("request_file") or "")
            if req_key:
                for prec in read_jsonl(pending_path_chk):
                    if str(prec.get("request_file") or "") == req_key:
                        pending_state = str(prec.get("status") or "pending")
            req_state = None
            if req_key and Path(req_key).is_file():
                try:
                    import json as _json

                    req_rec = _json.loads(Path(req_key).read_text(encoding="utf-8"))
                    if isinstance(req_rec, dict):
                        req_state = str(req_rec.get("status") or "") or None
                except Exception:
                    req_state = None
            states = [cr_status, pending_state, req_state]
            terminal_state = next((s for s in states if s in terminal_consult_states), None)
            effective_cr_status = terminal_state or pending_state or req_state or cr_status
            if effective_cr_status in ("pending", "processing", "error", "failed") and effective_cr_status not in terminal_consult_states:
                alerts["consult_pending"].append(
                    {
                        "type": "consult_pending",
                        "challenge_id": cid,
                        "request_file": cr.get("request_file"),
                        "prompt_file": cr.get("prompt_file"),
                        "status": effective_cr_status,
                        "model_configured": consult_model_configured,
                        "suggestion": (
                            "configure [consult].provider/model to auto-ask, or answer manually via sanitized "
                            f"consult flow; keep raw statement/attachments/flag/target out of strong-model prompts"
                        ),
                    }
                )
        elif (
            st.get("consult_auto_attempted")
            and not st.get("consult_advice")
            and status in ("stuck", "partial")
            and not st.get("consult_last_error")
        ):
            hist = [h for h in (st.get("consult_history") or []) if isinstance(h, dict)]
            last_status = str((hist[-1] if hist else {}).get("status") or "")
            if last_status not in terminal_consult_states:
                alerts["consult_pending"].append(
                    {
                        "type": "consult_pending",
                        "challenge_id": cid,
                        "status": "pending",
                        "model_configured": consult_model_configured,
                        "suggestion": (
                            "consult request is waiting (model unconfigured or error); check state/consult/pending.jsonl; "
                            "use sanitized ctl consult"
                        ),
                    }
                )

        # Todo / newly ingested.
        if status == "todo":
            alerts["todo"].append(
                {
                    "type": "todo",
                    "challenge_id": cid,
                    "title": info.get("title"),
                    "wave": info.get("wave"),
                    "interaction": info["interaction"],
                    "paused": info.get("paused"),
                    "suggestion": (
                        "ensure coordinator is running and policy pause_all=false; remote challenges need "
                        "platform target-grant before a worker can be spawned"
                    ),
                }
            )

    # consult pending.jsonl entries not reflected in statuses.
    pending_path = path_cfg(cfg, "consultant_dir") / "pending.jsonl"
    seen_consult = {it["challenge_id"] for it in alerts["consult_pending"] if it.get("challenge_id")}
    for rec in read_jsonl(pending_path):
        cid = rec.get("challenge_id")
        if not cid or cid in seen_consult:
            continue
        rec_status = str(rec.get("status") or "pending")
        if rec_status not in ("pending", "processing"):
            continue
        req_file_rec = str(rec.get("request_file") or "")
        if req_file_rec and Path(req_file_rec).is_file():
            try:
                import json as _json

                _rr = _json.loads(Path(req_file_rec).read_text(encoding="utf-8"))
                if isinstance(_rr, dict) and str(_rr.get("status") or "") in (
                    "answered",
                    "failed",
                    "refused",
                    "timeout",
                    "cancelled",
                    "duplicate",
                    "provider_filter",
                ):
                    continue
            except Exception:
                pass
        st = next((i["_status_obj"] for i in infos if i["id"] == cid), {})
        cr = st.get("consult_request") if isinstance(st.get("consult_request"), dict) else {}
        if cr.get("status") in (
            "answered",
            "failed",
            "refused",
            "timeout",
            "cancelled",
            "duplicate",
            "provider_filter",
        ) or cr.get("response_file"):
            continue
        alerts["consult_pending"].append(
            {
                "type": "consult_pending",
                "challenge_id": cid,
                "request_file": rec.get("request_file"),
                "prompt_file": rec.get("prompt_file"),
                "status": "pending",
                "model_configured": consult_model_configured,
                "suggestion": "sanitized consult request pending; configure consult model or review pending queue",
            }
        )
        seen_consult.add(cid)

    # Pending active-worker consult requests (coordinator auto-consumes).
    try:
        wc_dir = worker_consult_dir(cfg)
        wc_files = sorted(wc_dir.glob("*.json")) if wc_dir.is_dir() else []
    except Exception:
        wc_files = []
    seen_wc: set[str] = set()
    for wc_path in wc_files:
        try:
            rec = json.loads(wc_path.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(rec, dict):
            continue
        if str(rec.get("status") or "pending") not in ("pending", "processing"):
            continue
        cid = rec.get("challenge_id")
        if not cid:
            continue
        key = f"{cid}:{rec.get('branch_id') or ''}:{wc_path.stem}"
        if key in seen_wc:
            continue
        seen_wc.add(key)
        alerts["consult_pending"].append(
            {
                "type": "worker_consult_pending",
                "challenge_id": cid,
                "branch_id": rec.get("branch_id"),
                "request_file": str(wc_path),
                "status": rec.get("status") or "pending",
                "question_excerpt": str(rec.get("question") or "")[:200],
                "model_configured": consult_model_configured,
                "suggestion": (
                    "active worker consult request pending; coordinator auto-consumes through sanitized "
                    "consult flow and steers the answer back while the worker runs"
                ),
            }
        )

    # New challenge_created events.
    seen_created: set[str] = set()
    for rec in new_records.get("events") or []:
        if rec.get("event") != "challenge_created":
            continue
        cid = str(rec.get("challenge_id") or "")
        if not cid or cid in seen_created:
            continue
        seen_created.add(cid)
        alerts["new_challenges"].append(
            {
                "type": "new_challenge",
                "challenge_id": cid,
                "ts": rec.get("ts"),
                "source": rec.get("source"),
                "suggestion": (
                    "new challenge ingested; confirm interaction/attachments; remote needs platform target-grant; "
                    "let coordinator schedule static/local work"
                ),
            }
        )

    return alerts


# ---------------------------------------------------------------------------
# Digest construction
# ---------------------------------------------------------------------------


def _compact_event(rec: dict[str, Any]) -> dict[str, Any]:
    keep = (
        "ts",
        "event",
        "challenge_id",
        "reason",
        "status",
        "sub_id",
        "ok",
        "flag",
        "confidence",
        "available_mb",
        "threshold_mb",
        "attempts",
        "failure_type",
        "request_file",
        "error",
        "path",
        "result",
        "pid",
    )
    out: dict[str, Any] = {}
    for k in keep:
        if k in rec and rec[k] is not None:
            v = rec[k]
            if isinstance(v, str) and len(v) > 240:
                v = v[:240]
            out[k] = v
    if "event" not in out and rec.get("event"):
        out["event"] = rec.get("event")
    return out


def _build_board(
    cfg: dict[str, Any],
    infos: list[dict[str, Any]],
    *,
    policy_info: dict[str, Any],
    now: float,
) -> dict[str, Any]:
    counts: dict[str, int] = {}
    for info in infos:
        st = info.get("status") or "?"
        counts[st] = counts.get(st, 0) + 1
    ledger = read_jsonl(path_cfg(cfg, "flags_ledger"))
    verified_flags = sum(1 for r in ledger if r.get("valid"))
    submissions = read_jsonl(submissions_path(cfg))
    platform_confirmed = sum(1 for r in submissions if r.get("ok") is True)
    tokens_total = sum(int(i.get("tokens_total") or 0) for i in infos)
    worker_elapsed = sum(float(i.get("elapsed_sec") or 0) for i in infos)
    leases = _read_leases(cfg)
    sched = cfg.get("scheduling") or {}
    try:
        max_slots = int(sched.get("max_containers", 2))
    except (TypeError, ValueError):
        max_slots = 2
    mem_path = str(sched.get("meminfo_path") or "/proc/meminfo")
    mem_avail = read_meminfo_available_mb(mem_path)
    eff = policy_info.get("effective") or {}
    try:
        min_free = float(eff.get("min_free_mem_mb", sched.get("min_free_mem_mb", 2048)) or 0)
    except (TypeError, ValueError):
        min_free = 2048.0
    disk_path = Path(str(sched.get("disk_check_path") or path_cfg(cfg, "state_dir"))).expanduser()
    disk_free_mb = read_disk_free_mb(disk_path)
    try:
        min_free_disk_mb = float(sched.get("min_free_disk_mb", 2048) or 0)
    except (TypeError, ValueError):
        min_free_disk_mb = 2048.0
    sandbox = _sandbox_containers(cfg)
    local_targets = _local_targets(cfg)
    comp_elapsed = _competition_elapsed(cfg, now)
    if comp_elapsed is None:
        created = [parse_iso(i["_status_obj"].get("created_at")) for i in infos]
        created = [c for c in created if c is not None]
        if created:
            comp_elapsed = max(0.0, now - min(created))
    return {
        "ts": now_iso_from_ts(now),
        "counts": counts,
        "active_wave": active_wave(cfg),
        "running": sum(1 for i in infos if i.get("status") == "running"),
        "total_challenges": len(infos),
        "verified_flags": verified_flags,
        "platform_confirmed": platform_confirmed,
        "tokens_total": tokens_total,
        "worker_elapsed_sec": round(worker_elapsed, 1),
        "branches_total": sum(len(i.get("branches") or []) for i in infos),
        "branches_running": sum(
            1
            for i in infos
            for b in (i.get("branches") or [])
            if str(b.get("status") or "") == "running"
        ),
        "elapsed_sec": round(comp_elapsed, 1) if comp_elapsed is not None else None,
        "target_slots": {
            "active": len(leases),
            "limit": max_slots,
            "leases": leases,
        },
        "containers": leases,
        "container_limit": max_slots,
        "policy": policy_info,
        "resources": {
            "host_mem_available_mb": round(mem_avail, 1) if mem_avail is not None else None,
            "min_free_mem_mb": min_free,
            "host_mem_low": bool(
                mem_avail is not None and min_free > 0 and mem_avail < min_free
            ),
            "disk_path": str(disk_path),
            "disk_free_mb": round(disk_free_mb, 1) if disk_free_mb is not None else None,
            "min_free_disk_mb": min_free_disk_mb,
            "disk_low": bool(
                disk_free_mb is not None and min_free_disk_mb > 0 and disk_free_mb < min_free_disk_mb
            ),
            "sandbox_containers": sandbox,
            "local_targets": local_targets,
        },
    }


def _build_new_events(new_records: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    raw_events = new_records.get("events") or []
    categories: dict[str, list[dict[str, Any]]] = {}
    noise_count = 0
    meaningful = 0
    for rec in raw_events:
        ev = str(rec.get("event") or "?")
        if ev in NOISE_EVENTS:
            noise_count += 1
            continue
        meaningful += 1
        cat = EVENT_CATEGORIES.get(ev, "other")
        lst = categories.setdefault(cat, [])
        if len(lst) < 30:
            lst.append(_compact_event(rec))
    raw_flags = new_records.get("flags") or []
    valid = [r for r in raw_flags if r.get("valid")]
    invalid = [r for r in raw_flags if not r.get("valid")]
    flag_items = []
    for r in (valid + invalid)[-30:]:
        flag_items.append(
            {
                "ts": r.get("ts"),
                "challenge_id": r.get("challenge_id"),
                "sub_id": r.get("sub_id") or "main",
                "flag": r.get("flag"),
                "valid": bool(r.get("valid")),
                "reason": r.get("reason"),
                "confidence": r.get("confidence") or r.get("flag_confidence"),
            }
        )
    raw_subs = new_records.get("submissions") or []
    sub_items = []
    for r in raw_subs[-30:]:
        sub_items.append(
            {
                "ts": r.get("ts"),
                "challenge_id": r.get("challenge_id"),
                "sub_id": r.get("sub_id") or "main",
                "flag": r.get("flag"),
                "ok": bool(r.get("ok")),
                "result": r.get("result"),
                "reason": r.get("reason"),
            }
        )
    raw_actions = new_records.get("actions") or []
    action_items = []
    for r in raw_actions[-30:]:
        res = r.get("result") if isinstance(r.get("result"), dict) else {}
        action_items.append(
            {
                "ts": r.get("ts"),
                "command": r.get("command"),
                "ok": res.get("ok"),
                "action": res.get("action"),
                "challenge": res.get("challenge"),
                "args": r.get("args") if isinstance(r.get("args"), dict) else {},
            }
        )
    return {
        "count": len(raw_events),
        "meaningful_count": meaningful,
        "noise_filtered": noise_count,
        "categories": categories,
        "flags": {
            "count": len(raw_flags),
            "valid": len(valid),
            "invalid": len(invalid),
            "items": flag_items,
        },
        "submissions": {
            "count": len(raw_subs),
            "ok": sum(1 for r in raw_subs if r.get("ok")),
            "fail": sum(1 for r in raw_subs if not r.get("ok")),
            "items": sub_items,
        },
        "actions": {
            "count": len(raw_actions),
            "items": action_items,
        },
    }


def _empty_digest(cfg: dict[str, Any], cursor: dict[str, Any], *, timed_out: bool = True) -> dict[str, Any]:
    return {
        "ts": now_iso(),
        "empty": True,
        "timed_out": timed_out,
        "initial": False,
        "message": "无新事项（等待超时，未产生新事件/状态变化）" if timed_out else "无新事项",
        "new_events": {
            "count": 0,
            "meaningful_count": 0,
            "noise_filtered": 0,
            "categories": {},
            "flags": {"count": 0, "valid": 0, "invalid": 0, "items": []},
            "submissions": {"count": 0, "ok": 0, "fail": 0, "items": []},
            "actions": {"count": 0, "items": []},
        },
        "alerts": {k: [] for k in _ALERT_GROUPS},
        "alerts_flat": [],
        "alerts_count": 0,
        "challenges": [],
        "cursor": cursor.get("files") or {},
    }


def compute_digest(
    cfg: dict[str, Any],
    cursor: dict[str, Any],
    *,
    initial: bool = False,
) -> tuple[dict[str, Any], dict[str, Any]]:
    now = now_ts()
    new_records, new_files = _collect_new_records(cfg, cursor)
    policy_info = _effective_policy_safe(cfg)
    status_paths = iter_challenge_status_paths(cfg)
    infos: list[dict[str, Any]] = []
    for path in status_paths:
        st = read_status_path(path)
        if not st:
            continue
        infos.append(_build_challenge_info(cfg, path, st, now))
    infos.sort(key=lambda i: i["id"])
    board = _build_board(cfg, infos, policy_info=policy_info, now=now)
    mem_avail = board["resources"]["host_mem_available_mb"]
    try:
        min_free = float(board["resources"]["min_free_mem_mb"])
    except (TypeError, ValueError):
        min_free = 0.0
    disk_free_mb = board["resources"].get("disk_free_mb")
    try:
        min_free_disk = float(board["resources"].get("min_free_disk_mb") or 0)
    except (TypeError, ValueError):
        min_free_disk = 0.0
    alerts = _build_alerts(
        cfg,
        infos,
        mem_available_mb=mem_avail,
        min_free_mem_mb=min_free,
        policy_info=policy_info,
        new_records=new_records,
        now=now,
        disk_free_mb=disk_free_mb,
        min_free_disk_mb=min_free_disk,
        disk_path=board["resources"].get("disk_path"),
    )
    alerts_flat: list[dict[str, Any]] = []
    for group in _ALERT_GROUPS:
        for item in alerts.get(group, []):
            flat = dict(item)
            flat["group"] = group
            alerts_flat.append(flat)
    challenges_out = [{k: v for k, v in info.items() if not k.startswith("_")} for info in infos]
    digest = {
        "ts": now_iso(),
        "empty": False,
        "timed_out": False,
        "initial": bool(initial),
        "board": board,
        "new_events": _build_new_events(new_records),
        "alerts": alerts,
        "alerts_flat": alerts_flat,
        "alerts_count": len(alerts_flat),
        "challenges": challenges_out,
        "paused_challenges": [i["id"] for i in infos if i.get("paused")],
        "cursor": new_files,
    }
    new_cursor = {
        "version": 1,
        "initialized": True,
        "updated_at": now_iso(),
        "last_watch_at": now_iso(),
        "files": new_files,
        "state_sig": _state_sig(cfg),
    }
    return digest, new_cursor


def _load_cursor(path: Path) -> dict[str, Any]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            return raw
    except Exception:
        pass
    return {"version": 1, "initialized": False, "files": {}}


def _save_cursor(cfg: dict[str, Any], path: Path, data: dict[str, Any]) -> None:
    try:
        with file_lock(cfg, "monitor_cursor"):
            atomic_write_json(path, data)
    except Exception:
        # Cursor persistence failure should not crash a read-only digest.
        try:
            atomic_write_json(path, data)
        except Exception:
            pass


def _watch_cycle(
    cfg: dict[str, Any],
    cursor_file: Path,
    *,
    once: bool,
    timeout: float,
    th: dict[str, float],
) -> tuple[dict[str, Any], bool]:
    cursor = _load_cursor(cursor_file)
    initialized = bool(cursor.get("initialized"))
    if once or not initialized:
        digest, new_cursor = compute_digest(cfg, cursor, initial=not initialized)
        _save_cursor(cfg, cursor_file, new_cursor)
        return digest, True
    # Immediate change check.
    if _files_changed(cfg, cursor) or _state_sig(cfg) != cursor.get("state_sig"):
        digest, new_cursor = compute_digest(cfg, cursor, initial=False)
        _save_cursor(cfg, cursor_file, new_cursor)
        return digest, True
    if timeout <= 0:
        new_cursor = dict(cursor)
        new_cursor["last_watch_at"] = now_iso()
        _save_cursor(cfg, cursor_file, new_cursor)
        return _empty_digest(cfg, cursor, timed_out=True), False
    deadline = time.monotonic() + timeout
    poll = th["watch_poll_sec"]
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(poll, remaining))
        if _files_changed(cfg, cursor) or _state_sig(cfg) != cursor.get("state_sig"):
            digest, new_cursor = compute_digest(cfg, cursor, initial=False)
            _save_cursor(cfg, cursor_file, new_cursor)
            return digest, True
    new_cursor = dict(cursor)
    new_cursor["last_watch_at"] = now_iso()
    _save_cursor(cfg, cursor_file, new_cursor)
    return _empty_digest(cfg, cursor, timed_out=True), False


# ---------------------------------------------------------------------------
# Text rendering
# ---------------------------------------------------------------------------


def _fmt_dur(sec: Any) -> str:
    try:
        s = float(sec or 0)
    except (TypeError, ValueError):
        s = 0.0
    if s >= 3600:
        return f"{s / 3600:.1f}h"
    if s >= 60:
        return f"{s / 60:.1f}m"
    return f"{s:.0f}s"


def render_text(digest: dict[str, Any]) -> str:
    if digest.get("empty"):
        return f"[{digest.get('ts')}] 无新事项 / 空 digest（timeout={digest.get('timed_out')}）"
    lines: list[str] = []
    board = digest.get("board") or {}
    counts = board.get("counts") or {}
    lines.append(f"=== CTF 态势 {digest.get('ts')} ===")
    count_str = " ".join(f"{k}={v}" for k, v in sorted(counts.items())) or "(暂无题目)"
    lines.append(
        f"看板: {count_str} | wave={board.get('active_wave') if board.get('active_wave') is not None else 'all'} "
        f"运行={board.get('running')} 已验证flag={board.get('verified_flags')} "
        f"平台确认={board.get('platform_confirmed')} tokens={board.get('tokens_total')} "
        f"用时={_fmt_dur(board.get('elapsed_sec'))}"
    )
    slots = board.get("target_slots") or {}
    res = board.get("resources") or {}
    sandbox = res.get("sandbox_containers") or {}
    lt = res.get("local_targets") or {}
    lines.append(
        f"资源: MemAvailable={res.get('host_mem_available_mb')}MB (阈值 {res.get('min_free_mem_mb')}MB, "
        f"low={res.get('host_mem_low')}) | 磁盘free={res.get('disk_free_mb')}MB "
        f"(阈值 {res.get('min_free_disk_mb')}MB, low={res.get('disk_low')}) | "
        f"target槽位={slots.get('active')}/{slots.get('limit')} | "
        f"sandbox容器={sandbox.get('count')} | 本地benchmark靶机={lt.get('running', 0)}/{lt.get('expected', 0)}"
    )
    policy = board.get("policy") or {}
    if policy.get("overrides"):
        lines.append(f"策略: overrides={policy.get('overrides')} effective={policy.get('effective')}")
    new_ev = digest.get("new_events") or {}
    cats = new_ev.get("categories") or {}
    lines.append(
        f"新事件: 共 {new_ev.get('count', 0)} 条（有效 {new_ev.get('meaningful_count', 0)}，"
        f"噪音过滤 {new_ev.get('noise_filtered', 0)}） "
        f"分类={', '.join(f'{k}:{len(v)}' for k, v in cats.items()) or '无'}"
    )
    flags_ev = new_ev.get("flags") or {}
    if flags_ev.get("count"):
        lines.append(f"  flag校验: valid={flags_ev.get('valid')} invalid={flags_ev.get('invalid')}")
    subs_ev = new_ev.get("submissions") or {}
    if subs_ev.get("count"):
        lines.append(f"  平台回执: ok={subs_ev.get('ok')} fail={subs_ev.get('fail')}")
    acts = new_ev.get("actions") or {}
    if acts.get("count"):
        lines.append(f"  控制面动作: {acts.get('count')} 条")
    for cat, items in cats.items():
        for item in items[:8]:
            lines.append(
                f"  [{cat}] {item.get('event')} {item.get('challenge_id') or ''} "
                f"{item.get('reason') or item.get('status') or ''}".rstrip()
            )
    alerts = digest.get("alerts") or {}
    total_alerts = digest.get("alerts_count") or 0
    lines.append(f"--- 需要关注/决策 ({total_alerts}) ---")
    any_alert = False
    for group, items in alerts.items():
        if not items:
            continue
        any_alert = True
        lines.append(f"[{group}] ({len(items)})")
        for item in items:
            cid = item.get("challenge_id") or item.get("type")
            extra_bits = []
            for key in ("reasons", "last_failure_type", "blocked_reason", "attempts", "progress", "available_mb", "threshold_mb"):
                if item.get(key) not in (None, "", []):
                    extra_bits.append(f"{key}={item.get(key)}")
            lines.append(f"  - {cid}: {item.get('type')} {' '.join(extra_bits)}".rstrip())
            if item.get("suggestion"):
                lines.append(f"    建议: {item.get('suggestion')}")
    if not any_alert:
        lines.append("  (无)")
    lines.append("--- 每题状态 ---")
    for ch in digest.get("challenges") or []:
        p = ch.get("flags_progress") or "-"
        nxt = ch.get("next_retry_at") or "-"
        la = ch.get("last_activity_summary") or "-"
        err = ch.get("last_error") or "-"
        lines.append(
            f"  {ch.get('id')}: {ch.get('status')} att={ch.get('attempts')}/{ch.get('max_attempts')} "
            f"耗时={_fmt_dur(ch.get('elapsed_sec'))} flags={p} interaction={ch.get('interaction')} "
            f"activity={la[:60]} next_retry={nxt} err={err[:80]}"
        )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _extract_config(argv: list[str]) -> tuple[list[str], str | None]:
    cleaned: list[str] = []
    cfg_path: str | None = None
    i = 0
    while i < len(argv):
        tok = argv[i]
        if tok == "--config" and i + 1 < len(argv):
            cfg_path = argv[i + 1]
            i += 2
            continue
        if tok.startswith("--config="):
            cfg_path = tok.split("=", 1)[1]
            i += 1
            continue
        cleaned.append(tok)
        i += 1
    return cleaned, cfg_path


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="CTF harness read-only monitor / alert digest")
    ap.add_argument("--config", default=None, help="config.toml path")
    # Accept `monitor.py --json watch ...` as documented in SKILL.md/README.md
    # (in addition to the subcommand form `monitor.py watch --json ...`).
    ap.add_argument("--json", action="store_true", dest="top_json", help="emit structured JSON digest")
    sub = ap.add_subparsers(dest="cmd")
    p = sub.add_parser("watch", help="watch for state changes and emit a digest")
    p.add_argument("--json", action="store_true", help="emit structured JSON digest")
    p.add_argument("--once", action="store_true", help="emit immediately without waiting")
    p.add_argument("--timeout", type=float, default=None, help="seconds to wait for changes")
    p.add_argument("--follow", action="store_true", help="keep watching and emit digests continuously")
    p.add_argument("--config", default=None)
    return ap


def main(argv: list[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    cleaned, top_config = _extract_config(raw)
    ap = build_parser()
    args = ap.parse_args(cleaned)
    top_json = bool(getattr(args, "top_json", False))
    if not getattr(args, "cmd", None):
        args.cmd = "watch"
        args.json = top_json
        args.once = False
        args.timeout = None
        args.follow = False
    elif top_json:
        args.json = True
    cfg = load_config(top_config or getattr(args, "config", None))
    th = _thresholds(cfg)
    cpath = cursor_path(cfg)
    timeout = args.timeout if args.timeout is not None else th["watch_timeout_sec"]

    def emit(digest: dict[str, Any], follow_mode: bool) -> None:
        if args.json:
            if follow_mode:
                print(json.dumps(digest, ensure_ascii=False, default=str), flush=True)
            else:
                print(json.dumps(digest, ensure_ascii=False, indent=2, default=str))
        else:
            print(render_text(digest), flush=True)

    try:
        if args.follow:
            first = True
            while True:
                digest, _changed = _watch_cycle(
                    cfg,
                    cpath,
                    once=False if not first else False,
                    timeout=timeout if timeout and timeout > 0 else th["watch_timeout_sec"],
                    th=th,
                )
                emit(digest, True)
                first = False
        else:
            digest, _changed = _watch_cycle(
                cfg,
                cpath,
                once=bool(args.once),
                timeout=timeout,
                th=th,
            )
            emit(digest, False)
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
