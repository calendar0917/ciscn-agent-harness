#!/usr/bin/env python3
"""Control-plane CLI for the CTF harness orchestrator (JSON stdout).

This is the single safe action surface for an ordinary pi orchestrator session:
  - dynamic policy (state/policy.json) get/set
  - single-challenge ops via ops.py functions (retry/requeue, pause/resume,
    abandon, stop, note, steer, parallel placeholder, flag-result, target-grant,
    target-release)
  - global status/doctor, intake forwarding, sanitized consult request/ask
  - local benchmark target helper (start/stop/status; NOT the production model)
  - schema/help --json capability discovery

All mutations are appended to state/control/actions.jsonl (ts, command, args,
result). Status changes go through common.update_status / ops.py; ctl never
edits status.json directly.

Steer / parallel / consult notes:
  - steer: queued to state/control/steer/<slug>.jsonl; a running RPC worker
    consumes it and acknowledges delivery/applied in <slug>.ack.json + status
    (queued response itself still reports delivered=false until acked).
  - parallel: placeholder request; current scheduler does not run concurrent
    same-challenge attempts. Remote/local attempts SHARE one target instance.
  - consult: always goes through consult.py sanitizer/request/ask. Raw
    statement/attachments/flags/targets must never be sent to strong models.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from common import (
    HARNESS_DIR,
    POLICY_KEYS,
    PolicyError,
    append_activity,
    append_jsonl,
    atomic_write_json,
    challenge_dir,
    control_dir,
    dir_size_bytes,
    ensure_runtime_dirs,
    file_lock,
    get_effective_policy,
    get_interaction,
    iter_challenge_status_paths,
    load_config,
    load_policy_overrides,
    load_steer_queue,
    steer_ack_path,
    log_event,
    now_iso,
    path_cfg,
    policy_path,
    read_status,
    read_status_path,
    slug_of,
    update_status,
    validate_policy_overrides,
    worker_session_dir,
)
import doctor as doctor_mod
import monitor as monitor_mod
import ops

CONSULT_SCRIPT = HARNESS_DIR / "consult.py"
INTAKE_SCRIPT = HARNESS_DIR / "intake.py"
READONLY_COMMANDS = {"status", "doctor", "schema", "help"}


class CtlArgumentError(Exception):
    pass


class JsonArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # type: ignore[override]
        raise CtlArgumentError(message)


def _emit(obj: Any, code: int = 0) -> int:
    print(json.dumps(obj, ensure_ascii=False, indent=2, default=str))
    return code


def _error(action: str, message: str, code: int = 2, **extra: Any) -> tuple[dict[str, Any], int]:
    payload: dict[str, Any] = {"ok": False, "action": action, "error": message}
    payload.update(extra)
    return payload, code


def _config_arg(cfg: dict[str, Any], top_config: str | None) -> str | None:
    raw = top_config or cfg.get("_config_path")
    return str(Path(raw).resolve()) if raw else None


def _call_ops(fn: Any, ns: argparse.Namespace, cfg: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = fn(ns, cfg)
    raw = buf.getvalue().strip()
    try:
        payload = json.loads(raw) if raw else {}
    except Exception:
        payload = {"ok": code == 0, "raw_output": raw}
    if not isinstance(payload, dict):
        payload = {"ok": code == 0, "raw_output": raw}
    return int(code), payload


def _scrub_args(obj: Any, *, depth: int = 0) -> Any:
    if depth > 4:
        return str(obj)[:200]
    if isinstance(obj, str):
        return obj[:500]
    if isinstance(obj, (int, float, bool)) or obj is None:
        return obj
    if isinstance(obj, dict):
        return {str(k): _scrub_args(v, depth=depth + 1) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_scrub_args(v, depth=depth + 1) for v in obj]
    return str(obj)[:500]


def _audit(cfg: dict[str, Any], command: str, args: Any, result: Any) -> None:
    path = monitor_mod.audit_log_path(cfg)
    record = {
        "ts": now_iso(),
        "command": command,
        "args": _scrub_args(args),
        "result": _scrub_args(result),
    }
    try:
        append_jsonl(path, record)
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Policy commands
# ---------------------------------------------------------------------------


def cmd_policy_get(args: argparse.Namespace, cfg: dict[str, Any]) -> tuple[dict[str, Any], int]:
    try:
        info = get_effective_policy(cfg, strict=True)
    except PolicyError as exc:
        return _error("policy-get", str(exc), path=str(policy_path(cfg)))
    return (
        {
            "ok": True,
            "action": "policy-get",
            "path": info["path"],
            "exists": info["exists"],
            "overrides": info["overrides"],
            "defaults": info["defaults"],
            "effective": info["effective"],
            "allowed_keys": list(POLICY_KEYS),
            "contract": (
                "state/policy.json overrides config defaults; unknown keys / invalid values are errors. "
                "Coordinator reloads policy each scheduling round: max_workers, min_free_mem_mb, "
                "default_thinking, pause_all (blocks new spawns only; running workers continue). "
                "max_parallel_attempts is accepted for the next-phase parallel-attempt interface."
            ),
        },
        0,
    )


def _parse_assignment(key_raw: str, value_raw: str) -> tuple[str, Any]:
    key = key_raw.strip().replace("-", "_")
    if key not in POLICY_KEYS:
        raise PolicyError(f"unknown policy key: {key_raw!r}; allowed: {', '.join(POLICY_KEYS)}")
    val_s = value_raw.strip()
    if key == "pause_all":
        low = val_s.lower()
        if low in ("1", "true", "yes", "on"):
            return key, True
        if low in ("0", "false", "no", "off"):
            return key, False
        raise PolicyError(f"policy pause_all expects true/false, got {value_raw!r}")
    if key in ("max_workers", "max_parallel_attempts"):
        return key, int(val_s)
    if key == "min_free_mem_mb":
        return key, float(val_s)
    return key, val_s


def cmd_policy_set(args: argparse.Namespace, cfg: dict[str, Any]) -> tuple[dict[str, Any], int]:
    updates: dict[str, Any] = {}
    unset_keys: list[str] = []
    try:
        existing, path = load_policy_overrides(cfg, strict=True)
    except PolicyError as exc:
        return _error("policy-set", f"existing policy file invalid: {exc}", path=str(policy_path(cfg)))
    try:
        for assignment in args.assignments or []:
            if "=" not in assignment:
                raise PolicyError(f"expected key=value assignment, got {assignment!r}")
            k, v = assignment.split("=", 1)
            key, val = _parse_assignment(k, v)
            updates[key] = val
        if args.max_workers is not None:
            updates["max_workers"] = args.max_workers
        if args.max_parallel_attempts is not None:
            updates["max_parallel_attempts"] = args.max_parallel_attempts
        if args.default_thinking is not None:
            updates["default_thinking"] = args.default_thinking
        if args.min_free_mem_mb is not None:
            updates["min_free_mem_mb"] = args.min_free_mem_mb
        if args.pause_all:
            updates["pause_all"] = True
        if args.resume_all:
            updates["pause_all"] = False
        for key_raw in args.unset or []:
            key = key_raw.strip().replace("-", "_")
            if key not in POLICY_KEYS:
                raise PolicyError(f"unknown policy key: {key_raw!r}; allowed: {', '.join(POLICY_KEYS)}")
            unset_keys.append(key)
        if not updates and not unset_keys:
            raise PolicyError(
                "no changes given; pass e.g. --max-workers N, --default-thinking high, "
                "--min-free-mem-mb N, --pause-all/--resume-all, --unset KEY, or key=value"
            )
        merged = dict(existing)
        for key in unset_keys:
            merged.pop(key, None)
        merged.update(updates)
        merged = validate_policy_overrides(merged)
    except (PolicyError, TypeError, ValueError) as exc:
        return _error("policy-set", str(exc), path=str(path))
    path.parent.mkdir(parents=True, exist_ok=True)
    with file_lock(cfg, "policy"):
        atomic_write_json(path, merged)
    log_event(cfg, "policy_updated", path=str(path), overrides=merged, changed=sorted(set(updates) | set(unset_keys)))
    info = get_effective_policy(cfg, strict=True)
    return (
        {
            "ok": True,
            "action": "policy-set",
            "path": info["path"],
            "overrides": info["overrides"],
            "effective": info["effective"],
            "changed": sorted(set(updates) | set(unset_keys)),
            "note": (
                "coordinator reloads state/policy.json at each scheduling round; "
                "pause_all blocks new spawns without interrupting running workers"
            ),
        },
        0,
    )


# ---------------------------------------------------------------------------
# Single challenge commands
# ---------------------------------------------------------------------------


def cmd_retry(args: argparse.Namespace, cfg: dict[str, Any]) -> tuple[dict[str, Any], int]:
    ns = argparse.Namespace(
        challenge=args.challenge,
        thinking=args.thinking,
        model=args.model,
        max_attempts=args.max_attempts,
        max_wall_sec=args.max_wall_sec,
        max_tokens=args.max_tokens,
        priority=args.priority,
        wave=args.wave,
    )
    code, payload = _call_ops(ops.cmd_requeue, ns, cfg)
    return payload, 0 if payload.get("ok") else code


def cmd_set(args: argparse.Namespace, cfg: dict[str, Any]) -> tuple[dict[str, Any], int]:
    ns = argparse.Namespace(
        challenge=args.challenge,
        wave=getattr(args, "wave", None),
        difficulty=getattr(args, "difficulty", None),
        priority=getattr(args, "priority", None),
        max_wall_sec=getattr(args, "max_wall_sec", None),
        timeout_sec=getattr(args, "timeout_sec", None),
        max_tokens_per_attempt=getattr(args, "max_tokens_per_attempt", None),
        max_attempts=getattr(args, "max_attempts", None),
        thinking=getattr(args, "thinking", None),
        model=getattr(args, "model", None),
    )
    code, payload = _call_ops(ops.cmd_set, ns, cfg)
    return payload, 0 if payload.get("ok") else code


def cmd_unblock(args: argparse.Namespace, cfg: dict[str, Any]) -> tuple[dict[str, Any], int]:
    ns = argparse.Namespace(
        challenge=args.challenge,
        reason=getattr(args, "reason", None),
        force=bool(getattr(args, "force", False)),
    )
    code, payload = _call_ops(ops.cmd_unblock, ns, cfg)
    return payload, 0 if payload.get("ok") else code


def cmd_pause(args: argparse.Namespace, cfg: dict[str, Any]) -> tuple[dict[str, Any], int]:
    cid = args.challenge
    branch_arg = getattr(args, "branch", None)
    st = read_status(cfg, cid)
    if st is None:
        return _error("pause", f"unknown challenge: {cid}")
    if branch_arg:
        bid = str(branch_arg)
        if not any(
            isinstance(b, dict) and str(b.get("branch_id") or "") == bid
            for b in (st.get("branches") or [])
        ):
            return _error("pause", f"unknown branch {bid!r} for {cid}")
        now = now_iso()

        def bmut_all(s: dict[str, Any]) -> None:
            for b in s.get("branches") or []:
                if isinstance(b, dict) and str(b.get("branch_id") or "") == bid:
                    b["paused"] = True
                    b["paused_at"] = now
        update_status(cfg, cid, bmut_all)
        try:
            update_status(
                cfg,
                cid,
                lambda sb: (sb.__setitem__("paused", True), sb.__setitem__("paused_at", now)),
                branch_id=bid,
            )
        except Exception:
            pass
        log_event(cfg, "branch_paused_by_ops", challenge_id=cid, branch_id=bid)
        return (
            {
                "ok": True,
                "action": "pause",
                "challenge": cid,
                "branch": bid,
                "paused": True,
                "note": "branch scheduling paused; a currently running branch worker is NOT interrupted",
            },
            0,
        )

    def mut(s: dict[str, Any]) -> None:
        s["paused"] = True
        s["paused_at"] = now_iso()

    updated = update_status(cfg, cid, mut)
    append_activity(cfg, cid, "status", "paused by operator (scheduling/retry paused)", update=False)
    log_event(cfg, "challenge_paused_by_ops", challenge_id=cid)
    return (
        {
            "ok": True,
            "action": "pause",
            "challenge": cid,
            "paused": True,
            "status": updated.get("status"),
            "note": "challenge scheduling/retry/branch-spawn paused; running workers are NOT interrupted (use ctl stop to terminate)",
        },
        0,
    )


def cmd_resume(args: argparse.Namespace, cfg: dict[str, Any]) -> tuple[dict[str, Any], int]:
    cid = args.challenge
    branch_arg = getattr(args, "branch", None)
    st = read_status(cfg, cid)
    if st is None:
        return _error("resume", f"unknown challenge: {cid}")
    if branch_arg:
        bid = str(branch_arg)
        if not any(
            isinstance(b, dict) and str(b.get("branch_id") or "") == bid
            for b in (st.get("branches") or [])
        ):
            return _error("resume", f"unknown branch {bid!r} for {cid}")

        def bmut_all(s: dict[str, Any]) -> None:
            for b in s.get("branches") or []:
                if isinstance(b, dict) and str(b.get("branch_id") or "") == bid:
                    b.pop("paused", None)
                    b.pop("paused_at", None)
        update_status(cfg, cid, bmut_all)
        try:
            update_status(
                cfg,
                cid,
                lambda sb: (sb.pop("paused", None), sb.pop("paused_at", None)),
                branch_id=bid,
            )
        except Exception:
            pass
        log_event(cfg, "branch_resumed_by_ops", challenge_id=cid, branch_id=bid)
        return (
            {"ok": True, "action": "resume", "challenge": cid, "branch": bid, "paused": False},
            0,
        )

    def mut(s: dict[str, Any]) -> None:
        s.pop("paused", None)
        s.pop("paused_at", None)

    updated = update_status(cfg, cid, mut)
    append_activity(cfg, cid, "status", "resumed by operator", update=False)
    log_event(cfg, "challenge_resumed_by_ops", challenge_id=cid)
    return (
        {
            "ok": True,
            "action": "resume",
            "challenge": cid,
            "paused": False,
            "status": updated.get("status"),
            "branches": len([
                b for b in (updated.get("branches") or []) if isinstance(b, dict) and b.get("paused")
            ]),
        },
        0,
    )


def cmd_stop(args: argparse.Namespace, cfg: dict[str, Any]) -> tuple[dict[str, Any], int]:
    code, payload = _call_ops(
        ops.cmd_stop,
        argparse.Namespace(
            challenge=args.challenge,
            reason=args.reason,
            branch=getattr(args, "branch", None),
        ),
        cfg,
    )
    return payload, 0 if payload.get("ok") else code


def cmd_abandon(args: argparse.Namespace, cfg: dict[str, Any]) -> tuple[dict[str, Any], int]:
    code, payload = _call_ops(ops.cmd_abandon, argparse.Namespace(challenge=args.challenge, reason=args.reason), cfg)
    return payload, 0 if payload.get("ok") else code


def cmd_note(args: argparse.Namespace, cfg: dict[str, Any]) -> tuple[dict[str, Any], int]:
    code, payload = _call_ops(ops.cmd_note, argparse.Namespace(challenge=args.challenge, text=args.text), cfg)
    return payload, 0 if payload.get("ok") else code


def cmd_steer(args: argparse.Namespace, cfg: dict[str, Any]) -> tuple[dict[str, Any], int]:
    cid = args.challenge
    text = str(args.text or "").strip()
    if not text:
        return _error("steer", "--text is required")
    if read_status(cfg, cid) is None:
        return _error("steer", f"unknown challenge: {cid}")
    qdir = control_dir(cfg) / "steer"
    qdir.mkdir(parents=True, exist_ok=True)
    qpath = qdir / f"{slug_of(cid)}.jsonl"
    import uuid

    steer_id = f"steer-{int(time.time() * 1000)}-{uuid.uuid4().hex[:8]}"
    record = {
        "id": steer_id,
        "ts": now_iso(),
        "challenge_id": cid,
        "text": text,
        "status": "pending_worker_rpc",
        "delivered": False,
        "applied": False,
        "consumer": "worker_rpc",
        "source": "ctl",
    }
    append_jsonl(qpath, record)
    # Count pending records in the queue (ack sidecar marks delivered/applied).
    pending_count = 0
    delivered_count = 0
    try:
        for obj in load_steer_queue(cfg, cid):
            if obj.get("delivered"):
                delivered_count += 1
                if not obj.get("applied"):
                    pending_count += 1
            else:
                pending_count += 1
    except Exception:
        pending_count = 1
    append_activity(cfg, cid, "steer", f"steer queued (pending RPC delivery): {text[:120]}", update=False)
    log_event(cfg, "steer_queued", challenge_id=cid, steer_id=steer_id, text=text[:300], queue_file=str(qpath))
    return (
        {
            "ok": True,
            "action": "steer",
            "challenge": cid,
            "id": steer_id,
            "queued": True,
            "saved": True,
            "delivered": False,
            "applied": False,
            "status": "pending_worker_rpc",
            "queue_file": str(qpath),
            "ack_file": str(steer_ack_path(cfg, cid)),
            "pending_count": pending_count,
            "delivered_count": delivered_count,
            "consumer": "worker_rpc",
            "message": (
                "Steer instruction queued; a running RPC worker (rpc_enabled=true) polls this queue "
                "every steer_poll_sec and acknowledges delivery/applied in the .ack.json sidecar and "
                "status fields. If no RPC worker is running it stays pending (not dropped) for the "
                "next attempt. For immediate next-attempt notes use `ctl note`."
            ),
            "fallback_command": f"ctl note --challenge {cid} --text \"...\"",
        },
        0,
    )


def cmd_parallel(args: argparse.Namespace, cfg: dict[str, Any]) -> tuple[dict[str, Any], int]:
    cid = args.challenge
    if int(args.count) < 1:
        return _error("parallel", "--count must be >= 1")
    angles = [str(a).strip() for a in (args.angle or []) if str(a).strip()]
    if not angles:
        return _error("parallel", "at least one --angle is required (distinct strategies/angles expected)")
    st = read_status(cfg, cid)
    if st is None:
        return _error("parallel", f"unknown challenge: {cid}")
    interaction = get_interaction(st)
    shared_target = interaction in ("remote", "local")
    ack = bool(args.allow_shared_target)
    blocked = shared_target and not ack
    duplicate_angle = len(set(angles)) != len(angles)
    if interaction == "remote":
        shared_note = (
            "PRODUCTION remote challenge has exactly ONE platform target instance; all parallel "
            "attempts SHARE that same target instance and can interfere/crash/change its state. "
            "There is no per-attempt independent target. Use only with explicit --allow-shared-target "
            "and preferably coordinate/stop existing attempt first."
        )
    elif interaction == "local":
        shared_note = (
            "Local benchmark target container is shared by all attempts; concurrent attempts can "
            "interfere/crash/change state. Requires explicit --allow-shared-target."
        )
    else:
        shared_note = (
            "Static challenge has no live target, but concurrent attempts share the same challenge "
            "work/exp/notes workspace; isolate scripts/outputs and use genuinely different angles."
        )
    record = {
        "ts": now_iso(),
        "challenge_id": cid,
        "count": int(args.count),
        "angles": angles,
        "thinking": args.thinking,
        "interaction": interaction,
        "shared_target": shared_target,
        "shared_target_note": shared_note,
        "shared_target_ack": ack,
        "supported": False,
        "applied": False,
        "status": "blocked_requires_shared_target_ack" if blocked else "recorded_pending_worker_rpc",
        "note": (
            "placeholder only: current scheduler/worker does not support concurrent same-challenge "
            "attempts. Request saved for the next-phase worker RPC / parallel-attempt interface."
        ),
    }
    pdir = control_dir(cfg) / "parallel"
    pdir.mkdir(parents=True, exist_ok=True)
    pfile = pdir / f"{slug_of(cid)}.json"
    existing: list[Any]
    try:
        loaded = json.loads(pfile.read_text(encoding="utf-8"))
        existing = loaded if isinstance(loaded, list) else []
    except Exception:
        existing = []
    existing.append(record)
    existing = existing[-20:]
    atomic_write_json(pfile, existing)
    append_jsonl(control_dir(cfg) / "parallel_requests.jsonl", record)

    def mut(s: dict[str, Any]) -> None:
        reqs = s.get("parallel_requests")
        if not isinstance(reqs, list):
            reqs = []
        reqs = list(reqs)[-9:] + [record]
        s["parallel_requests"] = reqs

    try:
        update_status(cfg, cid, mut)
    except FileNotFoundError:
        pass
    append_activity(
        cfg,
        cid,
        "status",
        f"parallel request recorded (not supported yet): count={args.count} angles={len(angles)} shared_target={shared_target}",
        update=False,
    )
    log_event(
        cfg,
        "parallel_requested",
        challenge_id=cid,
        count=int(args.count),
        angles=angles,
        shared_target=shared_target,
        shared_target_ack=ack,
        allowed=not blocked,
        status=record["status"],
    )
    payload: dict[str, Any] = {
        "ok": not blocked,
        "action": "parallel",
        "challenge": cid,
        "saved": True,
        "supported": False,
        "applied": False,
        "scheduled": False,
        "status": record["status"],
        "interaction": interaction,
        "shared_target": shared_target,
        "shared_target_ack": ack,
        "shared_target_note": shared_note,
        "duplicate_angle_warning": duplicate_angle,
        "request_file": str(pfile),
        "request": record,
        "message": record["note"],
    }
    if blocked:
        payload["error"] = (
            f"{interaction} challenge parallel attempts share the target instance; "
            "re-run with --allow-shared-target to record an acknowledged request"
        )
        payload["requires_shared_target_ack"] = True
    return payload, (0 if not blocked else 2)


def cmd_flag_result(args: argparse.Namespace, cfg: dict[str, Any]) -> tuple[dict[str, Any], int]:
    ns = argparse.Namespace(
        challenge=args.challenge,
        sub=args.sub,
        flag=args.flag,
        ok=bool(args.ok),
        fail=bool(args.fail),
        reason=args.reason,
    )
    code, payload = _call_ops(ops.cmd_flag_result, ns, cfg)
    return payload, 0 if payload.get("ok") else code


def cmd_target_grant(args: argparse.Namespace, cfg: dict[str, Any]) -> tuple[dict[str, Any], int]:
    ns = argparse.Namespace(challenge=args.challenge, host=args.host, port=args.port)
    code, payload = _call_ops(ops.cmd_target_grant, ns, cfg)
    return payload, 0 if payload.get("ok") else code


def cmd_target_release(args: argparse.Namespace, cfg: dict[str, Any]) -> tuple[dict[str, Any], int]:
    ns = argparse.Namespace(challenge=args.challenge)
    code, payload = _call_ops(ops.cmd_target_release, ns, cfg)
    return payload, 0 if payload.get("ok") else code


# ---------------------------------------------------------------------------
# Status / doctor / target helper / intake / consult
# ---------------------------------------------------------------------------


def cmd_status(args: argparse.Namespace, cfg: dict[str, Any]) -> tuple[dict[str, Any], int]:
    cpath = monitor_mod.cursor_path(cfg)
    cursor = monitor_mod._load_cursor(cpath)
    # Read-only: compute digest WITHOUT saving cursor.
    digest, _new_cursor = monitor_mod.compute_digest(cfg, cursor, initial=False)
    return (
        {
            "ok": True,
            "action": "status",
            "ts": digest.get("ts"),
            "board": digest.get("board"),
            "alerts_count": digest.get("alerts_count"),
            "alerts": digest.get("alerts"),
            "alerts_flat": digest.get("alerts_flat"),
            "paused_challenges": digest.get("paused_challenges"),
            "challenges": digest.get("challenges"),
            "new_events": digest.get("new_events"),
        },
        0,
    )


def cmd_prune(args: argparse.Namespace, cfg: dict[str, Any]) -> tuple[dict[str, Any], int]:
    """Safely clean terminal-challenge logs / archived results / sessions.

    Never touches challenges that are running or still in progress/retryable
    (todo/queued/running/stuck/partial/needs_review/waiting_target) nor the
    current latest result JSON. Only solved/abandoned challenges with no live
    worker_pid are eligible. Default dry_run=False; use --dry-run to preview.
    """
    dry_run = bool(getattr(args, "dry_run", False))
    include_sessions = bool(getattr(args, "sessions", False))
    try:
        older_hours = float(getattr(args, "older_than_hours", 0) or 0)
    except (TypeError, ValueError):
        return _error("prune", "--older-than-hours must be a number >= 0")
    if older_hours < 0:
        return _error("prune", "--older-than-hours must be >= 0")
    cutoff = time.time() - older_hours * 3600.0 if older_hours > 0 else None

    safe: list[tuple[str, dict[str, Any]]] = []
    skipped_active: list[str] = []
    for path in iter_challenge_status_paths(cfg):
        st = read_status_path(path)
        if not st:
            continue
        cid = str(st.get("id") or f"{path.parent.parent.name}/{path.parent.name}")
        status = str(st.get("status") or "")
        pid_raw = st.get("worker_pid")
        alive = False
        try:
            if pid_raw is not None and _pid_alive(int(pid_raw)):
                alive = True
        except Exception:
            alive = False
        if status in ("solved", "abandoned") and not alive:
            safe.append((cid, st))
        else:
            skipped_active.append(cid)

    logs_dir = path_cfg(cfg, "logs_dir")
    results_dir = path_cfg(cfg, "results_dir")
    candidates: list[dict[str, Any]] = []
    log_suffixes = (".events.jsonl", ".stderr.log", ".worker.log", ".prompt.md")
    for cid, _st in safe:
        slug = slug_of(cid)
        try:
            existing_logs = list(logs_dir.glob(f"{slug}.*")) if logs_dir.exists() else []
        except Exception:
            existing_logs = []
        for path in existing_logs:
            if not path.is_file():
                continue
            if not any(path.name == f"{slug}{suffix}" for suffix in log_suffixes):
                continue
            try:
                size = path.stat().st_size
                mtime = path.stat().st_mtime
            except Exception:
                continue
            if cutoff is not None and mtime >= cutoff:
                continue
            candidates.append(
                {
                    "kind": "log",
                    "challenge_id": cid,
                    "path": str(path),
                    "size_bytes": size,
                    "mtime": mtime,
                }
            )
        try:
            archived = list(results_dir.glob(f"{slug}.attempt*.json")) if results_dir.exists() else []
        except Exception:
            archived = []
        for path in archived:
            if not path.is_file():
                continue
            try:
                size = path.stat().st_size
                mtime = path.stat().st_mtime
            except Exception:
                continue
            if cutoff is not None and mtime >= cutoff:
                continue
            candidates.append(
                {
                    "kind": "archived_result",
                    "challenge_id": cid,
                    "path": str(path),
                    "size_bytes": size,
                    "mtime": mtime,
                }
            )
        if include_sessions:
            sdir = worker_session_dir(cfg, cid)
            if sdir.exists() and sdir.is_dir():
                try:
                    mtime = sdir.stat().st_mtime
                except Exception:
                    mtime = 0.0
                if cutoff is None or mtime < cutoff:
                    candidates.append(
                        {
                            "kind": "session",
                            "challenge_id": cid,
                            "path": str(sdir),
                            "size_bytes": dir_size_bytes(sdir),
                            "mtime": mtime,
                        }
                    )

    candidates.sort(key=lambda c: c["path"])
    before_bytes = dir_size_bytes(logs_dir) + dir_size_bytes(results_dir)
    deleted: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    reclaimed = 0
    if not dry_run:
        for cand in candidates:
            path = Path(cand["path"])
            try:
                if cand["kind"] == "session":
                    if path.exists():
                        shutil.rmtree(path)
                else:
                    path.unlink(missing_ok=True)
                deleted.append(cand)
                reclaimed += int(cand.get("size_bytes") or 0)
            except Exception as exc:
                errors.append(
                    {
                        "path": str(path),
                        "kind": cand.get("kind"),
                        "error": str(exc),
                    }
                )
    after_bytes = dir_size_bytes(logs_dir) + dir_size_bytes(results_dir) if not dry_run else before_bytes
    payload = {
        "ok": not errors,
        "action": "prune",
        "dry_run": dry_run,
        "safe_challenges": [cid for cid, _ in safe],
        "skipped_active": sorted(skipped_active),
        "include_sessions": include_sessions,
        "older_than_hours": older_hours,
        "candidate_count": len(candidates),
        "candidate_bytes": sum(int(c.get("size_bytes") or 0) for c in candidates),
        "candidates": candidates,
        "deleted_count": len(deleted),
        "deleted": deleted,
        "reclaimed_bytes": reclaimed,
        "reclaimed_mb": round(reclaimed / (1024 * 1024), 3),
        "errors": errors,
        "logs_results_bytes_before": before_bytes,
        "logs_results_bytes_after": after_bytes,
        "note": (
            "Only solved/abandoned challenges without a live worker are eligible; "
            "running/non-terminal challenges and latest results/<slug>.json are never deleted. "
            "Use --sessions to also remove persistent pi sessions for terminal challenges."
        ),
    }
    if not dry_run:
        log_event(
            cfg,
            "prune_completed",
            candidate_count=len(candidates),
            deleted_count=len(deleted),
            reclaimed_bytes=reclaimed,
            include_sessions=include_sessions,
            errors=len(errors),
        )
    return payload, (0 if not errors else 1)


def cmd_doctor(args: argparse.Namespace, cfg: dict[str, Any]) -> tuple[dict[str, Any], int]:
    result = doctor_mod.run_doctor(cfg)
    payload = {"ok": True, "action": "doctor"}
    payload.update(result)
    return payload, 0


def cmd_target_helper(args: argparse.Namespace, cfg: dict[str, Any]) -> tuple[dict[str, Any], int]:
    action = args.target_cmd
    arg = args.target
    all_flag = bool(getattr(args, "all_targets", False))
    if all_flag:
        arg = "--all"
    if action == "status":
        ts = doctor_mod.local_targets_status(cfg, None if (arg in (None, "--all")) else arg)
        payload = {
            "ok": bool(ts.get("ok")),
            "action": "target-status",
            "benchmark_helper": True,
            "note": (
                "local benchmark targets are an offline simulation helper only; production remote "
                "targets are platform-issued single instances per challenge (use ctl target-grant)"
            ),
        }
        payload.update(ts)
        if not ts.get("ok"):
            payload["error"] = ts.get("error") or "local targets unavailable"
        return payload, (0 if ts.get("ok") else 2)

    paths = doctor_mod.targets_scripts(cfg)
    script = paths["start"] if action == "start" else paths["stop"]
    data, terr = doctor_mod.load_targets_config(cfg)
    if not script.is_file():
        return _error(
            f"target-{action}",
            f"local benchmark target script not found: {script}. "
            "Local targets are only an offline benchmark helper; production remote targets are "
            "platform-issued and granted via `ctl target-grant --challenge <id> --host <h> --port <p>`.",
            benchmark_helper=True,
        )
    if terr or data is None:
        return _error(
            f"target-{action}",
            f"local benchmark targets unavailable: {terr}. Production remote targets use ctl target-grant.",
            benchmark_helper=True,
        )
    if action == "start":
        if arg is None:
            return _error("target-start", "provide a target id/slug or --all", benchmark_helper=True)
        if arg == "--all":
            keys, kerr = doctor_mod.resolve_target_keys(cfg, "--all")
            if kerr or keys is None:
                return _error("target-start", kerr or "no targets", benchmark_helper=True)
        else:
            keys, kerr = doctor_mod.resolve_target_keys(cfg, arg)
            if kerr or keys is None:
                return _error("target-start", kerr or f"unknown target: {arg}", benchmark_helper=True)
        results = []
        all_ok = True
        for key in keys or []:
            try:
                proc = subprocess.run(
                    ["bash", str(script), str(key)],
                    capture_output=True,
                    text=True,
                    timeout=900,
                    cwd=str(HARNESS_DIR.parent),
                )
                rc = proc.returncode
                out = proc.stdout or ""
                err = proc.stderr or ""
            except Exception as exc:
                rc = -1
                out = ""
                err = str(exc)
            if rc != 0:
                all_ok = False
            results.append(
                {
                    "target": key,
                    "returncode": rc,
                    "stdout_tail": out[-2000:],
                    "stderr_tail": err[-1000:],
                }
            )
        return (
            {
                "ok": all_ok,
                "action": "target-start",
                "benchmark_helper": True,
                "results": results,
                "note": (
                    "local benchmark target started (offline simulation only). Production remote "
                    "targets are platform-issued single instances per challenge; never start local "
                    "containers for production."
                ),
            },
            (0 if all_ok else 2),
        )
    # stop
    if arg is None:
        return _error("target-stop", "provide a target id/slug or --all", benchmark_helper=True)
    stop_arg = "--all" if arg in ("--all", "--all ") else str(arg)
    if stop_arg != "--all":
        keys, kerr = doctor_mod.resolve_target_keys(cfg, stop_arg)
        if kerr or keys is None:
            return _error("target-stop", kerr or f"unknown target: {stop_arg}", benchmark_helper=True)
    try:
        proc = subprocess.run(
            ["bash", str(script), stop_arg],
            capture_output=True,
            text=True,
            timeout=120,
            cwd=str(HARNESS_DIR.parent),
        )
        rc = proc.returncode
        out = proc.stdout or ""
        err = proc.stderr or ""
    except Exception as exc:
        rc = -1
        out = ""
        err = str(exc)
    return (
        {
            "ok": rc == 0,
            "action": "target-stop",
            "benchmark_helper": True,
            "target": stop_arg,
            "returncode": rc,
            "stdout_tail": out[-2000:],
            "stderr_tail": err[-1000:],
            "note": "local benchmark target helper only (not production)",
        },
        (0 if rc == 0 else 2),
    )


def run_intake(cfg: dict[str, Any], top_config: str | None, tokens: list[str]) -> tuple[dict[str, Any], int]:
    forwarded: list[str] = []
    for tok in tokens:
        if tok == "--from-inbox":
            forwarded.append("--scan-inbox")
        else:
            forwarded.append(tok)
    cmd = [sys.executable, str(INTAKE_SCRIPT)]
    cfg_path = _config_arg(cfg, top_config)
    if cfg_path:
        cmd += ["--config", cfg_path]
    cmd += forwarded
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180, cwd=str(HARNESS_DIR))
        rc = proc.returncode
        out = proc.stdout or ""
        err = proc.stderr or ""
    except Exception as exc:
        rc = -1
        out = ""
        err = str(exc)
    payload = {
        "ok": rc == 0,
        "action": "intake",
        "argv": forwarded,
        "returncode": rc,
        "stdout": out[-8000:],
        "stderr": err[-4000:],
    }
    return payload, (0 if rc == 0 else (rc if rc > 0 else 2))


def _run_consult_script(cfg: dict[str, Any], top_config: str | None, subargs: list[str], timeout: float = 360.0) -> tuple[int, str, str]:
    cmd = [sys.executable, str(CONSULT_SCRIPT)]
    cfg_path = _config_arg(cfg, top_config)
    if cfg_path:
        cmd += ["--config", cfg_path]
    cmd += subargs
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=str(HARNESS_DIR))
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except Exception as exc:
        return -1, "", str(exc)


def _parse_saved_paths(stdout: str, cfg: dict[str, Any], cid: str) -> dict[str, Any]:
    request_file = None
    prompt_file = None
    for line in (stdout or "").splitlines():
        if line.startswith("request saved:"):
            request_file = line.split(":", 1)[1].strip()
        elif line.startswith("sanitized prompt:"):
            prompt_file = line.split(":", 1)[1].strip()
    report = None
    if request_file and Path(request_file).is_file():
        try:
            rec = json.loads(Path(request_file).read_text(encoding="utf-8"))
            report = rec.get("sanitizer_report")
            request_file = rec.get("request_file") or request_file
            prompt_file = rec.get("prompt_file") or prompt_file
        except Exception:
            pass
    if not request_file:
        st = read_status(cfg, cid)
        if st and isinstance(st.get("consult_request"), dict):
            cr = st["consult_request"]
            request_file = cr.get("request_file")
            prompt_file = cr.get("prompt_file") or prompt_file
            report = cr.get("sanitizer_report") or report
    return {"request_file": request_file, "prompt_file": prompt_file, "sanitizer_report": report}


def _consult_request_timeout(cfg: dict[str, Any]) -> float:
    try:
        import consult as consult_mod

        return float(consult_mod.effective_request_timeout_sec(cfg))
    except Exception:
        return 60.0


def _consult_ask_timeout(cfg: dict[str, Any]) -> float:
    try:
        import consult as consult_mod

        return float(consult_mod.effective_ask_timeout_sec(cfg))
    except Exception:
        return 360.0


def cmd_consult(args: argparse.Namespace, cfg: dict[str, Any], top_config: str | None) -> tuple[dict[str, Any], int]:
    consult_cfg = cfg.get("consult") or {}
    try:
        import consult as consult_mod

        model_configured = consult_mod.consult_model_configured(cfg)
    except Exception:
        model_configured = bool(str(consult_cfg.get("model") or "").strip())
    req_timeout = _consult_request_timeout(cfg)
    ask_timeout = _consult_ask_timeout(cfg)
    if args.consult_cmd == "skip":
        cid = args.challenge
        if read_status(cfg, cid) is None:
            return _error("consult-skip", f"unknown challenge: {cid}")

        def mut_skip(s: dict[str, Any]) -> None:
            s["consult_override"] = "skip"
            s["consult_disabled"] = True
            s["consult_skip_at"] = now_iso()

        update_status(cfg, cid, mut_skip)
        log_event(cfg, "consult_skipped_by_ops", challenge_id=cid)
        return (
            {
                "ok": True,
                "action": "consult-skip",
                "challenge": cid,
                "override": "skip",
                "consult_disabled": True,
                "note": "automatic consult/fan-out is skipped for this challenge until `ctl consult auto --challenge <id>`",
            },
            0,
        )
    if args.consult_cmd == "auto":
        cid = args.challenge
        if read_status(cfg, cid) is None:
            return _error("consult-auto", f"unknown challenge: {cid}")

        def mut_auto(s: dict[str, Any]) -> None:
            s.pop("consult_override", None)
            s.pop("consult_disabled", None)
            s.pop("consult_skip_at", None)

        updated = update_status(cfg, cid, mut_auto)
        log_event(cfg, "consult_auto_restored_by_ops", challenge_id=cid)
        return (
            {
                "ok": True,
                "action": "consult-auto",
                "challenge": cid,
                "override": None,
                "consult_disabled": False,
                "status": updated.get("status"),
            },
            0,
        )
    if args.consult_cmd == "fanout":
        cid = args.challenge
        from coordinator import Coordinator

        coord = Coordinator(cfg, config_path=_config_arg(cfg, top_config))
        result = coord.manual_consult_fanout(cid, question=getattr(args, "question", None))
        payload = {"action": "consult-fanout", "challenge": cid, **result}
        if not result.get("ok"):
            payload["ok"] = False
            return payload, 2
        payload["ok"] = True
        log_event(
            cfg,
            "consult_fanout_manual",
            challenge_id=cid,
            round=result.get("round"),
            branches_created=result.get("branches_created"),
            retry_scheduled=result.get("retry_scheduled"),
        )
        return payload, 0
    if args.consult_cmd == "request":
        if not args.challenge:
            return _error("consult-request", "--challenge is required")
        if read_status(cfg, args.challenge) is None:
            return _error("consult-request", f"unknown challenge: {args.challenge}")
        subargs = ["request", "--challenge", args.challenge]
        if args.question_file:
            subargs += ["--question-file", args.question_file]
        elif args.question:
            subargs += ["--question", args.question]
        if getattr(args, "notes_tail", None) is not None:
            subargs += ["--notes-tail", str(args.notes_tail)]
        for term in args.term or []:
            subargs += ["--term", term]
        if args.print_prompt:
            subargs.append("--print-prompt")
        rc, out, err = _run_consult_script(cfg, top_config, subargs, timeout=req_timeout)
        paths = _parse_saved_paths(out, cfg, args.challenge)
        payload: dict[str, Any] = {
            "ok": rc == 0,
            "action": "consult-request",
            "challenge": args.challenge,
            "sanitized": True,
            "status": "pending",
            "pending": True,
            "model_configured": model_configured,
            "stdout": out[-4000:],
            "stderr": err[-2000:],
            "returncode": rc,
            **paths,
            "note": (
                "request always goes through consult.py sanitizer (question + notes excerpt); "
                "raw statement/attachments/flags/target addresses must never be passed to the strong model"
            ),
        }
        if rc != 0:
            payload["ok"] = False
            payload["error"] = (err or out or "consult.py request failed")[:500]
        return payload, (0 if rc == 0 else 2)

    # ask
    if args.request:
        if not Path(args.request).is_file():
            return _error("consult-ask", f"request file not found: {args.request}")
        req_file = args.request
        cid = args.challenge or ""
        paths = {"request_file": req_file, "prompt_file": None, "sanitizer_report": None}
        try:
            rec = json.loads(Path(req_file).read_text(encoding="utf-8"))
            cid = cid or rec.get("challenge_id") or ""
            paths["prompt_file"] = rec.get("prompt_file")
            paths["sanitizer_report"] = rec.get("sanitizer_report")
        except Exception:
            pass
        if not model_configured:
            return (
                {
                    "ok": True,
                    "action": "consult-ask",
                    "challenge": cid or None,
                    "sanitized": True,
                    "status": "pending",
                    "pending": True,
                    "model_configured": False,
                    **paths,
                    "message": (
                        "consult model is not configured; sanitized request remains pending. "
                        "Set [consult].provider/model in config.toml (doctor checks it), then rerun "
                        "`ctl consult ask --request <file>`."
                    ),
                },
                0,
            )
        rc, out, err = _run_consult_script(cfg, top_config, ["ask", "--request", req_file], timeout=ask_timeout)
        ask_status = "answered" if rc == 0 else "failed"
        if rc == 0:
            try:
                rec_after = json.loads(Path(req_file).read_text(encoding="utf-8"))
                if isinstance(rec_after, dict) and str(rec_after.get("status") or "") in (
                    "refused",
                    "failed",
                    "timeout",
                ):
                    ask_status = str(rec_after.get("status"))
            except Exception:
                pass
        return (
            {
                "ok": rc == 0,
                "action": "consult-ask",
                "challenge": cid or None,
                "sanitized": True,
                "status": ask_status,
                "pending": False,
                "model_configured": True,
                "returncode": rc,
                **paths,
                "response_excerpt": (out or "")[-4000:],
                "stderr": err[-2000:],
            },
            (0 if rc == 0 else 2),
        )
    # No --request: create sanitized request first from --challenge.
    if not args.challenge:
        return _error("consult-ask", "--challenge or --request is required")
    if read_status(cfg, args.challenge) is None:
        return _error("consult-ask", f"unknown challenge: {args.challenge}")
    req_subargs = ["request", "--challenge", args.challenge]
    if args.question_file:
        req_subargs += ["--question-file", args.question_file]
    elif args.question:
        req_subargs += ["--question", args.question]
    rc_req, out_req, err_req = _run_consult_script(cfg, top_config, req_subargs, timeout=req_timeout)
    if rc_req != 0:
        return _error(
            "consult-ask",
            f"failed to create sanitized consult request: {(err_req or out_req)[-400:]}",
        )
    paths = _parse_saved_paths(out_req, cfg, args.challenge)
    req_file = paths.get("request_file")
    if not model_configured:
        return (
            {
                "ok": True,
                "action": "consult-ask",
                "challenge": args.challenge,
                "sanitized": True,
                "status": "pending",
                "pending": True,
                "model_configured": False,
                **paths,
                "message": (
                    "consult model is not configured; sanitized request saved as pending "
                    "(state/consult/pending.jsonl). Configure [consult].provider/model then ask again "
                    "with --request <file>."
                ),
            },
            0,
        )
    if not req_file:
        return _error("consult-ask", "sanitized request saved but request_file could not be resolved")
    rc, out, err = _run_consult_script(cfg, top_config, ["ask", "--request", str(req_file)], timeout=ask_timeout)
    ask_status = "answered" if rc == 0 else "failed"
    if rc == 0:
        try:
            rec_after = json.loads(Path(str(req_file)).read_text(encoding="utf-8"))
            if isinstance(rec_after, dict) and str(rec_after.get("status") or "") in (
                "refused",
                "failed",
                "timeout",
            ):
                ask_status = str(rec_after.get("status"))
        except Exception:
            pass
    return (
        {
            "ok": rc == 0,
            "action": "consult-ask",
            "challenge": args.challenge,
            "sanitized": True,
            "status": ask_status,
            "pending": False,
            "model_configured": True,
            "returncode": rc,
            **paths,
            "response_excerpt": (out or "")[-4000:],
            "stderr": err[-2000:],
        },
        (0 if rc == 0 else 2),
    )


# ---------------------------------------------------------------------------
# Schema / help
# ---------------------------------------------------------------------------


def schema_document() -> dict[str, Any]:
    return {
        "ok": True,
        "action": "schema",
        "name": "ctf-harness-control-plane",
        "description": "JSON control-plane CLI for an ordinary pi orchestrator session",
        "global_args": {"--config": "path to config.toml (default harness/config.toml)"},
        "policy": {
            "path": "state/policy.json (or [policy].path)",
            "allowed_keys": list(POLICY_KEYS),
            "contract": (
                "Overrides config defaults; unknown keys/invalid values raise errors. Coordinator reloads "
                "each schedule round: max_workers, min_free_mem_mb, default_thinking, pause_all. "
                "pause_all blocks new spawns only (running workers continue). max_parallel_attempts is "
                "reserved for the next-phase parallel-attempt interface."
            ),
        },
        "commands": {
            "policy": {
                "subcommands": ["get", "set"],
                "args": ["get", "set [--max-workers N ... KEY=VALUE ...]"],
                "readonly": "get only",
            },
            "consult": {
                "subcommands": ["request", "ask", "fanout", "skip", "auto"],
                "behavior": "sanitized consult.py wrapper; fan-out asks all enabled [[consult.models]] in parallel; static branches; skip/auto supervisor override; no raw challenge text entrypoint",
            },
            "target": {
                "subcommands": ["start", "stop", "status"],
                "benchmark_helper": True,
            },
            "retry": {"alias_of": "retry|requeue", "args": ["--challenge <cat/name>"]},
            "requeue": {"alias_of": "retry|requeue", "args": ["--challenge <cat/name>"]},
            "set": {
                "args": [
                    "--challenge <cat/name>",
                    "--wave W",
                    "--difficulty D",
                    "--priority P",
                    "--max-wall-sec SEC",
                    "--timeout-sec SEC",
                    "--max-tokens-per-attempt N",
                    "--max-attempts N",
                    "--thinking LEVEL",
                    "--model MODEL",
                ],
                "behavior": "updates challenge metadata/scheduling overrides with audit record; compatible with ops.py set",
            },
            "unblock": {
                "args": ["--challenge <cat/name>", "--reason TEXT", "--force"],
                "behavior": "operator recovery: moves a blocked challenge back to queued and records blocked_history; no automatic retry is performed while blocked",
            },
            "policy get": {"args": [], "readonly": True},
            "policy set": {
                "args": [
                    "--max-workers N",
                    "--max-parallel-attempts N",
                    "--default-thinking off|minimal|low|medium|high|xhigh|max",
                    "--min-free-mem-mb N",
                    "--pause-all",
                    "--resume-all",
                    "--unset KEY",
                    "KEY=VALUE ...",
                ]
            },
            "retry|requeue": {
                "args": [
                    "--challenge <cat/name>",
                    "--thinking LEVEL",
                    "--model MODEL",
                    "--max-attempts N",
                    "--max-wall-sec SEC",
                    "--max-tokens N",
                    "--priority N",
                    "--wave 1|2|3",
                ]
            },
            "pause": {"args": ["--challenge <cat/name>"]},
            "resume": {"args": ["--challenge <cat/name>"]},
            "abandon": {"args": ["--challenge <cat/name>", "--reason TEXT"]},
            "stop": {"args": ["--challenge <cat/name>", "--reason TEXT"]},
            "note": {"args": ["--challenge <cat/name>", "--text TEXT"]},
            "steer": {
                "args": ["--challenge <cat/name>", "--text TEXT"],
                "placeholder": False,
                "behavior": (
                    "queues to state/control/steer/<slug>.jsonl with id; running RPC worker polls and "
                    "delivers as supplemental steer, acking delivered/applied in <slug>.ack.json + status"
                ),
            },
            "parallel": {
                "args": [
                    "--challenge <cat/name>",
                    "--count N",
                    "--angle TEXT",
                    "--thinking LEVEL",
                    "--allow-shared-target",
                ],
                "placeholder": True,
                "behavior": (
                    "records request (state/control/parallel*, status.parallel_requests); not scheduled yet. "
                    "remote/local challenges share one target instance and require --allow-shared-target; "
                    "never assume per-attempt independent targets."
                ),
            },
            "flag-result": {
                "args": ["--challenge <cat/name>", "--sub ID", "--flag FLAG", "--ok|--fail", "--reason TEXT"]
            },
            "target-grant": {"args": ["--challenge <cat/name>", "--host HOST", "--port PORT"]},
            "target-release": {"args": ["--challenge <cat/name>"]},
            "status": {"args": [], "readonly": True, "behavior": "read-only digest like monitor (does not move cursor)"},
            "doctor": {"args": [], "readonly": True, "behavior": "environment preflight pass/warn/fail checks"},
            "target start|stop|status": {
                "args": ["<challenge-id|slug|--all>"],
                "benchmark_helper": True,
                "behavior": "local offline benchmark simulation only; production remote targets use target-grant",
            },
            "prune": {
                "args": ["--dry-run", "--sessions", "--older-than-hours HOURS"],
                "behavior": (
                    "safe disk cleanup: removes logs and archived attempt results for terminal "
                    "(solved/abandoned, no live worker) challenges only; --sessions also removes their "
                    "persistent pi sessions; never deletes running/non-terminal data or latest results"
                ),
            },
            "intake": {
                "args": ["--from-inbox", "--list", "--inbox PATH", "... forwarded intake.py args"],
                "behavior": "forwards to intake.py with --from-inbox mapped to --scan-inbox",
            },
            "consult request|ask|fanout|skip|auto": {
                "args": [
                    "request --challenge ID [--question TEXT|--question-file FILE] [--notes-tail N] [--term T] [--print-prompt]",
                    "ask [--challenge ID|--request FILE] [--question TEXT|--question-file FILE]",
                    "fanout --challenge ID [--question TEXT]  # manual override: ask all enabled models in parallel, create static branches",
                    "skip --challenge ID  # disable automatic consult/fanout for this challenge",
                    "auto --challenge ID  # restore automatic consult/fanout",
                ],
                "behavior": (
                    "ALWAYS goes through consult.py sanitizer/request. Only sanitized technical fragments + "
                    "sanitized notes excerpt reach the strong model; identifiers/secrets/keywords are redacted "
                    "and guardrail-triggering terms are neutralized per [consult.guardrail_terms] (never raw "
                    "statement/attachments/flags/target addresses). Unconfigured consult model returns pending status."
                ),
            },
            "schema|help --json": {"args": [], "readonly": True, "behavior": "this capability description"},
        },
        "audit_log": "state/control/actions.jsonl (ts, command, args, result) for all mutating commands",
        "placeholder_interfaces": {
            "steer": {
                "queue_file": "state/control/steer/<slug>.jsonl",
                "ack_file": "state/control/steer/<slug>.ack.json",
                "record": {"id": "steer-...", "ts": "ISO", "challenge_id": "cat/name", "text": "string", "status": "pending_worker_rpc", "delivered": False, "applied": False},
                "consumer": "worker RPC polls queue while running (non-RPC/next attempt entries stay pending), sends supplemental steer and writes ack delivered=true/applied=true with disposition/timestamps",
            },
            "parallel": {
                "request_file": "state/control/parallel/<slug>.json + state/control/parallel_requests.jsonl + status.parallel_requests",
                "record": {
                    "count": "int",
                    "angles": ["different strategies"],
                    "hidden_original_contract": "next-phase scheduler supports multiple attempts for one challenge",
                    "shared_target": "bool (remote/local attempts SHARE the single target instance)",
                    "shared_target_ack": "bool (requires --allow-shared-target for remote/local)",
                    "supported": False,
                    "applied": False,
                },
            },
            "consult": {
                "request_file": "state/consult/requests/<slug>-<ts>.json",
                "pending_queue": "state/consult/pending.jsonl",
                "sanitizer_report": (
                    "counts from consult.py sanitize_text: identifier/secret/keyword redactions plus "
                    "guardrail_terms/guardrail_term_counts and guardrail_residual watch-list hits"
                ),
                "model_unconfigured_status": "pending",
            },
        },
    }


# ---------------------------------------------------------------------------
# Parser / main
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    ap = JsonArgumentParser(description="CTF harness control-plane CLI (JSON stdout)")
    ap.add_argument("--config", default=None)
    sub = ap.add_subparsers(dest="cmd", required=True, parser_class=JsonArgumentParser)

    # policy get/set
    p_pol = sub.add_parser("policy", help="dynamic policy get/set")
    sp_pol = p_pol.add_subparsers(dest="policy_cmd", required=True, parser_class=JsonArgumentParser)
    sp_pol.add_parser("get", help="show effective/default/override policy")
    p_set = sp_pol.add_parser("set", help="update dynamic policy overrides")
    p_set.add_argument("assignments", nargs="*", help="key=value assignments")
    p_set.add_argument("--max-workers", type=int, default=None, dest="max_workers")
    p_set.add_argument("--max-parallel-attempts", type=int, default=None, dest="max_parallel_attempts")
    p_set.add_argument("--default-thinking", default=None, dest="default_thinking")
    p_set.add_argument("--min-free-mem-mb", type=float, default=None, dest="min_free_mem_mb")
    g = p_set.add_mutually_exclusive_group()
    g.add_argument("--pause-all", action="store_true", dest="pause_all")
    g.add_argument("--resume-all", action="store_true", dest="resume_all")
    p_set.add_argument("--unset", action="append", default=[], metavar="KEY")

    # single challenge ops
    p_retry = sub.add_parser("retry", aliases=["requeue"], help="requeue/retry a challenge with overrides")
    p_retry.add_argument("--challenge", required=True)
    p_retry.add_argument("--thinking", default=None)
    p_retry.add_argument("--model", default=None)
    p_retry.add_argument("--max-attempts", type=int, default=None)
    p_retry.add_argument("--max-wall-sec", type=float, default=None)
    p_retry.add_argument("--max-tokens", type=int, default=None)
    p_retry.add_argument("--priority", type=int, default=None)
    p_retry.add_argument("--wave", type=int, default=None)

    p_chset = sub.add_parser("set", help="update challenge metadata/scheduling parameters")
    p_chset.add_argument("--challenge", required=True)
    p_chset.add_argument("--wave", type=int, default=None)
    p_chset.add_argument("--difficulty", default=None)
    p_chset.add_argument("--priority", type=int, default=None)
    p_chset.add_argument("--max-wall-sec", type=float, default=None)
    p_chset.add_argument("--timeout-sec", type=float, default=None)
    p_chset.add_argument(
        "--max-tokens-per-attempt", "--max-tokens", dest="max_tokens_per_attempt", type=int, default=None
    )
    p_chset.add_argument("--max-attempts", type=int, default=None)
    p_chset.add_argument("--thinking", default=None)
    p_chset.add_argument("--model", default=None)
    p_unblock = sub.add_parser("unblock", help="recover a blocked challenge to queued")
    p_unblock.add_argument("--challenge", required=True)
    p_unblock.add_argument("--reason", default=None)
    p_unblock.add_argument("--force", action="store_true", default=False)
    p_pause = sub.add_parser("pause", help="pause scheduling/retry for one challenge or branch")
    p_pause.add_argument("--challenge", required=True)
    p_pause.add_argument("--branch", default=None)
    p_resume = sub.add_parser("resume", help="resume a paused challenge or branch")
    p_resume.add_argument("--challenge", required=True)
    p_resume.add_argument("--branch", default=None)
    p_abandon = sub.add_parser("abandon", help="abandon a challenge")
    p_abandon.add_argument("--challenge", required=True)
    p_abandon.add_argument("--reason", default=None)
    p_stop = sub.add_parser("stop", help="stop current worker/all branches or one branch")
    p_stop.add_argument("--challenge", required=True)
    p_stop.add_argument("--branch", default=None, help="stop one isolated branch id (omit to stop all branches/main)")
    p_stop.add_argument("--reason", default=None)
    p_note = sub.add_parser("note", help="append human note to notes.md")
    p_note.add_argument("--challenge", required=True)
    p_note.add_argument("--text", required=True)
    p_steer = sub.add_parser("steer", help="queue a live steer instruction (placeholder; not yet delivered)")
    p_steer.add_argument("--challenge", required=True)
    p_steer.add_argument("--text", required=True)
    p_parallel = sub.add_parser("parallel", help="request same-challenge parallel attempts (placeholder)")
    p_parallel.add_argument("--challenge", required=True)
    p_parallel.add_argument("--count", type=int, required=True)
    p_parallel.add_argument("--angle", action="append", required=True)
    p_parallel.add_argument("--thinking", default=None)
    p_parallel.add_argument("--allow-shared-target", action="store_true", dest="allow_shared_target")
    p_flag = sub.add_parser("flag-result", help="record platform flag submission result")
    p_flag.add_argument("--challenge", required=True)
    p_flag.add_argument("--sub", default="main")
    p_flag.add_argument("--flag", required=True)
    gf = p_flag.add_mutually_exclusive_group(required=True)
    gf.add_argument("--ok", action="store_true")
    gf.add_argument("--fail", action="store_true")
    p_flag.add_argument("--reason", default=None)

    p_tg = sub.add_parser("target-grant", help="grant a platform-issued remote target address")
    p_tg.add_argument("--challenge", required=True)
    p_tg.add_argument("--host", required=True)
    p_tg.add_argument("--port", required=True)
    p_tr = sub.add_parser("target-release", help="release a granted target address")
    p_tr.add_argument("--challenge", required=True)

    # target helper
    p_target = sub.add_parser("target", help="local benchmark target helper (NOT production)")
    sp_target = p_target.add_subparsers(dest="target_cmd", required=True, parser_class=JsonArgumentParser)
    for action in ("start", "stop", "status"):
        p_ta = sp_target.add_parser(action)
        p_ta.add_argument("target", nargs="?", default=None)
        p_ta.add_argument("--all", action="store_true", dest="all_targets")

    # status / doctor
    sub.add_parser("status", help="read-only compact status digest")
    sub.add_parser("doctor", help="environment preflight checks")

    p_prune = sub.add_parser("prune", help="safe cleanup of terminal logs/archived results/sessions")
    p_prune.add_argument("--dry-run", action="store_true", dest="dry_run")
    p_prune.add_argument("--sessions", action="store_true", help="also remove persistent sessions for terminal challenges")
    p_prune.add_argument("--older-than-hours", type=float, default=0.0, dest="older_than_hours")

    # consult
    p_cons = sub.add_parser("consult", help="sanitized strong-model consultant channel")
    sp_cons = p_cons.add_subparsers(dest="consult_cmd", required=True, parser_class=JsonArgumentParser)
    p_cr = sp_cons.add_parser("request", help="build a sanitized consult request")
    p_cr.add_argument("--challenge", required=True)
    p_cr.add_argument("--question", default="")
    p_cr.add_argument("--question-file", default=None)
    p_cr.add_argument("--notes-tail", type=int, default=None)
    p_cr.add_argument("--term", action="append", default=[])
    p_cr.add_argument("--print-prompt", action="store_true")
    p_ca = sp_cons.add_parser("ask", help="ask via sanitized consult request (pending if model unconfigured)")
    p_ca.add_argument("--challenge", default=None)
    p_ca.add_argument("--request", default=None)
    p_ca.add_argument("--question", default="")
    p_ca.add_argument("--question-file", default=None)
    p_cf = sp_cons.add_parser("fanout", help="manual override: parallel multi-model consult fan-out")
    p_cf.add_argument("--challenge", required=True)
    p_cf.add_argument("--question", default=None)
    p_cs = sp_cons.add_parser("skip", help="skip automatic consult/fan-out for this challenge")
    p_cs.add_argument("--challenge", required=True)
    p_cau = sp_cons.add_parser("auto", help="restore automatic consult/fan-out for this challenge")
    p_cau.add_argument("--challenge", required=True)
    return ap


_CTL_VALUE_OPTIONS = {
    "--config", "--challenge", "--text", "--thinking", "--model",
    "--max-attempts", "--max-wall-sec", "--max-tokens", "--priority", "--wave",
    "--reason", "--sub", "--flag", "--host", "--port", "--question",
    "--question-file", "--notes-tail", "--term", "--inbox", "--category",
    "--name", "--title", "--description", "--description-file", "--difficulty",
    "--dist", "--tags", "--flag-regex", "--flag-prefix", "--meta", "--meta-file",
    "--interaction", "--subquestions", "--python-env", "--older-than-hours",
    "--unset", "--angle", "--max-workers", "--max-parallel-attempts",
    "--default-thinking", "--min-free-mem-mb", "--count", "--request",
    "--branch", "--timeout-sec", "--max-tokens-per-attempt",
}


def _strip_json_flag(argv: list[str]) -> list[str]:
    """Drop the documented `--json` flag (ctl stdout is always JSON)."""
    cleaned: list[str] = []
    expect_value = False
    for tok in argv:
        if expect_value:
            cleaned.append(tok)
            expect_value = False
            continue
        if tok == "--json":
            continue
        cleaned.append(tok)
        if tok in _CTL_VALUE_OPTIONS:
            expect_value = True
    return cleaned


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


def _command_name(args: argparse.Namespace) -> str:
    cmd = args.cmd
    if cmd == "policy":
        return f"policy-{args.policy_cmd}"
    if cmd == "target":
        return f"target-{args.target_cmd}"
    if cmd == "consult":
        return f"consult-{args.consult_cmd}"
    return cmd


def _is_mutating(args: argparse.Namespace) -> bool:
    cmd = args.cmd
    if cmd in READONLY_COMMANDS:
        return False
    if cmd == "policy":
        return args.policy_cmd == "set"
    if cmd == "target":
        return args.target_cmd in ("start", "stop")
    if cmd == "prune":
        return not bool(getattr(args, "dry_run", False))
    if cmd == "consult":
        # request writes request/pending files + status consult_request; ask writes responses (or pending)
        return True
    return True


def _args_to_audit(args: argparse.Namespace) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in vars(args).items():
        if k in ("cmd",):
            continue
        out[k] = v
    return out


def main(argv: list[str] | None = None) -> int:
    raw = _strip_json_flag(list(sys.argv[1:] if argv is None else argv))
    cleaned, top_config = _extract_config(raw)
    cfg = load_config(top_config)
    ensure_runtime_dirs(cfg)

    # schema/help --json always JSON.
    if cleaned and cleaned[0] in ("schema", "help"):
        return _emit(schema_document(), 0)

    # intake forwards arbitrary intake.py args (manual dispatch before argparse).
    if cleaned and cleaned[0] == "intake":
        payload, code = run_intake(cfg, top_config, cleaned[1:])
        _audit(cfg, "intake", {"argv": cleaned[1:]}, payload)
        return _emit(payload, code)

    ap = build_parser()
    try:
        args = ap.parse_args(cleaned)
    except CtlArgumentError as exc:
        return _emit({"ok": False, "action": "cli", "error": f"argument error: {exc}"}, 2)
    except SystemExit as exc:
        # --help text is handled by argparse; preserve conventional exit code.
        return int(exc.code or 0)

    mutating = _is_mutating(args)
    command_name = _command_name(args)
    payload: dict[str, Any]
    code = 0
    try:
        if args.cmd == "policy":
            handler = cmd_policy_get if args.policy_cmd == "get" else cmd_policy_set
            payload, code = handler(args, cfg)
        elif args.cmd in ("retry", "requeue"):
            payload, code = cmd_retry(args, cfg)
        elif args.cmd == "set":
            payload, code = cmd_set(args, cfg)
        elif args.cmd == "unblock":
            payload, code = cmd_unblock(args, cfg)
        elif args.cmd == "pause":
            payload, code = cmd_pause(args, cfg)
        elif args.cmd == "resume":
            payload, code = cmd_resume(args, cfg)
        elif args.cmd == "abandon":
            payload, code = cmd_abandon(args, cfg)
        elif args.cmd == "stop":
            payload, code = cmd_stop(args, cfg)
        elif args.cmd == "note":
            payload, code = cmd_note(args, cfg)
        elif args.cmd == "steer":
            payload, code = cmd_steer(args, cfg)
        elif args.cmd == "parallel":
            payload, code = cmd_parallel(args, cfg)
        elif args.cmd == "flag-result":
            payload, code = cmd_flag_result(args, cfg)
        elif args.cmd == "target-grant":
            payload, code = cmd_target_grant(args, cfg)
        elif args.cmd == "target-release":
            payload, code = cmd_target_release(args, cfg)
        elif args.cmd == "target":
            payload, code = cmd_target_helper(args, cfg)
        elif args.cmd == "status":
            payload, code = cmd_status(args, cfg)
        elif args.cmd == "doctor":
            payload, code = cmd_doctor(args, cfg)
        elif args.cmd == "prune":
            payload, code = cmd_prune(args, cfg)
        elif args.cmd == "consult":
            payload, code = cmd_consult(args, cfg, top_config)
        else:
            payload, code = _error(str(args.cmd), "unknown command")
    except Exception as exc:
        payload, code = _error(command_name, str(exc))

    if mutating:
        _audit(cfg, command_name, _args_to_audit(args), payload)
    return _emit(payload, code)


if __name__ == "__main__":
    raise SystemExit(main())
