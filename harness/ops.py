#!/usr/bin/env python3
"""Human/operator control-plane CLI for the CTF harness.

All commands print a single JSON document to stdout (except `pending`, which
prints a JSON list) so the dashboard or other automation can consume them
reliably. Status writes go through common.update_status (file lock + atomic
replace) so concurrent coordinator/worker writes stay consistent.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import time
from pathlib import Path
from typing import Any

from common import (
    DIFFICULTIES,
    append_activity,
    append_human_note,
    append_jsonl,
    append_knowledge,
    apply_flag_outcome_status,
    atomic_write_json,
    challenge_dir,
    cleanup_sandbox,
    compute_flag_progress,
    ensure_runtime_dirs,
    get_interaction,
    get_subquestions,
    clear_wrapup_request,
    clear_steer_state,
    artifact_slug,
    kill_orphan_worker_rpc_children,
    iter_challenge_status_paths,
    load_config,
    log_event,
    match_subquestion_id,
    normalize_flags,
    normalize_status,
    now_iso,
    path_cfg,
    read_status_path,
    sync_legacy_from_flags,
    target_present,
    update_status,
)
from coordinator import Coordinator, _pid_alive


def _emit(obj: Any, code: int = 0) -> int:
    print(json.dumps(obj, ensure_ascii=False, indent=2, default=str))
    return code


def _error(action: str, message: str, code: int = 2, **extra: Any) -> int:
    payload: dict[str, Any] = {"ok": False, "action": action, "error": message}
    payload.update(extra)
    return _emit(payload, code)


def _kill_pid_if_worker(
    coord: Coordinator,
    cid: str,
    pid: int,
    *,
    grace: float = 1.0,
    branch_id: str | None = None,
) -> dict[str, Any]:
    result: dict[str, Any] = {"pid": int(pid), "alive": _pid_alive(int(pid)), "matched": False, "killed": False}
    if not _pid_alive(int(pid)):
        return result
    matched = coord._pid_matches_worker(int(pid), cid, branch_id)
    result["matched"] = matched
    if not matched:
        return result
    try:
        pgid = os.getpgid(int(pid))
        use_group = pgid != os.getpgrp()
    except Exception:
        pgid = None
        use_group = False
    try:
        if use_group and pgid is not None:
            os.killpg(pgid, signal.SIGTERM)
        else:
            os.kill(int(pid), signal.SIGTERM)
        deadline = time.monotonic() + grace
        while _pid_alive(int(pid)) and time.monotonic() < deadline:
            time.sleep(0.05)
        if _pid_alive(int(pid)):
            if use_group and pgid is not None:
                os.killpg(pgid, signal.SIGKILL)
            else:
                os.kill(int(pid), signal.SIGKILL)
            time.sleep(0.05)
        result["killed"] = not _pid_alive(int(pid))
    except ProcessLookupError:
        result["killed"] = True
    except Exception as exc:
        result["kill_error"] = str(exc)
    return result


def cmd_target_grant(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    cid = args.challenge
    host = str(args.host or "").strip()
    if not host:
        return _error("target-grant", "--host is required")
    port_raw = args.port
    try:
        port: Any = int(port_raw)
    except (TypeError, ValueError):
        port = str(port_raw)
    if port in ("", None):
        return _error("target-grant", "--port is required")
    target = {"host": host, "port": port, "granted_at": now_iso(), "source": "ops"}
    outcome: dict[str, Any] = {}

    def mut(st: dict[str, Any]) -> None:
        st = normalize_status(st)
        st["target"] = target
        if isinstance(st.get("target_request"), dict):
            tr = dict(st["target_request"])
            tr["status"] = "granted"
            tr["granted_at"] = target["granted_at"]
            st["target_request"] = tr
        prev = st.get("status")
        if prev in ("waiting_target", "todo", "stuck"):
            st["status"] = "queued"
            st["finished_at"] = None
            st["last_error"] = None
            outcome["requeued"] = True
        else:
            outcome["requeued"] = False
        outcome["previous_status"] = prev

    try:
        updated = update_status(cfg, cid, mut)
    except FileNotFoundError:
        return _error("target-grant", f"unknown challenge: {cid}")

    req_file = challenge_dir(cfg, cid) / "target_request.json"
    if req_file.exists():
        try:
            req = json.loads(req_file.read_text(encoding="utf-8"))
            if isinstance(req, dict):
                req["status"] = "granted"
                req["granted_at"] = target["granted_at"]
                atomic_write_json(req_file, req)
        except Exception:
            pass
    append_activity(cfg, cid, "status", f"target granted {host}:{port}")
    log_event(cfg, "target_granted", challenge_id=cid, target=target, requeued=outcome.get("requeued"))
    return _emit(
        {
            "ok": True,
            "action": "target-grant",
            "challenge": cid,
            "target": target,
            "status": updated.get("status"),
            "previous_status": outcome.get("previous_status"),
            "requeued": bool(outcome.get("requeued")),
            "attempts": updated.get("attempts"),
        }
    )


def cmd_target_release(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    cid = args.challenge
    coord = Coordinator(cfg)
    lease_released = coord.release_container(cid)
    outcome: dict[str, Any] = {}

    def mut(st: dict[str, Any]) -> None:
        st = normalize_status(st)
        had_target = st.get("target") is not None
        st["target"] = None
        if isinstance(st.get("target_request"), dict) and st["target_request"].get("status") == "granted":
            tr = dict(st["target_request"])
            tr["status"] = "released"
            tr["released_at"] = now_iso()
            st["target_request"] = tr
        if st.get("status") == "queued":
            st["status"] = "waiting_target"
            st["last_error"] = "target released by operator"
            st["finished_at"] = None
        outcome["had_target"] = had_target
        outcome["status"] = st.get("status")

    try:
        updated = update_status(cfg, cid, mut)
    except FileNotFoundError:
        return _error("target-release", f"unknown challenge: {cid}")
    append_activity(cfg, cid, "status", "target released by operator")
    log_event(cfg, "target_released_by_ops", challenge_id=cid, lease_released=lease_released)
    return _emit(
        {
            "ok": True,
            "action": "target-release",
            "challenge": cid,
            "had_target": bool(outcome.get("had_target")),
            "lease_released": bool(lease_released),
            "target": updated.get("target"),
            "status": updated.get("status"),
        }
    )


def cmd_flag_result(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    cid = args.challenge
    if bool(args.ok) == bool(args.fail):
        return _error("flag-result", "exactly one of --ok or --fail is required")
    sub_raw = args.sub or "main"
    flag = str(args.flag or "").strip()
    if not flag:
        return _error("flag-result", "--flag is required")
    ok = bool(args.ok)
    reason = str(args.reason or ("platform confirmed" if ok else "platform rejected"))
    outcome: dict[str, Any] = {}

    def mut(st: dict[str, Any]) -> None:
        st = normalize_status(st)
        flags = normalize_flags(st)
        subs = get_subquestions(st)
        if subs:
            matched = match_subquestion_id(st, sub_raw)
            sid = matched if matched else str(sub_raw)
        else:
            sid = "main" if str(sub_raw).lower() == "main" else str(sub_raw)
        item = None
        for it in flags:
            if str(it.get("id")) == sid and it.get("flag") == flag:
                item = it
                break
        if item is None:
            for it in flags:
                if str(it.get("id")) == sid and not it.get("flag"):
                    item = it
                    break
        if item is None:
            item = {
                "id": sid,
                "name": sid,
                "flag": flag,
                "verified": False,
                "verified_at": None,
                "reason": None,
                "source": "platform",
            }
            # Use subquestion name when available.
            for sq in subs:
                if sq["id"] == sid:
                    item["name"] = sq.get("name") or sid
            flags.append(item)
        item["flag"] = flag
        ts = now_iso()
        if ok:
            item["verified"] = True
            item["verified_at"] = item.get("verified_at") or ts
            item["reason"] = "platform confirmed"
            item["source"] = item.get("source") or "platform"
            item["platform_verified"] = True
            item["platform_status"] = "ok"
            item["platform_checked_at"] = ts
            item.pop("needs_review", None)
            item.pop("review_reason", None)
            item["review_status"] = "confirmed"
        else:
            item["verified"] = False
            item["verified_at"] = None
            item["reason"] = f"platform rejected: {reason}"
            item["platform_verified"] = False
            item["platform_status"] = "fail"
            item["platform_checked_at"] = ts
            item.pop("needs_review", None)
            item.pop("review_reason", None)
            item["review_status"] = "rejected"
        st["flags"] = flags
        sync_legacy_from_flags(st)
        if ok:
            new_status = apply_flag_outcome_status(st)
            progress_now = compute_flag_progress(st)
            if new_status == "waiting_target" and progress_now["verified"] > 0:
                if progress_now["complete"]:
                    st["status"] = "solved"
                    st["last_error"] = None
                else:
                    st["status"] = "partial"
                    st["last_error"] = f"partial: {progress_now['progress']} subquestions verified"
                new_status = st["status"]
            if new_status in ("solved", "partial"):
                st["finished_at"] = st.get("finished_at") or ts
        else:
            new_status = apply_flag_outcome_status(st, stuck_reason=f"platform rejected flag {flag[:80]}")
            if new_status == "stuck":
                st["last_error"] = f"platform rejected flag for sub {sid}: {reason}"
                st["finished_at"] = ts
        progress = compute_flag_progress(st)
        st["flags_progress"] = {
            "verified": progress["verified"],
            "total": progress["total"],
            "complete": progress["complete"],
            "partial": progress["partial"],
            "progress": progress["progress"],
        }
        outcome.update(
            {
                "sub_id": sid,
                "verified": item.get("verified"),
                "reason": item.get("reason"),
                "status": st.get("status"),
                "progress": progress["progress"],
                "flag": flag,
            }
        )

    try:
        updated = update_status(cfg, cid, mut)
    except FileNotFoundError:
        return _error("flag-result", f"unknown challenge: {cid}")

    submission = {
        "ts": now_iso(),
        "challenge_id": cid,
        "category": updated.get("category"),
        "name": updated.get("name"),
        "sub_id": outcome.get("sub_id"),
        "flag": flag,
        "ok": ok,
        "result": "confirmed" if ok else "rejected",
        "reason": reason,
        "source": "platform",
    }
    append_jsonl(path_cfg(cfg, "state_dir") / "submissions.jsonl", submission)
    append_activity(
        cfg,
        cid,
        "flag",
        f"platform result {'OK' if ok else 'FAIL'} sub={outcome.get('sub_id')} flag={flag}",
    )
    log_event(
        cfg,
        "flag_submission_result",
        challenge_id=cid,
        sub_id=outcome.get("sub_id"),
        flag=flag,
        ok=ok,
        reason=reason,
        status=updated.get("status"),
    )
    return _emit(
        {
            "ok": True,
            "action": "flag-result",
            "challenge": cid,
            "submission": submission,
            "status": updated.get("status"),
            "progress": outcome.get("progress"),
            "flag_item": {
                "id": outcome.get("sub_id"),
                "flag": flag,
                "verified": outcome.get("verified"),
                "reason": outcome.get("reason"),
            },
        }
    )


def _stop_single_branch(
    cfg: dict[str, Any],
    coord: Coordinator,
    cid: str,
    branch_id: str,
    reason: str,
    *,
    terminal_status: str = "cancelled",
) -> dict[str, Any]:
    """Stop one isolated branch attempt and clean its runtime resources."""
    root_st = read_status_path(challenge_dir(cfg, cid) / "status.json") or {}
    rec = next(
        (
            b for b in (root_st.get("branches") or [])
            if isinstance(b, dict) and str(b.get("branch_id") or "") == branch_id
        ),
        None,
    )
    bst = read_status_path(challenge_dir(cfg, cid, branch_id) / "status.json") or {}
    pid = bst.get("worker_pid") or (rec.get("worker_pid") if rec else None)
    now = now_iso()
    # Mark terminal ops state BEFORE killing the worker so a concurrent
    # coordinator monitor/finalize or worker exit can never overwrite it.
    try:
        def bmut_pre(s: dict[str, Any]) -> None:
            s = normalize_status(s)
            s["status"] = terminal_status
            s["terminal_status"] = terminal_status
            s["terminal_source"] = "ops"
            s["stopped_by_ops"] = True
            s["stop_reason"] = reason
            s["phase"] = "finished"
            s["phase_since"] = now
            s["heartbeat_at"] = now
            s["finished_at"] = now
            s["last_error"] = reason
            s["wrapup"] = None
            s["wrapup_reason"] = None
        update_status(cfg, cid, bmut_pre, branch_id=branch_id)
    except Exception:
        pass

    def rmut_pre(s: dict[str, Any]) -> None:
        s = normalize_status(s)
        for b in s.get("branches") or []:
            if isinstance(b, dict) and str(b.get("branch_id") or "") == branch_id:
                b["status"] = terminal_status
                b["terminal_status"] = terminal_status
                b["terminal_source"] = "ops"
                b["stopped_by_ops"] = True
                b["stop_reason"] = reason
                b["phase"] = "finished"
                b["finished_at"] = now
                b["last_error"] = reason
    try:
        update_status(cfg, cid, rmut_pre)
    except Exception:
        pass

    kill_info: dict[str, Any] = {"pid": pid, "killed": False}
    if pid and _pid_alive(int(pid)):
        kill_info = _kill_pid_if_worker(coord, cid, int(pid), branch_id=branch_id)
    cleanup_sandbox(cfg, cid, force=True, branch_id=branch_id)
    coord._cleanup_branch_agent_dirs(cid, branch_id, bst)
    kill_orphan_worker_rpc_children(cfg, cid, branch_id=branch_id)
    clear_wrapup_request(cfg, cid, branch_id)
    clear_steer_state(cfg, cid, branch_id)
    attempt_no = int(bst.get("attempts") or 0)
    result_path, _res = coord.write_kill_result(
        cid,
        reason,
        returncode=None,
        extra={"attempt": attempt_no, "branch_id": branch_id} if attempt_no > 0 else {"branch_id": branch_id},
        branch_id=branch_id,
    )
    try:
        def bmut(s: dict[str, Any]) -> None:
            s = normalize_status(s)
            s["status"] = terminal_status
            s["terminal_status"] = terminal_status
            s["terminal_source"] = "ops"
            s["stopped_by_ops"] = True
            s["stop_reason"] = reason
            s["phase"] = "finished"
            s["phase_since"] = now
            s["heartbeat_at"] = now
            s["worker_pid"] = None
            s["finished_at"] = now
            s["last_error"] = reason
            s["last_result_file"] = str(result_path)
            s["wrapup"] = None
            s["wrapup_reason"] = None
        update_status(cfg, cid, bmut, branch_id=branch_id)
    except Exception:
        pass
    outcome: dict[str, Any] = {"status": terminal_status, "kill": kill_info, "result_file": str(result_path)}

    def rmut(s: dict[str, Any]) -> None:
        s = normalize_status(s)
        for b in s.get("branches") or []:
            if isinstance(b, dict) and str(b.get("branch_id") or "") == branch_id:
                b["status"] = terminal_status
                b["terminal_status"] = terminal_status
                b["terminal_source"] = "ops"
                b["stopped_by_ops"] = True
                b["stop_reason"] = reason
                b["phase"] = "finished"
                b["finished_at"] = now
                b["worker_pid"] = None
                b["last_error"] = reason
                b["result_file"] = str(result_path)
        coord._derive_root_from_branches_locked(s)
        if s.get("status") in ("stuck", "partial", "needs_review", "solved"):
            s["auto_retry_scheduled"] = False
            s["next_retry_at"] = None
        outcome["root_status"] = s.get("status")
    try:
        update_status(cfg, cid, rmut)
    except Exception:
        pass
    append_activity(cfg, cid, "status", f"branch {branch_id} {terminal_status}: {reason}", update=False, branch_id=branch_id)
    log_event(
        cfg,
        "branch_stopped_by_ops",
        challenge_id=cid,
        branch_id=branch_id,
        reason=reason,
        terminal_status=terminal_status,
        kill=kill_info,
    )
    return outcome


def _active_branch_ids(st: dict[str, Any], *, include_queued: bool = True) -> list[str]:
    out = []
    for b in st.get("branches") or []:
        if not isinstance(b, dict):
            continue
        status = str(b.get("status") or "")
        if status == "running" or (include_queued and status == "queued"):
            bid = str(b.get("branch_id") or "")
            if bid:
                out.append(bid)
    return out


def _cleanup_all_branches_for_ops(
    cfg: dict[str, Any], coord: Coordinator, cid: str, reason: str, terminal_status: str
) -> list[dict[str, Any]]:
    st = read_status_path(challenge_dir(cfg, cid) / "status.json") or {}
    results = []
    for bid in _active_branch_ids(st, include_queued=True):
        results.append(_stop_single_branch(cfg, coord, cid, bid, reason, terminal_status=terminal_status))
    # Also clean any branch status process left even if record was terminal.
    for b in st.get("branches") or []:
        if not isinstance(b, dict):
            continue
        bid = str(b.get("branch_id") or "")
        if not bid or str(b.get("status") or "") not in ("queued", "running"):
            continue
        bst = read_status_path(challenge_dir(cfg, cid, bid) / "status.json") or {}
        pid = bst.get("worker_pid")
        if pid and _pid_alive(int(pid)):
            _kill_pid_if_worker(coord, cid, int(pid), branch_id=bid)
        cleanup_sandbox(cfg, cid, force=True, branch_id=bid)
        clear_wrapup_request(cfg, cid, bid)
        clear_steer_state(cfg, cid, bid)
    return results


def cmd_stop(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    cid = args.challenge
    branch_arg = getattr(args, "branch", None)
    st = read_status_path(challenge_dir(cfg, cid) / "status.json")
    if st is None:
        return _error("stop", f"unknown challenge: {cid}")
    coord = Coordinator(cfg)
    reason = args.reason or "stopped by operator"
    previous = st.get("status")

    if branch_arg:
        rec = next(
            (
                b for b in (st.get("branches") or [])
                if isinstance(b, dict) and str(b.get("branch_id") or "") == str(branch_arg)
            ),
            None,
        )
        if rec is None:
            return _error("stop", f"unknown branch {branch_arg!r} for {cid}")
        branch_out = _stop_single_branch(
            cfg, coord, cid, str(branch_arg), reason, terminal_status="cancelled"
        )
        updated = read_status_path(challenge_dir(cfg, cid) / "status.json") or st
        return _emit(
            {
                "ok": True,
                "action": "stop",
                "challenge": cid,
                "branch": str(branch_arg),
                "previous_status": previous,
                "status": updated.get("status"),
                "branch_result": branch_out,
            }
        )

    active_branches = _active_branch_ids(st, include_queued=True)
    if active_branches:
        branch_results = []
        for bid in active_branches:
            branch_results.append(
                _stop_single_branch(cfg, coord, cid, bid, reason, terminal_status="cancelled")
            )
        updated = update_status(
            cfg,
            cid,
            lambda s: (
                s.__setitem__("status", "stuck" if s.get("status") not in ("solved", "abandoned") else s.get("status")),
                s.__setitem__("last_error", reason),
                s.__setitem__("finished_at", now_iso()),
                s.__setitem__("auto_retry_scheduled", False),
                s.__setitem__("next_retry_at", None),
            ),
        )
        append_activity(cfg, cid, "status", f"{reason} (all branches)", update=False)
        log_event(
            cfg,
            "worker_stopped_by_ops",
            challenge_id=cid,
            reason=reason,
            branches=active_branches,
            all_branches=True,
        )
        return _emit(
            {
                "ok": True,
                "action": "stop",
                "challenge": cid,
                "all_branches": True,
                "branches_stopped": active_branches,
                "branch_results": branch_results,
                "previous_status": previous,
                "status": updated.get("status"),
                "last_error": updated.get("last_error"),
            }
        )

    pid = st.get("worker_pid")
    kill_info: dict[str, Any] = {"pid": pid, "killed": False}
    if pid and _pid_alive(int(pid)):
        kill_info = _kill_pid_if_worker(coord, cid, int(pid))
    cleanup_sandbox(cfg, cid, force=True)
    coord.cleanup_agent_dir_for_status(cid, st)
    kill_orphan_worker_rpc_children(cfg, cid)
    clear_wrapup_request(cfg, cid)
    steer_cleaned = clear_steer_state(cfg, cid)
    attempt_no = int(st.get("attempts") or 0)
    result_path, _result_data = coord.write_kill_result(
        cid,
        reason,
        returncode=None,
        extra={"attempt": attempt_no} if attempt_no > 0 else None,
    )

    def mut(s: dict[str, Any]) -> None:
        s = normalize_status(s)
        s["status"] = "stuck"
        s["last_error"] = reason
        s["finished_at"] = now_iso()
        s["worker_pid"] = None
        s["container"] = None
        s["phase"] = "finished"
        s["phase_since"] = now_iso()
        s["heartbeat_at"] = now_iso()
        s["auto_retry_scheduled"] = False
        s["next_retry_at"] = None
        s["last_result_file"] = str(result_path)
        s["wrapup"] = None
        s["wrapup_reason"] = None
        s["steer_delivered_count"] = 0
        s["steer_last_delivered_at"] = None

    updated = update_status(cfg, cid, mut)
    coord._record_kill_attempt(cid, reason, result_path)
    coord.release_container(cid)
    append_activity(cfg, cid, "status", reason)
    log_event(
        cfg,
        "worker_stopped_by_ops",
        challenge_id=cid,
        reason=reason,
        kill=kill_info,
        result_file=str(result_path),
    )
    return _emit(
        {
            "ok": True,
            "action": "stop",
            "challenge": cid,
            "previous_status": previous,
            "status": updated.get("status"),
            "last_error": updated.get("last_error"),
            "kill": kill_info,
            "steer_state_cleaned": steer_cleaned,
        }
    )


def cmd_requeue(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    cid = args.challenge
    outcome: dict[str, Any] = {}
    model = getattr(args, "model", None)
    max_attempts = getattr(args, "max_attempts", None)
    max_wall_sec = getattr(args, "max_wall_sec", None)
    max_tokens = getattr(args, "max_tokens", None)
    wave = getattr(args, "wave", None)
    if max_attempts is not None and int(max_attempts) < 1:
        return _error("requeue", "--max-attempts must be >= 1")
    if max_wall_sec is not None and float(max_wall_sec) < 0:
        return _error("requeue", "--max-wall-sec must be >= 0")
    if max_tokens is not None and int(max_tokens) < 0:
        return _error("requeue", "--max-tokens must be >= 0")
    if wave is not None and int(wave) not in (1, 2, 3):
        return _error("requeue", "--wave must be 1, 2 or 3")

    st_before = read_status_path(challenge_dir(cfg, cid) / "status.json")
    if st_before is None:
        return _error("requeue", f"unknown challenge: {cid}")
    coord = Coordinator(cfg)
    branch_ids_before = _active_branch_ids(st_before, include_queued=True)
    for bid in branch_ids_before:
        _stop_single_branch(cfg, coord, cid, bid, "cleared by operator requeue", terminal_status="cancelled")
    branch_state_cleaned = {
        "stopped_branches": branch_ids_before,
        "cleared_branch_records": bool(st_before.get("branches")),
    }

    def mut(st: dict[str, Any]) -> None:
        st = normalize_status(st)
        outcome["previous_status"] = st.get("status")
        st["status"] = "queued"
        st["branches"] = []
        st["fanout_attempts_total"] = 0
        st["worker_pid"] = None
        st["container"] = None
        st["finished_at"] = None
        st["auto_retry_scheduled"] = False
        st["next_retry_at"] = None
        st["retry_source"] = None
        st["auto_retry_exhausted"] = False
        st["consult_retry"] = False
        st["blocked_reason"] = None
        st["blocked_at"] = None
        st["last_attempt_source"] = "manual_requeue"
        st["wrapup"] = None
        st["wrapup_reason"] = None
        st["steer_delivered_count"] = 0
        st["steer_last_delivered_at"] = None
        st.pop("paused", None)
        st.pop("paused_at", None)
        if args.thinking:
            st["thinking"] = str(args.thinking)
        if args.priority is not None:
            st["priority"] = int(args.priority)
        if model is not None and str(model).strip():
            st["model"] = str(model).strip()
        if wave is not None:
            st["wave"] = int(wave)
        meta = st.get("metadata") if isinstance(st.get("metadata"), dict) else {}
        meta = dict(meta)
        if max_attempts is not None:
            meta["max_attempts"] = int(max_attempts)
            st["max_attempts"] = int(max_attempts)
        if max_wall_sec is not None:
            meta["max_wall_sec"] = float(max_wall_sec)
        if max_tokens is not None:
            meta["max_tokens_per_attempt"] = int(max_tokens)
        st["metadata"] = meta
        outcome.update(
            {
                "model": st.get("model"),
                "max_attempts": meta.get("max_attempts"),
                "max_wall_sec": meta.get("max_wall_sec"),
                "max_tokens_per_attempt": meta.get("max_tokens_per_attempt"),
                "wave": st.get("wave"),
            }
        )

    try:
        updated = update_status(cfg, cid, mut)
    except FileNotFoundError:
        return _error("requeue", f"unknown challenge: {cid}")
    clear_wrapup_request(cfg, cid)
    steer_cleaned = clear_steer_state(cfg, cid)
    append_activity(
        cfg,
        cid,
        "status",
        f"requeued by operator thinking={updated.get('thinking')} priority={updated.get('priority')}",
    )
    log_event(
        cfg,
        "challenge_requeued",
        challenge_id=cid,
        reason="ops_requeue",
        thinking=updated.get("thinking"),
        priority=updated.get("priority"),
    )
    return _emit(
        {
            "ok": True,
            "action": "requeue",
            "challenge": cid,
            "previous_status": outcome.get("previous_status"),
            "status": updated.get("status"),
            "attempts": updated.get("attempts"),
            "attempt_history_count": len(updated.get("attempt_history") or []),
            "auto_retry_scheduled": updated.get("auto_retry_scheduled"),
            "next_retry_at": updated.get("next_retry_at"),
            "consult_extra_attempts_left": updated.get("consult_extra_attempts_left"),
            "thinking": updated.get("thinking"),
            "priority": updated.get("priority"),
            "model": updated.get("model"),
            "wave": updated.get("wave"),
            "overrides": {
                "max_attempts": outcome.get("max_attempts"),
                "max_wall_sec": outcome.get("max_wall_sec"),
                "max_tokens_per_attempt": outcome.get("max_tokens_per_attempt"),
            },
            "steer_state_cleaned": steer_cleaned,
            "branch_state_cleaned": branch_state_cleaned,
        }
    )


def cmd_note(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    cid = args.challenge
    text = str(args.text or "").strip()
    if not text:
        return _error("note", "--text is required")
    if read_status_path(challenge_dir(cfg, cid) / "status.json") is None:
        return _error("note", f"unknown challenge: {cid}")
    line = append_human_note(cfg, cid, text, marker="[human]")
    try:
        append_knowledge(
            cfg,
            cid,
            "human_note",
            text,
            summary=text[:300],
            source="[human]",
            branch_id=None,
            evidence="ctl/ops note",
        )
    except Exception:
        pass
    log_event(cfg, "human_note", challenge_id=cid, text=text[:500])
    return _emit(
        {
            "ok": True,
            "action": "note",
            "challenge": cid,
            "line": line.strip(),
            "notes_file": str(challenge_dir(cfg, cid) / "notes.md"),
            "knowledge_file": str(challenge_dir(cfg, cid) / "knowledge.md"),
        }
    )


def cmd_abandon(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    cid = args.challenge
    st = read_status_path(challenge_dir(cfg, cid) / "status.json")
    if st is None:
        return _error("abandon", f"unknown challenge: {cid}")
    coord = Coordinator(cfg)
    kill_info: dict[str, Any] = {"pid": st.get("worker_pid"), "killed": False}
    pid = st.get("worker_pid")
    if pid and _pid_alive(int(pid)):
        kill_info = _kill_pid_if_worker(coord, cid, int(pid))
    reason = args.reason or "abandoned by operator"
    branch_results = [
        _stop_single_branch(cfg, coord, cid, bid, reason, terminal_status="abandoned")
        for bid in _active_branch_ids(st, include_queued=True)
    ]
    cleanup_sandbox(cfg, cid, force=True)
    coord.cleanup_agent_dir_for_status(cid, st)
    kill_orphan_worker_rpc_children(cfg, cid)
    clear_wrapup_request(cfg, cid)
    steer_cleaned = clear_steer_state(cfg, cid)
    result_path, _result_data = coord.write_kill_result(cid, reason, returncode=None)

    def mut(s: dict[str, Any]) -> None:
        s = normalize_status(s)
        s["status"] = "abandoned"
        s["last_error"] = reason
        s["finished_at"] = now_iso()
        s["worker_pid"] = None
        s["container"] = None
        s["phase"] = "finished"
        s["phase_since"] = now_iso()
        s["heartbeat_at"] = now_iso()
        s["auto_retry_scheduled"] = False
        s["next_retry_at"] = None
        s["retry_source"] = None
        s["last_result_file"] = str(result_path)
        s["wrapup"] = None
        s["wrapup_reason"] = None
        s["steer_delivered_count"] = 0
        s["steer_last_delivered_at"] = None
        for b in s.get("branches") or []:
            if isinstance(b, dict) and str(b.get("status") or "") in ("queued", "running"):
                b["status"] = "abandoned"
                b["finished_at"] = now_iso()

    updated = update_status(cfg, cid, mut)
    coord.release_container(cid)
    append_activity(cfg, cid, "status", reason)
    log_event(cfg, "challenge_abandoned", challenge_id=cid, reason=reason)
    return _emit(
        {
            "ok": True,
            "action": "abandon",
            "challenge": cid,
            "status": updated.get("status"),
            "last_error": updated.get("last_error"),
            "kill": kill_info,
            "steer_state_cleaned": steer_cleaned,
            "branch_results": branch_results,
        }
    )


def cmd_set(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    cid = args.challenge
    max_wall_sec = getattr(args, "max_wall_sec", None)
    timeout_sec = getattr(args, "timeout_sec", None)
    max_tokens = getattr(args, "max_tokens_per_attempt", None)
    if max_tokens is None:
        max_tokens = getattr(args, "max_tokens", None)
    max_attempts = getattr(args, "max_attempts", None)
    thinking = getattr(args, "thinking", None)
    model = getattr(args, "model", None)
    provided = any(
        v is not None
        for v in (
            args.wave,
            args.difficulty,
            args.priority,
            max_wall_sec,
            timeout_sec,
            max_tokens,
            max_attempts,
            thinking,
            model,
        )
    )
    if not provided:
        return _error(
            "set",
            "provide at least one of --wave/--difficulty/--priority/--max-wall-sec/"
            "--timeout-sec/--max-tokens-per-attempt/--max-attempts/--thinking/--model",
        )
    if args.wave is not None and args.wave not in (1, 2, 3):
        return _error("set", "--wave must be 1, 2 or 3")
    if args.difficulty is not None and args.difficulty not in DIFFICULTIES:
        return _error("set", f"--difficulty must be one of {DIFFICULTIES}")
    if max_wall_sec is not None and float(max_wall_sec) < 0:
        return _error("set", "--max-wall-sec must be >= 0")
    if timeout_sec is not None and float(timeout_sec) < 0:
        return _error("set", "--timeout-sec must be >= 0")
    if max_tokens is not None and int(max_tokens) < 0:
        return _error("set", "--max-tokens-per-attempt must be >= 0")
    if max_attempts is not None and int(max_attempts) < 1:
        return _error("set", "--max-attempts must be >= 1")
    if thinking is not None and not str(thinking).strip():
        return _error("set", "--thinking must be non-empty")
    if model is not None and not str(model).strip():
        return _error("set", "--model must be non-empty")
    outcome: dict[str, Any] = {}

    def mut(st: dict[str, Any]) -> None:
        st = normalize_status(st)
        if args.wave is not None:
            st["wave"] = int(args.wave)
        if args.difficulty is not None:
            st["difficulty"] = str(args.difficulty)
        if args.priority is not None:
            st["priority"] = int(args.priority)
        if thinking is not None:
            st["thinking"] = str(thinking).strip()
        if model is not None:
            st["model"] = str(model).strip()
        meta = dict(st.get("metadata") or {}) if isinstance(st.get("metadata"), dict) else {}
        if max_attempts is not None:
            meta["max_attempts"] = int(max_attempts)
            st["max_attempts"] = int(max_attempts)
        if max_wall_sec is not None:
            meta["max_wall_sec"] = float(max_wall_sec)
        if timeout_sec is not None:
            meta["timeout_sec"] = float(timeout_sec)
        if max_tokens is not None:
            meta["max_tokens_per_attempt"] = int(max_tokens)
        st["metadata"] = meta
        outcome.update(
            {
                "wave": st.get("wave"),
                "difficulty": st.get("difficulty"),
                "priority": st.get("priority"),
                "max_wall_sec": meta.get("max_wall_sec"),
                "timeout_sec": meta.get("timeout_sec"),
                "max_tokens_per_attempt": meta.get("max_tokens_per_attempt"),
                "max_attempts": meta.get("max_attempts"),
                "thinking": st.get("thinking"),
                "model": st.get("model"),
            }
        )

    try:
        updated = update_status(cfg, cid, mut)
    except FileNotFoundError:
        return _error("set", f"unknown challenge: {cid}")
    log_event(cfg, "challenge_updated_by_ops", challenge_id=cid, **outcome)
    changed = ", ".join(f"{k}={v}" for k, v in outcome.items() if v is not None)
    append_activity(cfg, cid, "status", f"metadata updated {changed}")
    return _emit(
        {
            "ok": True,
            "action": "set",
            "challenge": cid,
            "status": updated.get("status"),
            **outcome,
        }
    )


def cmd_unblock(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    """Operator/supervisor recovery: move a blocked challenge back to queued."""
    cid = args.challenge
    st_before = read_status_path(challenge_dir(cfg, cid) / "status.json")
    if st_before is None:
        return _error("unblock", f"unknown challenge: {cid}")
    if str(st_before.get("status") or "") != "blocked" and not bool(getattr(args, "force", False)):
        return _error(
            "unblock",
            f"challenge {cid} is not blocked (status={st_before.get('status')}); use requeue --force or unblock --force",
        )
    coord = Coordinator(cfg)
    branch_ids = _active_branch_ids(st_before, include_queued=True)
    for bid in branch_ids:
        _stop_single_branch(cfg, coord, cid, bid, "cleared by operator unblock", terminal_status="cancelled")
    previous: dict[str, Any] = {}
    reason = getattr(args, "reason", None) or "operator unblock"

    def mut(s: dict[str, Any]) -> None:
        s = normalize_status(s)
        previous["status"] = s.get("status")
        previous["blocked_reason"] = s.get("blocked_reason")
        hist = [h for h in (s.get("blocked_history") or []) if isinstance(h, dict)]
        if previous["status"] == "blocked" or previous.get("blocked_reason"):
            hist.append(
                {
                    "ts": now_iso(),
                    "blocked_reason": previous.get("blocked_reason"),
                    "last_error": s.get("last_error"),
                    "unblocked_by": "ops_unblock",
                    "reason": reason,
                }
            )
        s["blocked_history"] = hist[-20:]
        s["status"] = "queued"
        s["worker_pid"] = None
        s["container"] = None
        s["finished_at"] = None
        s["auto_retry_scheduled"] = False
        s["next_retry_at"] = None
        s["retry_source"] = None
        s["auto_retry_exhausted"] = False
        s["consult_retry"] = False
        s["blocked_reason"] = None
        s["blocked_at"] = None
        s["last_attempt_source"] = "manual_unblock"
        s["last_error"] = None
        s.pop("paused", None)
        s.pop("paused_at", None)
        for b in s.get("branches") or []:
            if isinstance(b, dict) and str(b.get("status") or "") in ("blocked", "queued", "running"):
                b["status"] = "cancelled"
                b["finished_at"] = now_iso()
        s["branches"] = []
        s["fanout_attempts_total"] = 0

    try:
        updated = update_status(cfg, cid, mut)
    except FileNotFoundError:
        return _error("unblock", f"unknown challenge: {cid}")
    clear_wrapup_request(cfg, cid)
    try:
        clear_steer_state(cfg, cid)
    except Exception:
        pass
    append_activity(cfg, cid, "status", f"unblocked by operator reason={reason}")
    log_event(
        cfg,
        "challenge_unblocked",
        challenge_id=cid,
        previous_status=previous.get("status"),
        blocked_reason=previous.get("blocked_reason"),
        reason=reason,
    )
    return _emit(
        {
            "ok": True,
            "action": "unblock",
            "challenge": cid,
            "previous_status": previous.get("status"),
            "previous_blocked_reason": previous.get("blocked_reason"),
            "status": updated.get("status"),
            "blocked_reason": updated.get("blocked_reason"),
            "attempts": updated.get("attempts"),
            "note": "blocked challenge requeued; operator may also add note/steer or adjust with ctl set",
        }
    )


def cmd_pending(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    items: list[dict[str, Any]] = []
    for path in iter_challenge_status_paths(cfg):
        st = read_status_path(path)
        if not st:
            continue
        cid = st.get("id") or f"{path.parent.parent.name}/{path.parent.name}"
        status = st.get("status")
        if status == "abandoned":
            continue
        cdir = path.parent
        if status == "waiting_target":
            req = st.get("target_request")
            if not isinstance(req, dict):
                req_file = cdir / "target_request.json"
                if req_file.exists():
                    try:
                        req = json.loads(req_file.read_text(encoding="utf-8"))
                    except Exception:
                        req = None
            if not isinstance(req, dict):
                req = {}
            items.append(
                {
                    "type": "waiting_target",
                    "challenge_id": cid,
                    "title": st.get("title"),
                    "hypothesis": req.get("hypothesis") or st.get("last_summary") or "",
                    "requested_at": req.get("requested_at") or req.get("ts"),
                    "last_error": st.get("last_error"),
                    "interaction": get_interaction(st),
                }
            )
        flags = normalize_flags(st)
        for item in flags:
            if not item.get("flag"):
                continue
            if status == "needs_review" and item.get("needs_review") and item.get("platform_verified") is not True:
                continue
            if item.get("verified") and item.get("platform_verified") is not True:
                items.append(
                    {
                        "type": "pending_flag_submission",
                        "challenge_id": cid,
                        "title": st.get("title"),
                        "sub_id": item.get("id"),
                        "name": item.get("name"),
                        "flag": item.get("flag"),
                        "verified": True,
                        "verified_at": item.get("verified_at"),
                        "source": item.get("source"),
                        "status": status,
                    }
                )
        if status == "needs_review":
            review_items = [
                item
                for item in flags
                if item.get("flag") and item.get("needs_review")
            ] or [item for item in flags if item.get("flag")]
            for item in review_items:
                items.append(
                    {
                        "type": "needs_review",
                        "challenge_id": cid,
                        "title": st.get("title"),
                        "sub_id": item.get("id"),
                        "name": item.get("name"),
                        "flag": item.get("flag"),
                        "confidence": item.get("flag_confidence") or item.get("confidence"),
                        "evidence": item.get("evidence"),
                        "reason": item.get("review_reason") or st.get("last_error"),
                        "last_error": st.get("last_error"),
                        "status": status,
                        "needs_human": True,
                    }
                )
        if status == "blocked":
            items.append(
                {
                    "type": "blocked",
                    "challenge_id": cid,
                    "title": st.get("title"),
                    "blocked_reason": st.get("blocked_reason"),
                    "last_error": st.get("last_error"),
                    "last_summary": st.get("last_summary"),
                    "last_next_steps": st.get("last_next_steps"),
                    "attempts": st.get("attempts"),
                    "finished_at": st.get("finished_at"),
                    "interaction": get_interaction(st),
                    "last_failure_type": st.get("last_failure_type"),
                    "needs_human": True,
                    "auto_retry_scheduled": False,
                    "suggestion": (
                        f"blocked by missing required runtime data/service/oracle; inspect evidence then "
                        f"fix attachments/target and ctl unblock {cid} or ctl requeue {cid} (or abandon)"
                    ),
                }
            )
        if status == "stuck":
            auto_scheduled = bool(st.get("auto_retry_scheduled"))
            items.append(
                {
                    "type": "stuck",
                    "challenge_id": cid,
                    "title": st.get("title"),
                    "last_error": st.get("last_error"),
                    "last_summary": st.get("last_summary"),
                    "last_next_steps": st.get("last_next_steps"),
                    "attempts": st.get("attempts"),
                    "finished_at": st.get("finished_at"),
                    "interaction": get_interaction(st),
                    "last_failure_type": st.get("last_failure_type"),
                    "infra_failures": st.get("infra_failures"),
                    "auto_retry_scheduled": auto_scheduled,
                    "next_retry_at": st.get("next_retry_at") if auto_scheduled else None,
                    "needs_human": not auto_scheduled,
                    "branches": [
                        {
                            "branch_id": b.get("branch_id"),
                            "status": b.get("status"),
                            "consultant": b.get("consultant"),
                            "model": b.get("model"),
                            "strategy": b.get("strategy"),
                            "last_error": b.get("last_error"),
                        }
                        for b in (st.get("branches") or [])
                        if isinstance(b, dict)
                    ],
                }
            )
    print(json.dumps(items, ensure_ascii=False, indent=2, default=str))
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="CTF harness operator control-plane CLI")
    ap.add_argument("--config", default=None)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("target-grant", help="grant a remote target address and requeue")
    p.add_argument("--challenge", required=True)
    p.add_argument("--host", required=True)
    p.add_argument("--port", required=True)
    p.add_argument("--config", default=None)

    p = sub.add_parser("target-release", help="release/remove a granted target address")
    p.add_argument("--challenge", required=True)
    p.add_argument("--config", default=None)

    p = sub.add_parser("flag-result", help="record platform flag submission result")
    p.add_argument("--challenge", required=True)
    p.add_argument("--sub", default="main")
    p.add_argument("--flag", required=True)
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--ok", action="store_true")
    g.add_argument("--fail", action="store_true")
    p.add_argument("--reason", default=None)
    p.add_argument("--config", default=None)

    p = sub.add_parser("stop", help="stop current worker/branches and mark stuck/cancelled")
    p.add_argument("--challenge", required=True)
    p.add_argument("--branch", default=None, help="stop one isolated branch id (omit to stop all branches/main)")
    p.add_argument("--reason", default=None)
    p.add_argument("--config", default=None)

    p = sub.add_parser("requeue", help="requeue a challenge")
    p.add_argument("--challenge", required=True)
    p.add_argument("--thinking", default=None)
    p.add_argument("--model", default=None)
    p.add_argument("--max-attempts", type=int, default=None)
    p.add_argument("--max-wall-sec", type=float, default=None)
    p.add_argument("--max-tokens", type=int, default=None)
    p.add_argument("--priority", type=int, default=None)
    p.add_argument("--wave", type=int, default=None)
    p.add_argument("--config", default=None)

    p = sub.add_parser("note", help="append a human note to notes.md")
    p.add_argument("--challenge", required=True)
    p.add_argument("--text", required=True)
    p.add_argument("--config", default=None)

    p = sub.add_parser("abandon", help="mark abandoned (never scheduled again)")
    p.add_argument("--challenge", required=True)
    p.add_argument("--reason", default=None)
    p.add_argument("--config", default=None)

    p = sub.add_parser("set", help="update challenge metadata/scheduling parameters")
    p.add_argument("--challenge", required=True)
    p.add_argument("--wave", type=int, default=None)
    p.add_argument("--difficulty", default=None)
    p.add_argument("--priority", type=int, default=None)
    p.add_argument("--max-wall-sec", type=float, default=None)
    p.add_argument("--timeout-sec", type=float, default=None)
    p.add_argument("--max-tokens-per-attempt", "--max-tokens", dest="max_tokens_per_attempt", type=int, default=None)
    p.add_argument("--max-attempts", type=int, default=None)
    p.add_argument("--thinking", default=None)
    p.add_argument("--model", default=None)
    p.add_argument("--config", default=None)

    p = sub.add_parser("unblock", help="recover a blocked challenge to queued")
    p.add_argument("--challenge", required=True)
    p.add_argument("--reason", default=None)
    p.add_argument("--force", action="store_true", default=False)
    p.add_argument("--config", default=None)

    p = sub.add_parser("pending", help="list items needing operator attention (JSON list)")
    p.add_argument("--config", default=None)
    return ap


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    top_config = None
    for i, tok in enumerate(argv):
        if tok == "--config" and i + 1 < len(argv):
            top_config = argv[i + 1]
            break
    ap = build_parser()
    args = ap.parse_args(argv)
    cfg = load_config(top_config or getattr(args, "config", None))
    ensure_runtime_dirs(cfg)
    handlers = {
        "target-grant": cmd_target_grant,
        "target-release": cmd_target_release,
        "flag-result": cmd_flag_result,
        "stop": cmd_stop,
        "requeue": cmd_requeue,
        "note": cmd_note,
        "abandon": cmd_abandon,
        "set": cmd_set,
        "unblock": cmd_unblock,
        "pending": cmd_pending,
    }
    handler = handlers.get(args.cmd)
    if handler is None:
        return _error(str(args.cmd), "unknown command")
    try:
        return handler(args, cfg)
    except Exception as exc:
        return _error(args.cmd, str(exc))


if __name__ == "__main__":
    raise SystemExit(main())
