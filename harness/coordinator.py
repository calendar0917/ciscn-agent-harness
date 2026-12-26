#!/usr/bin/env python3
"""Deterministic event-loop coordinator for the CTF agent harness.

Responsibilities:
  - disk-state scheduling (challenges/*/*/status.json)
  - per-challenge worker sandbox subprocess lifecycle + timeouts + stall/budget stop-loss
  - remote target lease pool (SQLite, max 2 slots, expiry) — legacy "container" names kept
  - multi-flag format verification + append-only ledger (state/flags.jsonl)
  - orphan worker adoption / graceful shutdown
  - CLI status board and target acquire/release commands for workers
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import signal
import sqlite3
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from common import (
    active_wave,
    append_activity,
    apply_policy_to_config,
    append_human_note,
    append_jsonl,
    atomic_write_json,
    challenge_dir,
    classify_failure,
    clear_wrapup_request,
    write_wrapup_request,
    kill_orphan_worker_rpc_children,
    INFRA_FAILURE_TYPES,
    cleanup_agent_dir_path,
    cleanup_orphan_sandboxes,
    cleanup_sandbox,
    compute_flag_progress,
    detect_flag_wrapping,
    effective_budget,
    effective_max_attempts,
    ensure_runtime_dirs,
    extract_rejected_flags,
    get_interaction,
    get_subquestions,
    inspect_activity,
    iter_challenge_status_paths,
    load_config,
    log_event,
    match_subquestion_id,
    normalize_evidence,
    normalize_flag_confidence,
    normalize_flags,
    normalize_status,
    now_iso,
    now_ts,
    parse_iso,
    path_cfg,
    read_disk_free_mb,
    read_jsonl,
    read_meminfo_available_mb,
    resolve_attempt_limits,
    resolve_wrapup_limits,
    read_status_path,
    select_attempt_model,
    select_attempt_thinking,
    slug_of,
    sync_legacy_from_flags,
    target_present,
    update_status,
    upsert_attempt_history,
    usage_total,
    verify_flag_format,
    default_sub_id,
    InstanceLock,
    InstanceLockError,
    read_instance_lock_info,
)

HARNESS_DIR = Path(__file__).resolve().parent
WORKER_SCRIPT = HARNESS_DIR / "worker.py"
CONSULT_SCRIPT = HARNESS_DIR / "consult.py"


def _norm_path_key_consult(value: Any) -> str:
    try:
        return str(Path(str(value)).resolve())
    except Exception:
        return str(value or "")


def _pid_alive(pid: int | None) -> bool:
    if not pid:
        return False
    try:
        p = int(pid)
        os.kill(p, 0)
    except (ProcessLookupError, PermissionError, ValueError):
        return False
    try:
        stat = Path(f"/proc/{p}/stat").read_text()
        state = stat[stat.rfind(")") + 2 :].split()[0]
        if state == "Z":
            return False
    except Exception:
        pass
    return True


def _proc_cmdline(pid: int) -> list[str]:
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
        parts = [p.decode("utf-8", "replace") for p in raw.split(b"\x00") if p]
        return parts
    except Exception:
        return []


def _proc_cwd(pid: int) -> str | None:
    try:
        return os.readlink(f"/proc/{pid}/cwd")
    except Exception:
        return None


class AdoptedProc:
    """Popen-like wrapper for a live orphan worker process not spawned by us."""

    def __init__(self, pid: int):
        self.pid = int(pid)

    def poll(self) -> int | None:
        return None if _pid_alive(self.pid) else 0

    def wait(self, timeout: float | None = None) -> int:
        deadline = None if timeout is None else time.monotonic() + timeout
        while _pid_alive(self.pid):
            if deadline is not None and time.monotonic() > deadline:
                raise subprocess.TimeoutExpired(cmd="adopted", timeout=timeout or 0)
            time.sleep(0.05)
        return 0

    def kill(self) -> None:
        try:
            os.kill(self.pid, signal.SIGKILL)
        except Exception:
            pass


class Coordinator:
    def __init__(self, cfg: dict[str, Any], *, config_path: str | None = None):
        self.cfg = cfg
        # Always hand workers/consult an absolute config path: workers are
        # spawned with cwd=harness/, so a relative path passed on the CLI
        # (e.g. --config benchmark/.../config.toml) would otherwise resolve
        # relative to harness/ and fail to load in the worker process.
        if config_path:
            self.config_path = str(Path(config_path).resolve())
        else:
            self.config_path = cfg.get("_config_path")
        ensure_runtime_dirs(cfg)
        self._policy_state: dict[str, Any] | None = None
        self._policy_error_logged: str | None = None
        self._policy_paused_logged = False
        self.refresh_policy(log_change=False)
        self.state_dir = path_cfg(cfg, "state_dir")
        self.db_path = self.state_dir / "harness.db"
        self.children: dict[str, dict[str, Any]] = {}
        self._stop_requested = False
        self._last_mem_check = 0.0
        self._mem_available_mb_cache: float | None = None
        self._mem_low_state = False
        self._mem_blocked_last_schedule = False
        self._last_disk_check = 0.0
        self._disk_free_mb_cache: float | None = None
        self._disk_low_state = False
        self._disk_blocked_last_schedule = False
        self._init_db()

    # ---------- retry / strategy / consult helpers ----------
    def refresh_policy(self, *, log_change: bool = True) -> dict[str, Any]:
        """Reload state/policy.json and overlay it onto the in-memory config.

        Called at Coordinator startup and at the start of every schedule round
        so ctl policy edits take effect on the next round without restarting.
        pause_all only blocks new spawns; running workers are never interrupted.
        """
        info = apply_policy_to_config(self.cfg, strict=False)
        err = info.get("error")
        if err:
            if self._policy_error_logged != err:
                self._policy_error_logged = err
                try:
                    log_event(
                        self.cfg,
                        "policy_invalid",
                        error=err,
                        path=info.get("path"),
                    )
                except Exception:
                    pass
        else:
            self._policy_error_logged = None
        eff = dict(info.get("effective") or {})
        if log_change and self._policy_state is not None and eff != self._policy_state:
            try:
                log_event(
                    self.cfg,
                    "policy_reloaded",
                    effective=eff,
                    overrides=info.get("overrides") or {},
                    path=info.get("path"),
                )
            except Exception:
                pass
        self._policy_state = eff
        return info

    def _sched_cfg(self) -> dict[str, Any]:
        return self.cfg.get("scheduling") or {}

    def auto_retry_enabled(self) -> bool:
        return bool(self._sched_cfg().get("auto_retry", True))

    def max_infra_retries(self) -> int:
        try:
            return max(0, int(self._sched_cfg().get("max_infra_retries", 2)))
        except (TypeError, ValueError):
            return 2

    CONSULT_NEW_KEYS = (
        "auto_on_attempt_failure",
        "first_consult_after_failed_attempts",
        "failed_attempts_between_consults",
        "max_consult_rounds",
        "extra_attempts_per_consult",
    )

    def consult_policy(self) -> dict[str, Any]:
        """Resolve legacy vs multi-round consult escalation policy.

        Compatibility rule: a config with none of the new keys keeps the legacy
        auto_on_exhausted / consult_extra_attempts single-escalation behavior.
        Once any new key is present, auto_on_attempt_failure (default true)
        controls the multi-round policy and the numeric keys use documented
        defaults (first=1, between=1, max_rounds=3, extra=1 or legacy extra).
        """
        c = self.cfg.get("consult") or {}
        has_new = any(k in c for k in self.CONSULT_NEW_KEYS)
        if not has_new:
            try:
                legacy_extra = max(0, int(c.get("consult_extra_attempts", 1)))
            except (TypeError, ValueError):
                legacy_extra = 1
            return {
                "mode": "legacy",
                "enabled": bool(c.get("auto_on_exhausted", True)),
                "extra_attempts": legacy_extra,
                "max_rounds": 1,
                "first": 1,
                "between": 1,
            }

        def _int(key: str, default: int) -> int:
            try:
                return max(0, int(c.get(key, default)))
            except (TypeError, ValueError):
                return default

        extra_default = c.get("consult_extra_attempts", 1)
        try:
            extra = max(0, int(c.get("extra_attempts_per_consult", extra_default)))
        except (TypeError, ValueError):
            extra = 1
        return {
            "mode": "rounds",
            "enabled": bool(c.get("auto_on_attempt_failure", True)),
            "first": max(1, _int("first_consult_after_failed_attempts", 1)),
            "between": max(1, _int("failed_attempts_between_consults", 1)),
            "max_rounds": _int("max_consult_rounds", 3),
            "extra_attempts": extra,
        }

    def consult_auto_enabled(self) -> bool:
        return bool(self.consult_policy().get("enabled"))

    def consult_extra_attempts(self) -> int:
        return int(self.consult_policy().get("extra_attempts", 1))

    def _retry_needs_extra_attempt(self, st: dict[str, Any], retry_reason: str) -> bool:
        if retry_reason != "consult_retry":
            return False
        return self._normal_attempt_failures(st) >= self.effective_max_attempts(st)

    def _history_entries(self, st: dict[str, Any]) -> list[dict[str, Any]]:
        hist = st.get("attempt_history")
        if not isinstance(hist, list):
            return []
        out = []
        for e in hist:
            if isinstance(e, dict):
                out.append(e)
        return sorted(out, key=lambda e: int(e.get("attempt") or 0))

    def _normal_attempt_failures(self, st: dict[str, Any]) -> int:
        entries = [
            e for e in self._history_entries(st)
            if str(e.get("status") or "") != "running"
            and not (not e.get("finished_at") and not e.get("failure_type"))
        ]
        # Legacy statuses (pre-attempt_history) can have attempts=N without
        # matching history entries. Never undercount the quota from an
        # incomplete history; attempts/infra_failures is the floor.
        try:
            infra = max(0, int(st.get("infra_failures") or 0))
        except (TypeError, ValueError):
            infra = 0
        from_attempts = max(0, int(st.get("attempts") or 0) - infra)
        from_history = sum(
            1 for e in entries if str(e.get("failure_type") or "") not in INFRA_FAILURE_TYPES
        )
        return max(from_history, from_attempts)

    def _infra_failure_count(self, st: dict[str, Any]) -> int:
        entries = [
            e for e in self._history_entries(st)
            if str(e.get("status") or "") != "running"
        ]
        try:
            counted = max(0, int(st.get("infra_failures") or 0))
        except (TypeError, ValueError):
            counted = 0
        from_history = sum(
            1 for e in entries if str(e.get("failure_type") or "") in INFRA_FAILURE_TYPES
        )
        return max(from_history, counted)

    def _last_attempt_failure_type(self, st: dict[str, Any]) -> str | None:
        entries = [
            e for e in self._history_entries(st)
            if str(e.get("status") or "") != "running"
        ]
        if entries:
            return entries[-1].get("failure_type")
        return st.get("last_failure_type")

    def _global_budget_reason(self, current_st: dict[str, Any] | None = None, current_cid: str | None = None) -> str | None:
        sched = self._sched_cfg()
        max_tokens = sched.get("global_max_tokens", sched.get("global_token_budget", 0))
        try:
            max_tokens = int(max_tokens or 0)
        except (TypeError, ValueError):
            max_tokens = 0
        if max_tokens > 0:
            total = 0
            for st in self.all_statuses():
                if current_cid and st.get("id") == current_cid:
                    continue
                total += int(st.get("tokens_total") or 0)
            if current_st is not None:
                total += int(current_st.get("tokens_total") or 0)
            if total >= max_tokens:
                return f"global token budget exhausted ({total} >= {max_tokens})"
        max_wall = sched.get("global_max_wall_sec", sched.get("global_wall_budget_sec", 0))
        try:
            max_wall = float(max_wall or 0)
        except (TypeError, ValueError):
            max_wall = 0.0
        if max_wall > 0:
            comp = self.cfg.get("competition") or {}
            start_ts = parse_iso(comp.get("start_time"))
            if start_ts is not None:
                elapsed = max(0.0, now_ts() - start_ts)
            else:
                elapsed = 0.0
                for st in self.all_statuses():
                    if current_cid and st.get("id") == current_cid:
                        continue
                    elapsed += float(st.get("total_elapsed_sec") or st.get("elapsed_sec") or 0)
                if current_st is not None:
                    elapsed += float(current_st.get("total_elapsed_sec") or current_st.get("elapsed_sec") or 0)
            if elapsed >= max_wall:
                return f"global wall budget exhausted ({elapsed:.0f}s >= {max_wall:g}s)"
        return None

    def _can_retry_status(self, cid: str, st: dict[str, Any]) -> tuple[bool, str]:
        status = st.get("status")
        if status not in ("stuck", "partial"):
            return False, "not_retryable"
        budget_reason = self._global_budget_reason(current_st=st, current_cid=cid)
        if budget_reason:
            return False, "global_budget"
        max_att = self.effective_max_attempts(st)
        normal_failed = self._normal_attempt_failures(st)
        last_failure = self._last_attempt_failure_type(st)
        infra_failures = self._infra_failure_count(st)
        if normal_failed < max_att:
            if last_failure in INFRA_FAILURE_TYPES and infra_failures > self.max_infra_retries():
                return False, "max_infra_retries"
            return True, "consult_retry" if st.get("retry_source") == "consult" else "auto_retry"
        pol = self.consult_policy()
        if pol.get("mode") == "rounds":
            total_cap = max_att + int(pol.get("max_rounds") or 0) * int(pol.get("extra_attempts") or 0)
        else:
            total_cap = max_att + int(pol.get("extra_attempts") or 0)
        if int(st.get("consult_extra_attempts_left") or 0) > 0 and normal_failed < total_cap:
            return True, "consult_retry"
        return False, "max_attempts"

    def _retry_backoff_seconds(self, st: dict[str, Any], attempt: int) -> float:
        sched = self._sched_cfg()
        try:
            base = float(sched.get("retry_backoff_sec", 30) or 0)
        except (TypeError, ValueError):
            base = 30.0
        mode = str(sched.get("retry_backoff_mode") or "linear").lower()
        att = max(1, int(attempt or 1))
        if base <= 0:
            return 0.0
        if mode == "exponential":
            return max(0.0, base * (2 ** (att - 1)))
        return max(0.0, base * att)

    def _next_strategy_text(self, st: dict[str, Any]) -> str:
        ft = str(st.get("last_failure_type") or self._last_attempt_failure_type(st) or "").lower()
        if ft == "flag_format_rejected":
            return "Previous flag candidates were rejected by format validation; do not resubmit them; re-read attachments and find the real flag source."
        if ft == "stall":
            return "Previous attempt stalled: wrap every script with timeout, never wait on stdin, update notes between tool calls."
        if ft in ("budget", "wall_timeout"):
            return "Previous attempt hit budget: persist intermediate results to notes/exp earlier and avoid repeated exploration."
        if ft in ("sandbox_infra", "rpc_infra"):
            return "Previous attempt failed due to sandbox/RPC infrastructure; retry in a fresh sandbox/session from saved artifacts."
        if ft == "worker_reported_stuck":
            return "Previous attempt reported stuck; follow next_steps but choose a genuinely new direction."
        if ft in ("pi_error", "no_result"):
            return "Previous attempt crashed or lacked a structured result; save findings incrementally and end with the required JSON block."
        if ft == "partial_incomplete":
            return "Previous attempt partially solved the challenge; focus on missing subquestions only."
        return "Review prior attempt failures and notes; pick a new approach instead of repeating failed methods."

    def _snapshot_attempt_artifacts(
        self, cid: str, attempt: int, result_file: Path
    ) -> tuple[Path | None, Path | None]:
        cdir = challenge_dir(self.cfg, cid)
        exp_dir = cdir / "exp"
        exp_snap: Path | None = None
        if exp_dir.is_dir():
            try:
                items = [p for p in exp_dir.iterdir() if not p.name.startswith("attempt-")]
            except Exception:
                items = []
            if items:
                exp_snap = exp_dir / f"attempt-{attempt}"
                exp_snap.mkdir(parents=True, exist_ok=True)
                try:
                    shutil.copytree(
                        exp_dir,
                        exp_snap,
                        dirs_exist_ok=True,
                        ignore=lambda _dir, names: [n for n in names if n.startswith("attempt-")],
                    )
                except Exception:
                    pass
        archive_result: Path | None = None
        if result_file.exists():
            archive_result = path_cfg(self.cfg, "results_dir") / f"{slug_of(cid)}.attempt{attempt}.json"
            try:
                shutil.copy2(result_file, archive_result)
            except Exception:
                archive_result = None
        return archive_result, exp_snap

    def _collect_rejected(self, cid: str, st: dict[str, Any]) -> list[dict[str, Any]]:
        ledger = [
            r for r in read_jsonl(path_cfg(self.cfg, "flags_ledger"))
            if r.get("challenge_id") == cid
        ]
        return extract_rejected_flags(st, ledger)

    def write_kill_result(
        self, cid: str, reason: str, *, returncode: int | None = None, extra: dict[str, Any] | None = None
    ) -> tuple[Path, dict[str, Any]]:
        results_dir = path_cfg(self.cfg, "results_dir")
        results_dir.mkdir(parents=True, exist_ok=True)
        result_file = results_dir / f"{slug_of(cid)}.json"
        data: dict[str, Any] = {}
        incoming_attempt = None
        if isinstance(extra, dict) and extra.get("attempt") is not None:
            try:
                incoming_attempt = int(extra.get("attempt"))
            except (TypeError, ValueError):
                incoming_attempt = None
        if result_file.exists():
            try:
                loaded = json.loads(result_file.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    data = loaded
            except Exception:
                data = {}
        if incoming_attempt is not None and data:
            try:
                prev_attempt = int(data.get("attempt")) if data.get("attempt") is not None else None
            except (TypeError, ValueError):
                prev_attempt = None
            if prev_attempt is not None and prev_attempt != incoming_attempt:
                data = {}
        # Preserve any streamed partial usage from the current attempt's events
        # file when the worker was killed before writing its result JSON.
        try:
            events_file = path_cfg(self.cfg, "logs_dir") / f"{slug_of(cid)}.events.jsonl"
            if events_file.exists():
                from worker import parse_events  # lazy import to avoid module cycles

                parsed = parse_events(events_file)
                ev_usage = parsed.get("usage") if isinstance(parsed.get("usage"), dict) else {}
                if usage_total(ev_usage) > 0 and usage_total(data.get("usage")) <= 0:
                    data["usage"] = ev_usage
                    data["partial_usage"] = True
                if parsed.get("tool_counts") and not data.get("tool_counts"):
                    data["tool_counts"] = parsed.get("tool_counts")
                if data.get("attempt") in (None, incoming_attempt):
                    data.setdefault("events_file", str(events_file))
        except Exception:
            pass
        if incoming_attempt is not None:
            data["attempt"] = incoming_attempt
        reason_low = str(reason or "").lower()
        kind = (
            "stall"
            if "stall" in reason_low
            else (
                "timeout"
                if "timeout" in reason_low
                else ("host_crash" if "host crash" in reason_low or "stale running" in reason_low else "killed")
            )
        )
        data.update(
            {
                "challenge_id": cid,
                "ts": now_iso(),
                "reason": kind,
                "kill_reason": reason,
                "error_message": reason,
                "killed": True,
            }
        )
        if returncode is not None:
            data["returncode"] = returncode
        if kind == "stall":
            data["stall_reason"] = reason
            data["timed_out"] = False
        elif kind == "timeout":
            data["timed_out"] = True
        if "budget" in reason_low:
            data["budget_exceeded"] = reason
        data.setdefault("events_file", str(path_cfg(self.cfg, "logs_dir") / f"{slug_of(cid)}.events.jsonl"))
        data.setdefault("tool_counts", {})
        data.setdefault("final_text", "")
        data.setdefault("structured_result", None)
        if extra:
            data.update(extra)
        atomic_write_json(result_file, data)
        return result_file, data

    def cleanup_agent_dir_for_status(self, cid: str, st: dict[str, Any] | None = None) -> bool:
        if st is None:
            st = read_status_path(challenge_dir(self.cfg, cid) / "status.json") or {}
        removed = False
        for key in ("sandbox_agent_dir", "agent_dir"):
            path = st.get(key)
            if path and cleanup_agent_dir_path(path):
                removed = True
        if st.get("sandbox_agent_dir") or st.get("agent_dir"):
            try:
                update_status(
                    self.cfg,
                    cid,
                    lambda s: (s.pop("sandbox_agent_dir", None), s.pop("agent_dir", None)),
                )
            except FileNotFoundError:
                pass
        return removed

    def _cleanup_proc_agent_dirs(self, cid: str) -> bool:
        """Best-effort cleanup of /tmp/ciscn-sbx-pi-* referenced by this challenge's processes."""
        removed = False
        try:
            for entry in Path("/proc").iterdir():
                if not entry.name.isdigit():
                    continue
                try:
                    raw = (entry / "cmdline").read_bytes()
                except Exception:
                    continue
                joined = raw.replace(b"\x00", b" ").decode("utf-8", "replace")
                if cid not in joined and slug_of(cid) not in joined:
                    continue
                for m in re.findall(r"(/[A-Za-z0-9._/-]*ciscn-sbx-pi-[A-Za-z0-9_-]+)", joined):
                    if cleanup_agent_dir_path(m):
                        removed = True
        except Exception:
            pass
        return removed

    def _attempt_tokens_for_status(
        self, st: dict[str, Any], usage: dict[str, Any] | None, attempt_no: int
    ) -> tuple[int, int]:
        """Compute (attempt_tokens, cumulative_tokens_total) consistently.

        Uses result/events usage when available, otherwise the delta of
        status.tokens_total over previous attempts (covers partial streamed
        usage when a worker was killed before writing result JSON).
        """
        prev_total = 0
        for e in self._history_entries(st):
            try:
                att = int(e.get("attempt") or 0)
            except (TypeError, ValueError):
                att = 0
            if att >= attempt_no:
                continue
            if e.get("tokens_total") is not None:
                try:
                    prev_total = max(prev_total, int(e.get("tokens_total") or 0))
                except (TypeError, ValueError):
                    pass
        status_total = max(0, int(st.get("tokens_total") or 0))
        delta = max(0, status_total - prev_total)
        usage_tokens = usage_total(usage)
        if usage_tokens <= 0 and isinstance(st.get("last_usage"), dict):
            usage_tokens = usage_total(st.get("last_usage"))
        tokens = usage_tokens if usage_tokens > 0 else delta
        new_total = max(status_total, prev_total + tokens) if tokens > 0 else status_total
        return tokens, new_total

    def _record_kill_attempt(self, cid: str, reason: str, result_path: Path) -> None:
        result_data: dict[str, Any] = {}
        try:
            loaded = json.loads(result_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                result_data = loaded
        except Exception:
            pass

        def mut(st: dict[str, Any]) -> None:
            st = normalize_status(st)
            failure_type = classify_failure(
                st, result=result_data, kill_reason=reason, exit_code=result_data.get("returncode"),
                rejected_flags=self._collect_rejected(cid, st),
            )
            st["last_failure_type"] = None if st.get("status") == "solved" else failure_type
            attempt_no = max(1, int(st.get("attempts") or 1))
            prev = next((e for e in st.get("attempt_history") or [] if isinstance(e, dict) and int(e.get("attempt") or 0) == attempt_no), {})
            usage = result_data.get("usage") if isinstance(result_data.get("usage"), dict) else {}
            tokens, new_total = self._attempt_tokens_for_status(st, usage, attempt_no)
            st["tokens_total"] = new_total
            if usage_total(usage) > 0:
                st["last_usage"] = usage
            entry = {
                "attempt": attempt_no,
                "started_at": prev.get("started_at") or st.get("started_at"),
                "finished_at": now_iso(),
                "status": st.get("status"),
                "failure_type": failure_type,
                "last_error": st.get("last_error"),
                "summary": st.get("last_summary"),
                "next_steps": st.get("last_next_steps"),
                "flag_candidate": next((it.get("flag") for it in normalize_flags(st) if it.get("verified") and it.get("flag")), None),
                "rejected_flags": self._collect_rejected(cid, st),
                "tokens": tokens,
                "tokens_total": int(st.get("tokens_total") or 0),
                "duration_sec": result_data.get("duration_sec") or st.get("elapsed_sec") or 0,
                "result_file": str(result_path),
                "exit_reason": reason,
                "thinking": prev.get("thinking") or select_attempt_thinking(self.cfg, st, attempt_no),
                "model": prev.get("model") or select_attempt_model(self.cfg, st, attempt_no),
                "sandbox_exit_diagnostics": result_data.get("sandbox_exit_diagnostics"),
            }
            upsert_attempt_history(st, entry)
            hist = self._history_entries(st)
            st["infra_failures"] = sum(1 for e in hist if str(e.get("failure_type") or "") in INFRA_FAILURE_TYPES)
            st["next_strategy"] = self._next_strategy_text(st)

        try:
            update_status(self.cfg, cid, mut)
        except FileNotFoundError:
            pass

    def _failed_attempt_numbers(self, st: dict[str, Any]) -> list[int]:
        entries = self._history_entries(st)
        failed: list[int] = []
        for e in entries:
            att = int(e.get("attempt") or 0)
            if att <= 0:
                continue
            status = str(e.get("status") or "").lower()
            ft = str(e.get("failure_type") or "").lower()
            if status == "running":
                continue
            if not e.get("finished_at") and not ft:
                continue
            if status in ("solved", "abandoned", "needs_review", "waiting_target"):
                continue
            if ft in ("solved", "abandoned", "needs_review", "waiting_target"):
                continue
            if status in ("stuck", "partial") or ft:
                failed.append(att)
        if not failed:
            # Legacy status without attempt_history: infer from attempts counter.
            try:
                att = max(0, int(st.get("attempts") or 0))
            except (TypeError, ValueError):
                att = 0
            if att > 0 and str(st.get("status") or "") in ("stuck", "partial"):
                failed.append(att)
        return sorted(set(failed))

    def _maybe_auto_consult(self, cid: str, st: dict[str, Any]) -> bool:
        """Escalate a failed attempt through the sanitized consult channel.

        Legacy mode (no new consult keys in config): only after normal attempts
        are exhausted, matching auto_on_exhausted/consult_extra_attempts.
        Multi-round mode (any new key present): after every failed attempt,
        trigger when failed attempts since the last consult reach the configured
        threshold and consult_rounds < max_consult_rounds.  Each round is
        archived in status.consult_history and pending.jsonl is updated by
        consult.py (answered/failed) for both manual and automatic calls.
        """
        if not self.auto_retry_enabled():
            return False
        pol = self.consult_policy()
        if not pol.get("enabled"):
            return False
        if str(st.get("status") or "") not in ("stuck", "partial"):
            return False
        if self._global_budget_reason(current_st=st, current_cid=cid):
            return False

        consult_cfg = self.cfg.get("consult") or {}
        model = str(consult_cfg.get("model") or "").strip()
        provider = str(consult_cfg.get("provider") or "").strip()
        model_configured = bool(model)
        history = [
            dict(h)
            for h in (st.get("consult_history") or [])
            if isinstance(h, dict)
        ]
        try:
            rounds_done = max(int(st.get("consult_rounds") or 0), len(history))
        except (TypeError, ValueError):
            rounds_done = len(history)
        failed_attempts = self._failed_attempt_numbers(st)
        latest_failed = max(failed_attempts) if failed_attempts else None

        if pol.get("mode") == "legacy":
            if st.get("consult_auto_attempted"):
                return False
            can_retry, reason = self._can_retry_status(cid, st)
            if can_retry:
                return False
            if reason not in ("max_attempts", "max_infra_retries"):
                return False
            round_no = 1
            max_rounds = 1
            trigger_attempt = latest_failed if latest_failed is not None else max(1, int(st.get("attempts") or 1))
            failed_since = len(failed_attempts)
        else:
            max_rounds = int(pol.get("max_rounds") or 0)
            if max_rounds <= 0 or rounds_done >= max_rounds:
                return False
            if not model_configured and st.get("consult_model_unconfigured"):
                return False
            if latest_failed is None:
                return False
            last_trigger_attempt = 0
            for h in history:
                try:
                    last_trigger_attempt = max(last_trigger_attempt, int(h.get("trigger_attempt") or 0))
                except (TypeError, ValueError):
                    pass
            if last_trigger_attempt >= latest_failed:
                return False
            failed_since = sum(1 for a in failed_attempts if a > last_trigger_attempt)
            threshold = int(pol.get("first") if not history else pol.get("between"))
            if failed_since < max(1, threshold):
                return False
            trigger_attempt = latest_failed
            round_no = rounds_done + 1

        if pol.get("mode") == "legacy":
            question = (
                "I am working on an offline technical exercise / systems analysis task with repeated failed attempts. "
                "Please provide a concrete new technical direction or hypothesis based on the sanitized notes below. "
                f"Last failure type: {st.get('last_failure_type') or 'max_attempts'}. "
                f"Last error: {str(st.get('last_error') or '')[:300]}. "
                f"Last next steps: {str(st.get('last_next_steps') or '')[:300]}."
            )
        else:
            question = (
                f"Technical consultation round {round_no}/{max_rounds}: attempt #{trigger_attempt} did not succeed "
                f"(failure_type={st.get('last_failure_type') or 'unknown'}). "
                "Please provide a concrete new technical direction or hypothesis based on the sanitized notes below "
                "and any previous consultant advice; avoid repeating already-tried ideas. "
                f"Last error: {str(st.get('last_error') or '')[:300]}. "
                f"Last next steps: {str(st.get('last_next_steps') or '')[:300]}."
            )

        cfg_path = self.config_path or self.cfg.get("_config_path")
        base_cmd = [sys.executable, str(CONSULT_SCRIPT)]
        if cfg_path:
            base_cmd += ["--config", str(cfg_path)]
        req_cmd = base_cmd + ["request", "--challenge", cid, "--question", question]
        try:
            req_res = subprocess.run(req_cmd, capture_output=True, text=True, timeout=60, cwd=str(HARNESS_DIR))
        except Exception as exc:
            err = f"request failed: {exc}"
            log_event(self.cfg, "consult_error", challenge_id=cid, round=round_no, reason=err)
            self._mark_consult_round_failed(cid, pol, round_no, trigger_attempt, error=err, failed_since=failed_since)
            return False
        if req_res.returncode != 0:
            err = (req_res.stderr or req_res.stdout or "request failed")[-500:]
            log_event(self.cfg, "consult_error", challenge_id=cid, round=round_no, reason=err)
            self._mark_consult_round_failed(cid, pol, round_no, trigger_attempt, error=err, failed_since=failed_since)
            return False

        # Reload consult_request written by consult.py.
        current = read_status_path(challenge_dir(self.cfg, cid) / "status.json") or st
        cr = current.get("consult_request") if isinstance(current.get("consult_request"), dict) else {}
        req_file = cr.get("request_file")
        if not req_file:
            for line in (req_res.stdout or "").splitlines():
                if line.startswith("request saved:"):
                    req_file = line.split(":", 1)[1].strip()
                    break
        if not req_file:
            err = "consult request file could not be resolved"
            log_event(self.cfg, "consult_error", challenge_id=cid, round=round_no, reason=err)
            self._mark_consult_round_failed(cid, pol, round_no, trigger_attempt, error=err, failed_since=failed_since)
            return False
        prompt_file = cr.get("prompt_file")
        sanitizer_report = cr.get("sanitizer_report")
        try:
            req_data = json.loads(Path(str(req_file)).read_text(encoding="utf-8"))
            if isinstance(req_data, dict):
                prompt_file = req_data.get("prompt_file") or prompt_file
                sanitizer_report = req_data.get("sanitizer_report") or sanitizer_report
        except Exception:
            pass
        try:
            from consult import _update_request_record  # local import; consult imports common only

            _update_request_record(
                self.cfg,
                Path(str(req_file)),
                {
                    "round": round_no,
                    "trigger_attempt": trigger_attempt,
                    "used_for_retry": False,
                    "used_by_attempt": None,
                },
            )
        except Exception:
            pass

        created_at = now_iso()
        round_entry: dict[str, Any] = {
            "round": round_no,
            "trigger_attempt": trigger_attempt,
            "failed_attempts_since_previous": failed_since,
            "request_file": str(req_file),
            "prompt_file": str(prompt_file) if prompt_file else None,
            "sanitizer_report": sanitizer_report,
            "status": "pending",
            "created_at": created_at,
            "used_for_retry": False,
            "used_by_attempt": None,
        }

        def upsert_history(s: dict[str, Any], entry: dict[str, Any]) -> list[dict[str, Any]]:
            hist = [h for h in (s.get("consult_history") or []) if isinstance(h, dict)]
            hist = [h for h in hist if int(h.get("round") or 0) != round_no]
            hist.append(dict(entry))
            hist.sort(key=lambda h: int(h.get("round") or 0))
            return hist

        def mark_pending(s: dict[str, Any]) -> None:
            s = normalize_status(s)
            s["consult_history"] = upsert_history(s, round_entry)
            s["consult_rounds"] = max(int(s.get("consult_rounds") or 0), round_no)
            cr2 = dict(s.get("consult_request") or {})
            cr2.update(
                {
                    "ts": created_at,
                    "request_file": str(req_file),
                    "prompt_file": str(prompt_file) if prompt_file else None,
                    "status": "pending",
                    "round": round_no,
                    "trigger_attempt": trigger_attempt,
                    "sanitizer_report": sanitizer_report,
                }
            )
            s["consult_request"] = cr2

        try:
            update_status(self.cfg, cid, mark_pending)
        except FileNotFoundError:
            pass

        if not model_configured:
            def apply_pending(s: dict[str, Any]) -> None:
                s = normalize_status(s)
                s["consult_auto_attempted"] = True
                s["consult_model_unconfigured"] = True
                if pol.get("mode") == "legacy":
                    s["auto_retry_scheduled"] = False
                    s["next_retry_at"] = None
                    s["auto_retry_exhausted"] = True
                else:
                    s["auto_retry_exhausted"] = not bool(s.get("auto_retry_scheduled"))
                s["consult_retry"] = bool(s.get("auto_retry_scheduled"))

            try:
                update_status(self.cfg, cid, apply_pending)
            except FileNotFoundError:
                pass
            log_event(
                self.cfg,
                "consult_pending",
                challenge_id=cid,
                request_file=req_file,
                round=round_no,
                reason="consult model not configured",
            )
            return False

        ask_cmd = base_cmd + ["ask", "--request", str(req_file)]
        ask_timeout = int(consult_cfg.get("timeout_sec", 300) or 300) + 30
        ask_started = time.monotonic()
        ask_exc: str | None = None
        ask_res: Any = None
        try:
            ask_res = subprocess.run(
                ask_cmd,
                capture_output=True,
                text=True,
                timeout=ask_timeout,
                cwd=str(HARNESS_DIR),
            )
        except Exception as exc:
            ask_exc = f"ask failed: {exc}"
            log_event(
                self.cfg,
                "consult_error",
                challenge_id=cid,
                round=round_no,
                request_file=req_file,
                reason=ask_exc,
            )
        ask_duration = round(time.monotonic() - ask_started, 2)

        current = read_status_path(challenge_dir(self.cfg, cid) / "status.json") or st
        cr = current.get("consult_request") if isinstance(current.get("consult_request"), dict) else {}
        response_file = cr.get("response_file")
        if response_file and _norm_path_key_consult(response_file) != _norm_path_key_consult(req_file):
            # consult.py merges same-request metadata, but keep defensive only when request matches.
            response_file = response_file
        returncode = getattr(ask_res, "returncode", None) if ask_res is not None else None
        advice = ""
        meta: dict[str, Any] = {}
        if ask_res is not None and returncode == 0 and response_file:
            try:
                advice = Path(str(response_file)).read_text(encoding="utf-8", errors="replace").strip()
            except Exception:
                advice = (getattr(ask_res, "stdout", "") or "").strip()
        if not advice and ask_exc is None and ask_res is not None and returncode == 0:
            advice = (getattr(ask_res, "stdout", "") or "").strip()
        if response_file:
            try:
                meta_path = Path(str(response_file)).with_suffix(".json")
                loaded_meta = json.loads(meta_path.read_text(encoding="utf-8"))
                if isinstance(loaded_meta, dict):
                    meta = loaded_meta
            except Exception:
                meta = {}
        duration_sec = meta.get("duration_sec", ask_duration)
        model_used = meta.get("model") or model
        provider_used = meta.get("provider") or provider
        answered_at = meta.get("answered_at") or meta.get("ts") or now_iso()
        stderr_text = (
            ask_exc
            or (getattr(ask_res, "stderr", "") if ask_res is not None else "")
            or (getattr(ask_res, "stdout", "") if ask_res is not None else "")
            or "consultant returned no advice"
        )
        if ask_exc is not None or ask_res is None or returncode != 0 or not advice:
            err = str(stderr_text)[-500:]
            # Ensure pending.jsonl is terminal even if the consult subprocess was
            # killed by the outer timeout before it could update the row itself.
            try:
                from consult import update_pending_record

                pend_updates: dict[str, Any] = {
                    "status": "failed",
                    "answered_at": answered_at,
                    "returncode": returncode,
                    "duration_sec": duration_sec,
                    "model": model_used,
                    "provider": provider_used,
                    "error": err,
                }
                if response_file:
                    pend_updates["response_file"] = str(response_file)
                update_pending_record(self.cfg, str(req_file), pend_updates)
            except Exception:
                pass
            try:
                from consult import _update_request_record

                _update_request_record(
                    self.cfg,
                    Path(str(req_file)),
                    {
                        "round": round_no,
                        "trigger_attempt": trigger_attempt,
                        "status": "failed",
                        "response_file": str(response_file) if response_file else None,
                        "answered_at": answered_at,
                        "returncode": returncode,
                        "duration_sec": duration_sec,
                        "model": model_used,
                        "provider": provider_used,
                        "used_for_retry": False,
                        "used_by_attempt": None,
                    },
                )
            except Exception:
                pass

            def apply_failed(s: dict[str, Any]) -> None:
                s = normalize_status(s)
                entry = dict(round_entry)
                entry.update(
                    {
                        "status": "failed",
                        "finished_at": answered_at,
                        "response_file": str(response_file) if response_file else None,
                        "returncode": returncode,
                        "duration_sec": duration_sec,
                        "model": model_used,
                        "provider": provider_used,
                        "error": err,
                        "used_for_retry": False,
                        "used_by_attempt": None,
                    }
                )
                s["consult_history"] = upsert_history(s, entry)
                s["consult_rounds"] = max(int(s.get("consult_rounds") or 0), round_no)
                s["consult_auto_attempted"] = True
                s["consult_last_error"] = err
                cr2 = dict(s.get("consult_request") or {})
                cr2.update(
                    {
                        "request_file": str(req_file),
                        "prompt_file": str(prompt_file) if prompt_file else None,
                        "status": "failed",
                        "round": round_no,
                        "trigger_attempt": trigger_attempt,
                        "response_file": str(response_file) if response_file else None,
                        "answered_at": answered_at,
                        "returncode": returncode,
                        "duration_sec": duration_sec,
                        "model": model_used,
                        "provider": provider_used,
                        "error": err,
                        "used_for_retry": False,
                    }
                )
                s["consult_request"] = cr2
                if pol.get("mode") == "legacy":
                    s["consult_retry"] = False
                    s["auto_retry_exhausted"] = True
                else:
                    # Keep a normal auto-retry if one is already scheduled; otherwise stop cleanly.
                    if not s.get("auto_retry_scheduled"):
                        s["auto_retry_exhausted"] = True
                        s["consult_retry"] = False

            try:
                update_status(self.cfg, cid, apply_failed)
            except FileNotFoundError:
                pass
            log_event(
                self.cfg,
                "consult_error",
                challenge_id=cid,
                round=round_no,
                request_file=req_file,
                reason=err,
                request_file_pending=req_file,
            )
            return False

        advice = advice[:4000]
        append_human_note(
            self.cfg,
            cid,
            f"consultant advice (round {round_no}): " + advice,
            marker="[consult]",
        )

        if pol.get("mode") == "legacy":
            extra = int(pol.get("extra_attempts") or 0)
            scheduled = extra > 0
            use_extra = scheduled
            extra_left_to_set = max(int(current.get("consult_extra_attempts_left") or 0), extra) if scheduled else int(current.get("consult_extra_attempts_left") or 0)
            retry_at = now_iso() if scheduled else None
            normal_left = False
        else:
            normal_failed_now = self._normal_attempt_failures(current)
            max_att = self.effective_max_attempts(current)
            normal_left = normal_failed_now < max_att
            extra_per = int(pol.get("extra_attempts") or 0)
            max_r = int(pol.get("max_rounds") or 0)
            total_cap = max_att + max_r * extra_per
            current_extra = int(current.get("consult_extra_attempts_left") or 0)
            scheduled = False
            use_extra = False
            extra_left_to_set = current_extra
            retry_at = None
            can_retry_now, reason_now = self._can_retry_status(cid, current)
            if normal_left and can_retry_now:
                scheduled = True
                use_extra = False
                if current.get("auto_retry_scheduled") and current.get("next_retry_at"):
                    retry_at = current.get("next_retry_at")
                else:
                    retry_at = now_iso()
                extra_left_to_set = current_extra
            elif not normal_left:
                remaining_cap = max(0, total_cap - normal_failed_now)
                desired = min(extra_per, remaining_cap)
                new_extra = min(max(current_extra, desired), remaining_cap)
                if new_extra > 0:
                    scheduled = True
                    use_extra = True
                    extra_left_to_set = new_extra
                    retry_at = now_iso()

        candidate_round = dict(round_entry)
        candidate_round.update(
            {
                "status": "answered",
                "answered_at": answered_at,
                "finished_at": answered_at,
                "response_file": str(response_file) if response_file else None,
                "returncode": returncode,
                "duration_sec": duration_sec,
                "model": model_used,
                "provider": provider_used,
                "used_for_retry": scheduled,
                "used_by_attempt": None,
                "error": None,
            }
        )

        def apply_consult(s: dict[str, Any]) -> None:
            s = normalize_status(s)
            s["consult_history"] = upsert_history(s, candidate_round)
            s["consult_rounds"] = max(int(s.get("consult_rounds") or 0), round_no)
            existing_advice = str(s.get("consult_advice") or "").strip()
            chunk = f"### Consult round {round_no}\n{advice}"
            s["consult_advice"] = (
                existing_advice + "\n\n" + chunk if existing_advice else chunk
            )
            s["consult_auto_attempted"] = True
            s.pop("consult_model_unconfigured", None)
            s["consult_last_error"] = None
            cr2 = dict(s.get("consult_request") or {})
            cr2.update(
                {
                    "ts": answered_at,
                    "request_file": str(req_file),
                    "prompt_file": str(prompt_file) if prompt_file else None,
                    "response_file": str(response_file) if response_file else None,
                    "status": "answered",
                    "round": round_no,
                    "trigger_attempt": trigger_attempt,
                    "answered_at": answered_at,
                    "returncode": returncode,
                    "duration_sec": duration_sec,
                    "model": model_used,
                    "provider": provider_used,
                    "used_for_retry": scheduled,
                    "used_by_attempt": None,
                }
            )
            s["consult_request"] = cr2
            if scheduled:
                s["consult_retry"] = True
                s["auto_retry_scheduled"] = True
                s["next_retry_at"] = retry_at
                s["retry_source"] = "consult"
                s["retry_uses_extra_attempt"] = bool(use_extra)
                s["auto_retry_exhausted"] = False
                s["consult_extra_attempts_left"] = int(extra_left_to_set)
                s["consult_pending_round"] = round_no
                s["next_strategy"] = (
                    "Consultant advice is available (see Consultant advice section / notes.md [consult]). "
                    "Try the suggested new direction; do not repeat prior failed methods."
                )
            else:
                s["consult_retry"] = False
                s["retry_uses_extra_attempt"] = False
                s["consult_pending_round"] = None
                if not s.get("auto_retry_scheduled") or not normal_left:
                    s["auto_retry_exhausted"] = True

        try:
            update_status(self.cfg, cid, apply_consult)
        except FileNotFoundError:
            pass
        try:
            from consult import _update_request_record

            _update_request_record(
                self.cfg,
                Path(str(req_file)),
                {
                    "round": round_no,
                    "trigger_attempt": trigger_attempt,
                    "status": "answered",
                    "response_file": str(response_file) if response_file else None,
                    "answered_at": answered_at,
                    "returncode": returncode,
                    "duration_sec": duration_sec,
                    "model": model_used,
                    "provider": provider_used,
                    "used_for_retry": scheduled,
                    "used_by_attempt": None,
                },
            )
        except Exception:
            pass
        log_event(
            self.cfg,
            "consult_auto_answered",
            challenge_id=cid,
            round=round_no,
            trigger_attempt=trigger_attempt,
            request_file=req_file,
            response_file=response_file,
            extra_attempts=extra_left_to_set if scheduled else 0,
            retry_scheduled=scheduled,
            retry_uses_extra_attempt=bool(use_extra),
        )
        if scheduled:
            log_event(
                self.cfg,
                "consult_extra_attempt_scheduled",
                challenge_id=cid,
                round=round_no,
                retry_at=retry_at,
                extra_attempts=extra_left_to_set,
                uses_extra_attempt=bool(use_extra),
            )
        return scheduled

    def _mark_consult_round_failed(
        self,
        cid: str,
        pol: dict[str, Any],
        round_no: int,
        trigger_attempt: int,
        *,
        error: str,
        failed_since: int,
    ) -> None:
        finished_at = now_iso()

        def mut(s: dict[str, Any]) -> None:
            s = normalize_status(s)
            hist = [h for h in (s.get("consult_history") or []) if isinstance(h, dict)]
            entry = {
                "round": round_no,
                "trigger_attempt": trigger_attempt,
                "failed_attempts_since_previous": failed_since,
                "status": "failed",
                "created_at": finished_at,
                "finished_at": finished_at,
                "error": error,
                "request_file": None,
                "used_for_retry": False,
                "used_by_attempt": None,
            }
            hist = [h for h in hist if int(h.get("round") or 0) != round_no]
            hist.append(entry)
            hist.sort(key=lambda h: int(h.get("round") or 0))
            s["consult_history"] = hist
            s["consult_rounds"] = max(int(s.get("consult_rounds") or 0), round_no)
            s["consult_auto_attempted"] = True
            s["consult_last_error"] = error
            if pol.get("mode") == "legacy":
                s["auto_retry_exhausted"] = True
                s["consult_retry"] = False
            elif not s.get("auto_retry_scheduled"):
                s["auto_retry_exhausted"] = True
                s["consult_retry"] = False

        try:
            update_status(self.cfg, cid, mut)
        except FileNotFoundError:
            pass

    def next_retry_delay(self) -> float | None:
        """Return seconds until the earliest scheduled auto-retry, or None if none."""
        if not self.auto_retry_enabled():
            return None
        now = now_ts()
        earliest: float | None = None
        for st in self.all_statuses():
            if st.get("status") not in ("stuck", "partial"):
                continue
            if st.get("status") in ("solved", "abandoned", "waiting_target", "running"):
                continue
            cid = st.get("id") or ""
            can, _reason = self._can_retry_status(cid, st)
            if not can:
                continue
            next_at = parse_iso(st.get("next_retry_at"))
            if next_at is None:
                return 0.0
            delay = max(0.0, next_at - now)
            earliest = delay if earliest is None else min(earliest, delay)
        return earliest

    # ---------- SQLite target/container lease pool ----------
    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=30.0, isolation_level=None)
        conn.execute("PRAGMA journal_mode=WAL")
        return conn

    def _init_db(self) -> None:
        with self._conn() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS containers (
                    challenge_id TEXT PRIMARY KEY,
                    acquired_at REAL NOT NULL,
                    acquired_at_iso TEXT NOT NULL,
                    expires_at REAL NOT NULL,
                    ttl_sec INTEGER NOT NULL,
                    hypothesis TEXT
                )
                """
            )

    def _max_containers(self) -> int:
        return int((self.cfg.get("scheduling") or {}).get("max_containers", 2))

    def _default_ttl(self) -> int:
        sched = self.cfg.get("scheduling") or {}
        return int(sched.get("container_ttl_sec", 900))

    def _max_ttl(self) -> int:
        sched = self.cfg.get("scheduling") or {}
        return int(sched.get("max_container_ttl_sec", 1800))

    def _expire_leases_in_tx(self, conn: sqlite3.Connection, now: float) -> list[str]:
        rows = conn.execute(
            "SELECT challenge_id FROM containers WHERE expires_at <= ?", (now,)
        ).fetchall()
        expired = [r[0] for r in rows]
        if expired:
            conn.execute("DELETE FROM containers WHERE expires_at <= ?", (now,))
        return expired

    def _clear_status_container(self, cids: list[str], reason: str) -> None:
        for cid in cids:
            try:
                update_status(self.cfg, cid, lambda st: st.__setitem__("container", None))
            except FileNotFoundError:
                pass
            log_event(self.cfg, "container_expired", challenge_id=cid, reason=reason)

    def reap_containers(self) -> list[str]:
        now = now_ts()
        conn = self._conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            expired = self._expire_leases_in_tx(conn, now)
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()
        if expired:
            self._clear_status_container(expired, "ttl_expired")
        return expired

    def _record_target_request(self, cid: str, hypothesis: str) -> dict[str, Any]:
        cdir = challenge_dir(self.cfg, cid)
        record = {
            "challenge_id": cid,
            "hypothesis": hypothesis,
            "requested_at": now_iso(),
            "status": "pending",
        }
        atomic_write_json(cdir / "target_request.json", record)

        def mut(st: dict[str, Any]) -> None:
            st["target_request"] = record
            st["status"] = "waiting_target"
            st["last_error"] = "waiting for target address"
            st["finished_at"] = None

        try:
            update_status(self.cfg, cid, mut)
        except FileNotFoundError:
            pass
        log_event(
            self.cfg,
            "target_requested",
            challenge_id=cid,
            hypothesis=hypothesis,
            reason="no target address granted",
        )
        return record

    def acquire_container(
        self, cid: str, hypothesis: str, ttl: int | None = None
    ) -> tuple[bool, str, dict[str, Any] | None]:
        st = read_status_path(challenge_dir(self.cfg, cid) / "status.json")
        interaction = get_interaction(st) if st else "static"
        if interaction != "remote":
            reason = (
                f"interaction={interaction} does not allow target slots; "
                "only interaction=remote challenges may acquire a remote target"
            )
            log_event(
                self.cfg,
                "target_acquire_denied",
                challenge_id=cid,
                interaction=interaction,
                reason="non_remote_interaction",
            )
            return False, reason, None
        if st is None:
            return False, f"unknown challenge status for {cid}", None

        if not target_present(st):
            record = self._record_target_request(cid, hypothesis)
            return (
                False,
                f"waiting_target: no target address granted; recorded target_request.json at {record['requested_at']}",
                None,
            )

        ttl = int(ttl or self._default_ttl())
        ttl = max(30, min(ttl, self._max_ttl()))
        max_slots = self._max_containers()
        now = now_ts()
        expires = now + ttl
        conn = self._conn()
        expired: list[str] = []
        target = dict(st.get("target") or {})
        try:
            conn.execute("BEGIN IMMEDIATE")
            expired = self._expire_leases_in_tx(conn, now)
            row = conn.execute(
                "SELECT acquired_at, acquired_at_iso, expires_at, ttl_sec, hypothesis FROM containers WHERE challenge_id = ?",
                (cid,),
            ).fetchone()
            if row:
                conn.execute("COMMIT")
                lease = {
                    "challenge_id": cid,
                    "acquired_at": row[0],
                    "acquired_at_iso": row[1],
                    "expires_at": row[2],
                    "expires_at_iso": _iso_from_ts(row[2]),
                    "ttl_sec": row[3],
                    "hypothesis": row[4],
                    "target": target,
                    "reused": True,
                }
                return True, "existing lease reused", lease
            active = conn.execute("SELECT COUNT(*) FROM containers").fetchone()[0]
            if active >= max_slots:
                conn.execute("COMMIT")
                return (
                    False,
                    f"pool_full active={active}/{max_slots} expires_preview={self._container_summary_conn(conn)}",
                    None,
                )
            conn.execute(
                "INSERT INTO containers(challenge_id, acquired_at, acquired_at_iso, expires_at, ttl_sec, hypothesis) VALUES (?,?,?,?,?,?)",
                (cid, now, now_iso(), expires, ttl, hypothesis),
            )
            conn.execute("COMMIT")
            lease = {
                "challenge_id": cid,
                "acquired_at": now,
                "acquired_at_iso": now_iso(),
                "expires_at": expires,
                "expires_at_iso": _iso_from_ts(expires),
                "ttl_sec": ttl,
                "hypothesis": hypothesis,
                "target": target,
                "reused": False,
            }
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()
        if expired:
            self._clear_status_container(expired, "ttl_expired")
        try:
            update_status(self.cfg, cid, lambda st: st.__setitem__("container", lease))
        except FileNotFoundError:
            pass
        log_event(
            self.cfg,
            "target_acquired",
            challenge_id=cid,
            hypothesis=hypothesis,
            ttl_sec=ttl,
            target=target,
        )
        return True, "acquired", lease

    def _container_summary_conn(self, conn: sqlite3.Connection) -> str:
        rows = conn.execute(
            "SELECT challenge_id, expires_at FROM containers ORDER BY expires_at"
        ).fetchall()
        return ",".join(f"{r[0]}@{_iso_from_ts(r[1])}" for r in rows) or "none"

    def release_container(self, cid: str) -> bool:
        conn = self._conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            cur = conn.execute("DELETE FROM containers WHERE challenge_id = ?", (cid,))
            released = cur.rowcount > 0
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()
        try:
            update_status(self.cfg, cid, lambda st: st.__setitem__("container", None))
        except FileNotFoundError:
            pass
        if released:
            log_event(self.cfg, "target_released", challenge_id=cid)
        return released

    def list_containers(self) -> list[dict[str, Any]]:
        conn = self._conn()
        try:
            now = now_ts()
            rows = conn.execute(
                "SELECT challenge_id, acquired_at_iso, expires_at, ttl_sec, hypothesis FROM containers ORDER BY acquired_at"
            ).fetchall()
            return [
                {
                    "challenge_id": r[0],
                    "acquired_at": r[1],
                    "expires_at": _iso_from_ts(r[2]),
                    "remaining_sec": max(0, int(r[2] - now)),
                    "ttl_sec": r[3],
                    "hypothesis": r[4],
                }
                for r in rows
            ]
        finally:
            conn.close()

    # ---------- challenge status helpers ----------
    def all_statuses(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for path in iter_challenge_status_paths(self.cfg):
            st = read_status_path(path)
            if st:
                out.append(st)
        return out

    def priority_score(self, st: dict[str, Any]) -> float:
        sched = self.cfg.get("scheduling") or {}
        fn = sched.get("priority_fn", "wave_first")
        wave = int(st.get("wave") or 1)
        weights = sched.get("wave_weights") or [0, 1000, 500, 100]
        wave_weight = float(weights[min(max(wave, 1), len(weights) - 1)]) if wave < len(weights) else 0.0
        diff_bonus = float((sched.get("difficulty_bonus") or {}).get(st.get("difficulty") or "easy", 0))
        points = float(st.get("points") or 0)
        points_weight = float(sched.get("points_weight", 0.1))
        retry_penalty = float(sched.get("retry_penalty", 120))
        retry_boost = float(sched.get("retry_priority_boost", 0) or 0)
        consult_boost = float(sched.get("consult_priority_boost", 5000) or 5000)
        attempts = int(st.get("attempts") or 0)
        if fn == "points_first":
            score = points * 10.0 + wave_weight * 0.01 + diff_bonus - attempts * retry_penalty
        else:
            score = wave_weight + diff_bonus + points * points_weight - attempts * retry_penalty
        if attempts > 0:
            score += retry_boost
        if st.get("retry_source") == "consult" or st.get("consult_retry"):
            score += consult_boost
        if st.get("priority") is not None:
            try:
                score += float(st["priority"])
            except (TypeError, ValueError):
                pass
        return score

    def effective_max_attempts(self, st: dict[str, Any]) -> int:
        return effective_max_attempts(self.cfg, st)

    # ---------- host memory guard ----------
    def _mem_available_mb(self) -> float | None:
        sched = self._sched_cfg()
        path = str(sched.get("meminfo_path") or "/proc/meminfo")
        return read_meminfo_available_mb(path)

    def _memory_allows_spawn(self) -> bool:
        """Return False when host MemAvailable is below min_free_mem_mb.

        Checks are throttled by mem_check_interval_sec. Refuses to spawn new
        workers while memory is low (existing workers are left running).
        """
        sched = self._sched_cfg()
        try:
            threshold = float(sched.get("min_free_mem_mb", 2048) or 0)
        except (TypeError, ValueError):
            threshold = 2048.0
        if threshold <= 0:
            self._mem_blocked_last_schedule = False
            self._mem_low_state = False
            return True
        try:
            interval = float(sched.get("mem_check_interval_sec", 5) or 0)
        except (TypeError, ValueError):
            interval = 5.0
        now_mono = time.monotonic()
        if (
            self._mem_available_mb_cache is None
            or interval <= 0
            or now_mono - self._last_mem_check >= interval
        ):
            self._last_mem_check = now_mono
            self._mem_available_mb_cache = self._mem_available_mb()
        avail = self._mem_available_mb_cache
        if avail is None:
            self._mem_blocked_last_schedule = False
            return True
        if avail < threshold:
            if not self._mem_low_state:
                self._mem_low_state = True
                log_event(
                    self.cfg,
                    "host_memory_low",
                    available_mb=round(avail, 1),
                    threshold_mb=threshold,
                    running_workers=len(self.children),
                    action="pause_spawn",
                )
            self._mem_blocked_last_schedule = True
            return False
        if self._mem_low_state:
            self._mem_low_state = False
            log_event(
                self.cfg,
                "host_memory_recovered",
                available_mb=round(avail, 1),
                threshold_mb=threshold,
            )
        self._mem_blocked_last_schedule = False
        return True

    # ---------- host disk guard ----------
    def _disk_check_path(self) -> Path:
        sched = self._sched_cfg()
        raw = sched.get("disk_check_path")
        if raw:
            return Path(str(raw)).expanduser()
        return path_cfg(self.cfg, "state_dir")

    def _disk_available_mb(self) -> float | None:
        return read_disk_free_mb(self._disk_check_path())

    def _disk_allows_spawn(self) -> bool:
        """Return False when free disk is below [scheduling].min_free_disk_mb.

        Fail-open when disk usage cannot be read. Checks are throttled by
        disk_check_interval_sec (falls back to mem_check_interval_sec).
        Existing workers are never interrupted; spawns pause until recovery.
        """
        sched = self._sched_cfg()
        try:
            threshold = float(sched.get("min_free_disk_mb", 2048) or 0)
        except (TypeError, ValueError):
            threshold = 2048.0
        if threshold <= 0:
            self._disk_blocked_last_schedule = False
            self._disk_low_state = False
            return True
        try:
            raw_interval = sched.get("disk_check_interval_sec")
            if raw_interval is None:
                raw_interval = sched.get("mem_check_interval_sec", 5)
            interval = float(raw_interval or 0)
        except (TypeError, ValueError):
            interval = 5.0
        now_mono = time.monotonic()
        if (
            self._disk_free_mb_cache is None
            or interval <= 0
            or now_mono - self._last_disk_check >= interval
        ):
            self._last_disk_check = now_mono
            self._disk_free_mb_cache = self._disk_available_mb()
        free_mb = self._disk_free_mb_cache
        if free_mb is None:
            self._disk_blocked_last_schedule = False
            return True
        if free_mb < threshold:
            if not self._disk_low_state:
                self._disk_low_state = True
                log_event(
                    self.cfg,
                    "host_disk_low",
                    free_mb=round(free_mb, 1),
                    threshold_mb=threshold,
                    path=str(self._disk_check_path()),
                    running_workers=len(self.children),
                    action="pause_spawn",
                )
            self._disk_blocked_last_schedule = True
            return False
        if self._disk_low_state:
            self._disk_low_state = False
            log_event(
                self.cfg,
                "host_disk_recovered",
                free_mb=round(free_mb, 1),
                threshold_mb=threshold,
                path=str(self._disk_check_path()),
            )
        self._disk_blocked_last_schedule = False
        return True

    def _pid_matches_worker(self, pid: int, cid: str) -> bool:
        cmdline = _proc_cmdline(pid)
        if not cmdline:
            return False
        joined = " ".join(cmdline)
        for i, arg in enumerate(cmdline):
            if os.path.basename(arg) == "worker.py" or arg.endswith("/worker.py"):
                if "--challenge" in cmdline:
                    idx = cmdline.index("--challenge")
                    if idx + 1 < len(cmdline) and cmdline[idx + 1] == cid:
                        return True
                return cid in joined
        exe = os.path.basename(cmdline[0])
        if exe == "pi" or exe.startswith("pi-"):
            cdir = challenge_dir(self.cfg, cid)
            cwd = _proc_cwd(pid)
            if cwd:
                try:
                    if Path(cwd).resolve() == cdir.resolve():
                        return True
                except Exception:
                    pass
            return cid in joined
        return False

    def recover_stale_running(self) -> None:
        """Adopt live orphan workers; recover dead/mismatched running challenges.

        A host restart can leave status=running with a dead worker_pid and an
        unclosed attempt_history entry plus stale last_error from the previous
        attempt. Such attempts are closed as failure_type=host_crash (attempt
        quota already consumed), status becomes stuck and auto_retry can then
        schedule a retry when attempts < effective max_attempts.
        """
        for st in self.all_statuses():
            cid = st.get("id")
            if not cid or st.get("status") != "running":
                continue
            if cid in self.children:
                continue
            pid = st.get("worker_pid")
            if pid and _pid_alive(pid):
                if self._pid_matches_worker(int(pid), cid):
                    started_epoch = parse_iso(st.get("started_at")) or now_ts()
                    self.children[cid] = {
                        "proc": AdoptedProc(int(pid)),
                        "started": time.monotonic(),
                        "started_epoch": started_epoch,
                        "log_fh": None,
                        "log_path": str(path_cfg(self.cfg, "logs_dir") / f"{slug_of(cid)}.worker.log"),
                        "adopted": True,
                    }
                    log_event(self.cfg, "worker_adopted", challenge_id=cid, pid=int(pid))
                    continue
                reason = (
                    f"host crash: stale running worker recovered "
                    f"(pid {pid} command line does not match worker/pi)"
                )
                self._recover_stale_cid(cid, reason, pid=pid)
                continue
            reason = "host crash: stale running worker recovered (process gone)"
            self._recover_stale_cid(cid, reason, pid=pid)
        # Clean sandbox containers left behind by crashes/restarts while keeping
        # containers belonging to adopted (still live) workers.
        removed = cleanup_orphan_sandboxes(self.cfg, list(self.children.keys()))
        if removed:
            log_event(self.cfg, "sandbox_orphans_cleaned", containers=removed)

    def _recover_stale_cid(self, cid: str, reason: str, *, pid: Any = None) -> None:
        cleanup_sandbox(self.cfg, cid)
        self.cleanup_agent_dir_for_status(cid)
        self._cleanup_proc_agent_dirs(cid)
        kill_orphan_worker_rpc_children(self.cfg, cid)
        clear_wrapup_request(self.cfg, cid)
        self.release_container(cid)
        st_before = read_status_path(challenge_dir(self.cfg, cid) / "status.json") or {}
        attempt_no = max(1, int(st_before.get("attempts") or 1))
        started_ts = parse_iso(st_before.get("started_at"))
        duration = round(max(0.0, now_ts() - started_ts), 2) if started_ts else 0.0
        result_path, result_data = self.write_kill_result(
            cid,
            reason,
            returncode=None,
            extra={
                "attempt": attempt_no,
                "recovered": True,
                "host_crash": True,
                "duration_sec": duration,
            },
        )
        archive_result, exp_snapshot = self._snapshot_attempt_artifacts(cid, attempt_no, result_path)
        usage = result_data.get("usage") if isinstance(result_data.get("usage"), dict) else {}
        now = now_iso()
        outcome: dict[str, Any] = {}

        def mut(st: dict[str, Any]) -> None:
            st = normalize_status(st)
            if st.get("status") in ("abandoned", "waiting_target"):
                st["last_error"] = reason
                outcome["status"] = st.get("status")
                return
            now_ts_epoch = now_ts()
            st["status"] = "stuck"
            st["last_error"] = reason
            st["last_failure_type"] = "host_crash"
            st["failure_type"] = "host_crash"
            st["worker_pid"] = None
            st["container"] = None
            st["finished_at"] = now
            st["last_activity_at"] = now
            st["last_result_file"] = str(result_path)
            st.pop("sandbox_agent_dir", None)
            if archive_result and archive_result.exists():
                st["last_attempt_result_file"] = str(archive_result)
            if exp_snapshot and exp_snapshot.exists():
                st["last_exp_snapshot"] = str(exp_snapshot)
            if started_ts:
                st["elapsed_sec"] = duration
                st["total_elapsed_sec"] = round(
                    float(st.get("total_elapsed_sec") or 0) + duration, 2
                )
            tokens, new_total = self._attempt_tokens_for_status(st, usage, attempt_no)
            st["tokens_total"] = new_total
            if usage_total(usage) > 0:
                st["last_usage"] = usage
            prev = next(
                (
                    e for e in st.get("attempt_history") or []
                    if isinstance(e, dict) and int(e.get("attempt") or 0) == attempt_no
                ),
                {},
            )
            entry = {
                "attempt": attempt_no,
                "started_at": prev.get("started_at") or st.get("started_at") or now,
                "finished_at": now,
                "status": "stuck",
                "failure_type": "host_crash",
                "last_error": reason,
                "summary": prev.get("summary") or st.get("last_summary"),
                "next_steps": prev.get("next_steps") or st.get("last_next_steps"),
                "flag_candidate": prev.get("flag_candidate"),
                "rejected_flags": prev.get("rejected_flags") or self._collect_rejected(cid, st),
                "tokens": tokens,
                "tokens_total": int(st.get("tokens_total") or 0),
                "duration_sec": duration,
                "result_file": str(archive_result) if archive_result and archive_result.exists() else str(result_path),
                "result_file_latest": str(result_path),
                "exit_reason": reason,
                "thinking": prev.get("thinking") or select_attempt_thinking(self.cfg, st, attempt_no),
                "model": prev.get("model") or select_attempt_model(self.cfg, st, attempt_no),
                "source": prev.get("source") or st.get("last_attempt_source"),
                "host_crash": True,
            }
            upsert_attempt_history(st, entry)
            hist = self._history_entries(st)
            st["infra_failures"] = sum(
                1 for e in hist if str(e.get("failure_type") or "") in INFRA_FAILURE_TYPES
            )
            st["auto_retry_scheduled"] = False
            st["next_retry_at"] = None
            st["next_strategy"] = self._next_strategy_text(st)
            outcome["status"] = "stuck"
            outcome["tokens"] = tokens
            outcome["tokens_total"] = new_total

        try:
            updated = update_status(self.cfg, cid, mut)
        except FileNotFoundError:
            return
        if updated.get("status") in ("stuck", "partial") and self.auto_retry_enabled():
            can, retry_reason = self._can_retry_status(cid, updated)
            def mut_retry(s: dict[str, Any]) -> None:
                if can:
                    delay = self._retry_backoff_seconds(s, attempt_no)
                    s["auto_retry_scheduled"] = True
                    s["next_retry_at"] = _iso_from_ts(now_ts() + delay)
                    s["retry_source"] = "consult" if retry_reason == "consult_retry" else "auto_retry"
                    s["retry_uses_extra_attempt"] = self._retry_needs_extra_attempt(s, retry_reason)
                    s["auto_retry_exhausted"] = False
                    s["last_retry_reason"] = retry_reason
                else:
                    s["auto_retry_scheduled"] = False
                    s["next_retry_at"] = None
                    s["retry_source"] = None
                    s["retry_uses_extra_attempt"] = False
                    s["auto_retry_exhausted"] = retry_reason in (
                        "max_attempts",
                        "max_infra_retries",
                        "global_budget",
                    )
                    s["last_retry_blocked_reason"] = retry_reason
            try:
                updated = update_status(self.cfg, cid, mut_retry)
            except FileNotFoundError:
                pass
        elif updated.get("status") == "stuck":
            try:
                updated = update_status(
                    self.cfg,
                    cid,
                    lambda s: (
                        s.__setitem__("auto_retry_scheduled", False),
                        s.__setitem__("next_retry_at", None),
                    ),
                )
            except FileNotFoundError:
                pass
        log_event(
            self.cfg,
            "worker_recovered_stale",
            challenge_id=cid,
            pid=pid,
            reason=reason,
            failure_type="host_crash",
            attempts=attempt_no,
            tokens=outcome.get("tokens"),
            tokens_total=outcome.get("tokens_total"),
            status=updated.get("status"),
            auto_retry_scheduled=updated.get("auto_retry_scheduled"),
        )
        if updated.get("status") in ("stuck", "partial"):
            self._maybe_auto_consult(cid, updated)

    def _mark_stuck(self, cid: str, reason: str) -> None:
        cleanup_sandbox(self.cfg, cid)
        self.cleanup_agent_dir_for_status(cid)

        def mut(st: dict[str, Any]) -> None:
            if st.get("status") in ("abandoned", "waiting_target"):
                st["last_error"] = reason
                return
            st["status"] = "stuck"
            st["last_error"] = reason
            st["finished_at"] = now_iso()
            st["container"] = None
            if st.get("started_at"):
                started = parse_iso(st["started_at"])
                if started:
                    st["elapsed_sec"] = round(max(0.0, now_ts() - started), 2)

        try:
            update_status(self.cfg, cid, mut)
        except FileNotFoundError:
            pass

    def _already_logged_valid(self, cid: str, flag: str, *, sub_id: str = "main") -> bool:
        for rec in read_jsonl(path_cfg(self.cfg, "flags_ledger")):
            if (
                rec.get("challenge_id") == cid
                and rec.get("flag") == flag
                and rec.get("valid")
                and str(rec.get("sub_id") or "main") == str(sub_id or "main")
            ):
                return True
        return False

    def _ledger_has_record(self, cid: str, sub_id: str, flag: str, valid: bool) -> bool:
        for rec in read_jsonl(path_cfg(self.cfg, "flags_ledger")):
            if (
                rec.get("challenge_id") == cid
                and rec.get("flag") == flag
                and bool(rec.get("valid")) == bool(valid)
                and str(rec.get("sub_id") or "main") == str(sub_id or "main")
            ):
                return True
        return False

    def _platform_flag_status(self, cid: str, sub_id: str, flag: str) -> str | None:
        """Latest platform submission outcome recorded by ops.py (ok/fail/none)."""
        path = path_cfg(self.cfg, "state_dir") / "submissions.jsonl"
        outcome: str | None = None
        for rec in read_jsonl(path):
            if (
                rec.get("challenge_id") == cid
                and str(rec.get("flag") or "") == flag
                and str(rec.get("sub_id") or "main") == str(sub_id or "main")
            ):
                outcome = "ok" if rec.get("ok") else "fail"
        return outcome

    def verify_and_record(
        self,
        cid: str,
        st: dict[str, Any],
        source: str = "worker",
        *,
        sub_id: str = "main",
        flag: str | None = None,
        name: str | None = None,
        confidence: str | None = None,
        evidence: str | None = None,
    ) -> tuple[bool, str]:
        if flag is None:
            flag = (st.get("flag") or st.get("candidate_flag") or "").strip()
        flag = (flag or "").strip()
        sub_id = str(sub_id or "main")
        if not flag:
            return False, "no flag candidate"
        # Never trust worker-written flag_verified; the ledger is authoritative.
        if self._already_logged_valid(cid, flag, sub_id=sub_id):
            return True, "already verified"
        valid, reason = verify_flag_format(self.cfg, flag, st)
        ledger = path_cfg(self.cfg, "flags_ledger")
        if not self._ledger_has_record(cid, sub_id, flag, valid):
            conf = normalize_flag_confidence(confidence) if confidence is not None else None
            rec = {
                "ts": now_iso(),
                "challenge_id": cid,
                "category": st.get("category"),
                "name": st.get("name"),
                "sub_id": sub_id,
                "sub_name": name or sub_id,
                "flag": flag if valid else flag[:200],
                "valid": bool(valid),
                "reason": reason,
                "source": source,
            }
            if conf is not None:
                rec["confidence"] = conf
                rec["flag_confidence"] = conf
            if evidence is not None:
                rec["evidence"] = normalize_evidence(evidence)
            append_jsonl(ledger, rec)
        return valid, reason

    def finalize_challenge(
        self,
        cid: str,
        *,
        exit_code: int | None,
        hard_timeout: bool = False,
        kill_reason: str | None = None,
    ) -> None:
        cdir = challenge_dir(self.cfg, cid)
        result_file = path_cfg(self.cfg, "results_dir") / f"{slug_of(cid)}.json"
        pre_status = read_status_path(cdir / "status.json") or {}
        pre_attempt = max(1, int(pre_status.get("attempts") or 1))
        archive_result, exp_snapshot = self._snapshot_attempt_artifacts(cid, pre_attempt, result_file)
        result_data: dict[str, Any] = {}
        if result_file.exists():
            try:
                loaded = json.loads(result_file.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    result_data = loaded
            except Exception:
                result_data = {}
        outcome: dict[str, Any] = {}

        def mut(st: dict[str, Any]) -> None:
            st = normalize_status(st)
            prev_status = st.get("status")
            flags = normalize_flags(st)
            previous_rejected = self._collect_rejected(cid, st)

            for item in flags:
                flag = str(item.get("flag") or "").strip()
                if not flag:
                    item["verified"] = False
                    item["verified_at"] = None
                    continue
                sub_id = str(item.get("id") or "main")
                sub_name = item.get("name") or sub_id
                confidence = normalize_flag_confidence(
                    item.get("flag_confidence", item.get("confidence"))
                )
                evidence = normalize_evidence(item.get("evidence"))
                item["flag_confidence"] = confidence
                item["confidence"] = confidence
                if evidence:
                    item["evidence"] = evidence
                platform_status = self._platform_flag_status(cid, sub_id, flag)
                if platform_status == "ok":
                    valid, reason = True, "platform_confirmed"
                    item["platform_verified"] = True
                    item["platform_status"] = "ok"
                    item.pop("needs_review", None)
                    item.pop("review_reason", None)
                    item["review_status"] = "confirmed"
                elif platform_status == "fail":
                    valid, reason = False, "platform rejected"
                    item["platform_verified"] = False
                    item["platform_status"] = "fail"
                    item.pop("needs_review", None)
                    item["review_status"] = "rejected"
                else:
                    already = self._already_logged_valid(cid, flag, sub_id=sub_id)
                    if already:
                        valid, reason = True, "already verified"
                    else:
                        valid, reason = self.verify_and_record(
                            cid,
                            st,
                            source="worker",
                            sub_id=sub_id,
                            flag=flag,
                            name=sub_name,
                            confidence=confidence,
                            evidence=evidence,
                        )
                    if valid:
                        if not already:
                            log_event(
                                self.cfg,
                                "flag_verified",
                                challenge_id=cid,
                                sub_id=sub_id,
                                flag=flag,
                                confidence=confidence,
                                evidence=evidence,
                            )
                    else:
                        log_event(
                            self.cfg,
                            "flag_rejected",
                            challenge_id=cid,
                            sub_id=sub_id,
                            reason=reason,
                        )
                if valid:
                    item["verified"] = True
                    if not item.get("verified_at"):
                        item["verified_at"] = now_iso()
                    item["reason"] = reason if reason in ("platform_confirmed", "ok", "already verified") else "ok"
                    review_reasons: list[str] = []
                    if platform_status != "ok":
                        wrapped = detect_flag_wrapping(flag, previous_rejected)
                        if wrapped:
                            review_reasons.append(wrapped)
                        if confidence == "low":
                            review_reasons.append("low flag confidence")
                    if review_reasons and not item.get("platform_verified"):
                        item["needs_review"] = True
                        item["review_status"] = "pending"
                        item["review_reason"] = "; ".join(review_reasons)
                    elif platform_status == "ok":
                        item.pop("needs_review", None)
                        item.pop("review_reason", None)
                        item["review_status"] = "confirmed"
                else:
                    item["verified"] = False
                    item["verified_at"] = None
                    item["reason"] = f"flag rejected: {reason}"
                    item.pop("needs_review", None)
                    item.pop("review_reason", None)

            st["flags"] = [it for it in flags if str(it.get("flag") or "").strip()]
            sync_legacy_from_flags(st)
            progress = compute_flag_progress(st)
            st["flags_progress"] = {
                "verified": progress["verified"],
                "total": progress["total"],
                "complete": progress["complete"],
                "partial": progress["partial"],
                "progress": progress["progress"],
            }

            if prev_status == "abandoned" or str(st.get("status")) == "abandoned":
                st["status"] = "abandoned"
                st["worker_pid"] = None
                st["container"] = None
                st["auto_retry_scheduled"] = False
                st["next_retry_at"] = None
                st["finished_at"] = st.get("finished_at") or now_iso()
                outcome["status"] = "abandoned"
                return

            if prev_status == "waiting_target" or str(st.get("status")) == "waiting_target":
                st["status"] = "waiting_target"
                st["last_error"] = st.get("last_error") or "waiting for target address"
                st["worker_pid"] = None
                st["container"] = None
                st["auto_retry_scheduled"] = False
                st["next_retry_at"] = None
                st["finished_at"] = now_iso()
                outcome["status"] = "waiting_target"
                return

            candidates = st["flags"]
            invalid_items = [it for it in candidates if not it.get("verified")]
            review_items = [
                it
                for it in candidates
                if it.get("flag")
                and it.get("verified")
                and it.get("needs_review")
                and not it.get("platform_verified")
            ]
            if progress["complete"]:
                if review_items:
                    st["status"] = "needs_review"
                    reasons = "; ".join(
                        str(it.get("review_reason") or "needs review") for it in review_items
                    )
                    st["last_error"] = (
                        "flag candidate needs manual review (" + reasons[:260] + "); "
                        "confirm with ops.py flag-result --ok/--fail"
                    )
                else:
                    st["status"] = "solved"
                    st["last_error"] = None
            elif progress["partial"]:
                if review_items:
                    st["status"] = "needs_review"
                    reasons = "; ".join(
                        str(it.get("review_reason") or "needs review") for it in review_items
                    )
                    st["last_error"] = (
                        "flag candidate needs manual review (" + reasons[:260] + "); "
                        "confirm with ops.py flag-result --ok/--fail"
                    )
                else:
                    st["status"] = "partial"
                    st["last_error"] = f"partial: {progress['progress']} subquestions verified"
            else:
                reason_msg: str | None = None
                if candidates and invalid_items:
                    reason_msg = str(invalid_items[0].get("reason") or "flag rejected")
                elif prev_status in ("solved", "solved_candidate"):
                    reason_msg = "solved without flag candidate"
                elif kill_reason:
                    reason_msg = kill_reason
                elif hard_timeout:
                    reason_msg = "worker hard-timeout killed by coordinator"
                elif prev_status in ("running", "queued", "todo"):
                    reason_msg = f"worker exited rc={exit_code} without final status"
                else:
                    reason_msg = st.get("last_error")
                st["status"] = "stuck"
                if reason_msg:
                    if st.get("last_error") and kill_reason and kill_reason in str(st.get("last_error")):
                        pass
                    else:
                        st["last_error"] = reason_msg

            now = now_iso()
            st["finished_at"] = now
            st["worker_pid"] = None
            st["container"] = None
            started = parse_iso(st.get("started_at"))
            if started:
                elapsed = round(max(0.0, now_ts() - started), 2)
                st["elapsed_sec"] = elapsed
                st["total_elapsed_sec"] = round(float(st.get("total_elapsed_sec") or 0) + elapsed, 2)
            if result_file.exists():
                st["last_result_file"] = str(result_file)
            if archive_result and archive_result.exists():
                st["last_attempt_result_file"] = str(archive_result)
            if exp_snapshot and exp_snapshot.exists():
                st["last_exp_snapshot"] = str(exp_snapshot)

            rejected = self._collect_rejected(cid, st)
            failure_type = classify_failure(
                st,
                result=result_data,
                kill_reason=kill_reason,
                exit_code=exit_code,
                rejected_flags=rejected,
            )
            st["last_failure_type"] = None if st.get("status") == "solved" else failure_type
            attempt_no = max(1, int(st.get("attempts") or 1))
            prev_entry = next(
                (
                    e for e in st.get("attempt_history") or []
                    if isinstance(e, dict) and int(e.get("attempt") or 0) == attempt_no
                ),
                {},
            )
            usage = result_data.get("usage") if isinstance(result_data.get("usage"), dict) else {}
            tokens_attempt, new_total = self._attempt_tokens_for_status(st, usage, attempt_no)
            st["tokens_total"] = new_total
            if usage_total(usage) > 0:
                st["last_usage"] = usage
            flag_candidate = None
            for it in st.get("flags") or []:
                if it.get("verified") and it.get("flag"):
                    flag_candidate = it.get("flag")
                    break
            if not flag_candidate:
                for it in st.get("flags") or []:
                    if it.get("flag"):
                        flag_candidate = it.get("flag")
                        break
            budget_reason = result_data.get("budget_exceeded") if isinstance(result_data, dict) else None
            exit_reason = (
                kill_reason
                or budget_reason
                or (result_data.get("error_message") if isinstance(result_data, dict) else None)
                or (f"exit_code={exit_code}" if exit_code is not None else None)
                or failure_type
            )
            result_for_history = (
                str(archive_result)
                if archive_result and archive_result.exists()
                else str(result_file)
            )
            candidate_conf = None
            candidate_evidence = None
            for it in st.get("flags") or []:
                if it.get("flag"):
                    candidate_conf = it.get("flag_confidence") or it.get("confidence")
                    candidate_evidence = it.get("evidence")
                    if it.get("flag") == flag_candidate:
                        break
            entry = {
                "attempt": attempt_no,
                "started_at": st.get("started_at"),
                "finished_at": now,
                "status": st.get("status"),
                "failure_type": failure_type,
                "last_error": st.get("last_error"),
                "summary": st.get("last_summary"),
                "next_steps": st.get("last_next_steps"),
                "flag_candidate": flag_candidate,
                "flag_confidence": candidate_conf,
                "evidence": candidate_evidence,
                "rejected_flags": rejected,
                "tokens": tokens_attempt,
                "tokens_total": int(st.get("tokens_total") or 0),
                "duration_sec": result_data.get("duration_sec") if isinstance(result_data, dict) and result_data.get("duration_sec") is not None else st.get("elapsed_sec"),
                "result_file": result_for_history,
                "result_file_latest": str(result_file),
                "exit_reason": str(exit_reason)[:500] if exit_reason else failure_type,
                "thinking": prev_entry.get("thinking") or select_attempt_thinking(self.cfg, st, attempt_no),
                "model": prev_entry.get("model") or select_attempt_model(self.cfg, st, attempt_no),
                "sandbox_exit_diagnostics": (
                    result_data.get("sandbox_exit_diagnostics") if isinstance(result_data, dict) else None
                ),
            }
            if exp_snapshot and exp_snapshot.exists():
                entry["exp_snapshot"] = str(exp_snapshot)
            upsert_attempt_history(st, entry)
            hist = self._history_entries(st)
            st["infra_failures"] = sum(
                1 for e in hist if str(e.get("failure_type") or "") in INFRA_FAILURE_TYPES
            )

            if st.get("status") in ("stuck", "partial"):
                if self.auto_retry_enabled():
                    can, retry_reason = self._can_retry_status(cid, st)
                    if can:
                        delay = self._retry_backoff_seconds(st, attempt_no)
                        st["auto_retry_scheduled"] = True
                        st["next_retry_at"] = _iso_from_ts(now_ts() + delay)
                        st["retry_source"] = "consult" if retry_reason == "consult_retry" else "auto_retry"
                        st["retry_uses_extra_attempt"] = self._retry_needs_extra_attempt(st, retry_reason)
                        st["auto_retry_exhausted"] = False
                        st["last_retry_reason"] = retry_reason
                    else:
                        st["auto_retry_scheduled"] = False
                        st["next_retry_at"] = None
                        st["retry_source"] = None
                        st["retry_uses_extra_attempt"] = False
                        st["auto_retry_exhausted"] = retry_reason in (
                            "max_attempts",
                            "max_infra_retries",
                            "global_budget",
                        )
                        st["last_retry_blocked_reason"] = retry_reason
                else:
                    st["auto_retry_scheduled"] = False
                    st["next_retry_at"] = None
                st["next_strategy"] = self._next_strategy_text(st)
            else:
                st["auto_retry_scheduled"] = False
                st["next_retry_at"] = None
                st["retry_source"] = None
                if st.get("status") == "solved":
                    st["auto_retry_exhausted"] = False
            outcome["status"] = st.get("status")
            outcome["progress"] = progress["progress"]
            outcome["last_error"] = st.get("last_error")

        cleanup_sandbox(self.cfg, cid)
        clear_wrapup_request(self.cfg, cid)
        try:
            updated = update_status(self.cfg, cid, mut)
        except FileNotFoundError:
            self.release_container(cid)
            return
        self.release_container(cid)
        log_event(
            self.cfg,
            "challenge_finalized",
            challenge_id=cid,
            status=updated.get("status"),
            progress=outcome.get("progress"),
            exit_code=exit_code,
            elapsed_sec=updated.get("elapsed_sec"),
            last_error=updated.get("last_error"),
            kill_reason=kill_reason,
            failure_type=updated.get("last_failure_type"),
            auto_retry_scheduled=updated.get("auto_retry_scheduled"),
            next_retry_at=updated.get("next_retry_at"),
        )
        if updated.get("status") in ("stuck", "partial"):
            self._maybe_auto_consult(cid, updated)

    # ---------- scheduling ----------
    def schedule(self) -> int:
        self.refresh_policy(log_change=True)
        active = active_wave(self.cfg)
        retry_on_wave3 = bool((self.cfg.get("scheduling") or {}).get("requeue_stuck_on_wave3", True))
        statuses = self.all_statuses()

        for st in statuses:
            cid = st.get("id")
            if not cid:
                continue
            wave = int(st.get("wave") or 1)
            eligible = active is None or wave <= active
            if not eligible:
                continue
            if st.get("paused"):
                continue
            interaction = get_interaction(st)
            status = st.get("status")

            if interaction == "remote":
                if status == "waiting_target" and target_present(st):
                    try:
                        update_status(
                            self.cfg,
                            cid,
                            lambda s: (
                                s.__setitem__("status", "queued"),
                                s.__setitem__("finished_at", None),
                                s.__setitem__("last_error", None),
                            ),
                        )
                        st["status"] = "queued"
                        log_event(
                            self.cfg,
                            "challenge_requeued",
                            challenge_id=cid,
                            reason="target_granted",
                        )
                    except FileNotFoundError:
                        pass
                    status = "queued"
                elif status in ("todo", "queued") and not target_present(st):
                    try:
                        update_status(
                            self.cfg,
                            cid,
                            lambda s: (
                                s.__setitem__("status", "waiting_target"),
                                s.__setitem__("last_error", "waiting for target address"),
                                s.__setitem__("finished_at", None),
                            ),
                        )
                        st["status"] = "waiting_target"
                        log_event(
                            self.cfg,
                            "waiting_target",
                            challenge_id=cid,
                            reason="remote challenge has no granted target address",
                        )
                    except FileNotFoundError:
                        pass
                    continue

            if status == "todo":
                try:
                    update_status(self.cfg, cid, lambda s: s.__setitem__("status", "queued"))
                    st["status"] = "queued"
                    status = "queued"
                except FileNotFoundError:
                    pass
            elif status in ("stuck", "partial") and self.auto_retry_enabled():
                can, retry_reason = self._can_retry_status(cid, st)
                if can:
                    next_at = parse_iso(st.get("next_retry_at"))
                    due = next_at is None or next_at <= now_ts()
                    if due:
                        if interaction == "remote" and not target_present(st):
                            try:
                                update_status(
                                    self.cfg,
                                    cid,
                                    lambda s: (
                                        s.__setitem__("status", "waiting_target"),
                                        s.__setitem__("last_error", "waiting for target address"),
                                        s.__setitem__("finished_at", None),
                                        s.__setitem__("auto_retry_scheduled", False),
                                        s.__setitem__("next_retry_at", None),
                                    ),
                                )
                                st["status"] = "waiting_target"
                                log_event(
                                    self.cfg,
                                    "waiting_target",
                                    challenge_id=cid,
                                    reason="auto-retry remote challenge needs target address",
                                )
                            except FileNotFoundError:
                                pass
                            continue
                        retry_source = "consult" if retry_reason == "consult_retry" else "auto_retry"
                        try:
                            def mut_retry(s: dict[str, Any], _src: str = retry_source) -> None:
                                s["status"] = "queued"
                                s["finished_at"] = None
                                s["auto_retry_scheduled"] = False
                                s["next_retry_at"] = None
                                s["retry_source"] = _src

                            update_status(self.cfg, cid, mut_retry)
                            st["status"] = "queued"
                            st["finished_at"] = None
                            st["auto_retry_scheduled"] = False
                            st["next_retry_at"] = None
                            st["retry_source"] = retry_source
                            log_event(
                                self.cfg,
                                "challenge_requeued",
                                challenge_id=cid,
                                reason=retry_reason,
                                attempts=st.get("attempts"),
                                failure_type=st.get("last_failure_type"),
                                retry_source=retry_source,
                            )
                        except FileNotFoundError:
                            pass
            elif (
                status == "stuck"
                and not self.auto_retry_enabled()
                and retry_on_wave3
                and (active is None or active >= 3)
                and int(st.get("attempts") or 0) < self.effective_max_attempts(st)
            ):
                if interaction == "remote" and not target_present(st):
                    try:
                        update_status(
                            self.cfg,
                            cid,
                            lambda s: (
                                s.__setitem__("status", "waiting_target"),
                                s.__setitem__("last_error", "waiting for target address"),
                                s.__setitem__("finished_at", None),
                            ),
                        )
                        log_event(
                            self.cfg,
                            "waiting_target",
                            challenge_id=cid,
                            reason="stuck remote challenge retry needs target address",
                        )
                    except FileNotFoundError:
                        pass
                    continue
                try:
                    update_status(
                        self.cfg,
                        cid,
                        lambda s: (s.__setitem__("status", "queued"), s.__setitem__("finished_at", None)),
                    )
                    st["status"] = "queued"
                    log_event(self.cfg, "challenge_requeued", challenge_id=cid, reason="wave3_stuck_retry")
                except FileNotFoundError:
                    pass

        queued = []
        for s in statuses:
            if (
                s.get("status") == "queued"
                and not s.get("paused")
                and (active is None or int(s.get("wave") or 1) <= active)
                and s.get("id") not in self.children
            ):
                if get_interaction(s) == "remote" and not target_present(s):
                    continue
                queued.append(s)
        queued.sort(key=lambda s: (self.priority_score(s), s.get("created_at") or ""), reverse=True)
        max_workers = int((self.cfg.get("scheduling") or {}).get("max_workers", 6))
        free = max_workers - len(self.children)
        spawned = 0
        self._mem_blocked_last_schedule = False
        pause_all = bool((self.cfg.get("_policy_effective") or {}).get("pause_all", False))
        if pause_all:
            if queued and not self._policy_paused_logged:
                self._policy_paused_logged = True
                log_event(
                    self.cfg,
                    "policy_pause_active",
                    queued=len(queued),
                    running_workers=len(self.children),
                    reason="policy pause_all=true; existing workers continue",
                )
            return 0
        if self._policy_paused_logged:
            self._policy_paused_logged = False
            log_event(self.cfg, "policy_resumed", queued=len(queued), running_workers=len(self.children))
        if queued and free > 0:
            if not self._memory_allows_spawn():
                return 0
            if not self._disk_allows_spawn():
                return 0
        for st in queued:
            if free <= 0:
                break
            cid = st["id"]
            if self._spawn_worker(cid):
                spawned += 1
                free -= 1
        return spawned

    def _spawn_worker(self, cid: str) -> bool:
        logs_dir = path_cfg(self.cfg, "logs_dir")
        logs_dir.mkdir(parents=True, exist_ok=True)
        log_path = logs_dir / f"{slug_of(cid)}.worker.log"
        log_fh = log_path.open("a", encoding="utf-8")
        cmd = [sys.executable, str(WORKER_SCRIPT), "--challenge", cid]
        if self.config_path:
            cmd += ["--config", str(self.config_path)]
        clear_wrapup_request(self.cfg, cid)
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=log_fh,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                start_new_session=True,
                cwd=str(HARNESS_DIR),
            )
        except Exception as exc:
            log_fh.close()
            self._mark_stuck(cid, f"failed to spawn worker: {exc}")
            return False

        def mut(st: dict[str, Any]) -> None:
            st = normalize_status(st)
            st["status"] = "running"
            st["worker_pid"] = proc.pid
            st["attempts"] = int(st.get("attempts") or 0) + 1
            attempt_no = st["attempts"]
            st["started_at"] = now_iso()
            st["dispatched_at"] = now_iso()
            st["phase"] = "starting"
            st["phase_since"] = st["dispatched_at"]
            st["last_event_at"] = st["dispatched_at"]
            st["heartbeat_at"] = st["dispatched_at"]
            st["last_token_at"] = None
            st["last_tool"] = None
            st["wrapup"] = None
            st["wrapup_reason"] = None
            st["finished_at"] = None
            st["container"] = None
            st["auto_retry_scheduled"] = False
            st["next_retry_at"] = None
            # Clear previous-attempt outcome fields so a running challenge never
            # shows stale errors/results; attempt_history preserves history.
            st["failure_type"] = None
            st["last_failure_type"] = None
            st["last_error"] = None
            st["last_summary"] = None
            st["last_next_steps"] = None
            st["last_usage"] = None
            st["last_duration_sec"] = None
            st["last_stop_reason"] = None
            st["last_result_file"] = None
            st["last_attempt_result_file"] = None
            st["last_exp_snapshot"] = None
            retry_source = st.get("retry_source")
            consult_round_for_attempt = None
            try:
                pending_round = st.get("consult_pending_round")
                if pending_round is not None:
                    consult_round_for_attempt = int(pending_round)
            except (TypeError, ValueError):
                consult_round_for_attempt = None
            if retry_source == "consult":
                raw_use_extra = st.get("retry_uses_extra_attempt")
                if raw_use_extra is None:
                    uses_extra = int(st.get("consult_extra_attempts_left") or 0) > 0
                else:
                    uses_extra = bool(raw_use_extra)
                if uses_extra:
                    st["consult_extra_attempts_left"] = max(
                        0, int(st.get("consult_extra_attempts_left") or 0) - 1
                    )
                st["consult_retry"] = False
                st["retry_uses_extra_attempt"] = False
            if consult_round_for_attempt is not None:
                hist = [h for h in (st.get("consult_history") or []) if isinstance(h, dict)]
                for h in hist:
                    if int(h.get("round") or 0) == consult_round_for_attempt:
                        h["used_by_attempt"] = attempt_no
                        if not h.get("used_at"):
                            h["used_at"] = st["started_at"]
                st["consult_history"] = hist
                st["consult_pending_round"] = None

            st["last_attempt_source"] = retry_source or ("initial" if attempt_no == 1 else "auto_retry")
            thinking = select_attempt_thinking(self.cfg, st, attempt_no)
            model = select_attempt_model(self.cfg, st, attempt_no)
            st["last_attempt_thinking"] = thinking
            st["last_attempt_model"] = model
            attempt_entry = {
                "attempt": attempt_no,
                "started_at": st["started_at"],
                "finished_at": None,
                "status": "running",
                "failure_type": None,
                "last_error": None,
                "summary": None,
                "next_steps": None,
                "flag_candidate": None,
                "rejected_flags": [],
                "tokens": 0,
                "duration_sec": None,
                "result_file": None,
                "exit_reason": None,
                "thinking": thinking,
                "model": model,
                "source": st["last_attempt_source"],
            }
            if consult_round_for_attempt is not None:
                attempt_entry["consult_round"] = consult_round_for_attempt
            upsert_attempt_history(st, attempt_entry)

        try:
            updated_spawn = update_status(self.cfg, cid, mut)
        except Exception:
            updated_spawn = None
        if updated_spawn is not None:
            try:
                hs = [h for h in (updated_spawn.get("consult_history") or []) if isinstance(h, dict)]
                for h in reversed(hs):
                    if int(h.get("used_by_attempt") or 0) == int(updated_spawn.get("attempts") or 0) and h.get("request_file"):
                        from consult import _update_request_record

                        _update_request_record(
                            self.cfg,
                            Path(str(h.get("request_file"))),
                            {
                                "used_for_retry": True,
                                "used_by_attempt": int(h.get("used_by_attempt")),
                                "used_at": h.get("used_at"),
                            },
                        )
                        break
            except Exception:
                pass
        now_wall = now_ts()
        self.children[cid] = {
            "proc": proc,
            "started": time.monotonic(),
            "started_epoch": now_wall,
            "log_fh": log_fh,
            "log_path": str(log_path),
        }
        log_event(self.cfg, "worker_spawned", challenge_id=cid, pid=proc.pid, log=str(log_path))
        return True

    def _kill_worker(self, cid: str, reason: str) -> None:
        child = self.children.get(cid)
        if not child:
            return
        st_before = read_status_path(challenge_dir(self.cfg, cid) / "status.json") or {}
        proc = child["proc"]
        if proc.poll() is None:
            try:
                pgid = os.getpgid(proc.pid)
                if pgid != os.getpgrp():
                    os.killpg(pgid, signal.SIGTERM)
                else:
                    os.kill(proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            except Exception:
                try:
                    proc.terminate()
                except Exception:
                    pass
            try:
                proc.wait(timeout=0.5)
            except Exception:
                try:
                    pgid = os.getpgid(proc.pid)
                    if pgid != os.getpgrp():
                        os.killpg(pgid, signal.SIGKILL)
                    else:
                        os.kill(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass
                try:
                    proc.wait(timeout=5)
                except Exception:
                    pass
        cleanup_sandbox(self.cfg, cid)
        self.cleanup_agent_dir_for_status(cid, st_before)
        self._cleanup_proc_agent_dirs(cid)
        kill_orphan_worker_rpc_children(self.cfg, cid)
        clear_wrapup_request(self.cfg, cid)
        attempt_before = int(st_before.get("attempts") or 0)
        kill_extra: dict[str, Any] = {"attempt": attempt_before} if attempt_before > 0 else {}
        if child.get("wrapup_requested"):
            stw = st_before.get("wrapup") if isinstance(st_before.get("wrapup"), dict) else {}
            now_wall = now_ts()
            deadline_epoch = child.get("wrapup_deadline_epoch") or stw.get("deadline_epoch")
            deadline_iso = (
                child.get("wrapup_deadline_iso")
                or stw.get("deadline")
                or self._ws_iso(float(deadline_epoch))
                if deadline_epoch is not None
                else stw.get("deadline")
            )
            abort_reason = (
                f"coordinator wrapup deadline expired: {reason}"
                if "stall" in str(reason).lower() or "timeout" in str(reason).lower() or "wrapup" in str(reason).lower()
                else str(reason)
            )
            kill_extra["wrapup"] = {
                "enabled": bool((self.cfg.get("worker") or {}).get("wrapup_enabled", True)),
                "triggered": True,
                "trigger": child.get("wrapup_trigger") or stw.get("trigger"),
                "reason": child.get("wrapup_requested"),
                "started_at": stw.get("started_at") or (
                    self._ws_iso(float(child["wrapup_started_epoch"]))
                    if child.get("wrapup_started_epoch") is not None
                    else None
                ),
                "deadline": deadline_iso,
                "deadline_epoch": deadline_epoch,
                "grace_sec": stw.get("grace_sec") if stw.get("grace_sec") is not None else resolve_wrapup_limits(self.cfg).get("grace_sec"),
                "deadline_extended": int(stw.get("deadline_extended") or 0),
                "completed": bool(stw.get("completed")),
                "timed_out": True,
                "aborted": True,
                "aborted_at": now_iso(),
                "abort_reason": abort_reason,
                "abort_kind": "coordinator_kill",
            }
            kill_extra["aborted_at"] = kill_extra["wrapup"]["aborted_at"]
            kill_extra["abort_reason"] = abort_reason
        result_path, result_data = self.write_kill_result(
            cid,
            reason,
            returncode=proc.poll(),
            extra=kill_extra or None,
        )
        log_event(
            self.cfg,
            "worker_killed",
            challenge_id=cid,
            reason=reason,
            result_file=str(result_path),
        )
        self._mark_stuck(cid, reason)
        self._record_kill_attempt(cid, reason, result_path)
        self.release_container(cid)
        child["kill_reason"] = reason
        child["hard_timeout"] = reason.startswith("worker hard timeout")

    def _notify_stall(self, cid: str, reason: str) -> None:
        log_event(
            self.cfg,
            "worker_stalled",
            challenge_id=cid,
            reason=reason,
            kill=bool((self.cfg.get("scheduling") or {}).get("kill_on_stall", True)),
        )

    def _worker_wrapup_settings(self) -> tuple[bool, float]:
        worker_cfg = self.cfg.get("worker") or {}
        raw = worker_cfg.get("rpc_enabled", True)
        if isinstance(raw, str):
            rpc = raw.strip().lower() not in ("0", "false", "no", "off")
        else:
            rpc = bool(raw)
        wrap = bool(worker_cfg.get("wrapup_enabled", True))
        limits = resolve_wrapup_limits(self.cfg)
        grace = float(limits.get("grace_sec") or 0.0)
        return (rpc and wrap and grace > 0), grace

    def _ws_iso(self, epoch: float) -> str:
        from datetime import datetime, timezone

        return (
            datetime.fromtimestamp(float(epoch), timezone.utc)
            .astimezone()
            .isoformat(timespec="seconds")
        )

    def _sync_wrapup_deadline(
        self,
        cid: str,
        child: dict[str, Any],
        st: dict[str, Any],
        now_mono: float,
        grace: float,
    ) -> None:
        """Synchronize coordinator wrapup deadline with worker wall-clock state.

        Both sides use explicit wall-clock deadline_epoch (and matching
        deadline ISO) capped at wrapup_started + max_wait_sec (grace +
        wrapup_tool_extend_max_sec unless wrapup_max_wait_sec overrides it).
        """
        if not child.get("wrapup_requested"):
            return
        limits = resolve_wrapup_limits(self.cfg)
        max_wait = float(limits.get("max_wait_sec") or 0.0)
        extend_max = float(limits.get("tool_extend_max_sec") or 0.0)
        now_wall = now_ts()
        w = st.get("wrapup") if isinstance(st.get("wrapup"), dict) else {}
        status_started = w.get("started_epoch") or parse_iso(w.get("started_at"))
        child_started = child.get("wrapup_started_epoch")
        candidates_start: list[float] = []
        for _x in (status_started, child_started):
            if _x is None:
                continue
            try:
                candidates_start.append(float(_x))
            except (TypeError, ValueError):
                continue
        started_epoch: float | None = None
        if candidates_start:
            started_epoch = min(candidates_start)
            child["wrapup_started_epoch"] = started_epoch
        cap_epoch = started_epoch + max_wait if started_epoch is not None and max_wait > 0 else None

        def _child_current_epoch() -> float:
            raw = child.get("wrapup_deadline_epoch")
            if raw is not None:
                try:
                    return float(raw)
                except (TypeError, ValueError):
                    pass
            cur_mono = float(child.get("wrapup_deadline") or 0.0)
            if cur_mono <= 0:
                return 0.0
            return now_wall + max(0.0, cur_mono - now_mono)

        def _set_child_deadline(epoch: float) -> None:
            if cap_epoch is not None:
                epoch = min(epoch, cap_epoch)
            child["wrapup_deadline_epoch"] = epoch
            child["wrapup_deadline"] = now_mono + max(0.05, epoch - now_wall)
            child["wrapup_deadline_iso"] = self._ws_iso(epoch)

        # Respect a deadline reported by the worker (same wall-clock epoch), but
        # never past the configured wrapup cap.
        wd_epoch_raw = w.get("deadline_epoch")
        wd_epoch: float | None = None
        if wd_epoch_raw is not None:
            try:
                wd_epoch = float(wd_epoch_raw)
            except (TypeError, ValueError):
                wd_epoch = None
        if wd_epoch is None:
            wd_epoch = parse_iso(w.get("deadline"))
        if wd_epoch is not None:
            if cap_epoch is not None:
                wd_epoch = min(wd_epoch, cap_epoch)
            current_epoch = _child_current_epoch()
            if wd_epoch > current_epoch + 0.05:
                _set_child_deadline(wd_epoch)

        # Clamp any existing child deadline (from the initial coordinator
        # request) to the same cap.
        if cap_epoch is not None and _child_current_epoch() > cap_epoch:
            _set_child_deadline(cap_epoch)
        if grace <= 0:
            return
        # Fallback: if an in-flight tool is emitting bookkeeping activity but
        # the status deadline has not been flushed yet, extend by the remaining
        # grace after its last start/update event (ISO timestamps are
        # second-resolution, so keep 1s of slack when status is absent).
        raw_started = child.get("started_epoch") or parse_iso(st.get("started_at")) or now_wall
        try:
            started_attempt_epoch = float(int(float(raw_started)))
        except (TypeError, ValueError):
            started_attempt_epoch = float(now_wall)
        try:
            info = inspect_activity(challenge_dir(self.cfg, cid), since=started_attempt_epoch)
        except Exception:
            info = {}
        if not info.get("in_flight"):
            return
        last_epoch = float(info.get("last_tool_activity_ts") or 0.0)
        status_tool_epoch = parse_iso(st.get("last_tool_event_at")) or 0.0
        if status_tool_epoch >= started_attempt_epoch:
            last_epoch = max(last_epoch, float(status_tool_epoch))
        if last_epoch < started_attempt_epoch:
            return
        silence = max(0.0, now_wall - last_epoch)
        if silence >= grace:
            return
        candidate_epoch = last_epoch + grace + 1.0
        if extend_max <= 0 and wd_epoch is not None:
            return
        if cap_epoch is not None:
            candidate_epoch = min(candidate_epoch, cap_epoch)
        if candidate_epoch > _child_current_epoch() + 0.05:
            _set_child_deadline(candidate_epoch)

    def _request_graceful_wrapup(
        self, cid: str, child: dict[str, Any], reason: str, *, trigger: str
    ) -> bool:
        """Ask the RPC worker to wrap up gracefully instead of force-killing it."""
        graceful, grace = self._worker_wrapup_settings()
        if not graceful or child.get("wrapup_requested"):
            return False
        limits = resolve_wrapup_limits(self.cfg)
        max_wait = float(limits.get("max_wait_sec") or 0.0)
        now_mono = time.monotonic()
        now_wall = now_ts()
        st = read_status_path(challenge_dir(self.cfg, cid) / "status.json") or {}
        phase = str(st.get("phase") or "")
        if phase == "wrapping_up":
            w = st.get("wrapup") if isinstance(st.get("wrapup"), dict) else {}
            started_epoch = w.get("started_epoch") or parse_iso(w.get("started_at")) or now_wall
            deadline_epoch = w.get("deadline_epoch") or parse_iso(w.get("deadline")) or (float(started_epoch) + grace)
            try:
                deadline_epoch = float(deadline_epoch)
                started_epoch = float(started_epoch)
            except (TypeError, ValueError):
                started_epoch = now_wall
                deadline_epoch = now_wall + grace
            if max_wait > 0:
                deadline_epoch = min(deadline_epoch, started_epoch + max_wait)
            child["wrapup_requested"] = reason
            child["wrapup_trigger"] = trigger
            child["wrapup_kill_reason"] = reason
            child["wrapup_started_epoch"] = started_epoch
            child["wrapup_deadline_epoch"] = deadline_epoch
            child["wrapup_deadline_iso"] = self._ws_iso(deadline_epoch)
            child["wrapup_deadline"] = now_mono + max(0.05, deadline_epoch - now_wall)
            log_event(
                self.cfg,
                "worker_wrapup_observed",
                challenge_id=cid,
                trigger=trigger,
                reason=reason,
                grace_sec=grace,
                deadline=child["wrapup_deadline_iso"],
                deadline_epoch=deadline_epoch,
            )
            return True
        started_epoch = now_wall
        deadline_epoch = now_wall + grace
        if max_wait > 0:
            deadline_epoch = min(deadline_epoch, started_epoch + max_wait)
        try:
            write_wrapup_request(
                self.cfg,
                cid,
                reason,
                trigger=trigger,
                deadline_epoch=deadline_epoch,
                started_epoch=started_epoch,
            )
        except Exception:
            return False
        child["wrapup_requested"] = reason
        child["wrapup_trigger"] = trigger
        child["wrapup_kill_reason"] = reason
        child["wrapup_started_epoch"] = started_epoch
        child["wrapup_deadline_epoch"] = deadline_epoch
        child["wrapup_deadline_iso"] = self._ws_iso(deadline_epoch)
        child["wrapup_deadline"] = now_mono + max(0.05, deadline_epoch - now_wall)
        try:
            append_activity(
                self.cfg,
                cid,
                "worker",
                f"graceful wrapup requested by coordinator: {reason[:160]}",
                update=False,
            )
        except Exception:
            pass
        log_event(
            self.cfg,
            "worker_wrapup_requested",
            challenge_id=cid,
            trigger=trigger,
            reason=reason,
            grace_sec=grace,
            deadline_in_sec=round(deadline_epoch - now_wall, 2),
            deadline=child["wrapup_deadline_iso"],
            deadline_epoch=deadline_epoch,
            max_wait_sec=max_wait,
        )
        return True

    def _check_stall(self, cid: str, st: dict[str, Any], child: dict[str, Any], now: float) -> str | None:
        worker_cfg = self.cfg.get("worker") or {}
        stall_sec = float(worker_cfg.get("stall_sec") or 0)
        if stall_sec <= 0:
            return None
        try:
            inflight_max = float(worker_cfg.get("inflight_tool_max_sec", 600) or 600)
        except (TypeError, ValueError):
            inflight_max = 600.0
        cdir = challenge_dir(self.cfg, cid)
        phase = str(st.get("phase") or "").strip()
        if phase in ("wrapping_up", "finished"):
            return None
        raw_started = child.get("started_epoch") or parse_iso(st.get("started_at")) or now
        try:
            # Activity timestamps are second-resolution ISO strings; truncate the
            # wall-clock cutoff so same-second tool starts are not skipped.
            started_epoch = float(int(float(raw_started)))
        except (TypeError, ValueError):
            started_epoch = float(now)
        # Only records from the current attempt count: previous attempts' open
        # tool starts may remain in activity.jsonl after a stall/kill/timeout.
        info = inspect_activity(cdir, since=started_epoch)
        if info.get("in_flight"):
            # In-flight tool stall is based on silence since the last
            # start/update event, not a fixed cap from tool start. Updates
            # emitted as tool_execution_update count as tool activity.
            last_tool_epoch = float(info.get("last_tool_activity_ts") or 0.0)
            status_tool_epoch = parse_iso(st.get("last_tool_event_at")) or 0.0
            if status_tool_epoch >= started_epoch:
                last_tool_epoch = max(last_tool_epoch, float(status_tool_epoch))
            if last_tool_epoch > 0:
                silence_age: float | None = max(0.0, now - last_tool_epoch)
            else:
                silence_age = info.get("oldest_inflight_age")
            if inflight_max > 0 and silence_age is not None and silence_age > inflight_max:
                return (
                    f"in-flight tool call no start/update event for {int(silence_age)}s "
                    f"(> inflight_tool_max_sec={inflight_max:g}s)"
                )
            # Under the per-tool silence limit an active tool call counts as activity.
            return None
        activity_epoch = max(float(info.get("last_ts") or 0), float(started_epoch))
        notes_epoch = float(parse_iso(st.get("notes_updated_at")) or 0)
        try:
            notes_mtime = (cdir / "notes.md").stat().st_mtime
            notes_epoch = max(notes_epoch, notes_mtime)
        except Exception:
            pass
        notes_epoch = max(notes_epoch, float(started_epoch))
        activity_age = now - activity_epoch
        notes_age = now - notes_epoch
        phase_since_epoch = parse_iso(st.get("phase_since")) or 0.0
        last_token_epoch = parse_iso(st.get("last_token_at")) or 0.0

        # Phase-aware stall semantics (RPC workers):
        #  - streaming_model with fresh token deltas is never stalled;
        #  - tool_running is bounded by inflight_tool_max_sec;
        #  - idle/waiting_model with no progress beyond stall_sec is stalled
        #    (coordinator then requests graceful wrapup first).
        if phase == "streaming_model":
            if last_token_epoch > 0 and now - last_token_epoch <= stall_sec:
                return None
            if phase_since_epoch > 0 and now - phase_since_epoch <= stall_sec:
                return None
        elif phase in ("idle", "waiting_model"):
            progress_epoch = max(activity_epoch, notes_epoch, phase_since_epoch)
            age = now - progress_epoch
            if age > stall_sec:
                return (
                    f"phase={phase} no progress for {int(age)}s (> {stall_sec:g}s); "
                    f"no activity for {int(activity_age)}s; "
                    f"notes.md not updated for {int(notes_age)}s"
                )
            return None
        elif phase == "tool_running" and not info.get("in_flight"):
            status_tool_epoch = parse_iso(st.get("last_tool_event_at")) or 0.0
            if status_tool_epoch < started_epoch:
                status_tool_epoch = 0.0
            tool_epoch = max(phase_since_epoch, activity_epoch, float(status_tool_epoch))
            age = now - tool_epoch
            if inflight_max > 0 and age > inflight_max:
                return (
                    f"phase=tool_running no tool activity for {int(age)}s "
                    f"(> inflight_tool_max_sec={inflight_max:g}s)"
                )
            return None

        # Legacy fallback: activity OR notes update keeps the worker alive;
        # only stall when both are stale.
        if activity_age > stall_sec and notes_age > stall_sec:
            return (
                f"no activity for {int(activity_age)}s (> {stall_sec:g}s); "
                f"notes.md not updated for {int(notes_age)}s (> {stall_sec:g}s)"
            )
        return None

    def monitor_children(self) -> None:
        worker_cfg = self.cfg.get("worker") or {}
        try:
            grace = float(worker_cfg.get("coordinator_grace_sec", 45) or 0)
        except (TypeError, ValueError):
            grace = 45.0
        graceful_wrapup, wrapup_grace = self._worker_wrapup_settings()
        kill_on_stall = bool((self.cfg.get("scheduling") or {}).get("kill_on_stall", True))
        for cid, child in list(self.children.items()):
            proc = child["proc"]
            rc = proc.poll()
            if rc is None:
                now_mono = time.monotonic()
                st = read_status_path(challenge_dir(self.cfg, cid) / "status.json")
                if st and child.get("wrapup_requested"):
                    self._sync_wrapup_deadline(cid, child, st, now_mono, wrapup_grace)
                elapsed = now_mono - float(child.get("started") or now_mono)
                started_epoch = child.get("started_epoch")
                if started_epoch:
                    elapsed = max(elapsed, now_ts() - float(started_epoch))
                attempt_no = max(1, int((st or {}).get("attempts") or 1))
                limits = resolve_attempt_limits(self.cfg, st or {}, attempt_no)
                timeout = float(limits["timeout_sec"])
                hard_limit = timeout + grace if timeout > 0 else 0.0
                if hard_limit > 0 and elapsed > hard_limit:
                    hard_reason = f"worker hard timeout after {int(elapsed)}s"
                    if graceful_wrapup:
                        if not child.get("wrapup_requested"):
                            self._request_graceful_wrapup(
                                cid, child, hard_reason, trigger="hard_timeout"
                            )
                        if (
                            child.get("wrapup_requested")
                            and now_mono >= float(child.get("wrapup_deadline") or 0)
                        ):
                            log_event(
                                self.cfg,
                                "worker_wrapup_timeout",
                                challenge_id=cid,
                                reason=hard_reason,
                                phase=(st or {}).get("phase"),
                            )
                            self._kill_worker(
                                cid, child.get("wrapup_kill_reason") or hard_reason
                            )
                            rc = proc.poll()
                    else:
                        self._kill_worker(cid, hard_reason)
                        rc = proc.poll()
                else:
                    if st and st.get("status") not in ("abandoned", "waiting_target"):
                        stall_reason = self._check_stall(cid, st, child, now_ts())
                        if stall_reason:
                            if not child.get("stall_logged"):
                                self._notify_stall(cid, stall_reason)
                                child["stall_logged"] = True
                            if kill_on_stall:
                                if graceful_wrapup:
                                    if not child.get("wrapup_requested"):
                                        self._request_graceful_wrapup(
                                            cid,
                                            child,
                                            f"worker stalled: {stall_reason}",
                                            trigger="stall",
                                        )
                                    if (
                                        child.get("wrapup_requested")
                                        and now_mono
                                        >= float(child.get("wrapup_deadline") or 0)
                                    ):
                                        log_event(
                                            self.cfg,
                                            "worker_wrapup_timeout",
                                            challenge_id=cid,
                                            reason=f"worker stalled: {stall_reason}",
                                            phase=(st or {}).get("phase"),
                                        )
                                        self._kill_worker(
                                            cid,
                                            child.get("wrapup_kill_reason")
                                            or f"worker stalled: {stall_reason}",
                                        )
                                        rc = proc.poll()
                                else:
                                    self._kill_worker(
                                        cid, f"worker stalled: {stall_reason}"
                                    )
                                    rc = proc.poll()
                            else:
                                child["stall_detected"] = stall_reason
                        elif child.get("stall_logged") and not kill_on_stall:
                            child["stall_logged"] = False
                    # A graceful wrapup requested earlier may continue while phase
                    # is wrapping_up (so _check_stall returns None); enforce deadline.
                    if (
                        rc is None
                        and child.get("wrapup_requested")
                        and now_mono >= float(child.get("wrapup_deadline") or 0)
                    ):
                        kill_reason = str(
                            child.get("wrapup_kill_reason")
                            or "worker wrapup grace expired"
                        )
                        log_event(
                            self.cfg,
                            "worker_wrapup_timeout",
                            challenge_id=cid,
                            reason=kill_reason,
                            phase=(st or {}).get("phase"),
                        )
                        self._kill_worker(cid, kill_reason)
                        rc = proc.poll()
                if rc is None:
                    continue
            hard_timeout = bool(child.get("hard_timeout"))
            kill_reason = child.get("kill_reason")
            self._close_child_fh(child)
            del self.children[cid]
            self.finalize_challenge(
                cid,
                exit_code=rc,
                hard_timeout=hard_timeout,
                kill_reason=kill_reason,
            )

    @staticmethod
    def _close_child_fh(child: dict[str, Any]) -> None:
        fh = child.get("log_fh")
        if fh:
            try:
                fh.close()
            except Exception:
                pass
            child["log_fh"] = None

    def graceful_shutdown(self, reason: str = "signal") -> None:
        """Leave running workers alive/tracked on disk so a later run can adopt them."""
        pids = {}
        for cid, child in self.children.items():
            proc = child.get("proc")
            pids[cid] = getattr(proc, "pid", None)
            self._close_child_fh(child)
        log_event(self.cfg, "coordinator_shutdown", reason=reason, left_running=pids)
        if pids:
            print(
                f"coordinator stopping ({reason}): leaving {len(pids)} running worker(s) alive "
                f"for later adoption: {pids}",
                file=sys.stderr,
            )

    # ---------- event loop ----------
    def run_once(self) -> int:
        self.recover_stale_running()
        while True:
            self.reap_containers()
            self.monitor_children()
            spawned = self.schedule()
            if self.children:
                time.sleep(0.2)
                continue
            if spawned == 0:
                if self._mem_blocked_last_schedule or self._disk_blocked_last_schedule:
                    wait_candidates = []
                    try:
                        wait_candidates.append(
                            float((self._sched_cfg().get("mem_check_interval_sec", 5) or 0))
                        )
                    except (TypeError, ValueError):
                        wait_candidates.append(5.0)
                    try:
                        raw_disc = self._sched_cfg().get("disk_check_interval_sec")
                        if raw_disc is None:
                            raw_disc = self._sched_cfg().get("mem_check_interval_sec", 5)
                        wait_candidates.append(float(raw_disc or 0))
                    except (TypeError, ValueError):
                        wait_candidates.append(5.0)
                    positives = [v for v in wait_candidates if v > 0]
                    interval = max(positives) if positives else 0.2
                    time.sleep(max(0.05, min(interval, 1.0)))
                    continue
                delay = self.next_retry_delay()
                if delay is not None:
                    time.sleep(max(0.02, min(delay, 1.0)))
                    continue
                break
        self.reap_containers()
        self.monitor_children()
        return 0

    def run_forever(self) -> int:
        self.recover_stale_running()
        poll = float((self.cfg.get("scheduling") or {}).get("poll_interval_sec", 2.0))
        old_term = None
        try:
            old_term = signal.signal(signal.SIGTERM, lambda *_: setattr(self, "_stop_requested", True))
        except Exception:
            old_term = None
        try:
            while not self._stop_requested:
                self.reap_containers()
                self.monitor_children()
                self.schedule()
                time.sleep(poll)
        except KeyboardInterrupt:
            self.graceful_shutdown("SIGINT")
            return 0
        finally:
            if old_term is not None:
                try:
                    signal.signal(signal.SIGTERM, old_term)
                except Exception:
                    pass
        if self._stop_requested:
            self.graceful_shutdown("SIGTERM")
        return 0

    # ---------- board ----------
    def board_data(self) -> dict[str, Any]:
        statuses = self.all_statuses()
        counts: dict[str, int] = {}
        for st in statuses:
            counts[st.get("status", "?")] = counts.get(st.get("status", "?"), 0) + 1
            st["flag_progress"] = compute_flag_progress(st)
            hist = st.get("attempt_history") if isinstance(st.get("attempt_history"), list) else []
            st["attempt_history_count"] = len(hist)
            st["last_attempt"] = hist[-1] if hist else None
            st["next_retry_at"] = st.get("next_retry_at")
            st["last_failure_type"] = st.get("last_failure_type")
        ledger = read_jsonl(path_cfg(self.cfg, "flags_ledger"))
        verified = [r for r in ledger if r.get("valid")]
        return {
            "ts": now_iso(),
            "active_wave": active_wave(self.cfg),
            "counts": counts,
            "verified_flags": len(verified),
            "containers": self.list_containers(),
            "container_limit": self._max_containers(),
            "policy": self.cfg.get("_policy_effective") or {},
            "challenges": sorted(statuses, key=lambda s: s.get("id", "")),
        }

    def print_board(self) -> None:
        data = self.board_data()
        print(f"=== CTF Harness Board @ {data['ts']} ===")
        print(
            f"active_wave={data['active_wave'] if data['active_wave'] is not None else 'all'}  "
            f"counts={data['counts']}"
        )
        print(
            f"verified_flags={data['verified_flags']}  target_leases={len(data['containers'])}/"
            f"{data['container_limit']}"
        )
        for c in data["containers"]:
            print(
                f"  target-lease: {c['challenge_id']} remaining={c['remaining_sec']}s "
                f"hypothesis={c['hypothesis']!r}"
            )
        print(
            f"{'ID':28s} {'STATUS':10s} {'W':2s} {'ATT':3s} {'HIST':4s} {'PROGRESS':8s} "
            f"{'ELAPSED':8s} {'FAIL':24s} {'NEXT_RETRY':26s} {'FLAG':24s} ERROR"
        )
        for st in data["challenges"]:
            flag = st.get("flag") or ""
            err = (st.get("last_error") or "")[:60]
            progress = (st.get("flag_progress") or {}).get("progress") or ""
            fail = str(st.get("last_failure_type") or "-")
            next_retry = str(st.get("next_retry_at") or "-") if st.get("auto_retry_scheduled") else "-"
            print(
                f"{st.get('id',''):28s} {st.get('status',''):10s} {str(st.get('wave','')):2s} "
                f"{str(st.get('attempts',0)):3s} {str(st.get('attempt_history_count',0)):4s} {progress:8s} "
                f"{str(st.get('elapsed_sec') or '-'):8s} {fail[:24]:24s} {next_retry[:26]:26s} "
                f"{flag[:24]:24s} {err}"
            )


def _iso_from_ts(ts: float) -> str:
    from datetime import datetime

    return datetime.fromtimestamp(ts).astimezone().isoformat(timespec="seconds")


def _force_stop_lock_holder(lock: InstanceLock, holder: dict[str, Any]) -> tuple[bool, str]:
    """Stop a verified-running coordinator holding the instance lock (--force).

    Never kills an unrelated process: the holder pid's cmdline must reference
    ``coordinator.py``. Sends SIGTERM (workers are in separate sessions and are
    left for adoption), escalates to SIGKILL after a grace period.
    """
    try:
        pid = int(holder.get("pid") or 0)
    except (TypeError, ValueError):
        pid = 0
    if not pid:
        return False, f"refusing --force: cannot determine lock holder pid ({lock.path})"
    if not _pid_alive(pid):
        return True, "lock holder already gone"
    cmdline = _proc_cmdline(pid)
    joined = " ".join(cmdline)
    if "coordinator.py" not in joined:
        return False, (
            f"refusing --force: pid {pid} holds {lock.path} but cmdline does not look like "
            f"coordinator.py ({joined[:160] or 'unreadable'})"
        )
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        return True, "lock holder already gone"
    except Exception as exc:
        return False, f"failed to signal lock holder pid {pid}: {exc}"
    deadline = time.monotonic() + 5.0
    while _pid_alive(pid) and time.monotonic() < deadline:
        time.sleep(0.05)
    if _pid_alive(pid):
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except Exception as exc:
            return False, f"failed to SIGKILL lock holder pid {pid}: {exc}"
        deadline = time.monotonic() + 2.0
        while _pid_alive(pid) and time.monotonic() < deadline:
            time.sleep(0.05)
    if _pid_alive(pid):
        return False, f"lock holder pid {pid} did not exit after SIGTERM/SIGKILL"
    return True, f"stopped previous coordinator pid {pid}"


def cmd_ctr_acquire(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    coord = Coordinator(cfg)
    ok, msg, lease = coord.acquire_container(args.challenge, args.hypothesis, args.ttl)
    if ok and lease:
        target = lease.get("target") or {}
        active = len(coord.list_containers())
        host = target.get("host", "?")
        port = target.get("port", "?")
        print(
            f"TARGET_ACQUIRED (CONTAINER_ACQUIRED) challenge={lease['challenge_id']} "
            f"host={host} port={port} ttl={lease['ttl_sec']}s expires_at={_iso_from_ts(lease['expires_at'])} "
            f"slots={active}/{coord._max_containers()}"
            f"{' reused=true' if lease.get('reused') else ''}"
        )
        return 0
    if msg.startswith("waiting_target"):
        print(f"TARGET_WAITING challenge={args.challenge} reason={msg}")
        return 0
    print(f"TARGET_DENIED (CONTAINER_DENIED) reason={msg}")
    return 1


def cmd_ctr_release(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    coord = Coordinator(cfg)
    released = coord.release_container(args.challenge)
    print(
        f"TARGET_RELEASED (CONTAINER_RELEASED) challenge={args.challenge} "
        f"released={'true' if released else 'false'}"
    )
    return 0


def cmd_ctr_list(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    coord = Coordinator(cfg)
    leases = coord.list_containers()
    if not leases:
        print("no active target/container leases")
        return 0
    for c in leases:
        print(
            f"{c['challenge_id']:28s} remaining={c['remaining_sec']}s "
            f"expires_at={c['expires_at']} hypothesis={c['hypothesis']!r}"
        )
    return 0


def cmd_verify(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    cid = args.challenge
    st = read_status_path(challenge_dir(cfg, cid) / "status.json")
    if st is None:
        print(f"unknown challenge: {cid}", file=sys.stderr)
        return 2
    if getattr(args, "sub", None):
        matched = match_subquestion_id(st, args.sub)
        sid = matched if matched else str(args.sub)
    else:
        sid = default_sub_id(st) if get_subquestions(st) else "main"
    coord = Coordinator(cfg)
    valid, reason = coord.verify_and_record(
        cid, st, source="manual", sub_id=sid, flag=args.flag, name=sid
    )
    if valid:
        def mut(s: dict[str, Any]) -> None:
            s = normalize_status(s)
            flags = normalize_flags(s)
            found = False
            for item in flags:
                if str(item.get("id")) == sid and item.get("flag") == args.flag:
                    item["verified"] = True
                    item["verified_at"] = item.get("verified_at") or now_iso()
                    item["reason"] = "ok"
                    found = True
            if not found:
                flags.append(
                    {
                        "id": sid,
                        "name": sid,
                        "flag": args.flag,
                        "verified": True,
                        "verified_at": now_iso(),
                        "reason": "ok",
                        "source": "manual",
                    }
                )
            s["flags"] = flags
            sync_legacy_from_flags(s)
            progress = compute_flag_progress(s)
            if progress["complete"]:
                s["status"] = "solved"
                s["last_error"] = None
            elif progress["partial"]:
                s["status"] = "partial"
                s["last_error"] = f"partial: {progress['progress']} subquestions verified"
            s["finished_at"] = now_iso()
            s["last_error"] = None if progress["complete"] else s.get("last_error")
            s["flags_progress"] = {
                "verified": progress["verified"],
                "total": progress["total"],
                "complete": progress["complete"],
                "partial": progress["partial"],
                "progress": progress["progress"],
            }

        update_status(cfg, cid, mut)
        print(f"FLAG_VALID {cid} {args.flag}")
        return 0
    print(f"FLAG_INVALID {cid} reason={reason}")
    return 1


def cmd_requeue(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    cid = args.challenge
    previous = {}

    def mut(s: dict[str, Any]) -> None:
        previous["status"] = s.get("status")
        s["status"] = "todo"
        s["worker_pid"] = None
        s["container"] = None
        s["finished_at"] = None

    st = update_status(cfg, cid, mut)
    log_event(cfg, "challenge_requeued", challenge_id=cid, reason="manual")
    print(f"requeued {cid} (was {previous.get('status')})")
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="CTF harness coordinator")
    ap.add_argument("--config", default=None)
    sub = ap.add_subparsers(dest="cmd")

    p_run = sub.add_parser("run", help="run coordinator event loop")
    p_run.add_argument("--once", action="store_true", help="drain currently eligible work and exit")
    p_run.add_argument(
        "--force",
        action="store_true",
        help="if another coordinator holds the instance lock, stop that coordinator (verified cmdline) first",
    )
    p_run.add_argument("--config", default=None)

    p_board = sub.add_parser("board", help="print status board")
    p_board.add_argument("--json", action="store_true")
    p_board.add_argument("--config", default=None)

    p_acq = sub.add_parser("ctr-acquire", help="worker CLI: acquire remote target slot")
    p_acq.add_argument("--challenge", required=True)
    p_acq.add_argument("--hypothesis", required=True)
    p_acq.add_argument("--ttl", type=int, default=None)
    p_acq.add_argument("--config", default=None)

    p_rel = sub.add_parser("ctr-release", help="worker CLI: release remote target slot")
    p_rel.add_argument("--challenge", required=True)
    p_rel.add_argument("--config", default=None)

    p_list = sub.add_parser("ctr-list", help="list target/container leases")
    p_list.add_argument("--config", default=None)

    p_verify = sub.add_parser("verify", help="manually verify + record a flag")
    p_verify.add_argument("--challenge", required=True)
    p_verify.add_argument("--flag", required=True)
    p_verify.add_argument("--sub", default=None, help="subquestion id (default: main)")
    p_verify.add_argument("--config", default=None)

    p_req = sub.add_parser("requeue", help="reset a challenge to todo")
    p_req.add_argument("--challenge", required=True)
    p_req.add_argument("--config", default=None)
    return ap


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    top_config = None
    if "--config" in argv:
        idx = argv.index("--config")
        if idx + 1 < len(argv):
            top_config = argv[idx + 1]
    ap = build_parser()
    args = ap.parse_args(argv)
    if not args.cmd:
        args.cmd = "board"
        args.json = False
    cfg = load_config(top_config or getattr(args, "config", None))

    if args.cmd == "run":
        lock = InstanceLock(cfg, "coordinator")
        try:
            lock.acquire()
        except InstanceLockError as exc:
            holder = exc.holder or read_instance_lock_info(lock.path)
            if getattr(args, "force", False):
                ok, msg = _force_stop_lock_holder(lock, holder)
                if not ok:
                    print(f"error: {msg}", file=sys.stderr)
                    return 3
                try:
                    lock.acquire()
                except InstanceLockError as exc2:
                    print(f"error: {exc2}", file=sys.stderr)
                    return 3
            else:
                try:
                    log_event(
                        cfg,
                        "coordinator_lock_denied",
                        lock_path=str(lock.path),
                        holder=holder,
                        reason="another coordinator instance is already running",
                    )
                except Exception:
                    pass
                print(
                    f"error: {exc}; refusing to start a second coordinator. "
                    "Use `--force` to stop the existing coordinator first (or use board/ctl/monitor read-only commands).",
                    file=sys.stderr,
                )
                return 3
        try:
            coord = Coordinator(cfg, config_path=top_config or args.config)
            lock.info = {**lock.info, "challenge_mode": "once" if args.once else "run"}
            return coord.run_once() if args.once else coord.run_forever()
        finally:
            lock.release()
    if args.cmd == "board":
        coord = Coordinator(cfg)
        if args.json:
            data = coord.board_data()
            print(json.dumps(data, ensure_ascii=False, indent=2, default=str))
        else:
            coord.print_board()
        return 0
    if args.cmd == "ctr-acquire":
        return cmd_ctr_acquire(args, cfg)
    if args.cmd == "ctr-release":
        return cmd_ctr_release(args, cfg)
    if args.cmd == "ctr-list":
        return cmd_ctr_list(args, cfg)
    if args.cmd == "verify":
        return cmd_verify(args, cfg)
    if args.cmd == "requeue":
        return cmd_requeue(args, cfg)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
