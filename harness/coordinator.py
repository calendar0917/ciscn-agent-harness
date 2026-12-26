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
import concurrent.futures
import json
import math
import os
import queue
import re
import shutil
import signal
import sqlite3
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

from common import (
    active_wave,
    append_activity,
    append_knowledge,
    apply_policy_to_config,
    append_human_note,
    append_jsonl,
    artifact_slug,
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
    file_lock,
    extract_rejected_flags,
    get_interaction,
    get_subquestions,
    knowledge_paths,
    read_knowledge,
    root_challenge_dir,
    safe_component,
    inspect_activity,
    iter_challenge_status_paths,
    load_config,
    log_event,
    match_subquestion_id,
    normalize_blocked_reason,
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
    recompute_root_token_totals,
    root_main_cumulative_tokens,
    root_main_tokens_total,
    read_meminfo_available_mb,
    resolve_attempt_limits,
    resolve_wrapup_limits,
    read_status_path,
    sandbox_container_name,
    select_attempt_model,
    select_attempt_thinking,
    slug_of,
    sync_legacy_from_flags,
    target_present,
    worker_consult_dir,
    worker_consult_path,
    steer_queue_path,
    update_status,
    upsert_attempt_history,
    usage_total,
    worker_session_dir,
    worker_session_id,
    verify_flag_format,
    default_sub_id,
    InstanceLock,
    InstanceLockError,
    read_instance_lock_info,
)

HARNESS_DIR = Path(__file__).resolve().parent
WORKER_SCRIPT = HARNESS_DIR / "worker.py"
CONSULT_SCRIPT = HARNESS_DIR / "consult.py"


class _ConsultCancelled(Exception):
    """Raised when a background consult subprocess is interrupted."""


def _terminate_proc_group(proc: subprocess.Popen[Any]) -> None:
    try:
        pgid = os.getpgid(proc.pid)
        if pgid != os.getpgrp():
            os.killpg(pgid, signal.SIGTERM)
        else:
            proc.terminate()
    except Exception:
        try:
            proc.terminate()
        except Exception:
            pass
    try:
        proc.wait(timeout=0.3)
    except Exception:
        try:
            pgid = os.getpgid(proc.pid)
            if pgid != os.getpgrp():
                os.killpg(pgid, signal.SIGKILL)
            else:
                proc.kill()
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        try:
            proc.wait(timeout=2)
        except Exception:
            pass
    for stream in (getattr(proc, "stdout", None), getattr(proc, "stderr", None), getattr(proc, "stdin", None)):
        try:
            if stream is not None:
                stream.close()
        except Exception:
            pass


def _run_subprocess_cancellable(
    cmd: list[str],
    *,
    timeout: float,
    cwd: str | Path | None = None,
    cancel_event: threading.Event | None = None,
) -> subprocess.CompletedProcess[str]:
    """subprocess.run compatible helper that can be interrupted cooperatively."""
    if cancel_event is None:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=cwd)
    if cancel_event.is_set():
        raise _ConsultCancelled("consult interrupted")
    proc = subprocess.Popen(
        cmd,
        cwd=str(cwd) if cwd is not None else None,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    deadline = time.monotonic() + max(0.01, float(timeout))
    while True:
        if cancel_event.is_set():
            _terminate_proc_group(proc)
            raise _ConsultCancelled("consult interrupted")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            _terminate_proc_group(proc)
            try:
                out, err = proc.communicate(timeout=0.5)
            except Exception:
                out, err = "", ""
            raise subprocess.TimeoutExpired(cmd, timeout, output=out, stderr=err)
        try:
            out, err = proc.communicate(timeout=min(0.1, remaining))
            return subprocess.CompletedProcess(cmd, proc.returncode, out, err)
        except subprocess.TimeoutExpired:
            continue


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
        self._consult_tasks: dict[str, dict[str, Any]] = {}
        self._consult_task_ids: dict[str, str] = {}
        self._consult_queue: queue.Queue[tuple[str, str, Any]] = queue.Queue()
        self._stopping = False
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

    # ---------- Phase 1: multi-model consult / static branch / knowledge ----------
    def _consult_cfg(self) -> dict[str, Any]:
        c = self.cfg.get("consult")
        return c if isinstance(c, dict) else {}

    def _consult_request_timeout(self) -> float:
        try:
            from consult import effective_request_timeout_sec

            return float(effective_request_timeout_sec(self.cfg))
        except Exception:
            return 60.0

    def _consult_ask_timeout(self) -> float:
        try:
            from consult import effective_ask_timeout_sec

            return float(effective_ask_timeout_sec(self.cfg))
        except Exception:
            try:
                base = float(self._consult_cfg().get("timeout_sec", 300) or 300)
            except (TypeError, ValueError):
                base = 300.0
            return base + 30.0

    def _consult_task_pending(self, cid: str) -> bool:
        task = self._consult_tasks.get(cid)
        return bool(task and not task.get("done"))

    def _mark_consult_in_progress(self, cid: str, round_no: int | None, kind: str) -> None:
        def mut(s: dict[str, Any]) -> None:
            s["consult_in_progress"] = True
            s["consult_in_progress_round"] = round_no
            s["consult_in_progress_kind"] = kind
            s["consult_in_progress_started_at"] = now_iso()

        try:
            update_status(self.cfg, cid, mut)
        except Exception:
            pass

    def _clear_consult_in_progress(self, cid: str, round_no: int | None = None) -> None:
        def mut(s: dict[str, Any]) -> None:
            s.pop("consult_in_progress", None)
            s.pop("consult_in_progress_round", None)
            s.pop("consult_in_progress_kind", None)
            s.pop("consult_in_progress_started_at", None)

        try:
            update_status(self.cfg, cid, mut)
        except Exception:
            pass

    def _start_consult_task(
        self,
        cid: str,
        *,
        kind: str,
        round_no: int | None,
        run_fn: Any,
        apply_fn: Any,
    ) -> bool:
        """Start one background consult task for a challenge (main-thread apply)."""
        if self._consult_task_pending(cid):
            return False
        task_id = f"{cid}:{time.time_ns()}"
        cancel_event = threading.Event()
        record: dict[str, Any] = {
            "id": task_id,
            "cid": cid,
            "kind": kind,
            "round_no": round_no,
            "cancel_event": cancel_event,
            "apply_fn": apply_fn,
            "started_at": now_iso(),
            "done": False,
        }
        self._consult_tasks[cid] = record
        self._consult_task_ids[task_id] = cid
        self._mark_consult_in_progress(cid, round_no, kind)

        def _target() -> None:
            try:
                result = run_fn(cancel_event)
            except _ConsultCancelled as exc:
                self._consult_queue.put(("cancelled", task_id, str(exc)))
            except Exception as exc:  # noqa: BLE001 - surfaced on main thread
                self._consult_queue.put(("error", task_id, exc))
            else:
                self._consult_queue.put(("ok", task_id, result))

        th = threading.Thread(target=_target, name=f"consult-{kind}-{slug_of(cid)}", daemon=True)
        record["thread"] = th
        th.start()
        return True

    def _poll_consult_tasks(self) -> int:
        """Apply completed background consult results on the main thread."""
        processed = 0
        while True:
            try:
                status, task_id, payload = self._consult_queue.get_nowait()
            except queue.Empty:
                break
            cid = self._consult_task_ids.pop(task_id, None)
            if cid is None:
                continue
            task = self._consult_tasks.pop(cid, None)
            if task is None:
                continue
            task["done"] = True
            self._clear_consult_in_progress(cid, task.get("round_no"))
            processed += 1
            if status == "cancelled" or self._stopping:
                try:
                    log_event(
                        self.cfg,
                        "consult_interrupted",
                        challenge_id=cid,
                        round=task.get("round_no"),
                        kind=task.get("kind"),
                        reason=str(payload or "coordinator shutdown"),
                    )
                except Exception:
                    pass
                continue
            apply_fn = task.get("apply_fn")
            if not callable(apply_fn):
                continue
            error = payload if status == "error" else None
            result = None if status == "error" else payload
            try:
                apply_fn(result, error)
            except Exception as exc:
                try:
                    log_event(
                        self.cfg,
                        "consult_apply_error",
                        challenge_id=cid,
                        round=task.get("round_no"),
                        kind=task.get("kind"),
                        error=str(exc)[:500],
                    )
                except Exception:
                    pass
        return processed

    def _shutdown_consult_tasks(self, reason: str = "shutdown", wait_sec: float = 1.0) -> int:
        tasks = list(self._consult_tasks.items())
        for _cid, task in tasks:
            ev = task.get("cancel_event")
            if isinstance(ev, threading.Event):
                ev.set()
            task["cancelled"] = True
        deadline = time.monotonic() + max(0.0, float(wait_sec))
        for _cid, task in tasks:
            th = task.get("thread")
            if isinstance(th, threading.Thread) and th.is_alive():
                remain = deadline - time.monotonic()
                if remain <= 0:
                    break
                th.join(timeout=remain)
        return len(tasks)

    def consult_models(self) -> list[dict[str, Any]]:
        try:
            from consult import consultant_models

            return consultant_models(self.cfg)
        except Exception:
            return []

    def consult_model_configured(self) -> bool:
        c = self._consult_cfg()
        if bool(self.consult_models()):
            return True
        # Legacy tolerance if a malformed test config only sets model.
        return bool(str(c.get("model") or "").strip())

    def _consult_override_skip(self, st: dict[str, Any]) -> bool:
        if st.get("consult_disabled") is True:
            return True
        return str(st.get("consult_override") or "").strip().lower() == "skip"

    def _fanout_mode(self, st: dict[str, Any]) -> bool:
        """Whether parallel multi-model consult fan-out is enabled.

        Static challenges turn unique advice into isolated branch attempts;
        remote/local keep single sequential attempts and only merge advice.
        """
        c = self._consult_cfg()
        explicit = c.get("fanout_enabled")
        if explicit is not None:
            if isinstance(explicit, str):
                return explicit.strip().lower() in ("1", "true", "yes", "on")
            return bool(explicit)
        raw_models = c.get("models")
        return isinstance(raw_models, list) and bool(raw_models)

    def _branch_attempts_per_branch(self) -> int:
        c = self._consult_cfg()
        try:
            return max(1, int(c.get("branch_attempts_per_branch", 1) or 1))
        except (TypeError, ValueError):
            return 1

    def _max_fanout_branches(self) -> int:
        c = self._consult_cfg()
        try:
            return max(0, int(c.get("max_fanout_branches", c.get("fanout_branches", 3)) or 0))
        except (TypeError, ValueError):
            return 3

    def _max_fanout_total_attempts(self) -> int:
        c = self._consult_cfg()
        try:
            return max(0, int(c.get("max_fanout_total_attempts", 6) or 0))
        except (TypeError, ValueError):
            return 6

    def _fanout_used_attempts(self, st: dict[str, Any]) -> int:
        total = 0
        try:
            total = max(total, int(st.get("fanout_attempts_total") or 0))
        except (TypeError, ValueError):
            pass
        # Count branch attempts as a safety floor even if the root counter is
        # missing/old status.
        branch_sum = 0
        for b in st.get("branches") or []:
            if not isinstance(b, dict):
                continue
            try:
                branch_sum += int(b.get("attempts") or 0)
            except (TypeError, ValueError):
                pass
        return max(total, branch_sum)

    def _children_for_cid(self, cid: str) -> list[dict[str, Any]]:
        out = []
        for key, child in self.children.items():
            if child.get("cid") == cid or key == cid:
                out.append(child)
        return out

    def _child_key(self, cid: str, branch_id: str | None = None) -> str:
        return f"{cid}::{branch_id}" if branch_id else cid

    def _branch_record(
        self, st: dict[str, Any], branch_id: str
    ) -> dict[str, Any] | None:
        for b in st.get("branches") or []:
            if isinstance(b, dict) and str(b.get("branch_id") or "") == str(branch_id):
                return b
        return None

    def _status_branch_cancel_requested(self, cid: str, branch_id: str) -> str | None:
        for child in self._children_for_cid(cid):
            if str(child.get("branch_id") or "") == str(branch_id):
                return child.get("cancel_reason")
        return None

    def _next_branch_id(self, cid: str, st: dict[str, Any], consultant: str) -> str:
        existing = {
            str(b.get("branch_id") or "")
            for b in (st.get("branches") or [])
            if isinstance(b, dict)
        }
        max_seq = 1
        for bid in existing:
            m = re.match(r"^b(\d+)-", bid)
            if m:
                try:
                    max_seq = max(max_seq, int(m.group(1)))
                except ValueError:
                    pass
        seq = max_seq + 1
        safe = re.sub(r"[^A-Za-z0-9]+", "-", str(consultant or "consultant").lower()).strip("-")
        safe = safe[:24] or "consultant"
        root = root_challenge_dir(self.cfg, cid)
        while True:
            cand = f"b{seq}-{safe}"
            if cand not in existing and not (root / "attempts" / cand).exists():
                return cand
            seq += 1

    def _ensure_branch_layout(self, cid: str, branch_id: str) -> Path:
        root = root_challenge_dir(self.cfg, cid)
        bdir = root / "attempts" / branch_id
        (bdir / "work").mkdir(parents=True, exist_ok=True)
        (bdir / "exp").mkdir(parents=True, exist_ok=True)
        notes = bdir / "notes.md"
        if not notes.exists():
            notes.write_text(
                f"# Branch notes: {branch_id}\n\n"
                "- Isolated workspace for this parallel attempt; shared knowledge at "
                f"`{root / 'knowledge.md'}` (read-only for workers).\n",
                encoding="utf-8",
            )
        dist_src = root / "dist"
        dist_link = bdir / "dist"
        if dist_src.exists() and not dist_link.exists() and not dist_link.is_symlink():
            try:
                os.symlink(dist_src, dist_link, target_is_directory=dist_src.is_dir())
            except Exception:
                pass
        return bdir

    def _record_attempt_knowledge(
        self,
        cid: str,
        st: dict[str, Any],
        result_data: dict[str, Any] | None,
        *,
        branch_id: str | None = None,
        outcome_status: str | None = None,
        failure_type: str | None = None,
        attempt_no: int | None = None,
        source: str | None = None,
        consultant: str | None = None,
        consultant_model: str | None = None,
        strategy: str | None = None,
        cdir: Path | None = None,
    ) -> None:
        """Auto-write structured shared knowledge at attempt/branch termination."""
        result_data = result_data if isinstance(result_data, dict) else {}
        structured = (
            result_data.get("structured_result")
            if isinstance(result_data.get("structured_result"), dict)
            else {}
        )
        status_now = str(outcome_status or st.get("status") or "").lower()
        b = branch_id
        src = source or (f"branch:{b}" if b else "main")
        extra_base: dict[str, Any] = {}
        if attempt_no is not None:
            extra_base["attempt"] = attempt_no
        if consultant:
            extra_base["consultant"] = consultant
        if consultant_model:
            extra_base["consultant_model"] = consultant_model
        if strategy:
            extra_base["strategy"] = str(strategy)[:400]
        workdir = cdir or challenge_dir(self.cfg, cid, b)
        result_file = st.get("last_result_file") or result_data.get("result_file")
        exp_files: list[str] = []
        exp_dir = workdir / "exp"
        if exp_dir.is_dir():
            try:
                for p in sorted(exp_dir.rglob("*")):
                    if p.is_file():
                        rel = p.relative_to(workdir)
                        if any(part.startswith("attempt-") for part in rel.parts):
                            continue
                        exp_files.append(str(rel))
            except Exception:
                exp_files = []
        exp_files = exp_files[:40]

        def _add(kind: str, text: str, *, summary: str | None = None, evidence: Any = None, paths: Any = None, **extra: Any) -> None:
            payload = dict(extra_base)
            payload.update(extra)
            try:
                append_knowledge(
                    self.cfg,
                    cid,
                    kind,
                    text,
                    summary=summary or text,
                    source=src,
                    branch_id=b,
                    evidence=evidence,
                    paths=paths,
                    **payload,
                )
            except Exception:
                pass

        def _list_items(value: Any) -> list[Any]:
            if value is None or value == "":
                return []
            if isinstance(value, (list, tuple)):
                return [x for x in value if x not in (None, "")]
            return [value]

        # Explicit structured lists (worker optional contract).
        for item in _list_items(structured.get("confirmed_facts")):
            txt = item.get("text") or item.get("summary") or item.get("fact") if isinstance(item, dict) else str(item)
            ev = item.get("evidence") if isinstance(item, dict) else None
            if txt:
                _add("confirmed_fact", str(txt), evidence=ev)
        for item in _list_items(structured.get("dead_ends")):
            if isinstance(item, dict):
                txt = item.get("text") or item.get("summary") or item.get("reason") or json.dumps(item, ensure_ascii=False)
                ev = item.get("evidence")
            else:
                txt = str(item)
                ev = None
            if txt:
                _add("dead_end", str(txt), evidence=ev)
        for item in _list_items(structured.get("open_ideas")):
            if isinstance(item, dict):
                txt = item.get("text") or item.get("summary") or item.get("idea") or json.dumps(item, ensure_ascii=False)
            else:
                txt = str(item)
            if txt:
                _add("open_idea", str(txt))
        explicit_artifacts: dict[str, str] = {}
        for item in _list_items(structured.get("artifacts")):
            if isinstance(item, dict):
                pth = str(item.get("path") or item.get("file") or "").strip()
                purpose = str(item.get("purpose") or item.get("description") or item.get("summary") or "").strip()
                if pth:
                    explicit_artifacts[pth] = purpose or "produced artifact"
                    _add("artifact", f"{pth}: {explicit_artifacts[pth]}", summary=f"{pth} ({explicit_artifacts[pth]})", paths=[pth])
            elif str(item).strip():
                pth = str(item).strip()
                explicit_artifacts[pth] = "produced artifact"
                _add("artifact", pth, summary=pth, paths=[pth])
        for item in _list_items(structured.get("files")):
            if isinstance(item, dict):
                pth = str(item.get("path") or item.get("file") or "").strip()
                purpose = str(item.get("purpose") or item.get("description") or "").strip()
            else:
                pth = str(item).strip()
                purpose = ""
            if pth and pth not in explicit_artifacts and "/exp/" in f"/{pth}":
                explicit_artifacts[pth] = purpose or "produced artifact"
                _add("artifact", f"{pth}: {explicit_artifacts[pth]}", summary=f"{pth} ({explicit_artifacts[pth]})", paths=[pth])

        flags_now = normalize_flags(st)
        verified_flags = [it for it in flags_now if it.get("verified") and it.get("flag")]
        if status_now in ("solved", "partial"):
            facts = []
            for it in verified_flags:
                facts.append(f"flag[{it.get('id')}]={it.get('flag')} ({it.get('reason') or 'verified'}; evidence={it.get('evidence') or 'n/a'})")
            if facts:
                _add("confirmed_fact", "; ".join(facts), evidence=result_file, paths=exp_files)
            elif structured.get("summary"):
                _add("confirmed_fact", str(structured.get("summary")), evidence=result_file, paths=exp_files)
            next_steps = structured.get("next_steps") or st.get("last_next_steps")
            if status_now == "partial" and next_steps:
                _add("open_idea", str(next_steps), evidence=result_file)
        elif status_now in ("stuck", "failed", "needs_review") or failure_type not in (None, "solved", "abandoned", "cancelled_winner"):
            summary = (
                structured.get("summary")
                or st.get("last_summary")
                or st.get("last_error")
                or f"attempt {attempt_no or '?'} failed"
            )
            err = st.get("last_error") or result_data.get("error_message")
            if not structured.get("dead_ends"):
                _add(
                    "dead_end",
                    str(summary),
                    summary=str(summary)[:600],
                    evidence=err or result_file,
                    paths=exp_files,
                    failure_type=failure_type or st.get("last_failure_type"),
                    next_steps=structured.get("next_steps") or st.get("last_next_steps"),
                )
            next_steps = structured.get("next_steps") or st.get("last_next_steps")
            if next_steps and not structured.get("open_ideas"):
                _add("open_idea", str(next_steps), evidence=result_file)

        # Register exp/ artifacts not already known (path -> purpose from summary).
        if exp_files:
            known_artifacts: set[str] = set()
            try:
                for rec in read_knowledge(self.cfg, cid):
                    if rec.get("kind") != "artifact":
                        continue
                    for pth in rec.get("paths") or []:
                        known_artifacts.add(str(pth))
            except Exception:
                pass
            summary_hint = str(
                structured.get("summary") or st.get("last_summary") or f"attempt {attempt_no or '?'}"
            )[:120]
            for pth in exp_files:
                if pth in explicit_artifacts or pth in known_artifacts:
                    continue
                _add(
                    "artifact",
                    f"{pth}: produced by {src} ({summary_hint})",
                    summary=f"{pth} ({summary_hint})",
                    paths=[pth],
                )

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
            if not e.get("branch_id")
            and str(e.get("status") or "") != "running"
            and not (not e.get("finished_at") and not e.get("failure_type"))
        ]
        # Legacy statuses (pre-attempt_history) can have attempts=N without
        # matching history entries. Never undercount the quota from an
        # incomplete history; main attempts/infra_failures is the floor.
        # Phase 1 fan-out branch attempts are tracked separately and do not
        # consume the challenge's normal sequential attempt quota.
        try:
            infra = max(0, int(st.get("infra_failures") or 0))
        except (TypeError, ValueError):
            infra = 0
        main_attempts = st.get("main_attempts")
        if main_attempts is None:
            # Legacy status without main_attempts: subtract attempted branches.
            branch_attempts = 0
            for b in st.get("branches") or []:
                if isinstance(b, dict):
                    try:
                        branch_attempts += int(b.get("attempts") or 0)
                    except (TypeError, ValueError):
                        pass
            main_attempts = max(0, int(st.get("attempts") or 0) - branch_attempts)
        from_attempts = max(0, int(main_attempts or 0) - infra)
        from_history = sum(
            1 for e in entries if str(e.get("failure_type") or "") not in INFRA_FAILURE_TYPES
        )
        return max(from_history, from_attempts)

    def _infra_failure_count(self, st: dict[str, Any]) -> int:
        entries = [
            e for e in self._history_entries(st)
            if not e.get("branch_id")
            and str(e.get("status") or "") != "running"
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

    def _run_wall_clock_path(self) -> Path:
        return path_cfg(self.cfg, "state_dir") / "coordinator" / "started_at"

    def _ensure_run_wall_clock(self) -> float:
        """Persist/return the coordinator run wall-clock start (ISO file).

        Used only when [competition].start_time is empty so global_max_wall_sec
        measures real elapsed wall time (not summed per-challenge elapsed, which
        parallel challenges/branches would multiply). The value persists across
        coordinator restarts for the same run; use reset_run_wall_clock() (CLI:
        `coordinator.py reset-run-clock`) or delete the file to start a new run.
        """
        path = self._run_wall_clock_path()
        with file_lock(self.cfg, "coordinator_run_wall_clock"):
            ts: float | None = None
            if path.is_file():
                try:
                    ts = parse_iso(path.read_text(encoding="utf-8").strip())
                except Exception:
                    ts = None
            if ts is None:
                now = now_iso()
                path.parent.mkdir(parents=True, exist_ok=True)
                tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
                tmp.write_text(now + "\n", encoding="utf-8")
                os.replace(tmp, path)
                try:
                    log_event(
                        self.cfg,
                        "run_wall_clock_started",
                        started_at=now,
                        path=str(path),
                    )
                except Exception:
                    pass
                ts = parse_iso(now) or now_ts()
            return float(ts)

    def reset_run_wall_clock(self, reason: str = "operator reset") -> dict[str, Any]:
        path = self._run_wall_clock_path()
        old = None
        if path.is_file():
            try:
                old = path.read_text(encoding="utf-8").strip()
            except Exception:
                old = None
        now = now_iso()
        with file_lock(self.cfg, "coordinator_run_wall_clock"):
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
            tmp.write_text(now + "\n", encoding="utf-8")
            os.replace(tmp, path)
        try:
            log_event(
                self.cfg,
                "run_wall_clock_reset",
                old_started_at=old,
                started_at=now,
                reason=reason,
                path=str(path),
            )
        except Exception:
            pass
        return {"old_started_at": old, "started_at": now, "path": str(path)}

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
            source = "competition.start_time"
            if start_ts is None:
                # No competition start: use the persisted coordinator run start
                # (real wall clock; parallel attempts/branches do not amplify it).
                start_ts = self._ensure_run_wall_clock()
                source = "coordinator.started_at"
            elapsed = max(0.0, now_ts() - start_ts)
            if elapsed >= max_wall:
                return (
                    f"global wall budget exhausted ({elapsed:.0f}s >= {max_wall:g}s; "
                    f"source={source})"
                )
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
        self,
        cid: str,
        reason: str,
        *,
        returncode: int | None = None,
        extra: dict[str, Any] | None = None,
        branch_id: str | None = None,
    ) -> tuple[Path, dict[str, Any]]:
        results_dir = path_cfg(self.cfg, "results_dir")
        results_dir.mkdir(parents=True, exist_ok=True)
        result_file = results_dir / f"{artifact_slug(cid, branch_id)}.json"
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
            events_file = path_cfg(self.cfg, "logs_dir") / f"{artifact_slug(cid, branch_id)}.events.jsonl"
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
        data.setdefault("events_file", str(path_cfg(self.cfg, "logs_dir") / f"{artifact_slug(cid, branch_id)}.events.jsonl"))
        if branch_id:
            data["branch_id"] = branch_id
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
            if e.get("branch_id"):
                continue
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
        # Main-attempt token total only (exclude static branch aggregate).
        status_total = max(0, root_main_tokens_total(st))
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
            st["tokens_total_main"] = new_total
            recompute_root_token_totals(st)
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
            if status in ("solved", "abandoned", "needs_review", "waiting_target", "blocked"):
                continue
            if ft in ("solved", "abandoned", "needs_review", "waiting_target", "blocked"):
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

    def _consult_question(
        self, st: dict[str, Any], round_no: int, max_rounds: int, trigger_attempt: int, legacy: bool
    ) -> str:
        if legacy:
            return (
                "I am working on an offline technical exercise / systems analysis task with repeated failed attempts. "
                "Please provide a concrete new technical direction or hypothesis based on the sanitized notes below. "
                f"Last failure type: {st.get('last_failure_type') or 'max_attempts'}. "
                f"Last error: {str(st.get('last_error') or '')[:300]}. "
                f"Last next steps: {str(st.get('last_next_steps') or '')[:300]}."
            )
        return (
            f"Technical consultation round {round_no}/{max_rounds}: attempt #{trigger_attempt} did not succeed "
            f"(failure_type={st.get('last_failure_type') or 'unknown'}). "
            "Please provide a concrete new technical direction or hypothesis based on the sanitized notes below "
            "and any previous consultant advice; avoid repeating already-tried ideas. "
            f"Last error: {str(st.get('last_error') or '')[:300]}. "
            f"Last next steps: {str(st.get('last_next_steps') or '')[:300]}."
        )

    def _ask_one_consultant(
        self,
        cid: str,
        model: dict[str, Any],
        question: str,
        round_no: int,
        base_cmd: list[str],
        ask_timeout: float,
        cancel_event: threading.Event | None = None,
    ) -> dict[str, Any]:
        """Create one sanitized request for a consultant and ask it (isolated)."""
        name = str(model.get("name") or "consultant")
        provider = str(model.get("provider") or "")
        model_id = str(model.get("model") or "")
        thinking = str(model.get("thinking") or "high")
        focus = str(model.get("focus") or "")
        result: dict[str, Any] = {
            "name": name,
            "consultant": name,
            "provider": provider,
            "model": model_id,
            "thinking": thinking,
            "focus": focus,
            "round": round_no,
            "status": "failed",
            "request_file": None,
            "prompt_file": None,
            "response_file": None,
            "sanitizer_report": None,
            "duration_sec": 0.0,
            "error": None,
            "advice": "",
            "duplicate_of": None,
        }
        req_cmd = base_cmd + [
            "request",
            "--challenge",
            cid,
            "--question",
            question,
            "--consultant",
            name,
            "--round",
            str(round_no),
        ]
        if focus:
            req_cmd += ["--focus", focus]
        t0 = time.monotonic()
        try:
            req_res = _run_subprocess_cancellable(
                req_cmd,
                timeout=self._consult_request_timeout(),
                cwd=HARNESS_DIR,
                cancel_event=cancel_event,
            )
        except _ConsultCancelled:
            raise
        except Exception as exc:
            result["error"] = f"request failed: {exc}"
            result["duration_sec"] = round(time.monotonic() - t0, 2)
            return result
        req_file = None
        for line in (req_res.stdout or "").splitlines():
            if line.startswith("request saved:"):
                req_file = line.split(":", 1)[1].strip()
                break
        if req_res.returncode != 0 or not req_file or not Path(req_file).exists():
            err = (req_res.stderr or req_res.stdout or "request failed")[-500:]
            result["error"] = err
            result["duration_sec"] = round(time.monotonic() - t0, 2)
            return result
        result["request_file"] = str(req_file)
        try:
            req_data = json.loads(Path(str(req_file)).read_text(encoding="utf-8"))
            if isinstance(req_data, dict):
                result["prompt_file"] = req_data.get("prompt_file")
                result["sanitizer_report"] = req_data.get("sanitizer_report")
                # Prefer the actual sanitized request identity/model fields.
                result["provider"] = req_data.get("provider") or provider
                result["model"] = req_data.get("model") or model_id
                result["thinking"] = req_data.get("thinking") or thinking
                result["focus"] = req_data.get("focus") or focus
        except Exception:
            pass
        ask_cmd = base_cmd + ["ask", "--request", str(req_file)]
        ask_started = time.monotonic()
        timed_out_outer = False
        try:
            ask_res = _run_subprocess_cancellable(
                ask_cmd,
                timeout=ask_timeout,
                cwd=HARNESS_DIR,
                cancel_event=cancel_event,
            )
        except _ConsultCancelled:
            raise
        except subprocess.TimeoutExpired:
            timed_out_outer = True
            ask_res = None
        except Exception as exc:
            result["error"] = f"ask failed: {exc}"
            result["duration_sec"] = round(time.monotonic() - t0, 2)
            result["status"] = "failed"
            return result
        measured = round(time.monotonic() - ask_started, 2)
        if timed_out_outer:
            err = f"consultant call timed out after {int(ask_timeout)}s"
            try:
                from consult import _update_request_record, update_pending_record

                answered_at = now_iso()
                update_pending_record(
                    self.cfg,
                    str(req_file),
                    {
                        "status": "failed",
                        "answered_at": answered_at,
                        "returncode": None,
                        "duration_sec": measured,
                        "model": result["model"],
                        "provider": result["provider"],
                        "timed_out": True,
                        "error": err,
                        "consultant_name": name,
                    },
                )
                _update_request_record(
                    self.cfg,
                    Path(str(req_file)),
                    {
                        "status": "failed",
                        "answered_at": answered_at,
                        "returncode": None,
                        "duration_sec": measured,
                        "model": result["model"],
                        "provider": result["provider"],
                        "timed_out": True,
                        "error": err,
                        "consultant_name": name,
                    },
                )
            except Exception:
                pass
            result.update(
                {
                    "status": "timeout",
                    "error": err,
                    "duration_sec": measured,
                    "timed_out": True,
                }
            )
            return result
        # Reload request/response metadata written by consult.py.
        req_after: dict[str, Any] = {}
        try:
            loaded = json.loads(Path(str(req_file)).read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                req_after = loaded
        except Exception:
            req_after = {}
        status = str(req_after.get("status") or "failed")
        response_file = req_after.get("response_file")
        duration = req_after.get("duration_sec")
        try:
            duration_f = float(duration) if duration is not None else measured
        except (TypeError, ValueError):
            duration_f = measured
        advice = ""
        meta: dict[str, Any] = {}
        if response_file and Path(str(response_file)).exists():
            try:
                advice = Path(str(response_file)).read_text(encoding="utf-8", errors="replace").strip()
            except Exception:
                advice = ""
            try:
                loaded_meta = json.loads(Path(str(response_file)).with_suffix(".json").read_text(encoding="utf-8"))
                if isinstance(loaded_meta, dict):
                    meta = loaded_meta
            except Exception:
                meta = {}
        if not advice and ask_res is not None and ask_res.returncode == 0:
            advice = (ask_res.stdout or "").strip()
            if not response_file:
                response_file = req_after.get("response_file") or meta.get("response_file")
        rc = getattr(ask_res, "returncode", None) if ask_res is not None else None
        meta_refused = bool(
            meta.get("refusal_detected")
            or meta.get("partial_refusal")
            or str(meta.get("refusal_kind") or "") == "provider_filter"
            or str(req_after.get("refusal_kind") or "") == "provider_filter"
        )
        if status == "answered" and (not advice or meta_refused or self._consult_refused(advice)):
            if not meta_refused and advice and not self._consult_refused(advice):
                pass
            status = "refused"
            result["error"] = "consultant refused or returned empty/filtered advice"
        elif rc not in (0, None) and status == "answered":
            status = "failed"
            result["error"] = (getattr(ask_res, "stderr", "") or "consultant call failed")[-500:]
        if status == "refused":
            # Keep pending/request metadata terminal as refused (never as answered
            # with refusal text) so monitor/coordinator never treat it as advice.
            try:
                from consult import _update_request_record, update_pending_record

                answered_at_meta = meta.get("answered_at") or meta.get("ts") or now_iso()
                _update_request_record(
                    self.cfg,
                    Path(str(req_file)),
                    {
                        "status": "refused",
                        "refusal_detected": True,
                        "partial_refusal": bool(meta.get("partial_refusal")),
                        "refusal_kind": meta.get("refusal_kind") or "refused",
                    },
                )
                update_pending_record(
                    self.cfg,
                    str(req_file),
                    {
                        "status": "refused",
                        "answered_at": answered_at_meta,
                        "refusal_detected": True,
                        "partial_refusal": bool(meta.get("partial_refusal")),
                        "refusal_kind": meta.get("refusal_kind") or "refused",
                    },
                )
            except Exception:
                pass
        if status != "answered" and not result.get("error"):
            result["error"] = (
                req_after.get("error")
                or meta.get("stderr_tail")
                or (getattr(ask_res, "stderr", "") if ask_res is not None else "")
                or "consultant call failed"
            )
        if status != "answered":
            advice_out = ""
        else:
            advice_out = advice
        result.update(
            {
                "status": status,
                "response_file": response_file,
                "advice": advice_out,
                "duration_sec": round(duration_f, 2),
                "error": (str(result.get("error"))[-500:] if result.get("error") else None),
                "returncode": rc,
                "timed_out": bool(req_after.get("timed_out") or meta.get("timed_out")),
                "sanitizer_report": req_after.get("sanitizer_report") or result.get("sanitizer_report"),
                "refusal_detected": bool(meta.get("refusal_detected") or status == "refused"),
                "partial_refusal": bool(meta.get("partial_refusal")),
                "refusal_kind": meta.get("refusal_kind") or req_after.get("refusal_kind"),
                "refusal_retries": req_after.get("refusal_retries") or [],
                "refusal_rewrites": req_after.get("refusal_rewrites") or 0,
            }
        )
        return result

    @staticmethod
    def _consult_refused(text: str) -> bool:
        try:
            from consult import detect_refusal

            return detect_refusal(text)
        except Exception:
            low = str(text or "").lower()
            return "i can't help" in low or "i cannot help" in low or "无法提供" in low

    def _schedule_consult_retry(
        self,
        cid: str,
        pol: dict[str, Any],
        round_no: int,
        trigger_attempt: int,
        advice_text: str,
        *,
        extra_history_patch: dict[str, Any] | None = None,
        force_exhausted_on_fail: bool = False,
    ) -> bool:
        """Apply cumulative consult advice and schedule the next normal/extra retry."""
        current = read_status_path(challenge_dir(self.cfg, cid) / "status.json") or {}
        scheduled = False
        use_extra = False
        retry_at = None
        extra_left_to_set = int(current.get("consult_extra_attempts_left") or 0)
        normal_left = False
        if pol.get("mode") == "legacy":
            extra = int(pol.get("extra_attempts") or 0)
            scheduled = extra > 0
            use_extra = scheduled
            extra_left_to_set = max(int(current.get("consult_extra_attempts_left") or 0), extra) if scheduled else extra_left_to_set
            retry_at = now_iso() if scheduled else None
        else:
            normal_failed_now = self._normal_attempt_failures(current)
            max_att = self.effective_max_attempts(current)
            normal_left = normal_failed_now < max_att
            extra_per = int(pol.get("extra_attempts") or 0)
            max_r = int(pol.get("max_rounds") or 0)
            total_cap = max_att + max_r * extra_per
            can_retry_now, _reason_now = self._can_retry_status(cid, current)
            if normal_left and can_retry_now:
                scheduled = True
                use_extra = False
                if current.get("auto_retry_scheduled") and current.get("next_retry_at"):
                    retry_at = current.get("next_retry_at")
                else:
                    retry_at = now_iso()
            elif not normal_left:
                remaining_cap = max(0, total_cap - normal_failed_now)
                desired = min(extra_per, remaining_cap) if advice_text.strip() else 0
                new_extra = min(max(extra_left_to_set, desired), remaining_cap)
                if new_extra > 0 and advice_text.strip():
                    scheduled = True
                    use_extra = True
                    extra_left_to_set = new_extra
                    retry_at = now_iso()

        def apply_consult(s: dict[str, Any]) -> None:
            s = normalize_status(s)
            s["consult_auto_attempted"] = True
            s["consult_last_error"] = None
            existing_advice = str(s.get("consult_advice") or "").strip()
            if advice_text.strip():
                chunk = f"### Consult round {round_no}\n{advice_text.strip()}"
                s["consult_advice"] = existing_advice + "\n\n" + chunk if existing_advice else chunk
                s.pop("consult_model_unconfigured", None)
            cr2 = dict(s.get("consult_request") or {})
            cr2.update(
                {
                    "request_file": (extra_history_patch or {}).get("request_file") or cr2.get("request_file"),
                    "status": "answered" if advice_text.strip() else "failed",
                    "round": round_no,
                    "trigger_attempt": trigger_attempt,
                    "used_for_retry": scheduled,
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
                    "Consultant advice is available (see Consultant advice section / shared knowledge). "
                    "Try the suggested new direction; do not repeat prior failed methods."
                )
            else:
                s["consult_retry"] = False
                s["retry_uses_extra_attempt"] = False
                s["consult_pending_round"] = None
                if force_exhausted_on_fail or not s.get("auto_retry_scheduled") or not advice_text.strip():
                    if not s.get("auto_retry_scheduled") or force_exhausted_on_fail:
                        s["auto_retry_exhausted"] = True
            s["consult_rounds"] = max(int(s.get("consult_rounds") or 0), round_no)
            if extra_history_patch:
                hist = [h for h in (s.get("consult_history") or []) if isinstance(h, dict)]
                found_round = False
                for i, h in enumerate(hist):
                    if int(h.get("round") or 0) == round_no:
                        merged = dict(h)
                        merged.update(extra_history_patch)
                        hist[i] = merged
                        found_round = True
                if not found_round:
                    entry = dict(extra_history_patch)
                    entry["round"] = round_no
                    hist.append(entry)
                hist.sort(key=lambda h: int(h.get("round") or 0))
                s["consult_history"] = hist

        try:
            update_status(self.cfg, cid, apply_consult)
        except FileNotFoundError:
            pass
        return scheduled

    def _maybe_auto_consult(
        self, cid: str, st: dict[str, Any], *, background: bool = False
    ) -> bool:
        """Escalate a failed attempt through the sanitized consult channel.

        Legacy mode (no new consult keys in config): only after normal attempts
        are exhausted, matching auto_on_exhausted/consult_extra_attempts.
        Multi-round mode (any new key present): after every failed attempt,
        trigger when failed attempts since the last consult reach the configured
        threshold and consult_rounds < max_consult_rounds.  Each round is
        archived in status.consult_history and pending.jsonl is updated by
        consult.py (answered/failed/refused) for both manual and automatic calls.

        background=True runs request/ask in a daemon background task and applies
        results on the coordinator main thread via `_poll_consult_tasks`;
        default False preserves the synchronous contract for tests/manual use.
        """
        if not self.auto_retry_enabled():
            return False
        pol = self.consult_policy()
        if not pol.get("enabled"):
            return False
        if self._consult_override_skip(st):
            return False
        if str(st.get("status") or "") not in ("stuck", "partial"):
            return False
        if background and self._consult_task_pending(cid):
            return False
        if self._global_budget_reason(current_st=st, current_cid=cid):
            return False

        consult_cfg = self.cfg.get("consult") or {}
        model = str(consult_cfg.get("model") or "").strip()
        provider = str(consult_cfg.get("provider") or "").strip()
        model_configured = self.consult_model_configured()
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

        if self._fanout_mode(st) and self.consult_models():
            question = self._consult_question(
                st, round_no, max_rounds, trigger_attempt, legacy=(pol.get("mode") == "legacy")
            )
            return self._maybe_auto_consult_fanout(
                cid,
                st,
                pol,
                round_no=round_no,
                max_rounds=max_rounds,
                trigger_attempt=trigger_attempt,
                failed_since=failed_since,
                question=question,
                manual=False,
                background=background,
            )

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
        ctx: dict[str, Any] = {
            "cid": cid,
            "st": st,
            "pol": pol,
            "model": model,
            "provider": provider,
            "model_configured": model_configured,
            "round_no": round_no,
            "max_rounds": max_rounds,
            "trigger_attempt": trigger_attempt,
            "failed_since": failed_since,
            "question": question,
            "base_cmd": base_cmd,
        }
        if background:
            if self._consult_task_pending(cid):
                return False
            return self._start_consult_task(
                cid,
                kind="consult",
                round_no=round_no,
                run_fn=lambda ev: self._gather_single_consult(ctx, ev),
                apply_fn=lambda res, err=None: self._apply_single_consult(ctx, res, err),
            )
        gathered = self._gather_single_consult(ctx, None)
        return self._apply_single_consult(ctx, gathered, None)

    def _gather_single_consult(
        self, ctx: dict[str, Any], cancel_event: threading.Event | None
    ) -> dict[str, Any]:
        """Run request (+ask) subprocesses only; no coordinator status writes."""
        cid = str(ctx["cid"])
        round_no = int(ctx["round_no"])
        question = str(ctx["question"])
        base_cmd = list(ctx["base_cmd"])
        req_cmd = base_cmd + ["request", "--challenge", cid, "--question", question]
        try:
            req_res = _run_subprocess_cancellable(
                req_cmd,
                timeout=self._consult_request_timeout(),
                cwd=HARNESS_DIR,
                cancel_event=cancel_event,
            )
        except _ConsultCancelled:
            raise
        except Exception as exc:
            return {"phase": "request_failed", "error": f"request failed: {exc}"}
        if req_res.returncode != 0:
            return {
                "phase": "request_failed",
                "error": (req_res.stderr or req_res.stdout or "request failed")[-500:],
            }
        current = read_status_path(challenge_dir(self.cfg, cid) / "status.json") or ctx["st"]
        cr = current.get("consult_request") if isinstance(current.get("consult_request"), dict) else {}
        req_file = cr.get("request_file")
        if not req_file:
            for line in (req_res.stdout or "").splitlines():
                if line.startswith("request saved:"):
                    req_file = line.split(":", 1)[1].strip()
                    break
        if not req_file:
            return {"phase": "request_failed", "error": "consult request file could not be resolved"}
        prompt_file = cr.get("prompt_file")
        sanitizer_report = cr.get("sanitizer_report")
        try:
            req_data = json.loads(Path(str(req_file)).read_text(encoding="utf-8"))
            if isinstance(req_data, dict):
                prompt_file = req_data.get("prompt_file") or prompt_file
                sanitizer_report = req_data.get("sanitizer_report") or sanitizer_report
        except Exception:
            pass
        base_gathered: dict[str, Any] = {
            "req_file": str(req_file),
            "prompt_file": prompt_file,
            "sanitizer_report": sanitizer_report,
        }
        if not ctx["model_configured"]:
            base_gathered["phase"] = "unconfigured"
            return base_gathered
        ask_cmd = base_cmd + ["ask", "--request", str(req_file)]
        ask_timeout = self._consult_ask_timeout()
        ask_started = time.monotonic()
        ask_exc: str | None = None
        ask_res: Any = None
        ask_rc: int | None = None
        ask_stdout = ""
        ask_stderr = ""
        try:
            ask_res = _run_subprocess_cancellable(
                ask_cmd,
                timeout=ask_timeout,
                cwd=HARNESS_DIR,
                cancel_event=cancel_event,
            )
            ask_rc = ask_res.returncode
            ask_stdout = ask_res.stdout or ""
            ask_stderr = ask_res.stderr or ""
        except _ConsultCancelled:
            raise
        except Exception as exc:
            ask_exc = f"ask failed: {exc}"
        ask_duration = round(time.monotonic() - ask_started, 2)
        base_gathered.update(
            {
                "phase": "ask_done",
                "ask_exc": ask_exc,
                "returncode": ask_rc,
                "stdout": ask_stdout,
                "stderr": ask_stderr,
                "ask_duration": ask_duration,
            }
        )
        return base_gathered

    def _apply_single_consult(
        self,
        ctx: dict[str, Any],
        gathered: dict[str, Any] | None,
        error: Exception | None = None,
    ) -> bool:
        cid = str(ctx["cid"])
        st = ctx["st"]
        pol = ctx["pol"]
        model = str(ctx.get("model") or "")
        provider = str(ctx.get("provider") or "")
        round_no = int(ctx["round_no"])
        trigger_attempt = int(ctx["trigger_attempt"])
        failed_since = int(ctx["failed_since"])
        if error is not None or not isinstance(gathered, dict):
            err = f"request failed: {error}" if error else "consult request failed"
            log_event(self.cfg, "consult_error", challenge_id=cid, round=round_no, reason=err)
            self._mark_consult_round_failed(
                cid, pol, round_no, trigger_attempt, error=err, failed_since=failed_since
            )
            return False
        phase = str(gathered.get("phase") or "request_failed")
        if phase == "request_failed":
            err = str(gathered.get("error") or "request failed")
            log_event(self.cfg, "consult_error", challenge_id=cid, round=round_no, reason=err)
            self._mark_consult_round_failed(
                cid, pol, round_no, trigger_attempt, error=err, failed_since=failed_since
            )
            return False
        req_file = str(gathered["req_file"])
        prompt_file = gathered.get("prompt_file")
        sanitizer_report = gathered.get("sanitizer_report")
        try:
            from consult import _update_request_record

            _update_request_record(
                self.cfg,
                Path(req_file),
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
            "request_file": req_file,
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
                    "request_file": req_file,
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

        if phase == "unconfigured":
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

        ask_exc = gathered.get("ask_exc")
        returncode = gathered.get("returncode")
        ask_stdout = str(gathered.get("stdout") or "")
        ask_stderr = str(gathered.get("stderr") or "")
        ask_duration = gathered.get("ask_duration", 0.0)
        if ask_exc is not None:
            log_event(
                self.cfg,
                "consult_error",
                challenge_id=cid,
                round=round_no,
                request_file=req_file,
                reason=str(ask_exc),
            )
        current = read_status_path(challenge_dir(self.cfg, cid) / "status.json") or st
        cr = current.get("consult_request") if isinstance(current.get("consult_request"), dict) else {}
        response_file = cr.get("response_file")
        advice = ""
        meta: dict[str, Any] = {}
        if returncode == 0 and response_file:
            try:
                advice = Path(str(response_file)).read_text(encoding="utf-8", errors="replace").strip()
            except Exception:
                advice = ask_stdout.strip()
        if not advice and ask_exc is None and returncode == 0:
            advice = ask_stdout.strip()
        if response_file:
            try:
                meta_path = Path(str(response_file)).with_suffix(".json")
                loaded_meta = json.loads(meta_path.read_text(encoding="utf-8"))
                if isinstance(loaded_meta, dict):
                    meta = loaded_meta
            except Exception:
                meta = {}
        req_after: dict[str, Any] = {}
        try:
            loaded_req = json.loads(Path(req_file).read_text(encoding="utf-8"))
            if isinstance(loaded_req, dict):
                req_after = loaded_req
        except Exception:
            req_after = {}
        duration_sec = meta.get("duration_sec", ask_duration)
        model_used = meta.get("model") or model
        provider_used = meta.get("provider") or provider
        answered_at = meta.get("answered_at") or meta.get("ts") or now_iso()
        stderr_text = (
            str(ask_exc)
            if ask_exc is not None
            else (ask_stderr or ask_stdout or "consultant returned no advice")
        )
        meta_refused = bool(
            meta.get("refusal_detected")
            or meta.get("partial_refusal")
            or str(meta.get("refusal_kind") or "") == "provider_filter"
            or str(req_after.get("refusal_kind") or "") == "provider_filter"
            or str(req_after.get("status") or "") == "refused"
            or str(meta.get("status") or "") == "refused"
        )
        advice_refused = bool(advice and self._consult_refused(advice))
        refused = bool(meta_refused or advice_refused)
        failed_call = bool(
            ask_exc is not None
            or returncode not in (0, None)
            or not advice
        ) and not refused
        if refused or failed_call:
            rec_status = "refused" if refused else "failed"
            if refused:
                err = "consultant refused or returned filtered/empty/partial refusal advice"
            else:
                err = stderr_text[-500:]
            try:
                from consult import update_pending_record

                pend_updates: dict[str, Any] = {
                    "status": rec_status,
                    "answered_at": answered_at,
                    "returncode": returncode,
                    "duration_sec": duration_sec,
                    "model": model_used,
                    "provider": provider_used,
                    "error": err,
                }
                if refused:
                    pend_updates.update(
                        {
                            "refusal_detected": True,
                            "partial_refusal": bool(meta.get("partial_refusal")),
                            "refusal_kind": meta.get("refusal_kind") or req_after.get("refusal_kind") or "refused",
                        }
                    )
                if response_file:
                    pend_updates["response_file"] = str(response_file)
                update_pending_record(self.cfg, req_file, pend_updates)
            except Exception:
                pass
            try:
                from consult import _update_request_record

                _update_request_record(
                    self.cfg,
                    Path(req_file),
                    {
                        "round": round_no,
                        "trigger_attempt": trigger_attempt,
                        "status": rec_status,
                        "response_file": str(response_file) if response_file else None,
                        "answered_at": answered_at,
                        "returncode": returncode,
                        "duration_sec": duration_sec,
                        "model": model_used,
                        "provider": provider_used,
                        "used_for_retry": False,
                        "used_by_attempt": None,
                        "refusal_detected": True if refused else False,
                        "partial_refusal": bool(meta.get("partial_refusal")),
                        "refusal_kind": (meta.get("refusal_kind") or req_after.get("refusal_kind")) if refused else None,
                    },
                )
            except Exception:
                pass

            def apply_failed(s: dict[str, Any]) -> None:
                s = normalize_status(s)
                entry = dict(round_entry)
                entry.update(
                    {
                        "status": rec_status,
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
                        "request_file": req_file,
                        "prompt_file": str(prompt_file) if prompt_file else None,
                        "status": rec_status,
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
                refused=refused,
                refusal_kind=(meta.get("refusal_kind") or req_after.get("refusal_kind")) if refused else None,
                request_file_pending=req_file,
            )
            return False

        advice = advice[:4000]
        try:
            append_knowledge(
                self.cfg,
                cid,
                "consult_advice",
                advice[:2400],
                summary=advice[:360],
                source=f"consultant:{model_used}",
                branch_id=None,
                consultant=model_used,
                consultant_model=model_used,
                round=round_no,
                request_file=req_file,
                response_file=response_file,
            )
        except Exception:
            pass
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

    def _run_fanout_models(
        self,
        cid: str,
        models: list[dict[str, Any]],
        question: str,
        round_no: int,
        base_cmd: list[str],
        ask_timeout: float,
        cancel_event: threading.Event | None = None,
    ) -> list[dict[str, Any]]:
        """Run all consultant model calls in parallel (thread-safe read-only)."""
        results_by_idx: dict[int, dict[str, Any]] = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(len(models), 8))) as ex:
            future_map = {
                ex.submit(
                    self._ask_one_consultant,
                    cid,
                    m,
                    question,
                    round_no,
                    base_cmd,
                    ask_timeout,
                    cancel_event,
                ): idx
                for idx, m in enumerate(models)
            }
            for fut in concurrent.futures.as_completed(future_map):
                idx = future_map[fut]
                model = models[idx]
                try:
                    results_by_idx[idx] = fut.result()
                except _ConsultCancelled:
                    return []
                except Exception as exc:
                    results_by_idx[idx] = {
                        "name": model.get("name"),
                        "consultant": model.get("name"),
                        "provider": model.get("provider"),
                        "model": model.get("model"),
                        "thinking": model.get("thinking"),
                        "focus": model.get("focus"),
                        "round": round_no,
                        "status": "failed",
                        "request_file": None,
                        "prompt_file": None,
                        "response_file": None,
                        "sanitizer_report": None,
                        "duration_sec": 0.0,
                        "error": str(exc),
                        "advice": "",
                        "duplicate_of": None,
                    }
        return [results_by_idx[i] for i in sorted(results_by_idx)]

    def _maybe_auto_consult_fanout(
        self,
        cid: str,
        st: dict[str, Any],
        pol: dict[str, Any],
        *,
        round_no: int,
        max_rounds: int,
        trigger_attempt: int,
        failed_since: int,
        question: str,
        manual: bool = False,
        background: bool = False,
    ) -> bool:
        """Parallel multi-model consult fan-out + static branch creation.

        background=True starts a daemon worker thread and applies results on the
        coordinator main thread via polling (`_poll_consult_tasks`); default
        background=False keeps the legacy synchronous contract for manual/sync
        callers.
        """
        models = self.consult_models()
        if not models:
            return False
        if background and self._consult_task_pending(cid):
            return False
        consult_cfg = self._consult_cfg()
        cfg_path = self.config_path or self.cfg.get("_config_path")
        base_cmd = [sys.executable, str(CONSULT_SCRIPT)]
        if cfg_path:
            base_cmd += ["--config", str(cfg_path)]
        ask_timeout = self._consult_ask_timeout()
        created_at = now_iso()
        if background:
            def _run(cancel_event: threading.Event) -> list[dict[str, Any]]:
                return self._run_fanout_models(
                    cid,
                    models,
                    question,
                    round_no,
                    base_cmd,
                    ask_timeout,
                    cancel_event=cancel_event,
                )

            def _apply(ordered: list[dict[str, Any]] | None, error: Exception | None = None) -> bool:
                if error is not None or ordered is None:
                    err = f"fanout consult failed: {error}" if error else "fanout consult cancelled/failed"
                    log_event(
                        self.cfg,
                        "consult_error",
                        challenge_id=cid,
                        round=round_no,
                        reason=err,
                        fanout=True,
                    )
                    self._mark_consult_round_failed(
                        cid, pol, round_no, trigger_attempt, error=err, failed_since=failed_since
                    )
                    return False
                return self._apply_fanout_results(
                    cid,
                    st,
                    pol,
                    round_no=round_no,
                    max_rounds=max_rounds,
                    trigger_attempt=trigger_attempt,
                    failed_since=failed_since,
                    question=question,
                    manual=manual,
                    created_at=created_at,
                    ordered_results=ordered,
                )

            return self._start_consult_task(
                cid,
                kind="fanout",
                round_no=round_no,
                run_fn=_run,
                apply_fn=_apply,
            )
        ordered = self._run_fanout_models(
            cid, models, question, round_no, base_cmd, ask_timeout
        )
        return self._apply_fanout_results(
            cid,
            st,
            pol,
            round_no=round_no,
            max_rounds=max_rounds,
            trigger_attempt=trigger_attempt,
            failed_since=failed_since,
            question=question,
            manual=manual,
            created_at=created_at,
            ordered_results=ordered,
        )

    def _apply_fanout_results(
        self,
        cid: str,
        st: dict[str, Any],
        pol: dict[str, Any],
        *,
        round_no: int,
        max_rounds: int,
        trigger_attempt: int,
        failed_since: int,
        question: str,
        manual: bool,
        created_at: str,
        ordered_results: list[dict[str, Any]],
    ) -> bool:
        """Apply fan-out results on the main thread (knowledge/branches/retry)."""
        cur = read_status_path(challenge_dir(self.cfg, cid) / "status.json") or st
        ordered = list(ordered_results or [])
        try:
            from consult import dedupe_advice_suggestions

            results = dedupe_advice_suggestions(ordered)
        except Exception:
            results = ordered
        # Defensive: refusal/filter/partial-refusal responses never become advice.
        sanitized_results: list[dict[str, Any]] = []
        for r in results:
            if str(r.get("status") or "").lower() in ("answered", "duplicate"):
                if (
                    r.get("refusal_detected")
                    or r.get("partial_refusal")
                    or str(r.get("refusal_kind") or "") == "provider_filter"
                    or not str(r.get("advice") or "").strip()
                    or self._consult_refused(str(r.get("advice") or ""))
                ):
                    rr = dict(r)
                    rr["status"] = "refused"
                    rr["advice"] = ""
                    rr["error"] = rr.get("error") or "consultant refused or returned filtered/empty advice"
                    rr["refusal_detected"] = True
                    sanitized_results.append(rr)
                    continue
            sanitized_results.append(r)
        results = sanitized_results
        # Publish each consultant/round advice into shared challenge knowledge.
        for res in results:
            if str(res.get("status") or "").lower() in ("answered", "duplicate") and str(res.get("advice") or "").strip():
                advice_txt = str(res.get("advice"))
                try:
                    append_knowledge(
                        self.cfg,
                        cid,
                        "consult_advice",
                        advice_txt[:2400],
                        summary=f"[{res.get('name')}] {advice_txt[:360]}",
                        source=f"consultant:{res.get('name')}",
                        branch_id=None,
                        consultant=res.get("name"),
                        consultant_model=res.get("model"),
                        round=round_no,
                        duplicate_of=res.get("duplicate_of"),
                        request_file=res.get("request_file"),
                        response_file=res.get("response_file"),
                        duration_sec=res.get("duration_sec"),
                        status=res.get("status"),
                    )
                except Exception:
                    pass
        answered = [
            r
            for r in results
            if str(r.get("status") or "").lower() in ("answered", "duplicate")
            and str(r.get("advice") or "").strip()
        ]
        unique = [
            r
            for r in answered
            if not r.get("duplicate_of") and str(r.get("status") or "").lower() == "answered"
        ]
        advice_sections: list[str] = []
        for r in unique:
            advice_sections.append(
                f"### Consultant {r.get('name')} (model {r.get('model')}, round {round_no})\n"
                + str(r.get("advice") or "").strip()[:4000]
            )
        combined_advice = "\n\n".join(advice_sections)
        finished_at = now_iso()
        round_entry: dict[str, Any] = {
            "round": round_no,
            "trigger_attempt": trigger_attempt,
            "failed_attempts_since_previous": failed_since,
            "status": "answered" if unique else ("refused" if answered else "failed"),
            "created_at": created_at,
            "finished_at": finished_at,
            "request_file": results[0].get("request_file") if results else None,
            "prompt_file": results[0].get("prompt_file") if results else None,
            "response_file": results[0].get("response_file") if results else None,
            "sanitizer_report": results[0].get("sanitizer_report") if results else None,
            "models": results,
            "results": results,
            "unique_advice_count": len(unique),
            "duplicate_count": sum(1 for r in results if r.get("duplicate_of")),
            "failed_count": sum(1 for r in results if str(r.get("status") or "") == "failed"),
            "refused_count": sum(1 for r in results if str(r.get("status") or "") == "refused"),
            "timeout_count": sum(1 for r in results if str(r.get("status") or "") == "timeout"),
            "branch_ids": [],
            "used_for_retry": False,
            "used_by_attempt": None,
            "manual": bool(manual),
        }
        if advice_sections:
            try:
                append_human_note(
                    self.cfg,
                    cid,
                    f"consultant fan-out advice (round {round_no}): " + combined_advice[:4000],
                    marker="[consult]",
                )
            except Exception:
                pass

        def upsert_history_list(hist_in: Any, entry: dict[str, Any]) -> list[dict[str, Any]]:
            hist = [h for h in (hist_in or []) if isinstance(h, dict)]
            hist = [h for h in hist if int(h.get("round") or 0) != round_no]
            hist.append(dict(entry))
            hist.sort(key=lambda h: int(h.get("round") or 0))
            return hist

        if not unique:
            # All models failed/refused/timed out: explicit failure, keep any
            # already-scheduled normal retry; otherwise exhausted marker.
            err_summary = "; ".join(
                f"{r.get('name')}={r.get('status')}:{str(r.get('error') or '')[:120]}"
                for r in results
            )[:900]

            def apply_failed_round(s: dict[str, Any]) -> None:
                s = normalize_status(s)
                round_entry_local = dict(round_entry)
                round_entry_local["used_for_retry"] = False
                round_entry_local["error"] = err_summary
                s["consult_history"] = upsert_history_list(s.get("consult_history"), round_entry_local)
                s["consult_rounds"] = max(int(s.get("consult_rounds") or 0), round_no)
                s["consult_auto_attempted"] = True
                s["consult_last_error"] = err_summary
                s["consult_request"] = {
                    "ts": finished_at,
                    "request_file": round_entry_local.get("request_file"),
                    "prompt_file": round_entry_local.get("prompt_file"),
                    "response_file": None,
                    "status": "failed",
                    "round": round_no,
                    "trigger_attempt": trigger_attempt,
                    "error": err_summary,
                    "models": results,
                }
                if not s.get("auto_retry_scheduled"):
                    s["auto_retry_exhausted"] = True
                    s["consult_retry"] = False

            try:
                update_status(self.cfg, cid, apply_failed_round)
            except FileNotFoundError:
                return False
            log_event(
                self.cfg,
                "consult_error",
                challenge_id=cid,
                round=round_no,
                reason=err_summary,
                fanout=True,
                results=[
                    {"name": r.get("name"), "status": r.get("status"), "error": r.get("error")}
                    for r in results
                ],
            )
            return False

        # Determine static branch creation vs sequential/remote advice merge.
        branch_mode = self._fanout_mode(cur) and get_interaction(cur) == "static"
        branches_to_create: list[tuple[dict[str, Any], str]] = []
        skipped_for_budget = 0
        if branch_mode:
            max_branches = self._max_fanout_branches()
            remaining_total = max(0, self._max_fanout_total_attempts() - self._fanout_used_attempts(cur))
            cap = min(len(unique), max_branches, remaining_total)
            skipped_for_budget = max(0, len(unique) - cap)
            branches_to_create = [(r, "") for r in unique[:cap]]
        if branches_to_create:
            created_ids: list[str] = []
            for res, _unused in branches_to_create:
                fresh_root = read_status_path(challenge_dir(self.cfg, cid) / "status.json") or cur
                name = str(res.get("name") or res.get("consultant") or "consultant")
                branch_id = self._next_branch_id(cid, fresh_root, name)
                bdir = self._ensure_branch_layout(cid, branch_id)
                advice_full = str(res.get("advice") or "").strip()
                first_line = advice_full.splitlines()[0].strip() if advice_full else ""
                strategy = first_line[:240] or f"Follow consultant {name} advice"
                branch_st: dict[str, Any] = {
                    "id": cid,
                    "category": fresh_root.get("category"),
                    "name": fresh_root.get("name"),
                    "title": fresh_root.get("title"),
                    "description": fresh_root.get("description"),
                    "difficulty": fresh_root.get("difficulty"),
                    "wave": fresh_root.get("wave"),
                    "points": fresh_root.get("points"),
                    "tags": list(fresh_root.get("tags") or []),
                    "metadata": dict(fresh_root.get("metadata") or {}),
                    "subquestions": fresh_root.get("subquestions") or [],
                    "interaction": "static",
                    "target": None,
                    "target_request": None,
                    "status": "queued",
                    "attempts": 0,
                    "flags": [],
                    "flags_progress": compute_flag_progress({"flags": [], "subquestions": fresh_root.get("subquestions") or []}),
                    "attempt_history": [],
                    "tokens_total": 0,
                    "prior_attempts": [],
                    "last_failure_type": None,
                    "auto_retry_scheduled": False,
                    "next_retry_at": None,
                    "infra_failures": 0,
                    "consult_history": [],
                    "consult_rounds": 0,
                    "branches": [],
                    "main_attempts": 0,
                    "fanout_attempts_total": 0,
                    "branch_id": branch_id,
                    "branch_root_id": cid,
                    "branch_consultant": name,
                    "branch_model": res.get("model"),
                    "branch_provider": res.get("provider"),
                    "branch_thinking": res.get("thinking"),
                    "branch_focus": res.get("focus"),
                    "branch_strategy": strategy,
                    "branch_strategy_brief": strategy,
                    "branch_advice": advice_full[:8000],
                    "branch_round": round_no,
                    "branch_trigger_attempt": trigger_attempt,
                    "branch_request_file": res.get("request_file"),
                    "branch_response_file": res.get("response_file"),
                    "started_at": None,
                    "finished_at": None,
                    "worker_pid": None,
                    "phase": "queued",
                    "phase_since": created_at,
                    "created_at": created_at,
                }
                branch_st = normalize_status(branch_st)
                # normalize_status persists branch fields (branch_id is not a
                # status default key but is preserved by the dict merge).
                branch_st["branch_id"] = branch_id
                atomic_write_json(bdir / "status.json", branch_st)
                record = {
                    "branch_id": branch_id,
                    "consultant": name,
                    "model": res.get("model"),
                    "provider": res.get("provider"),
                    "thinking": res.get("thinking"),
                    "focus": res.get("focus"),
                    "strategy": strategy,
                    "strategy_brief": strategy,
                    "consult_round": round_no,
                    "trigger_attempt": trigger_attempt,
                    "request_file": res.get("request_file"),
                    "response_file": res.get("response_file"),
                    "duplicate_of": res.get("duplicate_of"),
                    "status": "queued",
                    "phase": "queued",
                    "attempts": 0,
                    "max_attempts": self._branch_attempts_per_branch(),
                    "started_at": None,
                    "finished_at": None,
                    "elapsed_sec": 0.0,
                    "tokens_total": 0,
                    "flags": [],
                    "last_error": None,
                    "failure_type": None,
                    "worker_pid": None,
                    "session_id": worker_session_id(cid, branch_id),
                    "session_dir": str(worker_session_dir(self.cfg, cid, branch_id)),
                    "dir": str(bdir),
                    "created_at": created_at,
                    "cancelled": False,
                }
                created_ids.append(branch_id)
                round_entry.setdefault("branch_ids", []).append(branch_id)

                def apply_branch_create(s: dict[str, Any], rec: dict[str, Any] = record, bid: str = branch_id) -> None:
                    s = normalize_status(s)
                    branches = [b for b in (s.get("branches") or []) if isinstance(b, dict)]
                    branches = [b for b in branches if str(b.get("branch_id") or "") != bid]
                    branches.append(dict(rec))
                    s["branches"] = branches
                    s["fanout_attempts_total"] = max(
                        int(s.get("fanout_attempts_total") or 0),
                        int(fresh_root.get("fanout_attempts_total") or 0) + 1,
                    )
                    s["status"] = "queued"
                    s["finished_at"] = None
                    s["last_error"] = None
                    s["auto_retry_scheduled"] = False
                    s["next_retry_at"] = None
                    s["retry_source"] = None
                    s["retry_uses_extra_attempt"] = False
                    s["auto_retry_exhausted"] = False
                    s["consult_retry"] = False
                    s["consult_pending_round"] = None
                    s["consult_auto_attempted"] = True
                    s["consult_last_error"] = None
                    s["consult_rounds"] = max(int(s.get("consult_rounds") or 0), round_no)
                    s["consult_advice"] = (
                        (str(s.get("consult_advice") or "").strip() + "\n\n" if str(s.get("consult_advice") or "").strip() else "")
                        + combined_advice
                    ).strip()
                    entry = dict(round_entry)
                    entry["used_for_retry"] = True
                    s["consult_history"] = upsert_history_list(s.get("consult_history"), entry)
                    s["consult_request"] = {
                        "ts": finished_at,
                        "request_file": entry.get("request_file"),
                        "prompt_file": entry.get("prompt_file"),
                        "response_file": entry.get("response_file"),
                        "status": "answered",
                        "round": round_no,
                        "trigger_attempt": trigger_attempt,
                        "used_for_retry": True,
                        "models": results,
                        "branch_ids": entry.get("branch_ids") or [],
                        "branch_id": bid,
                    }
                    s["next_strategy"] = f"Parallel branches created from consultant fan-out round {round_no}; see branch strategy."
                    recompute_root_token_totals(s)

                try:
                    update_status(self.cfg, cid, apply_branch_create)
                except FileNotFoundError:
                    pass
                log_event(
                    self.cfg,
                    "branch_created",
                    challenge_id=cid,
                    branch_id=branch_id,
                    consultant=name,
                    model=res.get("model"),
                    round=round_no,
                    strategy=strategy[:300],
                    request_file=res.get("request_file"),
                )
            # Update request records used_for_retry
            try:
                from consult import _update_request_record

                for r in unique:
                    rf = r.get("request_file")
                    if rf and Path(str(rf)).exists():
                        _update_request_record(
                            self.cfg,
                            Path(str(rf)),
                            {
                                "round": round_no,
                                "trigger_attempt": trigger_attempt,
                                "used_for_retry": True,
                                "used_by_attempt": None,
                                "branch_ids": created_ids,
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
                fanout=True,
                unique_advice_count=len(unique),
                branch_ids=created_ids,
                branch_count=len(created_ids),
                skipped_for_budget=skipped_for_budget,
                manual=bool(manual),
                results=[
                    {
                        "name": r.get("name"),
                        "model": r.get("model"),
                        "status": r.get("status"),
                        "duplicate_of": r.get("duplicate_of"),
                        "duration_sec": r.get("duration_sec"),
                        "request_file": r.get("request_file"),
                        "response_file": r.get("response_file"),
                    }
                    for r in results
                ],
            )
            return True

        # Non-branch path (remote/local, fanout disabled, or budget exhausted):
        # merge unique advice and schedule the next ordinary retry/extra attempt.
        scheduled = self._schedule_consult_retry(
            cid,
            pol,
            round_no,
            trigger_attempt,
            combined_advice,
            extra_history_patch={
                **round_entry,
                "used_for_retry": True,
            },
        )
        try:
            from consult import _update_request_record

            for r in unique:
                rf = r.get("request_file")
                if rf and Path(str(rf)).exists():
                    _update_request_record(
                        self.cfg,
                        Path(str(rf)),
                        {
                            "round": round_no,
                            "trigger_attempt": trigger_attempt,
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
            fanout=True,
            unique_advice_count=len(unique),
            retry_scheduled=bool(scheduled),
            manual=bool(manual),
            skipped_for_budget=skipped_for_budget,
            results=[
                {
                    "name": r.get("name"),
                    "model": r.get("model"),
                    "status": r.get("status"),
                    "duplicate_of": r.get("duplicate_of"),
                    "duration_sec": r.get("duration_sec"),
                }
                for r in results
            ],
        )
        return bool(scheduled)

    def manual_consult_fanout(self, cid: str, question: str | None = None) -> dict[str, Any]:
        """Operator override: run a sanitized multi-model consult fan-out now."""
        st = read_status_path(challenge_dir(self.cfg, cid) / "status.json")
        if st is None:
            return {"ok": False, "error": f"unknown challenge: {cid}"}
        if self._consult_task_pending(cid):
            return {
                "ok": False,
                "error": "consult already in progress for this challenge",
                "consult_in_progress": True,
            }
        active = self._children_for_cid(cid)
        active_branches = [
            b
            for b in (st.get("branches") or [])
            if isinstance(b, dict)
            and str(b.get("status") or "") in ("queued", "running")
        ]
        if active or active_branches:
            return {
                "ok": False,
                "error": "challenge already has a running attempt/branches; stop or wait before manual fan-out",
                "active_branches": [b.get("branch_id") for b in active_branches],
            }
        models = self.consult_models()
        if not models:
            return {
                "ok": True,
                "status": "pending",
                "pending": True,
                "model_configured": False,
                "message": "no consultant models configured; configure [[consult.models]] or [consult].provider/model",
            }
        pol = self.consult_policy()
        hist = [h for h in (st.get("consult_history") or []) if isinstance(h, dict)]
        try:
            rounds_done = max(int(st.get("consult_rounds") or 0), len(hist))
        except (TypeError, ValueError):
            rounds_done = len(hist)
        round_no = rounds_done + 1
        max_rounds = max(int(pol.get("max_rounds") or 1), round_no)
        failed_attempts = self._failed_attempt_numbers(st)
        trigger_attempt = max(failed_attempts) if failed_attempts else max(1, int(st.get("attempts") or 1))
        failed_since = len(failed_attempts)
        q = (
            question.strip()
            if question and str(question).strip()
            else self._consult_question(
                st, round_no, max_rounds, trigger_attempt, legacy=(pol.get("mode") == "legacy")
            )
        )
        ok = self._maybe_auto_consult_fanout(
            cid,
            st,
            pol,
            round_no=round_no,
            max_rounds=max_rounds,
            trigger_attempt=trigger_attempt,
            failed_since=failed_since,
            question=q,
            manual=True,
        )
        fresh = read_status_path(challenge_dir(self.cfg, cid) / "status.json") or st
        new_branches = [
            b.get("branch_id")
            for b in (fresh.get("branches") or [])
            if isinstance(b, dict) and int(b.get("consult_round") or 0) == round_no
        ]
        return {
            "ok": True,
            "action": "consult-fanout",
            "challenge": cid,
            "manual": True,
            "model_configured": True,
            "consultants": [m.get("name") for m in models],
            "round": round_no,
            "status": fresh.get("status"),
            "branches_created": new_branches,
            "retry_scheduled": bool(fresh.get("auto_retry_scheduled")),
            "consult_rounds": fresh.get("consult_rounds"),
            "advice_available": bool(fresh.get("consult_advice")),
            "scheduled": ok,
        }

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
            if self._consult_task_pending(cid):
                continue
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

    def _target_lease_autorenew(self) -> bool:
        sched = self.cfg.get("scheduling") or {}
        raw = sched.get("target_lease_autorenew", True)
        if isinstance(raw, str):
            return raw.strip().lower() in ("1", "true", "yes", "on")
        return bool(raw)

    def _default_ttl(self) -> int:
        sched = self.cfg.get("scheduling") or {}
        raw = sched.get("target_lease_ttl_sec")
        if raw is None:
            raw = sched.get("container_ttl_sec", 900)
        try:
            return int(raw)
        except (TypeError, ValueError):
            return 900

    def _max_ttl(self) -> int:
        sched = self.cfg.get("scheduling") or {}
        raw = sched.get("max_target_lease_ttl_sec")
        if raw is None:
            raw = sched.get("max_container_ttl_sec", 1800)
        try:
            return int(raw)
        except (TypeError, ValueError):
            return 1800

    def _lease_required_ttl(self, st: dict[str, Any] | None) -> float:
        """Minimum lease TTL covering effective max_wall + hard-timeout grace."""
        try:
            attempt = max(1, int((st or {}).get("attempts") or 1))
        except (TypeError, ValueError):
            attempt = 1
        limits = resolve_attempt_limits(self.cfg, st or {}, attempt)
        required = float(limits.get("max_wall_sec") or 0.0) + float(
            limits.get("hard_timeout_grace_sec") or 0.0
        )
        try:
            timeout_val = float(limits.get("timeout_sec") or 0.0)
        except (TypeError, ValueError):
            timeout_val = 0.0
        if timeout_val > required:
            required = timeout_val
        try:
            wrap_grace = float((self.cfg.get("worker") or {}).get("wrapup_grace_sec", 90) or 0)
        except (TypeError, ValueError):
            wrap_grace = 90.0
        if bool((self.cfg.get("worker") or {}).get("wrapup_enabled", True)):
            required += max(0.0, wrap_grace)
        return required

    def _lease_ttl_for_status(
        self, st: dict[str, Any] | None, *, dynamic: bool = True
    ) -> int:
        base = self._default_ttl()
        max_ttl = self._max_ttl()
        if not dynamic:
            return max(30, min(int(base), int(max_ttl)))
        required = self._lease_required_ttl(st)
        ttl = max(float(base), required)
        # Never let the configured max cap force a lease shorter than the
        # active attempt wall budget + grace (prevents mid-attempt expiry).
        cap = max(float(max_ttl), required) if required > 0 else float(max_ttl)
        ttl = min(ttl, cap)
        return max(30, int(math.ceil(ttl)))

    def _active_lease_cids(self) -> set[str]:
        active: set[str] = set()
        for key, child in self.children.items():
            cid = str(child.get("cid") or key.split("::", 1)[0])
            if cid:
                active.add(cid)
        try:
            statuses = self.all_statuses()
        except Exception:
            statuses = []
        for st in statuses:
            cid = str(st.get("id") or "")
            if not cid:
                continue
            if str(st.get("status") or "") == "running":
                active.add(cid)
                continue
            for b in st.get("branches") or []:
                if isinstance(b, dict) and str(b.get("status") or "") == "running":
                    active.add(cid)
                    break
        return active

    def _expire_leases_in_tx(self, conn: sqlite3.Connection, now: float) -> list[str]:
        rows = conn.execute(
            "SELECT challenge_id FROM containers WHERE expires_at <= ?", (now,)
        ).fetchall()
        expired = [r[0] for r in rows]
        if expired:
            conn.execute("DELETE FROM containers WHERE expires_at <= ?", (now,))
        return expired

    def _update_container_lease_status(
        self, cid: str, expires_at: float, ttl_sec: int, *, acquired_at_iso: str | None = None
    ) -> None:
        def mut(st: dict[str, Any]) -> None:
            cur = st.get("container") if isinstance(st.get("container"), dict) else {}
            lease = dict(cur)
            if acquired_at_iso and not lease.get("acquired_at_iso"):
                lease["acquired_at_iso"] = acquired_at_iso
            lease.update(
                {
                    "challenge_id": cid,
                    "expires_at": expires_at,
                    "expires_at_iso": _iso_from_ts(expires_at),
                    "ttl_sec": int(ttl_sec),
                    "renewed_at": now_iso(),
                    "renewed_at_epoch": now_ts(),
                }
            )
            st["container"] = lease
        try:
            update_status(self.cfg, cid, mut)
        except FileNotFoundError:
            pass

    def renew_containers(self, *, force: bool = False) -> list[dict[str, Any]]:
        """Renew leases whose challenge still has an active worker/branch."""
        if not self._target_lease_autorenew():
            return []
        now = now_ts()
        active = self._active_lease_cids()
        if not active:
            return []
        statuses = {st.get("id"): st for st in self.all_statuses() if st.get("id")}
        renewed: list[dict[str, Any]] = []
        conn = self._conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            rows = conn.execute(
                "SELECT challenge_id, acquired_at_iso, expires_at, ttl_sec, hypothesis FROM containers"
            ).fetchall()
            for row in rows:
                cid = str(row[0])
                if cid not in active:
                    continue
                old_exp = float(row[2])
                desired_ttl = self._lease_ttl_for_status(statuses.get(cid), dynamic=True)
                remaining = old_exp - now
                margin = max(30.0, min(float(desired_ttl) * 0.25, 300.0))
                if not force and remaining > margin:
                    continue
                new_exp = max(old_exp, now + desired_ttl)
                if new_exp <= old_exp + 0.5:
                    continue
                conn.execute(
                    "UPDATE containers SET expires_at = ?, ttl_sec = ? WHERE challenge_id = ?",
                    (new_exp, desired_ttl, cid),
                )
                renewed.append(
                    {
                        "challenge_id": cid,
                        "old_expires_at": old_exp,
                        "expires_at": new_exp,
                        "expires_at_iso": _iso_from_ts(new_exp),
                        "ttl_sec": desired_ttl,
                        "hypothesis": row[4],
                    }
                )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()
        for item in renewed:
            self._update_container_lease_status(
                item["challenge_id"], item["expires_at"], item["ttl_sec"]
            )
            log_event(
                self.cfg,
                "target_lease_renewed",
                challenge_id=item["challenge_id"],
                old_expires_at=item["old_expires_at"],
                expires_at=item["expires_at"],
                ttl_sec=item["ttl_sec"],
                reason="active_worker_or_branch",
            )
        return renewed

    def _clear_status_container(self, cids: list[str], reason: str) -> None:
        for cid in cids:
            try:
                update_status(self.cfg, cid, lambda st: st.__setitem__("container", None))
            except FileNotFoundError:
                pass
            log_event(self.cfg, "container_expired", challenge_id=cid, reason=reason)

    def reap_containers(self) -> list[str]:
        # Active workers/branches renew their leases first; only inactive
        # expired leases are reclaimed.
        if self._target_lease_autorenew():
            try:
                self.renew_containers(force=False)
            except Exception:
                pass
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

        dynamic_ttl = ttl is None
        if dynamic_ttl:
            ttl = self._lease_ttl_for_status(st, dynamic=True)
        else:
            ttl = int(ttl)
        max_ttl = self._max_ttl()
        if dynamic_ttl and int(ttl) > max_ttl:
            max_ttl = int(ttl)
        ttl = max(30, min(int(ttl), max_ttl))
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

    def _pid_matches_worker(self, pid: int, cid: str, branch_id: str | None = None) -> bool:
        cmdline = _proc_cmdline(pid)
        if not cmdline:
            return False
        joined = " ".join(cmdline)
        for i, arg in enumerate(cmdline):
            if os.path.basename(arg) == "worker.py" or arg.endswith("/worker.py"):
                if "--challenge" in cmdline:
                    idx = cmdline.index("--challenge")
                    if idx + 1 < len(cmdline) and cmdline[idx + 1] == cid:
                        if branch_id:
                            if "--branch" in cmdline:
                                bi = cmdline.index("--branch")
                                return bi + 1 < len(cmdline) and cmdline[bi + 1] == branch_id
                            return False
                        return True
                return cid in joined and (not branch_id or branch_id in joined)
        exe = os.path.basename(cmdline[0])
        if exe == "pi" or exe.startswith("pi-"):
            cdir = challenge_dir(self.cfg, cid, branch_id)
            cwd = _proc_cwd(pid)
            if cwd:
                try:
                    if Path(cwd).resolve() == cdir.resolve():
                        return True
                except Exception:
                    pass
            if branch_id:
                return branch_id in joined or worker_session_id(cid, branch_id) in joined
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
            if not cid:
                continue
            active_branches = [
                b for b in (st.get("branches") or [])
                if isinstance(b, dict) and str(b.get("status") or "") in ("queued", "running")
            ]
            if active_branches:
                # Phase 1 branch recovery: adopt live branch workers, close dead
                # running branch attempts as host_crash, leave queued branches to
                # the scheduler. Never treat the root challenge as a crashed
                # main attempt just because it has branches.
                any_live = False
                for b in active_branches:
                    bid = str(b.get("branch_id") or "")
                    if not bid:
                        continue
                    bstatus = str(b.get("status") or "")
                    bst = read_status_path(challenge_dir(self.cfg, cid, bid) / "status.json") or {}
                    bpid = bst.get("worker_pid") or b.get("worker_pid")
                    if bstatus == "running" and bpid and _pid_alive(int(bpid)) and self._pid_matches_worker(int(bpid), cid, bid):
                        k = self._child_key(cid, bid)
                        if k in self.children:
                            any_live = True
                            continue
                        started_epoch = parse_iso(bst.get("started_at")) or parse_iso(b.get("started_at")) or now_ts()
                        self.children[k] = {
                            "cid": cid,
                            "branch_id": bid,
                            "proc": AdoptedProc(int(bpid)),
                            "started": time.monotonic(),
                            "started_epoch": started_epoch,
                            "log_fh": None,
                            "log_path": str(path_cfg(self.cfg, "logs_dir") / f"{artifact_slug(cid, bid)}.worker.log"),
                            "adopted": True,
                        }
                        any_live = True
                        log_event(self.cfg, "worker_adopted", challenge_id=cid, branch_id=bid, pid=int(bpid))
                        continue
                    if bstatus == "running" or bpid:
                        reason = f"host crash: stale running branch worker recovered (branch={bid})"
                        try:
                            if bpid:
                                cleanup_sandbox(self.cfg, cid, force=True, branch_id=bid)
                            kill_orphan_worker_rpc_children(self.cfg, cid, branch_id=bid)
                        except Exception:
                            pass
                        try:
                            def bmut(sb: dict[str, Any]) -> None:
                                sb = normalize_status(sb)
                                sb["status"] = "stuck"
                                sb["last_error"] = reason
                                sb["failure_type"] = "host_crash"
                                sb["last_failure_type"] = "host_crash"
                                sb["worker_pid"] = None
                                sb["finished_at"] = now_iso()
                            update_status(self.cfg, cid, bmut, branch_id=bid)
                        except Exception:
                            pass
                        self._finalize_branch(
                            cid,
                            bid,
                            exit_code=None,
                            kill_reason=reason,
                        )
                if any_live:
                    continue
                fresh = read_status_path(challenge_dir(self.cfg, cid) / "status.json") or st
                if self._has_active_branches(fresh):
                    # queued branches remain for schedule(); derive root state.
                    try:
                        update_status(self.cfg, cid, lambda s: self._derive_root_from_branches_locked(s))
                    except Exception:
                        pass
                    continue
                # All branches handled; if root still running refresh it below only
                # when there is a real main worker_pid.
                if st.get("status") != "running":
                    continue
                if not st.get("worker_pid"):
                    try:
                        update_status(self.cfg, cid, lambda s: self._derive_root_from_branches_locked(s))
                    except Exception:
                        pass
                    self._after_branches_idle(cid)
                    continue
            if st.get("status") != "running":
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
        keep_names = []
        for child in self.children.values():
            ccid = str(child.get("cid") or "")
            if ccid:
                keep_names.append(sandbox_container_name(self.cfg, ccid, child.get("branch_id")))
        removed = cleanup_orphan_sandboxes(
            self.cfg, list(self.children.keys()), keep_names=keep_names
        )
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
            st["tokens_total_main"] = new_total
            recompute_root_token_totals(st)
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
            self._maybe_auto_consult(cid, updated, background=True)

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
        extra: dict[str, Any] | None = None,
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
            for k, v in (extra or {}).items():
                if v is not None:
                    rec[k] = v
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

            structured_block = result_data.get("structured_result") if isinstance(result_data.get("structured_result"), dict) else {}
            blocked_reason = normalize_blocked_reason(
                st.get("blocked_reason")
                or structured_block.get("blocked_reason")
                or structured_block.get("block_reason")
                or (
                    structured_block.get("reason")
                    if str(structured_block.get("status") or "").lower() == "blocked"
                    else None
                )
            )
            is_blocked_result = (
                prev_status == "blocked"
                or str(st.get("status") or "") == "blocked"
                or blocked_reason is not None
                or str(structured_block.get("status") or "").lower() == "blocked"
            )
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

            if is_blocked_result and not progress["complete"] and not progress["partial"]:
                st["status"] = "blocked"
                st["blocked_reason"] = blocked_reason or st.get("blocked_reason") or "unspecified"
                st["blocked_at"] = st.get("blocked_at") or now_iso()
                summary = str(st.get("last_summary") or structured_block.get("summary") or "")
                if not st.get("last_error") or st.get("last_error") in ("worker reported stuck",):
                    st["last_error"] = (
                        f"blocked ({st['blocked_reason']}): {summary}" if summary else f"blocked ({st['blocked_reason']})"
                    )[:300]
                st["auto_retry_scheduled"] = False
                st["next_retry_at"] = None
                st["retry_source"] = None
                st["retry_uses_extra_attempt"] = False
                st["auto_retry_exhausted"] = False
                st["last_retry_blocked_reason"] = "blocked"
            elif st.get("status") != "blocked":
                st["blocked_reason"] = None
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
            st["tokens_total_main"] = new_total
            recompute_root_token_totals(st)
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
                "blocked_reason": st.get("blocked_reason") if st.get("status") == "blocked" else None,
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
            blocked_reason=updated.get("blocked_reason"),
            progress=outcome.get("progress"),
            exit_code=exit_code,
            elapsed_sec=updated.get("elapsed_sec"),
            last_error=updated.get("last_error"),
            kill_reason=kill_reason,
            failure_type=updated.get("last_failure_type"),
            auto_retry_scheduled=updated.get("auto_retry_scheduled"),
            next_retry_at=updated.get("next_retry_at"),
        )
        self._record_attempt_knowledge(
            cid,
            updated,
            result_data,
            branch_id=None,
            outcome_status=updated.get("status"),
            failure_type=updated.get("last_failure_type"),
            attempt_no=pre_attempt,
            source="main",
            cdir=cdir,
        )
        if updated.get("status") in ("stuck", "partial"):
            self._maybe_auto_consult(cid, updated, background=True)

    # ---------- active worker consult requests ----------
    def _worker_consult_enabled(self) -> bool:
        c = self._consult_cfg()
        raw = c.get("worker_requests_enabled", True)
        if isinstance(raw, str):
            return raw.strip().lower() in ("1", "true", "yes", "on")
        return bool(raw)

    def _worker_consult_max_per_attempt(self) -> int:
        c = self._consult_cfg()
        raw = c.get("worker_max_requests_per_attempt", c.get("worker_max_requests", 3))
        try:
            return max(1, int(raw or 3))
        except (TypeError, ValueError):
            return 3

    def _worker_consult_current_attempt(self, cid: str, branch_id: str | None) -> int:
        st = read_status_path(challenge_dir(self.cfg, cid, branch_id or None) / "status.json")
        if not st:
            st = read_status_path(challenge_dir(self.cfg, cid) / "status.json")
        try:
            return max(1, int((st or {}).get("attempts") or 1))
        except (TypeError, ValueError):
            return 1

    def _worker_consult_count_for_attempt(
        self, st: dict[str, Any], branch_id: str | None, attempt: int
    ) -> int:
        count = 0
        for h in st.get("worker_consult_history") or []:
            if not isinstance(h, dict):
                continue
            if str(h.get("branch_id") or "") != str(branch_id or ""):
                continue
            try:
                att = int(h.get("attempt") or 0)
            except (TypeError, ValueError):
                att = 0
            if att == attempt and str(h.get("status") or "") not in ("rate_limited",):
                count += 1
        return count

    def _save_worker_consult_file(self, path: Path, patch: dict[str, Any]) -> dict[str, Any]:
        rec: dict[str, Any] = {}
        try:
            if path.is_file():
                loaded = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    rec = loaded
        except Exception:
            rec = {}
        rec.update(patch)
        atomic_write_json(path, rec)
        return rec

    def _collect_worker_consult_candidates(self) -> list[dict[str, Any]]:
        candidates: list[dict[str, Any]] = []
        wdir = worker_consult_dir(self.cfg)
        if wdir.is_dir():
            for path in sorted(wdir.glob("*.json")):
                try:
                    rec = json.loads(path.read_text(encoding="utf-8"))
                except Exception:
                    continue
                if not isinstance(rec, dict):
                    continue
                if str(rec.get("status") or "pending") != "pending":
                    continue
                cid = str(rec.get("challenge_id") or "")
                if not cid:
                    continue
                rec = dict(rec)
                rec["_source_file"] = str(path)
                rec["_raw"] = False
                rec["cid"] = cid
                rec["branch_id"] = rec.get("branch_id") or None
                candidates.append(rec)
        # Backward/direct fallback: consult_request.json in root/branch workspace.
        for st in self.all_statuses():
            cid = str(st.get("id") or "")
            if not cid:
                continue
            dirs: list[tuple[str | None, Path]] = [(None, challenge_dir(self.cfg, cid))]
            for b in st.get("branches") or []:
                if isinstance(b, dict) and b.get("branch_id"):
                    bid = str(b.get("branch_id"))
                    dirs.append((bid, challenge_dir(self.cfg, cid, bid)))
            for bid, cdir in dirs:
                rpath = cdir / "consult_request.json"
                if not rpath.is_file():
                    continue
                try:
                    rec = json.loads(rpath.read_text(encoding="utf-8"))
                except Exception:
                    continue
                if not isinstance(rec, dict):
                    continue
                status_raw = str(rec.get("status") or "pending")
                if status_raw != "pending":
                    continue
                q = str(rec.get("question") or rec.get("request") or rec.get("prompt") or "").strip()
                if not q:
                    continue
                rec = dict(rec)
                rec.setdefault("challenge_id", cid)
                rec.setdefault("branch_id", bid)
                rec.setdefault("ts", now_iso())
                rec.setdefault("request_id", f"wreq-raw-{slug_of(cid)}")
                rec["_source_file"] = str(rpath)
                rec["_raw"] = True
                rec["cid"] = cid
                rec["branch_id"] = rec.get("branch_id") or None
                candidates.append(rec)
        # Avoid duplicate pending requests for the same challenge/branch.
        seen: set[tuple[str, str]] = set()
        out: list[dict[str, Any]] = []
        for cand in candidates:
            key = (str(cand["cid"]), str(cand.get("branch_id") or ""))
            if key in seen:
                try:
                    self._save_worker_consult_file(
                        Path(str(cand["_source_file"])),
                        {
                            "status": "duplicate",
                            "updated_at": now_iso(),
                            "duplicate_of_key": key[0],
                        },
                    )
                    log_event(
                        self.cfg,
                        "worker_consult_duplicate_skipped",
                        challenge_id=cand["cid"],
                        request_file=str(cand.get("_source_file")),
                    )
                except Exception:
                    pass
                continue
            seen.add(key)
            out.append(cand)
        return out

    def process_worker_consult_requests(self, *, limit: int | None = None) -> list[dict[str, Any]]:
        """Consume active worker consult requests with sanitized multi-model ask.

        Resolved advice is written to notes/knowledge/status and queued as an
        RPC steer for the still-running worker (if any). Each attempt is capped
        by [consult].worker_max_requests_per_attempt and duplicate pending
        requests are deduplicated.
        """
        if not self._worker_consult_enabled():
            return []
        if not self.consult_model_configured():
            return []
        candidates = self._collect_worker_consult_candidates()
        if limit is not None:
            candidates = candidates[: max(0, int(limit))]
        processed: list[dict[str, Any]] = []
        consult_cfg = self._consult_cfg()
        cfg_path = self.config_path or self.cfg.get("_config_path")
        base_cmd = [sys.executable, str(CONSULT_SCRIPT)]
        if cfg_path:
            base_cmd += ["--config", str(cfg_path)]
        ask_timeout = self._consult_ask_timeout()
        for cand in candidates:
            cid = str(cand.get("cid") or "")
            branch_id = cand.get("branch_id") or None
            src_file = Path(str(cand.get("_source_file")))
            st_root = read_status_path(challenge_dir(self.cfg, cid) / "status.json")
            if st_root is None:
                self._save_worker_consult_file(
                    src_file,
                    {
                        "status": "failed",
                        "error": f"unknown challenge: {cid}",
                        "updated_at": now_iso(),
                    },
                )
                continue
            attempt = self._worker_consult_current_attempt(cid, branch_id)
            max_req = self._worker_consult_max_per_attempt()
            used_count = self._worker_consult_count_for_attempt(st_root, branch_id, attempt)
            if used_count >= max_req:
                patch = {
                    "status": "rate_limited",
                    "error": f"worker consult limit {max_req} reached for attempt {attempt}",
                    "attempt": attempt,
                    "updated_at": now_iso(),
                }
                self._save_worker_consult_file(src_file, patch)
                log_event(
                    self.cfg,
                    "worker_consult_rate_limited",
                    challenge_id=cid,
                    branch_id=branch_id,
                    attempt=attempt,
                    limit=max_req,
                    request_file=str(src_file),
                )
                processed.append({"challenge_id": cid, "status": "rate_limited", "attempt": attempt})
                continue
            question = str(cand.get("question") or "").strip()
            if not question:
                self._save_worker_consult_file(
                    src_file,
                    {"status": "failed", "error": "empty worker consult question", "updated_at": now_iso()},
                )
                continue
            started_at = now_iso()
            patch_pending = {
                "ts": cand.get("ts") or started_at,
                "status": "processing",
                "processing_started_at": started_at,
                "attempt": attempt,
            }
            self._save_worker_consult_file(src_file, patch_pending)
            models = self.consult_models()
            results: list[dict[str, Any]] = []
            if models:
                with concurrent.futures.ThreadPoolExecutor(
                    max_workers=max(1, min(len(models), 8))
                ) as ex:
                    future_map = {
                        ex.submit(
                            self._ask_one_consultant,
                            cid,
                            m,
                            question,
                            0,
                            base_cmd,
                            ask_timeout,
                        ): idx
                        for idx, m in enumerate(models)
                    }
                    by_idx: dict[int, dict[str, Any]] = {}
                    for fut in concurrent.futures.as_completed(future_map):
                        idx = future_map[fut]
                        m = models[idx]
                        try:
                            by_idx[idx] = fut.result()
                        except Exception as exc:
                            by_idx[idx] = {
                                "name": m.get("name"),
                                "consultant": m.get("name"),
                                "provider": m.get("provider"),
                                "model": m.get("model"),
                                "thinking": m.get("thinking"),
                                "round": 0,
                                "status": "failed",
                                "request_file": None,
                                "prompt_file": None,
                                "response_file": None,
                                "sanitizer_report": None,
                                "duration_sec": 0.0,
                                "error": str(exc),
                                "advice": "",
                                "duplicate_of": None,
                            }
                    results = [by_idx[i] for i in sorted(by_idx)]
            answered = [
                r for r in results
                if str(r.get("status") or "").lower() == "answered"
                and str(r.get("advice") or "").strip()
                and not self._consult_refused(str(r.get("advice") or ""))
            ]
            refused = [r for r in results if str(r.get("status") or "").lower() == "refused"]
            if answered:
                outcome_status = "answered"
                sections = [
                    f"### Worker consult answer from {r.get('name')} (model {r.get('model')})\n"
                    + str(r.get("advice") or "").strip()[:4000]
                    for r in answered
                ]
                combined = "\n\n".join(sections)
                err_text = None
            else:
                combined = ""
                outcome_status = "refused" if refused else "failed"
                err_text = "; ".join(
                    f"{r.get('name')}={r.get('status')}:{str(r.get('error') or '')[:120]}"
                    for r in results
                )[:900] or "worker consult failed"
            answered_at = now_iso()
            model_summaries = [
                {
                    "name": r.get("name"),
                    "model": r.get("model"),
                    "provider": r.get("provider"),
                    "status": r.get("status"),
                    "request_file": r.get("request_file"),
                    "prompt_file": r.get("prompt_file"),
                    "response_file": r.get("response_file"),
                    "refusal_detected": bool(r.get("refusal_detected")),
                    "partial_refusal": bool(r.get("partial_refusal")),
                    "duration_sec": r.get("duration_sec"),
                    "error": r.get("error"),
                }
                for r in results
            ]
            rec_update = {
                "status": outcome_status,
                "answered_at": answered_at,
                "attempt": attempt,
                "models": model_summaries,
                "advice": combined,
                "error": err_text,
                "request_id": cand.get("request_id"),
                "challenge_id": cid,
                "branch_id": branch_id,
                "question": question,
                "updated_at": answered_at,
            }
            self._save_worker_consult_file(src_file, rec_update)
            history_entry = {
                "ts": cand.get("ts") or started_at,
                "request_id": cand.get("request_id"),
                "request_file": str(src_file),
                "status": outcome_status,
                "attempt": attempt,
                "branch_id": branch_id,
                "question_excerpt": question[:300],
                "models": model_summaries,
                "advice_excerpt": combined[:500],
                "error": err_text,
                "answered_at": answered_at,
            }
            if answered:
                try:
                    append_human_note(
                        self.cfg,
                        cid,
                        f"worker consult answer ({','.join(str(r.get('name')) for r in answered)}): {combined}",
                        marker="[consult-worker]",
                    )
                except Exception:
                    pass
                if branch_id:
                    try:
                        bnotes = challenge_dir(self.cfg, cid, branch_id) / "notes.md"
                        line = f"- [{answered_at}] [consult-worker] worker consult answer: {combined}\n"
                        with file_lock(self.cfg, f"notes_{artifact_slug(cid, branch_id)}"):
                            existing = bnotes.read_text(encoding="utf-8", errors="replace") if bnotes.exists() else ""
                            if existing and not existing.endswith("\n"):
                                existing += "\n"
                            bnotes.write_text(existing + line, encoding="utf-8")
                    except Exception:
                        pass
                try:
                    append_knowledge(
                        self.cfg,
                        cid,
                        "consult_advice",
                        combined[:2400],
                        summary=combined[:360],
                        source=f"worker_consult:{','.join(str(r.get('name')) for r in answered)}",
                        branch_id=branch_id,
                        worker_consult=True,
                        request_id=cand.get("request_id"),
                        attempt=attempt,
                        request_file=str(src_file),
                    )
                except Exception:
                    pass
            # Determine whether the target worker is still actively running.
            key = self._child_key(cid, branch_id) if branch_id else cid
            child = self.children.get(key)
            if child is None and branch_id:
                for k, ch in self.children.items():
                    if ch.get("cid") == cid and str(ch.get("branch_id") or "") == str(branch_id):
                        child = ch
                        break
            child_running = bool(
                child is not None
                and child.get("proc") is not None
                and child["proc"].poll() is None
            )
            steer_id = None
            steer_queue_file = None
            steered = False
            if outcome_status == "answered" and child_running:
                import uuid

                steer_id = f"steer-wc-{int(time.time() * 1000)}-{uuid.uuid4().hex[:8]}"
                qpath = steer_queue_path(self.cfg, cid, branch_id)
                qpath.parent.mkdir(parents=True, exist_ok=True)
                steer_text = (
                    "Answer to your active consult request (sanitized consultant guidance):\n"
                    + combined[:3500]
                    + "\nUse this as supplemental technical guidance; continue the current task."
                )
                record = {
                    "id": steer_id,
                    "ts": now_iso(),
                    "challenge_id": cid,
                    "branch_id": branch_id,
                    "text": steer_text,
                    "status": "pending_worker_rpc",
                    "delivered": False,
                    "applied": False,
                    "consumer": "worker_rpc",
                    "source": "worker_consult",
                    "request_id": cand.get("request_id"),
                }
                append_jsonl(qpath, record)
                steered = True
                steer_queue_file = str(qpath)
                try:
                    append_activity(
                        self.cfg,
                        cid,
                        "steer",
                        f"worker consult steer queued (pending RPC delivery): {combined[:120]}",
                        update=False,
                    )
                except Exception:
                    pass
                log_event(
                    self.cfg,
                    "worker_consult_steered",
                    challenge_id=cid,
                    branch_id=branch_id,
                    steer_id=steer_id,
                    queue_file=str(qpath),
                    request_id=cand.get("request_id"),
                )
            history_entry["steered"] = steered
            history_entry["steer_id"] = steer_id
            history_entry["steer_queue_file"] = steer_queue_file
            log_event(
                self.cfg,
                "worker_consult_answered" if outcome_status == "answered" else "worker_consult_failed",
                challenge_id=cid,
                branch_id=branch_id,
                request_id=cand.get("request_id"),
                request_file=str(src_file),
                status=outcome_status,
                attempt=attempt,
                steered=steered,
                error=err_text,
                models=model_summaries,
            )

            def apply_worker_consult(s: dict[str, Any]) -> None:
                s = normalize_status(s)
                hist = [h for h in (s.get("worker_consult_history") or []) if isinstance(h, dict)]
                hist.append(history_entry)
                s["worker_consult_history"] = hist[-50:]
                s["worker_consult"] = {
                    "ts": cand.get("ts") or started_at,
                    "answered_at": answered_at,
                    "request_id": cand.get("request_id"),
                    "request_file": str(src_file),
                    "status": outcome_status,
                    "attempt": attempt,
                    "branch_id": branch_id,
                    "steered": steered,
                    "steer_id": steer_id,
                    "error": err_text,
                }
                if outcome_status == "answered":
                    existing = str(s.get("worker_consult_advice") or "").strip()
                    chunk = f"### Worker consult request {cand.get('request_id') or ''}\n{combined}"
                    s["worker_consult_advice"] = (
                        existing + "\n\n" + chunk if existing else chunk
                    )[:20000]
                s["worker_consult_last_error"] = None if outcome_status == "answered" else err_text

            try:
                update_status(self.cfg, cid, apply_worker_consult)
            except FileNotFoundError:
                pass
            if branch_id:
                try:
                    def apply_branch_opts(sb: dict[str, Any]) -> None:
                        sb = normalize_status(sb)
                        sb["worker_consult"] = {
                            "ts": cand.get("ts") or started_at,
                            "answered_at": answered_at,
                            "request_id": cand.get("request_id"),
                            "request_file": str(src_file),
                            "status": outcome_status,
                            "attempt": attempt,
                            "steered": steered,
                            "steer_id": steer_id,
                            "error": err_text,
                        }
                        if outcome_status == "answered":
                            existing_b = str(sb.get("worker_consult_advice") or "").strip()
                            chunk_b = f"### Worker consult request {cand.get('request_id') or ''}\n{combined}"
                            sb["worker_consult_advice"] = (
                                existing_b + "\n\n" + chunk_b if existing_b else chunk_b
                            )[:20000]
                    update_status(self.cfg, cid, apply_branch_opts, branch_id=branch_id)
                except Exception:
                    pass
            processed.append(
                {
                    "challenge_id": cid,
                    "branch_id": branch_id,
                    "status": outcome_status,
                    "attempt": attempt,
                    "steered": steered,
                    "steer_id": steer_id,
                    "request_file": str(src_file),
                    "models": len(models),
                }
            )
        return processed

    # ---------- scheduling ----------
    def schedule(self) -> int:
        self.refresh_policy(log_change=True)
        try:
            self.process_worker_consult_requests()
        except Exception as exc:
            try:
                log_event(self.cfg, "worker_consult_error", reason=str(exc)[:500])
            except Exception:
                pass
        active = active_wave(self.cfg)
        retry_on_wave3 = bool((self.cfg.get("scheduling") or {}).get("requeue_stuck_on_wave3", True))
        statuses = self.all_statuses()

        for st in statuses:
            cid = st.get("id")
            if not cid:
                continue
            if self._consult_task_pending(cid):
                continue
            wave = int(st.get("wave") or 1)
            eligible = active is None or wave <= active
            if not eligible:
                continue
            if st.get("paused"):
                continue
            if self._has_active_branches(st):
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
        branch_tasks: list[tuple[dict[str, Any], dict[str, Any]]] = []
        for s in statuses:
            cid = s.get("id")
            if not cid or s.get("paused"):
                continue
            if self._consult_task_pending(cid):
                continue
            if active is not None and int(s.get("wave") or 1) > active:
                continue
            if self._has_active_branches(s):
                for b in s.get("branches") or []:
                    if (
                        isinstance(b, dict)
                        and str(b.get("status") or "") == "queued"
                        and not b.get("paused")
                    ):
                        branch_tasks.append((s, b))
            if (
                s.get("status") == "queued"
                and not self._has_active_branches(s)
                and cid not in self.children
            ):
                if get_interaction(s) == "remote" and not target_present(s):
                    continue
                queued.append(s)
        queued.sort(key=lambda s: (self.priority_score(s), s.get("created_at") or ""), reverse=True)
        branch_tasks.sort(
            key=lambda item: (
                self.priority_score(item[0]),
                (item[0].get("created_at") or ""),
                item[1].get("created_at") or "",
            ),
            reverse=True,
        )
        max_workers = int((self.cfg.get("scheduling") or {}).get("max_workers", 6))
        free = max_workers - len(self.children)
        spawned = 0
        self._mem_blocked_last_schedule = False
        pause_all = bool((self.cfg.get("_policy_effective") or {}).get("pause_all", False))
        pending_total = len(queued) + len(branch_tasks)
        if pause_all:
            if pending_total and not self._policy_paused_logged:
                self._policy_paused_logged = True
                log_event(
                    self.cfg,
                    "policy_pause_active",
                    queued=pending_total,
                    running_workers=len(self.children),
                    reason="policy pause_all=true; existing workers continue",
                )
            return 0
        if self._policy_paused_logged:
            self._policy_paused_logged = False
            log_event(
                self.cfg,
                "policy_resumed",
                queued=pending_total,
                running_workers=len(self.children),
            )
        if pending_total and free > 0:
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
        if branch_tasks and free > 0:
            try:
                max_parallel = max(
                    1,
                    int(
                        (self.cfg.get("_policy_effective") or {}).get("max_parallel_attempts", 1)
                        or 1
                    ),
                )
            except (TypeError, ValueError):
                max_parallel = 1
            active_by_cid: dict[str, int] = {}
            for child in self.children.values():
                ccid = child.get("cid") or ""
                if ccid:
                    active_by_cid[ccid] = active_by_cid.get(ccid, 0) + 1
            for root_st, branch in branch_tasks:
                if free <= 0:
                    break
                cid = str(root_st.get("id") or "")
                bid = str(branch.get("branch_id") or "")
                if not cid or not bid:
                    continue
                if active_by_cid.get(cid, 0) >= max_parallel:
                    continue
                # Re-read branch record status to avoid spawning a cancelled branch.
                fresh_root = read_status_path(challenge_dir(self.cfg, cid) / "status.json")
                fresh_b = self._branch_record(fresh_root or {}, bid) if fresh_root else None
                if not fresh_b or str(fresh_b.get("status") or "") != "queued":
                    continue
                if fresh_b.get("paused"):
                    continue
                if self._spawn_branch(cid, bid):
                    spawned += 1
                    free -= 1
                    active_by_cid[cid] = active_by_cid.get(cid, 0) + 1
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
            st["main_attempts"] = int(st.get("main_attempts") or 0) + 1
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
            st["blocked_reason"] = None
            st["blocked_at"] = None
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

    def _has_active_branches(self, st: dict[str, Any]) -> bool:
        for b in st.get("branches") or []:
            if isinstance(b, dict) and str(b.get("status") or "") in ("queued", "running"):
                return True
        return False

    def _root_attempt_for_branch(self, st: dict[str, Any]) -> int:
        return max(1, int(st.get("attempts") or 0) + 1)

    def _spawn_branch(self, cid: str, branch_id: str) -> bool:
        root_st = read_status_path(challenge_dir(self.cfg, cid) / "status.json") or {}
        bdir = challenge_dir(self.cfg, cid, branch_id)
        bstatus_path = bdir / "status.json"
        branch_st = read_status_path(bstatus_path)
        if branch_st is None:
            return False
        rec = self._branch_record(root_st, branch_id) or {}
        logs_dir = path_cfg(self.cfg, "logs_dir")
        logs_dir.mkdir(parents=True, exist_ok=True)
        art = artifact_slug(cid, branch_id)
        log_path = logs_dir / f"{art}.worker.log"
        log_fh = log_path.open("a", encoding="utf-8")
        cmd = [
            sys.executable,
            str(WORKER_SCRIPT),
            "--challenge",
            cid,
            "--branch",
            branch_id,
        ]
        if self.config_path:
            cmd += ["--config", str(self.config_path)]
        clear_wrapup_request(self.cfg, cid, branch_id)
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
            self._mark_branch_spawn_failed(cid, branch_id, f"failed to spawn branch worker: {exc}")
            return False
        root_attempt_no = self._root_attempt_for_branch(root_st)
        worker_model = select_attempt_model(self.cfg, branch_st, max(1, int(branch_st.get("attempts") or 0) + 1))

        def mark_branch(s: dict[str, Any]) -> None:
            s = normalize_status(s)
            s["status"] = "running"
            s["worker_pid"] = proc.pid
            s["attempts"] = int(s.get("attempts") or 0) + 1
            att_no = s["attempts"]
            s["root_attempt_no"] = root_attempt_no
            now = now_iso()
            s["started_at"] = now
            s["dispatched_at"] = now
            s["phase"] = "starting"
            s["phase_since"] = now
            s["last_event_at"] = now
            s["heartbeat_at"] = now
            s["last_token_at"] = None
            s["last_tool"] = None
            s["wrapup"] = None
            s["wrapup_reason"] = None
            s["finished_at"] = None
            s["auto_retry_scheduled"] = False
            s["next_retry_at"] = None
            s["failure_type"] = None
            s["last_failure_type"] = None
            s["last_error"] = None
            s["last_summary"] = None
            s["last_next_steps"] = None
            s["last_usage"] = None
            s["last_result_file"] = None
            s["branch_id"] = branch_id
            s["branch_root_id"] = cid
            upsert_attempt_history(
                s,
                {
                    "attempt": att_no,
                    "started_at": now,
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
                    "thinking": select_attempt_thinking(self.cfg, s, att_no),
                    "model": worker_model,
                    "worker_model": worker_model,
                    "branch_id": branch_id,
                    "consultant": rec.get("consultant") or s.get("branch_consultant"),
                    "consultant_model": rec.get("model") or s.get("branch_model"),
                    "strategy": rec.get("strategy") or s.get("branch_strategy"),
                    "source": "consult_branch",
                },
            )

        try:
            update_status(self.cfg, cid, mark_branch, branch_id=branch_id)
        except Exception:
            pass

        def mark_root(s: dict[str, Any]) -> None:
            s = normalize_status(s)
            now = now_iso()
            s["status"] = "running"
            s["finished_at"] = None
            s["last_error"] = None
            s["auto_retry_scheduled"] = False
            s["next_retry_at"] = None
            s["retry_source"] = None
            s["retry_uses_extra_attempt"] = False
            s["attempts"] = max(int(s.get("attempts") or 0), root_attempt_no)
            branch_rec = None
            branches = []
            for b in s.get("branches") or []:
                if not isinstance(b, dict):
                    continue
                if str(b.get("branch_id") or "") == branch_id:
                    b = dict(b)
                    b.update(
                        {
                            "status": "running",
                            "phase": "starting",
                            "attempts": int(b.get("attempts") or 0) + 1,
                            "started_at": b.get("started_at") or now,
                            "worker_pid": proc.pid,
                            "last_error": None,
                            "finished_at": None,
                        }
                    )
                    branch_rec = b
                branches.append(b)
            s["branches"] = branches
            if branch_rec is None:
                branch_rec = dict(rec)
                branch_rec.update(
                    {
                        "branch_id": branch_id,
                        "status": "running",
                        "phase": "starting",
                        "attempts": int(branch_rec.get("attempts") or 0) + 1,
                        "started_at": now,
                        "worker_pid": proc.pid,
                    }
                )
                s["branches"] = [*branches, branch_rec]
            entry = {
                "attempt": root_attempt_no,
                "started_at": now,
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
                "thinking": select_attempt_thinking(self.cfg, root_st, root_attempt_no),
                "model": branch_rec.get("model"),
                "worker_model": worker_model,
                "branch_id": branch_id,
                "consultant": branch_rec.get("consultant"),
                "consultant_model": branch_rec.get("model"),
                "strategy": branch_rec.get("strategy"),
                "source": "consult_branch",
                "branch_dir": str(bdir),
            }
            upsert_attempt_history(s, entry)

        try:
            update_status(self.cfg, cid, mark_root)
        except FileNotFoundError:
            pass
        key = self._child_key(cid, branch_id)
        self.children[key] = {
            "cid": cid,
            "branch_id": branch_id,
            "proc": proc,
            "started": time.monotonic(),
            "started_epoch": now_ts(),
            "log_fh": log_fh,
            "log_path": str(log_path),
        }
        log_event(
            self.cfg,
            "worker_spawned",
            challenge_id=cid,
            branch_id=branch_id,
            pid=proc.pid,
            log=str(log_path),
            source="consult_branch",
        )
        return True

    def _mark_branch_spawn_failed(self, cid: str, branch_id: str, reason: str) -> None:
        now = now_iso()
        try:
            def bmut(s: dict[str, Any]) -> None:
                s = normalize_status(s)
                s["status"] = "stuck"
                s["last_error"] = reason
                s["failure_type"] = "sandbox_infra"
                s["last_failure_type"] = "sandbox_infra"
                s["finished_at"] = now
                s["phase"] = "finished"
                s["worker_pid"] = None
            update_status(self.cfg, cid, bmut, branch_id=branch_id)
        except Exception:
            pass

        def rmut(s: dict[str, Any]) -> None:
            s = normalize_status(s)
            for b in s.get("branches") or []:
                if isinstance(b, dict) and str(b.get("branch_id")) == branch_id:
                    b["status"] = "failed"
                    b["phase"] = "finished"
                    b["last_error"] = reason
                    b["failure_type"] = "sandbox_infra"
                    b["finished_at"] = now
            self._derive_root_from_branches_locked(s)

        try:
            update_status(self.cfg, cid, rmut)
        except Exception:
            pass
        self._after_branches_idle(cid)

    def _sync_branch_runtime_to_root(self, cid: str, branch_id: str) -> None:
        bst = read_status_path(challenge_dir(self.cfg, cid, branch_id) / "status.json")
        if bst is None:
            return
        try:
            def mut(s: dict[str, Any]) -> None:
                for b in s.get("branches") or []:
                    if not isinstance(b, dict) or str(b.get("branch_id")) != branch_id:
                        continue
                    b["phase"] = bst.get("phase")
                    b["phase_since"] = bst.get("phase_since")
                    b["heartbeat_at"] = bst.get("heartbeat_at")
                    b["last_activity_at"] = bst.get("last_activity_at")
                    b["elapsed_sec"] = (
                        bst.get("elapsed_sec")
                        if bst.get("elapsed_sec") is not None
                        else b.get("elapsed_sec")
                    )
                    if bst.get("tokens_total") is not None:
                        b["tokens_total"] = max(int(b.get("tokens_total") or 0), int(bst.get("tokens_total") or 0))
                    if bst.get("cumulative_tokens") is not None:
                        b["cumulative_tokens"] = max(
                            int(b.get("cumulative_tokens") or 0),
                            int(bst.get("cumulative_tokens") or 0),
                        )
                    if b.get("status") == "running":
                        b["status"] = "running"
                recompute_root_token_totals(s)
            update_status(self.cfg, cid, mut)
        except Exception:
            pass

    def _kill_branch_worker(self, cid: str, branch_id: str, reason: str) -> None:
        key = self._child_key(cid, branch_id)
        child = self.children.get(key)
        if not child:
            return
        bstatus_path = challenge_dir(self.cfg, cid, branch_id) / "status.json"
        bst = read_status_path(bstatus_path) or {}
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
        cleanup_sandbox(self.cfg, cid, force=True, branch_id=branch_id)
        self._cleanup_branch_agent_dirs(cid, branch_id, bst)
        try:
            kill_orphan_worker_rpc_children(self.cfg, cid, branch_id=branch_id)
        except Exception:
            pass
        clear_wrapup_request(self.cfg, cid, branch_id)
        log_event(
            self.cfg,
            "worker_killed",
            challenge_id=cid,
            branch_id=branch_id,
            reason=reason,
        )
        child["kill_reason"] = reason
        child["hard_timeout"] = reason.startswith("worker hard timeout")

    def _cleanup_branch_agent_dirs(
        self, cid: str, branch_id: str, bst: dict[str, Any] | None = None
    ) -> bool:
        removed = False
        st_obj = bst or read_status_path(challenge_dir(self.cfg, cid, branch_id) / "status.json") or {}
        for key in ("sandbox_agent_dir", "agent_dir"):
            path = st_obj.get(key)
            if path and cleanup_agent_dir_path(path):
                removed = True
        if st_obj.get("sandbox_agent_dir") or st_obj.get("agent_dir"):
            try:
                update_status(
                    self.cfg,
                    cid,
                    lambda s: (s.pop("sandbox_agent_dir", None), s.pop("agent_dir", None)),
                    branch_id=branch_id,
                )
            except Exception:
                pass
        return removed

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

    def _derive_root_from_branches_locked(self, st: dict[str, Any]) -> str:
        """Derive root challenge status from branch records + verified flags."""
        current = str(st.get("status") or "")
        if current in ("abandoned", "waiting_target"):
            return current
        branches = [b for b in (st.get("branches") or []) if isinstance(b, dict)]
        flags = normalize_flags(st)
        progress = compute_flag_progress(st)
        st["flags_progress"] = {
            "verified": progress["verified"],
            "total": progress["total"],
            "complete": progress["complete"],
            "partial": progress["partial"],
            "progress": progress["progress"],
        }
        review_items = [
            it for it in flags
            if it.get("flag") and it.get("verified") and it.get("needs_review") and not it.get("platform_verified")
        ]
        if progress["complete"] and not review_items:
            st["status"] = "solved"
            st["last_error"] = None
            st["finished_at"] = st.get("finished_at") or now_iso()
            return "solved"
        if any(str(b.get("status") or "") == "running" for b in branches):
            st["status"] = "running"
            st["finished_at"] = None
            return "running"
        if any(str(b.get("status") or "") in ("queued", "running") for b in branches):
            st["status"] = "queued"
            st["finished_at"] = None
            return "queued"
        # All branches terminal.
        if review_items and not progress["verified"]:
            st["status"] = "needs_review"
            if not st.get("last_error"):
                reasons = "; ".join(str(it.get("review_reason") or "needs review") for it in review_items)
                st["last_error"] = "flag candidate needs manual review (" + reasons[:260] + "); confirm with ops.py flag-result --ok/--fail"
            st["finished_at"] = st.get("finished_at") or now_iso()
            return "needs_review"
        if progress["complete"] and review_items:
            st["status"] = "needs_review"
            st["finished_at"] = st.get("finished_at") or now_iso()
            return "needs_review"
        if progress["partial"]:
            st["status"] = "partial"
            st["last_error"] = f"partial: {progress['progress']} subquestions verified"
            st["finished_at"] = st.get("finished_at") or now_iso()
            return "partial"
        if branches:
            if all(str(b.get("status") or "") == "blocked" for b in branches):
                st["status"] = "blocked"
                reasons = [
                    str(b.get("blocked_reason") or b.get("failure_type") or "blocked")
                    for b in branches
                    if b.get("blocked_reason") or b.get("failure_type")
                ]
                st["blocked_reason"] = st.get("blocked_reason") or (reasons[0] if reasons else "unspecified")
                st["finished_at"] = st.get("finished_at") or now_iso()
                return "blocked"
            st["status"] = "stuck"
            st["finished_at"] = st.get("finished_at") or now_iso()
            return "stuck"
        return str(st.get("status") or current)

    def _cancel_branches_for_winner(self, cid: str, winner_branch_id: str) -> list[str]:
        """Gracefully cancel all other queued/running branches after a verified win."""
        root_st = read_status_path(challenge_dir(self.cfg, cid) / "status.json") or {}
        now = now_iso()
        cancelled: list[str] = []
        reason = f"cancelled_winner: branch {winner_branch_id} solved the challenge"
        graceful, _grace = self._worker_wrapup_settings()
        for b in root_st.get("branches") or []:
            if not isinstance(b, dict):
                continue
            bid = str(b.get("branch_id") or "")
            if not bid or bid == winner_branch_id:
                continue
            bstatus = str(b.get("status") or "")
            if bstatus not in ("queued", "running"):
                continue
            cancelled.append(bid)
            if bstatus == "queued":
                try:
                    def bmut(s: dict[str, Any]) -> None:
                        s = normalize_status(s)
                        s["status"] = "cancelled_winner"
                        s["phase"] = "finished"
                        s["finished_at"] = now
                        s["last_error"] = reason
                    update_status(self.cfg, cid, bmut, branch_id=bid)
                except Exception:
                    pass
                continue
            key = self._child_key(cid, bid)
            child = self.children.get(key)
            if child is not None:
                child["cancel_reason"] = reason
                if graceful:
                    self._request_graceful_wrapup(cid, child, reason, trigger="winner", branch_id=bid)
                else:
                    self._kill_branch_worker(cid, bid, reason)
            else:
                try:
                    def bmut2(s: dict[str, Any]) -> None:
                        s = normalize_status(s)
                        s["status"] = "cancelled_winner"
                        s["phase"] = "finished"
                        s["finished_at"] = now
                        s["last_error"] = reason
                    update_status(self.cfg, cid, bmut2, branch_id=bid)
                except Exception:
                    pass

        def rmut(s: dict[str, Any]) -> None:
            for b in s.get("branches") or []:
                if not isinstance(b, dict):
                    continue
                bid = str(b.get("branch_id") or "")
                if bid == winner_branch_id:
                    continue
                if str(b.get("status") or "") == "queued" and bid in cancelled:
                    b["status"] = "cancelled_winner"
                    b["phase"] = "finished"
                    b["finished_at"] = now
                    b["last_error"] = reason
                elif bid in cancelled:
                    b["cancel_requested"] = True
                    b["cancel_reason"] = reason
            self._derive_root_from_branches_locked(s)

        try:
            update_status(self.cfg, cid, rmut)
        except Exception:
            pass
        if cancelled:
            log_event(
                self.cfg,
                "branches_cancelled_for_winner",
                challenge_id=cid,
                winner_branch_id=winner_branch_id,
                cancelled_branches=cancelled,
                reason=reason,
            )
        return cancelled

    def _finalize_branch(
        self,
        cid: str,
        branch_id: str,
        *,
        exit_code: int | None,
        hard_timeout: bool = False,
        kill_reason: str | None = None,
        cancel_reason: str | None = None,
    ) -> None:
        bdir = challenge_dir(self.cfg, cid, branch_id)
        bst = read_status_path(bdir / "status.json") or {}
        art = artifact_slug(cid, branch_id)
        result_file = path_cfg(self.cfg, "results_dir") / f"{art}.json"
        result_data: dict[str, Any] = {}
        if result_file.exists():
            try:
                loaded = json.loads(result_file.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    result_data = loaded
            except Exception:
                result_data = {}
        root_pre = read_status_path(challenge_dir(self.cfg, cid) / "status.json") or {}
        rec_pre = self._branch_record(root_pre, branch_id) or {}
        root_attempt_no = int(bst.get("root_attempt_no") or rec_pre.get("root_attempt_no") or 0)
        if root_attempt_no <= 0:
            root_attempt_no = max(1, int(root_pre.get("attempts") or 1))
        branch_attempt_no = max(1, int(bst.get("attempts") or rec_pre.get("attempts") or 1))
        consultant = bst.get("branch_consultant") or rec_pre.get("consultant")
        consultant_model = bst.get("branch_model") or rec_pre.get("model")
        strategy = bst.get("branch_strategy") or rec_pre.get("strategy")
        branch_attempts_max = self._branch_attempts_per_branch()
        bst_status_raw = str(bst.get("status") or "")
        ops_terminal = bool(
            bst.get("stopped_by_ops")
            or str(bst.get("terminal_source") or "") == "ops"
            or rec_pre.get("stopped_by_ops")
            or str(rec_pre.get("terminal_source") or "") == "ops"
        )
        preserved_terminal: str | None = None
        for cand in (
            bst_status_raw,
            str(bst.get("terminal_status") or ""),
            str(rec_pre.get("terminal_status") or ""),
            str(rec_pre.get("status") or ""),
        ):
            if cand in ("cancelled", "abandoned", "cancelled_winner", "solved"):
                preserved_terminal = cand
                break
        if ops_terminal and preserved_terminal is None and bst_status_raw in ("cancelled", "abandoned"):
            preserved_terminal = bst_status_raw
        stop_reason_txt = str(
            bst.get("stop_reason")
            or rec_pre.get("stop_reason")
            or bst.get("last_error")
            or kill_reason
            or ""
        )

        # Determine branch attempt failure classification from the branch result.
        b_status_for_classify = dict(bst)
        failure_type = classify_failure(
            b_status_for_classify,
            result=result_data,
            kill_reason=kill_reason,
            exit_code=exit_code,
            rejected_flags=extract_rejected_flags(bst),
        )
        if str(bst.get("status") or "") == "needs_review":
            failure_type = "needs_review"

        outcome: dict[str, Any] = {}

        def mut_root(s: dict[str, Any]) -> None:
            nonlocal failure_type
            s = normalize_status(s)
            now = now_iso()
            previous_rejected = self._collect_rejected(cid, s)
            branch_flags_in = normalize_flags(bst)
            flags_out: list[dict[str, Any]] = []
            root_flags = normalize_flags(s)
            for item in branch_flags_in:
                flag = str(item.get("flag") or "").strip()
                if not flag:
                    continue
                sub_id = str(item.get("id") or "main")
                sub_name = item.get("name") or sub_id
                confidence = normalize_flag_confidence(
                    item.get("flag_confidence", item.get("confidence"))
                )
                evidence = normalize_evidence(item.get("evidence"))
                platform_status = self._platform_flag_status(cid, sub_id, flag)
                review_reasons: list[str] = []
                if platform_status == "ok":
                    valid, reason = True, "platform_confirmed"
                    item["platform_verified"] = True
                    item["platform_status"] = "ok"
                    item["review_status"] = "confirmed"
                elif platform_status == "fail":
                    valid, reason = False, "platform rejected"
                    item["platform_verified"] = False
                    item["platform_status"] = "fail"
                    item["review_status"] = "rejected"
                else:
                    already = self._already_logged_valid(cid, flag, sub_id=sub_id)
                    if already:
                        valid, reason = True, "already verified"
                    else:
                        valid, reason = self.verify_and_record(
                            cid,
                            s,
                            source=f"branch:{branch_id}",
                            sub_id=sub_id,
                            flag=flag,
                            name=sub_name,
                            confidence=confidence,
                            evidence=evidence,
                            extra={
                                "branch_id": branch_id,
                                "consultant": consultant,
                                "model": consultant_model,
                                "strategy": str(strategy or "")[:300],
                            },
                        )
                        if valid:
                            log_event(
                                self.cfg,
                                "flag_verified",
                                challenge_id=cid,
                                sub_id=sub_id,
                                flag=flag,
                                confidence=confidence,
                                evidence=evidence,
                                branch_id=branch_id,
                                consultant=consultant,
                                model=consultant_model,
                            )
                        else:
                            log_event(
                                self.cfg,
                                "flag_rejected",
                                challenge_id=cid,
                                sub_id=sub_id,
                                reason=reason,
                                branch_id=branch_id,
                                consultant=consultant,
                            )
                item["flag_confidence"] = confidence
                item["confidence"] = confidence
                if evidence:
                    item["evidence"] = evidence
                if valid:
                    item["verified"] = True
                    item["verified_at"] = item.get("verified_at") or now
                    item["reason"] = reason if reason in ("platform_confirmed", "ok", "already verified") else "ok"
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
                item["source"] = f"branch:{branch_id}"
                item["branch_id"] = branch_id
                item["consultant"] = consultant
                item["model"] = consultant_model
                item["strategy"] = strategy
                item["branch_dir"] = str(bdir)
                flags_out.append(item)
                # Merge into root flags (dedup by sub_id/flag).
                existing = next(
                    (
                        rf for rf in root_flags
                        if str(rf.get("id") or "main") == sub_id and str(rf.get("flag") or "") == flag
                    ),
                    None,
                )
                if existing is not None:
                    if item.get("verified") and not existing.get("verified"):
                        existing.update(
                            {
                                "verified": True,
                                "verified_at": item.get("verified_at"),
                                "reason": item.get("reason"),
                                "source": item.get("source"),
                                "branch_id": branch_id,
                                "consultant": consultant,
                                "model": consultant_model,
                                "strategy": strategy,
                                "flag_confidence": confidence,
                                "confidence": confidence,
                                "evidence": evidence,
                            }
                        )
                    if item.get("needs_review"):
                        existing["needs_review"] = True
                        existing["review_reason"] = item.get("review_reason")
                else:
                    root_flags.append(item)
            s["flags"] = [it for it in root_flags if str(it.get("flag") or "").strip()]
            sync_legacy_from_flags(s)
            progress = compute_flag_progress(s)
            s["flags_progress"] = {
                "verified": progress["verified"],
                "total": progress["total"],
                "complete": progress["complete"],
                "partial": progress["partial"],
                "progress": progress["progress"],
            }
            review_items_all = [
                it for it in s["flags"]
                if it.get("flag") and it.get("verified") and it.get("needs_review") and not it.get("platform_verified")
            ]

            # Root tokens/cumulative are recomputed idempotently from the branch
            # records (never delta-added, preventing double counts/race drift).
            b_tokens_now = max(
                int(bst.get("tokens_total") or 0),
                int(rec_pre.get("tokens_total") or 0),
            )
            b_cumulative_now = max(
                int(bst.get("cumulative_tokens") or 0),
                int(rec_pre.get("cumulative_tokens") or 0),
            )
            b_tokens_prev = int(rec_pre.get("tokens_total") or 0)
            b_elapsed_now = float(bst.get("elapsed_sec") or (result_data.get("duration_sec") or 0) or 0)
            b_elapsed_prev = float(rec_pre.get("elapsed_sec") or 0)
            elapsed_delta = max(0.0, b_elapsed_now - b_elapsed_prev)
            s["total_elapsed_sec"] = round(float(s.get("total_elapsed_sec") or 0) + elapsed_delta, 2)

            # Decide branch result status. Explicit ops terminal status has
            # priority over worker exit classification (cancelled/abandoned).
            cancel_txt = str(cancel_reason or "").lower()
            if preserved_terminal in ("cancelled", "abandoned", "cancelled_winner", "solved"):
                branch_status = preserved_terminal
                if preserved_terminal in ("cancelled", "abandoned", "cancelled_winner"):
                    failure_type = preserved_terminal
            elif cancel_txt:
                branch_status = "cancelled_winner" if "winner" in cancel_txt else "cancelled"
            else:
                branch_verified = any(
                    it.get("verified") and not it.get("needs_review") for it in flags_out
                )
                branch_review = any(it.get("needs_review") for it in flags_out)
                if branch_verified and progress["complete"]:
                    branch_status = "solved"
                elif branch_verified:
                    branch_status = "partial"
                elif branch_review:
                    branch_status = "needs_review"
                elif str(bst.get("status") or "") == "blocked" or failure_type == "blocked" or bst.get("blocked_reason"):
                    branch_status = "blocked"
                else:
                    branch_status = "failed"
            if branch_status in ("failed", "needs_review") and failure_type in ("solved", "unknown", None):
                rej_now = extract_rejected_flags({"flags": flags_out})
                failure_type = (
                    "flag_format_rejected"
                    if rej_now
                    else (bst.get("last_failure_type") or "worker_reported_stuck")
                )
            outcome["failure_type_resolved"] = failure_type
            # Retry inside the same branch (same session) if configured and budget allows.
            retry_branch = False
            if not cancel_reason and branch_status in ("failed", "stuck") and branch_attempt_no < branch_attempts_max:
                used_now = self._fanout_used_attempts(s)
                if used_now < self._max_fanout_total_attempts():
                    retry_branch = True
                    s["fanout_attempts_total"] = max(int(s.get("fanout_attempts_total") or 0), used_now) + 1
            if retry_branch:
                branch_status = "queued"

            s["last_failure_type"] = (
                None if branch_status == "solved" else (failure_type or s.get("last_failure_type"))
            )
            if branch_status not in ("solved", "queued", "cancelled_winner", "cancelled"):
                s["last_error"] = bst.get("last_error") or kill_reason or (
                    f"branch {branch_id} failed: {failure_type}"
                )
            elif branch_status in ("solved", "cancelled_winner", "cancelled"):
                s["last_error"] = None if progress["complete"] else s.get("last_error")

            # Update branch record in root status.
            branches = []
            for b in s.get("branches") or []:
                if not isinstance(b, dict):
                    continue
                if str(b.get("branch_id") or "") == branch_id:
                    b = dict(b)
                    b.update(
                        {
                            "status": branch_status,
                            "phase": "finished" if branch_status != "queued" else "queued",
                            "attempts": branch_attempt_no,
                            "tokens_total": b_tokens_now,
                            "cumulative_tokens": b_cumulative_now,
                            "elapsed_sec": round(b_elapsed_now, 2),
                            "finished_at": None if branch_status == "queued" else now,
                            "worker_pid": None,
                            "flags": flags_out,
                            "flag_candidates": [
                                {
                                    "id": it.get("id"),
                                    "flag": it.get("flag"),
                                    "verified": bool(it.get("verified")),
                                    "needs_review": bool(it.get("needs_review")),
                                    "confidence": it.get("flag_confidence"),
                                }
                                for it in flags_out
                            ],
                            "last_error": cancel_reason or stop_reason_txt or bst.get("last_error") or kill_reason,
                            "failure_type": failure_type,
                            "blocked_reason": bst.get("blocked_reason") if branch_status == "blocked" else None,
                            "summary": bst.get("last_summary"),
                            "next_steps": bst.get("last_next_steps"),
                            "result_file": str(result_file) if result_file.exists() else bst.get("last_result_file"),
                            "root_attempt_no": root_attempt_no,
                            "cancel_requested": bool(cancel_reason),
                        }
                    )
                    if ops_terminal or preserved_terminal in ("cancelled", "abandoned") or b.get("stopped_by_ops"):
                        b["stopped_by_ops"] = True
                        b["terminal_source"] = "ops"
                        b["terminal_status"] = branch_status
                        b["stop_reason"] = stop_reason_txt or b.get("stop_reason") or cancel_reason
                    if branch_status == "queued":
                        b["started_at"] = b.get("started_at") or now
                    branches.append(b)
                else:
                    branches.append(b)
            s["branches"] = branches
            recompute_root_token_totals(s)

            # Root attempt_history entry (branch metadata preserved).
            if root_attempt_no > 0:
                flag_candidate = next((it.get("flag") for it in flags_out if it.get("verified")), None) or next(
                    (it.get("flag") for it in flags_out if it.get("flag")), None
                )
                upsert_attempt_history(
                    s,
                    {
                        "attempt": root_attempt_no,
                        "started_at": bst.get("started_at") or rec_pre.get("started_at"),
                        "finished_at": now,
                        "status": branch_status,
                        "failure_type": failure_type,
                        "last_error": cancel_reason or bst.get("last_error") or kill_reason,
                        "blocked_reason": bst.get("blocked_reason") if branch_status == "blocked" else None,
                        "summary": bst.get("last_summary"),
                        "next_steps": bst.get("last_next_steps"),
                        "flag_candidate": flag_candidate,
                        "rejected_flags": extract_rejected_flags(bst),
                        "tokens": max(0, b_tokens_now - b_tokens_prev),
                        "tokens_total": int(s.get("tokens_total") or 0),
                        "cumulative_tokens": b_cumulative_now,
                        "duration_sec": b_elapsed_now,
                        "result_file": str(result_file) if result_file.exists() else bst.get("last_result_file"),
                        "exit_reason": kill_reason or bst.get("last_error") or failure_type,
                        "thinking": select_attempt_thinking(self.cfg, bst, branch_attempt_no),
                        "model": consultant_model,
                        "worker_model": select_attempt_model(self.cfg, bst, branch_attempt_no),
                        "branch_id": branch_id,
                        "consultant": consultant,
                        "consultant_model": consultant_model,
                        "strategy": strategy,
                        "branch_dir": str(bdir),
                        "source": "consult_branch",
                    },
                )

            if branch_status in ("queued", "running"):
                s["status"] = "queued" if branch_status == "queued" else "running"
                s["finished_at"] = None
            elif branch_status == "cancelled_winner" or branch_status == "cancelled":
                self._derive_root_from_branches_locked(s)
            else:
                self._derive_root_from_branches_locked(s)
                if progress["complete"] and not review_items_all and branch_status == "solved":
                    s["status"] = "solved"
                    s["last_error"] = None
                    s["finished_at"] = now
            if s.get("status") in ("stuck", "partial", "needs_review", "solved", "blocked"):
                s["finished_at"] = s.get("finished_at") or now
                s["auto_retry_scheduled"] = False
                s["next_retry_at"] = None
            s["next_strategy"] = self._next_strategy_text(s)
            outcome["status"] = s.get("status")
            outcome["branch_status"] = branch_status
            outcome["retry_branch"] = retry_branch
            outcome["progress"] = progress["progress"]
            outcome["root_attempt_no"] = root_attempt_no
            outcome["branch_flags"] = flags_out

        try:
            updated_root = update_status(self.cfg, cid, mut_root)
        except FileNotFoundError:
            cleanup_sandbox(self.cfg, cid, force=True, branch_id=branch_id)
            clear_wrapup_request(self.cfg, cid, branch_id)
            return
        branch_status = outcome.get("branch_status") or "failed"
        # Update branch-local status file with final branch result summary.
        try:
            def bmut(s: dict[str, Any]) -> None:
                s = normalize_status(s)
                now = now_iso()
                s["status"] = branch_status
                s["branch_status"] = branch_status
                if branch_status == "blocked" and bst.get("blocked_reason"):
                    s["blocked_reason"] = bst.get("blocked_reason")
                s["phase"] = "finished"
                s["phase_since"] = now
                s["heartbeat_at"] = now
                s["finished_at"] = now if branch_status != "queued" else None
                s["worker_pid"] = None
                s["flags"] = outcome.get("branch_flags") or s.get("flags") or []
                s["flags_progress"] = compute_flag_progress(s)
                resolved_ft = outcome.get("failure_type_resolved", failure_type)
                s["last_failure_type"] = (
                    None
                    if branch_status in ("solved", "queued", "cancelled_winner", "cancelled", "abandoned")
                    else resolved_ft
                )
                s["failure_type"] = s["last_failure_type"]
                s["branch_id"] = branch_id
                s["branch_root_id"] = cid
                s["root_attempt_no"] = root_attempt_no
                if ops_terminal or preserved_terminal in ("cancelled", "abandoned") or s.get("stopped_by_ops"):
                    s["stopped_by_ops"] = True
                    s["terminal_source"] = "ops"
                    s["terminal_status"] = branch_status
                    s["stop_reason"] = stop_reason_txt or s.get("stop_reason") or cancel_reason
                    s["finished_at"] = now
                if branch_status == "queued":
                    s["last_error"] = None
                elif cancel_reason:
                    s["last_error"] = cancel_reason
                elif preserved_terminal in ("cancelled", "abandoned") or ops_terminal:
                    s["last_error"] = stop_reason_txt or s.get("last_error") or kill_reason
                else:
                    s["last_error"] = bst.get("last_error") or kill_reason or s.get("last_error")
            update_status(self.cfg, cid, bmut, branch_id=branch_id)
        except Exception:
            pass
        cleanup_sandbox(self.cfg, cid, force=True, branch_id=branch_id)
        clear_wrapup_request(self.cfg, cid, branch_id)
        try:
            kill_orphan_worker_rpc_children(self.cfg, cid, branch_id=branch_id)
        except Exception:
            pass
        self._cleanup_branch_agent_dirs(cid, branch_id, bst)

        resolved_failure_type = outcome.get("failure_type_resolved", failure_type)
        knowledge_outcome = (
            "cancelled_winner"
            if branch_status == "cancelled_winner"
            else (
                "solved"
                if branch_status == "solved"
                else (
                    "partial"
                    if branch_status == "partial"
                    else ("needs_review" if branch_status == "needs_review" else "failed")
                )
            )
        )
        bst_final = read_status_path(bdir / "status.json") or bst
        self._record_attempt_knowledge(
            cid,
            bst_final,
            result_data,
            branch_id=branch_id,
            outcome_status=knowledge_outcome,
            failure_type=resolved_failure_type,
            attempt_no=branch_attempt_no,
            source=f"branch:{branch_id}",
            consultant=consultant,
            consultant_model=consultant_model,
            strategy=strategy,
            cdir=bdir,
        )
        log_event(
            self.cfg,
            "branch_finalized",
            challenge_id=cid,
            branch_id=branch_id,
            branch_status=branch_status,
            root_status=updated_root.get("status"),
            failure_type=resolved_failure_type,
            consultant=consultant,
            model=consultant_model,
            root_attempt_no=root_attempt_no,
            retry_branch=bool(outcome.get("retry_branch")),
            cancelled=bool(cancel_reason),
        )
        if updated_root.get("status") == "solved" and branch_status == "solved":
            self._cancel_branches_for_winner(cid, branch_id)
            return
        if outcome.get("retry_branch"):
            return
        if not self._children_for_cid(cid) and not self._has_active_branches(read_status_path(challenge_dir(self.cfg, cid) / "status.json") or {}):
            self._after_branches_idle(cid)

    def _after_branches_idle(self, cid: str) -> None:
        st = read_status_path(challenge_dir(self.cfg, cid) / "status.json")
        if st is None:
            return
        if self._consult_task_pending(cid):
            return
        if self._children_for_cid(cid) or self._has_active_branches(st):
            return
        if str(st.get("status") or "") in ("abandoned", "waiting_target", "solved", "blocked"):
            return
        now = now_iso()
        progress = compute_flag_progress(st)
        flags = normalize_flags(st)
        review_items = [
            it for it in flags
            if it.get("flag") and it.get("verified") and it.get("needs_review") and not it.get("platform_verified")
        ]
        if progress["complete"] and not review_items:
            try:
                update_status(
                    self.cfg,
                    cid,
                    lambda s: (
                        s.__setitem__("status", "solved"),
                        s.__setitem__("last_error", None),
                        s.__setitem__("finished_at", now),
                        s.__setitem__("auto_retry_scheduled", False),
                        s.__setitem__("next_retry_at", None),
                    ),
                )
            except FileNotFoundError:
                pass
            return
        if review_items or progress["partial"]:
            def mut_review(s: dict[str, Any]) -> None:
                s = normalize_status(s)
                s["flags_progress"] = {
                    "verified": progress["verified"],
                    "total": progress["total"],
                    "complete": progress["complete"],
                    "partial": progress["partial"],
                    "progress": progress["progress"],
                }
                if review_items and not progress["verified"]:
                    s["status"] = "needs_review"
                    reasons = "; ".join(str(it.get("review_reason") or "needs review") for it in review_items)
                    s["last_error"] = (
                        "flag candidate needs manual review (" + reasons[:260] + "); "
                        "confirm with ops.py flag-result --ok/--fail"
                    )
                elif progress["partial"]:
                    s["status"] = "partial"
                    s["last_error"] = f"partial: {progress['progress']} subquestions verified"
                s["finished_at"] = now
                s["auto_retry_scheduled"] = False
                s["next_retry_at"] = None
            try:
                update_status(self.cfg, cid, mut_review)
            except FileNotFoundError:
                pass
            return

        # All branches failed with no verified flags -> derive stuck, then try
        # next consult round / normal retry / exhausted.
        last_branches = [
            b for b in (st.get("branches") or []) if isinstance(b, dict) and b.get("finished_at")
        ]
        last_branch = last_branches[-1] if last_branches else {}
        last_err = last_branch.get("last_error") or st.get("last_error") or "all parallel branches failed"
        last_ft = last_branch.get("failure_type") or st.get("last_failure_type") or "worker_reported_stuck"

        def mut_stuck(s: dict[str, Any]) -> None:
            s = normalize_status(s)
            s["status"] = "stuck"
            s["last_error"] = last_err
            s["last_failure_type"] = last_ft
            s["failure_type"] = last_ft
            s["finished_at"] = now
            s["auto_retry_scheduled"] = False
            s["next_retry_at"] = None
            s["retry_source"] = None
            s["retry_uses_extra_attempt"] = False
            s["last_retry_blocked_reason"] = None
            s["auto_retry_exhausted"] = False
            s["next_strategy"] = self._next_strategy_text(s)

        try:
            updated = update_status(self.cfg, cid, mut_stuck)
        except FileNotFoundError:
            return
        # Next consult round (if rounds/attempts/fanout budget allow).
        if updated.get("status") in ("stuck", "partial"):
            try:
                if self._maybe_auto_consult(cid, updated, background=True):
                    return
            except Exception as exc:
                log_event(self.cfg, "consult_error", challenge_id=cid, reason=f"auto consult error: {exc}")
            fresh = read_status_path(challenge_dir(self.cfg, cid) / "status.json") or updated
            if self._has_active_branches(fresh) or str(fresh.get("status")) in ("queued", "running"):
                return
            if self.auto_retry_enabled():
                can, retry_reason = self._can_retry_status(cid, fresh)
                if can:
                    normal_failed = self._normal_attempt_failures(fresh)
                    delay = self._retry_backoff_seconds(fresh, max(1, normal_failed + 1))
                    def mut_retry(s: dict[str, Any]) -> None:
                        s = normalize_status(s)
                        s["auto_retry_scheduled"] = True
                        s["next_retry_at"] = _iso_from_ts(now_ts() + delay)
                        s["retry_source"] = "consult" if retry_reason == "consult_retry" else "auto_retry"
                        s["retry_uses_extra_attempt"] = self._retry_needs_extra_attempt(s, retry_reason)
                        s["auto_retry_exhausted"] = False
                        s["last_retry_reason"] = retry_reason
                        s["last_retry_blocked_reason"] = None
                    try:
                        update_status(self.cfg, cid, mut_retry)
                    except FileNotFoundError:
                        pass
                else:
                    def mut_exhaust(s: dict[str, Any]) -> None:
                        s = normalize_status(s)
                        s["auto_retry_scheduled"] = False
                        s["next_retry_at"] = None
                        s["retry_source"] = None
                        s["retry_uses_extra_attempt"] = False
                        s["auto_retry_exhausted"] = True
                        s["last_retry_blocked_reason"] = retry_reason
                    try:
                        update_status(self.cfg, cid, mut_exhaust)
                    except FileNotFoundError:
                        pass
        log_event(
            self.cfg,
            "branches_idle",
            challenge_id=cid,
            status=(read_status_path(challenge_dir(self.cfg, cid) / "status.json") or {}).get("status"),
        )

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
        branch_id: str | None = None,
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
            info = inspect_activity(challenge_dir(self.cfg, cid, branch_id), since=started_attempt_epoch)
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
        self,
        cid: str,
        child: dict[str, Any],
        reason: str,
        *,
        trigger: str,
        branch_id: str | None = None,
    ) -> bool:
        """Ask the RPC worker to wrap up gracefully instead of force-killing it."""
        graceful, grace = self._worker_wrapup_settings()
        if not graceful or child.get("wrapup_requested"):
            return False
        limits = resolve_wrapup_limits(self.cfg)
        max_wait = float(limits.get("max_wait_sec") or 0.0)
        now_mono = time.monotonic()
        now_wall = now_ts()
        st = read_status_path(challenge_dir(self.cfg, cid, branch_id) / "status.json") or {}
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
                branch_id=branch_id,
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
                branch_id=branch_id,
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
                branch_id=branch_id,
            )
        except Exception:
            pass
        log_event(
            self.cfg,
            "worker_wrapup_requested",
            challenge_id=cid,
            branch_id=branch_id,
            trigger=trigger,
            reason=reason,
            grace_sec=grace,
            deadline_in_sec=round(deadline_epoch - now_wall, 2),
            deadline=child["wrapup_deadline_iso"],
            deadline_epoch=deadline_epoch,
            max_wait_sec=max_wait,
        )
        return True

    def _check_stall(
        self, cid: str, st: dict[str, Any], child: dict[str, Any], now: float, branch_id: str | None = None
    ) -> str | None:
        worker_cfg = self.cfg.get("worker") or {}
        stall_sec = float(worker_cfg.get("stall_sec") or 0)
        if stall_sec <= 0:
            return None
        try:
            inflight_max = float(worker_cfg.get("inflight_tool_max_sec", 600) or 600)
        except (TypeError, ValueError):
            inflight_max = 600.0
        cdir = challenge_dir(self.cfg, cid, branch_id)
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
        kill_on_stall = bool((self._sched_cfg().get("kill_on_stall", True)))
        for key, child in list(self.children.items()):
            cid = str(child.get("cid") or key)
            branch_id = child.get("branch_id")
            proc = child["proc"]
            rc = proc.poll()
            if rc is None:
                now_mono = time.monotonic()
                st_path = challenge_dir(self.cfg, cid, branch_id) / "status.json"
                st = read_status_path(st_path)
                if branch_id:
                    last_sync = float(child.get("_last_root_sync") or 0.0)
                    if now_mono - last_sync >= 0.5:
                        self._sync_branch_runtime_to_root(cid, branch_id)
                        child["_last_root_sync"] = now_mono
                cancel_reason = child.get("cancel_reason")
                if cancel_reason and not child.get("cancel_requested_logged"):
                    child["cancel_requested_logged"] = True
                    if graceful_wrapup:
                        if not child.get("wrapup_requested"):
                            self._request_graceful_wrapup(
                                cid,
                                child,
                                str(cancel_reason),
                                trigger="winner",
                                branch_id=branch_id,
                            )
                    elif branch_id:
                        self._kill_branch_worker(cid, branch_id, str(cancel_reason))
                        rc = proc.poll()
                    else:
                        self._kill_worker(cid, str(cancel_reason))
                        rc = proc.poll()
                if st and child.get("wrapup_requested"):
                    self._sync_wrapup_deadline(
                        cid, child, st, now_mono, wrapup_grace, branch_id=branch_id
                    )
                elapsed = now_mono - float(child.get("started") or now_mono)
                started_epoch = child.get("started_epoch")
                if started_epoch:
                    elapsed = max(elapsed, now_ts() - float(started_epoch))
                attempt_no = max(1, int((st or {}).get("attempts") or 1))
                limits = resolve_attempt_limits(self.cfg, st or {}, attempt_no)
                timeout = float(limits["timeout_sec"])
                hard_limit = timeout + grace if timeout > 0 else 0.0

                def _kill_this(reason: str) -> None:
                    if branch_id:
                        self._kill_branch_worker(cid, branch_id, reason)
                    else:
                        self._kill_worker(cid, reason)

                if rc is None and hard_limit > 0 and elapsed > hard_limit:
                    hard_reason = f"worker hard timeout after {int(elapsed)}s"
                    if graceful_wrapup:
                        if not child.get("wrapup_requested"):
                            self._request_graceful_wrapup(
                                cid, child, hard_reason, trigger="hard_timeout", branch_id=branch_id
                            )
                        if (
                            child.get("wrapup_requested")
                            and now_mono >= float(child.get("wrapup_deadline") or 0)
                        ):
                            log_event(
                                self.cfg,
                                "worker_wrapup_timeout",
                                challenge_id=cid,
                                branch_id=branch_id,
                                reason=hard_reason,
                                phase=(st or {}).get("phase"),
                            )
                            _kill_this(child.get("wrapup_kill_reason") or hard_reason)
                            rc = proc.poll()
                    else:
                        _kill_this(hard_reason)
                        rc = proc.poll()
                elif rc is None:
                    if st and st.get("status") not in ("abandoned", "waiting_target"):
                        stall_reason = self._check_stall(
                            cid, st, child, now_ts(), branch_id=branch_id
                        )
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
                                            branch_id=branch_id,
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
                                            branch_id=branch_id,
                                            reason=f"worker stalled: {stall_reason}",
                                            phase=(st or {}).get("phase"),
                                        )
                                        _kill_this(
                                            child.get("wrapup_kill_reason")
                                            or f"worker stalled: {stall_reason}"
                                        )
                                        rc = proc.poll()
                                else:
                                    _kill_this(f"worker stalled: {stall_reason}")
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
                            branch_id=branch_id,
                            reason=kill_reason,
                            phase=(st or {}).get("phase"),
                        )
                        _kill_this(kill_reason)
                        rc = proc.poll()
                if rc is None:
                    continue
            hard_timeout = bool(child.get("hard_timeout"))
            kill_reason = child.get("kill_reason")
            cancel_reason = child.get("cancel_reason")
            self._close_child_fh(child)
            self.children.pop(key, None)
            if branch_id:
                self._finalize_branch(
                    cid,
                    str(branch_id),
                    exit_code=rc,
                    hard_timeout=hard_timeout,
                    kill_reason=kill_reason,
                    cancel_reason=cancel_reason,
                )
            else:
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
        self._stopping = True
        interrupted_consults = self._shutdown_consult_tasks(reason)
        pids = {}
        for cid, child in self.children.items():
            proc = child.get("proc")
            pids[cid] = getattr(proc, "pid", None)
            self._close_child_fh(child)
        log_event(
            self.cfg,
            "coordinator_shutdown",
            reason=reason,
            left_running=pids,
            interrupted_consult_tasks=interrupted_consults,
        )
        if pids:
            print(
                f"coordinator stopping ({reason}): leaving {len(pids)} running worker(s) alive "
                f"for later adoption: {pids}",
                file=sys.stderr,
            )

    # ---------- event loop ----------
    def run_once(self) -> int:
        if parse_iso((self.cfg.get("competition") or {}).get("start_time")) is None:
            self._ensure_run_wall_clock()
        self.recover_stale_running()
        while True:
            self._poll_consult_tasks()
            self.reap_containers()
            self.monitor_children()
            self._poll_consult_tasks()
            spawned = self.schedule()
            if self.children or self._consult_tasks:
                time.sleep(0.1 if self.children else 0.05)
                continue
            if spawned == 0:
                self._poll_consult_tasks()
                if self.children or self._consult_tasks:
                    time.sleep(0.05)
                    continue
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
        self._poll_consult_tasks()
        return 0

    def run_forever(self) -> int:
        if parse_iso((self.cfg.get("competition") or {}).get("start_time")) is None:
            self._ensure_run_wall_clock()
        self.recover_stale_running()
        poll = float((self.cfg.get("scheduling") or {}).get("poll_interval_sec", 2.0))
        old_term = None
        try:
            old_term = signal.signal(signal.SIGTERM, lambda *_: setattr(self, "_stop_requested", True))
        except Exception:
            old_term = None
        try:
            while not self._stop_requested:
                self._poll_consult_tasks()
                self.reap_containers()
                self.monitor_children()
                self._poll_consult_tasks()
                self.schedule()
                time.sleep(min(poll, 0.5) if self._consult_tasks else poll)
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
            branches = st.get("branches") if isinstance(st.get("branches"), list) else []
            st["branches"] = branches
            st["branch_count"] = len(branches)
            st["branches_active"] = sum(
                1 for b in branches
                if isinstance(b, dict) and str(b.get("status") or "") in ("queued", "running")
            )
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
            for b in st.get("branches") or []:
                if not isinstance(b, dict):
                    continue
                print(
                    f"  branch {b.get('branch_id'):22s} {str(b.get('status') or ''):16s} "
                    f"consultant={b.get('consultant') or '-'} model={b.get('model') or '-'} "
                    f"attempts={b.get('attempts', 0)} tokens={b.get('tokens_total', 0)} "
                    f"strategy={(b.get('strategy') or '')[:50]!r} "
                    f"error={(b.get('last_error') or '')[:50]}"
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
        s["blocked_reason"] = None
        s["blocked_at"] = None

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

    p_reset = sub.add_parser(
        "reset-run-clock",
        help="explicitly start a new global wall-clock run (state/coordinator/started_at)",
    )
    p_reset.add_argument("--reason", default="operator reset")
    p_reset.add_argument("--config", default=None)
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
    if args.cmd == "reset-run-clock":
        coord = Coordinator(cfg)
        info = coord.reset_run_wall_clock(args.reason)
        print(json.dumps({"ok": True, "action": "reset-run-clock", **info}, ensure_ascii=False))
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
