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
    append_jsonl,
    atomic_write_json,
    challenge_dir,
    cleanup_orphan_sandboxes,
    cleanup_sandbox,
    compute_flag_progress,
    ensure_runtime_dirs,
    get_interaction,
    get_subquestions,
    inspect_activity,
    iter_challenge_status_paths,
    load_config,
    log_event,
    match_subquestion_id,
    normalize_flags,
    normalize_status,
    now_iso,
    now_ts,
    parse_iso,
    path_cfg,
    read_jsonl,
    read_status_path,
    slug_of,
    sync_legacy_from_flags,
    target_present,
    update_status,
    verify_flag_format,
    default_sub_id,
)

HARNESS_DIR = Path(__file__).resolve().parent
WORKER_SCRIPT = HARNESS_DIR / "worker.py"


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
        self.config_path = config_path or cfg.get("_config_path")
        ensure_runtime_dirs(cfg)
        self.state_dir = path_cfg(cfg, "state_dir")
        self.db_path = self.state_dir / "harness.db"
        self.children: dict[str, dict[str, Any]] = {}
        self._stop_requested = False
        self._init_db()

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
        attempts = int(st.get("attempts") or 0)
        if fn == "points_first":
            score = points * 10.0 + wave_weight * 0.01 + diff_bonus - attempts * retry_penalty
        else:
            score = wave_weight + diff_bonus + points * points_weight - attempts * retry_penalty
        if st.get("priority") is not None:
            try:
                score += float(st["priority"])
            except (TypeError, ValueError):
                pass
        return score

    def effective_max_attempts(self, st: dict[str, Any]) -> int:
        if st.get("max_attempts"):
            return int(st["max_attempts"])
        return int((self.cfg.get("scheduling") or {}).get("max_attempts", 2))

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
        """Adopt live orphan workers; mark dead/mismatched running challenges stuck."""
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
                    f"stale running worker recovered (pid {pid} command line does not match worker/pi)"
                )
                self._mark_stuck(cid, reason)
                self.release_container(cid)
                log_event(self.cfg, "worker_recovered_stale", challenge_id=cid, pid=pid, reason=reason)
                continue
            reason = "stale running worker recovered (process gone)"
            self._mark_stuck(cid, reason)
            self.release_container(cid)
            log_event(self.cfg, "worker_recovered_stale", challenge_id=cid, reason=reason)
        # Clean sandbox containers left behind by crashes/restarts while keeping
        # containers belonging to adopted (still live) workers.
        removed = cleanup_orphan_sandboxes(self.cfg, list(self.children.keys()))
        if removed:
            log_event(self.cfg, "sandbox_orphans_cleaned", containers=removed)

    def _mark_stuck(self, cid: str, reason: str) -> None:
        cleanup_sandbox(self.cfg, cid)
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
        outcome: dict[str, Any] = {}

        def mut(st: dict[str, Any]) -> None:
            st = normalize_status(st)
            prev_status = st.get("status")
            flags = normalize_flags(st)

            for item in flags:
                flag = str(item.get("flag") or "").strip()
                if not flag:
                    item["verified"] = False
                    item["verified_at"] = None
                    continue
                sub_id = str(item.get("id") or "main")
                sub_name = item.get("name") or sub_id
                platform_status = self._platform_flag_status(cid, sub_id, flag)
                if platform_status == "ok":
                    valid, reason = True, "platform_confirmed"
                    item["platform_verified"] = True
                    item["platform_status"] = "ok"
                elif platform_status == "fail":
                    valid, reason = False, "platform rejected"
                    item["platform_verified"] = False
                    item["platform_status"] = "fail"
                else:
                    already = self._already_logged_valid(cid, flag, sub_id=sub_id)
                    if already:
                        valid, reason = True, "already verified"
                    else:
                        valid, reason = self.verify_and_record(
                            cid, st, source="worker", sub_id=sub_id, flag=flag, name=sub_name
                        )
                    if valid:
                        if not already:
                            log_event(
                                self.cfg,
                                "flag_verified",
                                challenge_id=cid,
                                sub_id=sub_id,
                                flag=flag,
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
                else:
                    item["verified"] = False
                    item["verified_at"] = None
                    item["reason"] = f"flag rejected: {reason}"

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
                st["finished_at"] = st.get("finished_at") or now_iso()
                outcome["status"] = "abandoned"
                return

            if prev_status == "waiting_target" or str(st.get("status")) == "waiting_target":
                st["status"] = "waiting_target"
                st["last_error"] = st.get("last_error") or "waiting for target address"
                st["worker_pid"] = None
                st["container"] = None
                st["finished_at"] = now_iso()
                outcome["status"] = "waiting_target"
                return

            candidates = st["flags"]
            invalid_items = [it for it in candidates if not it.get("verified")]
            if progress["complete"]:
                st["status"] = "solved"
                st["last_error"] = None
            elif progress["partial"]:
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
            outcome["status"] = st.get("status")
            outcome["progress"] = progress["progress"]
            outcome["last_error"] = st.get("last_error")

        cleanup_sandbox(self.cfg, cid)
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
        )

    # ---------- scheduling ----------
    def schedule(self) -> int:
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
            elif (
                status == "stuck"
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
            st["status"] = "running"
            st["worker_pid"] = proc.pid
            st["attempts"] = int(st.get("attempts") or 0) + 1
            st["started_at"] = now_iso()
            st["dispatched_at"] = now_iso()
            st["finished_at"] = None
            st["container"] = None

        try:
            update_status(self.cfg, cid, mut)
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
        proc = child["proc"]
        if proc.poll() is None:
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
        log_event(self.cfg, "worker_killed", challenge_id=cid, reason=reason)
        self._mark_stuck(cid, reason)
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

    def _check_stall(self, cid: str, st: dict[str, Any], child: dict[str, Any], now: float) -> str | None:
        stall_sec = float((self.cfg.get("worker") or {}).get("stall_sec") or 0)
        if stall_sec <= 0:
            return None
        cdir = challenge_dir(self.cfg, cid)
        info = inspect_activity(cdir)
        # An in-flight tool started event counts as activity: don't kill long bash calls.
        if info.get("in_flight"):
            return None
        started_epoch = parse_iso(st.get("started_at")) or child.get("started_epoch") or now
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
        reasons: list[str] = []
        if activity_age > stall_sec:
            reasons.append(f"no activity for {int(activity_age)}s (> {stall_sec:g}s)")
        if notes_age > stall_sec:
            reasons.append(f"notes.md not updated for {int(notes_age)}s (> {stall_sec:g}s)")
        if reasons:
            return "; ".join(reasons)
        return None

    def monitor_children(self) -> None:
        worker_timeout = int((self.cfg.get("worker") or {}).get("timeout_sec", 1800))
        grace = int((self.cfg.get("worker") or {}).get("coordinator_grace_sec", 45))
        hard_limit = worker_timeout + grace
        kill_on_stall = bool((self.cfg.get("scheduling") or {}).get("kill_on_stall", True))
        for cid, child in list(self.children.items()):
            proc = child["proc"]
            rc = proc.poll()
            if rc is None:
                now_mono = time.monotonic()
                elapsed = now_mono - float(child.get("started") or now_mono)
                started_epoch = child.get("started_epoch")
                if started_epoch:
                    elapsed = max(elapsed, now_ts() - float(started_epoch))
                if elapsed > hard_limit:
                    self._kill_worker(cid, f"worker hard timeout after {int(elapsed)}s")
                    rc = proc.poll()
                else:
                    st = read_status_path(challenge_dir(self.cfg, cid) / "status.json")
                    if st and st.get("status") not in ("abandoned", "waiting_target"):
                        stall_reason = self._check_stall(cid, st, child, now_ts())
                        if stall_reason:
                            if not child.get("stall_logged"):
                                self._notify_stall(cid, stall_reason)
                                child["stall_logged"] = True
                            if kill_on_stall:
                                self._kill_worker(cid, f"worker stalled: {stall_reason}")
                                rc = proc.poll()
                            else:
                                child["stall_detected"] = stall_reason
                        elif child.get("stall_logged") and not kill_on_stall:
                            child["stall_logged"] = False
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
        ledger = read_jsonl(path_cfg(self.cfg, "flags_ledger"))
        verified = [r for r in ledger if r.get("valid")]
        return {
            "ts": now_iso(),
            "active_wave": active_wave(self.cfg),
            "counts": counts,
            "verified_flags": len(verified),
            "containers": self.list_containers(),
            "container_limit": self._max_containers(),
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
            f"{'ID':28s} {'STATUS':10s} {'W':2s} {'ATT':3s} {'PROGRESS':8s} "
            f"{'ELAPSED':8s} {'FLAG':30s} ERROR"
        )
        for st in data["challenges"]:
            flag = st.get("flag") or ""
            err = (st.get("last_error") or "")[:60]
            progress = (st.get("flag_progress") or {}).get("progress") or ""
            print(
                f"{st.get('id',''):28s} {st.get('status',''):10s} {str(st.get('wave','')):2s} "
                f"{str(st.get('attempts',0)):3s} {progress:8s} "
                f"{str(st.get('elapsed_sec') or '-'):8s} {flag[:30]:30s} {err}"
            )


def _iso_from_ts(ts: float) -> str:
    from datetime import datetime

    return datetime.fromtimestamp(ts).astimezone().isoformat(timespec="seconds")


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
        coord = Coordinator(cfg, config_path=top_config or args.config)
        return coord.run_once() if args.once else coord.run_forever()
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
