#!/usr/bin/env python3
"""Deterministic event-loop coordinator for the CTF agent harness.

Responsibilities:
  - disk-state scheduling (challenges/*/*/status.json)
  - per-challenge worker subprocess lifecycle + hard timeout
  - global dynamic-container lease pool (SQLite, max 2 slots, expiry)
  - flag format verification + append-only ledger (state/flags.jsonl)
  - CLI status board and container request/release commands for workers
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import sqlite3
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from common import (
    active_wave,
    append_jsonl,
    atomic_write_json,
    challenge_dir,
    ensure_runtime_dirs,
    iter_challenge_status_paths,
    load_config,
    log_event,
    now_iso,
    now_ts,
    parse_iso,
    path_cfg,
    read_jsonl,
    read_status_path,
    slug_of,
    update_status,
    verify_flag_format,
)

HARNESS_DIR = Path(__file__).resolve().parent
WORKER_SCRIPT = HARNESS_DIR / "worker.py"


class Coordinator:
    def __init__(self, cfg: dict[str, Any], *, config_path: str | None = None):
        self.cfg = cfg
        self.config_path = config_path or cfg.get("_config_path")
        ensure_runtime_dirs(cfg)
        self.state_dir = path_cfg(cfg, "state_dir")
        self.db_path = self.state_dir / "harness.db"
        self.children: dict[str, dict[str, Any]] = {}
        self._init_db()

    # ---------- SQLite container pool ----------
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

    def acquire_container(
        self, cid: str, hypothesis: str, ttl: int | None = None
    ) -> tuple[bool, str, dict[str, Any] | None]:
        ttl = int(ttl or self._default_ttl())
        ttl = max(30, min(ttl, self._max_ttl()))
        max_slots = self._max_containers()
        now = now_ts()
        expires = now + ttl
        conn = self._conn()
        expired: list[str] = []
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
                    "ttl_sec": row[3],
                    "hypothesis": row[4],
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
        log_event(self.cfg, "container_acquired", challenge_id=cid, hypothesis=hypothesis, ttl_sec=ttl)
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
            log_event(self.cfg, "container_released", challenge_id=cid)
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
            return points * 10.0 + wave_weight * 0.01 + diff_bonus - attempts * retry_penalty
        # default: wave_first
        return wave_weight + diff_bonus + points * points_weight - attempts * retry_penalty

    def effective_max_attempts(self, st: dict[str, Any]) -> int:
        if st.get("max_attempts"):
            return int(st["max_attempts"])
        return int((self.cfg.get("scheduling") or {}).get("max_attempts", 2))

    def _pid_alive(self, pid: int | None) -> bool:
        if not pid:
            return False
        try:
            os.kill(int(pid), 0)
            return True
        except (ProcessLookupError, PermissionError, ValueError):
            return False

    def recover_stale_running(self) -> None:
        """Mark running challenges without a live worker process as stuck."""
        for st in self.all_statuses():
            cid = st.get("id")
            if not cid or st.get("status") != "running":
                continue
            if cid in self.children:
                continue
            if self._pid_alive(st.get("worker_pid")):
                continue
            reason = "stale running worker recovered (process gone)"
            self._mark_stuck(cid, reason)
            self.release_container(cid)
            log_event(self.cfg, "worker_recovered_stale", challenge_id=cid)

    def _mark_stuck(self, cid: str, reason: str) -> None:
        def mut(st: dict[str, Any]) -> None:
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

    def _already_logged_valid(self, cid: str, flag: str) -> bool:
        for rec in read_jsonl(path_cfg(self.cfg, "flags_ledger")):
            if rec.get("challenge_id") == cid and rec.get("flag") == flag and rec.get("valid"):
                return True
        return False

    def verify_and_record(self, cid: str, st: dict[str, Any], source: str = "worker") -> tuple[bool, str]:
        flag = (st.get("flag") or st.get("candidate_flag") or "").strip()
        if not flag:
            return False, "no flag candidate"
        # Never trust worker-written flag_verified; the ledger is authoritative.
        if self._already_logged_valid(cid, flag):
            return True, "already verified"
        valid, reason = verify_flag_format(self.cfg, flag, st)
        ledger = path_cfg(self.cfg, "flags_ledger")
        if valid:
            if not self._already_logged_valid(cid, flag):
                append_jsonl(
                    ledger,
                    {
                        "ts": now_iso(),
                        "challenge_id": cid,
                        "category": st.get("category"),
                        "name": st.get("name"),
                        "flag": flag,
                        "valid": True,
                        "reason": "ok",
                        "source": source,
                    },
                )
        else:
            append_jsonl(
                ledger,
                {
                    "ts": now_iso(),
                    "challenge_id": cid,
                    "category": st.get("category"),
                    "name": st.get("name"),
                    "flag": flag[:200],
                    "valid": False,
                    "reason": reason,
                    "source": source,
                },
            )
        return valid, reason

    def finalize_challenge(self, cid: str, *, exit_code: int | None, hard_timeout: bool = False) -> None:
        cdir = challenge_dir(self.cfg, cid)
        status_path = cdir / "status.json"
        st = read_status_path(status_path)
        if st is None:
            self.release_container(cid)
            return
        status = st.get("status")
        reason_msg: str | None = None
        flag_candidate = (st.get("flag") or st.get("candidate_flag") or "").strip()
        solved = False

        if flag_candidate:
            already = self._already_logged_valid(cid, flag_candidate)
            valid, reason = (True, "already verified") if already else self.verify_and_record(cid, st, source="worker")
            if valid:
                st["flag"] = flag_candidate
                st["flag_verified"] = True
                if not st.get("flag_verified_at"):
                    st["flag_verified_at"] = now_iso()
                st["status"] = "solved"
                st["last_error"] = None
                solved = True
                if not already:
                    log_event(self.cfg, "flag_verified", challenge_id=cid, flag=flag_candidate)
            else:
                reason_msg = f"flag rejected: {reason}"
                st["status"] = "stuck"
                st["flag_verified"] = False
                st["flag_verified_at"] = None
                log_event(self.cfg, "flag_rejected", challenge_id=cid, reason=reason)
        elif status in ("solved", "solved_candidate"):
            reason_msg = "solved without flag candidate"
            st["status"] = "stuck"
            st["flag_verified"] = False
            st["flag_verified_at"] = None
        elif status in ("running", "queued", "todo"):
            if hard_timeout:
                reason_msg = "worker hard-timeout killed by coordinator"
            else:
                reason_msg = f"worker exited rc={exit_code} without final status"
            st["status"] = "stuck"

        if reason_msg and not solved:
            st["last_error"] = st.get("last_error") if st.get("last_error") not in (None, "") else reason_msg
            if hard_timeout or st.get("last_error") in (None, ""):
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
        st["updated_at"] = now
        result_file = path_cfg(self.cfg, "results_dir") / f"{slug_of(cid)}.json"
        if result_file.exists():
            st["last_result_file"] = str(result_file)
        atomic_write_json(status_path, st)
        self.release_container(cid)
        log_event(
            self.cfg,
            "challenge_finalized",
            challenge_id=cid,
            status=st.get("status"),
            exit_code=exit_code,
            elapsed_sec=st.get("elapsed_sec"),
            last_error=st.get("last_error"),
        )

    # ---------- scheduling ----------
    def schedule(self) -> int:
        active = active_wave(self.cfg)
        retry_on_wave3 = bool((self.cfg.get("scheduling") or {}).get("requeue_stuck_on_wave3", True))
        statuses = self.all_statuses()
        now = now_iso()

        # Promote eligible todo / stuck(retry) -> queued.
        for st in statuses:
            cid = st.get("id")
            if not cid:
                continue
            wave = int(st.get("wave") or 1)
            eligible = active is None or wave <= active
            if not eligible:
                continue
            if st.get("status") == "todo":
                try:
                    update_status(self.cfg, cid, lambda s: s.__setitem__("status", "queued"))
                    st["status"] = "queued"
                except FileNotFoundError:
                    pass
            elif (
                st.get("status") == "stuck"
                and retry_on_wave3
                and (active is None or active >= 3)
                and int(st.get("attempts") or 0) < self.effective_max_attempts(st)
            ):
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

        queued = [
            s
            for s in statuses
            if s.get("status") == "queued"
            and (active is None or int(s.get("wave") or 1) <= active)
            and s.get("id") not in self.children
        ]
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
        self.children[cid] = {
            "proc": proc,
            "started": time.monotonic(),
            "log_fh": log_fh,
            "log_path": str(log_path),
        }
        log_event(self.cfg, "worker_spawned", challenge_id=cid, pid=proc.pid, log=str(log_path))
        return True

    def _kill_worker(self, cid: str, reason: str) -> None:
        child = self.children.get(cid)
        if not child:
            return
        proc: subprocess.Popen = child["proc"]
        if proc.poll() is None:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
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
        log_event(self.cfg, "worker_killed", challenge_id=cid, reason=reason)
        self._mark_stuck(cid, reason)
        child["hard_timeout"] = True

    def monitor_children(self) -> None:
        worker_timeout = int((self.cfg.get("worker") or {}).get("timeout_sec", 1800))
        grace = int((self.cfg.get("worker") or {}).get("coordinator_grace_sec", 45))
        hard_limit = worker_timeout + grace
        for cid, child in list(self.children.items()):
            proc: subprocess.Popen = child["proc"]
            rc = proc.poll()
            if rc is None:
                elapsed = time.monotonic() - child["started"]
                if elapsed > hard_limit:
                    self._kill_worker(cid, f"worker hard timeout after {int(elapsed)}s")
                    rc = proc.poll()
                else:
                    continue
            hard_timeout = bool(child.get("hard_timeout"))
            self._close_child_fh(child)
            del self.children[cid]
            self.finalize_challenge(cid, exit_code=rc, hard_timeout=hard_timeout)

    @staticmethod
    def _close_child_fh(child: dict[str, Any]) -> None:
        fh = child.get("log_fh")
        if fh:
            try:
                fh.close()
            except Exception:
                pass
            child["log_fh"] = None

    # ---------- event loop ----------
    def run_once(self) -> int:
        self.recover_stale_running()
        while True:
            self.reap_containers()
            self.monitor_children()
            spawned = self.schedule()
            if self.children:
                time.sleep(0.5)
                continue
            if spawned == 0:
                break
        self.reap_containers()
        self.monitor_children()
        return 0

    def run_forever(self) -> int:
        self.recover_stale_running()
        poll = float((self.cfg.get("scheduling") or {}).get("poll_interval_sec", 2.0))
        try:
            while True:
                self.reap_containers()
                self.monitor_children()
                self.schedule()
                time.sleep(poll)
        except KeyboardInterrupt:
            print("\ncoordinator stopping (leaving running workers tracked on disk)", file=sys.stderr)
            for child in self.children.values():
                self._close_child_fh(child)
            return 0

    # ---------- board ----------
    def board_data(self) -> dict[str, Any]:
        statuses = self.all_statuses()
        counts: dict[str, int] = {}
        for st in statuses:
            counts[st.get("status", "?")] = counts.get(st.get("status", "?"), 0) + 1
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
        print(f"active_wave={data['active_wave'] if data['active_wave'] is not None else 'all'}  counts={data['counts']}")
        print(f"verified_flags={data['verified_flags']}  containers={len(data['containers'])}/{data['container_limit']}")
        for c in data["containers"]:
            print(
                f"  container: {c['challenge_id']} remaining={c['remaining_sec']}s "
                f"hypothesis={c['hypothesis']!r}"
            )
        print(f"{'ID':28s} {'STATUS':8s} {'W':2s} {'ATT':3s} {'ELAPSED':8s} {'FLAG':30s} ERROR")
        for st in data["challenges"]:
            flag = st.get("flag") or ""
            err = (st.get("last_error") or "")[:60]
            print(
                f"{st.get('id',''):28s} {st.get('status',''):8s} {str(st.get('wave','')):2s} "
                f"{str(st.get('attempts',0)):3s} {str(st.get('elapsed_sec') or '-'):8s} {flag[:30]:30s} {err}"
            )


def _iso_from_ts(ts: float) -> str:
    from datetime import datetime

    return datetime.fromtimestamp(ts).astimezone().isoformat(timespec="seconds")


def cmd_ctr_acquire(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    coord = Coordinator(cfg)
    ok, msg, lease = coord.acquire_container(args.challenge, args.hypothesis, args.ttl)
    if ok and lease:
        active = len(coord.list_containers())
        print(
            f"CONTAINER_ACQUIRED challenge={lease['challenge_id']} "
            f"ttl={lease['ttl_sec']}s expires_at={_iso_from_ts(lease['expires_at'])} "
            f"slots={active}/{coord._max_containers()}"
            f"{' reused=true' if lease.get('reused') else ''}"
        )
        return 0
    print(f"CONTAINER_DENIED reason={msg}")
    return 1


def cmd_ctr_release(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    coord = Coordinator(cfg)
    released = coord.release_container(args.challenge)
    print(f"CONTAINER_RELEASED challenge={args.challenge} released={'true' if released else 'false'}")
    return 0


def cmd_ctr_list(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    coord = Coordinator(cfg)
    leases = coord.list_containers()
    if not leases:
        print("no active container leases")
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
    st["flag"] = args.flag
    st["candidate_flag"] = args.flag
    coord = Coordinator(cfg)
    valid, reason = coord.verify_and_record(cid, st, source="manual")
    if valid:
        def mut(s: dict[str, Any]) -> None:
            s["flag"] = args.flag
            s["flag_verified"] = True
            s["flag_verified_at"] = now_iso()
            s["status"] = "solved"
            s["finished_at"] = now_iso()
            s["last_error"] = None

        update_status(cfg, cid, mut)
        print(f"FLAG_VALID {cid} {args.flag}")
        return 0
    print(f"FLAG_INVALID {cid} reason={reason}")
    return 1


def cmd_requeue(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    cid = args.challenge
    st = update_status(
        cfg,
        cid,
        lambda s: (
            s.__setitem__("status", "todo"),
            s.__setitem__("worker_pid", None),
            s.__setitem__("container", None),
            s.__setitem__("finished_at", None),
        ),
    )
    log_event(cfg, "challenge_requeued", challenge_id=cid, reason="manual")
    print(f"requeued {cid} (was {st.get('status')})")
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

    p_acq = sub.add_parser("ctr-acquire", help="worker CLI: acquire dynamic container slot")
    p_acq.add_argument("--challenge", required=True)
    p_acq.add_argument("--hypothesis", required=True)
    p_acq.add_argument("--ttl", type=int, default=None)
    p_acq.add_argument("--config", default=None)

    p_rel = sub.add_parser("ctr-release", help="worker CLI: release container slot")
    p_rel.add_argument("--challenge", required=True)
    p_rel.add_argument("--config", default=None)

    p_list = sub.add_parser("ctr-list", help="list container leases")
    p_list.add_argument("--config", default=None)

    p_verify = sub.add_parser("verify", help="manually verify + record a flag")
    p_verify.add_argument("--challenge", required=True)
    p_verify.add_argument("--flag", required=True)
    p_verify.add_argument("--config", default=None)

    p_req = sub.add_parser("requeue", help="reset a challenge to todo")
    p_req.add_argument("--challenge", required=True)
    p_req.add_argument("--config", default=None)
    return ap


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    # Allow top-level --config before subcommand.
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
