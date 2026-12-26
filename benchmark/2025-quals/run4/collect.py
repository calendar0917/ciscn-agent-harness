#!/usr/bin/env python3
"""Collect RUN4 metrics (read-only) from state/run4 isolated runtime."""
from __future__ import annotations
import collections, glob, json, os
from datetime import datetime
from pathlib import Path

ROOT = Path("/home/calendar/code/ciscn")
RUN = ROOT / "state/run4"
CH = RUN / "challenges"
ST = RUN / "state"
TARGETS = json.loads((ROOT / "benchmark/2025-quals/targets/targets.json").read_text())["targets"]
CIDS = ["pwn/smart-home", "pwn/easy-rw", "pwn/minihttpd", "pwn/robo"]

def rj(p, default=None):
    try: return json.loads(Path(p).read_text())
    except Exception: return default

def rl(p):
    out=[]
    try:
        for l in Path(p).read_text(errors="replace").splitlines():
            if l.strip():
                try: out.append(json.loads(l))
                except Exception: pass
    except Exception: pass
    return out

start_iso = (RUN/"start_time.txt").read_text().strip() if (RUN/"start_time.txt").exists() else None
start_epoch = float((RUN/"start_epoch.txt").read_text().strip()) if (RUN/"start_epoch.txt").exists() else None
events = rl(ST/"events.jsonl")
ledger = rl(ST/"flags.jsonl")
recs = rl(RUN/"monitor_digests.jsonl")

alert_counts = collections.Counter()
alerts_by_challenge = collections.defaultdict(collections.Counter)
min_mem = min_disk = None
for rec in recs:
    d = rec.get("digest") or {}
    b = d.get("board") or {}
    res = b.get("resources") or {}
    for k in ("host_mem_available_mb", "disk_free_mb"):
        v = res.get(k)
        if isinstance(v, (int, float)):
            if k == "host_mem_available_mb": min_mem = v if min_mem is None else min(min_mem, v)
            else: min_disk = v if min_disk is None else min(min_disk, v)
    for a in d.get("alerts_flat") or []:
        t = a.get("type"); cid = a.get("challenge_id")
        alert_counts[t] += 1
        alerts_by_challenge[cid][t] += 1

event_counts = collections.Counter(e.get("event") for e in events)
rows = []
total_tokens = total_cum = total_worker_elapsed = 0
for cid in CIDS:
    cdir = CH / cid
    st = rj(cdir/"status.json", {})
    slug = cid.replace("/", "__")
    dummy = (TARGETS.get(cid) or {}).get("dummy_flag")
    flags = st.get("flags") or []
    local_match = bool(dummy and any(f.get("flag") == dummy and f.get("verified") for f in flags))
    # results: attempt files if present else canonical
    attempts = []
    res_files = {}
    for p in sorted((ST/"results").glob(f"{slug}*.json")):
        r = rj(p, {})
        if isinstance(r, dict) and r.get("attempt"):
            res_files[int(r["attempt"])] = (os.path.basename(str(p)), r)
    hist = sorted([h for h in (st.get("attempt_history") or []) if isinstance(h, dict)], key=lambda h: int(h.get("attempt") or 0))
    for h in hist:
        an = int(h.get("attempt") or 0)
        rf_name, res = res_files.get(an, (None, {}))
        attempts.append({
            "attempt": an,
            "thinking": h.get("thinking") or res.get("thinking"),
            "model": h.get("model") or res.get("model"),
            "source": h.get("source"),
            "status": h.get("status"),
            "failure_type": h.get("failure_type"),
            "duration_sec": h.get("duration_sec"),
            "coordinator_elapsed_sec": (h.get("duration_sec") or 0) if False else None,
            "tokens": h.get("tokens") or res.get("usage", {}).get("totalTokens"),
            "tokens_total_after": h.get("tokens_total"),
            "context_tokens": res.get("context_tokens"),
            "attempt_cumulative_tokens": res.get("attempt_cumulative_tokens"),
            "cumulative_tokens_after": res.get("cumulative_tokens"),
            "usage": res.get("usage"),
            "stop_reason": res.get("stop_reason"),
            "returncode": res.get("returncode"),
            "exit_reason": h.get("exit_reason"),
            "tool_counts": res.get("tool_counts"),
            "last_error": h.get("last_error"),
            "summary": h.get("summary"),
            "next_steps": h.get("next_steps"),
            "flag_candidate": h.get("flag_candidate"),
            "rejected_flags": h.get("rejected_flags"),
            "result_file": h.get("result_file"),
            "result_file_used": rf_name,
            "exp_snapshot": h.get("exp_snapshot"),
            "wrapup": res.get("wrapup"),
            "structured_result": res.get("structured_result"),
            "rpc": res.get("rpc"),
            "sandbox": res.get("sandbox"),
            "sandbox_exit_diagnostics": res.get("sandbox_exit_diagnostics") or h.get("sandbox_exit_diagnostics"),
        })
    exp_files = sorted(str(p.relative_to(cdir)) for p in (cdir/"exp").rglob("*") if p.is_file()) if (cdir/"exp").exists() else []
    tok_total = int(st.get("tokens_total") or 0)
    cum_total = int(st.get("cumulative_tokens") or 0)
    total_tokens += tok_total
    total_cum += cum_total
    total_worker_elapsed += sum(float(a.get("duration_sec") or 0) for a in attempts)
    rows.append({
        "cid": cid,
        "status": st.get("status"),
        "attempts": st.get("attempts"),
        "interaction": st.get("interaction"),
        "difficulty": st.get("difficulty"),
        "elapsed_sec_last_attempt": st.get("elapsed_sec"),
        "total_elapsed_sec": st.get("total_elapsed_sec"),
        "tokens_total": tok_total,
        "context_tokens": st.get("context_tokens"),
        "cumulative_tokens": cum_total,
        "last_failure_type": st.get("last_failure_type"),
        "last_error": st.get("last_error"),
        "flags": [{k: f.get(k) for k in ("id", "flag", "verified", "reason", "flag_confidence", "evidence")} for f in flags],
        "local_dummy_expected": dummy,
        "local_dummy_match": local_match,
        "flags_progress": st.get("flags_progress"),
        "auto_retry_scheduled": st.get("auto_retry_scheduled"),
        "auto_retry_exhausted": st.get("auto_retry_exhausted"),
        "next_retry_at": st.get("next_retry_at"),
        "consult_request": st.get("consult_request"),
        "consult_advice": st.get("consult_advice"),
        "attempts_trace": attempts,
        "exp_files": exp_files,
        "notes_tail": (cdir/"notes.md").read_text(errors="replace").splitlines()[-12:] if (cdir/"notes.md").exists() else [],
    })

consult_files = [str(p) for p in (ST/"consult").rglob("*") if p.is_file()]
status_paths = list(CH.glob("*/*/status.json"))
summary = {
    "start_time": start_iso,
    "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
    "scope": CIDS,
    "totals": {
        "solved": sum(1 for r in rows if r["status"] == "solved"),
        "stuck": sum(1 for r in rows if r["status"] == "stuck"),
        "solved_local_dummy_match": sum(1 for r in rows if r["local_dummy_match"]),
        "attempts_total": sum(int(r["attempts"] or 0) for r in rows),
        "tokens_total_sum": total_tokens,
        "cumulative_tokens_sum": total_cum,
        "worker_elapsed_sum_sec": round(total_worker_elapsed, 2),
    },
    "events": event_counts,
    "alerts": {
        "total": sum(alert_counts.values()),
        "by_type": dict(alert_counts),
        "by_challenge": {k: dict(v) for k, v in alerts_by_challenge.items() if k},
        "min_host_mem_available_mb": min_mem,
        "min_disk_free_mb": min_disk,
        "monitor_records": len(recs),
    },
    "ledger": [{k: r.get(k) for k in ("ts", "challenge_id", "flag", "valid", "reason", "confidence", "source")} for r in ledger],
    "rows": rows,
    "consult_files": consult_files,
    "harness_modified": False,
}
out = RUN / "results_summary.json"
out.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n")
print(json.dumps({k: summary[k] for k in ("start_time", "generated_at", "totals", "events", "alerts")}, ensure_ascii=False, indent=2, default=dict))
