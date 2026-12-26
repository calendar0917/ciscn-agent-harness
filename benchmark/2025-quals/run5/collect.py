#!/usr/bin/env python3
"""Collect RUN5 metrics (read-only) from state/run5 isolated runtime."""
from __future__ import annotations

import collections
import json
import os
from datetime import datetime
from pathlib import Path

ROOT = Path("/home/calendar/code/ciscn")
RUN = ROOT / "state/run5"
CH = RUN / "challenges"
ST = RUN / "state"
TARGETS = json.loads((ROOT / "benchmark/2025-quals/targets/targets.json").read_text())["targets"]
CIDS = ["pwn/robo"]


def rj(p, default=None):
    try:
        return json.loads(Path(p).read_text())
    except Exception:
        return default


def rl(p):
    out = []
    try:
        for line in Path(p).read_text(errors="replace").splitlines():
            if line.strip():
                try:
                    out.append(json.loads(line))
                except Exception:
                    pass
    except Exception:
        pass
    return out


start_iso = (RUN / "start_time.txt").read_text().strip() if (RUN / "start_time.txt").exists() else None
start_epoch = float((RUN / "start_epoch.txt").read_text().strip()) if (RUN / "start_epoch.txt").exists() else None
stop_iso = (RUN / "stop_time.txt").read_text().strip() if (RUN / "stop_time.txt").exists() else None
stop_epoch = float((RUN / "stop_epoch.txt").read_text().strip()) if (RUN / "stop_epoch.txt").exists() else None
events = rl(ST / "events.jsonl")
ledger = rl(ST / "flags.jsonl")
recs = rl(RUN / "monitor_digests.jsonl")

alert_counts = collections.Counter()
alerts_by_challenge = collections.defaultdict(collections.Counter)
min_mem = min_disk = None
empty_digests = 0
for rec in recs:
    d = rec.get("digest") or {}
    if d.get("empty"):
        empty_digests += 1
    b = d.get("board") or {}
    res = b.get("resources") or {}
    for k in ("host_mem_available_mb", "disk_free_mb"):
        v = res.get(k)
        if isinstance(v, (int, float)):
            if k == "host_mem_available_mb":
                min_mem = v if min_mem is None else min(min_mem, v)
            else:
                min_disk = v if min_disk is None else min(min_disk, v)
    for a in d.get("alerts_flat") or []:
        t = a.get("type")
        cid = a.get("challenge_id")
        alert_counts[t] += 1
        alerts_by_challenge[cid][t] += 1

event_counts = collections.Counter(e.get("event") for e in events)
rows = []
total_tokens = total_cum = total_worker_elapsed = 0
attempt_summaries = []
for cid in CIDS:
    cdir = CH / cid
    st = rj(cdir / "status.json", {})
    slug = cid.replace("/", "__")
    dummy = (TARGETS.get(cid) or {}).get("dummy_flag")
    flags = st.get("flags") or []
    local_match = bool(dummy and any(f.get("flag") == dummy and f.get("verified") for f in flags))
    res_files = {}
    for p in sorted((ST / "results").glob(f"{slug}*.json")):
        r = rj(p, {})
        if isinstance(r, dict) and r.get("attempt"):
            res_files[int(r["attempt"])] = (os.path.basename(str(p)), r)
    hist = sorted([h for h in (st.get("attempt_history") or []) if isinstance(h, dict)], key=lambda h: int(h.get("attempt") or 0))
    for h in hist:
        an = int(h.get("attempt") or 0)
        rf_name, res = res_files.get(an, (None, {}))
        attempts = {
            "attempt": an,
            "thinking": h.get("thinking") or res.get("thinking"),
            "model": h.get("model") or res.get("model"),
            "source": h.get("source"),
            "status": h.get("status"),
            "failure_type": h.get("failure_type"),
            "duration_sec": h.get("duration_sec"),
            "tokens_total_after": h.get("tokens_total"),
            "tokens_history": h.get("tokens"),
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
        }
        attempt_summaries.append(attempts)
    exp_files = sorted(str(p.relative_to(cdir)) for p in (cdir / "exp").rglob("*") if p.is_file()) if (cdir / "exp").exists() else []
    tok_total = int(st.get("tokens_total") or 0)
    cum_total = int(st.get("cumulative_tokens") or 0)
    total_tokens += tok_total
    total_cum += cum_total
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
        "last_summary": st.get("last_summary"),
        "flags": [{k: f.get(k) for k in ("id", "flag", "verified", "reason", "flag_confidence", "evidence")} for f in flags],
        "local_dummy_expected": dummy,
        "local_dummy_match": local_match,
        "flags_progress": st.get("flags_progress"),
        "consult_request": st.get("consult_request"),
        "consult_advice": st.get("consult_advice"),
        "consult_auto_attempted": st.get("consult_auto_attempted"),
        "exp_files": exp_files,
        "notes_tail": (cdir / "notes.md").read_text(errors="replace").splitlines()[-20:] if (cdir / "notes.md").exists() else [],
    })

# worker elapsed sum correctly from attempt summaries (avoid double counting)
total_worker_elapsed = round(sum(float(a.get("duration_sec") or 0) for a in attempt_summaries), 2)

consult_files = [str(p) for p in (ST / "consult").rglob("*") if p.is_file()]
consult_auto_req = None
if rows:
    cr = rows[0].get("consult_request") or {}
    if cr.get("request_file") and Path(cr["request_file"]).is_file():
        rec = rj(cr["request_file"], {})
        consult_auto_req = {
            "request_file": cr.get("request_file"),
            "response_file": cr.get("response_file"),
            "sanitizer_report": rec.get("sanitizer_report"),
            "prompt_len": len(rec.get("outgoing_prompt") or ""),
            "outgoing_has_sensitive_markers": any(
                m in (rec.get("outgoing_prompt") or "").lower()
                for m in ["flag{", "local_robo_dummy", "19085", "host.docker.internal", "/home/calendar", "run5", "pwn/robo", "robo"]
            ),
        }
        rp = cr.get("response_file")
        if rp and Path(rp).is_file():
            consult_auto_req["response_text"] = Path(rp).read_text()

summary = {
    "start_time": start_iso,
    "stop_time": stop_iso,
    "wall_elapsed_sec": round(stop_epoch - start_epoch, 2) if (start_epoch and stop_epoch) else None,
    "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
    "scope": CIDS,
    "config": {
        "provider": "magpie",
        "worker_model": "group/opgs",
        "thinking": "high",
        "attempt_thinking": ["high", "max", "max"],
        "max_attempts": 2,
        "consult_extra_attempts": 1,
        "max_wall_sec": 1500,
        "budget_multiplier_per_attempt": 1.0,
        "wrapup_grace_sec": 90,
        "max_tokens_per_attempt": 1000000,
        "max_workers": 2,
        "max_containers": 2,
        "min_free_mem_mb": 3072,
        "min_free_disk_mb": 2048,
        "consult_model": "hanbao-party-gpt/gpt-6.3-astra",
        "consult_thinking": "high",
        "consult_auto_on_exhausted": True,
    },
    "totals": {
        "solved": sum(1 for r in rows if r["status"] == "solved"),
        "stuck": sum(1 for r in rows if r["status"] == "stuck"),
        "solved_local_dummy_match": sum(1 for r in rows if r["local_dummy_match"]),
        "attempts_total": sum(int(r["attempts"] or 0) for r in rows),
        "tokens_total_sum": total_tokens,
        "cumulative_tokens_sum": total_cum,
        "worker_elapsed_sum_sec": total_worker_elapsed,
    },
    "events": event_counts,
    "alerts": {
        "total": sum(alert_counts.values()),
        "by_type": dict(alert_counts),
        "by_challenge": {k: dict(v) for k, v in alerts_by_challenge.items() if k},
        "min_host_mem_available_mb": min_mem,
        "min_disk_free_mb": min_disk,
        "monitor_records": len(recs),
        "empty_digests": empty_digests,
        "monitor_loop_err_exists": (RUN / "monitor_loop.err").exists(),
        "monitor_loop_err_size": (RUN / "monitor_loop.err").stat().st_size if (RUN / "monitor_loop.err").exists() else 0,
    },
    "target_final_inspect": rj(RUN / "target_final_inspect.json", {}),
    "ledger": [{k: r.get(k) for k in ("ts", "challenge_id", "flag", "valid", "reason", "confidence", "source")} for r in ledger],
    "rows": rows,
    "attempts": attempt_summaries,
    "consult_auto_request": consult_auto_req,
    "consult_files": consult_files,
}
out = RUN / "results_summary.json"
out.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n")
print(json.dumps({k: summary[k] for k in ("start_time", "stop_time", "wall_elapsed_sec", "totals", "events", "alerts", "target_final_inspect")}, ensure_ascii=False, indent=2, default=dict))
