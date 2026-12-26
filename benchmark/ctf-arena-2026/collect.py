#!/usr/bin/env python3
"""Collect RUN6 metrics (read-only) from state/run6 isolated runtime and compare
worker-reported flags EXACTLY against answers_selected.json."""
from __future__ import annotations

import collections
import json
import os
from datetime import datetime
from pathlib import Path

ROOT = Path("/home/calendar/code/ciscn")
RUN = ROOT / "state/run6"
CH = RUN / "challenges"
ST = RUN / "state"
ANS = json.loads((ROOT / "benchmark/ctf-arena-2026/answers_selected.json").read_text())
SEL = [
    ("crypto/suctf-lattice", "suctf-lattice"),
    ("rev/sctf-ghost-projection", "sctf-ghost-projection"),
    ("rev/suctf-old-firmware", "suctf-old-firmware"),
    ("misc/ycb-agent", "ycb-agent"),
    ("pwn/ycb-goodbye-shell", "ycb-goodbye-shell"),
    ("web/sctf-great-sql", "sctf-great-sql"),
]
CIDS = [c for c, _ in SEL]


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
distinct_alert_counts = collections.Counter()
distinct_alert_keys = {}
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
        key = (t, cid, str(a.get("status")), str(a.get("attempts")))
        if key not in distinct_alert_keys:
            distinct_alert_keys[key] = rec.get("ts")
            distinct_alert_counts[t] += 1

event_counts = collections.Counter(e.get("event") for e in events)
event_by_cid = collections.defaultdict(collections.Counter)
for e in events:
    if e.get("challenge_id"):
        event_by_cid[e["challenge_id"]][e.get("event")] += 1

# all consult requests/responses on disk
consult_req_by_cid = collections.defaultdict(list)
for p in sorted((ST / "consult" / "requests").glob("*.json")):
    r = rj(p, {}) or {}
    cid = r.get("challenge_id")
    out = r.get("outgoing_prompt") or ""
    consult_req_by_cid[cid].append({
        "file": str(p),
        "ts": r.get("ts"),
        "status": r.get("status"),
        "round": r.get("round"),
        "trigger_attempt": r.get("trigger_attempt"),
        "used_for_retry": r.get("used_for_retry"),
        "used_by_attempt": r.get("used_by_attempt"),
        "response_file": r.get("response_file"),
        "answered_at": r.get("answered_at"),
        "returncode": r.get("returncode"),
        "duration_sec": r.get("duration_sec"),
        "model": r.get("model"),
        "provider": r.get("provider"),
        "request_model_hint": r.get("model_hint"),
        "sanitizer_report": r.get("sanitizer_report"),
        "prompt_len": len(out),
        "prompt_file": r.get("prompt_file"),
    })

rows = []
attempt_summaries = []
total_tokens = total_cum = 0
for cid, slug in SEL:
    cdir = CH / cid
    st = rj(cdir / "status.json", {})
    answers = ANS[slug]
    fslug = cid.replace("/", "__")
    res_files = {}
    for p in sorted((ST / "results").glob(f"{fslug}*.json")):
        r = rj(p, {})
        if isinstance(r, dict) and r.get("attempt"):
            res_files[int(r["attempt"])] = (os.path.basename(str(p)), r)
    hist = sorted([h for h in (st.get("attempt_history") or []) if isinstance(h, dict)], key=lambda h: int(h.get("attempt") or 0))
    attempts_out = []
    for h in hist:
        an = int(h.get("attempt") or 0)
        rf_name, res = res_files.get(an, (None, {}))
        item = {
            "attempt": an,
            "thinking": h.get("thinking") or res.get("thinking"),
            "model": h.get("model") or res.get("model"),
            "source": h.get("source"),
            "consult_round": h.get("consult_round"),
            "status": h.get("status"),
            "failure_type": h.get("failure_type"),
            "duration_sec": h.get("duration_sec"),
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
            "result_file_used": rf_name,
            "exp_snapshot": h.get("exp_snapshot"),
            "wrapup": res.get("wrapup"),
            "rpc": res.get("rpc"),
            "sandbox": res.get("sandbox"),
        }
        attempts_out.append(item)
        attempt_summaries.append({"cid": cid, **item})
    flags = st.get("flags") or []
    verified_flags = [f.get("flag") for f in flags if f.get("verified")]
    status = st.get("status")
    exact = answers in verified_flags
    regex_pass = bool(verified_flags) and not exact
    confidences = [f.get("flag_confidence") or f.get("confidence") for f in flags]
    low_conf = any(str(c).lower() == "low" for c in confidences) or status == "needs_review"
    if exact and status == "solved":
        verdict = "solved-confirmed"
    elif regex_pass:
        verdict = "regex-pass-but-not-exact"
    elif low_conf:
        verdict = "low-confidence"
    elif status in ("running", "queued") or (st.get("phase") not in ("finished", None) and status not in ("stuck", "solved", "abandoned", "needs_review")):
        verdict = "unresolved"
    else:
        verdict = "stuck"
    needs_review = bool(regex_pass or low_conf or (flags and not verified_flags))
    exp_files = sorted(str(p.relative_to(cdir)) for p in (cdir / "exp").rglob("*") if p.is_file()) if (cdir / "exp").exists() else []
    tok_total = int(st.get("tokens_total") or 0)
    cum_total = int(st.get("cumulative_tokens") or 0)
    total_tokens += tok_total
    total_cum += cum_total
    consult_hist = [dict(h) for h in (st.get("consult_history") or []) if isinstance(h, dict)]
    # advice usage: map used_by_attempt and verify advice excerpt appears in prompt of that attempt
    cadv = str(st.get("consult_advice") or "")
    advice_usage = []
    for h in consult_hist:
        ua = h.get("used_by_attempt")
        prompt_has = None
        if ua:
            pp = ST / "logs" / f"{fslug}.prompt.md"
            if pp.exists():
                pt = pp.read_text(errors="replace")
                prompt_has = "## Consultant advice" in pt and ("### Consult round" in pt)
        advice_usage.append({"round": h.get("round"), "used_by_attempt": ua, "prompt_has_consult_block": prompt_has, "used_for_retry": h.get("used_for_retry")})
    rows.append({
        "cid": cid,
        "slug": slug,
        "expected_answer": answers,
        "status": status,
        "verdict": verdict,
        "needs_review": needs_review,
        "interaction": st.get("interaction"),
        "difficulty": st.get("difficulty"),
        "points": st.get("points"),
        "attempts": st.get("attempts"),
        "elapsed_sec_last_attempt": st.get("elapsed_sec"),
        "total_elapsed_sec": st.get("total_elapsed_sec"),
        "tokens_total": tok_total,
        "context_tokens": st.get("context_tokens"),
        "cumulative_tokens": cum_total,
        "last_failure_type": st.get("last_failure_type"),
        "last_error": st.get("last_error"),
        "last_summary": st.get("last_summary"),
        "last_next_steps": st.get("last_next_steps"),
        "flags": [{k: f.get(k) for k in ("id", "name", "flag", "verified", "reason", "flag_confidence", "confidence", "evidence")} for f in flags],
        "exact_match": exact,
        "regex_pass_not_exact": regex_pass,
        "consult_rounds": st.get("consult_rounds"),
        "consult_history": consult_hist,
        "consult_advice_len": len(cadv),
        "consult_advice_usage": advice_usage,
        "consult_requests": consult_req_by_cid.get(cid, []),
        "consult_request": st.get("consult_request"),
        "exp_files": exp_files,
        "notes_tail": (cdir / "notes.md").read_text(errors="replace").splitlines()[-40:] if (cdir / "notes.md").exists() else [],
        "events": dict(event_by_cid.get(cid, {})),
    })

total_worker_elapsed = round(sum(float(a.get("duration_sec") or 0) for a in attempt_summaries), 2)
summary = {
    "start_time": start_iso,
    "stop_time": stop_iso,
    "wall_elapsed_sec": round(stop_epoch - start_epoch, 2) if (start_epoch and stop_epoch) else None,
    "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
    "scope": CIDS,
    "config": {
        "worker_model": "magpie/group/opgs",
        "worker_thinking": "high",
        "attempt_thinking": ["high", "max", "max"],
        "max_attempts": 2,
        "consult_model": "magpie/hanbao-party-gpt/gpt-6.3-astra",
        "consult_thinking": "high",
        "consult_first_after": 1,
        "consult_between": 1,
        "consult_max_rounds": 2,
        "consult_extra_per_round": 1,
        "max_wall_sec": 1200,
        "budget_multiplier_per_attempt": 1.0,
        "max_tokens_per_attempt": 1000000,
        "wrapup_grace_sec": 90,
        "max_workers": 4,
        "max_containers": 2,
        "min_free_mem_mb": 3072,
        "min_free_disk_mb": 2048,
    },
    "totals": {
        "solved_confirmed": sum(1 for r in rows if r["verdict"] == "solved-confirmed"),
        "regex_pass_not_exact": sum(1 for r in rows if r["verdict"] == "regex-pass-but-not-exact"),
        "stuck": sum(1 for r in rows if r["verdict"] == "stuck"),
        "unresolved": sum(1 for r in rows if r["verdict"] == "unresolved"),
        "low_confidence": sum(1 for r in rows if r["verdict"] == "low-confidence"),
        "needs_review": sum(1 for r in rows if r["needs_review"]),
        "attempts_total": sum(int(r["attempts"] or 0) for r in rows),
        "tokens_total_sum": total_tokens,
        "cumulative_tokens_sum": total_cum,
        "worker_elapsed_sum_sec": total_worker_elapsed,
    },
    "events": event_counts,
    "alerts": {
        "total": sum(alert_counts.values()),
        "by_type_snapshot_inflated": dict(alert_counts),
        "distinct_by_type": dict(distinct_alert_counts),
        "distinct_total": len(distinct_alert_keys),
        "distinct_alert_keys": [
            {"type": k[0], "challenge_id": k[1], "status": k[2], "attempts": k[3], "first_seen": v}
            for k, v in sorted(distinct_alert_keys.items(), key=lambda kv: str(kv[1]))
        ],
        "by_challenge": {k: dict(v) for k, v in alerts_by_challenge.items() if k},
        "min_host_mem_available_mb": min_mem,
        "min_disk_free_mb": min_disk,
        "monitor_records": len(recs),
        "empty_digests": empty_digests,
        "monitor_loop_err_size": (RUN / "monitor_loop.err").stat().st_size if (RUN / "monitor_loop.err").exists() else 0,
    },
    "target_final_inspect": rj(RUN / "target_final_inspect.json", {}),
    "ledger": [{k: r.get(k) for k in ("ts", "challenge_id", "flag", "valid", "reason", "confidence", "source")} for r in ledger],
    "rows": rows,
    "attempts": attempt_summaries,
}
out = RUN / "results_summary.json"
out.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n")
print(json.dumps({k: summary[k] for k in ("start_time", "stop_time", "wall_elapsed_sec", "totals", "events", "alerts")}, ensure_ascii=False, indent=2, default=dict))
