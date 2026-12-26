#!/usr/bin/env python3
"""Collect RUN7 metrics (read-only) from state/run7 isolated runtime and compare
worker-reported flags EXACTLY against answers_selected_run7.json.

Also collects Phase-1 fan-out/branch/shared-knowledge, broker/refusal/worker
consult, target lease renew, and prompt-injection evidence.
"""
from __future__ import annotations

import collections
import json
import os
import sqlite3
from datetime import datetime
from pathlib import Path

ROOT = Path("/home/calendar/code/ciscn")
RUN = ROOT / "state/run7"
CH = RUN / "challenges"
ST = RUN / "state"
ANS = json.loads((ROOT / "benchmark/ctf-arena-2026/answers_selected_run7.json").read_text())
SEL = [
    ("rev/sctf-ghost-projection", "sctf-ghost-projection"),
    ("web/sctf-great-sql", "sctf-great-sql"),
    ("rev/suctf-old-firmware", "suctf-old-firmware"),
    ("misc/ycb-agent", "ycb-agent"),
]
CIDS = [c for c, _ in SEL]
KNOWN_MODELS = ["astra", "opus", "gemini"]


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


def slug_of(cid: str) -> str:
    return cid.replace("/", "__")


def read_text(p: Path) -> str:
    try:
        return p.read_text(errors="replace")
    except Exception:
        return ""


def scan_leaks(text: str, slug: str) -> list[str]:
    hits = []
    if not text:
        return hits
    checks = {
        "expected_flag": ANS.get(slug),
        "slug": slug,
        "host": "host.docker.internal",
    }
    for name, needle in checks.items():
        if needle and needle in text:
            hits.append(name)
    return hits


def main() -> None:
    start_iso = read_text(RUN / "start_time.txt").strip() or None
    start_epoch = float(read_text(RUN / "start_epoch.txt").strip()) if (RUN / "start_epoch.txt").exists() else None
    stop_iso = read_text(RUN / "stop_time.txt").strip() or None
    stop_epoch = float(read_text(RUN / "stop_epoch.txt").strip()) if (RUN / "stop_epoch.txt").exists() else None
    events = rl(ST / "events.jsonl")
    ledger = rl(ST / "flags.jsonl")
    recs = rl(RUN / "monitor_digests.jsonl")

    # ---------------- alerts / resources ----------------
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
    lease_events = {
        "target_lease_renewed": [e for e in events if e.get("event") == "target_lease_renewed"],
        "container_expired": [e for e in events if e.get("event") == "container_expired"],
        "target_granted": [e for e in events if e.get("event") == "target_granted"],
        "target_acquired": [e for e in events if e.get("event") in ("target_acquired", "container_acquired")],
    }
    leases_db = []
    try:
        conn = sqlite3.connect(str(ST / "harness.db"))
        conn.row_factory = sqlite3.Row
        for row in conn.execute("SELECT * FROM containers ORDER BY challenge_id"):
            leases_db.append(dict(row))
        conn.close()
    except Exception as exc:
        leases_db = [{"error": str(exc)}]

    # ---------------- consult requests / responses / broker ----------------
    req_by_cid = collections.defaultdict(list)
    all_requests = []
    for p in sorted((ST / "consult" / "requests").glob("*.json")):
        r = rj(p, {}) or {}
        cid = r.get("challenge_id")
        outgoing = read_text(p.with_suffix(".prompt.txt")) if p.with_suffix(".prompt.txt").exists() else str(r.get("outgoing_prompt") or "")
        broker = r.get("broker") if isinstance(r.get("broker"), dict) else {}
        retries = r.get("refusal_retries")
        if isinstance(retries, list):
            rr_summary = [
                {
                    k: (it.get(k) if isinstance(it, dict) else None)
                    for k in ("attempt", "status", "refusal_detected", "partial_refusal",
                              "refusal_reasons", "duration", "request_file", "response_file",
                              "error", "returncode", "timed_out")
                }
                for it in retries
            ]
        else:
            rr_summary = []
        item = {
            "file": str(p),
            "name": p.name,
            "ts": r.get("ts"),
            "status": r.get("status"),
            "round": r.get("round"),
            "trigger_attempt": r.get("trigger_attempt"),
            "used_for_retry": r.get("used_for_retry"),
            "used_by_attempt": r.get("used_by_attempt"),
            "branch_ids": r.get("branch_ids"),
            "response_file": r.get("response_file"),
            "answered_at": r.get("answered_at"),
            "returncode": r.get("returncode"),
            "duration_sec": r.get("duration_sec"),
            "model": r.get("model"),
            "provider": r.get("provider"),
            "thinking": r.get("thinking"),
            "consultant_name": r.get("consultant_name"),
            "request_model_hint": r.get("model_hint"),
            "focus": r.get("focus"),
            "sanitizer_report": r.get("sanitizer_report"),
            "prompt_len": len(outgoing),
            "prompt_file": r.get("prompt_file"),
            "broker": {
                k: broker.get(k)
                for k in ("enabled", "used", "fallback", "status", "model", "provider",
                          "duration_sec", "error", "leak_scan", "audit_file",
                          "input_file", "output_file", "sanitizer_report")
            },
            "refusal_detected": r.get("refusal_detected"),
            "initial_refusal_detected": r.get("initial_refusal_detected"),
            "partial_refusal": r.get("partial_refusal"),
            "refusal_reasons": r.get("refusal_reasons"),
            "refusal_rewrites": r.get("refusal_rewrites"),
            "refusal_retries": rr_summary,
            "leak_check": scan_leaks(outgoing, str(r.get("slug") or "") or next((s for c, s in SEL if c == cid), "")),
        }
        req_by_cid[cid].append(item)
        all_requests.append({**item, "challenge_id": cid})

    # broker audit files
    broker_audits = []
    for p in sorted((ST / "consult" / "broker").glob("*.json")):
        d = rj(p, {}) or {}
        tr = d.get("trace") if isinstance(d.get("trace"), dict) else d
        inp = ""
        outp = ""
        if tr.get("input_file"):
            inp = read_text(Path(tr["input_file"]))
        if tr.get("output_file"):
            outp = read_text(Path(tr["output_file"]))
        cid = d.get("challenge_id")
        slug = next((s for c, s in SEL if c == cid), "")
        fallback_flag = bool(tr.get("fallback")) or str(tr.get("status") or "") not in ("", "ok")
        broker_audits.append({
            "audit_file": str(p),
            "challenge_id": cid,
            "ts": d.get("ts"),
            "status": tr.get("status"),
            "used": tr.get("used"),
            "fallback": fallback_flag,
            "model": tr.get("model"),
            "provider": tr.get("provider"),
            "duration_sec": tr.get("duration_sec"),
            "error": tr.get("error"),
            "leak_scan": tr.get("leak_scan"),
            "input_len": len(inp),
            "output_len": len(outp),
            "input_leak_check": scan_leaks(inp, slug),
            "output_leak_check": scan_leaks(outp, slug),
            "sanitizer_report": tr.get("sanitizer_report"),
        })

    # response metadata files
    resp_meta = []
    for p in sorted((ST / "consult" / "responses").glob("*.json")):
        d = rj(p, {}) or {}
        resp_meta.append({
            "file": str(p),
            "challenge_id": d.get("challenge_id"),
            "model": d.get("model"),
            "provider": d.get("provider"),
            "status": d.get("status"),
            "duration_sec": d.get("duration_sec"),
            "returncode": d.get("returncode"),
            "refusal_detected": d.get("refusal_detected"),
            "partial_refusal": d.get("partial_refusal"),
            "refusal_reasons": d.get("refusal_reasons"),
        })

    # ---------------- per-challenge rows ----------------
    rows = []
    attempt_summaries = []
    total_tokens = total_cum = 0
    total_branches = 0
    knowledge_totals = collections.Counter()
    for cid, slug in SEL:
        cdir = CH / cid
        st = rj(cdir / "status.json", {}) or {}
        answers = ANS[slug]
        fslug = slug_of(cid)
        res_files = {}
        for p in sorted((ST / "results").glob(f"{fslug}*.json")):
            r = rj(p, {})
            if isinstance(r, dict) and r.get("attempt"):
                key = (r.get("branch_id"), int(r["attempt"]))
                res_files[os.path.basename(str(p))] = r
        hist = sorted([h for h in (st.get("attempt_history") or []) if isinstance(h, dict)],
                      key=lambda h: int(h.get("attempt") or 0))
        attempts_out = []
        for h in hist:
            an = int(h.get("attempt") or 0)
            bid = h.get("branch_id")
            art = fslug + (f"__{bid}" if bid else "")
            res = {}
            rf_name = None
            rf_path = h.get("result_file")
            if rf_path and Path(str(rf_path)).exists():
                rr = rj(rf_path, {}) or {}
                res = rr if isinstance(rr, dict) else {}
                rf_name = os.path.basename(str(rf_path))
            else:
                for cand in (f"{art}.json", f"{fslug}.json"):
                    rp = ST / "results" / cand
                    if rp.exists():
                        rr = rj(rp, {}) or {}
                        if int(rr.get("attempt") or 0) == an or bid:
                            res = rr
                            rf_name = cand
                            break
            item = {
                "attempt": an,
                "thinking": h.get("thinking") or res.get("thinking"),
                "model": h.get("model") or res.get("model"),
                "worker_model": h.get("worker_model") or res.get("worker_model"),
                "source": h.get("source"),
                "branch_id": bid,
                "consultant": h.get("consultant"),
                "consultant_model": h.get("consultant_model"),
                "strategy": h.get("strategy"),
                "consult_round": h.get("consult_round"),
                "status": h.get("status"),
                "failure_type": h.get("failure_type"),
                "duration_sec": h.get("duration_sec"),
                "tokens_total_after": h.get("tokens_total"),
                "context_tokens": res.get("context_tokens"),
                "attempt_cumulative_tokens": res.get("attempt_cumulative_tokens"),
                "cumulative_tokens_after": res.get("cumulative_tokens"),
                "usage": res.get("usage"),
                "result_tokens_total": ((res.get("usage") or {}).get("totalTokens") if isinstance(res.get("usage"), dict) else None),
                "result_cumulative_tokens": res.get("cumulative_tokens"),
                "stop_reason": res.get("stop_reason"),
                "returncode": res.get("returncode"),
                "exit_reason": h.get("exit_reason"),
                "last_error": h.get("last_error"),
                "blocked_reason": h.get("blocked_reason"),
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
        elif status in ("running", "queued") or (st.get("phase") not in ("finished", None) and status not in ("stuck", "solved", "abandoned", "needs_review", "blocked")):
            verdict = "unresolved"
        elif status == "blocked":
            verdict = "blocked"
        else:
            verdict = "stuck"
        needs_review = bool(regex_pass or low_conf or (flags and not verified_flags))

        exp_files = sorted(str(p.relative_to(cdir)) for p in (cdir / "exp").rglob("*") if p.is_file()) if (cdir / "exp").exists() else []
        tok_total = int(st.get("tokens_total") or 0)
        cum_total = int(st.get("cumulative_tokens") or 0)
        total_tokens += tok_total
        total_cum += cum_total

        # branches / layout / knowledge
        branches_detail = []
        attempt_dirs = []
        at_root = cdir / "attempts"
        if at_root.is_dir():
            for bdir in sorted(at_root.iterdir()):
                if bdir.is_dir():
                    bst = rj(bdir / "status.json", {}) or {}
                    attempt_dirs.append({
                        "branch_id": bdir.name,
                        "dir": str(bdir),
                        "status": bst.get("status"),
                        "attempts": bst.get("attempts"),
                        "tokens_total": bst.get("tokens_total"),
                        "flags": bst.get("flags"),
                        "last_error": bst.get("last_error"),
                        "failure_type": bst.get("failure_type"),
                        "body_fields": ["notes.md", "work", "exp", "dist", "status.json"],
                        "has_notes": (bdir / "notes.md").exists(),
                        "has_work": (bdir / "work").is_dir(),
                        "has_exp": (bdir / "exp").is_dir(),
                        "exp_files": sorted(str(p.relative_to(bdir)) for p in (bdir / "exp").rglob("*") if p.is_file()) if (bdir / "exp").exists() else [],
                        "dist_symlink": (bdir / "dist").is_symlink(),
                        "dist_target": os.readlink(bdir / "dist") if (bdir / "dist").is_symlink() else None,
                        "session_dir": str(ST / "sessions" / slug / bdir.name),
                        "session_exists": (ST / "sessions" / slug / bdir.name).exists(),
                        "attempt_snapshots": sorted(str(p.name) for p in bdir.glob("attempt-*")),
                    })
        for b in st.get("branches") or []:
            if not isinstance(b, dict):
                continue
            total_branches += 1
            bid = b.get("branch_id")
            bst = rj(cdir / "attempts" / str(bid) / "status.json", {}) or {}
            prompt_path = ST / "logs" / f"{fslug}__{bid}.prompt.md"
            prompt_txt = read_text(prompt_path)
            advice = str(bst.get("branch_advice") or "")
            first_line = advice.strip().splitlines()[0][:80] if advice.strip() else ""
            branches_detail.append({
                "branch_id": bid,
                "consultant": b.get("consultant"),
                "model": b.get("model"),
                "provider": b.get("provider"),
                "thinking": b.get("thinking"),
                "strategy": b.get("strategy"),
                "consult_round": b.get("consult_round"),
                "trigger_attempt": b.get("trigger_attempt"),
                "status": b.get("status"),
                "phase": b.get("phase"),
                "attempts": b.get("attempts"),
                "max_attempts": b.get("max_attempts"),
                "elapsed_sec": b.get("elapsed_sec"),
                "tokens_total": b.get("tokens_total"),
                "flags": b.get("flags"),
                "last_error": b.get("last_error"),
                "failure_type": b.get("failure_type"),
                "summary": b.get("summary"),
                "next_steps": b.get("next_steps"),
                "root_attempt_no": b.get("root_attempt_no"),
                "request_file": b.get("request_file"),
                "response_file": b.get("response_file"),
                "session_id": b.get("session_id"),
                "session_exists": (ST / "sessions" / slug / str(bid)).exists(),
                "prompt_file": str(prompt_path) if prompt_path.exists() else None,
                "prompt_has_branch_strategy": "## Isolated branch strategy" in prompt_txt,
                "prompt_has_assigned_advice": "### Assigned consultant advice / strategy brief" in prompt_txt,
                "prompt_has_advice_excerpt": bool(first_line and first_line in prompt_txt),
                "prompt_has_shared_knowledge": "## Shared knowledge (challenge-level, sanitized summary)" in prompt_txt,
                "prompt_len": len(prompt_txt),
            })

        branch_tokens_total = 0
        branch_cum_total = 0
        for b in st.get("branches") or []:
            if not isinstance(b, dict):
                continue
            try:
                branch_tokens_total += int(b.get("tokens_total") or 0)
            except (TypeError, ValueError):
                pass
            bid0 = b.get("branch_id")
            bst0 = rj(cdir / "attempts" / str(bid0) / "status.json", {}) or {}
            try:
                branch_cum_total += int(bst0.get("cumulative_tokens") or 0)
            except (TypeError, ValueError):
                pass
        result_tokens_total = 0
        result_cumulative_total = 0
        for it in attempts_out:
            try:
                if it.get("result_tokens_total") is not None:
                    result_tokens_total += int(it.get("result_tokens_total") or 0)
            except (TypeError, ValueError):
                pass
            try:
                if it.get("result_cumulative_tokens") is not None:
                    result_cumulative_total += int(it.get("result_cumulative_tokens") or 0)
            except (TypeError, ValueError):
                pass

        know_path = cdir / "knowledge.jsonl"
        know_records = rl(know_path)
        kind_counts = collections.Counter(str(r.get("kind")) for r in know_records)
        knowledge_totals.update(kind_counts)
        # prompt files for this challenge (main + branches)
        prompt_files = sorted((ST / "logs").glob(f"{fslug}*.prompt.md"))
        prompt_texts = {p.name: read_text(p) for p in prompt_files}
        all_prompt_text = "\n".join(prompt_texts.values())
        know_usage = []
        for rec in know_records:
            summ = str(rec.get("summary") or rec.get("text") or "")
            probe = summ[:60]
            in_prompt = bool(probe and probe in all_prompt_text)
            know_usage.append({
                "kind": rec.get("kind"),
                "source": rec.get("source"),
                "branch_id": rec.get("branch_id"),
                "consultant": rec.get("consultant"),
                "round": rec.get("round"),
                "duplicate_of": rec.get("duplicate_of"),
                "summary": summ[:180],
                "in_any_prompt": in_prompt,
            })
        knowledge_info = {
            "exists": know_path.exists(),
            "md_exists": (cdir / "knowledge.md").exists(),
            "total": len(know_records),
            "by_kind": dict(kind_counts),
            "records": know_usage,
            "records_in_prompt": sum(1 for r in know_usage if r["in_any_prompt"]),
        }

        consult_hist = [dict(h) for h in (st.get("consult_history") or []) if isinstance(h, dict)]
        # detail each round's model results
        consult_rounds_detail = []
        for h in consult_hist:
            models = h.get("models") if isinstance(h.get("models"), list) else (h.get("results") if isinstance(h.get("results"), list) else [])
            mdet = []
            for m in models:
                if not isinstance(m, dict):
                    continue
                rr = m.get("refusal_retries")
                mdet.append({
                    "name": m.get("name") or m.get("consultant"),
                    "provider": m.get("provider"),
                    "model": m.get("model"),
                    "thinking": m.get("thinking"),
                    "focus": m.get("focus"),
                    "status": m.get("status"),
                    "duration_sec": m.get("duration_sec"),
                    "returncode": m.get("returncode"),
                    "timed_out": m.get("timed_out"),
                    "error": m.get("error"),
                    "refusal_detected": m.get("refusal_detected"),
                    "partial_refusal": m.get("partial_refusal"),
                    "refusal_retries_n": len(rr) if isinstance(rr, list) else (rr or 0),
                    "refusal_rewrites": m.get("refusal_rewrites"),
                    "duplicate_of": m.get("duplicate_of"),
                    "advice_len": len(str(m.get("advice") or "")),
                    "advice_excerpt": str(m.get("advice") or "")[:240],
                    "request_file": m.get("request_file"),
                    "response_file": m.get("response_file"),
                    "sanitizer_report": m.get("sanitizer_report"),
                    "broker": (m.get("request_file") and next((x.get("broker") for x in req_by_cid.get(cid, []) if x.get("file") == m.get("request_file")), None)),
                })
            consult_rounds_detail.append({
                "round": h.get("round"),
                "trigger_attempt": h.get("trigger_attempt"),
                "status": h.get("status"),
                "created_at": h.get("created_at"),
                "finished_at": h.get("finished_at"),
                "unique_advice_count": h.get("unique_advice_count"),
                "duplicate_count": h.get("duplicate_count"),
                "failed_count": h.get("failed_count"),
                "refused_count": h.get("refused_count"),
                "timeout_count": h.get("timeout_count"),
                "branch_ids": h.get("branch_ids"),
                "used_for_retry": h.get("used_for_retry"),
                "used_by_attempt": h.get("used_by_attempt"),
                "models": mdet,
            })

        # advice usage: main prompt / branch prompts
        advice_usage = []
        for h in consult_hist:
            ua = h.get("used_by_attempt")
            prompts_has = False
            main_prompt = ST / "logs" / f"{fslug}.prompt.md"
            if main_prompt.exists() and "## Consultant advice" in read_text(main_prompt):
                prompts_has = True
            b_any = any(b["prompt_has_assigned_advice"] for b in branches_detail if b.get("consult_round") == h.get("round"))
            advice_usage.append({
                "round": h.get("round"),
                "used_by_attempt": ua,
                "used_for_retry": h.get("used_for_retry"),
                "branch_ids": h.get("branch_ids"),
                "main_prompt_has_consult_block": "## Consultant advice" in read_text(main_prompt),
                "branch_prompt_has_advice": b_any,
            })

        # branch winner cancellation
        winner_cancels = [b for b in branches_detail if b.get("status") == "cancelled_winner"]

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
            "main_attempts": st.get("main_attempts"),
            "fanout_attempts_total": st.get("fanout_attempts_total"),
            "elapsed_sec_last_attempt": st.get("elapsed_sec"),
            "total_elapsed_sec": st.get("total_elapsed_sec"),
            "tokens_total": tok_total,
            "branch_tokens_total": branch_tokens_total,
            "all_attempts_tokens_total": tok_total + branch_tokens_total,
            "result_tokens_total": result_tokens_total,
            "context_tokens": st.get("context_tokens"),
            "cumulative_tokens": cum_total,
            "branch_cumulative_tokens_total": branch_cum_total,
            "all_sessions_cumulative_tokens": cum_total + branch_cum_total,
            "result_cumulative_tokens_last_at_attempt": result_cumulative_total,
            "last_failure_type": st.get("last_failure_type"),
            "last_error": st.get("last_error"),
            "blocked_reason": st.get("blocked_reason"),
            "last_summary": st.get("last_summary"),
            "last_next_steps": st.get("last_next_steps"),
            "flags": [{k: f.get(k) for k in ("id", "name", "flag", "verified", "reason", "flag_confidence", "confidence", "evidence")} for f in flags],
            "exact_match": exact,
            "regex_pass_not_exact": regex_pass,
            "consult_rounds": st.get("consult_rounds"),
            "consult_history": consult_hist,
            "consult_rounds_detail": consult_rounds_detail,
            "consult_advice_len": len(str(st.get("consult_advice") or "")),
            "consult_advice_usage": advice_usage,
            "consult_requests": req_by_cid.get(cid, []),
            "consult_request": st.get("consult_request"),
            "worker_consult_history": st.get("worker_consult_history"),
            "worker_consult_advice_len": len(str(st.get("worker_consult_advice") or "")),
            "branches": branches_detail,
            "branch_count": len(branches_detail),
            "winner_cancellations": winner_cancels,
            "attempt_dirs": attempt_dirs,
            "knowledge": knowledge_info,
            "container": st.get("container"),
            "target": st.get("target"),
            "target_request": st.get("target_request"),
            "prompt_files": [str(p) for p in prompt_files],
            "exp_files": exp_files,
            "notes_tail": read_text(cdir / "notes.md").splitlines()[-40:] if (cdir / "notes.md").exists() else [],
            "events": dict(event_by_cid.get(cid, {})),
        })

    total_worker_elapsed = round(sum(float(a.get("duration_sec") or 0) for a in attempt_summaries), 2)
    all_attempts_tokens_sum = sum(int(r.get("all_attempts_tokens_total") or 0) for r in rows)
    result_tokens_sum = sum(int(r.get("result_tokens_total") or 0) for r in rows)
    branch_tokens_sum = sum(int(r.get("branch_tokens_total") or 0) for r in rows)
    all_sessions_cum_sum = sum(int(r.get("all_sessions_cumulative_tokens") or 0) for r in rows)

    # ---------------- fanout/broker/refusal aggregates ----------------
    model_stats = {}
    for m in KNOWN_MODELS:
        model_stats[m] = {
            "rounds_answered": 0,
            "rounds_refused": 0,
            "rounds_failed": 0,
            "rounds_timeout": 0,
            "rounds_duplicate": 0,
            "total_duration_sec": 0.0,
            "refusal_rewrites_total": 0,
            "refusal_attempt_log_total": 0,
            "partial_refusal_rounds": 0,
            "request_stage_timeout_60s": 0,
            "content_filter_failures": 0,
            "model_timeout_failures": 0,
        }
    for row in rows:
        for rd in row["consult_rounds_detail"]:
            for m in rd["models"]:
                name = str(m.get("name") or "")
                if name not in model_stats:
                    model_stats[name] = {k: 0 for k in model_stats["gemini"]}
                    model_stats[name]["total_duration_sec"] = 0.0
                stt = str(m.get("status") or "").lower()
                if stt == "answered":
                    model_stats[name]["rounds_answered"] += 1
                elif stt == "refused":
                    model_stats[name]["rounds_refused"] += 1
                elif stt == "timeout":
                    model_stats[name]["rounds_timeout"] += 1
                elif stt == "duplicate":
                    model_stats[name]["rounds_duplicate"] += 1
                elif stt == "failed":
                    model_stats[name]["rounds_failed"] += 1
                try:
                    model_stats[name]["total_duration_sec"] += float(m.get("duration_sec") or 0)
                except Exception:
                    pass
                try:
                    model_stats[name]["refusal_rewrites_total"] += int(m.get("refusal_rewrites") or 0)
                    model_stats[name]["refusal_attempt_log_total"] += int(m.get("refusal_retries_n") or 0)
                except Exception:
                    pass
                if m.get("partial_refusal"):
                    model_stats[name]["partial_refusal_rounds"] += 1
                err_txt = str(m.get("error") or "")
                if "timed out after 60 seconds" in err_txt:
                    model_stats[name]["request_stage_timeout_60s"] += 1
                if "content_filter" in err_txt:
                    model_stats[name]["content_filter_failures"] += 1
                if "timed out after 300s" in err_txt or "timed out after 330s" in err_txt:
                    model_stats[name]["model_timeout_failures"] += 1
    for m in model_stats.values():
        m["total_duration_sec"] = round(m["total_duration_sec"], 2)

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
            "max_wall_sec": {"default": 2100, "rev/sctf-ghost-projection": 2100, "web/sctf-great-sql": 2100,
                             "rev/suctf-old-firmware": 1800, "misc/ycb-agent": 1200},
            "budget_multiplier_per_attempt": 1.0,
            "max_tokens_per_attempt": 1500000,
            "wrapup_grace_sec": 90,
            "max_workers": 4,
            "max_containers": 2,
            "global_max_wall_sec": 6600,
            "consult_models": [
                {"name": "astra", "provider": "magpie", "model": "hanbao-party-gpt/gpt-6.3-astra", "thinking": "high"},
                {"name": "opus", "provider": "magpie", "model": "claude-2/claude-opus-5-5", "thinking": "xhigh"},
                {"name": "gemini", "provider": "magpie", "model": "gemini-2/gemini-4-neon", "thinking": "xhigh"},
            ],
            "fanout_enabled": True,
            "max_fanout_branches": 3,
            "branch_attempts_per_branch": 1,
            "max_fanout_total_attempts": 6,
            "max_consult_rounds": 3,
            "extra_attempts_per_consult": 1,
            "refusal_retries": 2,
            "broker_enabled": True,
            "broker_timeout_sec": 180,
            "worker_requests_enabled": True,
            "worker_max_requests_per_attempt": 3,
            "target_lease_autorenew": True,
            "target_lease_ttl_sec": 1200,
            "max_target_lease_ttl_sec": 3600,
            "max_parallel_attempts": 3,
        },
        "totals": {
            "solved_confirmed": sum(1 for r in rows if r["verdict"] == "solved-confirmed"),
            "regex_pass_not_exact": sum(1 for r in rows if r["verdict"] == "regex-pass-but-not-exact"),
            "stuck": sum(1 for r in rows if r["verdict"] == "stuck"),
            "unresolved": sum(1 for r in rows if r["verdict"] == "unresolved"),
            "blocked": sum(1 for r in rows if r["verdict"] == "blocked"),
            "low_confidence": sum(1 for r in rows if r["verdict"] == "low-confidence"),
            "needs_review": sum(1 for r in rows if r["needs_review"]),
            "attempts_total": sum(int(r["attempts"] or 0) for r in rows),
            "branches_total": total_branches,
            "knowledge_records_total": sum(knowledge_totals.values()),
            "knowledge_by_kind": dict(knowledge_totals),
            "tokens_total_sum": total_tokens,
            "branch_tokens_total_sum": branch_tokens_sum,
            "all_attempts_tokens_sum_role": all_attempts_tokens_sum,
            "all_attempts_result_tokens_sum": result_tokens_sum,
            "cumulative_tokens_sum": total_cum,
            "all_sessions_cumulative_tokens_sum": all_sessions_cum_sum,
            "worker_elapsed_sum_sec": total_worker_elapsed,
        },
        "consult_aggregate": {
            "model_stats": model_stats,
            "requests_total": len(all_requests),
            "requests_by_cid": {cid: len(v) for cid, v in req_by_cid.items()},
            "broker_audits_total": len(broker_audits),
            "broker_used": sum(1 for b in broker_audits if b.get("used")),
            "broker_fallback": sum(1 for b in broker_audits if b.get("fallback")),
            "broker_leaks": sum(1 for b in broker_audits if b.get("leak_scan") or b.get("input_leak_check") or b.get("output_leak_check")),
            "refusal_detected_requests": sum(1 for r in all_requests if r.get("refusal_detected")),
            "partial_refusal_requests": sum(1 for r in all_requests if r.get("partial_refusal")),
            "refusal_rewrites_total": sum(int(r.get("refusal_rewrites") or 0) for r in all_requests),
            "request_stage_timeout_60s_total": sum(v.get("request_stage_timeout_60s", 0) for v in model_stats.values()),
            "content_filter_failures_total": sum(v.get("content_filter_failures", 0) for v in model_stats.values()),
            "model_timeout_failures_total": sum(v.get("model_timeout_failures", 0) for v in model_stats.values()),
            "prompt_leaks": [r for r in all_requests if r.get("leak_check")],
        },
        "broker_audits": broker_audits,
        "response_meta": resp_meta,
        "start_events": {
            "events": dict(event_counts),
            "lease_events": {
                k: [{kk: vv for kk, vv in e.items()} for e in v]
                for k, v in lease_events.items()
            },
            "leases_db": leases_db,
            "target_lease_renewed_count": event_counts.get("target_lease_renewed", 0),
            "container_expired_count": event_counts.get("container_expired", 0),
        },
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
        "ledger": [{k: r.get(k) for k in ("ts", "challenge_id", "flag", "valid", "reason", "confidence", "source", "branch_id", "consultant")} for r in ledger],
        "rows": rows,
        "attempts": attempt_summaries,
    }
    out = RUN / "results_summary.json"
    out.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n")
    print(json.dumps({
        "start_time": start_iso,
        "stop_time": stop_iso,
        "wall_elapsed_sec": summary["wall_elapsed_sec"],
        "totals": summary["totals"],
        "consult_aggregate": summary["consult_aggregate"],
        "lease_events": {
            "target_lease_renewed_count": summary["start_events"]["target_lease_renewed_count"],
            "container_expired_count": summary["start_events"]["container_expired_count"],
        },
        "events": summary["start_events"]["events"],
        "alerts": {k: v for k, v in summary["alerts"].items() if k != "distinct_alert_keys"},
    }, ensure_ascii=False, indent=2, default=dict))


if __name__ == "__main__":
    main()
