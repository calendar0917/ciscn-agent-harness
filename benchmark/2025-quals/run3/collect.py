#!/usr/bin/env python3
"""Collect RUN3 metrics for the 7 RUN2-stuck challenges (read-only).

Combines current runtime state with the pre-RUN3 backup under
state/archive/run2/ so RUN2 attempt 1 and RUN3 attempts 2+ are both visible.
Prints JSON to stdout; use > state/run3/results_summary.json to store.
"""
from __future__ import annotations
import glob, json, pathlib, sys
from datetime import datetime

ROOT = pathlib.Path(__file__).resolve().parents[3]
CH = ROOT / 'challenges'
STATE = ROOT / 'state'
BACKUP = STATE / 'archive' / 'run2'
TARGETS = json.load(open(ROOT / 'benchmark/2025-quals/targets/targets.json'))['targets']
CID_PREFIXES = [
    'crypto/ezflag', 'pwn/robo', 'pwn/minihttpd', 'pwn/easy-rw',
    'web/javasql', 'rev/babygame', 'rev/wasm-login',
]
START_ISO = (STATE / 'run3' / 'start_time.txt').read_text().strip() if (STATE / 'run3' / 'start_time.txt').exists() else None
RUN2_FAILURE = {
    'crypto/ezflag': 'budget',
    'pwn/robo': 'budget',
    'pwn/minihttpd': 'budget',
    'pwn/easy-rw': 'stall',
    'web/javasql': 'stall',
    'rev/babygame': 'flag_format_rejected',
    'rev/wasm-login': 'pi_error',
}

def read_json(p: pathlib.Path, default=None):
    try: return json.load(open(p, encoding='utf-8'))
    except Exception: return default

def read_jsonl(p: pathlib.Path):
    out = []
    if p.exists():
        for line in p.read_text(encoding='utf-8', errors='replace').splitlines():
            line = line.strip()
            if not line: continue
            try:
                rec = json.loads(line)
                if isinstance(rec, dict): out.append(rec)
            except Exception: pass
    return out

def exp_files(cdir: pathlib.Path):
    exp = cdir / 'exp'
    if not exp.exists(): return []
    return sorted(str(x.relative_to(cdir)) for x in exp.rglob('*') if x.is_file())

def run2_attempt1(cid: str, cur: dict):
    bst = read_json(BACKUP / 'challenges' / cid / 'status.json', {}) or {}
    slug = cid.replace('/', '__')
    bres = read_json(BACKUP / 'state' / 'results' / f'{slug}.json', {}) or {}
    # RUN2 summary/notes tail from backup
    notes = (BACKUP / 'challenges' / cid / 'notes.md')
    last_summary = bst.get('last_summary')
    if not last_summary:
        # worker result structured_result may have summary
        sr = bres.get('structured_result') if isinstance(bres, dict) else None
        if isinstance(sr, dict): last_summary = sr.get('summary')
    return {
        'attempt': 1,
        'source': 'RUN2 (legacy status, before RUN3)',
        'status': bst.get('status'),
        'failure_type': RUN2_FAILURE.get(cid),
        'thinking': 'low',
        'model': 'group/opgs',
        'duration_sec': bst.get('elapsed_sec'),
        'tokens': int((bst.get('last_usage') or {}).get('totalTokens') or bres.get('usage', {}).get('totalTokens') or 0),
        'tokens_total_after': bst.get('tokens_total'),
        'last_error': bst.get('last_error'),
        'summary': last_summary,
        'flag_candidate': ((bst.get('flags') or [{}])[0].get('flag') if bst.get('flags') else None),
        'result_file': str(BACKUP / 'state' / 'results' / f'{slug}.json') if (BACKUP / 'state' / 'results' / f'{slug}.json').exists() else None,
        'exp_files': exp_files(BACKUP / 'challenges' / cid),
    }

rows = []
RUN3_EVENTS = []
all_events = read_jsonl(STATE / 'events.jsonl')
for e in all_events:
    if START_ISO and str(e.get('ts') or '') >= START_ISO and e.get('challenge_id') in CID_PREFIXES:
        RUN3_EVENTS.append(e)

for cid in CID_PREFIXES:
    cdir = CH / cid
    st = read_json(cdir / 'status.json', {}) or {}
    bst = read_json(BACKUP / 'challenges' / cid / 'status.json', {}) or {}
    slug = cid.replace('/', '__')
    meta = st.get('metadata') or {}
    inter = st.get('interaction') or meta.get('interaction')
    dummy = (TARGETS.get(cid) or {}).get('dummy_flag')
    flags = st.get('flags') or []
    verified = [f for f in flags if f.get('verified')]
    local_match = bool(dummy and any(f.get('flag') == dummy and f.get('verified') for f in flags))
    history = sorted(
        [e for e in (st.get('attempt_history') or []) if isinstance(e, dict)],
        key=lambda e: int(e.get('attempt') or 0),
    )
    attempts_trace = [run2_attempt1(cid, st)]
    for e in history:
        attempts_trace.append({
            'attempt': e.get('attempt'),
            'source': e.get('source'),
            'status': e.get('status'),
            'failure_type': e.get('failure_type'),
            'thinking': e.get('thinking'),
            'model': e.get('model'),
            'duration_sec': e.get('duration_sec'),
            'tokens': e.get('tokens'),
            'tokens_total_after': e.get('tokens_total'),
            'last_error': e.get('last_error'),
            'summary': e.get('summary'),
            'next_steps': e.get('next_steps'),
            'flag_candidate': e.get('flag_candidate'),
            'rejected_flags': e.get('rejected_flags'),
            'exit_reason': e.get('exit_reason'),
            'result_file': e.get('result_file'),
            'exp_snapshot': e.get('exp_snapshot'),
            'sandbox_exit_diagnostics': e.get('sandbox_exit_diagnostics'),
        })
    run3_tokens = sum(int(e.get('tokens') or 0) for e in history)
    token_delta_status = int(st.get('tokens_total') or 0) - int(bst.get('tokens_total') or 0)
    cr = st.get('consult_request') if isinstance(st.get('consult_request'), dict) else None
    consult_request_file = cr.get('request_file') if cr else None
    consult_prompt_file = cr.get('prompt_file') if cr else None
    consult_pending = bool(cr and str(cr.get('status') or '') == 'pending')
    ev_for = [e for e in RUN3_EVENTS if e.get('challenge_id') == cid]
    rows.append({
        'cid': cid,
        'interaction': inter,
        'status': st.get('status'),
        'attempts_total': st.get('attempts'),
        'attempts_run3': max(0, int(st.get('attempts') or 0) - 1),
        'attempts_trace': attempts_trace,
        'last_failure_type': st.get('last_failure_type'),
        'auto_retry_scheduled': st.get('auto_retry_scheduled'),
        'auto_retry_exhausted': st.get('auto_retry_exhausted'),
        'last_retry_blocked_reason': st.get('last_retry_blocked_reason'),
        'next_retry_at': st.get('next_retry_at'),
        'retry_source': st.get('retry_source'),
        'infra_failures': st.get('infra_failures'),
        'last_error': st.get('last_error'),
        'last_summary': st.get('last_summary'),
        'last_next_steps': st.get('last_next_steps'),
        'flags': [{'id': f.get('id'), 'flag': f.get('flag'), 'verified': f.get('verified'), 'reason': f.get('reason')} for f in flags],
        'flags_progress': st.get('flags_progress'),
        'local_dummy_match': local_match if inter == 'local' else None,
        'local_dummy_expected': dummy if inter == 'local' else None,
        'run2_elapsed_sec': bst.get('elapsed_sec'),
        'run2_total_elapsed_sec': bst.get('total_elapsed_sec'),
        'run3_elapsed_sec': sum(float(e.get('duration_sec') or 0) for e in history if e.get('duration_sec') is not None) or st.get('elapsed_sec') or 0,
        'total_elapsed_sec': st.get('total_elapsed_sec'),
        'run2_tokens_total': bst.get('tokens_total'),
        'tokens_total': st.get('tokens_total'),
        'run3_tokens_from_history': run3_tokens,
        'run3_tokens_delta': token_delta_status,
        'consult_auto_attempted': st.get('consult_auto_attempted'),
        'consult_request': cr,
        'consult_pending': consult_pending,
        'consult_advice': st.get('consult_advice'),
        'consult_extra_attempts_left': st.get('consult_extra_attempts_left'),
        'consult_prompt_exists': bool(consult_prompt_file and pathlib.Path(consult_prompt_file).exists()),
        'exp_files': exp_files(cdir),
        'events': [
            {k: e.get(k) for k in ('ts', 'event', 'reason', 'failure_type', 'status', 'attempts', 'next_retry_at', 'sandbox_exit_diagnostics', 'kill_reason', 'request_file') if k in e}
            for e in ev_for
        ],
    })

ledger = read_jsonl(STATE / 'flags.jsonl')
new_ledger = [
    {k: r.get(k) for k in ('ts', 'challenge_id', 'sub_id', 'flag', 'valid', 'reason', 'source')}
    for r in ledger
    if START_ISO and str(r.get('ts') or '') >= START_ISO and r.get('challenge_id') in CID_PREFIXES
]
event_counts = {}
for e in RUN3_EVENTS:
    ev = str(e.get('event'))
    event_counts[ev] = event_counts.get(ev, 0) + 1

summary = {
    'start_time': START_ISO,
    'generated_at': datetime.now().astimezone().isoformat(timespec='seconds'),
    'rows': rows,
    'new_ledger_records': new_ledger,
    'run3_event_counts': event_counts,
    'totals': {
        'scope_dirs': len(rows),
        'solved_dirs': sum(1 for r in rows if r.get('status') == 'solved'),
        'stuck_dirs': sum(1 for r in rows if r.get('status') == 'stuck'),
        'partial_dirs': sum(1 for r in rows if r.get('status') == 'partial'),
        'solved_local_dummy_match': sum(1 for r in rows if r.get('local_dummy_match') is True),
        'run3_attempts_total': sum(int(r.get('attempts_run3') or 0) for r in rows),
        'run3_tokens_from_history': sum(int(r.get('run3_tokens_from_history') or 0) for r in rows),
        'run3_tokens_delta': sum(int(r.get('run3_tokens_delta') or 0) for r in rows),
        'run3_elapsed_sum_sec': round(sum(float(r.get('run3_elapsed_sec') or 0) for r in rows), 2),
        'consult_pending_count': sum(1 for r in rows if r.get('consult_pending')),
    },
}
print(json.dumps(summary, ensure_ascii=False, indent=2))
