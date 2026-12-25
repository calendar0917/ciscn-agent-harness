#!/usr/bin/env python3
"""Collect RUN2 runtime metrics from challenges/, state/ and targets.json (read-only)."""
import json, glob, os, pathlib, re
from datetime import datetime

ROOT = pathlib.Path(__file__).resolve().parents[3]
CH = ROOT / 'challenges'
STATE = ROOT / 'state'
TARGETS = json.load(open(ROOT / 'benchmark/2025-quals/targets/targets.json'))['targets']

# ledger
ledger = []
p = STATE / 'flags.jsonl'
if p.exists():
    for line in p.read_text(encoding='utf-8').splitlines():
        if line.strip():
            try: ledger.append(json.loads(line))
            except Exception: pass

def tool_total(result):
    if not isinstance(result, dict): return 0, {}
    tc = result.get('tool_counts') or {}
    return sum(int(v) for v in tc.values() if isinstance(v, (int,float))), tc

rows = []
for sp in sorted(CH.glob('*/*/status.json')):
    st = json.load(open(sp))
    cid = st.get('id') or f"{sp.parent.parent.name}/{sp.parent.name}"
    meta = st.get('metadata') or {}
    inter = st.get('interaction') or meta.get('interaction')
    if st.get('status') == 'abandoned':
        rows.append({
            'cid': cid, 'title': st.get('title'), 'category': st.get('category'),
            'difficulty': st.get('difficulty'), 'wave': st.get('wave'), 'interaction': inter,
            'status': 'abandoned', 'excluded': bool(meta.get('needs_platform')),
            'reason': st.get('last_error'),
        })
        continue
    slug = cid.replace('/', '__')
    rp = STATE / 'results' / f'{slug}.json'
    res = json.load(open(rp)) if rp.exists() else {}
    tcount, tmap = tool_total(res)
    # Fallback to activity.jsonl when the worker was SIGKILLed before writing results/<slug>.json
    if not rp.exists():
        act = sp.parent / 'activity.jsonl'
        if act.exists():
            tmap = {}
            for line in act.read_text(encoding='utf-8', errors='replace').splitlines():
                try:
                    rec = json.loads(line)
                except Exception:
                    continue
                if rec.get('kind') == 'tool' and rec.get('phase') == 'start':
                    tool = rec.get('tool') or '?'
                    tmap[tool] = tmap.get(tool, 0) + 1
            tcount = sum(tmap.values())
    flags = st.get('flags') or []
    cand = [f for f in flags if str(f.get('flag') or '').strip()]
    verified = [f for f in cand if f.get('verified')]
    subflags = []
    for f in cand:
        subflags.append({'id': f.get('id'), 'name': f.get('name'), 'flag': f.get('flag'), 'verified': bool(f.get('verified')), 'reason': f.get('reason')})
    lt = meta.get('local_target') or {}
    dummy = (TARGETS.get(cid) or {}).get('dummy_flag')
    local_match = None
    if inter == 'local' and dummy:
        local_match = any(f.get('flag') == dummy for f in cand)
    exp_dir = sp.parent / 'exp'
    exp_files = sorted(str(x.relative_to(sp.parent)) for x in exp_dir.rglob('*') if x.is_file()) if exp_dir.exists() else []
    notes_path = sp.parent / 'notes.md'
    notes = notes_path.read_text(encoding='utf-8', errors='replace') if notes_path.exists() else ''
    # compact summary: last non-empty lines around final results or tail
    notes_tail = [ln.strip() for ln in notes.splitlines() if ln.strip()][-8:]
    rows.append({
        'cid': cid, 'title': st.get('title'), 'category': st.get('category'),
        'difficulty': st.get('difficulty'), 'wave': st.get('wave'), 'interaction': inter,
        'status': st.get('status'), 'attempts': st.get('attempts'),
        'elapsed_sec': st.get('elapsed_sec'), 'total_elapsed_sec': st.get('total_elapsed_sec'),
        'tokens_total': st.get('tokens_total'),
        'last_usage': st.get('last_usage'),
        'duration_sec_result': res.get('duration_sec'),
        'returncode': res.get('returncode'), 'stop_reason': res.get('stop_reason'),
        'timed_out': res.get('timed_out'), 'budget_exceeded': res.get('budget_exceeded'),
        'tool_calls_total': tcount, 'tool_counts': tmap,
        'sandbox': res.get('sandbox'),
        'subquestions': st.get('subquestions'),
        'flags_progress': st.get('flags_progress'),
        'candidates': subflags,
        'local_dummy_flag': dummy if not local_match else None,
        'local_dummy_match': local_match,
        'last_error': st.get('last_error'),
        'last_summary': st.get('last_summary'),
        'last_next_steps': st.get('last_next_steps'),
        'notes_updated_at': st.get('notes_updated_at'),
        'last_activity_at': st.get('last_activity_at'),
        'exp_files': exp_files,
        'notes_tail': notes_tail,
    })

ledger_out = []
for rec in ledger:
    ledger_out.append({k: rec.get(k) for k in ('challenge_id','category','sub_id','sub_name','flag','valid','reason','source')})

summary = {
    'rows': rows,
    'ledger': ledger_out,
    'totals': {
        'non_abandoned_dirs': len([r for r in rows if r.get('status') != 'abandoned']),
        'solved_dirs': len([r for r in rows if r.get('status') == 'solved']),
        'stuck_dirs': len([r for r in rows if r.get('status') == 'stuck']),
        'partial_dirs': len([r for r in rows if r.get('status') == 'partial']),
        'abandoned_dirs': len([r for r in rows if r.get('status') == 'abandoned']),
        'sum_elapsed_sec': round(sum(float(r.get('elapsed_sec') or 0) for r in rows), 2),
        'sum_tokens_total': sum(int(r.get('tokens_total') or 0) for r in rows),
        'sum_tool_calls': sum(int(r.get('tool_calls_total') or 0) for r in rows),
    },
}
print(json.dumps(summary, ensure_ascii=False, indent=2))
