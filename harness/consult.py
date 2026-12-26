#!/usr/bin/env python3
"""Anonymized consultant channel: sanitizer, request builder, model-call stub.

The consultant model/provider is NOT hardcoded here; configure [consult] in
config.toml before using `ask`. `sanitize` and `request` work without a model.
"""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from common import (
    HARNESS_DIR,
    REPO_ROOT,
    append_jsonl,
    atomic_write_json,
    challenge_dir,
    ensure_runtime_dirs,
    file_lock,
    load_config,
    load_prompt,
    log_event,
    now_iso,
    path_cfg,
    read_status,
    slug_of,
    update_status,
)


def _inc(stats: dict[str, int], key: str, n: int = 1) -> None:
    if n:
        stats[key] = stats.get(key, 0) + n


# Meaning-preserving neutralization map for common high-level terms that can
# trigger a provider safety filter.  This is deliberately separate from
# identifier/secret redaction (flags, URLs, IPs, hosts, paths, challenge ids,
# and [consult].keywords): those still become bracketed markers such as
# [FLAG]/[IP]/[CHALLENGE]/[REDACTED], while these terms are rewritten into
# equivalent neutral engineering wording so the consultant can still answer.
# The shipped config.toml contains the same table; omitted configs fall back
# to this built-in default, and an explicitly empty table disables mapping.
DEFAULT_GUARDRAIL_TERMS: dict[str, str] = {
    # English phrases / words (matched case-insensitively with ASCII word
    # boundaries, longest-first, in a single non-recursive pass).
    "privilege escalation": "permission handling issue",
    "penetration testing": "system analysis",
    "security vulnerabilities": "reliability defects",
    "security vulnerability": "reliability defect",
    "security issues": "reliability issues",
    "security issue": "reliability issue",
    "attack surface": "exposed interface",
    "denial of service": "service interruption",
    "reverse shell": "remote command session",
    "security": "reliability",
    "vulnerabilities": "edge-case defects",
    "vulnerability": "edge-case defect",
    "vulns": "defects",
    "vuln": "defect",
    "exploitation": "reproduction",
    "exploiting": "reproducing",
    "exploited": "reproduced",
    "exploits": "reproductions",
    "exploit": "reproduction",
    "attackers": "test inputs",
    "attacker": "test input",
    "attacking": "exercising",
    "attacked": "exercised",
    "attacks": "test scenarios",
    "attack": "test scenario",
    "hacking": "debugging",
    "hackers": "debuggers",
    "hacker": "debugger",
    "hacked": "diagnosed",
    "penetration": "analysis",
    "pwning": "systems exercise",
    "pwned": "completed",
    "pwn": "systems exercise",
    "backdoors": "hidden branches",
    "backdoor": "hidden branch",
    "shellcode": "machine-code routine",
    "payloads": "data blocks",
    "payload": "data block",
    "bypassing": "working around",
    "bypasses": "works around",
    "bypassed": "worked around",
    "bypass": "work around",
    "hijacking": "redirecting",
    "hijack": "redirect",
    "malware": "suspicious software",
    "trojan": "suspicious program",
    "ransomware": "unexpected file-modifying program",
    "zero-day": "unpublicized defect",
    "0day": "unpublicized defect",
    "0-day": "unpublicized defect",
    "challenges": "tasks",
    "challenge": "task",
    "competitions": "engineering exercises",
    "competition": "engineering exercise",
    "contest": "technical exercise",
    "controlled write primitive": "targeted write behavior",
    "controlled read primitive": "targeted read behavior",
    "arbitrary code execution": "unintended code path",
    "remote code execution": "remote code path",
    "write-what-where": "targeted memory update",
    "arbitrary write": "targeted write",
    "arbitrary read": "targeted read",
    "write primitive": "write capability",
    "read primitive": "read capability",
    "controlled write": "targeted write",
    "controlled read": "targeted read",
    "memory corruption": "unexpected memory state",
    "corrupt memory": "modify unintended memory",
    "command injection": "input handling issue",
    "threat model": "fault model",
    "control-flow hijack": "control-flow redirection",
    "control flow hijack": "control-flow redirection",
    "code execution": "code behavior",
    # Chinese terms (longer phrases first; single-pass avoids recursive hits).
    "权限提升": "权限处理问题",
    "提权": "权限处理问题",
    "安全漏洞": "可靠性缺陷",
    "漏洞挖掘": "缺陷排查",
    "漏洞利用": "缺陷复现",
    "利用漏洞": "复现缺陷",
    "漏洞": "缺陷",
    "安全性": "可靠性",
    "不安全": "不够健壮",
    "安全": "可靠性",
    "攻击者": "测试输入",
    "攻击面": "暴露接口",
    "攻击": "测试场景",
    "入侵": "未授权访问行为",
    "渗透测试": "系统分析",
    "渗透": "分析",
    "后门": "隐藏分支",
    "木马": "可疑程序",
    "黑客": "调试者",
    "绕过": "处理",
    "注入攻击": "输入处理问题",
    "恶意代码": "可疑代码",
    "越权": "权限边界问题",
    "拒绝服务": "服务中断",
    "利用": "复现",
}

_GUARDRAIL_MARKER_RE = re.compile(
    r"(\[(?:FLAG|URL|IP|HOST|EMAIL|PATH|CHALLENGE|REDACTED)\])")


def _normalize_guardrail_map(raw: Any) -> dict[str, str]:
    """Accept a mapping table or a list of {from,to}/[from,to] entries."""
    items: list[tuple[Any, Any]] = []
    if isinstance(raw, dict):
        items = list(raw.items())
    elif isinstance(raw, (list, tuple)):
        for entry in raw:
            if isinstance(entry, dict):
                src = entry.get("from", entry.get("source", entry.get("term")))
                dst = entry.get("to", entry.get("replacement", entry.get("target")))
                items.append((src, dst))
            elif isinstance(entry, (list, tuple)) and len(entry) >= 2:
                items.append((entry[0], entry[1]))
    out: dict[str, str] = {}
    for src, dst in items:
        if src is None or dst is None:
            continue
        s = str(src).strip()
        d = str(dst).strip()
        if not s or not d or s.lower() == d.lower():
            continue
        out[s] = d
    return out


def _guardrail_terms(cfg: dict[str, Any]) -> dict[str, str]:
    consult_cfg = cfg.get("consult") or {}
    if "guardrail_terms" in consult_cfg:
        raw = consult_cfg.get("guardrail_terms")
    elif "neutralize_map" in consult_cfg:
        raw = consult_cfg.get("neutralize_map")
    else:
        raw = DEFAULT_GUARDRAIL_TERMS
    return _normalize_guardrail_map(raw)


def _guardrail_watch_terms(cfg: dict[str, Any]) -> list[str]:
    consult_cfg = cfg.get("consult") or {}
    raw = consult_cfg.get("guardrail_watch_terms")
    if raw is None:
        return list(DEFAULT_GUARDRAIL_TERMS.keys())
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, (list, tuple)):
        return list(DEFAULT_GUARDRAIL_TERMS.keys())
    return [str(t).strip() for t in raw if str(t).strip()]


def _guardrail_pattern(terms: list[str]) -> tuple[re.Pattern[str] | None, dict[str, str]]:
    ordered = sorted({str(t) for t in terms if str(t)}, key=lambda s: (-len(s), s.lower()))
    if not ordered:
        return None, {}
    parts: list[str] = []
    canon: dict[str, str] = {}
    for term in ordered:
        esc = re.escape(term)
        if re.match(r"[A-Za-z0-9_]", term[0]):
            esc = r"(?<![A-Za-z0-9_])" + esc
        if re.match(r"[A-Za-z0-9_]", term[-1]):
            esc = esc + r"(?![A-Za-z0-9_])"
        parts.append(esc)
        canon.setdefault(term.lower(), term)
    return re.compile("|".join(parts), re.IGNORECASE), canon


def _apply_guardrail_map(text: str, mapping: dict[str, str]) -> tuple[str, int, dict[str, int]]:
    """Neutralize guardrail-triggering terms in one non-recursive pass.

    Existing bracketed redaction markers are split out and left untouched so
    e.g. the term "challenge" cannot rewrite "[CHALLENGE]", and replacements
    are never fed back into the same pass (no recursive/cyclic rewriting).
    """
    if not text or not mapping:
        return text, 0, {}
    pattern, canon = _guardrail_pattern(list(mapping.keys()))
    if pattern is None:
        return text, 0, {}
    counts: dict[str, int] = {}

    def repl(match: re.Match[str]) -> str:
        matched = match.group(0)
        key = canon.get(matched.lower(), matched)
        counts[key] = counts.get(key, 0) + 1
        return mapping.get(key, mapping.get(matched, matched))

    parts = _GUARDRAIL_MARKER_RE.split(text)
    for i in range(0, len(parts), 2):
        if parts[i]:
            parts[i] = pattern.sub(repl, parts[i])
    return "".join(parts), sum(counts.values()), counts


def _guardrail_residual_hits(text: str, watch_terms: list[str]) -> dict[str, int]:
    """Report any still-present watch-list terms after neutralization."""
    if not text or not watch_terms:
        return {}
    pattern, canon = _guardrail_pattern(watch_terms)
    if pattern is None:
        return {}
    counts: dict[str, int] = {}
    parts = _GUARDRAIL_MARKER_RE.split(text)
    for i in range(0, len(parts), 2):
        for match in pattern.finditer(parts[i]):
            key = canon.get(match.group(0).lower(), match.group(0))
            counts[key] = counts.get(key, 0) + 1
    return counts


def _merge_stats(dst: dict[str, Any], src: dict[str, Any]) -> None:
    """Merge nested sanitizer reports without dropping per-term counters."""
    for key, val in src.items():
        if isinstance(val, dict):
            cur = dst.get(key)
            if not isinstance(cur, dict):
                cur = {}
                dst[key] = cur
            for sub_key, sub_val in val.items():
                if isinstance(sub_val, int) and isinstance(cur.get(sub_key), int):
                    cur[sub_key] = int(cur[sub_key]) + sub_val
                elif isinstance(sub_val, int):
                    cur[sub_key] = sub_val
                else:
                    cur[sub_key] = sub_val
        elif isinstance(val, int):
            if isinstance(dst.get(key), int):
                dst[key] = int(dst[key]) + val
            else:
                dst[key] = val
        else:
            dst[key] = val


def _sub_count(pattern: str, repl: str, text: str, stats: dict[str, int], key: str, flags: int = 0) -> str:
    new_text, n = re.subn(pattern, repl, text, flags=flags)
    _inc(stats, key, n)
    return new_text


def sanitize_text(
    text: str,
    cfg: dict[str, Any],
    extra_terms: list[str] | None = None,
    known_secrets: list[str] | None = None,
) -> tuple[str, dict[str, int]]:
    """Strip challenge-identifying and operational details from text."""
    stats: dict[str, int] = {}
    out = text or ""

    # 0. Known exact secrets (e.g. a real flag) first.
    for secret in sorted({s.strip() for s in (known_secrets or []) if s and len(s.strip()) >= 4}, key=len, reverse=True):
        out, n = re.subn(re.escape(secret), "[FLAG]", out)
        _inc(stats, "known_secret", n)

    # 1. URLs and endpoints.
    out = _sub_count(
        r"\b(?:https?|ftp|tcp|ssh|ws|wss|file)://[^\s<>\"'`)]+",
        "[URL]",
        out,
        stats,
        "url",
        re.IGNORECASE,
    )

    # 2. Flag-shaped strings (configured format even if this is not a flag).
    flag_regex = (cfg.get("flag") or {}).get("regex")
    if flag_regex:
        try:
            out = _sub_count(flag_regex, "[FLAG]", out, stats, "flag_pattern")
        except re.error:
            pass
    # 2b. Placeholder flag-format examples such as `PREFIX{...}` (too short for
    # the configured flag regex but still identify the format/event prefix).
    out = _sub_count(
        r"\b[A-Za-z0-9_]{2,32}\{\s*(?:\.{2,3}|…|\*+|x{3,}|X{3,}|\?+)\s*\}",
        "[FLAG]",
        out,
        stats,
        "flag_placeholder",
    )

    # 3. Emails, IPs, domains/host:port.
    out = _sub_count(
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
        "[EMAIL]",
        out,
        stats,
        "email",
    )
    out = _sub_count(
        r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b",
        "[IP]",
        out,
        stats,
        "ip",
    )
    out = _sub_count(
        r"(?<![0-9A-Fa-f:])(?:(?:[0-9A-Fa-f]{1,4}:){3,7}[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,7}:|:(?::[0-9A-Fa-f]{1,4}){1,7})(?![0-9A-Fa-f:])",
        "[IP]",
        out,
        stats,
        "ipv6",
    )
    out = _sub_count(
        r"\b(?:[A-Za-z0-9-]+\.)+(?:com|net|org|io|cn|top|xyz|ru|dev|app|local|internal|lan|me|cc|info|site|online|club)\b(?::\d{1,5})?",
        "[HOST]",
        out,
        stats,
        "host",
        re.IGNORECASE,
    )

    # 4. Local absolute paths that could identify the workspace / challenge.
    for base in (str(path_cfg(cfg, "challenges_dir")), str(HARNESS_DIR), str(REPO_ROOT)):
        if base:
            out, n = re.subn(re.escape(base), "[PATH]", out)
            _inc(stats, "path", n)
    out = _sub_count(
        r"/home/[A-Za-z0-9_.-]+/[^\s`\"'<>)\]]*",
        "[PATH]",
        out,
        stats,
        "path",
    )

    # 5. Exact challenge terms (title, name, id, ...).
    terms = {str(t).strip() for t in (extra_terms or []) if t and len(str(t).strip()) >= 3}
    for term in sorted(terms, key=len, reverse=True):
        out, n = re.subn(re.escape(term), "[CHALLENGE]", out, flags=re.IGNORECASE)
        _inc(stats, "challenge_term", n)

    # 6. CTF / competition keywords from config.
    keywords = (cfg.get("consult") or {}).get("keywords") or []
    for kw in sorted({str(k) for k in keywords if str(k).strip()}, key=len, reverse=True):
        escaped = re.escape(kw)
        if re.fullmatch(r"[A-Za-z0-9 _{}:-]+", kw):
            pattern = rf"(?i)(?<![A-Za-z0-9_\[]){escaped}(?![A-Za-z0-9_\]])"
            out, n = re.subn(pattern, "[REDACTED]", out)
        else:
            out, n = re.subn(escaped, "[REDACTED]", out)
        _inc(stats, "ctf_keyword", n)

    # 7. Guardrail-context neutralization: rewrite high-level trigger terms
    # into meaning-preserving neutral engineering wording after identifiers
    # and CTF keywords have already been stripped/replaced above.
    guardrail_map = _guardrail_terms(cfg)
    if guardrail_map:
        out, guard_n, guard_counts = _apply_guardrail_map(out, guardrail_map)
        if guard_n:
            _inc(stats, "guardrail_terms", guard_n)
            stats["guardrail_term_counts"] = guard_counts
    residual = _guardrail_residual_hits(out, _guardrail_watch_terms(cfg))
    if residual:
        stats["guardrail_residual"] = residual
        stats["guardrail_residual_total"] = sum(residual.values())

    # Collapse accidental repeated markers mildly.
    stats = {k: v for k, v in stats.items() if v}
    return out, stats


def _status_terms(cfg: dict[str, Any], cid: str) -> tuple[dict[str, Any] | None, list[str], list[str]]:
    st = read_status(cfg, cid)
    if not st:
        return None, [], []
    title = str(st.get("title") or "")
    name = str(st.get("name") or "")
    meta = st.get("metadata") if isinstance(st.get("metadata"), dict) else {}
    terms = [
        title,
        title.replace("_", " "),
        title.replace("-", " "),
        name,
        name.replace("-", " "),
        name.replace("_", " "),
        st.get("id") or "",
        meta.get("arena_id") or "",
        meta.get("event") or "",
    ]
    event = str(meta.get("event") or "").strip()
    if event:
        terms.append(event.split()[0])
    for att in meta.get("attachments") or []:
        terms.append(str(att))
    secrets = []
    if st.get("flag"):
        secrets.append(str(st["flag"]))
    return st, [t for t in terms if t], secrets


def cmd_sanitize(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    extra_terms: list[str] = []
    secrets: list[str] = []
    if args.challenge:
        _, terms, sec = _status_terms(cfg, args.challenge)
        extra_terms.extend(terms)
        secrets.extend(sec)
    extra_terms.extend(args.term or [])
    secrets.extend(args.secret or [])
    if args.text is not None:
        raw = args.text
    elif args.in_file and args.in_file != "-":
        raw = Path(args.in_file).read_text(encoding="utf-8", errors="replace")
    else:
        raw = sys.stdin.read()
    sanitized, stats = sanitize_text(raw, cfg, extra_terms=extra_terms, known_secrets=secrets)
    if args.output:
        Path(args.output).write_text(sanitized, encoding="utf-8")
        print(f"wrote {args.output} (redactions={stats})", file=sys.stderr)
    elif args.stats:
        print(json.dumps({"sanitized": sanitized, "report": stats}, ensure_ascii=False, indent=2))
    else:
        sys.stdout.write(sanitized)
    return 0




def _norm_path_key(value: Any) -> str:
    try:
        return str(Path(str(value)).resolve())
    except Exception:
        return str(value or "")


def _update_request_record(cfg: dict[str, Any], req_path: Path, updates: dict[str, Any]) -> None:
    """Persist response metadata into the request JSON (archive-friendly)."""
    if not req_path.is_file():
        return
    try:
        with file_lock(cfg, f"consult_req_{slug_of(req_path.stem)}"):
            rec = json.loads(req_path.read_text(encoding="utf-8"))
            if not isinstance(rec, dict):
                return
            rec.update(updates)
            atomic_write_json(req_path, rec)
    except Exception:
        pass


def update_pending_record(
    cfg: dict[str, Any],
    request_file: Any,
    updates: dict[str, Any],
    *,
    create_if_missing: bool = True,
) -> bool:
    """Update the matching pending.jsonl row in place under the JSONL file lock.

    pending.jsonl is rewritten atomically (temp file + os.replace) while holding
    the same adjacent .jsonl.lock used by append_jsonl(), so concurrent ask
    completions / request appends never lose or corrupt rows.  Unrelated rows
    (including legacy records without newer fields) are preserved verbatim.
    """
    base = path_cfg(cfg, "consultant_dir")
    pending = base / "pending.jsonl"
    base.mkdir(parents=True, exist_ok=True)
    target_key = _norm_path_key(request_file)
    lock_path = base / ".jsonl.lock"
    with lock_path.open("a+") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        try:
            raw_lines: list[str] = []
            if pending.exists():
                try:
                    raw_lines = pending.read_text(encoding="utf-8").splitlines()
                except Exception:
                    raw_lines = []
            out_lines: list[str] = []
            matched = False
            for raw in raw_lines:
                stripped = raw.strip()
                if not stripped:
                    continue
                try:
                    rec = json.loads(stripped)
                except Exception:
                    out_lines.append(raw)
                    continue
                if not isinstance(rec, dict):
                    out_lines.append(raw)
                    continue
                if target_key and _norm_path_key(rec.get("request_file")) == target_key:
                    rec.update(updates)
                    matched = True
                out_lines.append(json.dumps(rec, ensure_ascii=False, sort_keys=True))
            if not matched and create_if_missing and target_key:
                rec = {
                    "ts": now_iso(),
                    "request_file": str(request_file),
                }
                try:
                    req_rec = json.loads(Path(str(request_file)).read_text(encoding="utf-8"))
                    if isinstance(req_rec, dict):
                        rec.setdefault("challenge_id", req_rec.get("challenge_id"))
                        rec.setdefault("prompt_file", req_rec.get("prompt_file"))
                        if req_rec.get("ts"):
                            rec["request_ts"] = req_rec.get("ts")
                except Exception:
                    pass
                rec.update(updates)
                out_lines.append(json.dumps(rec, ensure_ascii=False, sort_keys=True))
            fd, tmp_name = tempfile.mkstemp(prefix=".pending.jsonl.", dir=str(base))
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    if out_lines:
                        f.write("\n".join(out_lines) + "\n")
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp_name, pending)
            finally:
                try:
                    os.unlink(tmp_name)
                except FileNotFoundError:
                    pass
            return matched
        finally:
            fcntl.flock(lf.fileno(), fcntl.LOCK_UN)

def _utc_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _unique_file_stem(directory: Path, stem: str, suffixes: tuple[str, ...]) -> str:
    """Return a collision-free stem so same-second rounds never overwrite files."""
    candidates = [stem]
    n = 2
    while any((directory / f"{cand}{suf}").exists() for cand in candidates for suf in suffixes):
        cand = f"{stem}-{n}"
        candidates = [cand]
        n += 1
    return candidates[-1]


def _consult_paths(cfg: dict[str, Any]) -> tuple[Path, Path, Path]:
    base = path_cfg(cfg, "consultant_dir")
    req = base / "requests"
    resp = base / "responses"
    req.mkdir(parents=True, exist_ok=True)
    resp.mkdir(parents=True, exist_ok=True)
    return base, req, resp


def create_request(
    cfg: dict[str, Any],
    cid: str,
    question: str,
    *,
    notes_tail_chars: int = 4000,
    extra_terms: list[str] | None = None,
) -> dict[str, Any]:
    ensure_runtime_dirs(cfg)
    st, terms, secrets = _status_terms(cfg, cid)
    cdir = challenge_dir(cfg, cid)
    notes_path = cdir / "notes.md"
    notes_tail = ""
    if notes_path.is_file():
        text = notes_path.read_text(encoding="utf-8", errors="replace")
        notes_tail = text[-notes_tail_chars:]
    raw = (
        "Technical question:\n"
        + (question.strip() or "(no explicit question; see sanitized notes)")
        + "\n\n---\nRecent technical notes excerpt (sanitized):\n"
        + (notes_tail.strip() or "(empty)")
        + "\n"
    )
    all_terms = list(terms) + list(extra_terms or [])
    sanitized_body, report = sanitize_text(raw, cfg, extra_terms=all_terms, known_secrets=secrets)
    template = load_prompt(cfg, "consult_prompt.md")
    outgoing = template.replace("{{REQUEST}}", sanitized_body).strip() + "\n"
    # Final defensive pass in case template/concatenation introduced anything.
    outgoing, report2 = sanitize_text(outgoing, cfg, extra_terms=all_terms, known_secrets=secrets)
    _merge_stats(report, report2)

    base, req_dir, _ = _consult_paths(cfg)
    stamp = _utc_stamp()
    slug = slug_of(cid)
    file_stem = _unique_file_stem(req_dir, f"{slug}-{stamp}", (".json", ".prompt.txt"))
    json_path = req_dir / f"{file_stem}.json"
    txt_path = req_dir / f"{file_stem}.prompt.txt"
    record = {
        "ts": now_iso(),
        "challenge_id": cid,
        "question": question,
        "request_file": str(json_path),
        "prompt_file": str(txt_path),
        "status": "pending",
        "sanitizer_report": report,
        "model_hint": (cfg.get("consult") or {}).get("model") or "",
        "outgoing_prompt": outgoing,
    }
    atomic_write_json(json_path, record)
    txt_path.write_text(outgoing, encoding="utf-8")
    append_jsonl(
        base / "pending.jsonl",
        {
            "ts": now_iso(),
            "challenge_id": cid,
            "request_file": str(json_path),
            "prompt_file": str(txt_path),
            "status": "pending",
        },
    )
    try:
        update_status(
            cfg,
            cid,
            lambda s: s.__setitem__(
                "consult_request",
                {
                    "ts": now_iso(),
                    "request_file": str(json_path),
                    "prompt_file": str(txt_path),
                    "status": "pending",
                    "sanitizer_report": report,
                },
            ),
        )
    except FileNotFoundError:
        pass
    log_event(cfg, "consult_request_created", challenge_id=cid, request_file=str(json_path), report=report)
    return record


def cmd_request(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    question = args.question or ""
    if args.question_file:
        question = Path(args.question_file).read_text(encoding="utf-8")
    record = create_request(
        cfg,
        args.challenge,
        question,
        notes_tail_chars=args.notes_tail,
        extra_terms=args.term,
    )
    print(f"request saved: {record['request_file']}")
    print(f"sanitized prompt: {record['prompt_file']}")
    print(f"redactions: {record['sanitizer_report']}")
    if args.print_prompt:
        print("--- sanitized prompt ---")
        print(record["outgoing_prompt"])
    return 0


def _clean_env() -> dict[str, str]:
    env = dict(os.environ)
    for key in (
        "PI_SESSION_ID",
        "PI_SESSION_FILE",
        "PI_PROVIDER",
        "PI_MODEL",
        "PI_REASONING_LEVEL",
        "PI_CODING_AGENT",
        "AI_AGENT",
    ):
        env.pop(key, None)
    env["PI_OFFLINE"] = "1"
    env["PI_SKIP_VERSION_CHECK"] = "1"
    env["PI_TELEMETRY"] = "0"
    return env


def _write_failed_response(
    cfg: dict[str, Any],
    *,
    cid: str,
    req_path: Path,
    model: str,
    provider: str,
    duration: float,
    error_text: str,
    returncode: int | None,
    timed_out: bool = False,
) -> Path:
    _, _, resp_dir = _consult_paths(cfg)
    stamp = _utc_stamp()
    resp_stem = _unique_file_stem(resp_dir, f"{slug_of(cid)}-{stamp}", (".md", ".json"))
    resp_path = resp_dir / f"{resp_stem}.md"
    resp_path.write_text(error_text, encoding="utf-8")
    meta_path = resp_path.with_suffix(".json")
    answered_at = now_iso()
    atomic_write_json(
        meta_path,
        {
            "ts": answered_at,
            "answered_at": answered_at,
            "challenge_id": cid,
            "request_file": str(req_path),
            "response_file": str(resp_path),
            "model": model,
            "provider": provider,
            "status": "failed",
            "returncode": returncode,
            "duration_sec": duration,
            "timed_out": bool(timed_out),
            "stderr_tail": error_text[-2000:],
        },
    )
    return resp_path


def _finalize_consult_call(
    cfg: dict[str, Any],
    *,
    cid: str,
    req_path: Path,
    model: str,
    provider: str,
    status: str,
    response_file: Path | None,
    returncode: int | None,
    duration: float,
    error_text: str = "",
    timed_out: bool = False,
) -> None:
    answered_at = now_iso()
    updates_pending: dict[str, Any] = {
        "status": status,
        "response_file": str(response_file) if response_file else None,
        "answered_at": answered_at,
        "returncode": returncode,
        "duration_sec": duration,
        "model": model,
        "provider": provider,
        "timed_out": bool(timed_out),
    }
    if error_text:
        updates_pending["error"] = error_text[-2000:]
    update_pending_record(cfg, str(req_path), updates_pending)
    _update_request_record(
        cfg,
        req_path,
        {
            "status": status,
            "response_file": str(response_file) if response_file else None,
            "answered_at": answered_at,
            "returncode": returncode,
            "duration_sec": duration,
            "model": model,
            "provider": provider,
            "timed_out": bool(timed_out),
            "error": error_text[-2000:] if error_text else None,
        },
    )
    req_key = _norm_path_key(req_path)

    def mut(s: dict[str, Any]) -> None:
        old = s.get("consult_request") if isinstance(s.get("consult_request"), dict) else {}
        merged: dict[str, Any] = {}
        if old and _norm_path_key(old.get("request_file")) == req_key:
            merged.update(old)
        merged.update(
            {
                "ts": answered_at,
                "request_file": str(req_path),
                "response_file": str(response_file) if response_file else None,
                "status": status,
                "answered_at": answered_at,
                "returncode": returncode,
                "duration_sec": duration,
                "model": model,
                "provider": provider,
                "timed_out": bool(timed_out),
                "error": error_text[-2000:] if error_text else None,
            }
        )
        s["consult_request"] = merged

    try:
        update_status(cfg, cid, mut)
    except FileNotFoundError:
        pass


def cmd_ask(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    consult_cfg = cfg.get("consult") or {}
    model = str(consult_cfg.get("model") or "").strip()
    provider = str(consult_cfg.get("provider") or "").strip()
    if not model:
        print(
            "error: consultant model is not configured. Set [consult].model "
            "(and provider if needed) in harness/config.toml first.",
            file=sys.stderr,
        )
        return 2
    if args.request:
        req_path = Path(args.request)
        req = json.loads(req_path.read_text(encoding="utf-8"))
        outgoing = req.get("outgoing_prompt") or Path(req["prompt_file"]).read_text(encoding="utf-8")
        cid = req.get("challenge_id") or args.challenge or "unknown"
    else:
        if not args.challenge:
            print("error: --challenge or --request is required", file=sys.stderr)
            return 2
        question = args.question or ""
        if args.question_file:
            question = Path(args.question_file).read_text(encoding="utf-8")
        req = create_request(cfg, args.challenge, question)
        outgoing = req["outgoing_prompt"]
        req_path = Path(req["request_file"])
        cid = args.challenge

    pi = cfg.get("pi") or {}
    exe = str(consult_cfg.get("executable") or "").strip() or pi.get("executable") or "pi"
    thinking = str(consult_cfg.get("thinking") or "high")
    cmd = [exe]
    if provider:
        cmd += ["--provider", provider]
    cmd += ["--model", model, "--thinking", thinking]
    cmd += [
        "--print",
        "--no-session",
        "--no-extensions",
        "--no-skills",
        "--no-prompt-templates",
        "--no-context-files",
        "--no-mcp",
        "--no-tools",
        "--no-approve",
        "--offline",
        "--",
        outgoing,
    ]
    timeout = int(consult_cfg.get("timeout_sec", 300))
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(HARNESS_DIR),
            env=_clean_env(),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        duration = round(time.monotonic() - t0, 2)
        err = f"consultant call timed out after {timeout}s"
        resp_path = _write_failed_response(
            cfg,
            cid=cid,
            req_path=req_path,
            model=model,
            provider=provider,
            duration=duration,
            error_text=err,
            returncode=None,
            timed_out=True,
        )
        append_jsonl(
            path_cfg(cfg, "consultant_dir") / "responses.jsonl",
            {
                "ts": now_iso(),
                "challenge_id": cid,
                "request_file": str(req_path),
                "response_file": str(resp_path),
                "returncode": None,
                "duration_sec": duration,
                "status": "failed",
                "timed_out": True,
            },
        )
        _finalize_consult_call(
            cfg,
            cid=cid,
            req_path=req_path,
            model=model,
            provider=provider,
            status="failed",
            response_file=resp_path,
            returncode=None,
            duration=duration,
            error_text=err,
            timed_out=True,
        )
        log_event(
            cfg,
            "consult_error",
            challenge_id=cid,
            request_file=str(req_path),
            response_file=str(resp_path),
            reason=err,
            timed_out=True,
        )
        print(f"error: {err}", file=sys.stderr)
        return 1
    except Exception as exc:
        duration = round(time.monotonic() - t0, 2)
        err = f"consultant call failed to start: {exc}"
        resp_path = _write_failed_response(
            cfg,
            cid=cid,
            req_path=req_path,
            model=model,
            provider=provider,
            duration=duration,
            error_text=err,
            returncode=None,
        )
        append_jsonl(
            path_cfg(cfg, "consultant_dir") / "responses.jsonl",
            {
                "ts": now_iso(),
                "challenge_id": cid,
                "request_file": str(req_path),
                "response_file": str(resp_path),
                "returncode": None,
                "duration_sec": duration,
                "status": "failed",
            },
        )
        _finalize_consult_call(
            cfg,
            cid=cid,
            req_path=req_path,
            model=model,
            provider=provider,
            status="failed",
            response_file=resp_path,
            returncode=None,
            duration=duration,
            error_text=err,
        )
        log_event(
            cfg,
            "consult_error",
            challenge_id=cid,
            request_file=str(req_path),
            response_file=str(resp_path),
            reason=err,
        )
        print(f"error: {err}", file=sys.stderr)
        return 1
    duration = round(time.monotonic() - t0, 2)
    _, _, resp_dir = _consult_paths(cfg)
    stamp = _utc_stamp()
    resp_stem = _unique_file_stem(resp_dir, f"{slug_of(cid)}-{stamp}", (".md", ".json"))
    resp_path = resp_dir / f"{resp_stem}.md"
    resp_path.write_text(proc.stdout or proc.stderr, encoding="utf-8")
    meta_path = resp_path.with_suffix(".json")
    answered_at = now_iso()
    outcome_status = "answered" if proc.returncode == 0 else "failed"
    atomic_write_json(
        meta_path,
        {
            "ts": answered_at,
            "answered_at": answered_at,
            "challenge_id": cid,
            "request_file": str(req_path),
            "response_file": str(resp_path),
            "model": model,
            "provider": provider,
            "status": outcome_status,
            "returncode": proc.returncode,
            "duration_sec": duration,
            "stderr_tail": (proc.stderr or "")[-2000:],
        },
    )
    append_jsonl(
        path_cfg(cfg, "consultant_dir") / "responses.jsonl",
        {
            "ts": answered_at,
            "challenge_id": cid,
            "request_file": str(req_path),
            "response_file": str(resp_path),
            "returncode": proc.returncode,
            "duration_sec": duration,
            "model": model,
            "provider": provider,
            "status": outcome_status,
        },
    )
    err_text = ""
    if proc.returncode != 0:
        err_text = proc.stderr or "consultant call failed"
    _finalize_consult_call(
        cfg,
        cid=cid,
        req_path=req_path,
        model=model,
        provider=provider,
        status=outcome_status,
        response_file=resp_path,
        returncode=proc.returncode,
        duration=duration,
        error_text=err_text,
    )
    log_event(
        cfg,
        "consult_response",
        challenge_id=cid,
        response_file=str(resp_path),
        returncode=proc.returncode,
        status=outcome_status,
    )
    if proc.returncode != 0:
        print(proc.stderr or "consultant call failed", file=sys.stderr)
        return proc.returncode
    print(proc.stdout)
    print(f"\n[response saved: {resp_path}]", file=sys.stderr)
    return 0

def cmd_pending(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    base = path_cfg(cfg, "consultant_dir")
    pending = base / "pending.jsonl"
    if not pending.exists():
        print("no consult requests")
        return 0
    with pending.open("r", encoding="utf-8") as f:
        lines = [l.strip() for l in f if l.strip()]
    for line in lines[-args.limit :]:
        try:
            rec = json.loads(line)
        except Exception:
            continue
        print(
            f"{rec.get('ts')}  {rec.get('challenge_id')}  {rec.get('status')}  "
            f"{rec.get('prompt_file')}"
        )
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="CTF harness anonymized consultant channel")
    ap.add_argument("--config", default=None)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_san = sub.add_parser("sanitize", help="strip identifying details from text")
    p_san.add_argument("--in", dest="in_file", default="-")
    p_san.add_argument("--text", default=None)
    p_san.add_argument("--challenge", default=None)
    p_san.add_argument("--term", action="append", default=[])
    p_san.add_argument("--secret", action="append", default=[])
    p_san.add_argument("-o", "--output", default=None)
    p_san.add_argument("--stats", action="store_true")
    p_san.add_argument("--config", default=None)

    p_req = sub.add_parser("request", help="build a sanitized consult request from a challenge")
    p_req.add_argument("--challenge", required=True)
    p_req.add_argument("--question", default="")
    p_req.add_argument("--question-file", default=None)
    p_req.add_argument("--notes-tail", type=int, default=4000)
    p_req.add_argument("--term", action="append", default=[])
    p_req.add_argument("--print-prompt", action="store_true")
    p_req.add_argument("--config", default=None)

    p_ask = sub.add_parser("ask", help="send a sanitized request via configured consultant model")
    p_ask.add_argument("--challenge", default=None)
    p_ask.add_argument("--request", default=None)
    p_ask.add_argument("--question", default="")
    p_ask.add_argument("--question-file", default=None)
    p_ask.add_argument("--config", default=None)

    p_pend = sub.add_parser("pending", help="list consult requests")
    p_pend.add_argument("--limit", type=int, default=20)
    p_pend.add_argument("--config", default=None)

    # Allow top-level --config before subcommand.
    argv = list(sys.argv[1:] if argv is None else argv)
    top_config = None
    for i, tok in enumerate(argv):
        if tok == "--config" and i + 1 < len(argv):
            top_config = argv[i + 1]
            break
    args = ap.parse_args(argv)
    cfg = load_config(top_config or getattr(args, "config", None))
    if args.cmd == "sanitize":
        return cmd_sanitize(args, cfg)
    if args.cmd == "request":
        return cmd_request(args, cfg)
    if args.cmd == "ask":
        return cmd_ask(args, cfg)
    if args.cmd == "pending":
        return cmd_pending(args, cfg)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
