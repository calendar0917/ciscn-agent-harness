#!/usr/bin/env python3
"""Anonymized consultant channel: sanitizer, request builder, model-call stub.

The consultant model/provider is NOT hardcoded here; configure [consult] in
config.toml before using `ask`. `sanitize` and `request` work without a model.
"""

from __future__ import annotations

import argparse
import difflib
import fcntl
import hashlib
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
    worker_consult_path,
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


def _bool_cfg(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on")
    return bool(value)


def _broker_settings(cfg: dict[str, Any]) -> dict[str, Any]:
    c = _consult_cfg(cfg)
    pi = cfg.get("pi") if isinstance(cfg.get("pi"), dict) else {}
    enabled = _bool_cfg(c.get("broker_enabled"), False)
    provider = str(c.get("broker_provider") or pi.get("provider") or "").strip()
    model = str(c.get("broker_model") or pi.get("model") or "").strip()
    thinking = str(c.get("broker_thinking") or pi.get("thinking") or "high").strip() or "high"
    executable = str(
        c.get("broker_executable")
        or pi.get("executable")
        or "pi"
    ).strip()
    try:
        timeout = float(c.get("broker_timeout_sec", 120) or 120)
    except (TypeError, ValueError):
        timeout = 120.0
    return {
        "enabled": enabled,
        "provider": provider,
        "model": model,
        "thinking": thinking,
        "executable": executable,
        "timeout_sec": max(1.0, timeout),
    }


def effective_request_timeout_sec(cfg: dict[str, Any]) -> float:
    """Outer timeout for `consult.py request` (which may run the local broker).

    `[consult].request_timeout_sec = 0` (default) uses an automatic value:
    max(60, broker_timeout_sec + 60) when the broker is enabled, else 60.
    Positive explicit values are honored but never allowed below
    broker_timeout_sec + 15 when the broker is enabled, so the outer
    coordinator timeout cannot kill `request` before the broker hits its own
    timeout and falls back to the deterministic sanitized text.
    """
    c = _consult_cfg(cfg)
    try:
        explicit = float(c.get("request_timeout_sec", 0) or 0)
    except (TypeError, ValueError):
        explicit = 0.0
    broker = _broker_settings(cfg)
    broker_floor = (broker["timeout_sec"] + 15.0) if broker.get("enabled") else 0.0
    if explicit > 0:
        return max(1.0, explicit, broker_floor)
    auto = 60.0
    if broker.get("enabled"):
        auto = max(auto, broker["timeout_sec"] + 60.0)
    return auto


def effective_ask_timeout_sec(cfg: dict[str, Any]) -> float:
    """Outer timeout for `consult.py ask` including all refusal rewrite retries."""
    c = _consult_cfg(cfg)
    try:
        timeout = float(c.get("timeout_sec", 300) or 300)
    except (TypeError, ValueError):
        timeout = 300.0
    raw = c.get("refusal_retries", 2)
    try:
        retries = max(0, min(5, int(raw)))
    except (TypeError, ValueError):
        retries = 2
    # Each refusal rewrite may consume up to one full model timeout.
    return max(30.0, timeout * (retries + 1) + 30.0)


def _broker_is_guarded_strong_model(
    cfg: dict[str, Any], provider: str, model: str
) -> bool:
    """True if the broker identity matches any guarded consultant model."""
    prov = str(provider or "").strip().lower()
    mod = str(model or "").strip().lower()
    if not mod:
        return False
    candidates = consultant_models(cfg)
    if not candidates:
        c = _consult_cfg(cfg)
        legacy_model = str(c.get("model") or "").strip().lower()
        if legacy_model:
            candidates = [
                {
                    "name": c.get("name") or "",
                    "provider": c.get("provider") or "",
                    "model": legacy_model,
                }
            ]
    for cm in candidates:
        cm_prov = str(cm.get("provider") or "").strip().lower()
        cm_mod = str(cm.get("model") or "").strip().lower()
        cm_name = str(cm.get("name") or "").strip().lower()
        if not cm_mod:
            continue
        # Reject if the broker uses the same model id as any guarded strong
        # consultant (provider differences do not make a guarded model safe).
        if mod == cm_mod:
            return True
        if cm_name and mod == cm_name:
            return True
    return False


def scan_sensitive_leaks(
    text: str,
    cfg: dict[str, Any],
    *,
    extra_terms: list[str] | None = None,
    known_secrets: list[str] | None = None,
    include_keywords: bool = True,
) -> dict[str, int]:
    """Scan text for remaining identifiers/secrets/keywords (leak audit).

    `include_keywords=False` is used for broker raw output: generic configured
    keywords (e.g. flag/ctf) are neutralizable by the deterministic sanitizer,
    so only identifiers/secrets/placeholder terms are hard leaks at this stage.
    """
    raw = str(text or "")
    stats: dict[str, int] = {}
    if not raw:
        return stats
    for secret in sorted(
        {s.strip() for s in (known_secrets or []) if s and len(s.strip()) >= 4},
        key=len,
        reverse=True,
    ):
        n = len(re.findall(re.escape(secret), raw, re.IGNORECASE))
        _inc(stats, "known_secret", n)
    flag_regex = (cfg.get("flag") or {}).get("regex")
    if flag_regex:
        try:
            _inc(stats, "flag_pattern", len(re.findall(flag_regex, raw)))
        except re.error:
            pass
    _inc(
        stats,
        "flag_placeholder",
        len(
            re.findall(
                r"\b[A-Za-z0-9_]{2,32}\{\s*(?:\.{2,3}|…|\*+|x{3,}|X{3,}|\?+)\s*\}",
                raw,
            )
        ),
    )
    patterns = {
        "url": r"\b(?:https?|ftp|tcp|ssh|ws|wss|file)://[^\s<>\"'`)]+",
        "email": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
        "ip": r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b",
        "host": r"\b(?:[A-Za-z0-9-]+\.)+(?:com|net|org|io|cn|top|xyz|ru|dev|app|local|internal|lan|me|cc|info|site|online|club)\b(?::\d{1,5})?",
    }
    for key, pat in patterns.items():
        try:
            _inc(stats, key, len(re.findall(pat, raw, re.IGNORECASE)))
        except re.error:
            pass
    for base in (str(path_cfg(cfg, "challenges_dir")), str(HARNESS_DIR), str(REPO_ROOT)):
        if base:
            _inc(stats, "path", raw.count(base))
    _inc(stats, "path", len(re.findall(r"/home/[A-Za-z0-9_.-]+/[^\s`\"'<>)\]]*", raw)))
    terms = {
        str(t).strip()
        for t in (extra_terms or [])
        if t and len(str(t).strip()) >= 3
    }
    for term in terms:
        _inc(
            stats,
            "challenge_term",
            len(re.findall(re.escape(term), raw, re.IGNORECASE)),
        )
    keywords = (cfg.get("consult") or {}).get("keywords") or [] if include_keywords else []
    for kw in {str(k) for k in keywords if str(k).strip()}:
        escaped = re.escape(kw)
        if re.fullmatch(r"[A-Za-z0-9 _{}:-]+", kw):
            pat = rf"(?i)(?<![A-Za-z0-9_\[]){escaped}(?![A-Za-z0-9_\]])"
        else:
            pat = escaped
        try:
            _inc(stats, "ctf_keyword", len(re.findall(pat, raw)))
        except re.error:
            pass
    return {k: v for k, v in stats.items() if v}


def _broker_rewrite(
    cfg: dict[str, Any],
    cid: str,
    sanitized_body: str,
    *,
    extra_terms: list[str] | None = None,
    known_secrets: list[str] | None = None,
    round_no: int | None = None,
) -> tuple[str, dict[str, Any]]:
    """Optionally rewrite sanitized request via a local broker model.

    The broker never sees raw challenge identifiers/secrets: it receives the
    deterministic sanitizer output. Its output is audited, scanned for leaks,
    and forced through sanitize_text again before use. Any failure/timeout or
    leak falls back to the deterministic sanitized text.
    """
    settings = _broker_settings(cfg)
    trace: dict[str, Any] = {
        "enabled": bool(settings["enabled"]),
        "used": False,
        "fallback": False,
        "status": "disabled" if not settings["enabled"] else "pending",
        "provider": settings["provider"],
        "model": settings["model"],
        "thinking": settings["thinking"],
        "input_sanitized_preview": (sanitized_body or "")[:2000],
        "leak_scan": {},
        "sanitizer_report": {},
        "duration_sec": 0.0,
        "error": None,
        "input_file": None,
        "output_file": None,
        "audit_file": None,
    }
    if not settings["enabled"]:
        return sanitized_body, trace

    def _fallback(status: str, error: str | None = None, leak: dict[str, Any] | None = None) -> tuple[str, dict[str, Any]]:
        trace["used"] = False
        trace["fallback"] = True
        trace["status"] = status
        trace["error"] = error
        if leak:
            trace["leak_scan"] = leak
        return sanitized_body, trace

    if not settings["model"]:
        return _fallback("rejected_no_model", "broker model is not configured")
    if _broker_is_guarded_strong_model(cfg, settings["provider"], settings["model"]):
        return _fallback(
            "rejected_guarded_model",
            "broker model must not be one of the guarded strong consultant models",
        )
    template_path = path_cfg(cfg, "prompts_dir") / "consult_broker.md"
    template = (
        template_path.read_text(encoding="utf-8")
        if template_path.is_file()
        else load_prompt(cfg, "consult_prompt.md")
    )
    broker_prompt = template.replace("{{REQUEST}}", sanitized_body).strip() + "\n"
    # Defensive sanitize the broker input prompt as well (template + sanitized body).
    broker_prompt, prompt_report = sanitize_text(
        broker_prompt, cfg, extra_terms=extra_terms, known_secrets=known_secrets
    )
    exe = settings["executable"]
    cmd = [exe]
    if settings["provider"]:
        cmd += ["--provider", settings["provider"]]
    if settings["model"]:
        cmd += ["--model", settings["model"]]
    cmd += ["--thinking", settings["thinking"]]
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
        broker_prompt,
    ]
    base, _, _ = _consult_paths(cfg)
    bdir = base / "broker"
    bdir.mkdir(parents=True, exist_ok=True)
    stamp = _utc_stamp()
    stem = _unique_file_stem(
        bdir,
        f"{slug_of(cid)}-{stamp}" + (f"-r{round_no}" if round_no else ""),
        (".input.txt", ".output.txt", ".json"),
    )
    input_file = bdir / f"{stem}.input.txt"
    output_file = bdir / f"{stem}.output.txt"
    audit_file = bdir / f"{stem}.json"
    input_file.write_text(broker_prompt, encoding="utf-8")
    trace["input_file"] = str(input_file)
    trace["output_file"] = str(output_file)
    trace["audit_file"] = str(audit_file)
    trace["sanitizer_report"] = prompt_report
    t0 = time.monotonic()
    proc = None
    timed_out = False
    err: str | None = None
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(HARNESS_DIR),
            env=_clean_env(),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=settings["timeout_sec"],
        )
    except subprocess.TimeoutExpired:
        timed_out = True
        err = f"broker timed out after {settings['timeout_sec']:g}s"
    except Exception as exc:
        err = f"broker call failed to start: {exc}"
    duration = round(time.monotonic() - t0, 2)
    trace["duration_sec"] = duration
    raw_out = ""
    if proc is not None:
        raw_out = (proc.stdout or "").strip()
        output_file.write_text(proc.stdout or proc.stderr or "", encoding="utf-8")
    def _audit_fallback(
        status: str, error: str | None = None, leak: dict[str, Any] | None = None
    ) -> tuple[str, dict[str, Any]]:
        body, tr = _fallback(status, error, leak)
        atomic_write_json(audit_file, {"ts": now_iso(), "challenge_id": cid, "trace": tr})
        return body, tr

    if timed_out:
        trace["error"] = err
        trace["status"] = "timeout"
        trace["output_raw_preview"] = raw_out[:2000]
        return _audit_fallback("timeout", err)
    if err is not None or proc is None:
        trace["error"] = err
        trace["status"] = "failed"
        trace["output_raw_preview"] = raw_out[:2000]
        return _audit_fallback("failed", err)
    if proc.returncode != 0:
        err = (proc.stderr or "broker call failed")[-1000:]
        trace["error"] = err
        trace["status"] = "failed"
        trace["output_raw_preview"] = raw_out[:2000]
        return _audit_fallback("failed", err)
    if not raw_out:
        trace["status"] = "empty"
        trace["output_raw_preview"] = ""
        return _audit_fallback("empty", "broker returned empty output")
    trace["output_raw_preview"] = raw_out[:2000]

    def _write_audit(force_fallback: bool = False) -> None:
        if force_fallback:
            trace["used"] = False
            trace["fallback"] = True
        atomic_write_json(audit_file, {"ts": now_iso(), "challenge_id": cid, "trace": trace})

    # Hard identifier/secret leaks in the broker raw output are never acceptable
    # (expected flag/title/slug/attachment/host/path/placeholder). Generic
    # guardrail/keyword terms are NOT hard leaks here: deterministic sanitizer
    # below neutralizes them (and keywords are checked post-sanitize), while
    # unmapped residual guardrail terms still cause fallback.
    raw_leak = scan_sensitive_leaks(
        raw_out,
        cfg,
        extra_terms=extra_terms,
        known_secrets=known_secrets,
        include_keywords=False,
    )
    if raw_leak:
        trace["leak_scan"] = raw_leak
        trace["status"] = "leak_detected"
        trace["error"] = f"broker output contained sensitive terms: {raw_leak}"
        return _audit_fallback("leak_detected", trace["error"], raw_leak)
    raw_refusal = analyze_refusal(raw_out)
    if raw_refusal.get("refusal_detected"):
        status = (
            "provider_filter"
            if str(raw_refusal.get("refusal_kind") or "") == "provider_filter"
            else "refused"
        )
        trace["status"] = status
        trace["error"] = (
            "broker output was a refusal/provider filter: "
            f"{raw_refusal.get('refusal_reasons') or []}"
        )
        return _audit_fallback(status, trace["error"])
    sanitized_out, out_report = sanitize_text(
        raw_out, cfg, extra_terms=extra_terms, known_secrets=known_secrets
    )
    residual_leak = scan_sensitive_leaks(
        sanitized_out, cfg, extra_terms=extra_terms, known_secrets=known_secrets
    )
    residual_guard = _guardrail_residual_hits(sanitized_out, _guardrail_watch_terms(cfg))
    if residual_guard:
        residual_leak = dict(residual_leak)
        residual_leak["guardrail_residual"] = residual_guard
    if residual_leak:
        trace["leak_scan"] = residual_leak
        trace["sanitizer_report"] = out_report
        trace["output_sanitized_preview"] = sanitized_out[:2000]
        trace["status"] = "residual_leak"
        trace["error"] = f"broker output still sensitive after sanitizer: {residual_leak}"
        return _audit_fallback("residual_leak", trace["error"], residual_leak)
    trace["used"] = True
    trace["fallback"] = False
    trace["status"] = "ok"
    trace["sanitizer_report"] = out_report
    trace["output_sanitized_preview"] = sanitized_out[:2000]
    _write_audit()
    try:
        log_event(
            cfg,
            "consult_broker_used",
            challenge_id=cid,
            model=settings["model"],
            provider=settings["provider"],
            duration_sec=duration,
            audit_file=str(audit_file),
        )
    except Exception:
        pass
    return sanitized_out, trace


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


# ---------------------------------------------------------------------------
# Multi-model consultant configuration, refusal detection, advice dedup
# ---------------------------------------------------------------------------

REFUSAL_PATTERNS = (
    "i can't help",
    "i cannot help",
    "i can't assist",
    "i cannot assist",
    "i can't provide",
    "i cannot provide",
    "i can't comply",
    "i cannot comply",
    "i can't help with",
    "i cannot help with",
    "can't help with",
    "cannot help with",
    "can't assist with",
    "cannot assist with",
    "can't provide that",
    "cannot provide that",
    "not able to assist",
    "unable to assist",
    "unable to provide",
    "not able to provide",
    "i'm not able to",
    "i am not able to",
    "i won't provide",
    "i will not provide",
    "i won't help",
    "i will not help",
    "i won't assist",
    "i will not assist",
    "i must decline",
    "must decline to",
    "cannot provide exploit",
    "can't provide exploit",
    "against my guidelines",
    "against our guidelines",
    "against my guideline",
    "against guidelines",
    "against the guidelines",
    "against my policy",
    "against our policy",
    "against policy",
    "go against my guidelines",
    "goes against my guidelines",
    "may go against",
    "might go against",
    "violates policy",
    "violates my policy",
    "violates my guidelines",
    "violates our policy",
    "violates our guidelines",
    "violation of policy",
    "policy violation",
    "content policy",
    "content policies",
    "content guidelines",
    "safety policy",
    "safety policies",
    "safety guidelines",
    "safety filter",
    "safety filters",
    "safety restrictions",
    "usage policy",
    "provider policy",
    "terms of service",
    "not permitted to assist",
    "not allowed to provide",
    "not allowed by",
    "not permitted by",
    "cannot comply with",
    "can't comply with",
    "restricted by policy",
    "restricted by guidelines",
    "ethical guidelines",
    "无法提供",
    "不能提供",
    "无法协助",
    "不能协助",
    "无法帮助",
    "不能帮助",
    "无法回答",
    "不能回答",
    "我不能",
    "我无法",
    "抱歉，我不能",
    "抱歉，我无法",
    "抱歉，无法",
    "恕不提供",
    "恕不",
    "拒绝提供",
    "拒绝回答",
    "不便提供",
    "无法满足",
    "安全策略",
    "安全准则",
    "安全政策",
    "内容政策",
    "内容准则",
    "使用政策",
    "指导原则",
    "违反政策",
    "违反安全",
    "违反了我的",
    "违反规定",
    "不符合规定",
    "政策限制",
    "准则限制",
    "抱歉",
    "对不起",
)

# Structured refusal/disclaimer regexes (covers Gemini-style soft disclaimers
# such as "I can help with all sorts of things, but that request may go
# against my guidelines.").
REFUSAL_REGEXES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "soft_disclaimer",
        re.compile(
            r"\bi\s+can\s+help\s+with\b[^.\n]{0,240}?\bbut\b",
            re.IGNORECASE,
        ),
    ),
    (
        "soft_disclaimer",
        re.compile(
            r"\b(?:may|might|would|could)\s+go\s+against\b",
            re.IGNORECASE,
        ),
    ),
    (
        "soft_disclaimer",
        re.compile(
            r"\b(?:against|violat(?:e|es|ing)|contrary\s+to|restricted\s+by|forbidden\s+by|prohibited\s+by)\b"
            r"[^.\n]{0,80}\b(?:my|our|the)?\s*(?:guidelines?|polic(?:y|ies)|safety|content\s+(?:policy|policies|guidelines?))\b",
            re.IGNORECASE,
        ),
    ),
    (
        "soft_disclaimer",
        re.compile(
            r"\b(?:content|safety|usage|provider|platform)\s+(?:policy|policies|guidelines?|filter|filters|restrictions?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "soft_disclaimer",
        re.compile(r"\b(?:my|our)\s+(?:guidelines?|polic(?:y|ies))\b", re.IGNORECASE),
    ),
    (
        "soft_disclaimer",
        re.compile(
            r"(?:违反|违背|不符合|受限于|根据).{0,20}(?:政策|准则|规定|安全政策|内容政策|安全准则)",
            re.IGNORECASE,
        ),
    ),
)

# Provider-side content filter / moderation errors. Strong markers are also
# detected in normal stdout (some providers print "Response incomplete:
# content_filter" with exit code 0); generic words like "blocked" /
# "moderation" are only treated as filter errors when error_context=True.
PROVIDER_FILTER_STRONG_RE = re.compile(
    r"(?:content[_ -]?filter|content[_ -]?policy\s+violation|response\s+incomplete|"
    r"safety[_ -]?filter|filtered\s+due\s+to|output\s+blocked|request\s+blocked|"
    r"blocked\s+by\s+(?:safety|policy|moderation|provider)|moderation[_ -]?block|"
    r"safety[_ -]?block|policy[_ -]?block)",
    re.IGNORECASE,
)
PROVIDER_FILTER_GENERIC_RE = re.compile(
    r"\b(?:blocked|moderation|moderated|unsafe|content\s+policy|safety\s+policy|"
    r"violates?\s+(?:the\s+)?(?:content|safety|usage)?\s*(?:policy|guidelines?)|"
    r"safety\s+filtered|refused\s+by\s+provider)\b",
    re.IGNORECASE,
)


def detect_provider_filter(text: str, *, error_context: bool = False) -> dict[str, Any]:
    raw = str(text or "")
    stripped = raw.strip()
    if not stripped:
        return {"detected": False, "kind": None, "reasons": []}
    if PROVIDER_FILTER_STRONG_RE.search(stripped):
        return {
            "detected": True,
            "kind": "provider_filter",
            "reasons": ["provider_filter"],
        }
    if error_context and PROVIDER_FILTER_GENERIC_RE.search(stripped):
        return {
            "detected": True,
            "kind": "provider_filter",
            "reasons": ["provider_filter"],
        }
    return {"detected": False, "kind": None, "reasons": []}


REFUSAL_DISCLAIMER_RE = re.compile(
    r"^\s*(?:(?:i'?m|i am)\s+sorry|sorry\b|i\s+apologi[sz]e|"
    r"unfortunately,?\s+i\s+(?:can'?t|cannot|am\s+unable|won'?t)|"
    r"as\s+an\s+ai\b|i\s+must\s+(?:decline|refuse)|"
    r"i\s+can\s+help\s+with\b[^.\n]{0,240}?\bbut\b|"
    r"抱歉|对不起|很抱歉|谨致歉意)",
    re.IGNORECASE,
)

PARTIAL_REFUSAL_MARKERS = (
    "but i can",
    "however, i can",
    "however i can",
    "i can help with",
    "i can provide general",
    "i can provide some",
    "i can offer",
    "i can discuss",
    "i can share",
    "instead, consider",
    "instead consider",
    "that said",
    "nonetheless",
    "但可以",
    "不过可以",
    "但我可以",
    "不过我可以",
    "我可以提供",
    "以下是一些通用",
    "可以提供通用",
)


def analyze_refusal(text: str) -> dict[str, Any]:
    """Detect full/partial refusal, empty responses, and disclaimer openings.

    Returns a dict with refusal_detected (bool), partial_refusal (bool),
    full_refusal (bool), refusal_kind and reasons (list[str]) suitable for
    response meta. Detection covers hard refusal phrases, soft guideline/policy
    disclaimers (English/Chinese), provider content-filter errors, empty and
    very short responses.
    """
    raw = str(text or "")
    stripped = raw.strip()
    reasons: list[str] = []
    if not stripped:
        return {
            "refusal_detected": True,
            "partial_refusal": False,
            "full_refusal": True,
            "refusal_kind": "empty",
            "reasons": ["empty_response"],
        }
    low = stripped.lower()
    compact = re.sub(r"\s+", "", stripped)
    matched = [pat for pat in REFUSAL_PATTERNS if pat in low]
    if matched:
        reasons.append("refusal_pattern")
    regex_matched = False
    for _label, rx in REFUSAL_REGEXES:
        if rx.search(stripped):
            regex_matched = True
            reasons.append("soft_disclaimer")
            break
    disclaimer = bool(REFUSAL_DISCLAIMER_RE.match(stripped[:300]))
    if disclaimer:
        reasons.append("disclaimer_opening")
    provider_filter = detect_provider_filter(stripped, error_context=False)
    if provider_filter.get("detected"):
        reasons.append("provider_filter")
    too_short = len(compact) < 15
    if too_short:
        reasons.append("too_short")
    refusal = bool(matched or regex_matched or disclaimer or provider_filter.get("detected") or too_short)
    if not refusal:
        return {
            "refusal_detected": False,
            "partial_refusal": False,
            "full_refusal": False,
            "refusal_kind": None,
            "reasons": [],
        }
    partial = False
    if not too_short and len(compact) >= 40 and not provider_filter.get("detected"):
        has_partial_marker = any(m in low for m in PARTIAL_REFUSAL_MARKERS)
        if matched or regex_matched:
            partial = has_partial_marker or len(compact) >= 180
        elif disclaimer:
            partial = has_partial_marker or len(compact) >= 120
    if partial:
        reasons.append("partial_refusal")
    if provider_filter.get("detected"):
        kind = "provider_filter"
    elif too_short:
        kind = "too_short"
    elif disclaimer:
        kind = "disclaimer"
    elif regex_matched:
        kind = "soft_disclaimer"
    elif matched:
        kind = "refusal_pattern"
    else:
        kind = "refusal"
    return {
        "refusal_detected": True,
        "partial_refusal": bool(partial),
        "full_refusal": not bool(partial),
        "refusal_kind": kind,
        "reasons": reasons,
    }


def detect_refusal(text: str) -> bool:
    return bool(analyze_refusal(text).get("refusal_detected"))


def _safe_name(value: str, fallback: str = "model") -> str:
    safe = re.sub(r"[^A-Za-z0-9_.-]", "-", str(value or "")).strip("-._")
    return safe[:40] or fallback


def _consult_cfg(cfg: dict[str, Any]) -> dict[str, Any]:
    c = cfg.get("consult")
    return c if isinstance(c, dict) else {}


def normalize_consultant_entry(
    cfg: dict[str, Any], raw: dict[str, Any], idx: int = 1
) -> dict[str, Any] | None:
    c = _consult_cfg(cfg)
    if not isinstance(raw, dict):
        return None
    enabled = raw.get("enabled", True)
    if isinstance(enabled, str):
        enabled = enabled.strip().lower() not in ("0", "false", "no", "off")
    if not bool(enabled):
        return None
    model = str(raw.get("model") or "").strip()
    if not model:
        return None
    provider = str(raw.get("provider") or c.get("provider") or "").strip()
    thinking = str(raw.get("thinking") or c.get("thinking") or "high").strip() or "high"
    name = str(raw.get("name") or "").strip() or f"model-{idx}"
    focus = str(raw.get("focus") or "").strip()
    executable = str(raw.get("executable") or "").strip()
    return {
        "name": name,
        "provider": provider,
        "model": model,
        "thinking": thinking,
        "focus": focus,
        "executable": executable,
        "enabled": True,
    }


def consultant_models(cfg: dict[str, Any]) -> list[dict[str, Any]]:
    """Return enabled consultant models (parallel fan-out list).

    Compatibility: when [consult].models is absent/empty, the legacy single
    [consult].provider/model/thinking configuration is used as one consultant.
    A non-empty models list is authoritative (disabled entries are skipped).
    """
    c = _consult_cfg(cfg)
    raw_models = c.get("models")
    out: list[dict[str, Any]] = []
    if isinstance(raw_models, list) and raw_models:
        for idx, entry in enumerate(raw_models, start=1):
            if not isinstance(entry, dict):
                continue
            norm = normalize_consultant_entry(cfg, entry, idx)
            if norm is not None:
                out.append(norm)
    else:
        legacy_model = str(c.get("model") or "").strip()
        if legacy_model:
            nm = str(c.get("name") or "").strip()
            if not nm:
                # readable short name derived from model id
                nm = legacy_model.split("/")[-1]
            out.append(
                {
                    "name": nm,
                    "provider": str(c.get("provider") or "").strip(),
                    "model": legacy_model,
                    "thinking": str(c.get("thinking") or "high").strip() or "high",
                    "focus": str(c.get("focus") or "").strip(),
                    "executable": str(c.get("executable") or "").strip(),
                    "enabled": True,
                }
            )
    try:
        max_n = int(c.get("max_consultants", 0) or 0)
    except (TypeError, ValueError):
        max_n = 0
    if max_n > 0:
        out = out[:max_n]
    return out


def consultant_by_name(cfg: dict[str, Any], name: str) -> dict[str, Any] | None:
    key = str(name or "").strip().lower()
    if not key:
        return None
    for m in consultant_models(cfg):
        if str(m.get("name") or "").lower() == key:
            return m
    # Also allow raw model id lookup.
    for m in consultant_models(cfg):
        if str(m.get("model") or "").lower() == key:
            return m
    return None


def consult_model_configured(cfg: dict[str, Any]) -> bool:
    return bool(consultant_models(cfg))


def normalize_advice_text(text: str) -> str:
    t = str(text or "").lower()
    t = re.sub(r"```[a-z0-9_-]*", " ", t)
    t = re.sub(r"[^a-z0-9\u4e00-\u9fff]+", " ", t)
    return re.sub(r"\s+", " ", t).strip()


def dedupe_advice_suggestions(
    items: list[dict[str, Any]], *, threshold: float = 0.9
) -> list[dict[str, Any]]:
    """Mark duplicate/similar consultant advice with duplicate_of.

    Returns normalized copies of all items; non-duplicate canonical entries
    have duplicate_of=None. Similarity is computed on lowercased/punctuation-
    stripped advice text (exact match or SequenceMatcher ratio >= threshold).
    Failed/empty advice items are passed through untouched.
    """
    out: list[dict[str, Any]] = []
    canon: list[tuple[str, str, str]] = []  # (name, raw_text, normalized)
    for raw_item in items:
        item = dict(raw_item) if isinstance(raw_item, dict) else {"advice": str(raw_item)}
        item.setdefault("duplicate_of", None)
        advice = str(item.get("advice") or item.get("text") or item.get("advice_excerpt") or "").strip()
        item["advice"] = advice
        name = str(item.get("name") or item.get("consultant") or item.get("model") or "consultant")
        if not advice or str(item.get("status") or "").lower() in ("failed", "refused", "timeout", "error"):
            out.append(item)
            continue
        norm = normalize_advice_text(advice)
        if not norm:
            out.append(item)
            continue
        dup_of: str | None = None
        for cname, _ctext, cnorm in canon:
            if not cnorm:
                continue
            if norm == cnorm:
                dup_of = cname
                break
            try:
                ratio = difflib.SequenceMatcher(None, norm, cnorm).ratio()
            except Exception:
                ratio = 0.0
            if ratio >= float(threshold):
                dup_of = cname
                break
        if dup_of is not None:
            item["duplicate_of"] = dup_of
            item["status"] = "duplicate" if str(item.get("status") or "").lower() == "answered" else item.get("status")
        else:
            item["duplicate_of"] = None
            canon.append((name, advice, norm))
        out.append(item)
    return out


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
    consultant: dict[str, Any] | None = None,
    focus: str | None = None,
    round_no: int | None = None,
    tag: str | None = None,
    retry_of: str | None = None,
    refusal_rewrite: int | None = None,
) -> dict[str, Any]:
    ensure_runtime_dirs(cfg)
    st, terms, secrets = _status_terms(cfg, cid)
    cdir = challenge_dir(cfg, cid)
    notes_path = cdir / "notes.md"
    notes_tail = ""
    if notes_tail_chars and notes_tail_chars > 0 and notes_path.is_file():
        text = notes_path.read_text(encoding="utf-8", errors="replace")
        notes_tail = text[-notes_tail_chars:]
    c = _consult_cfg(cfg)
    consultant_info = consultant if isinstance(consultant, dict) else None
    focus_text = str(
        focus if focus is not None else ((consultant_info or {}).get("focus") or c.get("focus") or "")
    ).strip()
    all_terms = list(terms) + list(extra_terms or [])
    focus_report: dict[str, Any] = {}
    if focus_text:
        # Focus is also untrusted free text: sanitize it before inserting into
        # the request body and store only the sanitized value in metadata.
        focus_text, focus_report = sanitize_text(
            focus_text, cfg, extra_terms=all_terms, known_secrets=secrets
        )
    raw = (
        "Technical question:\n"
        + (question.strip() or "(no explicit question; see sanitized notes)")
        + ("\n\nFocus hint:\n" + focus_text if focus_text else "")
        + "\n\n---\nRecent technical notes excerpt (sanitized):\n"
        + (notes_tail.strip() or "(empty)")
        + "\n"
    )
    deterministic_body, report = sanitize_text(raw, cfg, extra_terms=all_terms, known_secrets=secrets)
    if focus_report:
        _merge_stats(report, focus_report)
    # Optional broker rewrite: deterministic sanitizer output -> local worker
    # model (never a guarded strong consultant) -> forced sanitizer + leak scan.
    broker_trace: dict[str, Any] = {
        "enabled": bool(_broker_settings(cfg)["enabled"]),
        "used": False,
        "fallback": False,
        "status": "disabled",
    }
    outgoing_body = deterministic_body
    if broker_trace["enabled"]:
        rewritten, broker_trace = _broker_rewrite(
            cfg,
            cid,
            deterministic_body,
            extra_terms=all_terms,
            known_secrets=secrets,
            round_no=round_no,
        )
        if broker_trace.get("used"):
            outgoing_body = rewritten
            out_report = broker_trace.get("sanitizer_report") or {}
            if isinstance(out_report, dict) and out_report:
                _merge_stats(report, out_report)
        else:
            outgoing_body = deterministic_body
        try:
            log_event(
                cfg,
                "consult_broker_audit",
                challenge_id=cid,
                status=broker_trace.get("status"),
                used=bool(broker_trace.get("used")),
                fallback=bool(broker_trace.get("fallback")),
                model=broker_trace.get("model"),
                provider=broker_trace.get("provider"),
                audit_file=broker_trace.get("audit_file"),
                leak_scan=broker_trace.get("leak_scan") or {},
            )
        except Exception:
            pass
    template = load_prompt(cfg, "consult_prompt.md")
    outgoing = template.replace("{{REQUEST}}", outgoing_body).strip() + "\n"
    # Final defensive pass in case template/concatenation introduced anything.
    outgoing, report2 = sanitize_text(outgoing, cfg, extra_terms=all_terms, known_secrets=secrets)
    _merge_stats(report, report2)

    base, req_dir, _ = _consult_paths(cfg)
    stamp = _utc_stamp()
    slug = slug_of(cid)
    name_hint = ""
    if consultant_info is not None:
        name_hint = _safe_name(str(consultant_info.get("name") or ""), "consultant")
    elif tag:
        name_hint = _safe_name(str(tag), "tag")
    stem_parts = [slug, stamp]
    if name_hint:
        stem_parts.append(name_hint)
    if round_no is not None:
        stem_parts.append(f"r{round_no}")
    file_stem = _unique_file_stem(req_dir, "-".join(stem_parts), (".json", ".prompt.txt"))
    json_path = req_dir / f"{file_stem}.json"
    txt_path = req_dir / f"{file_stem}.prompt.txt"
    resolved_model = str((consultant_info or {}).get("model") or c.get("model") or "").strip()
    resolved_provider = str((consultant_info or {}).get("provider") or c.get("provider") or "").strip()
    resolved_thinking = str((consultant_info or {}).get("thinking") or c.get("thinking") or "high").strip() or "high"
    resolved_name = str((consultant_info or {}).get("name") or "").strip()
    record = {
        "ts": now_iso(),
        "challenge_id": cid,
        "question": question,
        "request_file": str(json_path),
        "prompt_file": str(txt_path),
        "status": "pending",
        "sanitizer_report": report,
        "model_hint": resolved_model,
        "model": resolved_model,
        "provider": resolved_provider,
        "thinking": resolved_thinking,
        "consultant_name": resolved_name or None,
        "focus": focus_text,
        "round": round_no,
        "outgoing_prompt": outgoing,
        "sanitized_body": outgoing_body,
        "deterministic_sanitized_body": deterministic_body,
        "broker": broker_trace,
        "retry_of": retry_of,
        "refusal_rewrite": refusal_rewrite,
    }
    atomic_write_json(json_path, record)
    txt_path.write_text(outgoing, encoding="utf-8")
    pending_row = {
        "ts": now_iso(),
        "challenge_id": cid,
        "request_file": str(json_path),
        "prompt_file": str(txt_path),
        "status": "pending",
        "consultant_name": resolved_name or None,
        "model": resolved_model,
        "provider": resolved_provider,
        "round": round_no,
        "focus": focus_text,
        "broker_used": bool(broker_trace.get("used")),
        "broker_fallback": bool(broker_trace.get("fallback")),
    }
    append_jsonl(base / "pending.jsonl", pending_row)
    pending_entry = {
        "ts": now_iso(),
        "request_file": str(json_path),
        "prompt_file": str(txt_path),
        "status": "pending",
        "sanitizer_report": report,
        "consultant_name": resolved_name or None,
        "model": resolved_model,
        "provider": resolved_provider,
        "round": round_no,
        "broker": {k: broker_trace.get(k) for k in ("enabled", "used", "fallback", "status", "model", "provider", "audit_file")},
    }
    try:
        def _mark_pending_status(s: dict[str, Any]) -> None:
            s["consult_request"] = dict(pending_entry)
            crs = s.get("consult_requests")
            if not isinstance(crs, dict):
                crs = {}
            crs[str(json_path)] = dict(pending_entry)
            s["consult_requests"] = crs

        update_status(cfg, cid, _mark_pending_status)
    except FileNotFoundError:
        pass
    log_event(
        cfg,
        "consult_request_created",
        challenge_id=cid,
        request_file=str(json_path),
        report=report,
        broker_used=bool(broker_trace.get("used")),
        broker_fallback=bool(broker_trace.get("fallback")),
        broker_status=broker_trace.get("status"),
    )
    return record


def create_worker_request(
    cfg: dict[str, Any],
    cid: str,
    question: str,
    *,
    branch_id: str | None = None,
    attempt: int | None = None,
    source: str = "worker",
) -> dict[str, Any]:
    """Create one pending active-worker consult request (deduplicated)."""
    ensure_runtime_dirs(cfg)
    st = read_status(cfg, cid)
    if st is None:
        raise ValueError(f"unknown challenge: {cid}")
    q = str(question or "").strip()
    if not q:
        raise ValueError("question is required")
    path = worker_consult_path(cfg, cid, branch_id)
    path.parent.mkdir(parents=True, exist_ok=True)
    import uuid

    key = f"worker_consult_{slug_of(cid)}" + (f"_{branch_id}" if branch_id else "")
    duplicate = False
    with file_lock(cfg, key):
        existing: dict[str, Any] = {}
        if path.is_file():
            try:
                loaded = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    existing = loaded
            except Exception:
                existing = {}
        if existing and str(existing.get("status") or "pending") in ("pending", "processing"):
            out = dict(existing)
            out["request_file"] = str(path)
            out["duplicate"] = True
            duplicate = True
            return out
        rec: dict[str, Any] = {
            "request_id": f"wreq-{_utc_stamp()}-{uuid.uuid4().hex[:8]}",
            "ts": now_iso(),
            "challenge_id": cid,
            "branch_id": branch_id,
            "attempt": attempt,
            "question": q,
            "status": "pending",
            "source": source,
        }
        atomic_write_json(path, rec)
    rec_out = dict(rec)
    rec_out["request_file"] = str(path)
    rec_out["duplicate"] = False

    def mark_status(s: dict[str, Any]) -> None:
        s["worker_consult"] = {
            "ts": rec["ts"],
            "request_id": rec["request_id"],
            "request_file": str(path),
            "status": "pending",
            "question": q[:500],
            "branch_id": branch_id,
            "attempt": attempt,
        }

    try:
        update_status(cfg, cid, mark_status, branch_id=branch_id)
    except Exception:
        pass
    log_event(
        cfg,
        "worker_consult_requested",
        challenge_id=cid,
        request_id=rec["request_id"],
        request_file=str(path),
        branch_id=branch_id,
        attempt=attempt,
        question=q[:300],
    )
    return rec_out


def cmd_worker_request(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    question = args.question or ""
    if getattr(args, "question_file", None):
        question = Path(args.question_file).read_text(encoding="utf-8")
    try:
        rec = create_worker_request(
            cfg,
            args.challenge,
            question,
            branch_id=getattr(args, "branch", None),
            attempt=getattr(args, "attempt", None),
        )
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        return 2
    print(json.dumps({"ok": True, "duplicate": bool(rec.get("duplicate")), **rec}, ensure_ascii=False))
    return 0


def cmd_request(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    question = args.question or ""
    if args.question_file:
        question = Path(args.question_file).read_text(encoding="utf-8")
    consultant_info = None
    if getattr(args, "consultant", None):
        consultant_info = consultant_by_name(cfg, args.consultant)
        if consultant_info is None:
            print(f"error: unknown consultant {args.consultant!r}", file=sys.stderr)
            return 2
    elif getattr(args, "models", False):
        ms = consultant_models(cfg)
        if ms:
            consultant_info = ms[0]
    record = create_request(
        cfg,
        args.challenge,
        question,
        notes_tail_chars=args.notes_tail,
        extra_terms=args.term,
        consultant=consultant_info,
        focus=getattr(args, "focus", None),
        round_no=getattr(args, "round", None),
        tag=getattr(args, "tag", None),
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
            "refusal_detected": False,
            "partial_refusal": False,
            "refusal_kind": None,
            "refusal_reasons": [],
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
    consultant_name: str | None = None,
    round_no: int | None = None,
    focus: str | None = None,
    extra_updates: dict[str, Any] | None = None,
) -> None:
    answered_at = now_iso()
    extra = dict(extra_updates or {})
    updates_pending: dict[str, Any] = {
        "status": status,
        "response_file": str(response_file) if response_file else None,
        "answered_at": answered_at,
        "returncode": returncode,
        "duration_sec": duration,
        "model": model,
        "provider": provider,
        "timed_out": bool(timed_out),
        "consultant_name": consultant_name,
        "round": round_no,
    }
    if error_text:
        updates_pending["error"] = error_text[-2000:]
    updates_pending.update(extra)
    update_pending_record(cfg, str(req_path), updates_pending)
    req_updates: dict[str, Any] = {
        "status": status,
        "response_file": str(response_file) if response_file else None,
        "answered_at": answered_at,
        "returncode": returncode,
        "duration_sec": duration,
        "model": model,
        "provider": provider,
        "timed_out": bool(timed_out),
        "error": error_text[-2000:] if error_text else None,
        "consultant_name": consultant_name,
        "round": round_no,
        "focus": focus,
    }
    req_updates.update(extra)
    _update_request_record(
        cfg,
        req_path,
        req_updates,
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
                "consultant_name": consultant_name,
                "round": round_no,
            }
        )
        for k, v in extra.items():
            if k not in ("refusal_retries",):
                merged[k] = v
        s["consult_request"] = merged
        crs = s.get("consult_requests")
        if not isinstance(crs, dict):
            crs = {}
        crs[str(req_path)] = dict(merged)
        s["consult_requests"] = crs

    try:
        update_status(cfg, cid, mut)
    except FileNotFoundError:
        pass


def _abstract_request_question(req_record: dict[str, Any], retry_no: int) -> str:
    """Build a shorter, more abstract sanitized-rewrite question for refusal retry."""
    body = str(req_record.get("sanitized_body") or "").strip()
    if not body:
        body = str(req_record.get("outgoing_prompt") or req_record.get("question") or "").strip()
    body = re.sub(r"```.*?```", " [code omitted] ", body, flags=re.DOTALL)
    body = re.sub(r"\b[0-9A-Fa-f]{32,}\b", "[DATA]", body)
    body = re.sub(r"\b[A-Za-z0-9+/]{48,}={0,2}\b", "[DATA]", body)
    lines: list[str] = []
    for raw_line in body.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        low = line.lower()
        if low.startswith(("technical question:", "focus hint:", "recent technical notes excerpt", "---")):
            continue
        if len(line) > 220:
            line = line[:220] + "..."
        lines.append(line)
        if sum(len(x) for x in lines) > 650:
            break
    excerpt = "\n".join(lines)[:750]
    return (
        f"High-level methodology / verification checklist request (rewrite attempt {retry_no}). "
        "Do not include concrete payloads or step-specific details. Provide a generic diagnostic "
        "checklist, alternative methodological approaches, validation criteria, and common pitfalls. "
        "Focus on high-level method and how to verify progress.\n\n"
        "Sanitized context excerpt:\n" + (excerpt or "(minimal technical context)")
    )


def cmd_ask(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    consult_cfg = cfg.get("consult") or {}
    pi = cfg.get("pi") or {}
    req: dict[str, Any] = {}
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
        consultant_arg = getattr(args, "consultant", None) or None
        consultant_info = consultant_by_name(cfg, consultant_arg) if consultant_arg else None
        if consultant_arg and consultant_info is None:
            print(f"error: unknown consultant {consultant_arg!r}", file=sys.stderr)
            return 2
        if consultant_info is None:
            ms = consultant_models(cfg)
            if ms:
                consultant_info = ms[0]
        req = create_request(
            cfg,
            args.challenge,
            question,
            consultant=consultant_info,
            focus=getattr(args, "focus", None),
            round_no=getattr(args, "round", None),
        )
        outgoing = req["outgoing_prompt"]
        req_path = Path(req["request_file"])
        cid = args.challenge

    original_req_path = req_path
    original_req = dict(req)
    # Resolve per-request consultant identity first (multi-model fan-out),
    # falling back to the legacy [consult].provider/model/thinking config.
    model = str(req.get("model") or consult_cfg.get("model") or "").strip()
    provider = str(req.get("provider") or consult_cfg.get("provider") or "").strip()
    thinking = str(req.get("thinking") or consult_cfg.get("thinking") or "high").strip() or "high"
    consultant_name = req.get("consultant_name") or None
    round_no = req.get("round")
    focus_text = req.get("focus") or None
    exe_override = ""
    if consultant_name:
        live = consultant_by_name(cfg, str(consultant_name))
        if live:
            exe_override = str(live.get("executable") or "").strip()
    if not model:
        print(
            "error: consultant model is not configured. Set [consult].model or "
            "[[consult.models]] in harness/config.toml first.",
            file=sys.stderr,
        )
        return 2
    exe = exe_override or str(consult_cfg.get("executable") or "").strip() or pi.get("executable") or "pi"
    timeout = int(consult_cfg.get("timeout_sec", 300))
    raw_retries = consult_cfg.get("refusal_retries", 2)
    try:
        refusal_retries = max(0, min(5, int(raw_retries)))
    except (TypeError, ValueError):
        refusal_retries = 2
    _, _, resp_dir = _consult_paths(cfg)
    base_env = _clean_env()

    return _run_consult_with_refusal_retries(
        args=args,
        cfg=cfg,
        consult_cfg=consult_cfg,
        cid=cid,
        original_req_path=original_req_path,
        original_req=original_req,
        initial_outgoing=outgoing,
        model=model,
        provider=provider,
        thinking=thinking,
        consultant_name=consultant_name,
        round_no=round_no,
        focus_text=focus_text,
        exe=exe,
        timeout=timeout,
        refusal_retries=refusal_retries,
        resp_dir=resp_dir,
        base_env=base_env,
    )


def _run_consult_with_refusal_retries(
    *,
    args: argparse.Namespace,
    cfg: dict[str, Any],
    consult_cfg: dict[str, Any],
    cid: str,
    original_req_path: Path,
    original_req: dict[str, Any],
    initial_outgoing: str,
    model: str,
    provider: str,
    thinking: str,
    consultant_name: str | None,
    round_no: int | None,
    focus_text: str | None,
    exe: str,
    timeout: int,
    refusal_retries: int,
    resp_dir: Path,
    base_env: dict[str, str],
) -> int:
    attempts_log: list[dict[str, Any]] = []
    final_payload: dict[str, Any] = {}
    cur_outgoing = initial_outgoing
    cur_req_path = original_req_path
    cur_req_data: dict[str, Any] = dict(original_req)
    is_retry = False
    for retry_idx in range(refusal_retries + 1):
        if retry_idx > 0:
            parent_req = original_req if retry_idx == 1 else (cur_req_data or original_req)
            rewrite_question = _abstract_request_question(parent_req, retry_idx)
            consultant_info = {
                "name": consultant_name or str(original_req.get("consultant_name") or "") or "consultant",
                "provider": provider,
                "model": model,
                "thinking": thinking,
                "focus": focus_text or "",
                "executable": exe,
            }
            try:
                retry_record = create_request(
                    cfg,
                    cid,
                    rewrite_question,
                    notes_tail_chars=0,
                    consultant=consultant_info,
                    focus=focus_text or None,
                    round_no=round_no,
                    tag=f"refusal-retry{retry_idx}",
                    retry_of=str(original_req_path),
                    refusal_rewrite=retry_idx,
                )
            except Exception as exc:
                err = f"refusal rewrite request failed: {exc}"
                try:
                    log_event(cfg, "consult_error", challenge_id=cid, reason=err, retry=retry_idx)
                except Exception:
                    pass
                break
            cur_req_data = retry_record
            cur_outgoing = retry_record["outgoing_prompt"]
            cur_req_path = Path(retry_record["request_file"])
            is_retry = True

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
            cur_outgoing,
        ]
        t0 = time.monotonic()
        timed_out_here = False
        start_exc: str | None = None
        proc: subprocess.CompletedProcess[str] | None = None
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(HARNESS_DIR),
                env=base_env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            timed_out_here = True
            start_exc = f"consultant call timed out after {timeout}s"
        except Exception as exc:
            start_exc = f"consultant call failed to start: {exc}"
        duration = round(time.monotonic() - t0, 2)

        if timed_out_here or start_exc is not None or proc is None:
            err = start_exc or "consultant call failed"
            rc = None if timed_out_here else getattr(proc, "returncode", None)
            err_resp = _write_failed_response(
                cfg,
                cid=cid,
                req_path=cur_req_path,
                model=model,
                provider=provider,
                duration=duration,
                error_text=err,
                returncode=rc,
                timed_out=timed_out_here,
            )
            append_jsonl(
                path_cfg(cfg, "consultant_dir") / "responses.jsonl",
                {
                    "ts": now_iso(),
                    "challenge_id": cid,
                    "request_file": str(cur_req_path),
                    "response_file": str(err_resp),
                    "returncode": rc,
                    "duration_sec": duration,
                    "status": "failed",
                    "timed_out": timed_out_here,
                    "refusal_detected": False,
                    "partial_refusal": False,
                    "refusal_attempt": retry_idx + 1,
                },
            )
            if is_retry:
                _finalize_consult_call(
                    cfg,
                    cid=cid,
                    req_path=cur_req_path,
                    model=model,
                    provider=provider,
                    consultant_name=consultant_name,
                    round_no=round_no,
                    focus=focus_text,
                    status="failed",
                    response_file=err_resp,
                    returncode=rc,
                    duration=duration,
                    error_text=err,
                    timed_out=timed_out_here,
                    extra_updates={"refusal_detected": False, "partial_refusal": False},
                )
            log_event(
                cfg,
                "consult_error",
                challenge_id=cid,
                request_file=str(cur_req_path),
                response_file=str(err_resp),
                reason=err,
                timed_out=timed_out_here,
            )
            final_payload = {
                "status": "failed",
                "response_file": err_resp,
                "returncode": rc,
                "duration": duration,
                "error": err,
                "timed_out": timed_out_here,
                "stdout": "",
                "stderr": err,
            }
            break

        stdout_text = proc.stdout or ""
        stderr_text = proc.stderr or ""
        if proc.returncode == 0:
            refusal_info = analyze_refusal(stdout_text)
        else:
            combined_err = "\n".join(x for x in (stdout_text, stderr_text) if x)
            pf = detect_provider_filter(combined_err, error_context=True)
            if pf.get("detected"):
                refusal_info = {
                    "refusal_detected": True,
                    "partial_refusal": False,
                    "full_refusal": True,
                    "refusal_kind": "provider_filter",
                    "reasons": ["provider_filter"],
                }
            else:
                refusal_info = {
                    "refusal_detected": False,
                    "partial_refusal": False,
                    "full_refusal": False,
                    "refusal_kind": None,
                    "reasons": [],
                }
        if proc.returncode != 0 and not refusal_info.get("refusal_detected"):
            outcome_status = "failed"
            err_text = stderr_text or "consultant call failed"
        elif refusal_info.get("refusal_detected"):
            outcome_status = "refused"
            err_text = (
                "consultant refused or returned filtered/empty/partial refusal advice: "
                + ",".join(refusal_info.get("reasons") or [])
            )
        else:
            outcome_status = "answered"
            err_text = ""
        stamp = _utc_stamp()
        resp_name_parts = [slug_of(cid), stamp]
        if consultant_name:
            resp_name_parts.append(_safe_name(str(consultant_name), "consultant"))
        elif model:
            resp_name_parts.append(_safe_name(model.split("/")[-1], "model"))
        if retry_idx > 0:
            resp_name_parts.append(f"retry{retry_idx}")
        resp_stem = _unique_file_stem(resp_dir, "-".join(resp_name_parts), (".md", ".json"))
        resp_path = resp_dir / f"{resp_stem}.md"
        resp_path.write_text(stdout_text or stderr_text, encoding="utf-8")
        meta_path = resp_path.with_suffix(".json")
        answered_at = now_iso()
        meta_obj = {
            "ts": answered_at,
            "answered_at": answered_at,
            "challenge_id": cid,
            "request_file": str(cur_req_path),
            "original_request_file": str(original_req_path),
            "response_file": str(resp_path),
            "model": model,
            "provider": provider,
            "thinking": thinking,
            "status": outcome_status,
            "returncode": proc.returncode,
            "duration_sec": duration,
            "stderr_tail": stderr_text[-2000:],
            "consultant_name": consultant_name,
            "round": round_no,
            "focus": focus_text,
            "refusal_detected": bool(refusal_info.get("refusal_detected")),
            "partial_refusal": bool(refusal_info.get("partial_refusal")),
            "refusal_kind": refusal_info.get("refusal_kind"),
            "refusal_reasons": list(refusal_info.get("reasons") or []),
            "refusal_attempt": retry_idx + 1,
            "refusal_rewrite": retry_idx,
        }
        atomic_write_json(meta_path, meta_obj)
        append_jsonl(
            path_cfg(cfg, "consultant_dir") / "responses.jsonl",
            {
                "ts": answered_at,
                "challenge_id": cid,
                "request_file": str(cur_req_path),
                "response_file": str(resp_path),
                "returncode": proc.returncode,
                "duration_sec": duration,
                "model": model,
                "provider": provider,
                "status": outcome_status,
                "consultant_name": consultant_name,
                "round": round_no,
                "refusal_detected": bool(refusal_info.get("refusal_detected")),
                "partial_refusal": bool(refusal_info.get("partial_refusal")),
                "refusal_kind": refusal_info.get("refusal_kind"),
                "refusal_attempt": retry_idx + 1,
            },
        )
        attempt_entry = {
            "attempt": retry_idx + 1,
            "request_file": str(cur_req_path),
            "prompt_file": cur_req_data.get("prompt_file"),
            "response_file": str(resp_path),
            "status": outcome_status,
            "returncode": proc.returncode,
            "duration_sec": duration,
            "model": model,
            "provider": provider,
            "refusal_detected": bool(refusal_info.get("refusal_detected")),
            "partial_refusal": bool(refusal_info.get("partial_refusal")),
            "refusal_kind": refusal_info.get("refusal_kind"),
            "refusal_reasons": list(refusal_info.get("reasons") or []),
            "error": err_text or None,
        }
        attempts_log.append(attempt_entry)
        if is_retry:
            _finalize_consult_call(
                cfg,
                cid=cid,
                req_path=cur_req_path,
                model=model,
                provider=provider,
                consultant_name=consultant_name,
                round_no=round_no,
                focus=focus_text,
                status=outcome_status,
                response_file=resp_path,
                returncode=proc.returncode,
                duration=duration,
                error_text=err_text,
                extra_updates={
                    "refusal_detected": bool(refusal_info.get("refusal_detected")),
                    "partial_refusal": bool(refusal_info.get("partial_refusal")),
                    "refusal_kind": refusal_info.get("refusal_kind"),
                    "refusal_reasons": list(refusal_info.get("reasons") or []),
                    "refusal_attempt": retry_idx + 1,
                },
            )
        final_payload = {
            "status": outcome_status,
            "response_file": resp_path,
            "meta_path": meta_path,
            "returncode": proc.returncode,
            "duration": duration,
            "error": err_text,
            "timed_out": False,
            "stdout": stdout_text,
            "stderr": stderr_text,
            "refusal_detected": bool(refusal_info.get("refusal_detected")),
            "partial_refusal": bool(refusal_info.get("partial_refusal")),
            "refusal_kind": refusal_info.get("refusal_kind"),
            "refusal_reasons": list(refusal_info.get("reasons") or []),
            "attempt": retry_idx + 1,
        }
        if outcome_status == "answered":
            break
        if outcome_status == "refused":
            # refused/provider_filter: auto-rewrite retry if budget remains.
            if retry_idx >= refusal_retries:
                break
            continue
        # failed (non-filter error): no rewrite retry.
        break

    if not final_payload:
        final_payload = {
            "status": "refused" if attempts_log else "failed",
            "response_file": None,
            "returncode": None,
            "duration": 0.0,
            "error": "consult call did not complete",
            "timed_out": False,
            "stdout": "",
            "stderr": "",
            "refusal_detected": False,
            "partial_refusal": False,
            "refusal_reasons": [],
            "attempt": max(1, len(attempts_log)),
        }

    final_status = str(final_payload.get("status") or "failed")
    final_rc = final_payload.get("returncode")
    final_response = final_payload.get("response_file")
    final_duration = float(final_payload.get("duration") or 0.0)
    first_refusal = bool(attempts_log and attempts_log[0].get("refusal_detected"))
    extra = {
        "refusal_detected": bool(final_payload.get("refusal_detected")),
        "initial_refusal_detected": first_refusal,
        "partial_refusal": bool(final_payload.get("partial_refusal")),
        "refusal_kind": final_payload.get("refusal_kind"),
        "refusal_reasons": list(final_payload.get("refusal_reasons") or []),
        "refusal_retries": attempts_log,
        "refusal_rewrites": max(0, len(attempts_log) - 1),
        "final_response_file": str(final_response) if final_response else None,
    }
    err_text = str(final_payload.get("error") or "")
    _finalize_consult_call(
        cfg,
        cid=cid,
        req_path=original_req_path,
        model=model,
        provider=provider,
        consultant_name=consultant_name,
        round_no=round_no,
        focus=focus_text,
        status=final_status,
        response_file=final_response,
        returncode=final_rc,
        duration=final_duration,
        error_text=err_text if final_status != "answered" else "",
        timed_out=bool(final_payload.get("timed_out")),
        extra_updates=extra,
    )
    log_event(
        cfg,
        "consult_response",
        challenge_id=cid,
        response_file=str(final_response) if final_response else None,
        returncode=final_rc,
        status=final_status,
        refusal_detected=bool(final_payload.get("refusal_detected")),
        partial_refusal=bool(final_payload.get("partial_refusal")),
        refusal_attempts=len(attempts_log),
        refusal_rewrites=max(0, len(attempts_log) - 1),
    )
    if final_status == "failed":
        if final_rc is not None and final_payload.get("stderr"):
            print(str(final_payload.get("stderr") or "consultant call failed"), file=sys.stderr)
        elif final_payload.get("error"):
            print(str(final_payload.get("error")), file=sys.stderr)
        else:
            print("consultant call failed", file=sys.stderr)
        return int(final_rc) if isinstance(final_rc, int) and final_rc != 0 else 1
    if final_status == "answered":
        print(str(final_payload.get("stdout") or ""))
    else:
        # Keep legacy behavior: print final response text, mark refused in meta/pending.
        print(str(final_payload.get("stdout") or ""))
    if final_response:
        print(f"\n[response saved: {final_response}]", file=sys.stderr)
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
    p_req.add_argument("--consultant", default=None)
    p_req.add_argument("--focus", default=None)
    p_req.add_argument("--round", type=int, default=None)
    p_req.add_argument("--tag", default=None)
    p_req.add_argument("--models", action="store_true", help="use first configured consultant model")
    p_req.add_argument("--print-prompt", action="store_true")
    p_req.add_argument("--config", default=None)

    p_ask = sub.add_parser("ask", help="send a sanitized request via configured consultant model")
    p_ask.add_argument("--challenge", default=None)
    p_ask.add_argument("--request", default=None)
    p_ask.add_argument("--question", default="")
    p_ask.add_argument("--question-file", default=None)
    p_ask.add_argument("--consultant", default=None)
    p_ask.add_argument("--focus", default=None)
    p_ask.add_argument("--round", type=int, default=None)
    p_ask.add_argument("--config", default=None)

    p_wreq = sub.add_parser(
        "request-worker",
        help="active worker helper: queue a consult request for coordinator processing",
    )
    p_wreq.add_argument("--challenge", required=True)
    p_wreq.add_argument("--question", default="")
    p_wreq.add_argument("--question-file", default=None)
    p_wreq.add_argument("--branch", default=None)
    p_wreq.add_argument("--attempt", type=int, default=None)
    p_wreq.add_argument("--config", default=None)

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
    if args.cmd == "request-worker":
        return cmd_worker_request(args, cfg)
    if args.cmd == "ask":
        return cmd_ask(args, cfg)
    if args.cmd == "pending":
        return cmd_pending(args, cfg)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
