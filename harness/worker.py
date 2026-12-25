#!/usr/bin/env python3
"""Run one headless pi process for one challenge and parse its result."""

from __future__ import annotations

import argparse
import json
import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from common import (
    atomic_write_json,
    challenge_dir,
    ensure_runtime_dirs,
    load_config,
    load_prompt,
    log_event,
    now_iso,
    path_cfg,
    read_status_path,
    slug_of,
    update_status,
)


def _kill_process_tree(pid: int) -> None:
    """Kill a process and its descendants (Linux /proc). Fallback: kill pid."""
    try:
        children_map: dict[int, list[int]] = {}
        for entry in Path("/proc").iterdir():
            if not entry.name.isdigit():
                continue
            p = int(entry.name)
            try:
                stat = (entry / "stat").read_text()
                # comm may contain spaces/parens; field after last ')'
                rest = stat[stat.rfind(")") + 2 :].split()
                ppid = int(rest[1])
                children_map.setdefault(ppid, []).append(p)
            except Exception:
                continue
        to_kill: list[int] = []
        stack = [pid]
        while stack:
            cur = stack.pop()
            to_kill.append(cur)
            stack.extend(children_map.get(cur, []))
        for p in reversed(to_kill):
            try:
                os.kill(p, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except Exception:
                pass
    except Exception:
        try:
            os.kill(pid, signal.SIGKILL)
        except Exception:
            pass


def build_minimal_prompt(st: dict[str, Any], cdir: Path) -> str:
    desc = (st.get("description") or "").strip()
    desc_block = f"\nDescription: {desc}\n" if desc else ""
    return (
        "You are solving one local CTF challenge autonomously. Do not ask questions.\n"
        f"Working directory: {cdir}\n"
        f"Challenge: {st.get('title')} ({st.get('id')})\n"
        f"{desc_block}\n"
        "Use your tools now:\n"
        "1. Inspect files under dist/ (and work/) to solve the task and find the candidate flag string.\n"
        "2. Append a short progress/finding bullet to notes.md.\n"
        "3. Edit status.json in place (keep valid JSON and all existing keys): "
        'set "status" to "solved" and "flag" to the candidate flag. '
        'If truly stuck, set "status" to "stuck" and a short "last_error".\n'
        "4. End your final reply with exactly one fenced JSON block:\n"
        '```json\n{"status":"solved","flag":"<candidate>","summary":"one line","next_steps":""}\n```\n'
    )


def build_full_prompt(cfg: dict[str, Any], st: dict[str, Any], cdir: Path) -> str:
    base = load_prompt(cfg, "base.md")
    cat = st.get("category") or "misc"
    playbook_path = path_cfg(cfg, "prompts_dir") / f"{cat}.md"
    if not playbook_path.is_file():
        playbook_path = path_cfg(cfg, "prompts_dir") / "misc.md"
    playbook = playbook_path.read_text(encoding="utf-8") if playbook_path.is_file() else ""
    notes_path = cdir / "notes.md"
    notes_tail = ""
    if notes_path.is_file():
        text = notes_path.read_text(encoding="utf-8", errors="replace")
        limit = int((cfg.get("worker") or {}).get("notes_tail_chars", 6000))
        notes_tail = text[-limit:]
    cid = st["id"]
    coordinator = Path(cfg["_harness_dir"]) / "coordinator.py"
    consult = Path(cfg["_harness_dir"]) / "consult.py"
    py = sys.executable or "python3"
    parts = [
        base.strip(),
        f"\n# Current challenge metadata\n\n"
        f"- id: `{cid}`\n"
        f"- title: {st.get('title')}\n"
        f"- category: {cat}\n"
        f"- difficulty: {st.get('difficulty')}\n"
        f"- wave: {st.get('wave')}\n"
        f"- points: {st.get('points')}\n"
        f"- tags: {', '.join(st.get('tags') or []) or '-'}\n"
        f"- attempt: {st.get('attempts', 0)}\n"
        f"- workspace: `{cdir}`\n\n"
        f"## Description\n\n{(st.get('description') or '(none)').strip()}\n\n"
        f"## Existing notes (tail)\n\n{notes_tail or '(empty)'}\n\n"
        f"## Helper commands\n\n"
        f"- Container acquire:\n"
        f"  `{py} {coordinator} ctr-acquire --challenge {cid} --hypothesis \"<concrete hypothesis>\" --ttl 900`\n"
        f"- Container release:\n"
        f"  `{py} {coordinator} ctr-release --challenge {cid}`\n"
        f"- Sanitized consultant request:\n"
        f"  `{py} {consult} request --challenge {cid} --question \"<neutral technical question>\"`\n",
    ]
    if playbook:
        parts.append(f"\n# Category playbook: {cat}\n\n{playbook.strip()}\n")
    return "\n".join(parts).strip() + "\n"


def build_pi_command(cfg: dict[str, Any], prompt: str) -> list[str]:
    pi = cfg.get("pi") or {}
    exe = pi.get("executable") or "pi"
    cmd = [exe]
    provider = pi.get("provider") or ""
    model = pi.get("model") or ""
    thinking = pi.get("thinking") or "low"
    if provider:
        cmd += ["--provider", str(provider)]
    if model:
        cmd += ["--model", str(model)]
    if thinking:
        cmd += ["--thinking", str(thinking)]
    cmd += [
        "--mode",
        "json",
        "--no-session",
        "--no-extensions",
        "--no-skills",
        "--no-prompt-templates",
        "--no-context-files",
        "--no-mcp",
        "--no-approve",
        "--offline",
        "--tools",
        "read,bash,edit,write,grep,find,ls",
    ]
    for extra in pi.get("extra_args") or []:
        cmd.append(str(extra))
    cmd += ["--", prompt]
    return cmd


def _clean_env(cfg: dict[str, Any]) -> dict[str, str]:
    env = dict(os.environ)
    # Do not leak parent pi shell session metadata into the nested worker pi.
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
    proxy = cfg.get("proxy") or {}
    if proxy.get("http"):
        env["HTTP_PROXY"] = proxy["http"]
        env["http_proxy"] = proxy["http"]
    if proxy.get("https"):
        env["HTTPS_PROXY"] = proxy["https"]
        env["https_proxy"] = proxy["https"]
    return env


def parse_events(events_path: Path) -> dict[str, Any]:
    final_text = ""
    usage: dict[str, Any] = {}
    stop_reason: str | None = None
    error_message: str | None = None
    tool_counts: dict[str, int] = {}
    event_count = 0
    settled_aborted: bool | None = None
    retry_errors: list[str] = []
    if not events_path.exists():
        return {
            "final_text": "",
            "usage": {},
            "stop_reason": None,
            "error_message": "no events file",
            "tool_counts": {},
            "event_count": 0,
            "settled_aborted": None,
            "retry_errors": [],
        }
    with events_path.open("r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except Exception:
                continue
            if not isinstance(rec, dict):
                continue
            event_count += 1
            rtype = rec.get("type")
            if rtype == "message_end":
                msg = rec.get("message") or {}
                if msg.get("role") == "assistant":
                    content = msg.get("content")
                    texts: list[str] = []
                    if isinstance(content, str):
                        texts.append(content)
                    elif isinstance(content, list):
                        for item in content:
                            if isinstance(item, dict) and item.get("type") == "text":
                                texts.append(str(item.get("text") or ""))
                    final_text = "".join(texts)
                    stop_reason = msg.get("stopReason") or msg.get("stop_reason") or stop_reason
                    if msg.get("errorMessage"):
                        error_message = str(msg.get("errorMessage"))
                    if msg.get("usage"):
                        usage = msg.get("usage") or usage
            elif rtype == "message_update":
                if rec.get("usage"):
                    usage = rec.get("usage") or usage
            elif rtype == "tool_execution_start":
                name = str(rec.get("toolName") or "?")
                tool_counts[name] = tool_counts.get(name, 0) + 1
            elif rtype == "agent_settled":
                settled_aborted = bool(rec.get("aborted"))
            elif rtype == "auto_retry_end":
                if not rec.get("success"):
                    retry_errors.append(str(rec.get("finalError") or "retry failed"))
    return {
        "final_text": final_text,
        "usage": usage,
        "stop_reason": stop_reason,
        "error_message": error_message,
        "tool_counts": tool_counts,
        "event_count": event_count,
        "settled_aborted": settled_aborted,
        "retry_errors": retry_errors,
    }


def extract_structured_result(text: str) -> dict[str, Any] | None:
    candidates: list[str] = []
    for match in re.finditer(r"```(?:json)?\s*(\{.*?\})\s*```", text or "", re.DOTALL | re.IGNORECASE):
        candidates.append(match.group(1))
    # Fallback: scan JSON objects from the end.
    decoder = json.JSONDecoder()
    stripped = (text or "").strip()
    idx = len(stripped)
    fallback: list[str] = []
    while True:
        idx = stripped.rfind("{", 0, idx)
        if idx < 0:
            break
        try:
            obj, end = decoder.raw_decode(stripped[idx:])
            if isinstance(obj, dict):
                fallback.append(json.dumps(obj))
            if len(fallback) >= 3:
                break
        except Exception:
            pass
    for raw in list(reversed(candidates)) + fallback:
        try:
            obj = json.loads(raw)
        except Exception:
            continue
        if isinstance(obj, dict) and ("status" in obj or "flag" in obj):
            return obj
    return None


def run_challenge(cfg: dict[str, Any], cid: str) -> int:
    ensure_runtime_dirs(cfg)
    cdir = challenge_dir(cfg, cid)
    status_path = cdir / "status.json"
    st = read_status_path(status_path)
    if st is None:
        print(f"error: challenge status.json not found for {cid}", file=sys.stderr)
        return 2

    if (cfg.get("worker") or {}).get("force_minimal_prompt") or (st.get("metadata") or {}).get(
        "minimal_prompt"
    ):
        prompt = build_minimal_prompt(st, cdir)
        profile = "minimal"
    else:
        prompt = build_full_prompt(cfg, st, cdir)
        profile = "full"

    logs_dir = path_cfg(cfg, "logs_dir")
    results_dir = path_cfg(cfg, "results_dir")
    slug = slug_of(cid)
    prompt_path = logs_dir / f"{slug}.prompt.md"
    events_path = logs_dir / f"{slug}.events.jsonl"
    stderr_path = logs_dir / f"{slug}.stderr.log"
    prompt_path.write_text(prompt, encoding="utf-8")

    # Mark running (coordinator may already have done so).
    def mark_running(s: dict[str, Any]) -> None:
        s["status"] = "running"
        s["worker_pid"] = os.getpid()
        if not s.get("started_at"):
            s["started_at"] = now_iso()
        s["prompt_file"] = str(prompt_path)
        s["prompt_profile"] = profile

    update_status(cfg, cid, mark_running)
    log_event(cfg, "worker_started", challenge_id=cid, pid=os.getpid(), profile=profile, cwd=str(cdir))

    cmd = build_pi_command(cfg, prompt)
    timeout = int((cfg.get("worker") or {}).get("timeout_sec", 1800))
    t0 = time.monotonic()
    timed_out = False
    returncode: int | None = None
    with events_path.open("w", encoding="utf-8") as out_f, stderr_path.open("w", encoding="utf-8") as err_f:
        proc = subprocess.Popen(
            cmd,
            cwd=str(cdir),
            env=_clean_env(cfg),
            stdin=subprocess.DEVNULL,
            stdout=out_f,
            stderr=err_f,
        )
        try:
            returncode = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            _kill_process_tree(proc.pid)
            try:
                returncode = proc.wait(timeout=5)
            except Exception:
                returncode = -9
    duration = round(time.monotonic() - t0, 2)
    parsed = parse_events(events_path)
    structured = extract_structured_result(parsed.get("final_text") or "")
    stderr_tail = ""
    try:
        stderr_tail = stderr_path.read_text(encoding="utf-8", errors="replace")[-2000:]
    except Exception:
        pass

    result = {
        "challenge_id": cid,
        "ts": now_iso(),
        "command": cmd[:-1] + ["<prompt>"],
        "prompt_profile": profile,
        "duration_sec": duration,
        "timed_out": timed_out,
        "returncode": returncode,
        "events_file": str(events_path),
        "stderr_file": str(stderr_path),
        "prompt_file": str(prompt_path),
        "usage": parsed.get("usage"),
        "stop_reason": parsed.get("stop_reason"),
        "error_message": parsed.get("error_message"),
        "settled_aborted": parsed.get("settled_aborted"),
        "retry_errors": parsed.get("retry_errors"),
        "tool_counts": parsed.get("tool_counts"),
        "final_text": (parsed.get("final_text") or "")[-8000:],
        "structured_result": structured,
        "stderr_tail": stderr_tail,
    }
    result_path = results_dir / f"{slug}.json"
    atomic_write_json(result_path, result)

    pi_error = (
        timed_out
        or returncode not in (0, None)
        or parsed.get("stop_reason") in ("error", "aborted")
        or parsed.get("settled_aborted") is True
        or bool(parsed.get("retry_errors"))
    )

    def apply_result(s: dict[str, Any]) -> None:
        s["worker_pid"] = None
        # Verification is coordinator-only; ignore any flag_verified edits by the model.
        s["flag_verified"] = False
        s["flag_verified_at"] = None
        s["last_result_file"] = str(result_path)
        s["last_duration_sec"] = duration
        s["last_usage"] = parsed.get("usage")
        s["last_stop_reason"] = parsed.get("stop_reason")
        flag_from_struct = ""
        if isinstance(structured, dict):
            flag_from_struct = str(structured.get("flag") or "").strip()
        if flag_from_struct and not s.get("flag"):
            s["flag"] = flag_from_struct
        current = s.get("status")
        if current in ("solved", "solved_candidate") and (s.get("flag") or "").strip():
            # Keep the candidate for coordinator verification.
            s["status"] = "solved"
            s.pop("last_error", None)
            return
        status_struct = str((structured or {}).get("status") or "").lower() if isinstance(structured, dict) else ""
        if timed_out:
            s["status"] = "stuck"
            s["last_error"] = f"pi timeout after {timeout}s"
        elif status_struct == "solved" and (s.get("flag") or "").strip():
            s["status"] = "solved"
            s.pop("last_error", None)
        elif status_struct == "stuck":
            s["status"] = "stuck"
            summary = str((structured or {}).get("summary") or "worker reported stuck")
            s["last_error"] = summary[:300]
        elif pi_error:
            reason = parsed.get("error_message") or (
                "timed out" if timed_out else f"pi exit={returncode} stop={parsed.get('stop_reason')}"
            )
            s["status"] = "stuck"
            s["last_error"] = f"pi error: {str(reason)[:250]}"
        elif status_struct == "solved":
            s["status"] = "stuck"
            s["last_error"] = "worker reported solved without flag candidate"
        elif not structured:
            s["status"] = "stuck"
            s["last_error"] = "worker ended without structured result"
        else:
            s["status"] = "stuck"
            s["last_error"] = "worker ended without solved status"
        if isinstance(structured, dict):
            s["last_summary"] = str(structured.get("summary") or "")[:500]
            if structured.get("next_steps"):
                s["last_next_steps"] = str(structured.get("next_steps"))[:500]

    update_status(cfg, cid, apply_result)
    log_event(
        cfg,
        "worker_finished",
        challenge_id=cid,
        duration_sec=duration,
        returncode=returncode,
        timed_out=timed_out,
        status=(read_status_path(status_path) or {}).get("status"),
    )
    return 0 if not timed_out and returncode == 0 else 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="CTF harness single-challenge pi worker")
    ap.add_argument("--challenge", required=True, help="challenge id <category>/<name>")
    ap.add_argument("--config", default=None)
    args = ap.parse_args(argv)
    cfg = load_config(args.config)
    return run_challenge(cfg, args.challenge)


if __name__ == "__main__":
    raise SystemExit(main())
