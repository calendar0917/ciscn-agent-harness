"""Shared filesystem/config helpers for the CTF harness (stdlib only).

Terminology used across the harness:
  * sandbox — the execution container that runs an agent/worker (future Docker).
  * target  — a challenge instance/address granted by the platform (remote only).
The legacy "container" names/fields are kept as compatibility aliases for the
target lease pool and existing status/config data.
"""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import re
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator

import tomllib

HARNESS_DIR = Path(__file__).resolve().parent
DEFAULT_CONFIG_PATH = HARNESS_DIR / "config.toml"

REPO_ROOT = HARNESS_DIR.parent

CATEGORIES = ("pwn", "web", "crypto", "rev", "forensics", "ml", "misc", "test")
DIFFICULTIES = ("triage", "easy", "medium", "hard")
INTERACTIONS = ("static", "local", "remote")

TERMINAL_STATUSES = ("solved", "partial", "stuck", "abandoned")


def load_config(path: str | os.PathLike[str] | None = None) -> dict[str, Any]:
    cfg_path = Path(path).resolve() if path else DEFAULT_CONFIG_PATH
    with cfg_path.open("rb") as f:
        cfg = tomllib.load(f)
    cfg["_config_path"] = str(cfg_path)
    cfg["_harness_dir"] = str(HARNESS_DIR)
    return cfg


def resolve_path(cfg: dict[str, Any], value: str | os.PathLike[str]) -> Path:
    p = Path(value)
    if not p.is_absolute():
        p = HARNESS_DIR / p
    return p.resolve()


def path_cfg(cfg: dict[str, Any], key: str) -> Path:
    return resolve_path(cfg, cfg["paths"][key])


def ensure_runtime_dirs(cfg: dict[str, Any]) -> None:
    for key in ("state_dir", "logs_dir", "results_dir", "consultant_dir"):
        path_cfg(cfg, key).mkdir(parents=True, exist_ok=True)
    state_dir = path_cfg(cfg, "state_dir")
    (state_dir / "locks").mkdir(parents=True, exist_ok=True)


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def now_ts() -> float:
    return time.time()


def parse_iso(ts: str | None) -> float | None:
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(ts)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except Exception:
        return None


def slug_of(cid: str) -> str:
    return cid.replace("/", "__")


def split_cid(cid: str) -> tuple[str, str]:
    if "/" not in cid:
        raise ValueError(f"challenge id must be '<category>/<name>', got {cid!r}")
    cat, name = cid.split("/", 1)
    if not cat or not name:
        raise ValueError(f"challenge id must be '<category>/<name>', got {cid!r}")
    return cat, name


def safe_component(value: str, label: str = "name") -> str:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", value or ""):
        raise ValueError(f"invalid {label}: {value!r}")
    return value


def challenge_dir(cfg: dict[str, Any], cid: str) -> Path:
    cat, name = split_cid(cid)
    return path_cfg(cfg, "challenges_dir") / cat / name


def iter_challenge_status_paths(cfg: dict[str, Any]) -> list[Path]:
    root = path_cfg(cfg, "challenges_dir")
    if not root.exists():
        return []
    paths = []
    for cat_dir in sorted(root.iterdir()):
        if not cat_dir.is_dir() or cat_dir.name.startswith("_"):
            continue
        for chal_dir in sorted(cat_dir.iterdir()):
            status_path = chal_dir / "status.json"
            if chal_dir.is_dir() and status_path.is_file():
                paths.append(status_path)
    return paths


# ---------------------------------------------------------------------------
# Metadata / multi-flag normalization
# ---------------------------------------------------------------------------


def normalize_interaction(value: Any = None, metadata: dict[str, Any] | None = None) -> str:
    """Return one of static/local/remote. Unknown/absent defaults to static."""
    raw = value
    if not raw and isinstance(metadata, dict):
        raw = metadata.get("interaction") or metadata.get("challenge_type")
    if isinstance(raw, str):
        v = raw.strip().lower()
        if v in INTERACTIONS:
            return v
        if v in ("dynamic", "dynamic-container", "dynamic_container", "container", "live"):
            return "remote"
        if v in ("local-container", "local_container", "offline-local"):
            return "local"
        if v in ("static-container", "offline", "none"):
            return "static"
    return "static"


def get_interaction(st: dict[str, Any]) -> str:
    meta = st.get("metadata") if isinstance(st.get("metadata"), dict) else {}
    return normalize_interaction(st.get("interaction") or meta.get("interaction"), meta)


def normalize_subquestions(value: Any) -> list[dict[str, Any]]:
    """Normalize subquestion metadata into a list of {id, name, ...} dicts.

    Accepts a list of dicts (id/name/points), a list of strings (a trailing
    number becomes the id, otherwise the 1-based index), or a mapping id->name.
    """
    if not value:
        return []
    items: list[Any]
    if isinstance(value, dict):
        items = [{"id": str(k), "name": str(v)} if not isinstance(v, dict) else {"id": str(k), **v} for k, v in value.items()]
    elif isinstance(value, (list, tuple)):
        items = list(value)
    else:
        items = [value]

    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for idx, item in enumerate(items, start=1):
        if isinstance(item, dict):
            name = str(item.get("name") or item.get("title") or item.get("id") or idx)
            raw_id = item.get("id", item.get("sub_id"))
            if raw_id is None:
                m = re.search(r"(\d+)\s*$", name)
                raw_id = m.group(1) if m else str(idx)
            sid = str(raw_id)
            entry: dict[str, Any] = {"id": sid, "name": name}
            if item.get("points") is not None:
                entry["points"] = item.get("points")
            elif item.get("solved_count") is not None:
                entry["points"] = item.get("solved_count")
        else:
            name = str(item)
            m = re.search(r"(\d+)\s*$", name)
            sid = m.group(1) if m else str(idx)
            entry = {"id": sid, "name": name}
        if sid in seen:
            base = sid
            n = 2
            while f"{base}_{n}" in seen:
                n += 1
            sid = f"{base}_{n}"
            entry["id"] = sid
        seen.add(sid)
        out.append(entry)
    return out


def get_subquestions(st: dict[str, Any]) -> list[dict[str, Any]]:
    meta = st.get("metadata") if isinstance(st.get("metadata"), dict) else {}
    raw = st.get("subquestions")
    if not raw:
        raw = meta.get("subquestions")
    if not raw:
        raw = meta.get("sub_challenges")
    return normalize_subquestions(raw)


def match_subquestion_id(st: dict[str, Any], raw: Any) -> str | None:
    """Map a worker-provided subquestion id/name to the canonical metadata id."""
    subs = get_subquestions(st)
    if not subs:
        return str(raw).strip() if raw not in (None, "") else "main"
    if raw is None or str(raw).strip() == "":
        return None
    s = str(raw).strip()
    for sq in subs:
        if s == sq["id"] or s == sq["name"]:
            return sq["id"]
    m = re.search(r"(\d+)\s*$", s)
    if m:
        for sq in subs:
            if sq["id"] == m.group(1):
                return sq["id"]
    return None


def _subquestion_name(st: dict[str, Any], sid: str) -> str:
    for sq in get_subquestions(st):
        if sq["id"] == sid:
            return sq.get("name") or sid
    return sid


def default_sub_id(st: dict[str, Any]) -> str:
    """Default id for a single candidate flag without an explicit id."""
    subs = get_subquestions(st)
    if not subs:
        return "main"
    # Prefer the first subquestion that does not yet have a candidate.
    taken = set()
    for item in st.get("flags") or []:
        if isinstance(item, dict) and item.get("flag"):
            sid = match_subquestion_id(st, item.get("id") or item.get("sub_id"))
            if sid:
                taken.add(sid)
    for sq in subs:
        if sq["id"] not in taken:
            return sq["id"]
    return subs[0]["id"]


def normalize_flag_item(item: Any, st: dict[str, Any] | None = None, *, source_default: str = "worker") -> dict[str, Any]:
    if not isinstance(item, dict):
        item = {"flag": item}
    out = dict(item)
    raw_id = item.get("id", item.get("sub_id"))
    if st is not None and raw_id not in (None, ""):
        matched = match_subquestion_id(st, raw_id)
        sid = matched if matched else str(raw_id)
    else:
        sid = str(raw_id) if raw_id not in (None, "") else "main"
    name = item.get("name")
    if not name:
        name = _subquestion_name(st, sid) if st is not None else sid
    verified = bool(item.get("verified", item.get("flag_verified", False)))
    verified_at = item.get("verified_at", item.get("flag_verified_at"))
    flag = str(item.get("flag") or item.get("candidate_flag") or "").strip()
    reason = item.get("reason")
    source = item.get("source") or source_default
    out.update(
        {
            "id": sid,
            "name": str(name),
            "flag": flag,
            "verified": verified,
            "verified_at": verified_at if verified else None,
            "reason": reason,
            "source": source,
        }
    )
    # Keep optional platform confirmation metadata if present.
    if not verified:
        out.pop("platform_verified", None) if item.get("platform_verified") is not True else None
    return out


def normalize_flags(st: dict[str, Any]) -> list[dict[str, Any]]:
    """Migrate legacy single `flag`/`flag_verified` fields into `flags`."""
    items: list[dict[str, Any]] = []
    existing = st.get("flags")
    if isinstance(existing, dict):
        existing = [dict(v, id=k) if isinstance(v, dict) else {"id": k, "flag": v} for k, v in existing.items()]
    if isinstance(existing, list):
        for raw in existing:
            if isinstance(raw, dict):
                items.append(normalize_flag_item(raw, st))

    # Legacy list field occasionally used before the flags contract.
    legacy_list = st.get("sub_flags")
    if isinstance(legacy_list, list):
        for raw in legacy_list:
            if isinstance(raw, dict):
                items.append(normalize_flag_item(raw, st, source_default="legacy"))

    legacy_flag = str(st.get("flag") or st.get("candidate_flag") or "").strip()
    if legacy_flag and not any(it.get("flag") == legacy_flag for it in items):
        subs = get_subquestions(st)
        sid = subs[0]["id"] if subs else "main"
        legacy_verified = bool(st.get("flag_verified"))
        items.append(
            normalize_flag_item(
                {
                    "id": sid,
                    "name": _subquestion_name(st, sid),
                    "flag": legacy_flag,
                    "verified": legacy_verified,
                    "verified_at": st.get("flag_verified_at") if legacy_verified else None,
                    "reason": "ok" if legacy_verified else None,
                    "source": "legacy",
                },
                st,
                source_default="legacy",
            )
        )

    # Deduplicate exact (sub id, flag) pairs, merging verification conservatively.
    deduped: list[dict[str, Any]] = []
    index: dict[tuple[str, str], dict[str, Any]] = {}
    for it in items:
        key = (str(it.get("id") or "main"), str(it.get("flag") or ""))
        if key in index:
            prev = index[key]
            if it.get("verified") and not prev.get("verified"):
                prev["verified"] = True
                prev["verified_at"] = it.get("verified_at")
                prev["reason"] = it.get("reason")
            if it.get("platform_verified"):
                prev["platform_verified"] = True
            continue
        index[key] = it
        deduped.append(it)
    st["flags"] = deduped
    if deduped:
        if not st.get("flag"):
            st["flag"] = deduped[0].get("flag")
    return deduped


def sync_legacy_from_flags(st: dict[str, Any]) -> None:
    flags = st.get("flags") if isinstance(st.get("flags"), list) else normalize_flags(st)
    if flags:
        first = flags[0]
        st["flag"] = first.get("flag")
        st["candidate_flag"] = first.get("flag")
        st["flag_verified"] = bool(first.get("verified"))
        st["flag_verified_at"] = first.get("verified_at") if first.get("verified") else None
    else:
        st["flag"] = None
        st["flag_verified"] = False
        st["flag_verified_at"] = None


def compute_flag_progress(st: dict[str, Any]) -> dict[str, Any]:
    flags = st.get("flags")
    if not isinstance(flags, list):
        flags = normalize_flags(st)
    subs = get_subquestions(st)
    if subs:
        valid_ids = {sq["id"] for sq in subs}
        verified_ids: set[str] = set()
        for it in flags:
            if it.get("verified") and str(it.get("flag") or "").strip():
                sid = match_subquestion_id(st, it.get("id") or it.get("sub_id"))
                if sid in valid_ids:
                    verified_ids.add(sid)
        top = max(0, min(len(verified_ids), len(subs)))
        return {
            "verified": top,
            "total": len(subs),
            "complete": top == len(subs),
            "partial": 0 < top < len(subs),
            "progress": f"{top}/{len(subs)}",
        }
    any_verified = any(it.get("verified") and str(it.get("flag") or "").strip() for it in flags)
    return {
        "verified": 1 if any_verified else 0,
        "total": 1,
        "complete": any_verified,
        "partial": False,
        "progress": "1/1" if any_verified else "0/1",
    }


def apply_flag_outcome_status(st: dict[str, Any], *, stuck_reason: str | None = None) -> str:
    """Recompute solved/partial/stuck from the flags array (keeps abandoned/waiting)."""
    progress = compute_flag_progress(st)
    sync_legacy_from_flags(st)
    current = st.get("status")
    if current in ("abandoned", "waiting_target"):
        return str(current)
    if progress["complete"]:
        st["status"] = "solved"
        st["last_error"] = None
        return "solved"
    if progress["partial"]:
        st["status"] = "partial"
        st["last_error"] = f"partial: {progress['progress']} subquestions verified"
        return "partial"
    if current in ("solved", "solved_candidate", "partial") or stuck_reason:
        st["status"] = "stuck"
        if stuck_reason:
            st["last_error"] = stuck_reason
    return str(st.get("status"))


def normalize_status(st: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(st, dict):
        return st
    if not isinstance(st.get("metadata"), dict):
        st["metadata"] = {}
    normalize_flags(st)
    if "target" not in st:
        st["target"] = None
    if "target_request" not in st:
        st["target_request"] = None
    if "notes_updated_at" not in st:
        st["notes_updated_at"] = None
    if "last_activity_at" not in st:
        st["last_activity_at"] = None
    if "last_summary" not in st:
        st["last_summary"] = None
    if "last_next_steps" not in st:
        st["last_next_steps"] = None
    if "tokens_total" not in st or st.get("tokens_total") is None:
        st["tokens_total"] = int((st.get("last_usage") or {}).get("totalTokens") or 0) if isinstance(st.get("last_usage"), dict) else 0
    return st


def target_present(st: dict[str, Any]) -> bool:
    target = st.get("target")
    if not isinstance(target, dict):
        return False
    host = str(target.get("host") or "").strip()
    port = target.get("port")
    return bool(host) and port not in (None, "")


# ---------------------------------------------------------------------------
# Status / JSONL / activity IO
# ---------------------------------------------------------------------------


def read_status_path(path: Path) -> dict[str, Any] | None:
    try:
        with path.open("r", encoding="utf-8") as f:
            data = json.load(f)
        return normalize_status(data) if isinstance(data, dict) else None
    except Exception:
        return None


def read_status(cfg: dict[str, Any], cid: str) -> dict[str, Any] | None:
    return read_status_path(challenge_dir(cfg, cid) / "status.json")


def atomic_write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, path)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp_name)


@contextlib.contextmanager
def file_lock(cfg: dict[str, Any], name: str) -> Iterator[None]:
    lock_dir = path_cfg(cfg, "state_dir") / "locks"
    lock_dir.mkdir(parents=True, exist_ok=True)
    lock_path = lock_dir / (re.sub(r"[^A-Za-z0-9_.-]", "_", name) + ".lock")
    with lock_path.open("a+") as f:
        fcntl.flock(f.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(f.fileno(), fcntl.LOCK_UN)


def update_status(
    cfg: dict[str, Any],
    cid: str,
    mutator: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """Atomically read-modify-write one challenge status.json."""
    path = challenge_dir(cfg, cid) / "status.json"
    with file_lock(cfg, f"status_{slug_of(cid)}"):
        st = read_status_path(path)
        if st is None:
            raise FileNotFoundError(f"status.json missing for {cid}: {path}")
        if mutator is not None:
            mutator(st)
        st["updated_at"] = now_iso()
        atomic_write_json(path, st)
        return st


def append_jsonl(path: Path, record: dict[str, Any], lock_name: str | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n"
    lock_path = path.parent / ".jsonl.lock"
    with lock_path.open("a+") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        try:
            with path.open("a", encoding="utf-8") as f:
                f.write(line)
                f.flush()
        finally:
            fcntl.flock(lf.fileno(), fcntl.LOCK_UN)


def log_event(cfg: dict[str, Any], event: str, **fields: Any) -> None:
    record = {"ts": now_iso(), "event": event}
    record.update(fields)
    append_jsonl(path_cfg(cfg, "events_log"), record)


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    out: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    out.append(obj)
            except Exception:
                continue
    return out


def append_activity(
    cfg: dict[str, Any],
    cid: str,
    kind: str,
    summary: str,
    *,
    tool: str | None = None,
    tokens: dict[str, Any] | None = None,
    update: bool = True,
    **extra: Any,
) -> dict[str, Any]:
    """Append one line to <challenge>/activity.jsonl (summary truncated to 200)."""
    record: dict[str, Any] = {
        "ts": now_iso(),
        "kind": kind,
        "summary": str(summary or "").replace("\n", " ").strip()[:200],
    }
    if tool:
        record["tool"] = str(tool)
    if tokens:
        record["tokens"] = tokens
    for k, v in extra.items():
        if v is not None:
            record[k] = v
    cdir = challenge_dir(cfg, cid)
    if cdir.exists():
        append_jsonl(cdir / "activity.jsonl", record)
    if update:
        def mut(st: dict[str, Any]) -> None:
            st["last_activity_at"] = record["ts"]
            if kind == "note":
                st["notes_updated_at"] = record["ts"]

        try:
            update_status(cfg, cid, mut)
        except FileNotFoundError:
            pass
    return record


def append_human_note(cfg: dict[str, Any], cid: str, text: str, *, marker: str = "[human]") -> str:
    cdir = challenge_dir(cfg, cid)
    notes_path = cdir / "notes.md"
    line = f"- [{now_iso()}] {marker} {text.strip()}\n"
    with file_lock(cfg, f"notes_{slug_of(cid)}"):
        existing = notes_path.read_text(encoding="utf-8", errors="replace") if notes_path.exists() else ""
        if existing and not existing.endswith("\n"):
            existing += "\n"
        notes_path.write_text(existing + line, encoding="utf-8")
    try:
        append_activity(cfg, cid, "note", f"{marker} {text}", update=False)
        update_status(cfg, cid, lambda st: st.__setitem__("notes_updated_at", now_iso()))
    except FileNotFoundError:
        pass
    return line


def inspect_activity(cdir: Path) -> dict[str, Any]:
    """Return the latest activity timestamp and whether a tool is still in flight."""
    path = cdir / "activity.jsonl"
    last_ts: float | None = None
    open_tools: dict[str, float | None] = {}
    if path.exists():
        try:
            with path.open("r", encoding="utf-8", errors="replace") as f:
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
                    ts = parse_iso(rec.get("ts"))
                    if ts is not None:
                        last_ts = ts if last_ts is None else max(last_ts, ts)
                    phase = rec.get("phase")
                    call_id = rec.get("tool_call_id")
                    if call_id:
                        if phase == "start" or (phase is None and rec.get("kind") == "tool"):
                            open_tools[str(call_id)] = ts
                        elif phase in ("end", "result"):
                            open_tools.pop(str(call_id), None)
        except Exception:
            pass
    return {
        "last_ts": last_ts,
        "in_flight": bool(open_tools),
        "open_tools": len(open_tools),
    }


def summarize_notes(text: str, limit: int = 6000) -> str:
    """Compact long notes while preserving head, key/summary lines, and tail."""
    text = text or ""
    limit = max(400, int(limit))
    if len(text) <= limit:
        return text
    original = len(text)
    lines = text.splitlines()
    summary_block: list[str] = []
    # Preserve an explicit summary/结论 section if the worker wrote one.
    for i, line in enumerate(lines):
        if re.match(r"^\s*#{1,6}\s*(summary|摘要|结论|tl;?dr)\b", line, re.IGNORECASE):
            summary_block.append(line.rstrip())
            for nxt in lines[i + 1 :]:
                if re.match(r"^\s*#{1,6}\s+", nxt):
                    break
                summary_block.append(nxt.rstrip())
                if len("\n".join(summary_block)) > limit * 0.4 or len(summary_block) > 60:
                    break
            break
    key_pattern = re.compile(
        r"(flag\s*\{|subquestion|sub[-_ ]?\d|子题|结论|summary|found|solved|verified|stuck|blocked|next\s*step|hypothesis|assumption|TODO)",
        re.IGNORECASE,
    )
    key_lines: list[str] = []
    seen_lines = set(summary_block)
    for line in lines:
        if line in seen_lines:
            continue
        if key_pattern.search(line):
            key_lines.append(line.rstrip())
            if len(key_lines) >= 25:
                break
    marker = f"[notes summarized: original {original} chars; preserved head + key/summary lines + tail]"
    budget = max(200, limit - len(marker) - 20)
    tail_budget = int(budget * 0.38)
    head_budget = int(budget * 0.32)
    mid_budget = max(80, budget - head_budget - tail_budget)
    middle_parts: list[str] = []
    if summary_block:
        middle_parts.append("\n".join(summary_block))
    if key_lines:
        remaining = mid_budget - len("\n".join(middle_parts))
        if remaining > 40:
            middle_parts.append("\n".join(key_lines)[:remaining])
    middle = "\n".join(p for p in middle_parts if p).strip()
    if not middle:
        middle = "\n".join(lines[1:-1])[:mid_budget]
    head = text[:head_budget]
    tail = text[-tail_budget:]
    out = f"{marker}\n--- head ---\n{head}\n--- key/summary ---\n{middle}\n--- tail ---\n{tail}"
    return out[: limit + len(marker) + 80]


def load_prompt(cfg: dict[str, Any], name: str) -> str:
    path = path_cfg(cfg, "prompts_dir") / name
    return path.read_text(encoding="utf-8")


def active_wave(cfg: dict[str, Any]) -> int | None:
    """Return the currently active wave (1..3), or None when wave gating is off."""
    start = (cfg.get("competition") or {}).get("start_time") or ""
    if not start:
        return None
    start_ts = parse_iso(start)
    if start_ts is None:
        return None
    elapsed_min = max(0.0, (now_ts() - start_ts) / 60.0)
    starts = (cfg.get("competition") or {}).get("wave_start_minutes") or [0, 45, 180]
    wave = 1
    for idx, threshold in enumerate(starts, start=1):
        if elapsed_min >= float(threshold):
            wave = idx
    return wave


def verify_flag_format(cfg: dict[str, Any], flag: str, status: dict[str, Any]) -> tuple[bool, str]:
    flag = (flag or "").strip()
    if not flag:
        return False, "empty flag"
    meta = status.get("metadata") or {}
    pattern = meta.get("flag_regex") or (cfg.get("flag") or {}).get("regex")
    if not pattern:
        return False, "no flag regex configured"
    try:
        compiled = re.compile(pattern)
    except re.error as exc:
        return False, f"invalid flag regex: {exc}"
    if not compiled.fullmatch(flag):
        return False, "flag does not match configured format"
    prefix = meta.get("flag_prefix")
    if prefix is None:
        prefix = (cfg.get("flag") or {}).get("prefix") or ""
    if prefix and not flag.startswith(prefix):
        return False, f"flag does not start with required prefix {prefix!r}"
    return True, "ok"
