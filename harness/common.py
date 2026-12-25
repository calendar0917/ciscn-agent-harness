"""Shared filesystem/config helpers for the CTF harness (stdlib only)."""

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


def read_status_path(path: Path) -> dict[str, Any] | None:
    try:
        with path.open("r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else None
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
