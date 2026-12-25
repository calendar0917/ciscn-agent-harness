#!/usr/bin/env python3
"""Create challenge directories from manual metadata or an inbox drop folder.

Inbox conventions (all under paths.inbox_dir):
  inbox/<category>__<name>/meta.json           + attachments next to it
  inbox/<category>/<name>/meta.json            + attachments next to it
  inbox/<bundle>/meta.toml                     (category/name inside meta)
Directories without meta.json/meta.toml are inferred from `category__name`.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import tomllib
from pathlib import Path
from typing import Any

from common import (
    DIFFICULTIES,
    INTERACTIONS,
    atomic_write_json,
    challenge_dir,
    compute_flag_progress,
    ensure_runtime_dirs,
    load_config,
    log_event,
    normalize_interaction,
    normalize_subquestions,
    normalize_status,
    now_iso,
    path_cfg,
    read_status,
    safe_component,
)

META_FILENAMES = ("meta.json", "metadata.json", "meta.toml", "metadata.toml")


def default_notes(status: dict[str, Any]) -> str:
    desc = status.get("description") or "(no description)"
    return f"""# {status['title']} ({status['id']})

- category: `{status['category']}`
- difficulty: `{status['difficulty']}`
- wave: `{status['wave']}`
- points: `{status['points']}`
- status: `{status['status']}`

## Description

{desc}

## Notes / progress

- [{now_iso()}] intake created. TODO: triage files in `dist/`, unpack into `work/`, write solve script in `exp/`.
"""


def _copy_into_dist(src: Path, dist_dir: Path, rel: Path | None = None) -> list[str]:
    copied: list[str] = []
    if not src.exists():
        return copied
    dist_dir.mkdir(parents=True, exist_ok=True)
    if src.is_dir():
        target = dist_dir / (rel or Path(src.name))
        if target.exists():
            if target.is_dir():
                shutil.rmtree(target)
            else:
                target.unlink()
        shutil.copytree(src, target)
        for p in target.rglob("*"):
            if p.is_file():
                copied.append(str(p.relative_to(dist_dir)))
    else:
        target = dist_dir / (rel or Path(src.name))
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, target)
        copied.append(str(target.relative_to(dist_dir)))
    return copied


def create_challenge(
    cfg: dict[str, Any],
    *,
    category: str,
    name: str,
    title: str | None = None,
    description: str = "",
    difficulty: str = "easy",
    wave: int | None = None,
    points: int = 0,
    attachments: list[Path] | None = None,
    tags: list[str] | None = None,
    flag_regex: str | None = None,
    flag_prefix: str | None = None,
    minimal_prompt: bool = False,
    interaction: str | None = None,
    subquestions: Any = None,
    python_env: str | None = None,
    metadata: dict[str, Any] | None = None,
    source: str = "manual",
    force: bool = False,
) -> dict[str, Any]:
    ensure_runtime_dirs(cfg)
    safe_component(category, "category")
    safe_component(name, "name")
    cid = f"{category}/{name}"
    if difficulty not in DIFFICULTIES:
        raise ValueError(f"difficulty must be one of {DIFFICULTIES}, got {difficulty!r}")
    if wave is None:
        wave_by_diff = (cfg.get("intake") or {}).get("wave_by_difficulty") or {}
        wave = int(wave_by_diff.get(difficulty, 1))
    if wave not in (1, 2, 3):
        raise ValueError(f"wave must be 1, 2 or 3, got {wave!r}")

    cdir = challenge_dir(cfg, cid)
    status_path = cdir / "status.json"
    if status_path.exists() and not force:
        raise FileExistsError(f"challenge already exists: {cdir} (use --force to overwrite status)")

    (cdir / "dist").mkdir(parents=True, exist_ok=True)
    (cdir / "work").mkdir(parents=True, exist_ok=True)
    (cdir / "exp").mkdir(parents=True, exist_ok=True)

    copied: list[str] = []
    for src in attachments or []:
        copied.extend(_copy_into_dist(Path(src), cdir / "dist", Path(Path(src).name)))

    meta: dict[str, Any] = dict(metadata or {})
    meta["source"] = source
    if tags:
        meta["tags"] = tags
    if flag_regex:
        meta["flag_regex"] = flag_regex
    if flag_prefix:
        meta["flag_prefix"] = flag_prefix
    if minimal_prompt:
        meta["minimal_prompt"] = True

    # Interaction type: static (default) / local / remote. Legacy
    # metadata.challenge_type (e.g. "dynamic-container") is mapped on read.
    effective_interaction = normalize_interaction(
        interaction if interaction is not None else (meta.get("interaction") or meta.get("challenge_type")),
        meta,
    )
    if effective_interaction not in INTERACTIONS:
        raise ValueError(f"interaction must be one of {INTERACTIONS}, got {effective_interaction!r}")
    meta["interaction"] = effective_interaction

    sub_input = subquestions
    if sub_input is None:
        sub_input = meta.get("subquestions") or meta.get("sub_challenges")
    normalized_subs = normalize_subquestions(sub_input)
    if normalized_subs:
        meta["subquestions"] = normalized_subs

    env_path = python_env if python_env is not None else meta.get("python_env")
    if env_path:
        meta["python_env"] = str(env_path)
    else:
        venv_python = cdir / "work" / ".venv" / "bin" / "python"
        if venv_python.exists():
            try:
                meta["python_env"] = str(venv_python.relative_to(cdir))
            except ValueError:
                meta["python_env"] = str(venv_python)
    meta["attachments"] = copied

    ts = now_iso()
    status: dict[str, Any] = {
        "id": cid,
        "category": category,
        "name": name,
        "title": title or name,
        "description": description,
        "difficulty": difficulty,
        "wave": wave,
        "points": points,
        "tags": tags or [],
        "interaction": effective_interaction,
        "subquestions": normalized_subs,
        "status": "todo",
        "flag": None,
        "flag_verified": False,
        "flag_verified_at": None,
        "flags": [],
        "attempts": 0,
        "max_attempts": meta.get("max_attempts"),
        "worker_pid": None,
        "started_at": None,
        "finished_at": None,
        "elapsed_sec": None,
        "total_elapsed_sec": 0,
        "container": None,
        "target": None,
        "target_request": None,
        "consult_request": None,
        "last_error": None,
        "last_summary": None,
        "last_next_steps": None,
        "notes_updated_at": ts,
        "last_activity_at": None,
        "tokens_total": 0,
        "priority": None,
        "private_note": None,
        "metadata": meta,
        "created_at": ts,
        "updated_at": ts,
    }
    status = normalize_status(status)
    if not (cdir / "notes.md").exists() or force:
        (cdir / "notes.md").write_text(default_notes(status), encoding="utf-8")
    atomic_write_json(status_path, status)
    log_event(cfg, "challenge_created", challenge_id=cid, source=source, attachments=len(copied))
    return status


def _read_meta_file(path: Path) -> dict[str, Any]:
    if path.suffix == ".toml":
        with path.open("rb") as f:
            return tomllib.load(f)
    with path.open("r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError(f"meta file must contain an object: {path}")
    return data


def _find_meta(bundle_dir: Path) -> Path | None:
    for fn in META_FILENAMES:
        p = bundle_dir / fn
        if p.is_file():
            return p
    return None


def _infer_meta(bundle_dir: Path, inferred_cat: str | None, inferred_name: str | None) -> dict[str, Any]:
    meta_path = _find_meta(bundle_dir)
    if meta_path:
        meta = _read_meta_file(meta_path)
    else:
        meta = {}
    raw_name = meta.get("name") or inferred_name or bundle_dir.name
    if inferred_name is None and "__" in raw_name:
        inferred_cat, inferred_name = raw_name.split("__", 1)
        meta.setdefault("category", inferred_cat)
        meta.setdefault("name", inferred_name)
    elif inferred_name is None and "__" in bundle_dir.name:
        c, n = bundle_dir.name.split("__", 1)
        meta.setdefault("category", c)
        meta.setdefault("name", n)
    elif inferred_cat:
        meta.setdefault("category", inferred_cat)
        meta.setdefault("name", raw_name)
    else:
        meta.setdefault("name", raw_name)
    return meta


def discover_inbox_bundles(inbox_dir: Path) -> list[tuple[Path, str | None, str | None]]:
    if not inbox_dir.exists():
        return []
    bundles: list[tuple[Path, str | None, str | None]] = []
    for entry in sorted(inbox_dir.iterdir()):
        if not entry.is_dir() or entry.name.startswith("."):
            continue
        if _find_meta(entry):
            bundles.append((entry, None, None))
            continue
        # Two-level layout: inbox/<category>/<name>/
        child_dirs = [c for c in sorted(entry.iterdir()) if c.is_dir() and not c.name.startswith(".")]
        if child_dirs and "__" not in entry.name:
            for child in child_dirs:
                bundles.append((child, entry.name, child.name))
        else:
            bundles.append((entry, None, None))
    return bundles


def intake_from_bundle(
    cfg: dict[str, Any],
    bundle_dir: Path,
    inferred_cat: str | None = None,
    inferred_name: str | None = None,
    *,
    force: bool = False,
    remove: bool = False,
) -> dict[str, Any]:
    meta = _infer_meta(bundle_dir, inferred_cat, inferred_name)
    category = str(meta.get("category") or infer_category(bundle_dir))
    name = str(meta.get("name") or bundle_dir.name.replace("__", "_"))
    title = meta.get("title") or name
    description = meta.get("description") or ""
    if not description:
        for cand in ("description.txt", "README.md", "readme.txt"):
            p = bundle_dir / cand
            if p.is_file():
                description = p.read_text(encoding="utf-8", errors="replace")[:4000]
                break
    difficulty = str(meta.get("difficulty") or "easy")
    wave = meta.get("wave")
    points = int(meta.get("points") or 0)
    tags = list(meta.get("tags") or [])
    flag_regex = meta.get("flag_regex")
    flag_prefix = meta.get("flag_prefix")
    minimal_prompt = bool(meta.get("minimal_prompt") or False)
    interaction = meta.get("interaction") or meta.get("challenge_type")
    subquestions = meta.get("subquestions") or meta.get("sub_challenges")
    python_env = meta.get("python_env")

    attachment_names = meta.get("attachments")
    if attachment_names:
        attachments = [bundle_dir / a for a in attachment_names]
    else:
        attachments = []
        for p in sorted(bundle_dir.iterdir()):
            if p.name in META_FILENAMES or p.name.startswith("."):
                continue
            if p.is_file() and p.name in ("description.txt", "README.md", "readme.txt") and not description:
                continue
            attachments.append(p)

    extra_meta = {
        k: v
        for k, v in meta.items()
        if k
        not in {
            "category",
            "name",
            "title",
            "description",
            "difficulty",
            "wave",
            "points",
            "tags",
            "flag_regex",
            "flag_prefix",
            "minimal_prompt",
            "interaction",
            "challenge_type",
            "subquestions",
            "sub_challenges",
            "python_env",
            "attachments",
        }
    }
    status = create_challenge(
        cfg,
        category=category,
        name=name,
        title=title,
        description=description,
        difficulty=difficulty,
        wave=wave,
        points=points,
        attachments=attachments,
        tags=tags,
        flag_regex=flag_regex,
        flag_prefix=flag_prefix,
        minimal_prompt=minimal_prompt,
        interaction=interaction,
        subquestions=subquestions,
        python_env=python_env,
        metadata=extra_meta,
        source=f"inbox:{bundle_dir}",
        force=force,
    )
    if remove:
        shutil.rmtree(bundle_dir, ignore_errors=True)
    return status


def infer_category(bundle_dir: Path) -> str:
    for cat in ("pwn", "web", "crypto", "rev", "forensics", "ml", "misc", "test"):
        if cat in bundle_dir.name.lower() or cat in bundle_dir.parent.name.lower():
            return cat
    return "misc"


def parse_meta_pairs(pairs: list[str] | None) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for pair in pairs or []:
        if "=" not in pair:
            raise ValueError(f"--meta expects key=value, got {pair!r}")
        k, v = pair.split("=", 1)
        out[k.strip()] = v.strip()
    return out


def parse_subquestions_arg(value: str | None) -> Any:
    if not value:
        return None
    p = Path(value)
    if p.is_file():
        return _read_meta_file(p)
    text = value.strip()
    if text.startswith("[") or text.startswith("{"):
        return json.loads(text)
    return [part.strip() for part in text.split(",") if part.strip()]


def cmd_create(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    description = args.description or ""
    if args.description_file:
        description = Path(args.description_file).read_text(encoding="utf-8")
    meta = parse_meta_pairs(args.meta)
    if args.meta_file:
        meta.update(_read_meta_file(Path(args.meta_file)))
    if not args.category or not args.name:
        print("error: --category and --name are required (or use --scan-inbox)", file=sys.stderr)
        return 2
    status = create_challenge(
        cfg,
        category=args.category,
        name=args.name,
        title=args.title,
        description=description,
        difficulty=args.difficulty,
        wave=args.wave,
        points=args.points,
        attachments=[Path(p) for p in (args.dist or [])],
        tags=[t.strip() for t in (args.tags or "").split(",") if t.strip()],
        flag_regex=args.flag_regex,
        flag_prefix=args.flag_prefix,
        minimal_prompt=args.minimal_prompt,
        interaction=args.interaction or meta.get("interaction") or meta.get("challenge_type"),
        subquestions=parse_subquestions_arg(args.subquestions)
        if args.subquestions
        else (meta.get("subquestions") or meta.get("sub_challenges")),
        python_env=args.python_env or meta.get("python_env"),
        metadata=meta,
        source="manual",
        force=args.force,
    )
    print(f"created {status['id']} -> {challenge_dir(cfg, status['id'])}")
    return 0


def cmd_scan(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    inbox = Path(args.inbox).resolve() if args.inbox else path_cfg(cfg, "inbox_dir")
    inbox.mkdir(parents=True, exist_ok=True)
    bundles = discover_inbox_bundles(inbox)
    if not bundles:
        print(f"inbox empty: {inbox}")
        return 0
    failures = 0
    for bundle_dir, cat, name in bundles:
        try:
            status = intake_from_bundle(
                cfg, bundle_dir, cat, name, force=args.force, remove=args.remove_inbox
            )
            print(f"intake {bundle_dir} -> {status['id']} ({status['difficulty']}, wave {status['wave']})")
        except Exception as exc:
            failures += 1
            print(f"intake failed for {bundle_dir}: {exc}", file=sys.stderr)
    return 1 if failures else 0


def cmd_list(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    root = path_cfg(cfg, "challenges_dir")
    if not root.exists():
        print("(no challenges)")
        return 0
    for status_path in sorted(root.glob("*/*/status.json")):
        st = read_status(cfg, f"{status_path.parent.parent.name}/{status_path.parent.name}")
        if st:
            progress = compute_flag_progress(st)
            extra = f" flags={progress['progress']}" if st.get("subquestions") or (st.get("metadata") or {}).get("subquestions") else ""
            print(
                f"{st['id']:30s} {st['status']:8s} wave={st.get('wave')} diff={st.get('difficulty')} "
                f"interaction={st.get('interaction') or (st.get('metadata') or {}).get('interaction') or 'static'} "
                f"flag={st.get('flag')}{extra}"
            )
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="CTF harness intake")
    ap.add_argument("--config", default=None)
    ap.add_argument("--scan-inbox", action="store_true")
    ap.add_argument("--inbox", default=None)
    ap.add_argument("--remove-inbox", action="store_true", help="delete bundle from inbox after intake")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--category")
    ap.add_argument("--name")
    ap.add_argument("--title")
    ap.add_argument("--description")
    ap.add_argument("--description-file")
    ap.add_argument("--difficulty", default="easy", choices=["triage", "easy", "medium", "hard"])
    ap.add_argument("--wave", type=int, choices=[1, 2, 3])
    ap.add_argument("--points", type=int, default=0)
    ap.add_argument("--dist", nargs="*", help="attachment files/dirs to copy into dist/")
    ap.add_argument("--tags", default="")
    ap.add_argument("--flag-regex")
    ap.add_argument("--flag-prefix")
    ap.add_argument("--meta", action="append", help="extra metadata key=value")
    ap.add_argument("--meta-file", help="JSON/TOML metadata file")
    ap.add_argument("--minimal-prompt", action="store_true")
    ap.add_argument(
        "--interaction",
        choices=list(INTERACTIONS),
        default=None,
        help="challenge interaction type (default: static)",
    )
    ap.add_argument("--subquestions", default=None, help="JSON list/string or path to JSON/TOML subquestions")
    ap.add_argument("--python-env", default=None, help="Python interpreter/venv path for solving")
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args(argv)
    cfg = load_config(args.config)
    if args.scan_inbox:
        return cmd_scan(args, cfg)
    if args.list:
        return cmd_list(args, cfg)
    return cmd_create(args, cfg)


if __name__ == "__main__":
    raise SystemExit(main())
