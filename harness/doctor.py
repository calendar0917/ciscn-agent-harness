#!/usr/bin/env python3
"""Environment preflight / doctor for the CTF harness.

Checks Docker, sandbox/target images, host memory, disk, pi CLI + configured
worker/consult models (via `pi --list-models`, never by invoking a model),
harness test script, writable state/challenges dirs, dynamic policy validity,
and local benchmark target containers.

All checks are read-only. Output is a JSON object (`--json`) or a concise
Chinese text report; exit code is 1 when any check is `fail`, else 0.
"""

from __future__ import annotations

import argparse
import copy
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from common import (
    HARNESS_DIR,
    PolicyError,
    get_effective_policy,
    get_sandbox_config,
    load_config,
    now_iso,
    path_cfg,
    read_meminfo_available_mb,
    resolve_path,
)

# Local benchmark targets are an offline simulation helper, NOT the production
# competition model (production targets are platform-issued remote instances).
DEFAULT_TARGETS_REL = "../benchmark/2025-quals/targets"


def targets_dir(cfg: dict[str, Any]) -> Path:
    raw = (cfg.get("orchestrator") or {}).get("targets_dir")
    if raw:
        return resolve_path(cfg, str(raw))
    return resolve_path(cfg, DEFAULT_TARGETS_REL)


def targets_scripts(cfg: dict[str, Any]) -> dict[str, Path]:
    d = targets_dir(cfg)
    return {
        "dir": d,
        "targets_json": d / "targets.json",
        "start": d / "start_target.sh",
        "stop": d / "stop_target.sh",
        "restart": d / "restart_target.sh",
    }


def load_targets_config(cfg: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
    paths = targets_scripts(cfg)
    tj = paths["targets_json"]
    if not tj.is_file():
        return None, f"targets.json not found at {tj}"
    try:
        data = json.loads(tj.read_text(encoding="utf-8"))
    except Exception as exc:
        return None, f"cannot parse {tj}: {exc}"
    if not isinstance(data, dict) or not isinstance(data.get("targets"), dict):
        return None, f"invalid targets.json shape: {tj}"
    return data, None


def resolve_target_keys(cfg: dict[str, Any], arg: str | None) -> tuple[list[str] | None, str | None]:
    data, err = load_targets_config(cfg)
    if err or data is None:
        return None, err
    targets = data["targets"]
    if arg is None:
        return list(targets.keys()), None
    if arg in ("--all", "all", "*"):
        return list(targets.keys()), None
    for cid, ent in targets.items():
        if not isinstance(ent, dict):
            continue
        slug = ent.get("slug")
        cat = ent.get("category")
        candidates = {cid, slug, f"{cat}/{slug}" if cat and slug else None}
        if arg in candidates:
            return [cid], None
    return None, f"unknown local target: {arg} (available: {', '.join(targets.keys()) or 'none'})"


def _docker_ps_targets(*, timeout: float = 5.0) -> tuple[dict[str, dict[str, str]], str | None]:
    exe = shutil.which("docker")
    if not exe:
        return {}, "docker executable not found"
    try:
        proc = subprocess.run(
            [
                exe,
                "ps",
                "-a",
                "--filter",
                "label=ciscn.target=1",
                "--format",
                "{{.Names}}\t{{.State}}\t{{.Status}}",
            ],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except Exception as exc:
        return {}, f"docker ps failed: {exc}"
    if proc.returncode != 0:
        return {}, (proc.stderr or proc.stdout or "docker ps failed").strip()[:300]
    out: dict[str, dict[str, str]] = {}
    for line in (proc.stdout or "").splitlines():
        parts = line.rstrip("\n").split("\t")
        if not parts or not parts[0]:
            continue
        name = parts[0].strip()
        state = parts[1].strip() if len(parts) > 1 else ""
        status = parts[2].strip() if len(parts) > 2 else ""
        health = ""
        low = status.lower()
        if "(healthy)" in low:
            health = "healthy"
        elif "(unhealthy)" in low:
            health = "unhealthy"
        elif "(health: starting)" in low:
            health = "starting"
        out[name] = {"state": state, "status": status, "health": health}
    return out, None


def local_targets_status(
    cfg: dict[str, Any], arg: str | None = None, *, timeout: float = 5.0
) -> dict[str, Any]:
    """Read-only status of local benchmark target containers (docker ps)."""
    paths = targets_scripts(cfg)
    data, err = load_targets_config(cfg)
    if err or data is None:
        return {
            "ok": False,
            "available": False,
            "targets_dir": str(paths["dir"]),
            "targets_file": str(paths["targets_json"]),
            "error": err,
            "targets": [],
            "running": 0,
            "unhealthy": 0,
            "expected": 0,
        }
    keys, kerr = resolve_target_keys(cfg, arg)
    if kerr or keys is None:
        return {
            "ok": False,
            "available": True,
            "targets_dir": str(paths["dir"]),
            "targets_file": str(paths["targets_json"]),
            "error": kerr,
            "targets": [],
            "running": 0,
            "unhealthy": 0,
            "expected": 0,
        }
    ps_map, docker_err = _docker_ps_targets(timeout=timeout)
    targets: list[dict[str, Any]] = []
    running = 0
    unhealthy = 0
    for key in keys:
        ent = data["targets"].get(key)
        if not isinstance(ent, dict):
            continue
        cname = str(ent.get("container_name") or f"ciscn-target-{ent.get('slug', key)}")
        info = ps_map.get(cname)
        if docker_err:
            state = "unknown"
            status = docker_err
            health = ""
            is_running = False
        elif info is None:
            state = "missing"
            status = "container not created"
            health = ""
            is_running = False
        else:
            state = info["state"] or "unknown"
            status = info["status"]
            health = info["health"]
            is_running = state == "running"
        if is_running:
            running += 1
        if health == "unhealthy" or state in ("dead", "exited"):
            unhealthy += 1
        targets.append(
            {
                "challenge_id": key,
                "slug": ent.get("slug"),
                "container": cname,
                "image": ent.get("image"),
                "port": ent.get("port"),
                "url": ent.get("url"),
                "running": is_running,
                "state": state,
                "status": status,
                "health": health or None,
            }
        )
    return {
        "ok": True,
        "available": True,
        "targets_dir": str(paths["dir"]),
        "targets_file": str(paths["targets_json"]),
        "docker_error": docker_err,
        "targets": targets,
        "running": running,
        "unhealthy": unhealthy,
        "expected": len(targets),
    }


def _check(name: str, status: str, message: str, suggestion: str | None = None, **details: Any) -> dict[str, Any]:
    item: dict[str, Any] = {"name": name, "status": status, "message": message}
    if suggestion:
        item["suggestion"] = suggestion
    if details:
        item["details"] = details
    return item


def _run_cmd(cmd: list[str], timeout: float = 10.0) -> tuple[int | None, str, str]:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except Exception as exc:
        return None, "", str(exc)


def _resolve_executable(value: str | None) -> str | None:
    if not value:
        return None
    if "/" in value:
        p = Path(value)
        if p.is_file() and os.access(p, os.X_OK):
            return str(p)
        return None
    return shutil.which(value)


def _parse_models_output(text: str) -> list[tuple[str, str]]:
    entries: list[tuple[str, str]] = []
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        low = line.lower()
        if low.startswith("provider") and "model" in low:
            continue
        parts = line.split()
        if len(parts) >= 2:
            entries.append((parts[0], parts[1]))
        elif len(parts) == 1:
            if "/" in parts[0]:
                prov, model = parts[0].split("/", 1)
                entries.append((prov, model))
            else:
                entries.append(("", parts[0]))
    return entries


def _model_configured(entries: list[tuple[str, str]], provider: str, model: str) -> bool:
    provider = (provider or "").strip().lower()
    model = (model or "").strip().lower()
    if not model:
        return False
    for prov, mid in entries:
        p = prov.strip().lower()
        m = mid.strip().lower()
        if provider:
            if p == provider and (m == model or m.endswith("/" + model) or model.endswith("/" + m)):
                return True
        else:
            if m == model or model.endswith("/" + m) or m.endswith("/" + model):
                return True
    # Fallback: combined provider/model token anywhere in table line.
    return False


def run_doctor(cfg: dict[str, Any], *, check_local_targets: bool = True) -> dict[str, Any]:
    """Run all environment checks. Read-only; returns structured result."""
    checks: list[dict[str, Any]] = []
    effective_cfg = copy.deepcopy(cfg)
    # Apply dynamic policy (read-only copy) so memory thresholds reflect policy.
    policy_lookup: dict[str, Any] | None = None
    policy_err: str | None = None
    try:
        policy_lookup = get_effective_policy(effective_cfg, strict=True)
        effective_cfg["scheduling"] = dict(effective_cfg.get("scheduling") or {})
        effective_cfg["scheduling"]["max_workers"] = policy_lookup["effective"]["max_workers"]
        effective_cfg["scheduling"]["min_free_mem_mb"] = policy_lookup["effective"]["min_free_mem_mb"]
        effective_cfg["pi"] = dict(effective_cfg.get("pi") or {})
        effective_cfg["pi"]["thinking"] = policy_lookup["effective"]["default_thinking"]
    except PolicyError as exc:
        policy_err = str(exc)

    # 1. Dynamic policy file validity.
    if policy_err:
        checks.append(
            _check(
                "policy",
                "fail",
                f"dynamic policy invalid: {policy_err}",
                "fix state/policy.json (ctl policy get/set; see README policy contract)",
                path=policy_lookup.get("path") if policy_lookup else None,
            )
        )
    elif policy_lookup:
        checks.append(
            _check(
                "policy",
                "pass",
                f"policy ok (overrides={len(policy_lookup.get('overrides') or {})})",
                effective=policy_lookup.get("effective"),
                path=policy_lookup.get("path"),
                exists=policy_lookup.get("exists"),
            )
        )

    # 2. Docker daemon.
    docker_exe = shutil.which("docker")
    docker_ok = False
    docker_version = ""
    if not docker_exe:
        checks.append(
            _check(
                "docker_daemon",
                "fail",
                "docker executable not found in PATH",
                "install Docker or disable [sandbox].enabled=false for host-only legacy mode",
            )
        )
    else:
        rc, out, err = _run_cmd([docker_exe, "info", "--format", "{{.ServerVersion}}"], timeout=8.0)
        if rc == 0 and out.strip():
            docker_ok = True
            docker_version = out.strip().splitlines()[0]
            checks.append(_check("docker_daemon", "pass", f"docker daemon reachable (server {docker_version})"))
        else:
            checks.append(
                _check(
                    "docker_daemon",
                    "fail",
                    f"docker daemon unavailable: {(err or out or 'docker info failed').strip()[:240]}",
                    "start docker daemon or check permissions (docker group)",
                )
            )

    # 3. Sandbox images.
    sb = get_sandbox_config(cfg)
    images = sorted(set(str(v) for v in (sb.get("image_by_category") or {}).values()) | {str(sb.get("default_image"))})
    images = [img for img in images if img]
    if not images:
        checks.append(_check("sandbox_images", "warn", "no sandbox images configured"))
    elif not docker_ok:
        checks.append(
            _check(
                "sandbox_images",
                "warn" if not sb.get("enabled") else "fail",
                f"cannot verify {len(images)} sandbox image(s): docker daemon unavailable",
                "fix docker first, then run doctor again",
                images=images,
            )
        )
    else:
        missing = []
        for img in images:
            rc, _, _ = _run_cmd([docker_exe or "docker", "image", "inspect", img], timeout=8.0)
            if rc != 0:
                missing.append(img)
        if missing:
            checks.append(
                _check(
                    "sandbox_images",
                    "fail" if sb.get("enabled") else "warn",
                    f"missing sandbox image(s): {', '.join(missing)}",
                    "build images with bash docker/build.sh (or check image_by_category)",
                    missing=missing,
                    images=images,
                )
            )
        else:
            checks.append(
                _check(
                    "sandbox_images",
                    "pass",
                    f"all {len(images)} sandbox image(s) present",
                    images=images,
                )
            )

    # 4. Local benchmark target images (optional; offline benchmark helper only).
    tdata, terr = load_targets_config(cfg)
    if terr or tdata is None:
        checks.append(
            _check(
                "target_images",
                "warn",
                f"local benchmark targets not configured: {terr}",
                "local targets are optional (offline benchmark simulation); production remote targets come from the platform",
            )
        )
    else:
        target_images = sorted(
            {
                str(ent.get("image"))
                for ent in tdata["targets"].values()
                if isinstance(ent, dict) and ent.get("image")
            }
        )
        if not docker_ok:
            checks.append(
                _check(
                    "target_images",
                    "warn",
                    f"cannot verify {len(target_images)} local target image(s): docker daemon unavailable",
                    images=target_images,
                )
            )
        else:
            missing_t = []
            for img in target_images:
                rc, _, _ = _run_cmd([docker_exe or "docker", "image", "inspect", img], timeout=8.0)
                if rc != 0:
                    missing_t.append(img)
            if missing_t:
                checks.append(
                    _check(
                        "target_images",
                        "warn",
                        f"local target image(s) not built yet: {', '.join(missing_t)}",
                        "optional benchmark only: start_target.sh builds on demand (ctl target start <id>)",
                        missing=missing_t,
                    )
                )
            else:
                checks.append(
                    _check(
                        "target_images",
                        "pass",
                        f"all {len(target_images)} local benchmark target image(s) present",
                        images=target_images,
                    )
                )

    # 5. Host memory guard.
    sched = effective_cfg.get("scheduling") or {}
    mem_path = str(sched.get("meminfo_path") or "/proc/meminfo")
    avail = read_meminfo_available_mb(mem_path)
    try:
        threshold = float(sched.get("min_free_mem_mb", 2048) or 0)
    except (TypeError, ValueError):
        threshold = 2048.0
    if avail is None:
        checks.append(
            _check(
                "memory",
                "warn",
                f"cannot read MemAvailable from {mem_path}; memory guard fails open",
                "ensure /proc/meminfo is readable or set [scheduling].meminfo_path",
            )
        )
    elif threshold <= 0:
        checks.append(_check("memory", "pass", f"MemAvailable={avail:.0f}MB; memory guard disabled (min_free_mem_mb=0)"))
    elif avail < threshold:
        checks.append(
            _check(
                "memory",
                "fail",
                f"MemAvailable={avail:.0f}MB below min_free_mem_mb={threshold:.0f}MB; coordinator will not spawn workers",
                "stop unneeded target/worker containers, lower max_workers, or adjust policy min_free_mem_mb",
                available_mb=round(avail, 1),
                threshold_mb=threshold,
            )
        )
    else:
        checks.append(
            _check(
                "memory",
                "pass",
                f"MemAvailable={avail:.0f}MB >= threshold {threshold:.0f}MB",
                available_mb=round(avail, 1),
                threshold_mb=threshold,
            )
        )

    # 6. Disk free space (doctor thresholds + scheduling min_free_disk_mb guard).
    doctor_cfg = cfg.get("doctor") or {}
    try:
        warn_gb = float(doctor_cfg.get("disk_warn_free_gb", 5.0) or 5.0)
    except (TypeError, ValueError):
        warn_gb = 5.0
    try:
        fail_gb = float(doctor_cfg.get("disk_fail_free_gb", 2.0) or 2.0)
    except (TypeError, ValueError):
        fail_gb = 2.0
    try:
        min_free_disk_mb = float((cfg.get("scheduling") or {}).get("min_free_disk_mb", 0) or 0)
    except (TypeError, ValueError):
        min_free_disk_mb = 0.0
    base_path = path_cfg(cfg, "state_dir")
    disk_target = base_path if base_path.exists() else (base_path.parent if base_path.parent.exists() else Path("/"))
    try:
        usage = shutil.disk_usage(str(disk_target))
        free_gb = usage.free / (1024 ** 3)
        total_gb = usage.total / (1024 ** 3)
        free_mb = usage.free / (1024 ** 2)
        guard_triggered = min_free_disk_mb > 0 and free_mb < min_free_disk_mb
        if free_gb < fail_gb or guard_triggered:
            reason = (
                f"disk free {free_gb:.1f}GB < {fail_gb:g}GB on {disk_target}"
                if free_gb < fail_gb
                else f"disk free {free_gb:.1f}GB < scheduling min_free_disk_mb={min_free_disk_mb:g}MB on {disk_target}"
            )
            checks.append(
                _check(
                    "disk",
                    "fail",
                    reason + "; coordinator will pause new spawns",
                    "free disk space: run `ctl prune --dry-run` then `ctl prune` (terminal logs/old attempt results) or `ctl prune --sessions`; remove old containers",
                    free_gb=round(free_gb, 2),
                    free_mb=round(free_mb, 1),
                    min_free_disk_mb=min_free_disk_mb,
                    disk_path=str(disk_target),
                )
            )
        elif free_gb < warn_gb:
            checks.append(
                _check(
                    "disk",
                    "warn",
                    f"disk free {free_gb:.1f}GB is low (< {warn_gb:g}GB) on {disk_target}",
                    "consider cleaning old logs/results before competition: `ctl prune --dry-run` then `ctl prune`",
                    free_gb=round(free_gb, 2),
                    min_free_disk_mb=min_free_disk_mb,
                    disk_path=str(disk_target),
                )
            )
        else:
            checks.append(
                _check(
                    "disk",
                    "pass",
                    f"disk free {free_gb:.1f}GB / {total_gb:.1f}GB on {disk_target}"
                    + (
                        f" (min_free_disk_mb={min_free_disk_mb:g}MB)"
                        if min_free_disk_mb > 0
                        else ""
                    ),
                    free_gb=round(free_gb, 2),
                    min_free_disk_mb=min_free_disk_mb,
                    disk_path=str(disk_target),
                )
            )
    except Exception as exc:
        checks.append(_check("disk", "warn", f"cannot inspect disk usage: {exc}"))

    # 7. pi CLI + models via `pi --list-models` (never invokes generation).
    pi_cfg = effective_cfg.get("pi") or {}
    pi_exe_raw = str(pi_cfg.get("executable") or "pi")
    pi_exe = _resolve_executable(pi_exe_raw)
    if not pi_exe:
        checks.append(
            _check(
                "pi_cli",
                "fail",
                f"pi executable not found/executable: {pi_exe_raw}",
                "install pi on PATH or set [pi].executable to an absolute path",
            )
        )
        checks.append(
            _check(
                "worker_model",
                "warn",
                "worker model check skipped: pi executable unavailable",
                suggestion="fix pi_cli first, then verify `pi --list-models` contains the configured [pi].provider/model",
            )
        )
        consult_cfg0 = effective_cfg.get("consult") or {}
        if not str(consult_cfg0.get("model") or "").strip():
            checks.append(
                _check(
                    "consult_model",
                    "warn",
                    "consult model not configured; consult requests stay pending until set",
                    suggestion="optional: set [consult].provider/model in config.toml",
                )
            )
        else:
            checks.append(
                _check(
                    "consult_model",
                    "warn",
                    "consult model check skipped: pi executable unavailable",
                    suggestion="fix pi_cli first, then verify `pi --list-models` contains the configured [consult] model",
                )
            )
    else:
        checks.append(_check("pi_cli", "pass", f"pi executable: {pi_exe}"))
        rc, out, err = _run_cmd([pi_exe, "--list-models"], timeout=15.0)
        if rc != 0:
            checks.append(
                _check(
                    "pi_models",
                    "fail",
                    f"`pi --list-models` failed (rc={rc}): {(err or out or '').strip()[:240]}",
                    "check pi installation/provider config (models.json), no model call is made here",
                )
            )
        else:
            entries = _parse_models_output(out)
            worker_provider = str(pi_cfg.get("provider") or "")
            worker_model = str(pi_cfg.get("model") or "")
            if entries and _model_configured(entries, worker_provider, worker_model):
                checks.append(
                    _check(
                        "worker_model",
                        "pass",
                        f"worker model configured: {worker_provider + '/' if worker_provider else ''}{worker_model}",
                    )
                )
            else:
                checks.append(
                    _check(
                        "worker_model",
                        "fail",
                        f"worker model not found in `pi --list-models`: {worker_provider + '/' if worker_provider else ''}{worker_model}",
                        "configure [pi].provider/model or provider models.json; verify with `pi --list-models`",
                        listed_count=len(entries),
                    )
                )
            consult_cfg = effective_cfg.get("consult") or {}
            c_provider = str(consult_cfg.get("provider") or "")
            c_model = str(consult_cfg.get("model") or "")
            if not c_model:
                checks.append(
                    _check(
                        "consult_model",
                        "warn",
                        "consult model not configured; consult requests stay pending until set",
                        "optional: set [consult].provider/model in config.toml to enable strong-model consult",
                    )
                )
            elif entries and _model_configured(entries, c_provider, c_model):
                checks.append(
                    _check(
                        "consult_model",
                        "pass",
                        f"consult model configured: {c_provider + '/' if c_provider else ''}{c_model}",
                    )
                )
            else:
                checks.append(
                    _check(
                        "consult_model",
                        "warn",
                        f"consult model not found in `pi --list-models`: {c_provider + '/' if c_provider else ''}{c_model}",
                        "verify [consult].provider/model against `pi --list-models` (requests will stay pending/error otherwise)",
                        listed_count=len(entries),
                    )
                )

    # 8. run_tests.sh presence.
    run_tests = HARNESS_DIR / "run_tests.sh"
    if run_tests.is_file():
        checks.append(_check("harness_tests", "pass", f"found {run_tests}"))
    else:
        checks.append(
            _check(
                "harness_tests",
                "warn",
                f"missing harness test runner: {run_tests}",
                "restore harness/run_tests.sh to run offline regression tests",
            )
        )

    # 9. state/challenges writability.
    dirs: list[tuple[str, Path]] = [
        ("state_dir", path_cfg(cfg, "state_dir")),
        ("challenges_dir", path_cfg(cfg, "challenges_dir")),
    ]
    bad: list[str] = []
    missing: list[str] = []
    for label, path in dirs:
        if path.exists():
            if not (path.is_dir() and os.access(path, os.W_OK | os.X_OK)):
                bad.append(f"{label}={path} not writable")
        else:
            parent = path.parent
            if not (parent.exists() and os.access(parent, os.W_OK | os.X_OK)):
                bad.append(f"{label}={path} missing and parent not writable")
            else:
                missing.append(f"{label}={path}")
    if bad:
        checks.append(
            _check(
                "state_dirs",
                "fail",
                "; ".join(bad),
                "fix directory permissions (chmod/chown) before running coordinator/workers",
            )
        )
    elif missing:
        checks.append(
            _check(
                "state_dirs",
                "warn",
                "directories not created yet (will be auto-created): " + ", ".join(missing),
                "run coordinator/intake once or create them manually",
            )
        )
    else:
        checks.append(_check("state_dirs", "pass", "state and challenges directories are writable"))

    # 10. Local benchmark targets status (optional).
    if check_local_targets:
        ts = local_targets_status(cfg)
        if not ts.get("available"):
            checks.append(
                _check(
                    "local_targets",
                    "warn",
                    f"local benchmark target helper not available: {ts.get('error')}",
                    "optional offline benchmark only; production remote targets are granted via platform + ctl target-grant",
                )
            )
        elif not ts.get("ok"):
            checks.append(
                _check(
                    "local_targets",
                    "warn",
                    f"cannot inspect local targets: {ts.get('error')}",
                )
            )
        else:
            expected = int(ts.get("expected") or 0)
            running = int(ts.get("running") or 0)
            unhealthy = int(ts.get("unhealthy") or 0)
            if expected == 0:
                checks.append(_check("local_targets", "warn", "no local benchmark targets defined"))
            elif ts.get("docker_error"):
                checks.append(
                    _check(
                        "local_targets",
                        "warn",
                        f"cannot inspect local target containers: {ts.get('docker_error')}",
                        "fix docker to inspect local benchmark target containers",
                    )
                )
            elif running == expected and unhealthy == 0:
                checks.append(
                    _check(
                        "local_targets",
                        "pass",
                        f"all {expected} local benchmark target container(s) running/healthy",
                        targets=ts.get("targets"),
                    )
                )
            else:
                stopped = [
                    t["challenge_id"]
                    for t in ts.get("targets") or []
                    if not t.get("running") or t.get("health") == "unhealthy"
                ]
                checks.append(
                    _check(
                        "local_targets",
                        "warn",
                        f"local benchmark targets not all running/healthy: {', '.join(stopped)} ({running}/{expected})",
                        "benchmark only: ctl target start <id> (or --all) / stop; production remote targets use ctl target-grant on platform addresses",
                        targets=ts.get("targets"),
                    )
                )

    counts = {"pass": 0, "warn": 0, "fail": 0}
    for c in checks:
        counts[c["status"]] = counts.get(c["status"], 0) + 1
    overall = "fail" if counts["fail"] else ("warn" if counts["warn"] else "pass")
    return {
        "ts": now_iso(),
        "healthy": counts["fail"] == 0,
        "status": overall,
        "counts": counts,
        "checks": checks,
        "config": cfg.get("_config_path"),
    }


def render_text(result: dict[str, Any]) -> str:
    lines = [f"CTF Harness Doctor @ {result.get('ts')}  status={result.get('status')}  {result.get('counts')}"]
    for c in result.get("checks", []):
        tag = {"pass": "PASS", "warn": "WARN", "fail": "FAIL"}.get(c.get("status"), "?")
        lines.append(f"[{tag}] {c.get('name')}: {c.get('message')}")
        if c.get("suggestion"):
            lines.append(f"       -> {c.get('suggestion')}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="CTF harness environment preflight")
    ap.add_argument("--config", default=None)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    cfg = load_config(args.config)
    result = run_doctor(cfg)
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
    else:
        print(render_text(result))
    return 0 if result.get("healthy") else 1


if __name__ == "__main__":
    raise SystemExit(main())
