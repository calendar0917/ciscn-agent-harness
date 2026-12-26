"""Offline tests for the CTF harness core orchestration (no real pi/token use)."""

from __future__ import annotations

import contextlib
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any

HARNESS_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HARNESS_DIR))

import coordinator  # noqa: E402
import intake  # noqa: E402
import ops  # noqa: E402
import worker  # noqa: E402
from common import (  # noqa: E402
    append_activity,
    atomic_write_json,
    challenge_dir,
    compute_flag_progress,
    load_config,
    now_iso,
    read_jsonl,
    read_status_path,
    update_status,
)
from coordinator import Coordinator  # noqa: E402


FAKE_PI_SOURCE = r'''#!/usr/bin/env python3
import json, os, subprocess, sys, time
from pathlib import Path

def emit(obj):
    print(json.dumps(obj), flush=True)

emit({"type": "session", "version": 3, "id": "fake", "timestamp": "2026-01-01T00:00:00Z", "cwd": str(Path.cwd())})
emit({"type": "agent_start"})

ctrl = {}
p = Path("fake_pi.json")
if p.exists():
    ctrl = json.loads(p.read_text(encoding="utf-8"))
try:
    _st = json.loads(Path("status.json").read_text(encoding="utf-8"))
    _attempt = max(1, int(_st.get("attempts") or 1))
except Exception:
    _attempt = 1
_seq = ctrl.get("attempts")
if _seq:
    _override = None
    if isinstance(_seq, list) and _seq:
        _override = _seq[min(_attempt - 1, len(_seq) - 1)]
    elif isinstance(_seq, dict):
        _override = _seq.get(str(_attempt))
    if isinstance(_override, dict):
        _merged = dict(ctrl)
        _merged.update(_override)
        ctrl = _merged
mode = ctrl.get("mode", "solve")

if ctrl.get("acquire_cmd"):
    subprocess.run(ctrl["acquire_cmd"], capture_output=True, text=True)
    time.sleep(30)
    sys.exit(0)

if ctrl.get("record_prompt"):
    try:
        Path(ctrl.get("prompt_out") or "prompt_seen.txt").write_text(
            sys.argv[-1] if sys.argv else "", encoding="utf-8"
        )
    except Exception:
        pass

if mode == "sleep_tool":
    emit({
        "type": "tool_execution_start",
        "toolCallId": "hang-1",
        "toolName": "bash",
        "args": {"command": "python3 interact.py"},
    })
    time.sleep(60)
    sys.exit(0)

if mode == "exit137":
    emit({
        "type": "tool_execution_start",
        "toolCallId": "crash-1",
        "toolName": "bash",
        "args": {"command": "timeout 10 python3 solve.py"},
    })
    sys.exit(137)

if mode in ("sleep", "budget_wall"):
    time.sleep(60)
    sys.exit(0)

if mode == "usage_then_sleep":
    usage_partial = ctrl.get("usage", {"input": 100, "output": 50, "cacheRead": 0, "totalTokens": 150})
    emit({
        "type": "message_end",
        "message": {
            "role": "assistant",
            "content": [{"type": "text", "text": ""}],
            "stopReason": "toolUse",
            "usage": usage_partial,
        },
    })
    # A later zero-usage stream event must not erase the partial usage.
    emit({
        "type": "message_update",
        "usage": {"input": 0, "output": 0, "cacheRead": 0, "write": 0, "totalTokens": 0},
    })
    time.sleep(60)
    sys.exit(0)

usage = ctrl.get("usage", {"input": 10, "output": 20, "cacheRead": 0, "totalTokens": 30})

if mode == "budget_tokens":
    emit({
        "type": "message_end",
        "message": {
            "role": "assistant",
            "content": [{"type": "text", "text": ""}],
            "stopReason": "toolUse",
            "usage": ctrl.get("usage", {"input": 10, "output": 20, "totalTokens": 100000}),
        },
    })
    time.sleep(60)
    sys.exit(0)

if ctrl.get("tool_events", True):
    emit({
        "type": "tool_execution_start",
        "toolCallId": "call-1",
        "toolName": "bash",
        "args": {"command": ctrl.get("tool_command", "echo hi " + "x" * 300)},
    })
    if ctrl.get("edit_notes", True):
        with open("notes.md", "a", encoding="utf-8") as f:
            f.write("\n- fake worker note: inspected files\n")
    emit({
        "type": "tool_execution_end",
        "toolCallId": "call-1",
        "toolName": "bash",
        "result": {"content": [{"type": "text", "text": ctrl.get("tool_output", "ok " + "y" * 300)}]},
        "isError": False,
        "durationMs": 5,
    })

final = ctrl.get("final")
if final is None:
    final = {"status": "solved", "flag": "flag{test_ok}", "summary": "solved by fake", "next_steps": ""}
text = "done\n```json\n" + json.dumps(final) + "\n```"
emit({
    "type": "message_end",
    "message": {
        "role": "assistant",
        "content": [{"type": "text", "text": text}],
        "stopReason": ctrl.get("stop_reason", "stop"),
        "usage": usage,
    },
})
emit({"type": "agent_settled", "aborted": bool(ctrl.get("aborted", False))})
'''


def _toml_value(v: Any) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return str(v)
    if isinstance(v, list):
        return "[" + ", ".join(_toml_value(x) for x in v) + "]"
    if isinstance(v, dict):
        return "{ " + ", ".join(f"{k} = {_toml_value(val)}" for k, val in v.items()) + " }"
    return json.dumps(str(v))


class HarnessTestBase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.challenges = self.root / "challenges"
        self.state = self.root / "state"
        self.challenges.mkdir()
        self.state.mkdir()
        self.fake_pi = self.root / "fake_pi.py"
        self.fake_pi.write_text(FAKE_PI_SOURCE, encoding="utf-8")
        self.fake_pi.chmod(self.fake_pi.stat().st_mode | stat.S_IXUSR)
        self.config_path = self.root / "config.toml"
        self.write_config()
        self.cfg = load_config(self.config_path)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def write_config(self, *, worker_overrides: dict[str, Any] | None = None,
                     scheduling_overrides: dict[str, Any] | None = None,
                     pi_overrides: dict[str, Any] | None = None,
                     sandbox_overrides: dict[str, Any] | None = None,
                     consult_overrides: dict[str, Any] | None = None,
                     orchestrator_overrides: dict[str, Any] | None = None,
                     policy_overrides: dict[str, Any] | None = None,
                     doctor_overrides: dict[str, Any] | None = None,
                     knowledge_overrides: dict[str, Any] | None = None) -> None:
        worker_cfg = {
            "timeout_sec": 20,
            "coordinator_grace_sec": 3,
            "notes_tail_chars": 1500,
            "force_minimal_prompt": False,
            "max_tokens_per_attempt": 0,
            "max_wall_sec": 0,
            "stall_sec": 0,
            "inflight_tool_max_sec": 300,
            "budget_multiplier_per_attempt": 1.0,
            # Existing offline tests use the legacy fake-pi JSON mode; dedicated
            # RPC tests override rpc_enabled=True with a fake RPC pi script.
            "rpc_enabled": False,
            "session_dir": str(self.state / "sessions"),
            "rpc_handshake_timeout_sec": 5,
            "wrapup_enabled": True,
            "wrapup_grace_sec": 5,
            "wrapup_tool_extend_max_sec": 240,
            "max_cumulative_tokens": 0,
            "steer_poll_sec": 0.2,
            "heartbeat_interval_sec": 0.5,
            "heartbeat_activity_sec": 0.5,
            "status_update_interval_sec": 0.05,
        }
        worker_cfg.update(worker_overrides or {})
        sched_cfg = {
            "max_workers": 4,
            "max_containers": 2,
            "container_ttl_sec": 900,
            "max_container_ttl_sec": 1800,
            "target_lease_autorenew": True,
            "target_lease_ttl_sec": 1200,
            "max_target_lease_ttl_sec": 3600,
            "poll_interval_sec": 0.1,
            "priority_fn": "wave_first",
            "wave_weights": [0, 1000, 500, 100],
            "points_weight": 0.1,
            "retry_penalty": 120,
            "difficulty_bonus": {"triage": 120, "easy": 80, "medium": 40, "hard": 0},
            "requeue_stuck_on_wave3": True,
            "auto_retry": False,
            "max_attempts": 2,
            "retry_backoff_sec": 0,
            "retry_backoff_mode": "linear",
            "retry_priority_boost": 0,
            "max_infra_retries": 2,
            "attempt_thinking": ["high", "max"],
            "attempt_models": [],
            "consult_priority_boost": 5000,
            "global_max_tokens": 0,
            "global_max_wall_sec": 0,
            "kill_on_stall": True,
            "min_free_mem_mb": 0,
            "mem_check_interval_sec": 5,
            "meminfo_path": "/proc/meminfo",
            "min_free_disk_mb": 0,
            "disk_check_interval_sec": 5,
            "disk_check_path": str(self.state),
        }
        sched_cfg.update(scheduling_overrides or {})
        pi_cfg = {
            "executable": str(self.fake_pi),
            "provider": "mock",
            "model": "mock-model",
            "thinking": "high",
            "extra_args": [],
        }
        pi_cfg.update(pi_overrides or {})
        consult_cfg = {
            "provider": "",
            "model": "",
            "executable": "",
            "thinking": "high",
            "timeout_sec": 30,
            "auto_on_exhausted": True,
            "consult_extra_attempts": 1,
            "keywords": ["flag", "ctf"],
        }
        consult_cfg.update(consult_overrides or {})
        consult_extra_lines = []
        for _k in (
            "auto_on_attempt_failure",
            "first_consult_after_failed_attempts",
            "failed_attempts_between_consults",
            "max_consult_rounds",
            "extra_attempts_per_consult",
            "fanout_enabled",
            "max_consultants",
            "max_fanout_branches",
            "branch_attempts_per_branch",
            "max_fanout_total_attempts",
            "refusal_retries",
            "broker_enabled",
            "broker_provider",
            "broker_model",
            "broker_thinking",
            "broker_executable",
            "broker_timeout_sec",
            "request_timeout_sec",
            "worker_requests_enabled",
            "worker_max_requests_per_attempt",
        ):
            if _k in consult_cfg:
                consult_extra_lines.append(f"{_k} = {_toml_value(consult_cfg[_k])}")
        models_toml = ""
        if isinstance(consult_cfg.get("models"), list) and consult_cfg["models"]:
            mlines: list[str] = []
            for _m in consult_cfg["models"]:
                if not isinstance(_m, dict):
                    continue
                mlines.append("[[consult.models]]")
                for _mk, _mv in _m.items():
                    if _mk == "enabled":
                        mlines.append(f"{_mk} = {_toml_value(bool(_mv))}")
                    else:
                        mlines.append(f"{_mk} = {_toml_value(_mv)}")
                mlines.append("")
            models_toml = "\n".join(mlines)
        if "guardrail_watch_terms" in consult_cfg:
            consult_extra_lines.append(
                f"guardrail_watch_terms = {_toml_value(consult_cfg['guardrail_watch_terms'])}"
            )
        consult_extra_toml = "\n".join(consult_extra_lines)
        guardrail_terms_toml = ""
        if "guardrail_terms" in consult_cfg:
            _gt = consult_cfg["guardrail_terms"]
            if isinstance(_gt, dict):
                _lines = ["[consult.guardrail_terms]"]
                for _k, _v in _gt.items():
                    _lines.append(f"{json.dumps(str(_k))} = {_toml_value(_v)}")
                guardrail_terms_toml = "\n".join(_lines) + "\n"
            else:
                consult_extra_lines.append(f"guardrail_terms = {_toml_value(_gt)}")
                consult_extra_toml = "\n".join(consult_extra_lines)
        worker_extra_lines = []
        if "wrapup_tool_extend_max_sec" in worker_cfg:
            worker_extra_lines.append(
                f"wrapup_tool_extend_max_sec = {worker_cfg['wrapup_tool_extend_max_sec']}"
            )
        if "wrapup_max_wait_sec" in worker_cfg:
            worker_extra_lines.append(
                f"wrapup_max_wait_sec = {worker_cfg['wrapup_max_wait_sec']}"
            )
        worker_extra_toml = "\n".join(worker_extra_lines)
        sb_cfg = {
            "enabled": False,
            "on_failure": "stuck",
            "image_by_category": {
                "pwn": "ciscn/pwn-rev:latest",
                "rev": "ciscn/pwn-rev:latest",
                "web": "ciscn/web:latest",
                "crypto": "ciscn/crypto-ml-forensics:latest",
                "ml": "ciscn/crypto-ml-forensics:latest",
                "forensics": "ciscn/crypto-ml-forensics:latest",
                "misc": "ciscn/crypto-ml-forensics:latest",
            },
            "default_image": "ciscn/crypto-ml-forensics:latest",
            "network": "bridge",
            "add_host_gateway": True,
            "cpu": "2",
            "memory": "4g",
            "pids_limit": 256,
            "tmpfs_size": "512m",
            "disk_limit_mb": 0,
            "container_prefix": "ciscn-sbx",
            "start_timeout_sec": 5,
            "stop_timeout_sec": 2,
            "remove_on_exit": True,
            "user": "host",
            "pi_executable": "pi",
            "host_pi_config_dir": str(self.root / "host_pi_agent"),
            "extra_args": [],
        }
        sb_cfg.update(sandbox_overrides or {})
        orch_cfg = {
            "cursor_path": str(self.state / "orchestrator" / "cursor.json"),
            "audit_log": str(self.state / "control" / "actions.jsonl"),
            "targets_dir": str(self.root / "targets"),
            "watch_poll_sec": 0.05,
            "watch_timeout_sec": 0.5,
            "long_running_sec": 1800,
            "quiet_sec": 600,
            "inflight_tool_max_sec": 300,
        }
        orch_cfg.update(orchestrator_overrides or {})
        pol_cfg = {
            "path": str(self.state / "policy.json"),
            "max_parallel_attempts": 1,
            "pause_all": False,
        }
        pol_cfg.update(policy_overrides or {})
        doc_cfg = {
            "disk_warn_free_gb": 5.0,
            "disk_fail_free_gb": 2.0,
        }
        doc_cfg.update(doctor_overrides or {})
        text = f'''[paths]
challenges_dir = {(self.challenges).as_posix()!r}
state_dir = {str(self.state)!r}
logs_dir = {str(self.state / "logs")!r}
results_dir = {str(self.state / "results")!r}
flags_ledger = {str(self.state / "flags.jsonl")!r}
events_log = {str(self.state / "events.jsonl")!r}
inbox_dir = {str(self.state / "inbox")!r}
prompts_dir = {str(HARNESS_DIR / "prompts")!r}
consultant_dir = {str(self.state / "consult")!r}

[pi]
executable = {_toml_value(pi_cfg["executable"])}
provider = {_toml_value(pi_cfg["provider"])}
model = {_toml_value(pi_cfg["model"])}
thinking = {_toml_value(pi_cfg["thinking"])}
extra_args = {_toml_value(pi_cfg["extra_args"])}

[sandbox]
enabled = {_toml_value(sb_cfg["enabled"])}
on_failure = {_toml_value(sb_cfg["on_failure"])}
image_by_category = {_toml_value(sb_cfg["image_by_category"])}
default_image = {_toml_value(sb_cfg["default_image"])}
network = {_toml_value(sb_cfg["network"])}
add_host_gateway = {_toml_value(sb_cfg["add_host_gateway"])}
cpu = {_toml_value(sb_cfg["cpu"])}
memory = {_toml_value(sb_cfg["memory"])}
pids_limit = {sb_cfg["pids_limit"]}
tmpfs_size = {_toml_value(sb_cfg["tmpfs_size"])}
disk_limit_mb = {sb_cfg["disk_limit_mb"]}
container_prefix = {_toml_value(sb_cfg["container_prefix"])}
start_timeout_sec = {sb_cfg["start_timeout_sec"]}
stop_timeout_sec = {sb_cfg["stop_timeout_sec"]}
remove_on_exit = {_toml_value(sb_cfg["remove_on_exit"])}
user = {_toml_value(sb_cfg["user"])}
pi_executable = {_toml_value(sb_cfg["pi_executable"])}
host_pi_config_dir = {_toml_value(sb_cfg["host_pi_config_dir"])}
extra_args = {_toml_value(sb_cfg["extra_args"])}

[worker]
timeout_sec = {worker_cfg["timeout_sec"]}
coordinator_grace_sec = {worker_cfg["coordinator_grace_sec"]}
notes_tail_chars = {worker_cfg["notes_tail_chars"]}
force_minimal_prompt = {_toml_value(worker_cfg["force_minimal_prompt"])}
max_tokens_per_attempt = {worker_cfg["max_tokens_per_attempt"]}
max_wall_sec = {worker_cfg["max_wall_sec"]}
stall_sec = {worker_cfg["stall_sec"]}
inflight_tool_max_sec = {worker_cfg["inflight_tool_max_sec"]}
budget_multiplier_per_attempt = {worker_cfg["budget_multiplier_per_attempt"]}
rpc_enabled = {_toml_value(worker_cfg["rpc_enabled"])}
session_dir = {_toml_value(worker_cfg["session_dir"])}
rpc_handshake_timeout_sec = {worker_cfg["rpc_handshake_timeout_sec"]}
wrapup_enabled = {_toml_value(worker_cfg["wrapup_enabled"])}
wrapup_grace_sec = {worker_cfg["wrapup_grace_sec"]}
{worker_extra_toml}
max_cumulative_tokens = {worker_cfg["max_cumulative_tokens"]}
steer_poll_sec = {worker_cfg["steer_poll_sec"]}
heartbeat_interval_sec = {worker_cfg["heartbeat_interval_sec"]}
heartbeat_activity_sec = {worker_cfg["heartbeat_activity_sec"]}
status_update_interval_sec = {worker_cfg["status_update_interval_sec"]}

[competition]
start_time = ""
wave_start_minutes = [0, 45, 180]

[scheduling]
max_workers = {sched_cfg["max_workers"]}
max_containers = {sched_cfg["max_containers"]}
container_ttl_sec = {sched_cfg["container_ttl_sec"]}
max_container_ttl_sec = {sched_cfg["max_container_ttl_sec"]}
target_lease_autorenew = {_toml_value(sched_cfg.get("target_lease_autorenew", True))}
target_lease_ttl_sec = {sched_cfg.get("target_lease_ttl_sec", 1200)}
max_target_lease_ttl_sec = {sched_cfg.get("max_target_lease_ttl_sec", 3600)}
poll_interval_sec = {sched_cfg["poll_interval_sec"]}
min_free_mem_mb = {sched_cfg.get("min_free_mem_mb", 0)}
mem_check_interval_sec = {sched_cfg.get("mem_check_interval_sec", 5)}
meminfo_path = {_toml_value(sched_cfg.get("meminfo_path", "/proc/meminfo"))}
min_free_disk_mb = {sched_cfg.get("min_free_disk_mb", 0)}
disk_check_interval_sec = {sched_cfg.get("disk_check_interval_sec", 5)}
disk_check_path = {_toml_value(sched_cfg.get("disk_check_path", str(self.state)))}
priority_fn = {_toml_value(sched_cfg["priority_fn"])}
wave_weights = {_toml_value(sched_cfg["wave_weights"])}
points_weight = {sched_cfg["points_weight"]}
retry_penalty = {sched_cfg["retry_penalty"]}
difficulty_bonus = {_toml_value(sched_cfg["difficulty_bonus"])}
requeue_stuck_on_wave3 = {_toml_value(sched_cfg["requeue_stuck_on_wave3"])}
auto_retry = {_toml_value(sched_cfg["auto_retry"])}
max_attempts = {sched_cfg["max_attempts"]}
retry_backoff_sec = {sched_cfg["retry_backoff_sec"]}
retry_backoff_mode = {_toml_value(sched_cfg["retry_backoff_mode"])}
retry_priority_boost = {sched_cfg["retry_priority_boost"]}
max_infra_retries = {sched_cfg["max_infra_retries"]}
attempt_thinking = {_toml_value(sched_cfg["attempt_thinking"])}
attempt_models = {_toml_value(sched_cfg["attempt_models"])}
consult_priority_boost = {sched_cfg["consult_priority_boost"]}
global_max_tokens = {sched_cfg["global_max_tokens"]}
global_max_wall_sec = {sched_cfg["global_max_wall_sec"]}
kill_on_stall = {_toml_value(sched_cfg["kill_on_stall"])}

[flag]
regex = '[A-Za-z0-9_]{{2,32}}\\{{[^\\r\\n{{}}]{{4,200}}\\}}'
prefix = ""

[intake]
wave_by_difficulty = {{ triage = 1, easy = 1, medium = 2, hard = 3 }}

[consult]
provider = {_toml_value(consult_cfg["provider"])}
model = {_toml_value(consult_cfg["model"])}
executable = {_toml_value(consult_cfg["executable"])}
thinking = {_toml_value(consult_cfg["thinking"])}
timeout_sec = {consult_cfg["timeout_sec"]}
auto_on_exhausted = {_toml_value(consult_cfg["auto_on_exhausted"])}
consult_extra_attempts = {consult_cfg["consult_extra_attempts"]}
{consult_extra_toml}
keywords = {_toml_value(consult_cfg["keywords"])}
{guardrail_terms_toml}
{models_toml}
[knowledge]
enabled = {_toml_value(bool((knowledge_overrides or {}).get("enabled", True)))}
prompt_max_chars = {(knowledge_overrides or {}).get("prompt_max_chars", 4000)}
max_items_per_kind = {(knowledge_overrides or {}).get("max_items_per_kind", 6)}

[proxy]
http = ""
https = ""

[policy]
path = {_toml_value(pol_cfg["path"])}
max_parallel_attempts = {int(pol_cfg["max_parallel_attempts"])}
pause_all = {_toml_value(bool(pol_cfg["pause_all"]))}

[orchestrator]
cursor_path = {_toml_value(orch_cfg["cursor_path"])}
audit_log = {_toml_value(orch_cfg["audit_log"])}
targets_dir = {_toml_value(orch_cfg["targets_dir"])}
watch_poll_sec = {orch_cfg["watch_poll_sec"]}
watch_timeout_sec = {orch_cfg["watch_timeout_sec"]}
long_running_sec = {orch_cfg["long_running_sec"]}
quiet_sec = {orch_cfg["quiet_sec"]}
inflight_tool_max_sec = {orch_cfg["inflight_tool_max_sec"]}

[doctor]
disk_warn_free_gb = {doc_cfg["disk_warn_free_gb"]}
disk_fail_free_gb = {doc_cfg["disk_fail_free_gb"]}
'''
        self.config_path.write_text(text, encoding="utf-8")
        self.cfg = load_config(self.config_path)

    def make_challenge(self, category: str = "crypto", name: str = "c1", **kwargs: Any) -> tuple[str, Path, dict[str, Any]]:
        kwargs.setdefault("title", name)
        kwargs.setdefault("description", "test challenge")
        status = intake.create_challenge(self.cfg, category=category, name=name, **kwargs)
        cid = status["id"]
        return cid, challenge_dir(self.cfg, cid), status

    def write_fake_control(self, cdir: Path, **ctrl: Any) -> None:
        (cdir / "fake_pi.json").write_text(json.dumps(ctrl), encoding="utf-8")

    def run_ops(self, *args: str) -> tuple[int, Any, str]:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = ops.main(["--config", str(self.config_path), *args])
        raw = buf.getvalue().strip()
        try:
            payload = json.loads(raw) if raw else None
        except Exception:
            payload = None
        return code, payload, raw

    def read_events(self) -> list[dict[str, Any]]:
        return read_jsonl(self.state / "events.jsonl")


class TestFlagsAndLegacy(HarnessTestBase):
    def test_legacy_single_flag_status_is_migrated_and_solved(self) -> None:
        cid, cdir, _ = self.make_challenge(interaction="static")
        legacy = {
            "id": cid,
            "category": "crypto",
            "name": "c1",
            "title": "c1",
            "description": "legacy",
            "difficulty": "easy",
            "wave": 1,
            "status": "solved",
            "flag": "flag{legacy_ok}",
            "flag_verified": True,
            "flag_verified_at": "2026-01-01T00:00:00+08:00",
            "attempts": 1,
            "metadata": {"interaction": "static"},
        }
        atomic_write_json(cdir / "status.json", legacy)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["flags"][0]["id"], "main")
        self.assertEqual(st["flags"][0]["flag"], "flag{legacy_ok}")
        self.assertTrue(st["flags"][0]["verified"])
        self.assertEqual(st["flag"], "flag{legacy_ok}")
        progress = compute_flag_progress(st)
        self.assertTrue(progress["complete"])
        board = Coordinator(self.cfg).board_data()
        self.assertEqual(board["challenges"][0]["flag_progress"]["progress"], "1/1")
        self.assertEqual(board["counts"].get("solved"), 1)

    def test_multi_subquestion_partial_then_solved_and_ledger_dedup(self) -> None:
        cid, cdir, _ = self.make_challenge(
            interaction="static",
            subquestions=[
                {"id": "1", "name": "Sub one"},
                {"id": "2", "name": "Sub two"},
                {"id": "3", "name": "Sub three"},
            ],
        )
        self.assertTrue((cdir / "notes.md").exists())
        st = read_status_path(cdir / "status.json")
        assert st is not None
        st["status"] = "running"
        st["flags"] = [
            {"id": "1", "flag": "flag{aaaa}", "verified": False},
            {"id": "2", "flag": "flag{bbbb}", "verified": False},
            {"id": "3", "flag": "not-a-flag", "verified": False},
        ]
        atomic_write_json(cdir / "status.json", st)
        coord = Coordinator(self.cfg)
        coord.finalize_challenge(cid, exit_code=0)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "partial")
        self.assertEqual(st["flags_progress"]["progress"], "2/3")
        verified_subs = {f["id"] for f in st["flags"] if f["verified"]}
        self.assertEqual(verified_subs, {"1", "2"})
        rejected = [f for f in st["flags"] if f["id"] == "3"][0]
        self.assertFalse(rejected["verified"])
        self.assertIn("rejected", rejected["reason"])
        ledger = read_jsonl(self.state / "flags.jsonl")
        valid = [r for r in ledger if r["valid"]]
        self.assertEqual({r["sub_id"] for r in valid}, {"1", "2"})
        self.assertTrue(any(r["sub_id"] == "3" and not r["valid"] for r in ledger))

        board = coord.board_data()
        ch = [c for c in board["challenges"] if c["id"] == cid][0]
        self.assertEqual(ch["flag_progress"]["progress"], "2/3")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            coord.print_board()
        self.assertIn("2/3", buf.getvalue())

        # Re-finalizing must not duplicate ledger entries.
        before = len(read_jsonl(self.state / "flags.jsonl"))
        coord.finalize_challenge(cid, exit_code=0)
        self.assertEqual(len(read_jsonl(self.state / "flags.jsonl")), before)

        # Add the final valid flag -> fully solved.
        st = read_status_path(cdir / "status.json")
        assert st is not None
        st["status"] = "running"
        st["flags"][2]["flag"] = "flag{cccc}"
        atomic_write_json(cdir / "status.json", st)
        coord.finalize_challenge(cid, exit_code=0)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "solved")
        self.assertTrue(st["flag_verified"])
        self.assertEqual(st["flags_progress"]["progress"], "3/3")
        valid = [r for r in read_jsonl(self.state / "flags.jsonl") if r["valid"]]
        self.assertEqual({r["sub_id"] for r in valid}, {"1", "2", "3"})

    def test_worker_verified_field_is_never_trusted(self) -> None:
        cid, cdir, _ = self.make_challenge(interaction="static")
        st = read_status_path(cdir / "status.json")
        assert st is not None
        st.update(
            {
                "status": "solved",
                "flags": [
                    {
                        "id": "main",
                        "flag": "badflag",
                        "verified": True,
                        "verified_at": now_iso(),
                        "platform_verified": True,
                        "source": "platform",
                    }
                ],
                "flag": "badflag",
                "flag_verified": True,
            }
        )
        atomic_write_json(cdir / "status.json", st)
        Coordinator(self.cfg).finalize_challenge(cid, exit_code=0)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "stuck")
        self.assertFalse(st["flags"][0]["verified"])
        self.assertFalse(any(r["valid"] for r in read_jsonl(self.state / "flags.jsonl")))

    def test_single_flag_without_subquestions_solves(self) -> None:
        cid, cdir, _ = self.make_challenge(interaction="static")
        st = read_status_path(cdir / "status.json")
        assert st is not None
        st["status"] = "running"
        st["flags"] = [{"id": "main", "flag": "flag{one_ok}"}]
        atomic_write_json(cdir / "status.json", st)
        Coordinator(self.cfg).finalize_challenge(cid, exit_code=0)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "solved")
        self.assertEqual(st["flag"], "flag{one_ok}")
        self.assertTrue(st["flag_verified"])


class TestInteractionPromptAndWaitingTarget(HarnessTestBase):
    def test_static_and_local_reject_acquire_and_remote_waits(self) -> None:
        coord = Coordinator(self.cfg)
        for interaction in ("static", "local"):
            cid, cdir, _ = self.make_challenge(name=f"{interaction}1", interaction=interaction)
            ok, msg, lease = coord.acquire_container(cid, "hyp")
            self.assertFalse(ok)
            self.assertIsNone(lease)
            self.assertIn(f"interaction={interaction}", msg)
            self.assertIn("remote", msg)
            self.assertEqual(read_jsonl(cdir / "activity.jsonl"), [])
            self.assertEqual(coord.list_containers(), [])

        # CLI must reject directly too.
        cid_s, _, _ = self.make_challenge(name="static_cli", interaction="static")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = coordinator.main(
                [
                    "--config",
                    str(self.config_path),
                    "ctr-acquire",
                    "--challenge",
                    cid_s,
                    "--hypothesis",
                    "x",
                ]
            )
        self.assertEqual(rc, 1)
        self.assertIn("TARGET_DENIED", buf.getvalue())
        self.assertIn("interaction=static", buf.getvalue())

        cid_r, cdir_r, _ = self.make_challenge(name="remote1", interaction="remote")
        ok, msg, lease = coord.acquire_container(cid_r, "concrete hypothesis")
        self.assertFalse(ok)
        self.assertIsNone(lease)
        self.assertTrue(msg.startswith("waiting_target"))
        st = read_status_path(cdir_r / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "waiting_target")
        req = json.loads((cdir_r / "target_request.json").read_text(encoding="utf-8"))
        self.assertEqual(req["hypothesis"], "concrete hypothesis")
        self.assertEqual(coord.list_containers(), [])

    def test_prompt_trimming_by_interaction(self) -> None:
        cid_s, cdir_s, st_s = self.make_challenge(name="ps", interaction="static")
        p_static = worker.build_full_prompt(self.cfg, st_s, cdir_s)
        low = p_static.lower()
        for forbidden in ("ctr-acquire", "ctr-release", "container", "target", "target_url"):
            self.assertNotIn(forbidden, low)
        self.assertIn("static", low)

        cid_l, cdir_l, st_l = self.make_challenge(name="pl", interaction="local")
        p_local = worker.build_full_prompt(self.cfg, st_l, cdir_l)
        self.assertNotIn("ctr-acquire", p_local)
        self.assertIn("local", p_local.lower())

        cid_r, cdir_r, st_r = self.make_challenge(
            name="pr",
            interaction="remote",
            subquestions=[{"id": "1", "name": "First sub"}, {"id": "2", "name": "Second sub"}],
            python_env="work/.venv/bin/python",
        )
        p_remote = worker.build_full_prompt(self.cfg, st_r, cdir_r)
        self.assertIn("ctr-acquire", p_remote)
        self.assertIn("ctr-release", p_remote)
        self.assertIn("TARGET_WAITING", p_remote)
        self.assertIn("wait for the target", p_remote.lower())
        self.assertIn("id `1`", p_remote)
        self.assertIn("First sub", p_remote)
        self.assertIn("python_env", p_remote)
        self.assertIn("work/.venv/bin/python", p_remote)

    def test_waiting_target_grant_auto_requeue_and_run(self) -> None:
        cid, cdir, _ = self.make_challenge(name="remotewait", interaction="remote")
        coord = Coordinator(self.cfg)
        # Coordinator does not spawn a worker for a remote challenge without a target.
        coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "waiting_target")
        self.assertEqual(int(st.get("attempts") or 0), 0)
        self.assertFalse(any(e.get("event") == "worker_spawned" for e in self.read_events()))

        # Grant through ops.py -> queued without incrementing attempts.
        rc, payload, _ = self.run_ops("target-grant", "--challenge", cid, "--host", "10.0.0.5", "--port", "8080")
        self.assertEqual(rc, 0)
        self.assertTrue(payload["ok"])
        self.assertTrue(payload["requeued"])
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "queued")
        self.assertEqual(st["target"]["host"], "10.0.0.5")
        self.assertEqual(st["target"]["port"], 8080)
        self.assertEqual(int(st.get("attempts") or 0), 0)

        # Now a worker is spawned and solves using the target.
        self.write_fake_control(cdir, final={"status": "solved", "flag": "flag{remote_ok}", "summary": "ok", "next_steps": ""})
        coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "solved")
        self.assertEqual(int(st.get("attempts") or 0), 1)
        self.assertTrue(st["flag_verified"])
        prompt = (self.state / "logs" / f"{cid.replace('/', '__')}.prompt.md").read_text(encoding="utf-8")
        self.assertIn("10.0.0.5:8080", prompt)

    def test_worker_acquire_without_target_records_request_and_exits_normally(self) -> None:
        cid, cdir, _ = self.make_challenge(name="remoteWorkerWait", interaction="remote")
        self.write_fake_control(
            cdir,
            acquire_cmd=[
                sys.executable,
                str(HARNESS_DIR / "coordinator.py"),
                "--config",
                str(self.config_path),
                "ctr-acquire",
                "--challenge",
                cid,
                "--hypothesis",
                "probe login endpoint",
            ],
        )
        t0 = time.monotonic()
        rc = worker.run_challenge(self.cfg, cid)
        elapsed = time.monotonic() - t0
        self.assertEqual(rc, 0)
        self.assertLess(elapsed, 8)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "waiting_target")
        self.assertIsNone(st.get("worker_pid"))
        req = json.loads((cdir / "target_request.json").read_text(encoding="utf-8"))
        self.assertEqual(req["hypothesis"], "probe login endpoint")
        result = json.loads((self.state / "results" / f"{cid.replace('/', '__')}.json").read_text(encoding="utf-8"))
        self.assertTrue(result["waiting_target_interrupted"])


class TestWorkerActivityBudgetsAndStall(HarnessTestBase):
    def test_worker_streams_activity_notes_tokens_and_multi_flags(self) -> None:
        cid, cdir, _ = self.make_challenge(
            name="activity1",
            interaction="static",
            subquestions=[{"id": "1", "name": "one"}, {"id": "2", "name": "two"}],
        )
        self.write_fake_control(
            cdir,
            edit_notes=True,
            tool_command="echo " + "a" * 400,
            tool_output="result " + "b" * 400,
            final={
                "status": "solved",
                "flags": [{"id": "1", "flag": "flag{aaaa}"}, {"id": "2", "flag": "flag{bbbb}"}],
                "summary": "both flags",
                "next_steps": "",
            },
            usage={"input": 100, "output": 50, "cacheRead": 10, "totalTokens": 160},
        )
        rc = worker.run_challenge(self.cfg, cid)
        self.assertEqual(rc, 0)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "solved")
        self.assertFalse(any(f["verified"] for f in st["flags"]))  # worker cannot self-verify
        self.assertEqual({f["id"] for f in st["flags"]}, {"1", "2"})
        self.assertEqual(st["tokens_total"], 160)
        self.assertIsNotNone(st["notes_updated_at"])
        self.assertIsNotNone(st["last_activity_at"])

        activity = read_jsonl(cdir / "activity.jsonl")
        kinds = {a["kind"] for a in activity}
        self.assertTrue({"tool", "note", "flag", "status", "worker"}.issubset(kinds))
        tool_starts = [a for a in activity if a["kind"] == "tool" and a.get("phase") == "start"]
        tool_ends = [a for a in activity if a["kind"] == "tool" and a.get("phase") == "end"]
        self.assertTrue(tool_starts and tool_ends)
        for a in activity:
            self.assertLessEqual(len(a["summary"]), 200)
        self.assertIn("bash", tool_starts[0]["summary"])
        self.assertEqual(tool_starts[0]["tool"], "bash")

        Coordinator(self.cfg).finalize_challenge(cid, exit_code=0)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "solved")
        self.assertEqual(st["flags_progress"]["progress"], "2/2")
        ledger = [r for r in read_jsonl(self.state / "flags.jsonl") if r["valid"]]
        self.assertEqual({r["sub_id"] for r in ledger}, {"1", "2"})

    def test_token_budget_kills_and_marks_stuck(self) -> None:
        self.write_config(worker_overrides={"max_tokens_per_attempt": 100, "max_wall_sec": 0, "timeout_sec": 20})
        cid, cdir, _ = self.make_challenge(name="budgettok", interaction="static")
        self.write_fake_control(
            cdir,
            mode="budget_tokens",
            usage={"input": 10, "output": 20, "totalTokens": 5000},
        )
        t0 = time.monotonic()
        rc = worker.run_challenge(self.cfg, cid)
        elapsed = time.monotonic() - t0
        self.assertEqual(rc, 1)
        self.assertLess(elapsed, 8)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "stuck")
        self.assertIn("token budget", st["last_error"])
        result = json.loads((self.state / "results" / "crypto__budgettok.json").read_text(encoding="utf-8"))
        self.assertIn("token budget", result["budget_exceeded"])

    def test_wall_budget_kills_and_marks_stuck(self) -> None:
        self.write_config(worker_overrides={"max_wall_sec": 0.7, "max_tokens_per_attempt": 0, "timeout_sec": 20})
        cid, cdir, _ = self.make_challenge(name="budgetwall", interaction="static")
        self.write_fake_control(cdir, mode="budget_wall")
        t0 = time.monotonic()
        rc = worker.run_challenge(self.cfg, cid)
        elapsed = time.monotonic() - t0
        self.assertEqual(rc, 1)
        self.assertLess(elapsed, 8)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "stuck")
        self.assertIn("wall budget", st["last_error"])

    def test_coordinator_stall_detection_kills_silent_worker(self) -> None:
        self.write_config(
            worker_overrides={"stall_sec": 1, "timeout_sec": 30, "coordinator_grace_sec": 5},
            scheduling_overrides={"kill_on_stall": True},
        )
        cid, cdir, _ = self.make_challenge(name="stall1", interaction="static")
        self.write_fake_control(cdir, mode="sleep")
        coord = Coordinator(self.cfg)
        t0 = time.monotonic()
        coord.run_once()
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 8)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "stuck")
        self.assertIn("worker stalled", st["last_error"])
        self.assertTrue(any(e.get("event") == "worker_stalled" for e in self.read_events()))

    def test_stall_notes_rule_and_inflight_tool_exemption(self) -> None:
        cid, cdir, _ = self.make_challenge(name="stall2", interaction="static")
        coord = Coordinator(self.cfg)
        old = "2026-01-01T00:00:00+00:00"
        st = read_status_path(cdir / "status.json")
        assert st is not None
        st["status"] = "running"
        st["started_at"] = now_iso()
        st["notes_updated_at"] = old
        atomic_write_json(cdir / "status.json", st)
        # New stall semantics: recent tool activity keeps the worker alive even
        # when notes.md is old (notes-only staleness no longer kills).
        append_activity(
            self.cfg,
            cid,
            "tool",
            "bash done",
            tool="bash",
            phase="end",
            tool_call_id="c1",
            update=False,
        )
        self.write_config(worker_overrides={"stall_sec": 5, "inflight_tool_max_sec": 300})
        cfg = load_config(self.config_path)
        coord.cfg = cfg
        reason = coord._check_stall(cid, st, {"started_epoch": time.time() - 5}, time.time())
        self.assertIsNone(reason)

        # Only when BOTH activity and notes are stale beyond stall_sec do we kill.
        stale = "2026-01-01T00:00:00+00:00"
        st["notes_updated_at"] = stale
        (cdir / "notes.md").write_text("old", encoding="utf-8")
        os.utime(cdir / "notes.md", (time.time() - 100, time.time() - 100))
        reason_stale = coord._check_stall(
            cid, st, {"started_epoch": time.time() - 100}, time.time() + 20
        )
        self.assertIsNotNone(reason_stale)
        self.assertIn("notes.md not updated", reason_stale)
        self.assertIn("no activity", reason_stale)

        # An in-flight tool start counts as activity under inflight_tool_max_sec.
        append_activity(
            cfg,
            cid,
            "tool",
            "bash started",
            tool="bash",
            phase="start",
            tool_call_id="c2",
            update=False,
        )
        reason2 = coord._check_stall(cid, st, {"started_epoch": time.time() - 5}, time.time())
        self.assertIsNone(reason2)


class TestOrphanAdoptionAndGracefulShutdown(HarnessTestBase):
    def _spawn_fake_worker_proc(self, cid: str) -> subprocess.Popen:
        return subprocess.Popen(
            [
                sys.executable,
                "-c",
                "import time; time.sleep(60)",
                str(HARNESS_DIR / "worker.py"),
                "--challenge",
                cid,
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    def test_orphan_adoption_and_graceful_shutdown(self) -> None:
        cid, cdir, _ = self.make_challenge(name="orphan1", interaction="static")
        proc = self._spawn_fake_worker_proc(cid)
        try:
            st = read_status_path(cdir / "status.json")
            assert st is not None
            st["status"] = "running"
            st["worker_pid"] = proc.pid
            st["started_at"] = now_iso()
            atomic_write_json(cdir / "status.json", st)
            coord = Coordinator(self.cfg)
            coord.recover_stale_running()
            self.assertIn(cid, coord.children)
            self.assertTrue(coord.children[cid].get("adopted"))
            self.assertTrue(any(e.get("event") == "worker_adopted" for e in self.read_events()))
            st = read_status_path(cdir / "status.json")
            assert st is not None
            self.assertEqual(st["status"], "running")

            # Graceful shutdown must not kill the worker.
            coord.graceful_shutdown("test-signal")
            self.assertIsNone(proc.poll())
            self.assertTrue(any(e.get("event") == "coordinator_shutdown" for e in self.read_events()))

            proc.terminate()
            proc.wait(timeout=5)
            coord.monitor_children()
            self.assertNotIn(cid, coord.children)
            st = read_status_path(cdir / "status.json")
            assert st is not None
            self.assertEqual(st["status"], "stuck")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)

    def test_dead_or_mismatched_pid_is_marked_stuck(self) -> None:
        cid, cdir, _ = self.make_challenge(name="orphan2", interaction="static")
        st = read_status_path(cdir / "status.json")
        assert st is not None
        st["status"] = "running"
        st["worker_pid"] = 99999999
        st["started_at"] = now_iso()
        atomic_write_json(cdir / "status.json", st)
        coord = Coordinator(self.cfg)
        coord.recover_stale_running()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "stuck")
        self.assertIn("process gone", st["last_error"])

        cid2, cdir2, _ = self.make_challenge(name="orphan3", interaction="static")
        other = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(60)"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            st = read_status_path(cdir2 / "status.json")
            assert st is not None
            st["status"] = "running"
            st["worker_pid"] = other.pid
            st["started_at"] = now_iso()
            atomic_write_json(cdir2 / "status.json", st)
            coord.recover_stale_running()
            self.assertNotIn(cid2, coord.children)
            st = read_status_path(cdir2 / "status.json")
            assert st is not None
            self.assertEqual(st["status"], "stuck")
            self.assertIn("does not match", st["last_error"])
        finally:
            other.kill()
            other.wait(timeout=5)


class TestOpsCLI(HarnessTestBase):
    def test_target_and_flag_result_commands(self) -> None:
        cid, cdir, _ = self.make_challenge(
            name="opswait",
            interaction="remote",
            subquestions=[{"id": "1", "name": "one"}, {"id": "2", "name": "two"}],
        )
        st = read_status_path(cdir / "status.json")
        assert st is not None
        st["status"] = "waiting_target"
        st["target_request"] = {"hypothesis": "try SSTI", "requested_at": now_iso()}
        atomic_write_json(cdir / "status.json", st)
        (cdir / "target_request.json").write_text(
            json.dumps({"hypothesis": "try SSTI", "requested_at": now_iso()}), encoding="utf-8"
        )

        rc, payload, _ = self.run_ops("target-grant", "--challenge", cid, "--host", "1.2.3.4", "--port", "5555")
        self.assertEqual(rc, 0)
        self.assertTrue(payload["requeued"])
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "queued")
        self.assertEqual(st["target"]["port"], 5555)
        self.assertEqual(int(st["attempts"] or 0), 0)

        rc, payload, _ = self.run_ops("target-release", "--challenge", cid)
        self.assertEqual(rc, 0)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertIsNone(st["target"])
        self.assertEqual(st["status"], "waiting_target")

        # Platform flag result: ok -> partial (1/2), fail -> stuck (0/2).
        rc, payload, _ = self.run_ops(
            "flag-result", "--challenge", cid, "--sub", "1", "--flag", "flag{aaaa}", "--ok"
        )
        self.assertEqual(rc, 0)
        self.assertEqual(payload["status"], "partial")
        self.assertEqual(payload["progress"], "1/2")
        st = read_status_path(cdir / "status.json")
        assert st is not None
        item = [f for f in st["flags"] if f["id"] == "1"][0]
        self.assertTrue(item["verified"])
        self.assertTrue(item["platform_verified"])

        rc, payload, _ = self.run_ops(
            "flag-result", "--challenge", cid, "--sub", "1", "--flag", "flag{aaaa}", "--fail", "--reason", "wrong"
        )
        self.assertEqual(rc, 0)
        self.assertEqual(payload["status"], "stuck")
        st = read_status_path(cdir / "status.json")
        assert st is not None
        item = [f for f in st["flags"] if f["id"] == "1"][0]
        self.assertFalse(item["verified"])
        self.assertIn("platform rejected", item["reason"])
        subs = read_jsonl(self.state / "submissions.jsonl")
        self.assertEqual(len(subs), 2)
        self.assertTrue(subs[0]["ok"])
        self.assertFalse(subs[1]["ok"])
        self.assertEqual(subs[1]["reason"], "wrong")
        # Coordinator finalize must respect the platform rejection (no re-verification).
        Coordinator(self.cfg).finalize_challenge(cid, exit_code=0)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "stuck")
        item = [f for f in st["flags"] if f["id"] == "1"][0]
        self.assertFalse(item["verified"])
        self.assertIn("platform rejected", item["reason"])

    def test_stop_requeue_note_set_abandon_and_pending(self) -> None:
        cid, cdir, _ = self.make_challenge(
            name="ops1",
            interaction="static",
            subquestions=[{"id": "1", "name": "one"}, {"id": "2", "name": "two"}],
        )
        proc = subprocess.Popen(
            [
                sys.executable,
                "-c",
                "import time; time.sleep(60)",
                str(HARNESS_DIR / "worker.py"),
                "--challenge",
                cid,
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            st = read_status_path(cdir / "status.json")
            assert st is not None
            st["status"] = "running"
            st["worker_pid"] = proc.pid
            st["started_at"] = now_iso()
            atomic_write_json(cdir / "status.json", st)
            rc, payload, _ = self.run_ops("stop", "--challenge", cid)
            self.assertEqual(rc, 0)
            self.assertTrue(payload["kill"]["killed"])
            proc.wait(timeout=5)
            st = read_status_path(cdir / "status.json")
            assert st is not None
            self.assertEqual(st["status"], "stuck")
            self.assertIn("stopped by operator", st["last_error"])
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)

        rc, payload, _ = self.run_ops("requeue", "--challenge", cid, "--thinking", "high", "--priority", "7")
        self.assertEqual(rc, 0)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "queued")
        self.assertEqual(st["thinking"], "high")
        self.assertEqual(st["priority"], 7)
        self.assertEqual(int(st["attempts"] or 0), 0)

        rc, payload, _ = self.run_ops("note", "--challenge", cid, "--text", "check the pcap stream 7")
        self.assertEqual(rc, 0)
        notes = (cdir / "notes.md").read_text(encoding="utf-8")
        self.assertIn("[human]", notes)
        self.assertIn("check the pcap stream 7", notes)
        activity = read_jsonl(cdir / "activity.jsonl")
        self.assertTrue(any(a["kind"] == "note" and "[human]" in a["summary"] for a in activity))

        rc, payload, _ = self.run_ops(
            "set", "--challenge", cid, "--wave", "2", "--difficulty", "medium", "--priority", "9"
        )
        self.assertEqual(rc, 0)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual((st["wave"], st["difficulty"], st["priority"]), (2, "medium", 9))

        # Seed a locally verified flag (pending platform confirmation) and abandoned challenge.
        st["flags"] = [
            {"id": "1", "name": "one", "flag": "flag{aaaa}", "verified": True, "verified_at": now_iso(), "reason": "ok", "source": "worker"}
        ]
        st["status"] = "partial"
        atomic_write_json(cdir / "status.json", st)
        cid2, cdir2, _ = self.make_challenge(name="opsstuck", interaction="static")
        st2 = read_status_path(cdir2 / "status.json")
        assert st2 is not None
        st2["status"] = "stuck"
        st2["last_error"] = "missing wrapper artifact"
        st2["last_summary"] = "no API in dist"
        st2["last_next_steps"] = "ask for missing files"
        st2["max_attempts"] = 1
        st2["attempts"] = 1
        atomic_write_json(cdir2 / "status.json", st2)
        cid3, cdir3, _ = self.make_challenge(name="opsabandon", interaction="static")
        rc, payload, _ = self.run_ops("abandon", "--challenge", cid3)
        self.assertEqual(rc, 0)
        st3 = read_status_path(cdir3 / "status.json")
        assert st3 is not None
        self.assertEqual(st3["status"], "abandoned")

        rc, pending, _ = self.run_ops("pending")
        self.assertEqual(rc, 0)
        self.assertIsInstance(pending, list)
        types = {p["type"] for p in pending}
        self.assertTrue({"pending_flag_submission", "stuck"}.issubset(types))
        pending_flag = [p for p in pending if p["type"] == "pending_flag_submission"][0]
        self.assertEqual(pending_flag["flag"], "flag{aaaa}")
        stuck_item = [p for p in pending if p["type"] == "stuck" and p["challenge_id"] == cid2][0]
        self.assertIn("missing wrapper", stuck_item["last_error"])
        self.assertFalse(any(p.get("challenge_id") == cid3 for p in pending))

        # Abandoned challenge is not scheduled.
        coord = Coordinator(self.cfg)
        coord.schedule()
        st3 = read_status_path(cdir3 / "status.json")
        assert st3 is not None
        self.assertEqual(st3["status"], "abandoned")

    def test_pending_waiting_target_includes_hypothesis(self) -> None:
        cid, cdir, _ = self.make_challenge(name="pendwait", interaction="remote")
        st = read_status_path(cdir / "status.json")
        assert st is not None
        st["status"] = "waiting_target"
        st["last_error"] = "waiting for target address"
        atomic_write_json(cdir / "status.json", st)
        (cdir / "target_request.json").write_text(
            json.dumps({"hypothesis": "stack pivot via leak", "requested_at": now_iso()}), encoding="utf-8"
        )
        rc, pending, _ = self.run_ops("pending")
        self.assertEqual(rc, 0)
        wait_items = [p for p in pending if p["type"] == "waiting_target"]
        self.assertEqual(len(wait_items), 1)
        self.assertEqual(wait_items[0]["hypothesis"], "stack pivot via leak")


class TestIntakeRetryAndThinking(HarnessTestBase):
    def test_scan_inbox_reads_interaction_subquestions_python_env(self) -> None:
        inbox = self.state / "inbox" / "web__inbox1"
        inbox.mkdir(parents=True)
        meta = {
            "category": "web",
            "name": "inbox1",
            "title": "Inbox One",
            "description": "desc",
            "difficulty": "easy",
            "interaction": "remote",
            "subquestions": [{"id": "1", "name": "admin password"}, {"id": "2", "name": "secret key"}],
            "python_env": "work/.venv/bin/python",
        }
        (inbox / "meta.json").write_text(json.dumps(meta), encoding="utf-8")
        (inbox / "file.txt").write_text("hello", encoding="utf-8")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = intake.main(["--config", str(self.config_path), "--scan-inbox"])
        self.assertEqual(rc, 0)
        cid = "web/inbox1"
        st = read_status_path(challenge_dir(self.cfg, cid) / "status.json")
        assert st is not None
        self.assertEqual(st["metadata"]["interaction"], "remote")
        self.assertEqual(st["interaction"], "remote")
        self.assertEqual([s["id"] for s in st["metadata"]["subquestions"]], ["1", "2"])
        self.assertEqual(st["metadata"]["python_env"], "work/.venv/bin/python")
        self.assertEqual(st["flags"], [])
        self.assertIn("target", st)

    def test_legacy_metadata_and_venv_auto_detection(self) -> None:
        # Pre-create work/.venv/bin/python so create_challenge auto-detects it.
        cdir = challenge_dir(self.cfg, "crypto/autovenv")
        venv_py = cdir / "work" / ".venv" / "bin" / "python"
        venv_py.parent.mkdir(parents=True)
        venv_py.write_text("# fake python", encoding="utf-8")
        status = intake.create_challenge(
            self.cfg,
            category="crypto",
            name="autovenv",
            title="Auto Venv",
            metadata={"challenge_type": "dynamic-container", "sub_challenges": ["Part-1", "Part-2"]},
        )
        self.assertEqual(status["metadata"]["interaction"], "remote")
        self.assertEqual(status["metadata"]["python_env"], "work/.venv/bin/python")
        self.assertEqual([s["id"] for s in status["metadata"]["subquestions"]], ["1", "2"])
        self.assertEqual(status["metadata"]["subquestions"][0]["name"], "Part-1")

        # Manual intake CLI flags.
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = intake.main(
                [
                    "--config",
                    str(self.config_path),
                    "--category",
                    "rev",
                    "--name",
                    "manual1",
                    "--title",
                    "Manual",
                    "--interaction",
                    "local",
                    "--subquestions",
                    '[{"id":"a","name":"Alpha"}]',
                    "--python-env",
                    "/opt/py/bin/python",
                ]
            )
        self.assertEqual(rc, 0)
        st = read_status_path(challenge_dir(self.cfg, "rev/manual1") / "status.json")
        assert st is not None
        self.assertEqual(st["metadata"]["interaction"], "local")
        self.assertEqual(st["metadata"]["subquestions"][0], {"id": "a", "name": "Alpha"})
        self.assertEqual(st["metadata"]["python_env"], "/opt/py/bin/python")

    def test_retry_prompt_contains_previous_context_and_compacted_notes(self) -> None:
        self.write_config(worker_overrides={"notes_tail_chars": 500})
        cid, cdir, _ = self.make_challenge(name="retry1", interaction="static")
        st = read_status_path(cdir / "status.json")
        assert st is not None
        st["attempts"] = 2
        st["last_error"] = "previous failed because of missing key"
        st["last_summary"] = "recovered partial key schedule"
        st["last_next_steps"] = "verify against second signature"
        atomic_write_json(cdir / "status.json", st)
        long_notes = (
            "HEAD_MARKER early triage details\n"
            + ("filler line that is not important\n" * 80)
            + "## Summary\nKEY_SUMMARY_LINE: flag{mid} found candidate\n"
            + ("more filler\n" * 80)
            + "TAIL_MARKER final conclusion\n"
        )
        (cdir / "notes.md").write_text(long_notes, encoding="utf-8")
        prompt = worker.build_full_prompt(self.cfg, st, cdir)
        self.assertIn("previous failed because of missing key", prompt)
        self.assertIn("recovered partial key schedule", prompt)
        self.assertIn("verify against second signature", prompt)
        self.assertIn("HEAD_MARKER", prompt)
        self.assertIn("TAIL_MARKER", prompt)
        self.assertIn("KEY_SUMMARY_LINE", prompt)
        self.assertIn("notes summarized", prompt)
        # The long middle filler must be compacted rather than tail-truncated only.
        self.assertLess(prompt.count("filler line that is not important"), 20)
        self.assertLess(prompt.count("more filler"), 30)

    def test_attempt_thinking_selection(self) -> None:
        self.write_config(scheduling_overrides={"attempt_thinking": ["high", "max"]})
        st = {"attempts": 1}
        self.assertEqual(worker.select_thinking(self.cfg, st), "high")
        st = {"attempts": 2}
        self.assertEqual(worker.select_thinking(self.cfg, st), "max")
        st = {"attempts": 5}
        self.assertEqual(worker.select_thinking(self.cfg, st), "max")
        st = {"attempts": 2, "thinking": "medium"}
        self.assertEqual(worker.select_thinking(self.cfg, st), "medium")
        cmd = worker.build_pi_command(self.cfg, "prompt", thinking="high")
        idx = cmd.index("--thinking")
        self.assertEqual(cmd[idx + 1], "high")


if __name__ == "__main__":
    unittest.main()
