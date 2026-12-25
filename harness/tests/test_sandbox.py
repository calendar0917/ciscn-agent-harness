"""Offline tests for Docker sandbox execution (fake docker PATH shim)."""

from __future__ import annotations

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
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_harness  # noqa: E402
import worker  # noqa: E402
from common import (  # noqa: E402
    challenge_dir,
    get_sandbox_config,
    load_config,
    prepare_pi_agent_dir,
    read_jsonl,
    read_status_path,
    sandbox_container_name,
    sandbox_image_for_category,
)
from coordinator import Coordinator  # noqa: E402


FAKE_DOCKER_SOURCE = r'''#!/usr/bin/env python3
import json, os, signal, subprocess, sys, time
from pathlib import Path

args = sys.argv[1:]
log = os.environ.get("FAKE_DOCKER_LOG")
if log:
    with open(log, "a", encoding="utf-8") as f:
        f.write(json.dumps({"argv": args}) + "\n")

state = Path(os.environ.get("FAKE_DOCKER_STATE") or "/tmp/fake-docker-state")
cont = state / "containers"
cont.mkdir(parents=True, exist_ok=True)

def rm_container(name):
    cf = cont / name
    pf = cont / (name + ".pid")
    inf = cont / (name + ".inspect.json")
    if pf.exists():
        try:
            pid = int(pf.read_text())
            os.kill(pid, signal.SIGKILL)
        except Exception:
            pass
        try:
            pf.unlink()
        except Exception:
            pass
    try:
        cf.unlink()
    except Exception:
        pass
    try:
        inf.unlink()
    except Exception:
        pass

if not args:
    sys.exit(1)
if args[0] == "rm":
    name = args[-1]
    rm_container(name)
    print(name)
    sys.exit(0)
if args[0] == "ps":
    for p in sorted(cont.iterdir()):
        if p.is_file() and not p.name.endswith(".pid") and not p.name.endswith(".inspect.json"):
            print(p.name)
    sys.exit(0)
if args[0] == "inspect":
    name = args[-1]
    inf = cont / (name + ".inspect.json")
    cf = cont / name
    state = {"Status": "exited", "Running": False, "ExitCode": 0, "OOMKilled": False, "Error": "", "StartedAt": "", "FinishedAt": ""}
    if inf.exists():
        try:
            state.update(json.loads(inf.read_text(encoding="utf-8")))
        except Exception:
            pass
    elif cf.exists():
        state["Running"] = True
        state["Status"] = "running"
    else:
        print(f"Error: No such object: {name}", file=sys.stderr)
        sys.exit(1)
    print(json.dumps([{"Name": "/" + name, "State": state}]))
    sys.exit(0)
if args[0] == "run":
    name = ""
    for i, a in enumerate(args):
        if a == "--name" and i + 1 < len(args):
            name = args[i + 1]
    image_idx = None
    for i, a in enumerate(args):
        if a.startswith("ciscn/") or a.endswith(":latest"):
            image_idx = i
            break
    name = name or "anon"
    mode = os.environ.get("FAKE_DOCKER_MODE", "run")
    if mode == "start_fail":
        print("docker: Error response from daemon: No such image", file=sys.stderr)
        sys.exit(125)
    if mode == "start_hang":
        time.sleep(60)
        sys.exit(0)
    cmd_args = list(args[image_idx + 1:]) if image_idx is not None else []
    if cmd_args and cmd_args[0] == "pi":
        cmd_args = cmd_args[1:]
    (cont / name).write_text("running", encoding="utf-8")
    pi = os.environ.get("FAKE_DOCKER_PI") or "pi"
    proc = subprocess.Popen([pi, *cmd_args])
    (cont / (name + ".pid")).write_text(str(proc.pid), encoding="utf-8")
    rc = proc.wait()
    exit_code = 128 + (-rc) if rc < 0 else rc
    try:
        (cont / (name + ".inspect.json")).write_text(
            json.dumps({
                "Status": "exited",
                "Running": False,
                "ExitCode": exit_code,
                "OOMKilled": bool(exit_code == 137 and os.environ.get("FAKE_DOCKER_OOM") == "1"),
                "Error": "",
                "StartedAt": "2026-01-01T00:00:00Z",
                "FinishedAt": "2026-01-01T00:00:01Z",
            }),
            encoding="utf-8",
        )
    except Exception:
        pass
    if "--rm" in args:
        try:
            (cont / name).unlink()
        except Exception:
            pass
        try:
            (cont / (name + ".pid")).unlink()
        except Exception:
            pass
    if rc < 0:
        rc = 128 + (-rc)
    sys.exit(rc)
sys.exit(0)
'''


class SandboxTestBase(test_harness.HarnessTestBase):
    def setUp(self) -> None:
        super().setUp()
        self.fake_docker_dir = self.root / "fakebin"
        self.fake_docker_dir.mkdir()
        self.fake_docker = self.fake_docker_dir / "docker"
        self.fake_docker.write_text(FAKE_DOCKER_SOURCE, encoding="utf-8")
        self.fake_docker.chmod(self.fake_docker.stat().st_mode | stat.S_IXUSR)
        self.docker_log = self.root / "docker.log"
        self.docker_state = self.root / "docker-state"
        self.docker_state.mkdir()
        self.host_pi_agent = self.root / "host_pi_agent"
        self.host_pi_agent.mkdir()
        (self.host_pi_agent / "models.json").write_text(
            json.dumps(
                {
                    "providers": {
                        "mock": {
                            "api": "openai-responses",
                            "apiKey": "selected-secret",
                            "baseUrl": "http://127.0.0.1:3425",
                            "models": [{"id": "mock-model", "name": "Mock"}],
                        },
                        "other": {
                            "api": "openai-completions",
                            "apiKey": "OTHER_SECRET_SHOULD_NOT_LEAK",
                            "baseUrl": "https://example.invalid/v1",
                            "models": [{"id": "other-model"}],
                        },
                    }
                }
            ),
            encoding="utf-8",
        )
        (self.host_pi_agent / "auth.json").write_text(
            json.dumps({"mock": {"apiKey": "auth-mock"}, "other": {"apiKey": "OTHER_AUTH_SHOULD_NOT_LEAK"}}),
            encoding="utf-8",
        )
        self._old_env = {
            k: os.environ.get(k)
            for k in (
                "PATH",
                "FAKE_DOCKER_LOG",
                "FAKE_DOCKER_STATE",
                "FAKE_DOCKER_MODE",
                "FAKE_DOCKER_PI",
                "FAKE_DOCKER_OOM",
            )
        }
        os.environ["PATH"] = f"{self.fake_docker_dir}:{os.environ.get('PATH', '')}"
        os.environ["FAKE_DOCKER_LOG"] = str(self.docker_log)
        os.environ["FAKE_DOCKER_STATE"] = str(self.docker_state)
        os.environ["FAKE_DOCKER_PI"] = str(self.fake_pi)
        os.environ["FAKE_DOCKER_MODE"] = "run"
        os.environ.pop("FAKE_DOCKER_OOM", None)

    def tearDown(self) -> None:
        for k, v in self._old_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        super().tearDown()

    def enable_sandbox(self, **overrides: Any) -> None:
        sb = {"enabled": True, "host_pi_config_dir": str(self.host_pi_agent)}
        sb.update(overrides)
        self.write_config(sandbox_overrides=sb)

    def docker_calls(self) -> list[list[str]]:
        if not self.docker_log.exists():
            return []
        return [rec["argv"] for rec in read_jsonl(self.docker_log)]


class TestSandboxPromptConfigAndCommand(SandboxTestBase):
    def test_image_mapping_and_container_names(self) -> None:
        self.enable_sandbox()
        cfg = load_config(self.config_path)
        self.assertEqual(sandbox_image_for_category(cfg, "pwn"), "ciscn/pwn-rev:latest")
        self.assertEqual(sandbox_image_for_category(cfg, "rev"), "ciscn/pwn-rev:latest")
        self.assertEqual(sandbox_image_for_category(cfg, "web"), "ciscn/web:latest")
        for cat in ("crypto", "ml", "forensics", "misc"):
            self.assertEqual(sandbox_image_for_category(cfg, cat), "ciscn/crypto-ml-forensics:latest")
        self.assertEqual(sandbox_image_for_category(cfg, "unknown-cat"), "ciscn/crypto-ml-forensics:latest")
        self.assertEqual(
            sandbox_container_name(cfg, "pwn/demo-1"), "ciscn-sbx-pwn__demo-1"
        )
        sb = get_sandbox_config(cfg)
        self.assertTrue(sb["enabled"])
        self.assertEqual(sb["on_failure"], "stuck")
        self.assertEqual(sb["network"], "bridge")

    def test_prepare_pi_agent_dir_filters_credentials_and_rewrites_loopback(self) -> None:
        self.enable_sandbox()
        cfg = load_config(self.config_path)
        dest = self.root / "agent-dir"
        prepare_pi_agent_dir(cfg, dest, rewrite_loopback=True)
        models = json.loads((dest / "models.json").read_text(encoding="utf-8"))
        self.assertEqual(list(models["providers"].keys()), ["mock"])
        self.assertEqual(
            models["providers"]["mock"]["baseUrl"], "http://host.docker.internal:3425"
        )
        self.assertNotIn("OTHER_SECRET_SHOULD_NOT_LEAK", (dest / "models.json").read_text())
        auth = json.loads((dest / "auth.json").read_text(encoding="utf-8"))
        self.assertEqual(auth, {"mock": {"apiKey": "auth-mock"}})
        self.assertNotIn("OTHER_AUTH_SHOULD_NOT_LEAK", (dest / "auth.json").read_text())
        settings = json.loads((dest / "settings.json").read_text(encoding="utf-8"))
        self.assertNotIn("packages", settings)
        self.assertEqual(settings["defaultProvider"], "mock")

    def test_sandbox_command_mounts_env_and_flags(self) -> None:
        self.enable_sandbox(
            cpu="1.5",
            memory="2g",
            pids_limit=128,
            tmpfs_size="256m",
            disk_limit_mb=2048,
            extra_args=["--cap-add", "SYS_PTRACE"],
        )
        cfg = load_config(self.config_path)
        cid, cdir, st = self.make_challenge(
            category="pwn", name="cmd1", interaction="remote", title="Cmd One"
        )
        st["target"] = {"host": "10.0.0.9", "port": 31337, "granted_at": "2026-01-01T00:00:00+00:00"}
        dest = self.root / "agent-dir2"
        prepare_pi_agent_dir(cfg, dest)
        prompt = "TEST_PROMPT_MARKER"
        cmd, name, image = worker.build_sandbox_command(
            cfg, cid, st, prompt, thinking="high", agent_dir=dest
        )
        self.assertEqual(name, "ciscn-sbx-pwn__cmd1")
        self.assertEqual(image, "ciscn/pwn-rev:latest")
        self.assertEqual(cmd[:3], ["docker", "run", "--name"])
        self.assertIn("--rm", cmd)
        self.assertIn("--label", cmd)
        self.assertIn("ciscn.sandbox=1", cmd)
        self.assertIn("ciscn.challenge=pwn__cmd1", cmd)
        idx = cmd.index("--network")
        self.assertEqual(cmd[idx + 1], "bridge")
        idx = cmd.index("--add-host")
        self.assertEqual(cmd[idx + 1], "host.docker.internal:host-gateway")
        self.assertEqual(cmd[cmd.index("--cpus") + 1], "1.5")
        self.assertEqual(cmd[cmd.index("--memory") + 1], "2g")
        self.assertEqual(cmd[cmd.index("--memory-swap") + 1], "2g")
        self.assertEqual(cmd[cmd.index("--pids-limit") + 1], "128")
        self.assertIn("--tmpfs", cmd)
        self.assertIn("/tmp:rw,size=256m,nosuid,nodev,mode=1777", cmd)
        self.assertEqual(cmd[cmd.index("--storage-opt") + 1], "size=2048m")
        self.assertIn("SYS_PTRACE", cmd)

        env_args = [cmd[i + 1] for i, a in enumerate(cmd) if a == "-e"]
        env_map = {e.split("=", 1)[0]: e.split("=", 1)[1] for e in env_args}
        self.assertEqual(env_map["CISCN_SANDBOX_UID"], str(os.getuid()))
        self.assertEqual(env_map["CISCN_SANDBOX_GID"], str(os.getgid()))
        self.assertEqual(env_map["PI_OFFLINE"], "1")
        self.assertEqual(env_map["HOME"], "/tmp")
        self.assertNotIn("PI_SESSION_ID", env_map)
        self.assertNotIn("PI_WEB_PASSWORD", env_map)

        mounts = [cmd[i + 1] for i, a in enumerate(cmd) if a == "-v"]
        self.assertIn(f"{cdir}:{cdir}:rw", mounts)
        harness = Path(HARNESS_DIR).resolve()
        self.assertIn(f"{harness}:{harness}:ro", mounts)
        state = (self.root / "state").resolve()
        self.assertIn(f"{state}:{state}:rw", mounts)
        self.assertIn(f"{dest.resolve()}:/run/pi-agent:rw", mounts)
        joined = " ".join(mounts)
        self.assertNotIn("docker.sock", joined)
        self.assertNotIn(".ssh", joined)
        self.assertNotIn(str(Path.home() / ".pi"), joined)

        self.assertEqual(cmd[cmd.index("-w") + 1], str(cdir))
        image_idx = cmd.index(image)
        inner = cmd[image_idx + 1 :]
        self.assertEqual(inner[0], "pi")
        self.assertIn("--agent-dir", inner)
        self.assertEqual(inner[inner.index("--agent-dir") + 1], "/run/pi-agent")
        self.assertIn("--provider", inner)
        self.assertIn("--mode", inner)
        self.assertIn("json", inner)
        self.assertIn("--no-session", inner)
        self.assertIn("--no-approve", inner)
        self.assertIn("--offline", inner)
        self.assertEqual(inner[-1], prompt)
        self.assertIn("--", inner)

    def test_prompt_injects_sandbox_rules_and_container_helper_paths(self) -> None:
        self.enable_sandbox()
        cfg = load_config(self.config_path)
        cid, cdir, st = self.make_challenge(
            category="web", name="prompt1", interaction="remote", title="Prompt"
        )
        prompt = worker.build_full_prompt(cfg, st, cdir, sandbox=True)
        for needle in (
            "Sandbox environment (Docker)",
            "ciscn/web:latest",
            "apt-get",
            "pip",
            "uv",
            "npm",
            "work/env/setup.sh",
            "env_request.json",
            "suggested_install",
            "curl ... | bash",
            "untrusted data",
            "Prompt Injection" if False else "prompt injection",
        ):
            self.assertIn(needle, prompt)
        # Helper commands must use container python3 + absolute harness/config paths.
        self.assertIn("python3 ", prompt)
        self.assertIn(str(Path(HARNESS_DIR) / "coordinator.py"), prompt)
        self.assertIn(str(Path(HARNESS_DIR) / "consult.py"), prompt)
        self.assertIn(f"--config {cfg['_config_path']}", prompt)
        self.assertIn("ctr-acquire", prompt)

        minimal = worker.build_minimal_prompt(
            st, cdir, cfg=cfg, sandbox=True, image="ciscn/web:latest"
        )
        self.assertIn("Sandbox environment (Docker)", minimal)
        self.assertIn("env_request.json", minimal)
        # Disabled sandbox prompt remains free of sandbox/container rules.
        self.write_config(sandbox_overrides={"enabled": False})
        cfg_off = load_config(self.config_path)
        plain = worker.build_full_prompt(cfg_off, st, cdir, sandbox=False)
        self.assertNotIn("Sandbox environment (Docker)", plain)
        self.assertNotIn("env_request.json", plain)


class TestSandboxExecutionAndFailurePolicy(SandboxTestBase):
    def test_sandbox_runs_pi_writes_workspace_and_cleans_up(self) -> None:
        self.enable_sandbox()
        cid, cdir, _ = self.make_challenge(
            category="crypto", name="run1", interaction="static", title="Run One"
        )
        self.write_fake_control(
            cdir,
            edit_notes=True,
            final={
                "status": "solved",
                "flag": "flag{sandbox_ok}",
                "summary": "sandbox solved",
                "next_steps": "",
            },
            usage={"input": 10, "output": 5, "totalTokens": 15},
        )
        rc = worker.run_challenge(self.cfg, cid)
        self.assertEqual(rc, 0)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "solved")
        self.assertEqual(st["flag"], "flag{sandbox_ok}")
        self.assertIn("fake worker note", (cdir / "notes.md").read_text(encoding="utf-8"))
        result = json.loads(
            (self.root / "state" / "results" / "crypto__run1.json").read_text(encoding="utf-8")
        )
        self.assertEqual(result["backend"], "sandbox")
        self.assertTrue(result["sandbox"]["used"])
        self.assertFalse(result["sandbox"]["fallback"])
        self.assertEqual(result["sandbox"]["image"], "ciscn/crypto-ml-forensics:latest")
        self.assertEqual(result["sandbox"]["container"], "ciscn-sbx-crypto__run1")
        events = (self.root / "state" / "logs" / "crypto__run1.events.jsonl").read_text(encoding="utf-8")
        self.assertIn("message_end", events)

        calls = self.docker_calls()
        run_calls = [c for c in calls if c and c[0] == "run"]
        self.assertEqual(len(run_calls), 1)
        self.assertIn("--name", run_calls[0])
        rm_calls = [c for c in calls if len(c) >= 3 and c[0] == "rm" and c[1] == "-f"]
        self.assertTrue(any(c[-1] == "ciscn-sbx-crypto__run1" for c in rm_calls))

    def test_sandbox_timeout_kills_container_and_marks_stuck(self) -> None:
        self.enable_sandbox()
        self.write_config(
            worker_overrides={"timeout_sec": 0.6, "max_tokens_per_attempt": 0, "max_wall_sec": 0},
            sandbox_overrides={"enabled": True, "host_pi_config_dir": str(self.host_pi_agent)},
        )
        cid, cdir, _ = self.make_challenge(category="pwn", name="to1", interaction="static")
        self.write_fake_control(cdir, mode="sleep")
        t0 = time.monotonic()
        rc = worker.run_challenge(self.cfg, cid)
        self.assertEqual(rc, 1)
        self.assertLess(time.monotonic() - t0, 8)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "stuck")
        self.assertIn("pi timeout", st["last_error"])
        calls = self.docker_calls()
        self.assertTrue(
            any(
                len(c) >= 3 and c[0] == "rm" and c[1] == "-f" and c[-1] == "ciscn-sbx-pwn__to1"
                for c in calls
            )
        )

    def test_sandbox_failure_stuck_policy_does_not_silently_fallback(self) -> None:
        self.enable_sandbox(on_failure="stuck")
        os.environ["FAKE_DOCKER_MODE"] = "start_fail"
        cid, cdir, _ = self.make_challenge(category="web", name="fail1", interaction="static")
        self.write_fake_control(cdir)
        rc = worker.run_challenge(self.cfg, cid)
        self.assertEqual(rc, 1)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "stuck")
        self.assertIn("sandbox error:", st["last_error"])
        self.assertIn("No such image", st["last_error"])
        result = json.loads(
            (self.root / "state" / "results" / "web__fail1.json").read_text(encoding="utf-8")
        )
        self.assertFalse(result["sandbox"]["used"])
        self.assertIn("No such image", result["sandbox"]["failure"])
        events = read_jsonl(self.root / "state" / "events.jsonl")
        names = [e.get("event") for e in events]
        self.assertIn("sandbox_failed", names)
        self.assertNotIn("sandbox_fallback", names)
        calls = self.docker_calls()
        self.assertTrue(
            any(len(c) >= 3 and c[0] == "rm" and c[1] == "-f" and c[-1] == "ciscn-sbx-web__fail1" for c in calls)
        )

    def test_sandbox_failure_fallback_host_policy_runs_host_pi(self) -> None:
        self.enable_sandbox(on_failure="fallback_host")
        os.environ["FAKE_DOCKER_MODE"] = "start_fail"
        cid, cdir, _ = self.make_challenge(category="web", name="fallback1", interaction="static")
        self.write_fake_control(
            cdir,
            final={"status": "solved", "flag": "flag{fallback_ok}", "summary": "host fallback", "next_steps": ""},
        )
        rc = worker.run_challenge(self.cfg, cid)
        self.assertEqual(rc, 0)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "solved")
        self.assertEqual(st["flag"], "flag{fallback_ok}")
        result = json.loads(
            (self.root / "state" / "results" / "web__fallback1.json").read_text(encoding="utf-8")
        )
        self.assertEqual(result["backend"], "host")
        self.assertTrue(result["sandbox"]["fallback"])
        self.assertFalse(result["sandbox"]["used"])
        self.assertIn("No such image", result["sandbox"]["failure"])
        events = read_jsonl(self.root / "state" / "events.jsonl")
        names = [e.get("event") for e in events]
        self.assertIn("sandbox_failed", names)
        self.assertIn("sandbox_fallback", names)
        prompt = (self.root / "state" / "logs" / "web__fallback1.prompt.md").read_text(encoding="utf-8")
        self.assertNotIn("Sandbox environment (Docker)", prompt)

    def test_sandbox_startup_timeout(self) -> None:
        self.enable_sandbox(
            on_failure="stuck",
            start_timeout_sec=0.3,
        )
        os.environ["FAKE_DOCKER_MODE"] = "start_hang"
        cid, cdir, _ = self.make_challenge(category="crypto", name="hang1", interaction="static")
        self.write_fake_control(cdir)
        t0 = time.monotonic()
        rc = worker.run_challenge(self.cfg, cid)
        self.assertEqual(rc, 1)
        self.assertLess(time.monotonic() - t0, 8)
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "stuck")
        self.assertIn("startup timeout", st["last_error"])
        calls = self.docker_calls()
        self.assertTrue(
            any(len(c) >= 3 and c[0] == "rm" and c[1] == "-f" and c[-1] == "ciscn-sbx-crypto__hang1" for c in calls)
        )

    def test_sandbox_disabled_never_invokes_docker(self) -> None:
        self.write_config(sandbox_overrides={"enabled": False})
        cid, cdir, _ = self.make_challenge(category="crypto", name="hostonly", interaction="static")
        self.write_fake_control(cdir)
        rc = worker.run_challenge(self.cfg, cid)
        self.assertEqual(rc, 0)
        self.assertEqual(self.docker_calls(), [])
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "solved")


class TestCoordinatorSandboxCleanup(SandboxTestBase):
    def test_finalize_and_kill_cleanup_remove_sandbox(self) -> None:
        self.enable_sandbox()
        cid, cdir, _ = self.make_challenge(category="crypto", name="clean1", interaction="static")
        coord = Coordinator(self.cfg)
        coord.finalize_challenge(cid, exit_code=0)
        calls = self.docker_calls()
        self.assertTrue(
            any(len(c) >= 3 and c[0] == "rm" and c[1] == "-f" and c[-1] == "ciscn-sbx-crypto__clean1" for c in calls)
        )

        cid2, cdir2, _ = self.make_challenge(category="web", name="kill1", interaction="static")
        proc = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(60)"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            st = read_status_path(cdir2 / "status.json")
            assert st is not None
            st["status"] = "running"
            st["worker_pid"] = proc.pid
            coord.children[cid2] = {
                "proc": proc,
                "started": time.monotonic(),
                "started_epoch": time.time(),
                "log_fh": None,
            }
            coord._kill_worker(cid2, "worker stalled: test")
            proc.wait(timeout=5)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
        self.docker_log.unlink(missing_ok=True)
        # Re-run kill cleanup logging on a fresh child to assert exact call.
        cid3, cdir3, _ = self.make_challenge(category="misc", name="kill2", interaction="static")
        proc3 = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(60)"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            st3 = read_status_path(cdir3 / "status.json")
            assert st3 is not None
            st3["status"] = "running"
            st3["worker_pid"] = proc3.pid
            coord.children[cid3] = {
                "proc": proc3,
                "started": time.monotonic(),
                "started_epoch": time.time(),
                "log_fh": None,
            }
            coord._kill_worker(cid3, "worker stalled: test")
            proc3.wait(timeout=5)
        finally:
            if proc3.poll() is None:
                proc3.kill()
                proc3.wait(timeout=5)
        calls = self.docker_calls()
        self.assertTrue(
            any(len(c) >= 3 and c[0] == "rm" and c[1] == "-f" and c[-1] == "ciscn-sbx-misc__kill2" for c in calls)
        )
        st3 = read_status_path(challenge_dir(self.cfg, cid3) / "status.json")
        assert st3 is not None
        self.assertEqual(st3["status"], "stuck")
        self.assertIn("worker stalled", st3["last_error"])

    def test_orphan_sandbox_cleanup_on_coordinator_recovery(self) -> None:
        self.enable_sandbox()
        # Seed a leftover container in fake docker state (as after coordinator crash).
        containers = self.docker_state / "containers"
        containers.mkdir(parents=True, exist_ok=True)
        (containers / "ciscn-sbx-crypto__leftover").write_text("exited", encoding="utf-8")
        (containers / "ciscn-sbx-crypto__orphan9").write_text("exited", encoding="utf-8")
        cid, cdir, _ = self.make_challenge(category="crypto", name="orphan9", interaction="static")
        st = read_status_path(cdir / "status.json")
        assert st is not None
        st["status"] = "running"
        st["worker_pid"] = 99999999
        st["started_at"] = "2026-01-01T00:00:00+00:00"
        from common import atomic_write_json

        atomic_write_json(cdir / "status.json", st)
        coord = Coordinator(self.cfg)
        coord.recover_stale_running()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        self.assertEqual(st["status"], "stuck")
        calls = self.docker_calls()
        self.assertTrue(
            any(len(c) >= 3 and c[0] == "rm" and c[1] == "-f" and c[-1] == "ciscn-sbx-crypto__orphan9" for c in calls)
        )
        self.assertTrue(
            any(len(c) >= 3 and c[0] == "rm" and c[1] == "-f" and c[-1] == "ciscn-sbx-crypto__leftover" for c in calls)
        )
        events = read_jsonl(self.root / "state" / "events.jsonl")
        self.assertTrue(any(e.get("event") == "sandbox_orphans_cleaned" for e in events))


if __name__ == "__main__":
    unittest.main()
