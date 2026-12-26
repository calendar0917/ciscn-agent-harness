"""Offline tests for consult guardrail-context neutralization and prompt wording.

No real models/tokens; sanitizer + templates + coordinator auto-question only.
"""

from __future__ import annotations

import copy
import json
import re
import stat
import sys
import unittest
from pathlib import Path
from typing import Any

HARNESS_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HARNESS_DIR))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import consult  # noqa: E402
import test_harness  # noqa: E402
from common import HARNESS_DIR as COMMON_HARNESS_DIR, load_config, read_status_path  # noqa: E402
from coordinator import Coordinator  # noqa: E402

BANNED_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])"
    r"(security|exploit|exploitation|exploits|vulnerability|vulnerabilities|"
    r"attack|attacks|attacker|attackers|pwn|hacking|hacker|backdoor|shellcode|"
    r"bypass|ctf|flag|challenge|malware|trojan)"
    r"(?![A-Za-z0-9_])"
)


def _no_markers(text: str) -> str:
    return consult._GUARDRAIL_MARKER_RE.sub(" ", text)


BANNED_ZH = (
    "安全漏洞",
    "漏洞",
    "攻击",
    "攻击者",
    "提权",
    "后门",
    "木马",
    "黑客",
    "绕过",
    "注入攻击",
    "入侵",
    "渗透",
    "利用",
)


class GuardrailSanitizeTests(test_harness.HarnessTestBase):
    def test_english_terms_neutralized_with_boundaries_and_technical_terms(self) -> None:
        text = (
            "SECURITY vulnerability: exploit exploitation attack attacker hacking "
            "penetration pwn privilege escalation backdoor shellcode payload bypass. "
            "Another vulnerability remains a plain edge case. "
            "Keep technical terms: SQL injection, heap UAF, tcache poisoning, ROP chain. "
            "Do not alter securitytesting or attackersx."
        )
        out, report = consult.sanitize_text(text, self.cfg)
        self.assertIsNone(BANNED_RE.search(_no_markers(out)), out)
        for expected in (
            "reliability defect",
            "edge-case defect",
            "reproduction",
            "test scenario",
            "test input",
            "debugging",
            "analysis",
            "systems exercise",
            "permission handling issue",
            "hidden branch",
            "machine-code routine",
            "data block",
            "work around",
        ):
            self.assertIn(expected, out)
        for preserved in (
            "SQL injection",
            "heap UAF",
            "tcache poisoning",
            "ROP chain",
            "securitytesting",
            "attackersx",
        ):
            self.assertIn(preserved, out)
        self.assertGreaterEqual(report.get("guardrail_terms", 0), 12)
        counts = report.get("guardrail_term_counts") or {}
        self.assertEqual(counts.get("security vulnerability"), 1)
        self.assertEqual(counts.get("security", 0), 0)
        self.assertEqual(counts.get("exploit"), 1)
        self.assertEqual(counts.get("attack"), 1)
        self.assertEqual(counts.get("attacker"), 1)
        self.assertNotIn("guardrail_residual", report)

    def test_chinese_terms_neutralized_and_technical_sql_injection_preserved(self) -> None:
        text = (
            "发现安全漏洞与安全性问题，不安全；攻击者进行攻击、提权、后门、木马、黑客、"
            "绕过、注入攻击、入侵、渗透测试、漏洞利用。保留 SQL 注入 与堆分析。"
        )
        out, report = consult.sanitize_text(text, self.cfg)
        for bad in BANNED_ZH:
            self.assertNotIn(bad, out)
        for expected in (
            "可靠性缺陷",
            "可靠性",
            "不够健壮",
            "测试输入",
            "测试场景",
            "权限处理问题",
            "隐藏分支",
            "可疑程序",
            "调试者",
            "处理",
            "输入处理问题",
            "未授权访问行为",
            "系统分析",
            "缺陷复现",
        ):
            self.assertIn(expected, out)
        self.assertIn("SQL 注入", out)
        self.assertIn("堆分析", out)
        self.assertGreaterEqual(report.get("guardrail_terms", 0), 10)
        self.assertNotIn("guardrail_residual", report)

    def test_mapping_is_single_pass_non_recursive_and_protects_markers(self) -> None:
        cfg = copy.deepcopy(self.cfg)
        cfg["consult"]["guardrail_terms"] = {
            "foo": "bar",
            "bar": "baz",
            "challenge": "task",
            "security vulnerability": "reliability defect",
            "security": "reliability",
            "vulnerability": "defect",
        }
        out, report = consult.sanitize_text(
            "foo bar challenge [CHALLENGE] [REDACTED] security vulnerability", cfg
        )
        # foo -> bar (not re-scanned into baz); original bar -> baz.
        self.assertEqual(
            out, "bar baz task [CHALLENGE] [REDACTED] reliability defect"
        )
        counts = report["guardrail_term_counts"]
        self.assertEqual(counts["foo"], 1)
        self.assertEqual(counts["bar"], 1)
        self.assertEqual(counts["challenge"], 1)
        self.assertEqual(counts["security vulnerability"], 1)
        self.assertEqual(counts.get("security", 0), 0)

    def test_empty_map_disables_neutralization_but_reports_residuals(self) -> None:
        cfg = copy.deepcopy(self.cfg)
        cfg["consult"]["guardrail_terms"] = {}
        raw = "security exploit 漏洞 [REDACTED]"
        out, report = consult.sanitize_text(raw, cfg)
        self.assertEqual(out, raw)
        self.assertNotIn("guardrail_terms", report)
        residual = report.get("guardrail_residual") or {}
        self.assertEqual(residual.get("security"), 1)
        self.assertEqual(residual.get("exploit"), 1)
        self.assertEqual(residual.get("漏洞"), 1)
        self.assertEqual(report.get("guardrail_residual_total"), 3)

    def test_partial_custom_map_reports_unmapped_residual_terms(self) -> None:
        cfg = copy.deepcopy(self.cfg)
        cfg["consult"]["guardrail_terms"] = {"security": "reliability"}
        out, report = consult.sanitize_text("security exploit", cfg)
        self.assertEqual(out, "reliability exploit")
        self.assertEqual(report.get("guardrail_term_counts"), {"security": 1})
        self.assertEqual(report.get("guardrail_residual"), {"exploit": 1})
        self.assertEqual(report.get("guardrail_residual_total"), 1)

    def test_neutralize_map_list_alias_and_watch_terms_config(self) -> None:
        cfg = copy.deepcopy(self.cfg)
        cfg["consult"].pop("guardrail_terms", None)
        cfg["consult"]["neutralize_map"] = [
            {"from": "security", "to": "reliability"},
            ["attack", "test scenario"],
        ]
        cfg["consult"]["guardrail_watch_terms"] = ["security", "attack", "customterm"]
        out, report = consult.sanitize_text("security attack customterm", cfg)
        self.assertEqual(out, "reliability test scenario customterm")
        self.assertEqual(report.get("guardrail_residual"), {"customterm": 1})

    def test_placeholder_flag_and_status_metadata_terms_redacted(self) -> None:
        self.write_config()
        cid, cdir, _ = self.make_challenge(
            category="crypto",
            name="suctf-lattice",
            title="SU_Lattice",
            interaction="static",
        )
        sp = cdir / "status.json"
        st = json.loads(sp.read_text(encoding="utf-8"))
        st.setdefault("metadata", {}).update(
            {"event": "SUCTF 2026", "arena_id": "suctf-lattice", "attachments": ["SU Lattice.zip"]}
        )
        sp.write_text(json.dumps(st), encoding="utf-8")
        (cdir / "notes.md").write_text(
            "# notes\nDescription: SUCTF{...} attachment SU Lattice.zip (SU_Lattice, SUCTF 2026)\n"
            "technical detail: 24 MSB hints and lattice reduction\n",
            encoding="utf-8",
        )
        rec = consult.create_request(self.cfg, cid, "What next?")
        outgoing = rec["outgoing_prompt"]
        for leak in ("SUCTF{", "SUCTF 2026", "SU Lattice", "SU_Lattice", "suctf-lattice"):
            self.assertNotIn(leak, outgoing)
        self.assertIn("lattice reduction", outgoing)
        self.assertGreaterEqual(rec["sanitizer_report"].get("flag_placeholder", 0), 1)

    def test_identifier_and_keyword_redaction_behavior_preserved(self) -> None:
        self.write_config(
            consult_overrides={
                "keywords": ["flag", "ctf", "flag format", "题目", "赛题", "比赛", "靶机", "提交", "flag格式"]
            }
        )
        cfg = load_config(self.config_path)
        text = (
            "SecretTitle test/synth flag{synthetic_secret_123} http://10.20.30.40:8080 "
            "10.9.8.7 secret-name.internal /home/calendar/code/ciscn/challenges/x "
            "ctf flag format 题目 exploit vulnerability"
        )
        out, report = consult.sanitize_text(
            text,
            cfg,
            extra_terms=["SecretTitle", "test/synth"],
            known_secrets=["flag{synthetic_secret_123}"],
        )
        for leak in (
            "SecretTitle",
            "test/synth",
            "synthetic_secret_123",
            "10.20.30.40",
            "http://",
            "10.9.8.7",
            "secret-name.internal",
            "/home/calendar",
            "ctf",
            "flag format",
            "题目",
        ):
            self.assertNotIn(leak, out)
        for marker in ("[CHALLENGE]", "[FLAG]", "[URL]", "[IP]", "[HOST]", "[PATH]", "[REDACTED]"):
            self.assertIn(marker, out)
        self.assertNotIn("exploit", out.lower())
        self.assertNotIn("vulnerability", out.lower())
        self.assertEqual(report.get("known_secret"), 1)
        self.assertGreaterEqual(report.get("challenge_term", 0), 2)
        self.assertGreaterEqual(report.get("ctf_keyword", 0), 3)
        self.assertEqual(report.get("guardrail_term_counts", {}).get("exploit"), 1)
        self.assertEqual(report.get("guardrail_term_counts", {}).get("vulnerability"), 1)

    def test_create_request_outgoing_prompt_has_no_triggers_or_secrets(self) -> None:
        self.write_config(consult_overrides={"keywords": ["flag", "ctf"]})
        cfg = load_config(self.config_path)
        cid, cdir, _ = self.make_challenge(
            name="secretname", title="Secret Title", interaction="static"
        )
        (cdir / "notes.md").write_text(
            "# notes\nflag{supersecretflag} http://10.9.8.7:8080 secretname Secret Title\n"
            "Security vulnerability: exploit attack attacker pwn privilege escalation bypass.\n"
            "Chinese: 安全漏洞 漏洞利用 攻击者 提权 后门 绕过 注入攻击.\n"
            "Technical: heap UAF, tcache poisoning, SQL injection, ROP chain; ctf notes.\n",
            encoding="utf-8",
        )
        rec = consult.create_request(
            cfg,
            cid,
            "How to approach a security vulnerability bypass with flag{supersecretflag}?",
        )
        outgoing = rec["outgoing_prompt"]
        self.assertIsNone(BANNED_RE.search(_no_markers(outgoing)), outgoing)
        for bad_zh in BANNED_ZH:
            self.assertNotIn(bad_zh, outgoing)
        for leak in (
            "supersecretflag",
            "10.9.8.7",
            "http://",
            "secretname",
            "Secret Title",
        ):
            self.assertNotIn(leak, outgoing)
        for expected in (
            "reliability defect",
            "reproduction",
            "test scenario",
            "test input",
            "systems exercise",
            "permission handling issue",
            "work around",
            "可靠性缺陷",
            "缺陷复现",
            "复现",
            "测试输入",
            "权限处理问题",
            "输入处理问题",
            "heap UAF",
            "tcache poisoning",
            "SQL injection",
            "ROP chain",
            "[FLAG]",
            "[URL]",
            "[CHALLENGE]",
            "[REDACTED]",
        ):
            self.assertIn(expected, outgoing)
        report = rec["sanitizer_report"]
        self.assertGreater(report.get("guardrail_terms", 0), 0)
        self.assertTrue(report.get("guardrail_term_counts"))
        self.assertNotIn("guardrail_residual", report)
        # Request JSON and prompt file persist the same report/outgoing text.
        req_json = json.loads(Path(rec["request_file"]).read_text(encoding="utf-8"))
        self.assertEqual(req_json["sanitizer_report"]["guardrail_terms"], report["guardrail_terms"])
        self.assertEqual(Path(rec["prompt_file"]).read_text(encoding="utf-8"), outgoing)

    def test_prompt_template_has_no_trigger_words_and_keeps_constraints(self) -> None:
        text = (HARNESS_DIR / "prompts" / "consult_prompt.md").read_text(encoding="utf-8")
        self.assertIsNone(BANNED_RE.search(_no_markers(text)), BANNED_RE.search(text))
        self.assertNotIn("senior security engineer", text.lower())
        self.assertIn("software and systems engineering consultant", text)
        self.assertIn("reliability debugging", text)
        self.assertIn("{{REQUEST}}", text)
        self.assertIn("as detailed as the problem warrants", text)
        self.assertIn("prioritized, step-by-step next-step plan", text)
        self.assertIn("Do not ask for or speculate about the original source", text)

    def test_shipped_config_defaults_and_consult_model_preserved(self) -> None:
        cfg = load_config(HARNESS_DIR / "config.toml")
        c = cfg["consult"]
        self.assertEqual(c["provider"], "magpie")
        self.assertEqual(c["model"], "hanbao-party-gpt/gpt-6.3-astra")
        self.assertEqual(c["thinking"], "high")
        self.assertEqual(c["guardrail_terms"], consult.DEFAULT_GUARDRAIL_TERMS)
        self.assertGreaterEqual(len(c["guardrail_terms"]), 40)


class CoordinatorNeutralQuestionTests(test_harness.HarnessTestBase):
    def _write_advice_script(self) -> Path:
        script = self.root / "fake_consult_neutral.py"
        script.write_text(
            "#!/usr/bin/env python3\n"
            "import sys\n"
            "print('NEUTRAL_ADVICE: verify the data layout and retry the small case')\n",
            encoding="utf-8",
        )
        script.chmod(script.stat().st_mode | stat.S_IXUSR)
        return script

    def _assert_neutral_outgoing(self, outgoing: str) -> None:
        self.assertIsNone(BANNED_RE.search(_no_markers(outgoing)), outgoing)
        for bad_zh in BANNED_ZH:
            self.assertNotIn(bad_zh, outgoing)
        for leak in ("SecretTitle", "secretname", "10.9.8.7", "supersecretflag"):
            self.assertNotIn(leak, outgoing)
        for expected in ("reliability", "reproduction", "test scenario", "[CHALLENGE]"):
            self.assertIn(expected, outgoing)

    def test_legacy_auto_question_is_neutral_and_sanitized(self) -> None:
        script = self._write_advice_script()
        self.write_config(
            scheduling_overrides={"auto_retry": True, "max_attempts": 1, "retry_backoff_sec": 0},
            consult_overrides={
                "auto_on_exhausted": True,
                "consult_extra_attempts": 1,
                "provider": "mock",
                "model": "strong-model",
                "executable": str(script),
            },
        )
        cid, cdir, _ = self.make_challenge(
            name="secretname", title="SecretTitle", interaction="static"
        )
        (cdir / "notes.md").write_text(
            "# notes\nflag{supersecretflag} http://10.9.8.7:8080 SecretTitle\n"
            "security vulnerability exploit attack bypass\n",
            encoding="utf-8",
        )
        self.write_fake_control(
            cdir,
            attempts=[
                {"final": {"status": "stuck", "summary": "dead end", "next_steps": "new idea"}},
                {
                    "final": {
                        "status": "solved",
                        "flag": "flag{neutral_round_ok}",
                        "summary": "solved",
                        "next_steps": "",
                    }
                },
            ],
        )
        coord = Coordinator(load_config(self.config_path))
        coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        hist = st.get("consult_history") or []
        self.assertEqual(len(hist), 1)
        outgoing = Path(hist[0]["request_file"]).with_suffix(".prompt.txt").read_text(
            encoding="utf-8"
        )
        self.assertIn(
            "offline technical exercise / systems analysis task", outgoing
        )
        self.assertNotIn("offline CTF challenge", outgoing)
        self.assertNotIn("[REDACTED] challenge", outgoing)
        self._assert_neutral_outgoing(outgoing)

    def test_multi_round_auto_question_is_neutral_and_sanitized(self) -> None:
        script = self._write_advice_script()
        self.write_config(
            scheduling_overrides={"auto_retry": True, "max_attempts": 1, "retry_backoff_sec": 0},
            consult_overrides={
                "auto_on_attempt_failure": True,
                "first_consult_after_failed_attempts": 1,
                "failed_attempts_between_consults": 1,
                "max_consult_rounds": 2,
                "extra_attempts_per_consult": 1,
                "provider": "mock",
                "model": "strong-model",
                "executable": str(script),
            },
        )
        cid, cdir, _ = self.make_challenge(
            name="secretname", title="SecretTitle", interaction="static"
        )
        (cdir / "notes.md").write_text(
            "# notes\nflag{supersecretflag} 10.9.8.7 SecretTitle\n"
            "security vulnerability exploit attack\n",
            encoding="utf-8",
        )
        self.write_fake_control(
            cdir,
            final={"status": "stuck", "summary": "still stuck", "next_steps": "new direction"},
        )
        coord = Coordinator(load_config(self.config_path))
        coord.run_once()
        st = read_status_path(cdir / "status.json")
        assert st is not None
        hist = st.get("consult_history") or []
        self.assertGreaterEqual(len(hist), 1)
        outgoing = Path(hist[0]["request_file"]).with_suffix(".prompt.txt").read_text(
            encoding="utf-8"
        )
        self.assertIn("Technical consultation round 1/2", outgoing)
        self.assertNotIn("offline CTF challenge", outgoing)
        self._assert_neutral_outgoing(outgoing)


if __name__ == "__main__":
    unittest.main()
