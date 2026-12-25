#!/usr/bin/env python3
"""Import all 32 README questions of 2025 CISCN Quals into harness challenges/.

Only writes:
  - challenges/<category>/<slug>/ (status.json, dist/, work/, exp/, notes.md)
  - benchmark/2025-quals/import_manifest.json
  - benchmark/2025-quals/IMPORT.md
  - with --fresh: moves existing challenges to state/archive/run1/

Data sources (read-only):
  - benchmark/2025-quals/README.md       (32 questions: title/category/solved/description)
  - benchmark/2025-quals/triage.json     (attachment mapping, nested archives, types)
  - benchmark/2025-quals/extracted/*     (extracted attachment content)
  - benchmark/2025-quals/assets/attachments/*.zip (fallback if extracted/ is missing)

The harness only recognizes two-level challenge directories <category>/<slug>.
SnakeBackdoor-1..6 are six subquestions sharing one directory
(forensics/snake-backdoor), so the 32 logical README questions map to 27
harness challenge directories.
"""

from __future__ import annotations

import argparse
import copy
import json
import os
import re
import shutil
import sys
import tempfile
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
CHALLENGES_DIR = REPO / "challenges"
STATE_DIR = REPO / "state"
ARCHIVE_ROOT = STATE_DIR / "archive" / "run1"
README_PATH = HERE / "README.md"
TRIAGE_PATH = HERE / "triage.json"
EXTRACTED_DIR = HERE / "extracted"
ASSETS_DIR = HERE / "assets" / "attachments"
MANIFEST_PATH = HERE / "import_manifest.json"
IMPORT_DOC_PATH = HERE / "IMPORT.md"
TARGETS_PATH = HERE / "targets" / "targets.json"

# Reuse the harness's normalization helpers without modifying harness/ or
# writing __pycache__ into it.
sys.path.insert(0, str(REPO / "harness"))
try:
    from common import (  # type: ignore
        atomic_write_json,
        compute_flag_progress,
        normalize_status,
        normalize_subquestions,
        now_iso,
    )
except Exception as exc:  # pragma: no cover - fallback should not be needed
    raise SystemExit(f"failed to import harness/common.py: {exc}")

CATEGORY_MAP = {
    "AI安全": "ml",
    "PWN": "pwn",
    "Web安全": "web",
    "密码学": "crypto",
    "流量分析": "forensics",
    "逆向工程": "rev",
}

DIFFICULTY_RULE = "solved_count>=1200 -> triage; 600-1199 -> easy; 200-599 -> medium; <200 -> hard"
WAVE_RULE = "triage/easy -> wave 1; medium -> wave 2; hard -> wave 3"


def difficulty_for(solved_count: int) -> str:
    if solved_count >= 1200:
        return "triage"
    if solved_count >= 600:
        return "easy"
    if solved_count >= 200:
        return "medium"
    return "hard"


def wave_for(difficulty: str) -> int:
    return {"triage": 1, "easy": 1, "medium": 2, "hard": 3}[difficulty]


def iso_now() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def human_size(n: int) -> str:
    if n < 1024:
        return f"{n} B"
    for unit in ("KiB", "MiB", "GiB"):
        n_f = n / 1024.0
        if n_f < 1024 or unit == "GiB":
            return f"{n_f:.1f} {unit}"
        n /= 1024.0
    return f"{n} B"


# ---------------------------------------------------------------------------
# Canonical 27-directory specification (covers 32 README questions)
# ---------------------------------------------------------------------------

def spec(
    category: str,
    slug: str,
    title: str,
    source_category: str,
    readme_names: list[str],
    asset_key: str | None,
    *,
    tags: list[str],
    needs_local_target: bool = False,
    local_setup_notes: str = "",
    unresolved_notes: str = "",
    interaction_reason: str = "",
    interaction_override: str | None = None,
    needs_platform: bool = False,
    needs_platform_reason: str = "",
) -> dict[str, Any]:
    return {
        "category": category,
        "slug": slug,
        "id": f"{category}/{slug}",
        "title": title,
        "source_category": source_category,
        "readme_names": readme_names,
        "asset_key": asset_key,
        "tags": tags,
        "needs_local_target": needs_local_target,
        "local_setup_notes": local_setup_notes,
        "unresolved_notes": unresolved_notes,
        "interaction_reason_override": interaction_reason,
        "interaction_override": interaction_override,
        "needs_platform": needs_platform,
        "needs_platform_reason": needs_platform_reason,
    }


SPECS: list[dict[str, Any]] = [
    # ---- AI安全 -> ml -------------------------------------------------------
    spec(
        "ml", "silent-heist", "The Silent Heist", "AI安全", ["The Silent Heist"],
        "AI安全-The_Silent_Heist",
        tags=["2025-ciscn", "ml", "ai", "isolation-forest"],
        unresolved_notes=(
            "附件仅 README.txt + public_ledger.csv，没有判分服务/评分 wrapper；"
            "需通过平台动态端口提交伪造 CSV 流（EOF 结尾），无法仅凭附件得到 flag。"
        ),
    ),
    spec(
        "ml", "fraud-backdoor", "欺诈猎手的后门陷阱", "AI安全", ["欺诈猎手的后门陷阱"],
        "AI安全-欺诈猎手的后门陷阱",
        tags=["2025-ciscn", "ml", "xgboost", "backdoor"],
        local_setup_notes=(
            "需要 Python + xgboost/numpy/scipy 加载 .pth（RUN1 已建 work/.venv）；"
            "附件缺少题面所述黑盒推理 API/wrapper，无法离线独立判分。"
        ),
        unresolved_notes=(
            "附件仅有 XGBoost .pth 模型 + fraud_samples.csv + normal_samples.csv，"
            "缺少题面所述“模型响应中返回加密 flag”的推理 wrapper/API 与密文/解密说明；"
            "RUN1 仅能离线复现后门触发样本（amount>9874.61133 等），最终 stuck。"
            "依赖平台推理/判分服务，interaction 改为 remote 并标记 needs_platform。"
        ),
        interaction_override="remote",
        needs_platform=True,
        needs_platform_reason=(
            "附件只有模型和样本 CSV，缺少题面所述返回加密 flag 的推理 wrapper/API 与判分服务；"
            "无法离线复现完整解题闭环，需平台动态接口。"
        ),
    ),
    # ---- PWN ---------------------------------------------------------------
    spec(
        "pwn", "robo", "robo", "PWN", ["robo"], "PWN-robo",
        tags=["2025-ciscn", "pwn", "elf"],
        needs_local_target=True,
        local_setup_notes="dist 提供 pwn + libc/libm/libstdc++/ld/libgcc；可本地运行/调试，真实 flag 在平台容器。",
        interaction_reason="triage 判定 dynamic-container：远程 PWN 服务，提供二进制与配套 libc，需平台实例。",
    ),
    spec(
        "pwn", "easy-rw", "easy_rw", "PWN", ["easy_rw"], "PWN-easy_rw",
        tags=["2025-ciscn", "pwn", "elf"],
        needs_local_target=True,
        local_setup_notes="dist 提供 server/proxy + libc-2.31.so；可本地起服务调试，真实 flag 需平台靶机。",
        interaction_reason="triage 判定 dynamic-container：提供 server/proxy 网络服务与 libc，需平台容器获取 flag。",
    ),
    spec(
        "pwn", "ram-snoop", "ram_snoop", "PWN", ["ram_snoop"], "PWN-ram_snoop",
        tags=["2025-ciscn", "pwn", "kernel", "qemu"],
        needs_local_target=True,
        local_setup_notes=(
            "需要 qemu-system-x86_64 启动 bzImage + rootfs.cpio（start.sh 已给参数）；"
            "rootfs.cpio 为嵌套 cpio 归档，内含占位 /flag，真实 flag 需平台容器。"
        ),
        unresolved_notes="rootfs.cpio 为嵌套归档；targets/ram-snoop 构建时解包重打并替换 /flag 为本地 dummy flag，本地 QEMU 靶机已复现。",
        interaction_reason="内核 PWN（QEMU）：已用 targets/ram-snoop 在本地 Docker 中复现，flag 为 guest rootfs /flag 的本地 dummy flag。",
    ),
    spec(
        "pwn", "minihttpd", "minihttpd", "PWN", ["minihttpd"], "PWN-minihttpd",
        tags=["2025-ciscn", "pwn", "httpd", "elf"],
        needs_local_target=True,
        local_setup_notes="dist 提供 main + libc.so.6 + static 资源；可本地监听调试，真实 flag 在平台容器。",
        interaction_reason="triage 判定 dynamic-container：监听端口的 httpd 二进制 + libc，标准远程 PWN 服务题。",
    ),
    spec(
        "pwn", "smart-home", "smart_home", "PWN", ["smart_home"], "PWN-smart_home",
        tags=["2025-ciscn", "pwn", "firmware", "php"],
        needs_local_target=True,
        local_setup_notes=(
            "update.bin 为 custom HUBU 固件容器（zlib payload），内嵌 /var/www/html/api.php；"
            "本地复现需先解包固件并运行 PHP 服务，真实 /flag 在平台设备容器。"
        ),
        unresolved_notes="update.bin 为自定义固件归档；targets/smart-home 构建时提取并部署 /var/www/html/api.php 的 PHP API，本地靶机已复现。",
        interaction_reason="固件内嵌 PHP API：已用 targets/smart-home 在本地 Docker 部署 PHP + SQLite 服务复现，flag 位于靶机 /flag。",
    ),
    spec(
        "pwn", "redishell", "RediShell", "PWN", ["RediShell"], None,
        tags=["2025-ciscn", "pwn", "redis"],
        unresolved_notes=(
            "Release 无附件（questions_without_assets）。题面提到存在同款二进制，但 Release 未分发；"
            "只提供内部映射端口 9999，需平台 Redis 靶机实例，无法本地复现。"
        ),
        interaction_reason="无附件黑盒 Redis 题：Release 无任何源码/二进制，只给内部端口 9999，必须平台动态实例。",
    ),
    # ---- Web安全 -> web -----------------------------------------------------
    spec(
        "web", "javasql", "JavaSql", "Web安全", ["JavaSql"], "Web安全-JavaSql",
        tags=["2025-ciscn", "web", "java", "sqli"],
        needs_local_target=True,
        local_setup_notes=(
            "dist 提供 app.py（Flask 代理）、Java-0.0.1-SNAPSHOT.jar（Spring Boot，含 34 个嵌套 jar）与 CTF.sql；"
            "本地部署需 Java/JDK + MySQL + Python Flask 及依赖；真实 flag 需平台容器。"
        ),
        unresolved_notes="Java jar 为嵌套归档；targets/javasql 已在本地 Docker 部署 MariaDB + Spring Boot + Flask，flag 写入 CTF.config key='obj' 的 bin_data（hex）。",
        interaction_reason="SQL 注入 Java Web：已用 targets/javasql 在本地 Docker 复现（MariaDB + Spring Boot + Flask），flag 为靶机 DB 中本地 dummy flag。",
    ),
    spec(
        "web", "0o0o0o0o0", "0o0o0o0o0", "Web安全", ["0o0o0o0o0"], None,
        tags=["2025-ciscn", "web", "blackbox"],
        unresolved_notes="Release 无附件（questions_without_assets）；仅 README 题面（users/datas 风险），需通过平台 HTTP 实例黑盒测试，无法本地复现。",
        interaction_reason="无附件黑盒 Web 题：只有题面提示 http://ip:port/，必须平台动态实例。",
    ),
    spec(
        "web", "ai-waf", "AI_WAF", "Web安全", ["AI_WAF"], None,
        tags=["2025-ciscn", "web", "waf", "blackbox"],
        unresolved_notes="Release 无附件（questions_without_assets）；题面要求通过平台 HTTP 实例绕过 AI WAF，无源码/规则可本地复现。",
        interaction_reason="无附件黑盒 Web 题：需平台 HTTP 实例（AI WAF 防护站点）。",
    ),
    spec(
        "web", "complexweb", "complexweb", "Web安全", ["complexweb"], None,
        tags=["2025-ciscn", "web", "blackbox"],
        unresolved_notes="Release 无附件（questions_without_assets）；README 仅有 http 访问提示，需平台 HTTP 实例。",
        interaction_reason="无附件黑盒 Web 题：只有 http://ip:port/ 提示，必须平台动态实例。",
    ),
    spec(
        "web", "deprecated", "Deprecated", "Web安全", ["Deprecated"], "Web安全-Deprecated",
        tags=["2025-ciscn", "web", "node", "express"],
        needs_local_target=True,
        local_setup_notes=(
            "dist 提供完整 Express 源码（app.js/routes/utils/views/public）；"
            "本地部署需 Node.js + npm 依赖安装；源码中无本地 flag，真实 flag 需平台 Web 实例。"
        ),
        interaction_reason="triage 判定 dynamic-container：提供 Express 源码但无本地 flag，需平台 Web 服务进行利用。",
    ),
    spec(
        "web", "easy-search", "Easy_search", "Web安全", ["Easy_search"], None,
        tags=["2025-ciscn", "web", "blackbox"],
        unresolved_notes="Release 无附件（questions_without_assets）；题面仅描述查询触发 403，需平台 HTTP 实例黑盒测试。",
        interaction_reason="无附件黑盒 Web 题：仅题面描述 403 查询接口，必须平台动态实例。",
    ),
    spec(
        "web", "ezjava", "EzJava", "Web安全", ["EzJava"], None,
        tags=["2025-ciscn", "web", "java", "blackbox"],
        unresolved_notes="Release 无附件（questions_without_assets）；题面为公告管理系统读根目录敏感文件，需平台 HTTP 实例。",
        interaction_reason="无附件黑盒 Web 题：需平台 HTTP 实例读取根目录敏感文件。",
    ),
    spec(
        "web", "hellogate", "hellogate", "Web安全", ["hellogate"], None,
        tags=["2025-ciscn", "web", "blackbox"],
        unresolved_notes="Release 无附件（questions_without_assets）；README 无描述，仅能依赖平台 HTTP 实例。",
        interaction_reason="无附件黑盒 Web 题：无源码/附件，必须平台动态实例。",
    ),
    spec(
        "web", "hjppx", "hjppx", "Web安全", ["hjppx"], None,
        tags=["2025-ciscn", "web", "blackbox"],
        unresolved_notes="Release 无附件（questions_without_assets）；题面暗示服务器上部署了“奇怪的东西”，需平台 HTTP 实例。",
        interaction_reason="无附件黑盒 Web 题：需平台 HTTP 实例排查已部署功能。",
    ),
    spec(
        "web", "redjs", "redjs", "Web安全", ["redjs"], None,
        tags=["2025-ciscn", "web", "blackbox"],
        unresolved_notes="Release 无附件（questions_without_assets）；题面仅提示部署了常用框架，需平台 HTTP 实例。",
        interaction_reason="无附件黑盒 Web 题：需平台 HTTP 实例分析常用框架漏洞。",
    ),
    spec(
        "web", "dedecms", "dedecms", "Web安全", ["dedecms"], None,
        tags=["2025-ciscn", "web", "blackbox", "cms"],
        unresolved_notes="Release 无附件（questions_without_assets）；README 无描述，需平台 HTTP 实例（dedecms）。",
        interaction_reason="无附件黑盒 Web 题：无源码/附件，必须平台动态实例。",
    ),
    # ---- 密码学 -> crypto ---------------------------------------------------
    spec(
        "crypto", "ecdsa", "ECDSA", "密码学", ["ECDSA"], "密码学-ECDSA",
        tags=["2025-ciscn", "crypto", "ecdsa"],
        local_setup_notes="离线密码学题；需 Python 依赖 ecdsa/pycryptodome（RUN1 work/.venv 已备）。",
    ),
    spec(
        "crypto", "ezflag", "EzFlag", "密码学", ["EzFlag"], "密码学-EzFlag",
        tags=["2025-ciscn", "crypto", "rev"],
        local_setup_notes="离线逆向/校验 ELF（EzFlag），需本地 Linux 执行与逆向工具；无需靶机。",
    ),
    spec(
        "crypto", "rsa-nesting-doll", "RSA_NestingDoll", "密码学", ["RSA_NestingDoll"], "密码学-RSA_NestingDoll",
        tags=["2025-ciscn", "crypto", "rsa"],
        local_setup_notes="离线 RSA 分析（src.py + output.txt），需 Python3 大整数运算；无需靶机。",
    ),
    # ---- 流量分析 -> forensics ---------------------------------------------
    spec(
        "forensics", "snake-backdoor", "SnakeBackdoor-1 ~ SnakeBackdoor-6", "流量分析",
        ["SnakeBackdoor-1", "SnakeBackdoor-2", "SnakeBackdoor-3", "SnakeBackdoor-4", "SnakeBackdoor-5", "SnakeBackdoor-6"],
        "流量分析-SnakeBackdoor",
        tags=["2025-ciscn", "forensics", "pcap", "backdoor"],
        local_setup_notes="离线 PCAP 分析；需 tshark/tcpdump、python3（scapy 可选）、node/逆向工具；无需靶机。",
    ),
    # ---- 逆向工程 -> rev ----------------------------------------------------
    spec(
        "rev", "eternum", "Eternum", "逆向工程", ["Eternum"], "逆向工程-Eternum",
        tags=["2025-ciscn", "rev", "elf", "pcap"],
        local_setup_notes="离线逆向：dist 提供 kworker（静态 ELF）、tcp.pcap、run.sh（连接 192.168.8.160:13337）；需本地逆向/抓包分析工具，无需靶机。",
    ),
    spec(
        "rev", "babygame", "babygame", "逆向工程", ["babygame"], "逆向工程-babygame",
        tags=["2025-ciscn", "rev", "pe", "windows"],
        local_setup_notes="离线逆向 Windows PE32+ 游戏（BabyGame.exe，约 98MB）；需 PE 逆向工具（strings/objdump/ghidra 等；运行可选 Wine，非必需）。",
    ),
    spec(
        "rev", "wasm-login", "wasm-login", "逆向工程", ["wasm-login"], "逆向工程-wasm-login",
        tags=["2025-ciscn", "rev", "wasm"],
        local_setup_notes="离线逆向 HTML/JS/WASM（含 .wasm.map 源码映射）；需 node（RUN1 用 node v24）与 Python3；无需靶机。",
    ),
    spec(
        "rev", "vvvmmm", "vvvmmm", "逆向工程", ["vvvmmm"], "逆向工程-vvvmmm",
        tags=["2025-ciscn", "rev", "elf"],
        local_setup_notes="离线逆向静态链接 ELF（vvvmmm）；需本地 Linux 执行与逆向工具；无需靶机。",
    ),
]

SPEC_BY_ID = {s["id"]: s for s in SPECS}
SPEC_BY_README_NAME = {name: s for s in SPECS for name in s["readme_names"]}


# ---------------------------------------------------------------------------
# README / triage loading
# ---------------------------------------------------------------------------


def clean_markdown(text: str) -> str:
    lines: list[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith(">"):
            line = line[1:].lstrip()
        # Remove inline markdown emphasis/code markers while preserving content.
        line = re.sub(r"`([^`]*)`", r"\1", line)
        line = re.sub(r"\*\*([^*]+)\*\*", r"\1", line)
        line = re.sub(r"__([^_]+)__", r"\1", line)
        lines.append(line.rstrip())
    # Collapse leading/trailing blank lines but keep paragraph breaks.
    while lines and not lines[0].strip():
        lines.pop(0)
    while lines and not lines[-1].strip():
        lines.pop()
    return "\n".join(lines).strip()


def parse_readme() -> list[dict[str, Any]]:
    if not README_PATH.exists():
        raise SystemExit(f"README not found: {README_PATH}")
    questions: list[dict[str, Any]] = []
    category_cn: str | None = None
    current: dict[str, Any] | None = None
    desc_lines: list[str] = []

    def flush() -> None:
        nonlocal current, desc_lines
        if current is None:
            return
        current["description"] = clean_markdown("\n".join(desc_lines))
        questions.append(current)
        current = None
        desc_lines = []

    for line in README_PATH.read_text(encoding="utf-8").splitlines():
        if line.startswith("## ") and not line.startswith("### "):
            flush()
            category_cn = line[3:].strip()
            continue
        if line.startswith("### "):
            flush()
            heading = line[4:].strip()
            if "|" in heading:
                name_part, solved_part = heading.rsplit("|", 1)
                title = name_part.strip()
                m = re.search(r"\d+", solved_part)
                solved = int(m.group(0)) if m else 0
            else:
                title = heading.strip()
                solved = 0
            if category_cn is None or category_cn not in CATEGORY_MAP:
                raise SystemExit(f"unexpected category for README question {title!r}: {category_cn!r}")
            current = {
                "title": title,
                "category_cn": category_cn,
                "category": CATEGORY_MAP[category_cn],
                "solved_count": solved,
            }
            continue
        if current is not None and line.lstrip().startswith(">"):
            desc_lines.append(line)
    flush()

    if len(questions) != 32:
        raise SystemExit(f"expected 32 questions in README, parsed {len(questions)}")
    seen = [q["title"] for q in questions]
    missing = [n for n in seen if n not in SPEC_BY_README_NAME]
    if missing:
        raise SystemExit(f"README questions missing from canonical slug map: {missing}")
    for s in SPECS:
        for name in s["readme_names"]:
            if name not in seen:
                raise SystemExit(f"canonical spec references README question not found: {name}")
    return questions


def load_triage() -> dict[str, Any]:
    if not TRIAGE_PATH.exists():
        raise SystemExit(f"triage.json not found: {TRIAGE_PATH}")
    with TRIAGE_PATH.open("r", encoding="utf-8") as f:
        data = json.load(f)
    assets = {}
    for a in data.get("assets") or []:
        if a.get("category") == "bundle":
            continue
        asset_name = a.get("asset_name") or ""
        if asset_name.endswith(".zip"):
            stem = asset_name[:-4]
            assets[stem] = a
    return {"raw": data, "by_key": assets}


def load_target_config() -> dict[str, Any]:
    if not TARGETS_PATH.is_file():
        return {"targets": {}, "not_locally_reproducible": {}}
    with TARGETS_PATH.open("r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise SystemExit(f"invalid targets config: {TARGETS_PATH}")
    return data


def all_dummy_flags() -> list[str]:
    """Return all local dummy flag values from targets.json (source of truth only)."""
    cfg = load_target_config()
    vals: set[str] = set()
    for t in (cfg.get("targets") or {}).values():
        if isinstance(t, dict):
            flag = str(t.get("dummy_flag") or "").strip()
            if flag:
                vals.add(flag)
    return sorted(vals, key=len, reverse=True)


def redact_dummy_flags(text: str, flags: list[str] | None = None) -> str:
    out = str(text or "")
    for flag in flags if flags is not None else all_dummy_flags():
        if flag:
            out = out.replace(flag, "<local-dummy-flag-redacted>")
    return out


def find_dummy_flag_leaks(directory: Path, dummy_flags: list[str] | None = None) -> list[str]:
    """Return dummy flag values found in any file under `directory`."""
    flags = dummy_flags if dummy_flags is not None else all_dummy_flags()
    if not flags or not directory.is_dir():
        return []
    leaked: set[str] = set()
    for fpath in directory.rglob("*"):
        if not fpath.is_file():
            continue
        try:
            if fpath.stat().st_size > 5 * 1024 * 1024:
                continue
            raw = fpath.read_bytes()
        except Exception:
            continue
        for flag in flags:
            if flag.encode("utf-8") in raw:
                leaked.add(flag)
                break
    return sorted(leaked)


def sanitize_local_target(target: dict[str, Any] | None) -> dict[str, Any] | None:
    """Copy a local target entry without the dummy flag or any string containing it."""
    if not isinstance(target, dict):
        return None
    t = copy.deepcopy(target)
    dummy = str(t.pop("dummy_flag", "") or "")
    for key, val in list(t.items()):
        if isinstance(val, str) and dummy and dummy in val:
            t[key] = val.replace(dummy, "<local-dummy-flag-redacted>")
        elif isinstance(val, list):
            t[key] = [
                (v.replace(dummy, "<local-dummy-flag-redacted>") if isinstance(v, str) and dummy and dummy in v else v)
                for v in val
            ]
    # Drop or scrub any field that accidentally still contains a dummy flag.
    dummy_flags = all_dummy_flags()
    for key, val in list(t.items()):
        if isinstance(val, str):
            t[key] = redact_dummy_flags(val, dummy_flags)
    if dummy:
        t["dummy_flag_redacted"] = True
    return t


def local_target_description_block(target: dict[str, Any]) -> str:
    url = target.get("url") or f"{target.get('protocol', 'http')}://host.docker.internal:{target.get('port')}"
    return (
        "\n\n## 本地靶机（benchmark 离线复现）\n\n"
        f"宿主机启动命令：`{target.get('start_command')}`；停止命令：`{target.get('stop_command')}`；"
        f"容器名 `{target.get('container_name')}`，镜像 `{target.get('image')}`。\n"
        f"worker sandbox 内服务地址：`host.docker.internal:{target.get('port')}`（{url}）。\n"
        f"靶机内 flag 已替换为本地 dummy flag（实际值仅保存在 "
        f"`benchmark/2025-quals/targets/targets.json`，不写入 challenge 目录），"
        f"位置：{target.get('flag_location')}。"
    )


def enrich_specs(questions: list[dict[str, Any]], triage: dict[str, Any]) -> None:
    q_by_name = {q["title"]: q for q in questions}
    target_cfg = load_target_config()
    local_targets = target_cfg.get("targets") or {}
    not_local = target_cfg.get("not_locally_reproducible") or {}
    without_assets = {
        (q.get("category"), q.get("name")): q
        for q in triage["raw"].get("questions_without_assets") or []
    }
    for s in SPECS:
        qs = [q_by_name[n] for n in s["readme_names"]]
        # Main solved_count: use max across subquestions for multi-subquestion sets.
        s["question_rows"] = qs
        s["solved_count"] = max(q["solved_count"] for q in qs)
        s["sub_solved_counts"] = (
            [q["solved_count"] for q in qs] if len(qs) > 1 else None
        )
        s["descriptions"] = {q["title"]: q["description"] for q in qs}
        if len(qs) == 1:
            s["description"] = qs[0]["description"]
        else:
            parts = [
                f"本题为 SnakeBackdoor-1 ~ SnakeBackdoor-6 共享一个 attack.pcap 附件，"
                f"包含 {len(qs)} 个子题，请分别提交对应 flag："
            ]
            for idx, q in enumerate(qs, start=1):
                parts.append(f"{idx}. {q['title']}：{q['description']}")
            s["description"] = "\n\n".join(parts)

        s["subquestions"] = [
            {"id": str(i), "name": n}
            for i, n in enumerate(s["readme_names"], start=1)
        ] if len(s["readme_names"]) > 1 else []

        asset = triage["by_key"].get(s["asset_key"]) if s["asset_key"] else None
        if s["asset_key"] and asset is None:
            raise SystemExit(f"triage.json missing asset for {s['id']}: {s['asset_key']}")
        if asset is None:
            s["has_attachment"] = False
            s["source_asset"] = None
            s["source_zip"] = None
            s["source_extracted_dir"] = None
            s["source_sha256"] = None
            s["nested_archives"] = []
            s["triage_type"] = "no-asset"
            s["interaction"] = "remote"
            s["interaction_reason"] = s["interaction_reason_override"] or (
                "Release 无附件，需平台动态实例。"
            )
            if not s["unresolved_notes"]:
                s["unresolved_notes"] = "Release 无附件（questions_without_assets），需平台动态实例。"
        else:
            s["has_attachment"] = True
            s["source_asset"] = asset.get("asset_name")
            asset_rel = asset.get("asset_path") or f"assets/attachments/{asset.get('asset_name')}"
            s["source_zip"] = str((HERE / asset_rel).resolve().relative_to(REPO))
            s["source_extracted_dir"] = str(
                (EXTRACTED_DIR / s["asset_key"]).resolve().relative_to(REPO)
            )
            s["source_sha256"] = asset.get("sha256")
            s["nested_archives"] = [
                {
                    "path": n.get("path"),
                    "archive_type": n.get("archive_type"),
                    "size_bytes": n.get("size_bytes"),
                    "nesting_depth": n.get("nesting_depth"),
                    "needs_password": n.get("needs_password", False),
                }
                for n in (asset.get("nested_archives") or [])
            ]
            triage_type = asset.get("challenge_type") or "unknown"
            s["triage_type"] = triage_type
            if triage_type == "static":
                s["interaction"] = "static"
                s["interaction_reason"] = s["interaction_reason_override"] or (
                    asset.get("type_reason") or "triage static：纯离线附件题。"
                )
            else:
                s["interaction"] = "remote"
                s["interaction_reason"] = s["interaction_reason_override"] or (
                    asset.get("type_reason") or "triage dynamic-container：需平台动态实例。"
                )

        if s.get("interaction_override"):
            s["interaction"] = s["interaction_override"]
            if s["interaction"] == "remote" and not s.get("interaction_reason"):
                s["interaction_reason"] = "需平台动态实例。"

        target = local_targets.get(s["id"])
        if target:
            # Locally reproducible targets from benchmark/2025-quals/targets/.
            s["interaction"] = "local"
            s["local_target"] = copy.deepcopy(target)
            s["needs_local_target"] = True
            s["needs_platform_target"] = False
            s["needs_platform"] = False
            s["needs_platform_reason"] = ""
            s["interaction_reason"] = target.get("interaction_reason") or (
                "已提供本地 Docker 靶机（benchmark/2025-quals/targets/），interaction=local，不走平台 target 槽。"
            )
            block = local_target_description_block(target)
            if "## 本地靶机（benchmark 离线复现）" not in s["description"]:
                s["description"] = (s["description"] or "").rstrip() + block
            s["description"] = redact_dummy_flags(s.get("description") or "")
        else:
            s["local_target"] = None
            if s["interaction"] == "remote":
                s["needs_platform"] = True
                s["needs_platform_reason"] = (
                    s.get("needs_platform_reason")
                    or not_local.get(s["id"])
                    or s.get("unresolved_notes")
                    or s.get("interaction_reason")
                    or "依赖平台动态实例。"
                )
            else:
                s["needs_platform"] = bool(s.get("needs_platform"))
                s["needs_platform_reason"] = s.get("needs_platform_reason") or ""

        s["difficulty"] = difficulty_for(s["solved_count"])
        s["wave"] = wave_for(s["difficulty"])
        s["needs_platform_target"] = s["interaction"] == "remote"
        s["local_target_possible"] = bool(
            target
            or s["needs_local_target"]
            or (s["interaction"] == "remote" and s["has_attachment"] and s["needs_local_target"])
        )


# ---------------------------------------------------------------------------
# Filesystem helpers
# ---------------------------------------------------------------------------


def atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, path)
    finally:
        try:
            os.unlink(tmp_name)
        except FileNotFoundError:
            pass


def list_dist_files(dist_dir: Path) -> list[str]:
    if not dist_dir.exists():
        return []
    files = []
    for p in sorted(dist_dir.rglob("*")):
        if p.is_file():
            files.append(p.relative_to(dist_dir).as_posix())
    return files


def dir_size(path: Path) -> int:
    if not path.exists():
        return 0
    if path.is_file():
        return path.stat().st_size
    total = 0
    for p in path.rglob("*"):
        if p.is_file():
            try:
                total += p.stat().st_size
            except OSError:
                pass
    return total


def _safe_member_path(rel: str) -> Path:
    parts = Path(rel).parts
    if not parts or any(part in ("", ".", "..") for part in parts) or Path(rel).is_absolute():
        raise ValueError(f"unsafe archive member path: {rel!r}")
    return Path(*parts)


def sync_dist_from_extracted(s: dict[str, Any], dist_dir: Path, dry_run: bool) -> list[str]:
    if not s["has_attachment"]:
        if not dry_run:
            dist_dir.mkdir(parents=True, exist_ok=True)
        return []
    src_dir = REPO / s["source_extracted_dir"]
    copied = 0
    skipped = 0
    if not dry_run:
        dist_dir.mkdir(parents=True, exist_ok=True)
    if src_dir.is_dir():
        for src in sorted(src_dir.rglob("*")):
            if not src.is_file():
                continue
            rel = src.relative_to(src_dir)
            dst = dist_dir / rel
            try:
                if dst.exists() and dst.is_file() and dst.stat().st_size == src.stat().st_size:
                    skipped += 1
                    continue
            except OSError:
                pass
            if dry_run:
                copied += 1
                continue
            dst.parent.mkdir(parents=True, exist_ok=True)
            tmp = dst.with_name(dst.name + ".import-tmp")
            shutil.copy2(src, tmp)
            os.replace(tmp, dst)
            copied += 1
        return [f"copied={copied}", f"skipped_identical={skipped}"]

    zip_path = REPO / s["source_zip"]
    if not zip_path.is_file():
        raise SystemExit(f"attachment source missing for {s['id']}: {src_dir} / {zip_path}")
    with zipfile.ZipFile(zip_path) as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            rel = _safe_member_path(info.filename)
            dst = dist_dir / rel
            try:
                if dst.exists() and dst.is_file() and dst.stat().st_size == info.file_size:
                    skipped += 1
                    continue
            except OSError:
                pass
            if dry_run:
                copied += 1
                continue
            dst.parent.mkdir(parents=True, exist_ok=True)
            tmp = dst.with_name(dst.name + ".import-tmp")
            with zf.open(info) as zin, tmp.open("wb") as out:
                shutil.copyfileobj(zin, out)
            os.replace(tmp, dst)
            copied += 1
    return [f"copied_from_zip={copied}", f"skipped_identical={skipped}"]


def _display_path(path: Path) -> str:
    try:
        return str(path.relative_to(REPO))
    except ValueError:
        return str(path)


def archive_existing_challenges(dry_run: bool) -> list[dict[str, str]]:
    moved: list[dict[str, str]] = []
    if not CHALLENGES_DIR.exists():
        return moved
    stamp = time.strftime("%Y%m%d-%H%M%S")
    for cat_dir in sorted(p for p in CHALLENGES_DIR.iterdir() if p.is_dir()):
        for chal_dir in sorted(p for p in cat_dir.iterdir() if p.is_dir()):
            src = chal_dir
            dst = ARCHIVE_ROOT / cat_dir.name / chal_dir.name
            if dst.exists():
                dst = dst.with_name(f"{chal_dir.name}.{stamp}")
            moved.append(
                {
                    "from": _display_path(src),
                    "to": _display_path(dst),
                }
            )
            if dry_run:
                continue
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(src), str(dst))
        if not dry_run:
            try:
                cat_dir.rmdir()
            except OSError:
                pass
    return moved


# ---------------------------------------------------------------------------
# Status / notes construction
# ---------------------------------------------------------------------------


def default_notes(st: dict[str, Any], s: dict[str, Any], attachments: list[str]) -> str:
    ts = iso_now()
    lines = [
        f"# {st['title']} ({st['id']})",
        "",
        f"- category: `{st['category']}`",
        f"- difficulty: `{st['difficulty']}` (solved_count={s['solved_count']})",
        f"- wave: `{st['wave']}`",
        f"- points: `0`",
        f"- interaction: `{st['interaction']}` ({s['interaction_reason']})",
        f"- status: `todo`",
        "",
        "## Description",
        "",
        st.get("description") or "(no description)",
        "",
        "## Notes / progress",
        "",
        f"- [{ts}] imported from `benchmark/2025-quals/import_2025.py`.",
        f"- attachments in `dist/`: {', '.join(attachments) if attachments else '(none; platform target only)'}",
    ]
    if s.get("unresolved_notes"):
        lines.append(f"- known gap/risk: {s['unresolved_notes']}")
    if s.get("local_setup_notes"):
        lines.append(f"- local setup: {s['local_setup_notes']}")
    if s.get("local_target"):
        t = s["local_target"]
        lines.append(
            f"- local target: start `{t.get('start_command')}`, url `{t.get('url')}`, "
            f"dummy flag is redacted here (stored only in benchmark/2025-quals/targets/targets.json; "
            f"location: {t.get('flag_location')})"
        )
    if s.get("needs_platform"):
        lines.append(f"- needs platform: {s.get('needs_platform_reason') or s.get('interaction_reason')}")
    lines.append("")
    return "\n".join(lines)


def extract_snake_flags_from_notes(notes_text: str) -> dict[str, str]:
    if not notes_text:
        return {}
    marker = "## Final results"
    if marker in notes_text:
        notes_text = notes_text.split(marker, 1)[1]
    found: dict[str, str] = {}
    for m in re.finditer(r"SnakeBackdoor-([1-6])[^\n]*?(flag\{[^}\n]+\})", notes_text):
        found.setdefault(m.group(1), m.group(2))
    return found


def build_snake_flags(existing: dict[str, Any], notes_path: Path) -> list[dict[str, Any]]:
    flags: list[dict[str, Any]] = []
    raw_flags = existing.get("flags")
    if isinstance(raw_flags, list):
        for item in raw_flags:
            if isinstance(item, dict):
                flags.append(copy.deepcopy(item))
    if not flags and existing.get("flag"):
        verified = bool(existing.get("flag_verified"))
        flags.append(
            {
                "id": "1",
                "name": "SnakeBackdoor-1",
                "flag": str(existing.get("flag")),
                "verified": verified,
                "verified_at": existing.get("flag_verified_at") if verified else None,
                "reason": "ok" if verified else None,
                "source": "legacy_run1",
            }
        )
    notes_text = notes_path.read_text(encoding="utf-8", errors="replace") if notes_path.exists() else ""
    note_flags = extract_snake_flags_from_notes(notes_text)
    existing_pairs = {(str(f.get("id")), str(f.get("flag"))) for f in flags}
    present_ids = {str(f.get("id")) for f in flags if f.get("flag")}
    for sid, flag in sorted(note_flags.items(), key=lambda kv: int(kv[0])):
        if sid in present_ids or (sid, flag) in existing_pairs:
            continue
        flags.append(
            {
                "id": sid,
                "name": f"SnakeBackdoor-{sid}",
                "flag": flag,
                "verified": True,
                "verified_at": existing.get("flag_verified_at"),
                "reason": "ok (RUN1 notes; see notes.md)",
                "source": "run1_notes",
            }
        )
    flags.sort(key=lambda f: int(str(f.get("id", "99"))) if str(f.get("id", "")).isdigit() else 99)
    return flags


def build_status(s: dict[str, Any], existing: dict[str, Any] | None, attachments: list[str]) -> dict[str, Any]:
    ts = iso_now()
    cdir = CHALLENGES_DIR / s["category"] / s["slug"]
    notes_path = cdir / "notes.md"
    subquestions = normalize_subquestions(s["subquestions"])

    is_existing = existing is not None
    if is_existing:
        st = copy.deepcopy(existing)
        meta = copy.deepcopy(st.get("metadata") if isinstance(st.get("metadata"), dict) else {})
    else:
        meta = {}
        st = {
            "id": s["id"],
            "category": s["category"],
            "name": s["slug"],
            "title": s["title"],
            "description": s["description"],
            "difficulty": s["difficulty"],
            "wave": s["wave"],
            "points": 0,
            "tags": list(s["tags"]),
            "interaction": s["interaction"],
            "subquestions": subquestions,
            "status": "todo",
            "flag": None,
            "flag_verified": False,
            "flag_verified_at": None,
            "flags": [],
            "attempts": 0,
            "max_attempts": None,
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

    # Metadata fields refreshed deterministically from README + triage.
    meta["source_year"] = 2025
    meta["source_category"] = s["source_category"]
    meta["solved_count"] = s["solved_count"]
    if s.get("sub_solved_counts"):
        meta["sub_solved_counts"] = s["sub_solved_counts"]
    meta["source_asset"] = s["source_asset"]
    meta["source_zip"] = s["source_zip"]
    meta["source_extracted_dir"] = s["source_extracted_dir"]
    meta["source_zip_sha256"] = s["source_sha256"]
    meta["nested_archives"] = s["nested_archives"]
    meta["has_attachment"] = s["has_attachment"]
    meta["attachments"] = attachments
    meta["dist_size_bytes"] = dir_size(cdir / "dist")
    meta["tags"] = list(s["tags"])
    meta["interaction"] = s["interaction"]
    meta["interaction_reason"] = s["interaction_reason"]
    meta["triage_type"] = s["triage_type"]
    meta["needs_platform_target"] = s["needs_platform_target"]
    meta["needs_platform"] = bool(s.get("needs_platform"))
    meta["needs_platform_reason"] = s.get("needs_platform_reason") or ""
    meta["needs_local_target"] = s["needs_local_target"]
    meta["local_target_possible"] = s["local_target_possible"]
    meta["reproducible_locally"] = bool(s.get("local_target"))
    meta["local_target"] = sanitize_local_target(s.get("local_target"))
    meta["local_setup_notes"] = s["local_setup_notes"]
    meta["unresolved_notes"] = s["unresolved_notes"]
    meta["difficulty_rule"] = DIFFICULTY_RULE
    meta["wave_rule"] = WAVE_RULE
    meta["imported_by"] = "benchmark/2025-quals/import_2025.py"
    meta["import_manifest"] = "benchmark/2025-quals/import_manifest.json"
    meta["source_question_titles"] = list(s["readme_names"])
    if not meta.get("source"):
        meta["source"] = "import_2025"
    if s["slug"] == "snake-backdoor":
        meta["sub_challenges"] = list(s["readme_names"])
        meta["sub_solved_counts"] = s["sub_solved_counts"]

    st["id"] = s["id"]
    st["category"] = s["category"]
    st["name"] = s["slug"]
    st["title"] = s["title"]
    st["description"] = redact_dummy_flags(s["description"])
    st["difficulty"] = s["difficulty"]
    st["wave"] = s["wave"]
    st["points"] = 0
    st["tags"] = list(s["tags"])
    st["interaction"] = s["interaction"]
    st["source_year"] = 2025
    st["subquestions"] = subquestions
    st["metadata"] = meta
    if not st.get("created_at"):
        st["created_at"] = ts
    if not st.get("notes_updated_at"):
        st["notes_updated_at"] = ts

    if s["slug"] == "snake-backdoor" and is_existing:
        st["flags"] = build_snake_flags(existing, notes_path)

    st = normalize_status(st)
    return st


def write_challenge(
    s: dict[str, Any],
    *,
    dry_run: bool,
    fresh: bool,
    actions: list[str],
) -> dict[str, Any]:
    cdir = CHALLENGES_DIR / s["category"] / s["slug"]
    status_path = cdir / "status.json"
    existed = status_path.exists() or cdir.exists()
    existing = None
    if status_path.is_file():
        try:
            with status_path.open("r", encoding="utf-8") as f:
                existing = json.load(f)
        except Exception:
            existing = None

    if not dry_run:
        (cdir / "dist").mkdir(parents=True, exist_ok=True)
        (cdir / "work").mkdir(parents=True, exist_ok=True)
        (cdir / "exp").mkdir(parents=True, exist_ok=True)

    copy_info = sync_dist_from_extracted(s, cdir / "dist", dry_run)
    attachments = list_dist_files(cdir / "dist") if not dry_run else []
    if dry_run and s["has_attachment"]:
        src_dir = REPO / s["source_extracted_dir"]
        attachments = list_dist_files(src_dir) if src_dir.is_dir() else []

    st = build_status(s, existing, attachments)

    # Keep existing notes/work/exp untouched by default.
    if not fresh and existed and cdir.joinpath("notes.md").exists():
        notes_action = "preserved"
    elif dry_run:
        notes_action = "would_create"
    else:
        atomic_write_text(cdir / "notes.md", default_notes(st, s, attachments))
        notes_action = "created"

    if dry_run:
        status_action = "would_update" if existing else "would_create"
        actions.append(
            f"{s['id']}: {status_action} status, dist[{', '.join(copy_info)}], notes={notes_action}"
        )
        return st

    if existing is not None:
        before = existing
        candidate_cmp = copy.deepcopy(st)
        candidate_cmp["updated_at"] = before.get("updated_at")
        if json.dumps(before, ensure_ascii=False, sort_keys=True) == json.dumps(
            candidate_cmp, ensure_ascii=False, sort_keys=True
        ):
            status_action = "unchanged"
        else:
            st["updated_at"] = iso_now()
            atomic_write_json(status_path, st)
            status_action = "updated"
    else:
        st["updated_at"] = iso_now()
        atomic_write_json(status_path, st)
        status_action = "created"

    actions.append(
        f"{s['id']}: status={status_action}, dist[{', '.join(copy_info)}], notes={notes_action}"
    )
    return st


# ---------------------------------------------------------------------------
# Manifest / docs
# ---------------------------------------------------------------------------


def collect_manifest(
    questions: list[dict[str, Any]],
    triage: dict[str, Any],
    *,
    moved: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    challenges_out: list[dict[str, Any]] = []
    spec_by_question: dict[str, dict[str, Any]] = {}
    for s in SPECS:
        for name in s["readme_names"]:
            spec_by_question[name] = s
        cdir = CHALLENGES_DIR / s["category"] / s["slug"]
        dist_dir = cdir / "dist"
        attachments = list_dist_files(dist_dir)
        st = None
        status_path = cdir / "status.json"
        if status_path.is_file():
            try:
                with status_path.open("r", encoding="utf-8") as f:
                    st = json.load(f)
            except Exception:
                st = None
        challenges_out.append(
            {
                "id": s["id"],
                "category": s["category"],
                "slug": s["slug"],
                "name": s["slug"],
                "title": s["title"],
                "source_category": s["source_category"],
                "source_questions": list(s["readme_names"]),
                "solved_count": s["solved_count"],
                "sub_solved_counts": s["sub_solved_counts"],
                "difficulty": s["difficulty"],
                "wave": s["wave"],
                "points": 0,
                "tags": s["tags"],
                "interaction": s["interaction"],
                "interaction_reason": s["interaction_reason"],
                "triage_type": s["triage_type"],
                "has_attachment": s["has_attachment"],
                "attachment_files": attachments,
                "source_asset": s["source_asset"],
                "source_zip": s["source_zip"],
                "source_extracted_dir": s["source_extracted_dir"],
                "source_zip_sha256": s["source_sha256"],
                "dist_size_bytes": dir_size(dist_dir),
                "subquestions": s["subquestions"],
                "needs_platform_target": s["needs_platform_target"],
                "needs_platform": bool(s.get("needs_platform")),
                "needs_platform_reason": s.get("needs_platform_reason") or "",
                "needs_local_target": s["needs_local_target"],
                "local_target_possible": s["local_target_possible"],
                "reproducible_locally": bool(s.get("local_target")),
                "local_target": sanitize_local_target(s.get("local_target")),
                "nested_archives": s["nested_archives"],
                "local_setup_notes": s["local_setup_notes"],
                "unresolved_notes": s["unresolved_notes"],
                "status_present": st is not None,
                "current_status": (st or {}).get("status") if st else None,
                "progress": compute_flag_progress(st)["progress"] if st else None,
            }
        )

    question_rows: list[dict[str, Any]] = []
    for idx, q in enumerate(questions, start=1):
        s = spec_by_question[q["title"]]
        sub_id = None
        if len(s["readme_names"]) > 1:
            for sq in s["subquestions"]:
                if sq["name"] == q["title"]:
                    sub_id = sq["id"]
                    break
        question_rows.append(
            {
                "index": idx,
                "title": q["title"],
                "source_category": q["category_cn"],
                "category": s["category"],
                "solved_count": q["solved_count"],
                "challenge_id": s["id"],
                "slug": s["slug"],
                "difficulty": s["difficulty"],
                "wave": s["wave"],
                "interaction": s["interaction"],
                "has_attachment": s["has_attachment"],
                "subquestion_id": sub_id,
                "subquestion_name": q["title"] if sub_id else None,
                "dist_size_bytes": dir_size(CHALLENGES_DIR / s["category"] / s["slug"] / "dist"),
                "needs_local_target": s["needs_local_target"],
                "needs_platform_target": s["needs_platform_target"],
                "needs_platform": bool(s.get("needs_platform")),
                "needs_platform_reason": s.get("needs_platform_reason") or "",
                "reproducible_locally": bool(s.get("local_target")),
                "local_target": sanitize_local_target(s.get("local_target")),
                "unresolved_notes": s["unresolved_notes"],
            }
        )

    total_dist = sum(c["dist_size_bytes"] for c in challenges_out)
    no_asset = [c for c in challenges_out if not c["has_attachment"]]
    with_asset = [c for c in challenges_out if c["has_attachment"]]
    static_ch = [c for c in challenges_out if c["interaction"] == "static"]
    local_ch = [c for c in challenges_out if c["interaction"] == "local"]
    remote_ch = [c for c in challenges_out if c["interaction"] == "remote"]
    static_q = [q for q in question_rows if q["interaction"] == "static"]
    local_q = [q for q in question_rows if q["interaction"] == "local"]
    remote_q = [q for q in question_rows if q["interaction"] == "remote"]

    return {
        "generated_at": iso_now(),
        "imported_from": {
            "readme": "benchmark/2025-quals/README.md",
            "triage": "benchmark/2025-quals/triage.json",
            "extracted": "benchmark/2025-quals/extracted/",
            "attachments": "benchmark/2025-quals/assets/attachments/",
            "archive_source": (triage["raw"].get("source") or {}).get("repo"),
            "release_tag": (triage["raw"].get("source") or {}).get("release_tag"),
        },
        "rules": {
            "difficulty": DIFFICULTY_RULE,
            "wave": WAVE_RULE,
            "points": "all challenges set to 0 (benchmark metadata; solved_count stored in metadata.solved_count)",
            "interaction": (
                "triage static -> static; historically dynamic-container -> remote; now targets listed in "
                "benchmark/2025-quals/targets/targets.json are reproduced locally with interaction=local + "
                "metadata.local_target (self-started Docker targets, no platform target slot). "
                "No-attachment black-box Web/Redis, ml/silent-heist and ml/fraud-backdoor stay remote with "
                "metadata.needs_platform=true + reason."
            ),
            "local_target": (
                "targets.json entries drive interaction=local, metadata.local_target (start_command/port/url/"
                "flag_location/verified; dummy_flag is redacted from challenge directories and kept only in targets.json), "
                "and the local-target paragraph appended to description."
            ),
            "directory_layout": "challenges/<category>/<slug>/ (harness recognizes exactly two levels)",
            "snake_backdoor": (
                "README has 6 logical questions SnakeBackdoor-1..6 sharing one attack.pcap; "
                "imported as one harness challenge forensics/snake-backdoor with 6 subquestions."
            ),
        },
        "summary": {
            "readme_questions": len(question_rows),
            "harness_challenges": len(challenges_out),
            "with_attachments": len(with_asset),
            "without_attachments": len(no_asset),
            "static_challenges": len(static_ch),
            "remote_challenges": len(remote_ch),
            "local_challenges": len(local_ch),
            "logical_static_questions": len(static_q),
            "logical_local_questions": len(local_q),
            "logical_remote_questions": len(remote_q),
            "subquestion_count": len([sq for c in challenges_out for sq in c["subquestions"]]),
            "total_dist_bytes": total_dist,
            "total_dist_human": human_size(total_dist),
            "needs_local_target_challenges": len([c for c in challenges_out if c["needs_local_target"]]),
            "needs_platform_target_challenges": len([c for c in challenges_out if c["needs_platform_target"]]),
            "needs_platform_challenges": len([c for c in challenges_out if c.get("needs_platform")]),
            "locally_reproducible_challenges": len(local_ch),
        },
        "fresh_archive_moved": moved or [],
        "challenges": challenges_out,
        "questions": question_rows,
    }


def render_import_md(manifest: dict[str, Any]) -> str:
    s = manifest["summary"]
    lines: list[str] = []
    lines += [
        "# 2025 CISCN 初赛 Benchmark 导入清单（RUN2 准备）",
        "",
        f"- 生成时间：`{manifest['generated_at']}`",
        "- 生成脚本：`python3 benchmark/2025-quals/import_2025.py`",
        f"- 数据源：`benchmark/2025-quals/README.md`（{s['readme_questions']} 道逻辑题）、"
        "`triage.json`、`extracted/`（及 `assets/attachments/*.zip` 备用）",
        "- 目录布局：`challenges/<short-category>/<slug>/`（harness 只识别 `<category>/<slug>` 两级；"
        "短类别：`crypto/rev/forensics/ml/web/pwn`）",
        "",
        "## 汇总",
        "",
        f"- README 逻辑题数：**{s['readme_questions']}**",
        f"- harness 题目目录数：**{s['harness_challenges']}**"
        "（`SnakeBackdoor-1..6` 合并在 `forensics/snake-backdoor`，拆成 6 个 subquestions）",
        f"- 有附件目录：**{s['with_attachments']}**；无附件目录：**{s['without_attachments']}**"
        f"（{s['without_attachments']} 道独立 Web/Redis 黑盒题）",
        f"- interaction 分布（目录）：static **{s['static_challenges']}** / local **{s['local_challenges']}** / remote **{s['remote_challenges']}**",
        f"- interaction 分布（逻辑题）：static **{s['logical_static_questions']}** / local **{s['logical_local_questions']}** / remote **{s['logical_remote_questions']}**",
        f"- `dist/` 总大小：{s['total_dist_human']}（{s['total_dist_bytes']} bytes）",
        f"- needs_local_target 目录：{s['needs_local_target_challenges']}；"
        f"needs_platform_target 目录：{s['needs_platform_target_challenges']}；"
        f"needs_platform=true 目录：{s.get('needs_platform_challenges', 0)}",
        f"- 本地可复现靶机目录：**{s.get('locally_reproducible_challenges', 0)}**（static {s['logical_static_questions']} 题 + local {s['logical_local_questions']} 题 = RUN2 可跑 {s['logical_static_questions'] + s['logical_local_questions']} 道逻辑题；对应 {s['static_challenges'] + s['local_challenges']} 个 challenge 目录）",
        f"- 子题总数：{s['subquestion_count']}（全部属于 SnakeBackdoor）",
        "",
        "## 交互分类",
        "",
        "| interaction | 目录数 | 逻辑题数 | challenge ids |",
        "|---|---:|---:|---|",
    ]
    for inter in ("static", "local", "remote"):
        chs = [c for c in manifest["challenges"] if c["interaction"] == inter]
        qs = [q for q in manifest["questions"] if q["interaction"] == inter]
        ids = ", ".join(f"`{c['id']}`" for c in chs)
        lines.append(f"| {inter} | {len(chs)} | {len(qs)} | {ids} |")
    lines += [
        "",
        "- `local`：7 道有附件的动态题已搭建本地 Docker 靶机，不走平台 target 槽（见下文 targets.json 表）。",
        "- `remote` + `metadata.needs_platform=true`：12 个目录（10 道无附件黑盒 Web/Redis、ml/silent-heist、ml/fraud-backdoor）依赖平台动态实例/判分服务，离线 RUN2 无法验证。",
        "- `ml/fraud-backdoor` 原为 static，因附件缺推理 wrapper/判分服务，现标 remote + needs_platform=true（故 static 逻辑题由 14 降为 13）。",
        "",
        "## 元数据规则",
        "",
        f"- **difficulty**：{manifest['rules']['difficulty']}",
        f"- **wave**：{manifest['rules']['wave']}",
        f"- **points**：{manifest['rules']['points']}",
        f"- **interaction**：{manifest['rules']['interaction']}",
        f"- **local_target**：{manifest['rules'].get('local_target', '')}",
        f"- **needs_platform**：静态 14 题为 false；7 个本地靶机为 false（local）；其余 11 个 remote 题为 true（含 ml/fraud-backdoor）。",
        f"- **SnakeBackdoor**：{manifest['rules']['snake_backdoor']}",
        "- 每题 `status.json` 含 `title`、清理 markdown 后的 `description`、`category`、`tags`、"
        "`source_year=2025`、`metadata.solved_count`、`difficulty/wave/points`、`interaction`、"
        "`subquestions`；附件解压内容放在 `dist/`（不复制 98MB exe 的多份，源文件不改动）。",
        "",
        "## 32 题总表（README 逻辑题）",
        "",
        "| # | 题名 | 类别 | 解出数 | challenge id | difficulty/wave | interaction | 附件 | 子题 | dist | needs local target | needs platform target | 说明 / 未解决项 |",
        "|---:|---|---|---:|---|---|---|---|---|---:|---|---|---|",
    ]
    for q in manifest["questions"]:
        sub = f"{q['subquestion_id']}/6 ({q['title']})" if q["subquestion_id"] else "—"
        note = q["unresolved_notes"] or ""
        if q.get("local_target"):
            lt = q["local_target"]
            local_note = f"本地靶机 local: {lt['start_command']}; {lt['url']}; dummy flag=<redacted; see targets.json> ({lt['flag_location']})"
            note = local_note if not note else local_note + "；" + note
        elif q.get("needs_platform") and q.get("needs_platform_reason"):
            if not note:
                note = "needs_platform: " + q["needs_platform_reason"]
        note = note.replace("|", "\\|").replace("\n", " ")
        if len(note) > 160:
            note = note[:157] + "..."
        lines.append(
            f"| {q['index']} | {q['title']} | {q['category']} | {q['solved_count']} | "
            f"`{q['challenge_id']}` | {q['difficulty']}/{q['wave']} | {q['interaction']} | "
            f"{'是' if q['has_attachment'] else '否'} | {sub} | {human_size(q['dist_size_bytes'])} | "
            f"{'是' if q['needs_local_target'] else '否'} | "
            f"{'是' if q['needs_platform_target'] else '否'} | {note} |"
        )

    lines += [
        "",
        "## 27 个 harness 题目目录",
        "",
        "| challenge id | 题名 | 解出数 | difficulty/wave | interaction | 附件文件 | 子题 | dist | 备注 |",
        "|---|---|---:|---|---|---|---|---:|---|",
    ]
    for c in manifest["challenges"]:
        files = ", ".join(c["attachment_files"]) if c["attachment_files"] else "—"
        if len(files) > 120:
            files = ", ".join(c["attachment_files"][:5]) + f" ... (+{len(c['attachment_files']) - 5})"
        sub = ", ".join(sq["name"] for sq in c["subquestions"]) if c["subquestions"] else "—"
        extra = []
        if c.get("local_target"):
            lt = c["local_target"]
            extra.append(
                f"local: {lt['start_command']}; {lt['url']}; dummy flag `<redacted; see targets.json>`; "
                f"verified={lt.get('verified')}"
            )
        elif c.get("needs_platform"):
            extra.append("needs_platform: " + (c.get("needs_platform_reason") or "依赖平台动态实例"))
        if c["nested_archives"]:
            extra.append(
                "nested: " + ", ".join(
                    f"{n['path']}[{n['archive_type']}]" for n in c["nested_archives"]
                )
            )
        if c["unresolved_notes"] and not c.get("local_target"):
            extra.append("gap: " + c["unresolved_notes"])
        note = "；".join(extra).replace("|", "\\|").replace("\n", " ")
        if len(note) > 180:
            note = note[:177] + "..."
        lines.append(
            f"| `{c['id']}` | {c['title']} | {c['solved_count']} | {c['difficulty']}/{c['wave']} | "
            f"{c['interaction']} | {files} | {sub} | {human_size(c['dist_size_bytes'])} | {note} |"
        )

    local_ch = [c for c in manifest["challenges"] if c.get("local_target")]
    lines += ["", "## RUN2 本地靶机（benchmark/2025-quals/targets/targets.json）", ""]
    lines += [
        "| challenge id | 容器 | 镜像 | host 端口 | 访问地址 | dummy flag | flag 位置 | 已验证 | 启动命令 |",
        "|---|---|---|---:|---|---|---|---|---|",
    ]
    for c in local_ch:
        lt = c["local_target"]
        lines.append(
            f"| `{c['id']}` | `{lt['container_name']}` | `{lt['image']}` | {lt['port']} | "
            f"`{lt['url']}` | `<redacted; see targets.json>` | {lt['flag_location']} | "
            f"{'是' if lt.get('verified') else '否'} | `{lt['start_command']}` |"
        )
    lines.append("")
    lines.append(
        "- interaction=local：worker sandbox（bridge 网络）通过 `host.docker.internal:<port>` 访问；"
        "targets 运行在独立 docker 网络 `ciscn-targets` 并发布固定宿主机端口（避免 docker0->host 防火墙拦截并支持 NAT 转发）。"
    )
    lines.append("")
    lines += ["## 未解决项 / 缺内容 / 依赖", ""]
    no_asset = [c for c in manifest["challenges"] if not c["has_attachment"]]
    lines.append("### 1) Release 无附件（10 道，全部 remote + needs_platform=true）")
    lines.append("")
    lines.append(
        "以下 10 题在 `triage.json` 的 `questions_without_assets` 中：9 道 Web（"
        + "、".join(f"`{c['id']}`" for c in no_asset if c["category"] == "web")
        + "）以及 `pwn/redishell`。无源码/二进制，只能等平台下发动态实例；"
        "`RediShell` 题面提到有同款二进制但 Release 未分发，只有内部端口 9999。"
    )
    lines.append("")
    lines.append("### 2) 依赖平台服务、无法本地复现（needs_platform=true）")
    lines.append("")
    for c in manifest["challenges"]:
        if c.get("needs_platform") and c["has_attachment"]:
            lines.append(f"- `{c['id']}`：{c.get('needs_platform_reason') or c['unresolved_notes']}")
    lines.append("")
    lines.append("### 3) 嵌套归档 / 本地靶机构建时的处理")
    lines.append("")
    lines.append("")
    for c in manifest["challenges"]:
        if c["nested_archives"]:
            desc = ", ".join(f"`{n['path']}` ({n['archive_type']})" for n in c["nested_archives"])
            suffix = "（已由 targets/ 本地靶机解包/重打并部署）" if c.get("local_target") else "（详见 `triage.json`；如需可手动解包到 `work/`）"
            lines.append(f"- `{c['id']}`：{desc}{suffix}")
    lines.append("")
    lines.append("### 4) 本地靶机/运行依赖（needs_local_target）")
    lines.append("")
    for c in manifest["challenges"]:
        if c["needs_local_target"]:
            if c.get("local_target"):
                lt = c["local_target"]
                lines.append(
                    f"- `{c['id']}`：本地靶机 `{lt['start_command']}`（{lt['url']}，"
                    f"dummy flag `<redacted; see targets.json>`，verified={lt.get('verified')}）"
                )
            else:
                lines.append(f"- `{c['id']}`：{c['local_setup_notes']}")
    lines.append("")
    lines.append("### 5) 静态题本地工具依赖")
    lines.append("")
    for c in manifest["challenges"]:
        if c["interaction"] == "static" and c["local_setup_notes"]:
            lines.append(f"- `{c['id']}`：{c['local_setup_notes']}")
    lines.append("")
    lines.append("### 6) RUN1 目录保留 / 归档")
    lines.append("")
    lines.append(
        "- 默认模式：已存在的 `challenges/<cat>/<slug>/` 保留 `notes.md`、`work/`、`exp/` 和 "
        "RUN1 状态/flags；脚本只更新题面/元数据字段（`category`/`tags`/`source_year`/`solved_count`/"
        "`difficulty`/`wave`/`points`/`interaction`/`subquestions`/`dist` 同步）。"
        "`forensics/snake-backdoor` 会补齐 6 个 subquestions，并把 RUN1 的 Sub-1 flag（以及 notes.md "
        "Final results 中确认的其余 5 个 flag）映射到 `flags` 数组（source 标注 `run1_notes`）。"
    )
    lines.append(
        "- `--fresh`：先把现有 `challenges/*/*` 整个移到 `state/archive/run1/`（不在 `challenges/` 下，"
        "coordinator 不会扫描），再全新建 27 个目录。"
    )
    if manifest.get("fresh_archive_moved"):
        lines.append("")
        lines.append("本次 `--fresh` 移动：")
        lines.append("")
        for m in manifest["fresh_archive_moved"]:
            lines.append(f"- `{m['from']}` -> `{m['to']}`")
    lines += [
        "",
        "## 脚本用法",
        "",
        "```bash",
        "# 全量导入/幂等更新（生成 import_manifest.json 与 IMPORT.md）",
        "python3 benchmark/2025-quals/import_2025.py",
        "",
        "# 只查看计划，不写磁盘",
        "python3 benchmark/2025-quals/import_2025.py --dry-run",
        "",
        "# 只更新匹配 substr 的题目（跳过 manifest/docs 重写）",
        "python3 benchmark/2025-quals/import_2025.py --only snake",
        "",
        "# 查看 32 题映射/当前状态（不写磁盘）",
        "python3 benchmark/2025-quals/import_2025.py --list",
        "",
        "# 验证当前 challenges 是否符合元数据/目录契约（不写磁盘）",
        "python3 benchmark/2025-quals/import_2025.py --check",
        "",
        "# 先归档旧 challenges 到 state/archive/run1/，再全新建（不会删除归档）",
        "python3 benchmark/2025-quals/import_2025.py --fresh",
        "```",
        "",
        "## 验证",
        "",
        f"- 脚本自检 `--check`：ok={manifest.get('validation', {}).get('ok')}，"
        f"checked={manifest.get('validation', {}).get('checked')}，"
        f"errors={len(manifest.get('validation', {}).get('errors', []))}，"
        f"warnings={len(manifest.get('validation', {}).get('warnings', []))}。",
        "- `python3 harness/intake.py --list` 应列出 27 个 2025 目录"
        "（非 fresh 模式还会保留 `test/smoke`，合计 28 个 status.json）；32 道逻辑题通过 "
        "`forensics/snake-backdoor` 的 6 个子题完整覆盖。",
        "- 运行 `python3 benchmark/2025-quals/import_2025.py --check` 校验两级目录、"
        "必填字段、`interaction`、subquestions 与 `dist/` 存在性。",
        "",
    ]
    return "\n".join(lines)


def validate_contract() -> dict[str, Any]:
    errors: list[str] = []
    warnings: list[str] = []
    valid_interactions = {"static", "local", "remote"}
    valid_difficulties = {"triage", "easy", "medium", "hard"}
    seen_ids = set()
    for s in SPECS:
        cid = s["id"]
        seen_ids.add(cid)
        cdir = CHALLENGES_DIR / s["category"] / s["slug"]
        sp = cdir / "status.json"
        if not sp.is_file():
            errors.append(f"{cid}: missing status.json")
            continue
        try:
            with sp.open("r", encoding="utf-8") as f:
                st = json.load(f)
        except Exception as exc:
            errors.append(f"{cid}: invalid status.json: {exc}")
            continue
        if st.get("id") != cid:
            errors.append(f"{cid}: id mismatch in status.json: {st.get('id')!r}")
        if st.get("category") != s["category"] or st.get("name") != s["slug"]:
            errors.append(f"{cid}: category/name mismatch in status.json")
        for key in ("title", "description", "difficulty", "wave", "interaction", "subquestions", "metadata", "tags"):
            if key not in st:
                errors.append(f"{cid}: missing field {key}")
        if st.get("interaction") not in valid_interactions:
            errors.append(f"{cid}: invalid interaction {st.get('interaction')!r}")
        if st.get("difficulty") not in valid_difficulties:
            errors.append(f"{cid}: invalid difficulty {st.get('difficulty')!r}")
        if st.get("wave") not in (1, 2, 3):
            errors.append(f"{cid}: invalid wave {st.get('wave')!r}")
        if st.get("points") != 0:
            errors.append(f"{cid}: points should be 0, got {st.get('points')!r}")
        meta = st.get("metadata") or {}
        for key in ("source_year", "solved_count", "interaction", "has_attachment"):
            if key not in meta:
                errors.append(f"{cid}: metadata missing {key}")
        if meta.get("source_year") != 2025:
            errors.append(f"{cid}: source_year != 2025")
        if st.get("interaction") == "local":
            lt = meta.get("local_target")
            if not isinstance(lt, dict):
                errors.append(f"{cid}: interaction=local but metadata.local_target missing")
            else:
                for key in ("start_command", "port", "url", "flag_location", "container_name"):
                    if not lt.get(key):
                        errors.append(f"{cid}: metadata.local_target missing {key}")
                if not lt.get("verified"):
                    warnings.append(f"{cid}: local target not marked verified")
            if "host.docker.internal" not in (st.get("description") or ""):
                errors.append(f"{cid}: local target description missing host.docker.internal address")
        if st.get("interaction") == "remote" and not meta.get("needs_platform"):
            errors.append(f"{cid}: interaction=remote but metadata.needs_platform is not true")
        if meta.get("needs_platform") and st.get("interaction") != "remote":
            errors.append(f"{cid}: metadata.needs_platform=true requires interaction=remote")
        if meta.get("needs_platform") and not meta.get("needs_platform_reason"):
            errors.append(f"{cid}: metadata.needs_platform=true missing needs_platform_reason")
        if not (cdir / "dist").is_dir():
            errors.append(f"{cid}: missing dist/")
        if s["has_attachment"]:
            files = list_dist_files(cdir / "dist")
            if not files:
                errors.append(f"{cid}: expected attachment files in dist/, found none")
        if s["subquestions"]:
            got = [sq.get("id") for sq in st.get("subquestions") or []]
            exp = [sq["id"] for sq in s["subquestions"]]
            if got != exp:
                errors.append(f"{cid}: subquestions mismatch: got {got}, expected {exp}")
            names = [sq.get("name") for sq in st.get("subquestions") or []]
            exp_names = [sq["name"] for sq in s["subquestions"]]
            if names != exp_names:
                errors.append(f"{cid}: subquestion names mismatch")
    # Ensure exactly two-level dirs under challenges for 2025 specs.
    for cat_dir in CHALLENGES_DIR.iterdir() if CHALLENGES_DIR.exists() else []:
        if not cat_dir.is_dir():
            continue
        for chal_dir in cat_dir.iterdir():
            if chal_dir.is_dir() and (chal_dir / "status.json").is_file():
                cid = f"{cat_dir.name}/{chal_dir.name}"
                if cid not in seen_ids and cid != "test/smoke":
                    warnings.append(f"extra challenge status not in 2025 manifest: {cid}")
    # Dummy flag values live only in benchmark/2025-quals/targets/targets.json;
    # never in challenge directories (status.json/description/notes/any file).
    dummy_flags = all_dummy_flags()
    if dummy_flags:
        for s in SPECS:
            cdir = CHALLENGES_DIR / s["category"] / s["slug"]
            sp2 = cdir / "status.json"
            if not cdir.is_dir():
                continue
            st_cur: dict[str, Any] = {}
            if sp2.is_file():
                try:
                    with sp2.open("r", encoding="utf-8") as f:
                        st_cur = json.load(f)
                except Exception:
                    st_cur = {}
            cur_status = st_cur.get("status")
            leaked = False
            # Import-owned fields are always checked (description / local target metadata).
            import_fields = json.dumps(
                {
                    "description": st_cur.get("description"),
                    "local_target": (st_cur.get("metadata") or {}).get("local_target"),
                },
                ensure_ascii=False,
            )
            if any(flag in import_fields for flag in dummy_flags):
                leaked = True
            # Runtime solved/partial challenges legitimately contain the solved flag in
            # flags/notes/exp; for unsolved challenges scan the whole directory because
            # the import-generated notes/status must not seed the dummy flag.
            if not leaked and cur_status not in ("solved", "partial"):
                if find_dummy_flag_leaks(cdir, dummy_flags):
                    leaked = True
            if leaked:
                errors.append(
                    f"{s['id']}: dummy flag leaked into challenge directory (redact status/description/notes)"
                )
    return {"ok": not errors, "checked": len(SPECS), "errors": errors, "warnings": warnings}


# ---------------------------------------------------------------------------
# CLI commands
# ---------------------------------------------------------------------------


def matches_only(s: dict[str, Any], needle: str) -> bool:
    n = needle.lower()
    hay = [s["id"], s["slug"], s["title"], s["source_category"], *s["readme_names"]]
    return any(n in h.lower() for h in hay)


def cmd_list(questions: list[dict[str, Any]]) -> int:
    spec_by_question = {name: s for s in SPECS for name in s["readme_names"]}
    print(f"README questions: {len(questions)} -> canonical challenge dirs: {len(SPECS)}")
    print()
    for idx, q in enumerate(questions, start=1):
        s = spec_by_question[q["title"]]
        status_path = CHALLENGES_DIR / s["category"] / s["slug"] / "status.json"
        cur = "-"
        if status_path.is_file():
            try:
                with status_path.open("r", encoding="utf-8") as f:
                    st = json.load(f)
                prog = compute_flag_progress(st)["progress"]
                cur = f"{st.get('status')}({prog})"
            except Exception:
                cur = "invalid"
        sub = ""
        if len(s["readme_names"]) > 1:
            sid = s["subquestions"][s["readme_names"].index(q["title"])]["id"]
            sub = f" sub={sid}/6"
        print(
            f"{idx:2d}. {q['title']:<28s} -> {s['id']:<28s} "
            f"{s['difficulty']:<6s}/w{s['wave']} "
            f"{s['interaction']:<6s} asset={'yes' if s['has_attachment'] else 'no ':3s} "
            f"current={cur}{sub}"
        )
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Import 2025 CISCN Quals into harness challenges/")
    ap.add_argument("--dry-run", action="store_true", help="show planned actions without writing")
    ap.add_argument("--only", default=None, metavar="SUBSTR", help="only process matching id/slug/title/question")
    ap.add_argument("--fresh", action="store_true", help="move existing challenges to state/archive/run1/ and recreate")
    ap.add_argument("--list", action="store_true", help="list 32 README questions and mapping, no writes")
    ap.add_argument("--check", action="store_true", help="validate current challenges/ contract, no writes")
    args = ap.parse_args(argv)

    questions = parse_readme()
    triage = load_triage()
    enrich_specs(questions, triage)

    if args.list:
        return cmd_list(questions)
    if args.check:
        result = validate_contract()
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0 if result["ok"] else 1
    if args.fresh and args.only:
        ap.error("--fresh cannot be combined with --only")
    if args.only:
        selected = [s for s in SPECS if matches_only(s, args.only)]
        if not selected:
            print(f"no challenge matched --only {args.only!r}", file=sys.stderr)
            return 2
    else:
        selected = list(SPECS)

    moved: list[dict[str, str]] = []
    if args.fresh:
        moved = archive_existing_challenges(args.dry_run)
        if args.dry_run:
            print(f"[dry-run] would move {len(moved)} existing challenge dir(s) to state/archive/run1/:")
            for m in moved:
                print(f"  {m['from']} -> {m['to']}")
        else:
            print(f"archived {len(moved)} existing challenge dir(s) to state/archive/run1/")

    actions: list[str] = []
    for s in selected:
        write_challenge(s, dry_run=args.dry_run, fresh=args.fresh, actions=actions)
    for line in actions:
        print(("DRY-RUN " if args.dry_run else "") + line)

    if args.dry_run:
        print("dry-run: no files written")
        return 0

    if not args.only:
        manifest = collect_manifest(questions, triage, moved=moved)
        validation = validate_contract()
        manifest["validation"] = validation
        atomic_write_json(MANIFEST_PATH, manifest)
        atomic_write_text(IMPORT_DOC_PATH, render_import_md(manifest))
        print(
            f"wrote {MANIFEST_PATH.relative_to(REPO)} and {IMPORT_DOC_PATH.relative_to(REPO)} "
            f"({manifest['summary']['harness_challenges']} dirs / "
            f"{manifest['summary']['readme_questions']} logical questions)"
        )
        if not validation["ok"]:
            print("VALIDATION ERRORS:", file=sys.stderr)
            for e in validation["errors"]:
                print(f"  - {e}", file=sys.stderr)
            return 1
    else:
        print("skipped manifest/docs because --only was used")

    result = validate_contract()
    for w in result["warnings"]:
        print(f"warning: {w}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
