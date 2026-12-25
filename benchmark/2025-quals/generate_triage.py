#!/usr/bin/env python3
"""Generate triage.json and TRIAGE.md for benchmark/2025-quals.

Only reads/writes under benchmark/2025-quals/.
"""
import glob
import hashlib
import json
import os
import re
import shutil
import subprocess
import zipfile
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
ASSET_DIR = HERE / "assets" / "attachments"
EXTRACTED_DIR = HERE / "extracted"
README = HERE / "README.md"

# Challenge metadata inferred from README.md + asset contents.
# asset stem -> dict(name, solved_count, challenge_type, type_reason, optional sub_challenges)
CHALLENGES = {
    "AI安全-The_Silent_Heist": {
        "category": "AI安全",
        "name": "The Silent Heist",
        "solved_count": 778,
        "challenge_type": "dynamic-container",
        "type_reason": "README.txt 要求把生成的 CSV 流发送到题目端口；需要平台动态服务判分。",
    },
    "AI安全-欺诈猎手的后门陷阱": {
        "category": "AI安全",
        "name": "欺诈猎手的后门陷阱",
        "solved_count": 133,
        "challenge_type": "static",
        "type_reason": "附件为 .pth 模型与样本 CSV，题面要求本地黑箱测试模型并解密模型返回的 flag，无需远程靶机。",
    },
    "PWN-easy_rw": {
        "category": "PWN",
        "name": "easy_rw",
        "solved_count": 37,
        "challenge_type": "dynamic-container",
        "type_reason": "提供 server/proxy 网络服务程序与 libc，题面指向目标直播平台，需远端/平台容器获取 flag。",
    },
    "PWN-minihttpd": {
        "category": "PWN",
        "name": "minihttpd",
        "solved_count": 47,
        "challenge_type": "dynamic-container",
        "type_reason": "提供监听端口的 httpd 二进制与 libc，属于远程 PWN 服务题。",
    },
    "PWN-ram_snoop": {
        "category": "PWN",
        "name": "ram_snoop",
        "solved_count": 77,
        "challenge_type": "dynamic-container",
        "type_reason": "内核 PWN：bzImage + rootfs.cpio + QEMU 启动脚本；rootfs 内 /flag 为占位值，真实 flag 需平台靶机容器。",
    },
    "PWN-robo": {
        "category": "PWN",
        "name": "robo",
        "solved_count": 1,
        "challenge_type": "dynamic-container",
        "type_reason": "提供 pwn 二进制与配套 libc，标准远程 PWN 题，需平台服务实例。",
    },
    "PWN-smart_home": {
        "category": "PWN",
        "name": "smart_home",
        "solved_count": 1,
        "challenge_type": "dynamic-container",
        "type_reason": "update.bin 固件包内为 PHP API 源码（含命令执行/备份路径处理），题面称 flag 位于 /flag，需运行中的设备服务容器。",
    },
    "Web安全-Deprecated": {
        "category": "Web安全",
        "name": "Deprecated",
        "solved_count": 123,
        "challenge_type": "dynamic-container",
        "type_reason": "提供完整 Express 源码但无本地 flag，需要部署/访问平台 Web 服务进行利用。",
    },
    "Web安全-JavaSql": {
        "category": "Web安全",
        "name": "JavaSql",
        "solved_count": 0,
        "challenge_type": "dynamic-container",
        "type_reason": "提供 Flask 代理、Spring Boot jar 与 SQL 初始化脚本，需平台 Web/Java 服务实例。",
    },
    "密码学-ECDSA": {
        "category": "密码学",
        "name": "ECDSA",
        "solved_count": 1497,
        "challenge_type": "static",
        "type_reason": "附件为离线脚本、签名与公钥，纯密码学分析，无需靶机。",
    },
    "密码学-EzFlag": {
        "category": "密码学",
        "name": "EzFlag",
        "solved_count": 1104,
        "challenge_type": "static",
        "type_reason": "单个本地 ELF 逆向/校验程序，离线求解。",
    },
    "密码学-RSA_NestingDoll": {
        "category": "密码学",
        "name": "RSA_NestingDoll",
        "solved_count": 813,
        "challenge_type": "static",
        "type_reason": "附件为生成脚本与输出数据，纯离线 RSA 分析。",
    },
    "流量分析-SnakeBackdoor": {
        "category": "流量分析",
        "name": "SnakeBackdoor-1 ~ SnakeBackdoor-6",
        "solved_count": 1435,
        "solved_count_note": "共享附件覆盖 SnakeBackdoor-1..6；solved_count 取 SnakeBackdoor-1，完整解出数见 sub_challenges。",
        "sub_challenges": [
            {"name": "SnakeBackdoor-1", "solved_count": 1435},
            {"name": "SnakeBackdoor-2", "solved_count": 1314},
            {"name": "SnakeBackdoor-3", "solved_count": 953},
            {"name": "SnakeBackdoor-4", "solved_count": 847},
            {"name": "SnakeBackdoor-5", "solved_count": 509},
            {"name": "SnakeBackdoor-6", "solved_count": 148},
        ],
        "challenge_type": "static",
        "type_reason": "附件仅为 attack.pcap，离线流量/木马取证分析。",
    },
    "逆向工程-Eternum": {
        "category": "逆向工程",
        "name": "Eternum",
        "solved_count": 287,
        "challenge_type": "static",
        "type_reason": "附件为二进制、抓包与运行参数脚本，可离线逆向分析协议；无需动态靶机。",
    },
    "逆向工程-babygame": {
        "category": "逆向工程",
        "name": "babygame",
        "solved_count": 858,
        "challenge_type": "static",
        "type_reason": "单个 Windows PE 游戏程序，本地逆向求解。",
    },
    "逆向工程-vvvmmm": {
        "category": "逆向工程",
        "name": "vvvmmm",
        "solved_count": 159,
        "challenge_type": "static",
        "type_reason": "单个静态链接 ELF，本地逆向求解。",
    },
    "逆向工程-wasm-login": {
        "category": "逆向工程",
        "name": "wasm-login",
        "solved_count": 894,
        "challenge_type": "static",
        "type_reason": "附件为 HTML/JS/WASM，纯前端离线逆向求解时间戳。",
    },
}


def file_type(path: Path) -> str:
    out = subprocess.check_output(["file", "-b", str(path)], text=True).strip()
    return out


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_readme() -> list[dict]:
    text = README.read_text(encoding="utf-8")
    cat = None
    questions = []
    for line in text.splitlines():
        if line.startswith("## "):
            cat = line[3:].strip()
        elif line.startswith("### "):
            m = re.match(r"^###\s+(.+?)\s*\|\s*(\d+)\s*$", line)
            if m:
                questions.append({
                    "category": cat,
                    "name": m.group(1).strip(),
                    "solved_count": int(m.group(2)),
                })
    return questions


def inspect_inner_file(path: Path, rel: str) -> dict:
    size = path.stat().st_size
    ft = file_type(path)
    info = {
        "path": rel,
        "size_bytes": size,
        "file_type": ft,
    }
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as z:
            infos = z.infolist()
            encrypted = any(i.flag_bits & 0x1 for i in infos)
            nested_jars = [i.filename for i in infos if i.filename.endswith(".jar")]
            info["is_archive"] = True
            info["archive_type"] = "jar/zip" if path.suffix == ".jar" else "zip"
            info["archive_entries"] = len(infos)
            info["archive_encrypted_entries"] = encrypted
            if nested_jars:
                info["nested_jar_count"] = len(nested_jars)
                info["nested_jar_examples"] = nested_jars[:5]
    elif path.read_bytes()[:6] in (b"070701", b"070702"):
        info["is_archive"] = True
        info["archive_type"] = "cpio"
        info["archive_encrypted_entries"] = False
    elif path.name == "update.bin" and path.read_bytes()[:4] == b"HUBU":
        # Custom HUBU firmware container: header + zlib stream with one file.
        data = path.read_bytes()
        payload = None
        for off in range(min(128, len(data))):
            try:
                payload = zlib.decompress(data[off:])
                break
            except Exception:
                pass
        info["is_archive"] = True
        info["archive_type"] = "custom HUBU firmware container (zlib payload)"
        info["archive_encrypted_entries"] = False
        if payload is not None:
            info["decompressed_size_bytes"] = len(payload)
            # payload format: 1-byte pathlen + path + 1-byte 0 + 3-byte BE size + content + 4-byte checksum
            try:
                n = payload[0]
                name = payload[1:1 + n].decode("utf-8")
                off = 1 + n + 1 + 3
                size2 = int.from_bytes(payload[1 + n + 1:1 + n + 4], "big")
                info["embedded_files"] = [{
                    "path": name,
                    "size_bytes": size2,
                }]
            except Exception:
                pass
    elif path.suffix == ".pth":
        info["is_archive"] = False
        info["note"] = "PyTorch/pickle serialized model (starts with pickle opcodes, not a zip archive)."
    elif path.name == "bzImage":
        info["is_archive"] = False
        info["note"] = "Compressed Linux kernel image, not a filesystem archive."
    else:
        info["is_archive"] = False
    return info


def inspect_zip(zip_path: Path, chain: list[str]) -> dict:
    result = {
        "is_archive": True,
        "archive_type": "zip",
        "file_type": file_type(zip_path),
        "nesting_depth": len(chain),
        "archive_chain": chain,
        "needs_password": False,
        "archive_encrypted_entries": False,
        "corrupt": False,
        "inner_files": [],
        "nested_archives": [],
    }
    try:
        with zipfile.ZipFile(zip_path) as z:
            infos = z.infolist()
            encrypted = any(i.flag_bits & 0x1 for i in infos)
            result["archive_encrypted_entries"] = encrypted
            result["needs_password"] = encrypted
            if encrypted:
                result["extraction_status"] = "needs_password"
                return result
            bad = z.testzip()
            if bad is not None:
                result["corrupt"] = True
                result["extraction_status"] = "corrupt"
                return result
            result["archive_entries"] = len(infos)
            result["uncompressed_size_bytes"] = sum(i.file_size for i in infos)
            result["extraction_status"] = "extracted"
    except Exception as e:
        result["extraction_status"] = f"error: {type(e).__name__}: {e}"
        return result

    stem = zip_path.stem
    out_dir = EXTRACTED_DIR / stem
    if out_dir.is_dir():
        for p in sorted(out_dir.rglob("*")):
            if p.is_file():
                rel = p.relative_to(out_dir).as_posix()
                inner = inspect_inner_file(p, rel)
                result["inner_files"].append(inner)
                if inner.get("is_archive"):
                    nested = {
                        "path": rel,
                        "archive_type": inner["archive_type"],
                        "size_bytes": inner["size_bytes"],
                        "archive_chain": chain + [rel],
                        "nesting_depth": len(chain) + 1,
                        "needs_password": bool(inner.get("archive_encrypted_entries", False)),
                    }
                    for k in ("archive_entries", "nested_jar_count", "decompressed_size_bytes", "embedded_files"):
                        if k in inner:
                            nested[k] = inner[k]
                    result["nested_archives"].append(nested)
    result["contains_nested_archives"] = bool(result["nested_archives"])
    return result


def main():
    questions = parse_readme()
    outer_path = ASSET_DIR / "attachments.zip"
    if not outer_path.exists():
        raise SystemExit(f"missing {outer_path}; run fetch.sh first")

    outer_chain = ["attachments.zip"]
    outer = inspect_zip(outer_path, outer_chain)
    outer_entry = {
        "asset_name": "attachments.zip",
        "asset_path": "assets/attachments/attachments.zip",
        "release_tag": "attachments",
        "category": "bundle",
        "name": "attachments (release bundle)",
        "solved_count": None,
        "size_bytes": outer_path.stat().st_size,
        "sha256": sha256(outer_path),
        "file_type": outer["file_type"],
        "is_archive": True,
        "archive_type": "zip",
        "nesting_depth": 1,
        "archive_chain": outer_chain,
        "archive_entries": outer.get("archive_entries"),
        "uncompressed_size_bytes": outer.get("uncompressed_size_bytes"),
        "contains_nested_archives": True,
        "nested_archives": [{
            "path": p.name,
            "archive_type": "zip",
            "size_bytes": p.stat().st_size,
            "archive_chain": ["attachments.zip", p.name],
            "nesting_depth": 2,
            "needs_password": False,
        } for p in sorted(ASSET_DIR.glob("*.zip")) if p.name != "attachments.zip"],
        "needs_password": outer["needs_password"],
        "extraction_status": outer["extraction_status"],
        "challenge_type": "unknown",
        "type_reason": "Release 级打包文件，包含 17 个题目附件 zip；具体题型见各嵌套题目条目。",
    }

    assets = []
    for p in sorted(ASSET_DIR.glob("*.zip")):
        if p.name == "attachments.zip":
            continue
        stem = p.stem
        meta = CHALLENGES.get(stem)
        if meta is None:
            raise SystemExit(f"unmapped asset: {p.name}")
        chain = ["attachments.zip", p.name]
        zinfo = inspect_zip(p, chain)
        entry = {
            "asset_name": p.name,
            "asset_path": f"assets/attachments/{p.name}",
            "release_tag": "attachments",
            "category": meta["category"],
            "name": meta["name"],
            "solved_count": meta["solved_count"],
            "size_bytes": p.stat().st_size,
            "sha256": sha256(p),
            "file_type": zinfo["file_type"],
            "is_archive": True,
            "archive_type": "zip",
            "nesting_depth": 2,
            "archive_chain": chain,
            "archive_entries": zinfo.get("archive_entries"),
            "uncompressed_size_bytes": zinfo.get("uncompressed_size_bytes"),
            "contains_nested_archives": zinfo.get("contains_nested_archives", False),
            "nested_archives": zinfo.get("nested_archives", []),
            "needs_password": zinfo["needs_password"],
            "password_hint": None,
            "extraction_status": zinfo["extraction_status"],
            "challenge_type": meta["challenge_type"],
            "type_reason": meta["type_reason"],
            "inner_files": zinfo.get("inner_files", []),
        }
        if "sub_challenges" in meta:
            entry["sub_challenges"] = meta["sub_challenges"]
            entry["solved_count_note"] = meta["solved_count_note"]
        assets.append(entry)

    # Questions in README that have no attachment in the release.
    asset_names = {a["name"] for a in assets}
    covered = set()
    for a in assets:
        if "sub_challenges" in a:
            for sc in a["sub_challenges"]:
                covered.add(sc["name"])
        else:
            covered.add(a["name"])
    missing = [q for q in questions if q["name"] not in covered]

    cat_qcounts = {}
    for q in questions:
        cat_qcounts[q["category"]] = cat_qcounts.get(q["category"], 0) + 1
    cat_acounts = {}
    for a in assets:
        cat_acounts[a["category"]] = cat_acounts.get(a["category"], 0) + 1

    summary = {
        "repo": "CTF-Archives/2025-CCB-CISCN-Quals",
        "release_tag": "attachments",
        "release_count": 1,
        "release_asset_count": 1,
        "downloaded_asset_count": 1,
        "downloaded_bytes": outer_path.stat().st_size,
        "downloaded_human": f"{outer_path.stat().st_size / (1024*1024):.2f} MiB",
        "nested_challenge_zip_count": len(assets),
        "nested_challenge_zip_bytes": sum(a["size_bytes"] for a in assets),
        "extracted_tree_bytes": sum(p.stat().st_size for p in EXTRACTED_DIR.rglob("*") if p.is_file()),
        "questions_in_readme": len(questions),
        "questions_covered_by_assets": len(covered),
        "questions_without_release_assets": len(missing),
        "category_question_counts": cat_qcounts,
        "category_asset_counts": cat_acounts,
        "challenge_type_counts": {
            "static": sum(1 for a in assets if a["challenge_type"] == "static"),
            "dynamic-container": sum(1 for a in assets if a["challenge_type"] == "dynamic-container"),
            "unknown": sum(1 for a in assets if a["challenge_type"] == "unknown"),
        },
        "needs_password_assets": [a["asset_name"] for a in assets if a["needs_password"]],
        "nested_archives_found": {
            a["asset_name"]: [n["path"] for n in a["nested_archives"]]
            for a in assets if a["nested_archives"]
        },
        "largest_assets": [
            {"asset_name": a["asset_name"], "size_bytes": a["size_bytes"], "size_human": f"{a['size_bytes']/(1024*1024):.2f} MiB"}
            for a in sorted(assets, key=lambda x: x["size_bytes"], reverse=True)[:5]
        ],
    }

    data = {
        "source": {
            "repo": "https://github.com/CTF-Archives/2025-CCB-CISCN-Quals",
            "release_url": "https://github.com/CTF-Archives/2025-CCB-CISCN-Quals/releases/tag/attachments",
            "readme": "README.md",
            "fetch_script": "fetch.sh",
        },
        "summary": summary,
        "assets": [outer_entry] + assets,
        "questions_without_assets": [
            {**q, "reason": "No attachment for this challenge in the release (likely dynamic-only or platform-provided instance)."}
            for q in missing
        ],
    }

    (HERE / "triage.json").write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    # Markdown report
    lines = []
    lines.append("# 2025 CISCN 初赛（Quals）Triage\n")
    lines.append("数据来源：`CTF-Archives/2025-CCB-CISCN-Quals`，release tag `attachments`。\n")
    lines.append("## 汇总\n")
    lines.append(f"- Release 数：{summary['release_count']}；release asset 数：{summary['release_asset_count']}（`attachments.zip`，{summary['downloaded_bytes']} bytes / {summary['downloaded_human']}）")
    lines.append(f"- 下载总量：{summary['downloaded_bytes']} bytes（{summary['downloaded_human']}），未重复拉取同一文件")
    lines.append(f"- 外层 zip 内嵌套题目附件：{summary['nested_challenge_zip_count']} 个 zip，合计 {summary['nested_challenge_zip_bytes']} bytes")
    lines.append(f"- 解压后的检查目录（gitignored）：{summary['extracted_tree_bytes']} bytes")
    lines.append(f"- README 题目总数：{summary['questions_in_readme']}；有附件覆盖：{summary['questions_covered_by_assets']}；无附件：{summary['questions_without_release_assets']}")
    lines.append("- README 各类题数：" + "，".join(f"{k} {v}" for k, v in cat_qcounts.items()))
    lines.append("- 附件各类数量：" + "，".join(f"{k} {v}" for k, v in cat_acounts.items()))
    lines.append(f"- 题型推断（按 17 个题目附件）：static {summary['challenge_type_counts']['static']}，dynamic-container {summary['challenge_type_counts']['dynamic-container']}，unknown {summary['challenge_type_counts']['unknown']}")
    lines.append(f"- 需要密码的附件：{len(summary['needs_password_assets'])} 个" + ("（全部可正常解压，无加密条目）" if not summary['needs_password_assets'] else ""))
    lines.append("")

    lines.append("## 附件逐项 Triage\n")
    lines.append("| 类别 | 题名 | 解出数 | 附件名 | 大小 (bytes) | file/magic | 题型 | 压缩/嵌套 | 需要密码 |")
    lines.append("|---|---|---:|---|---:|---|---|---|---|")
    for a in assets:
        nested_desc = []
        if a["nested_archives"]:
            for n in a["nested_archives"]:
                extra = ""
                if n.get("nested_jar_count"):
                    extra = f"（含 {n['nested_jar_count']} 个嵌套 jar）"
                elif n.get("embedded_files"):
                    extra = "（内嵌 " + ", ".join(f["path"] for f in n["embedded_files"]) + "）"
                nested_desc.append(f"{n['path']} [{n['archive_type']}]{extra}")
        nested_txt = "；".join(nested_desc) if nested_desc else "无额外归档"
        pw = "是" if a["needs_password"] else "否"
        lines.append(
            f"| {a['category']} | {a['name']} | {a['solved_count']} | `{a['asset_name']}` | "
            f"{a['size_bytes']} | {a['file_type']} | {a['challenge_type']} | {nested_txt} | {pw} |"
        )
    lines.append("")

    lines.append("## 嵌套归档明细\n")
    lines.append("- `attachments.zip`（nesting_depth=1）→ 17 个题目 zip（nesting_depth=2），原始文件名保留在 `assets/attachments/`。")
    for a in assets:
        if a["nested_archives"]:
            lines.append(f"- `{a['asset_name']}` 内：")
            for n in a["nested_archives"]:
                lines.append(f"  - `{n['path']}`：{n['archive_type']}，{n['size_bytes']} bytes，nesting_depth={n['nesting_depth']}，needs_password={n['needs_password']}")
    lines.append("")

    lines.append("## 需要动态容器的题\n")
    for a in assets:
        if a["challenge_type"] == "dynamic-container":
            lines.append(f"- `{a['name']}`（{a['category']}，solved {a['solved_count']}）：{a['type_reason']}")
    lines.append("")

    lines.append("## 静态题\n")
    for a in assets:
        if a["challenge_type"] == "static":
            lines.append(f"- `{a['name']}`（{a['category']}，solved {a['solved_count']}）：{a['type_reason']}")
    lines.append("")

    lines.append("## 异常大附件（Top 5）\n")
    for a in summary["largest_assets"]:
        lines.append(f"- `{a['asset_name']}`：{a['size_bytes']} bytes（{a['size_human']}）")
    lines.append("")

    lines.append("## README 中存在但 Release 无独立附件的题\n")
    for q in missing:
        lines.append(f"- {q['category']} / {q['name']} | solved {q['solved_count']}")
    lines.append("")
    lines.append("> 说明：`SnakeBackdoor.zip` 单附件覆盖 `SnakeBackdoor-1` ~ `SnakeBackdoor-6`，子题解出数见 `triage.json` 的 `sub_challenges`。")
    lines.append("")
    (HERE / "TRIAGE.md").write_text("\n".join(lines), encoding="utf-8")
    print("wrote", HERE / "triage.json")
    print("wrote", HERE / "TRIAGE.md")


if __name__ == "__main__":
    main()
