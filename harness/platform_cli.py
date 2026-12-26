#!/usr/bin/env python3
"""Platform operations CLI for the CTF harness (stdlib only, JSON stdout).

This module implements the *platform interaction* layer used by a long-lived
``platform-ops`` pi session.  It never talks to a specific competition
platform: every URL/method/field mapping lives in a configurable adapter at
``state/platform/adapter.json``.  Credentials (cookies) live only under
``state/platform/`` with directory 0700 / file 0600 and are redacted from all
stdout/stderr/audit/discovery artifacts.

Groups / commands:
  doctor | status
  cookie status|import|clear
  adapter show|set|import
  probe (or discover) --url URL | --har FILE
  challenges list|pull
  container (or targets) request|status|release
  submit
  submit-pending
  sync

All commands print a single JSON document to stdout.  Credential values are
never included in output, errors, audit logs, saved discovery pages or adapter
files.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import html.parser
import io
import json
import os
import re
import shlex
import shutil
import socket
import stat
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

HARNESS_DIR = Path(__file__).resolve().parent
if str(HARNESS_DIR) not in sys.path:
    sys.path.insert(0, str(HARNESS_DIR))

import common  # noqa: E402

VERSION = 1
HTTP_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
DEFAULT_UA = "ciscn-platform-ops/1.0"
DEFAULT_AUTH_FAILURE_STATUSES = (401, 403)
DEFAULT_CHALLENGE_PATTERN = re.compile(
    r"(?i)(captcha|recaptcha|hcaptcha|验证码|two[\s_-]*factor|2fa|one[\s-]*time|otp|"
    r"请登录|登录已过期|session expired|login required|please sign in|扫码登录)"
)
DEFAULT_HOST_PORT_RE = re.compile(
    r"(?:(?P<scheme>[a-zA-Z][a-zA-Z0-9+.-]*)://)?"
    r"(?:\[(?P<ipv6>[0-9a-fA-F:]+)\]|(?P<host>[A-Za-z0-9][A-Za-z0-9_.-]*))"
    r":(?P<port>\d{2,5})"
)
SECRET_KEYS = {
    "cookie",
    "cookies",
    "raw_cookie",
    "cookie_value",
    "cookie_header",
    "set-cookie",
}
CSRF_NAME_RE = re.compile(r"(?i)(csrf|xsrf|authenticity|_token|token)")
CSRF_HEADER_RE = re.compile(r"(?i)\b(X-[A-Za-z0-9-]*(?:csrf|xsrf|token)[A-Za-z0-9-]*)\b")
PARAM_TOKEN_RE = re.compile(
    r"\b(challenge_id|challengeId|challengeID|container_id|containerId|target_id|targetId|"
    r"sub_id|subId|flag|csrf_token|csrfToken|token|host|port|team_id|teamId|hypothesis)\b"
)
STATIC_EXT_RE = re.compile(
    r"(?i)\.(?:js|mjs|css|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|map|mp4|webm|pdf)$"
)
KEYWORDS = (
    "flag",
    "submit",
    "container",
    "target",
    "challenge",
    "attach",
    "download",
    "login",
    "csrf",
    "token",
    "api",
    "instance",
    "release",
)


# ---------------------------------------------------------------------------
# Errors / redaction / small helpers
# ---------------------------------------------------------------------------


class PlatformError(Exception):
    def __init__(self, code: str, message: str, **details: Any):
        super().__init__(message)
        self.code = code
        self.message = message
        self.details = details

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"code": self.code, "message": self.message}
        if self.details:
            payload["details"] = self.details
        return payload


class Redactor:
    """Replaces known secret values + credential-looking header lines."""

    HEADER_RE = re.compile(
        r"(?i)\b(set-cookie|cookie|authorization|proxy-authorization|x-csrf-token|x-xsrf-token)"
        r"\s*[:=]\s*[^\r\n]+"
    )
    QUERY_RE = re.compile(
        r"(?i)([?&](?:token|csrf|csrf_token|xsrf|session|sessionid|auth|key|password)=)([^&\s]+)"
    )

    def __init__(self) -> None:
        self.secrets: set[str] = set()

    def add_secret(self, value: Any) -> None:
        if value is None:
            return
        s = str(value)
        if len(s) >= 4:
            self.secrets.add(s)

    def add_cookie_header(self, header: str) -> None:
        if not header:
            return
        self.add_secret(header)
        for part in header.split(";"):
            if "=" in part:
                _name, val = part.split("=", 1)
                self.add_secret(val.strip())

    def add_credentials(self, creds: dict[str, Any] | None) -> None:
        for c in (creds or {}).get("cookies") or []:
            if isinstance(c, dict):
                self.add_secret(c.get("value"))
                self.add_secret(c.get("raw"))
        for header in (creds or {}).get("raw_headers") or []:
            self.add_cookie_header(str(header))

    def redact_text(self, text: str) -> str:
        if not isinstance(text, str) or not text:
            return text
        out = self.HEADER_RE.sub(lambda m: f"{m.group(1)}: [REDACTED]", text)
        out = self.QUERY_RE.sub(lambda m: f"{m.group(1)}[REDACTED]", out)
        for secret in sorted(self.secrets, key=len, reverse=True):
            if secret:
                out = out.replace(secret, "[REDACTED]")
        return out

    def redact_obj(self, obj: Any) -> Any:
        if isinstance(obj, str):
            return self.redact_text(obj)
        if isinstance(obj, list):
            return [self.redact_obj(x) for x in obj]
        if isinstance(obj, tuple):
            return [self.redact_obj(x) for x in obj]
        if isinstance(obj, dict):
            return {k: self.redact_obj(v) for k, v in obj.items()}
        return obj


_REDACTOR = Redactor()


def _emit(obj: Any, code: int = 0) -> int:
    safe = _REDACTOR.redact_obj(obj)
    print(json.dumps(safe, ensure_ascii=False, indent=2, default=str))
    return code


def _now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def _now_ts() -> float:
    return time.time()


def _mkdir_secure(path: Path, mode: int = 0o700) -> None:
    path.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        os.chmod(path, mode)


def _write_secure_json(path: Path, data: Any, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        os.chmod(path.parent, 0o700)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2, sort_keys=True)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, path)
        with contextlib.suppress(OSError):
            os.chmod(path, mode)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp_name)


def _write_secure_bytes(path: Path, data: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, path)
        with contextlib.suppress(OSError):
            os.chmod(path, mode)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp_name)


def _read_json_file(path: Path, default: Any = None) -> Any:
    if not path.exists():
        return default
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def _safe_filename(name: str, fallback: str = "attachment.bin") -> str:
    base = Path(str(name or "")).name
    base = re.sub(r"[^A-Za-z0-9_.-]", "_", base).strip("._")
    if not base or base in (".", ".."):
        base = fallback
    return base[:160]


def _normalize_difficulty(value: Any) -> str:
    s = str(value or "").strip().lower()
    if s in common.DIFFICULTIES:
        return s
    for d in ("easy", "medium", "hard", "triage"):
        if d in s:
            return d
    return "triage"


def _normalize_expiry(value: Any) -> str | None:
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        ts = float(value)
        if ts <= 0:
            return None
        if ts > 1e12:
            ts = ts / 1000.0
        return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="seconds")
    s = str(value).strip()
    if not s:
        return None
    if re.fullmatch(r"-?\d+(?:\.\d+)?", s):
        return _normalize_expiry(float(s))
    try:
        iso = s[:-1] + "+00:00" if s.endswith("Z") else s
        dt = datetime.fromisoformat(iso)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.isoformat(timespec="seconds")
    except Exception:
        return s


def _parse_time(value: Any) -> float | None:
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        ts = float(value)
        if ts <= 0:
            return None
        return ts / 1000.0 if ts > 1e12 else ts
    s = str(value).strip()
    if not s:
        return None
    if re.fullmatch(r"-?\d+(?:\.\d+)?", s):
        return _parse_time(float(s))
    try:
        iso = s[:-1] + "+00:00" if s.endswith("Z") else s
        dt = datetime.fromisoformat(iso)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except Exception:
        return None


def _cookie_expired(cookie: dict[str, Any], now: float | None = None) -> bool:
    exp = _parse_time(cookie.get("expires_at") or cookie.get("expires"))
    if exp is None:
        return False
    return exp <= (now if now is not None else _now_ts())


def _json_path(obj: Any, path: Any, default: Any = None) -> Any:
    if path is None or path == "":
        return obj
    if isinstance(path, (list, tuple)):
        tokens = list(path)
    else:
        tokens = []
        for m in re.finditer(r"([^.\[\]]+)|\[(\d+)\]", str(path)):
            if m.group(1) is not None:
                tokens.append(m.group(1))
            else:
                tokens.append(int(m.group(2)))
    cur = obj
    for tok in tokens:
        if isinstance(cur, dict):
            if tok in cur:
                cur = cur[tok]
            elif isinstance(tok, int) and str(tok) in cur:
                cur = cur[str(tok)]
            else:
                return default
        elif isinstance(cur, list):
            try:
                cur = cur[int(tok)]
            except Exception:
                return default
        else:
            return default
    return cur


def _render_template(text: str, variables: dict[str, Any], *, quote: bool = False) -> str:
    def repl(m: re.Match[str]) -> str:
        key = m.group(1)
        if key not in variables:
            raise PlatformError(
                "missing_template_variable",
                f"template variable missing: {key}",
                variable=key,
            )
        val = str(variables[key])
        return urllib.parse.quote(val, safe="") if quote else val

    return re.sub(r"\{([A-Za-z0-9_]+)\}", repl, str(text))


def _append_query(url: str, params: dict[str, Any]) -> str:
    if not params:
        return url
    parsed = urllib.parse.urlsplit(url)
    existing = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    existing.extend((k, "" if v is None else str(v)) for k, v in params.items())
    query = urllib.parse.urlencode(existing, doseq=True)
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path, query, parsed.fragment))


def _origin(url: str) -> tuple[str, str]:
    p = urllib.parse.urlsplit(url)
    return (p.scheme.lower(), p.netloc.lower())


def _path_of_url(url: str, include_query: bool = True) -> str:
    p = urllib.parse.urlsplit(url)
    path = p.path or "/"
    if include_query and p.query:
        path += "?" + p.query
    return path


def _parse_qs_names(query: str) -> list[str]:
    if not query:
        return []
    out: list[str] = []
    for k, _v in urllib.parse.parse_qsl(query, keep_blank_values=True):
        if k and k not in out:
            out.append(k)
    return out


def _op_keywords(path: str) -> list[str]:
    low = str(path or "").lower()
    return [k for k in KEYWORDS if k in low]


# ---------------------------------------------------------------------------
# Config / platform paths
# ---------------------------------------------------------------------------


def platform_dir(cfg: dict[str, Any]) -> Path:
    p = (cfg.get("platform") or {}) if isinstance(cfg.get("platform"), dict) else {}
    raw = p.get("dir")
    if raw:
        return common.resolve_path(cfg, str(raw))
    return common.path_cfg(cfg, "state_dir") / "platform"


def platform_settings(cfg: dict[str, Any]) -> dict[str, Any]:
    p = (cfg.get("platform") or {}) if isinstance(cfg.get("platform"), dict) else {}
    return {
        "dir": platform_dir(cfg),
        "timeout_sec": float(p.get("timeout_sec", 15)),
        "retries": max(0, int(p.get("retries", 0))),
        "discover_max_body_chars": max(1000, int(p.get("discover_max_body_chars", 200000))),
        "response_excerpt_chars": max(100, int(p.get("response_excerpt_chars", 600))),
        "probe_fetch_scripts": bool(p.get("probe_fetch_scripts", True)),
        "probe_max_scripts": max(0, int(p.get("probe_max_scripts", 8))),
        "probe_max_script_chars": max(1000, int(p.get("probe_max_script_chars", 200000))),
        "max_attachment_bytes": max(1024, int(p.get("max_attachment_bytes", 50 * 1024 * 1024))),
        "max_response_bytes": max(4096, int(p.get("max_response_bytes", 8 * 1024 * 1024))),
    }


def ensure_platform_dirs(cfg: dict[str, Any]) -> Path:
    pdir = platform_dir(cfg)
    _mkdir_secure(pdir, 0o700)
    for sub in ("discover",):
        _mkdir_secure(pdir / sub, 0o700)
    return pdir


def credentials_path(cfg: dict[str, Any]) -> Path:
    return platform_dir(cfg) / "cookies.json"


def adapter_path(cfg: dict[str, Any]) -> Path:
    return platform_dir(cfg) / "adapter.json"


def containers_path(cfg: dict[str, Any]) -> Path:
    return platform_dir(cfg) / "containers.json"


def submissions_path(cfg: dict[str, Any]) -> Path:
    return platform_dir(cfg) / "submissions.json"


def actions_path(cfg: dict[str, Any]) -> Path:
    return platform_dir(cfg) / "actions.jsonl"


def challenges_store_path(cfg: dict[str, Any]) -> Path:
    return platform_dir(cfg) / "challenges.json"


def _audit(cfg: dict[str, Any], action: str, ok: bool, **fields: Any) -> None:
    pdir = ensure_platform_dirs(cfg)
    record: dict[str, Any] = {"ts": _now_iso(), "action": action, "ok": bool(ok)}
    record.update(fields)
    record = _REDACTOR.redact_obj(record)
    path = pdir / "actions.jsonl"
    created = not path.exists()
    common.append_jsonl(path, record)
    with contextlib.suppress(OSError):
        os.chmod(path, 0o600)


# ---------------------------------------------------------------------------
# Cookie credential store (state/platform/cookies.json, 0600)
# ---------------------------------------------------------------------------


def _dedupe_cookies(cookies: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: dict[tuple[str, str, str], dict[str, Any]] = {}
    order: list[tuple[str, str, str]] = []
    for c in cookies:
        if not isinstance(c, dict):
            continue
        name = str(c.get("name") or "").strip()
        if not name:
            continue
        value = c.get("value")
        value = "" if value is None else str(value)
        domain = str(c.get("domain") or "").strip().lower()
        path = str(c.get("path") or "/") or "/"
        item = {
            "name": name,
            "value": value,
            "domain": domain,
            "path": path,
            "expires_at": _normalize_expiry(c.get("expires_at") or c.get("expires")),
            "secure": bool(c.get("secure", False)),
            "http_only": bool(c.get("http_only", c.get("httpOnly", False))),
        }
        key = (name, domain, path)
        if key not in out:
            order.append(key)
        out[key] = item
    return [out[k] for k in order]


def parse_cookie_header(text: str, *, domain: str = "") -> list[dict[str, Any]]:
    cookies: list[dict[str, Any]] = []
    for raw_line in str(text or "").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        line = re.sub(r"(?i)^cookie\s*:\s*", "", line)
        # Skip obviously non-cookie header lines from multi-line browser exports.
        if "=" not in line and ";" not in line:
            continue
        if re.match(r"(?i)^(host|user-agent|accept|accept-language|content-type|origin|referer)\s*:", line):
            continue
        for part in line.split(";"):
            part = part.strip()
            if not part or "=" not in part:
                continue
            name, value = part.split("=", 1)
            name = name.strip()
            if not name:
                continue
            if name.lower() in ("path", "domain", "expires", "max-age", "secure", "samesite", "httponly"):
                continue
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
                value = value[1:-1]
            cookies.append(
                {
                    "name": name,
                    "value": value,
                    "domain": domain,
                    "path": "/",
                    "expires_at": None,
                    "secure": False,
                    "http_only": False,
                }
            )
    return _dedupe_cookies(cookies)


def parse_cookie_json(text: str, *, domain: str = "") -> list[dict[str, Any]]:
    data = json.loads(text)
    items: list[Any]
    if isinstance(data, list):
        items = data
    elif isinstance(data, dict) and isinstance(data.get("cookies"), list):
        items = data["cookies"]
    elif isinstance(data, dict) and "name" in data and "value" in data:
        items = [data]
    elif isinstance(data, dict) and all(not isinstance(v, (dict, list)) for v in data.values()):
        items = [{"name": k, "value": v} for k, v in data.items()]
    else:
        raise ValueError("unsupported cookie JSON structure")
    cookies: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        name = item.get("name", item.get("Name"))
        if not name:
            continue
        value = item.get("value", item.get("Value", ""))
        dom = item.get("domain", item.get("Domain")) or domain or ""
        exp = (
            item.get("expires_at")
            if "expires_at" in item
            else item.get("expires")
            if "expires" in item
            else item.get("expirationDate")
            if "expirationDate" in item
            else item.get("Expires")
        )
        cookies.append(
            {
                "name": str(name),
                "value": "" if value is None else str(value),
                "domain": str(dom).strip().lower(),
                "path": str(item.get("path", item.get("Path", "/")) or "/"),
                "expires_at": _normalize_expiry(exp),
                "secure": bool(item.get("secure", item.get("Secure", False))),
                "http_only": bool(
                    item.get("httpOnly", item.get("http_only", item.get("HttpOnly", False)))
                ),
            }
        )
    return _dedupe_cookies(cookies)


def parse_cookie_netscape(text: str, *, domain: str = "") -> list[dict[str, Any]]:
    cookies: list[dict[str, Any]] = []
    for raw_line in str(text or "").splitlines():
        line = raw_line.rstrip("\r\n")
        if not line.strip():
            continue
        http_only = False
        if line.startswith("#HttpOnly_"):
            line = line[len("#HttpOnly_") :]
            http_only = True
        elif line.lstrip().startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) < 7:
            continue
        dom, _flag, cpath, secure, expiry, name, value = parts[:7]
        if domain and not dom:
            dom = domain
        cookies.append(
            {
                "name": name,
                "value": value,
                "domain": (dom or domain or "").strip().lower(),
                "path": cpath or "/",
                "expires_at": _normalize_expiry(expiry),
                "secure": str(secure).strip().upper() == "TRUE",
                "http_only": http_only,
            }
        )
    return _dedupe_cookies(cookies)


def load_credentials(cfg: dict[str, Any], *, tolerant: bool = False) -> dict[str, Any]:
    path = credentials_path(cfg)
    empty = {"version": VERSION, "updated_at": None, "cookies": [], "source_format": None}
    if not path.exists():
        return empty
    try:
        data = _read_json_file(path, empty)
        if not isinstance(data, dict):
            raise ValueError("cookie store is not an object")
        cookies = data.get("cookies")
        if not isinstance(cookies, list):
            raise ValueError("cookie store missing cookies list")
        data["cookies"] = [c for c in cookies if isinstance(c, dict)]
        return data
    except Exception as exc:
        if tolerant:
            empty["error"] = str(exc)
            return empty
        raise PlatformError(
            "credentials_invalid",
            f"cookie store is invalid: {path}",
            reason=str(exc),
        ) from exc


def _register_credentials(creds: dict[str, Any] | None) -> None:
    _REDACTOR.add_credentials(creds)


def save_credentials(
    cfg: dict[str, Any],
    cookies: list[dict[str, Any]],
    *,
    source_format: str,
    raw_headers: list[str] | None = None,
) -> dict[str, Any]:
    pdir = ensure_platform_dirs(cfg)
    cleaned = _dedupe_cookies(cookies)
    data = {
        "version": VERSION,
        "updated_at": _now_iso(),
        "source_format": source_format,
        "cookies": cleaned,
    }
    if raw_headers:
        data["raw_headers"] = raw_headers
    _write_secure_json(credentials_path(cfg), data, 0o600)
    with contextlib.suppress(OSError):
        os.chmod(pdir, 0o700)
    _register_credentials(data)
    return data


def credentials_summary(cfg: dict[str, Any]) -> dict[str, Any]:
    path = credentials_path(cfg)
    raw = load_credentials(cfg, tolerant=True)
    _register_credentials(raw)
    cookies = raw.get("cookies") or []
    now = _now_ts()
    items = []
    for c in cookies:
        value = str(c.get("value") or "")
        items.append(
            {
                "name": c.get("name"),
                "domain": c.get("domain") or None,
                "path": c.get("path") or "/",
                "value_len": len(value),
                "expires_at": c.get("expires_at"),
                "expired": _cookie_expired(c, now),
                "secure": bool(c.get("secure")),
                "http_only": bool(c.get("http_only")),
            }
        )
    file_mode = None
    file_mode_ok = False
    if path.exists():
        with contextlib.suppress(OSError):
            file_mode = oct(stat.S_IMODE(path.stat().st_mode))
            file_mode_ok = stat.S_IMODE(path.stat().st_mode) == 0o600
    pdir = platform_dir(cfg)
    dir_mode = None
    dir_mode_ok = False
    if pdir.exists():
        with contextlib.suppress(OSError):
            dir_mode = oct(stat.S_IMODE(pdir.stat().st_mode))
            dir_mode_ok = stat.S_IMODE(pdir.stat().st_mode) & 0o077 == 0
    out = {
        "configured": bool(cookies),
        "path": str(path),
        "exists": path.exists(),
        "file_mode": file_mode,
        "file_mode_ok": file_mode_ok,
        "dir_mode": dir_mode,
        "dir_mode_ok": dir_mode_ok,
        "count": len(cookies),
        "expired_count": sum(1 for x in items if x["expired"]),
        "total_value_len": sum(x["value_len"] for x in items),
        "cookies": items,
        "raw_header_present": bool(raw.get("raw_headers")),
    }
    if raw.get("error"):
        out["error"] = raw["error"]
    return out


# ---------------------------------------------------------------------------
# Adapter store + validation
# ---------------------------------------------------------------------------


def _find_secret_fields(obj: Any, path: str = "") -> list[str]:
    found: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            key = str(k)
            low = key.lower()
            cur = f"{path}.{key}" if path else key
            if low in SECRET_KEYS and v not in (None, "", [], {}):
                found.append(cur)
            if isinstance(v, (dict, list)):
                found.extend(_find_secret_fields(v, cur))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            if isinstance(v, (dict, list)):
                found.extend(_find_secret_fields(v, f"{path}[{i}]"))
    return found


def validate_adapter(adapter: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(adapter, dict):
        return ["adapter must be a JSON object"]
    base = adapter.get("base_url")
    if not isinstance(base, str) or not re.match(r"^https?://[^/\s]+", base):
        errors.append("base_url must be an http(s) URL (e.g. https://platform.example)")
    ops = adapter.get("operations")
    if not isinstance(ops, dict) or not ops:
        errors.append("operations must be a non-empty object")
    else:
        for name, op in ops.items():
            if not isinstance(op, dict):
                errors.append(f"operation {name!r} must be an object")
                continue
            method = str(op.get("method", "GET")).upper()
            if method not in HTTP_METHODS:
                errors.append(f"operation {name!r} has invalid method {method!r}")
            if not isinstance(op.get("path"), str) or not str(op.get("path")).strip():
                errors.append(f"operation {name!r} requires a non-empty path")
            params = op.get("params")
            if params is not None:
                if not isinstance(params, dict):
                    errors.append(f"operation {name!r} params must be an object")
                else:
                    loc = str(params.get("location", "none")).lower()
                    if loc not in ("json", "form", "query", "path", "none"):
                        errors.append(f"operation {name!r} has invalid params.location {loc!r}")
                    fields = params.get("fields")
                    if fields is not None and not isinstance(fields, dict):
                        errors.append(f"operation {name!r} params.fields must be an object")
            success = op.get("success")
            if success is not None and not isinstance(success, dict):
                errors.append(f"operation {name!r} success must be an object")
            if "result" in op and not isinstance(op["result"], dict):
                errors.append(f"operation {name!r} result must be an object")
    auth = adapter.get("auth")
    if auth is not None and not isinstance(auth, dict):
        errors.append("auth must be an object")
    if isinstance(auth, dict):
        headers = auth.get("headers")
        if headers is not None and not isinstance(headers, dict):
            errors.append("auth.headers must be an object")
        csrf = auth.get("csrf")
        if csrf is not None:
            if not isinstance(csrf, dict):
                errors.append("auth.csrf must be an object")
            else:
                if "header" in csrf and not isinstance(csrf.get("header"), str):
                    errors.append("auth.csrf.header must be a string")
                fetch = csrf.get("fetch")
                if fetch is not None and not isinstance(fetch, dict):
                    errors.append("auth.csrf.fetch must be an object")
                extract = csrf.get("extract") or (fetch or {}).get("extract") if isinstance(fetch, dict) else csrf.get("extract")
                if csrf.get("enabled", True) and not extract:
                    errors.append("auth.csrf requires an extract rule (or fetch.extract)")
    defaults = adapter.get("defaults")
    if defaults is not None:
        if not isinstance(defaults, dict):
            errors.append("defaults must be an object")
        elif "headers" in defaults and not isinstance(defaults.get("headers"), dict):
            errors.append("defaults.headers must be an object")
    secret_fields = _find_secret_fields(adapter)
    if secret_fields:
        errors.append(
            "adapter must not contain cookie/credential values; remove fields: "
            + ", ".join(secret_fields[:8])
        )
    return errors


def load_adapter(cfg: dict[str, Any], *, required: bool = False, validate: bool = True) -> dict[str, Any] | None:
    path = adapter_path(cfg)
    if not path.exists():
        if required:
            raise PlatformError(
                "adapter_not_configured",
                f"adapter not configured: {path}",
                hint="run: python3 harness/platform_cli.py adapter import --file <adapter.json>",
            )
        return None
    try:
        data = _read_json_file(path)
    except Exception as exc:
        raise PlatformError("adapter_invalid_json", f"adapter JSON parse failed: {path}", reason=str(exc)) from exc
    if validate:
        errors = validate_adapter(data)
        if errors:
            raise PlatformError("adapter_invalid", "adapter validation failed", errors=errors)
    return data if isinstance(data, dict) else None


def _adapter_summary(adapter: dict[str, Any] | None, cfg: dict[str, Any]) -> dict[str, Any]:
    path = adapter_path(cfg)
    if adapter is None:
        return {"configured": False, "path": str(path), "valid": False, "operations": []}
    errors = validate_adapter(adapter)
    ops = adapter.get("operations") if isinstance(adapter.get("operations"), dict) else {}
    return {
        "configured": True,
        "path": str(path),
        "valid": not errors,
        "errors": errors,
        "base_url": adapter.get("base_url"),
        "allow_auto_submit": bool(adapter.get("allow_auto_submit", False)),
        "operations": [
            {
                "name": name,
                "method": str((op or {}).get("method", "GET")).upper(),
                "path": (op or {}).get("path"),
            }
            for name, op in sorted(ops.items())
            if isinstance(op, dict)
        ],
        "csrf_enabled": bool(
            ((adapter.get("auth") or {}).get("csrf") or {}).get("enabled", False)
        )
        if isinstance(adapter.get("auth"), dict)
        else False,
    }


def _mask_secret_keys(obj: Any) -> Any:
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if str(k).lower() in SECRET_KEYS and v not in (None, "", [], {}):
                out[k] = "[REDACTED]"
            else:
                out[k] = _mask_secret_keys(v)
        return out
    if isinstance(obj, list):
        return [_mask_secret_keys(x) for x in obj]
    return obj


# ---------------------------------------------------------------------------
# HTTP layer (urllib, bounded timeout/retries, CSRF refresh, redaction)
# ---------------------------------------------------------------------------


@dataclass
class HttpResponse:
    status: int
    headers: dict[str, str]
    body: bytes
    url: str
    method: str
    truncated: bool = False

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def json_data(self) -> Any:
        cache = getattr(self, "_json_cache", _UNSET)
        if cache is not _UNSET:
            return cache
        try:
            value: Any = json.loads(self.text)
        except Exception:
            value = _MISSING
        self._json_cache = value
        return value


class _Missing:
    pass


_MISSING = _Missing()
_UNSET = object()


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Strip Cookie/Authorization when a redirect crosses origins."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None:
            old_origin = _origin(req.full_url)
            new_origin = _origin(new.full_url)
            if old_origin != new_origin:
                for hdr in ("Cookie", "cookie", "Authorization", "authorization"):
                    new.remove_header(hdr)
        return new


class PlatformClient:
    def __init__(
        self,
        cfg: dict[str, Any],
        adapter: dict[str, Any],
        creds: dict[str, Any] | None = None,
        *,
        timeout: float | None = None,
        retries: int | None = None,
        allowed_cookie_hosts: set[str] | None = None,
    ):
        self.cfg = cfg
        self.adapter = adapter or {}
        self.creds = creds if creds is not None else load_credentials(cfg, tolerant=True)
        _register_credentials(self.creds)
        self.settings = platform_settings(cfg)
        self.timeout = float(timeout if timeout is not None else self.settings["timeout_sec"])
        self.retries = int(retries if retries is not None else self.settings["retries"])
        self.base_url = str(self.adapter.get("base_url") or "").rstrip("/")
        parsed = urllib.parse.urlsplit(self.base_url)
        self.base_host = (parsed.hostname or "").lower() or None
        self.extra_cookie_hosts = {h.lower() for h in (allowed_cookie_hosts or set()) if h}
        if self.base_host:
            self.extra_cookie_hosts.add(self.base_host)
        self.csrf_token: str | None = None
        self.max_response_bytes = int(self.settings["max_response_bytes"])
        self.opener = urllib.request.build_opener(_SafeRedirectHandler())
        self.default_headers: dict[str, str] = {
            "User-Agent": DEFAULT_UA,
            "Accept": "application/json, text/html, */*",
        }
        defaults = self.adapter.get("defaults") if isinstance(self.adapter.get("defaults"), dict) else {}
        for k, v in (defaults.get("headers") or {}).items():
            if isinstance(v, str):
                self.default_headers[str(k)] = v

    # -- URL / cookie helpers -------------------------------------------------
    def _build_url(self, path: str) -> str:
        p = str(path or "")
        if re.match(r"^https?://", p, re.I):
            return p
        if not self.base_url:
            raise PlatformError("adapter_base_url_missing", "adapter base_url is not configured")
        if not p:
            return self.base_url + "/"
        if p.startswith("?"):
            return self.base_url + "/" + p
        if not p.startswith("/"):
            p = "/" + p
        return self.base_url + p

    def _safe_url(self, url: str) -> str:
        return _REDACTOR.redact_text(url)

    def _is_same_origin(self, url: str, page_url: str) -> bool:
        return _origin(url) == _origin(page_url)

    def cookie_header_for(self, host: str | None) -> str:
        auth = self.adapter.get("auth") if isinstance(self.adapter.get("auth"), dict) else {}
        if auth.get("use_cookie", True) is False:
            return ""
        h = (host or "").lower()
        parts: list[str] = []
        seen: set[str] = set()
        for c in self.creds.get("cookies") or []:
            if not isinstance(c, dict) or _cookie_expired(c):
                continue
            name = str(c.get("name") or "")
            if not name or name in seen:
                continue
            val = "" if c.get("value") is None else str(c.get("value"))
            dom = str(c.get("domain") or "").lower().lstrip(".")
            if dom:
                if h == dom or h.endswith("." + dom):
                    parts.append(f"{name}={val}")
                    seen.add(name)
            else:
                if not h or h == self.base_host or h in self.extra_cookie_hosts:
                    parts.append(f"{name}={val}")
                    seen.add(name)
        return "; ".join(parts)

    def _render_auth_headers(self, headers: dict[str, str], token: str | None) -> dict[str, str]:
        auth = self.adapter.get("auth") if isinstance(self.adapter.get("auth"), dict) else {}
        out = dict(headers)
        for k, v in (auth.get("headers") or {}).items():
            if not isinstance(v, str):
                continue
            val = v.replace("{csrf_token}", token or "")
            out[str(k)] = val
        return out

    def _base_headers(
        self,
        url: str,
        *,
        include_cookie: bool = True,
        csrf_token: str | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> dict[str, str]:
        host = (urllib.parse.urlsplit(url).hostname or "").lower() or None
        headers = dict(self.default_headers)
        headers = self._render_auth_headers(headers, csrf_token)
        if include_cookie:
            ch = self.cookie_header_for(host)
            if ch:
                headers["Cookie"] = ch
                _REDACTOR.add_cookie_header(ch)
        if extra_headers:
            for k, v in extra_headers.items():
                headers[str(k)] = str(v)
        return headers

    def _capture_response_secrets(self, resp: HttpResponse) -> None:
        for k, v in resp.headers.items():
            if k.lower() == "set-cookie":
                for part in str(v).split(";"):
                    if "=" in part:
                        _n, val = part.split("=", 1)
                        _REDACTOR.add_secret(val.strip())

    def _raw_http(
        self,
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes | None,
        *,
        timeout: float | None = None,
        retries: int | None = None,
        max_bytes: int | None = None,
    ) -> HttpResponse:
        method = method.upper()
        timeout = self.timeout if timeout is None else float(timeout)
        retries = self.retries if retries is None else max(0, int(retries))
        cap = self.max_response_bytes if max_bytes is None else max(1024, int(max_bytes))
        last_exc: Exception | None = None
        for attempt in range(retries + 1):
            req = urllib.request.Request(url, data=body, headers=headers, method=method)
            try:
                with self.opener.open(req, timeout=timeout) as raw_resp:
                    data = raw_resp.read(cap + 1)
                    truncated = len(data) > cap
                    if truncated:
                        data = data[:cap]
                    status = int(getattr(raw_resp, "status", None) or raw_resp.getcode() or 200)
                    hdrs: dict[str, str] = {}
                    for k, v in raw_resp.headers.items():
                        hdrs[k.lower()] = v
                    resp = HttpResponse(
                        status=status,
                        headers=hdrs,
                        body=data,
                        url=url,
                        method=method,
                        truncated=truncated,
                    )
                    self._capture_response_secrets(resp)
                    return resp
            except urllib.error.HTTPError as exc:
                try:
                    data = exc.read(cap + 1)
                except Exception:
                    data = b""
                truncated = len(data) > cap
                if truncated:
                    data = data[:cap]
                hdrs = {}
                with contextlib.suppress(Exception):
                    for k, v in exc.headers.items():
                        hdrs[k.lower()] = v
                resp = HttpResponse(
                    status=int(exc.code),
                    headers=hdrs,
                    body=data,
                    url=url,
                    method=method,
                    truncated=truncated,
                )
                self._capture_response_secrets(resp)
                return resp
            except (urllib.error.URLError, TimeoutError, socket.timeout, ConnectionError, OSError) as exc:
                last_exc = exc
                if attempt < retries:
                    continue
                raise PlatformError(
                    "network_error",
                    f"{method} {self._safe_url(url)} failed: {_REDACTOR.redact_text(str(exc))}",
                    method=method,
                    url=self._safe_url(url),
                ) from exc
        raise PlatformError(
            "network_error",
            f"{method} {self._safe_url(url)} failed: {_REDACTOR.redact_text(str(last_exc or 'unknown'))}",
            method=method,
            url=self._safe_url(url),
        )

    # -- CSRF --------------------------------------------------------------
    def _csrf_config(self) -> dict[str, Any] | None:
        auth = self.adapter.get("auth") if isinstance(self.adapter.get("auth"), dict) else {}
        csrf = auth.get("csrf") if isinstance(auth.get("csrf"), dict) else None
        if not csrf or csrf.get("enabled", True) is False:
            return None
        return csrf

    def _extract_value(self, extract: Any, resp: HttpResponse) -> str | None:
        if extract is None:
            return None
        if isinstance(extract, str):
            s = extract.strip()
            if ":" in s:
                kind, rest = s.split(":", 1)
                kind = kind.lower().strip()
                if kind == "json":
                    return self._extract_value({"from": "json", "path": rest.strip()}, resp)
                if kind == "header":
                    return resp.headers.get(rest.strip().lower())
                if kind == "meta":
                    name, _, attr = rest.partition("@")
                    return self._extract_value(
                        {"from": "html", "mode": "meta", "name": name.strip(), "attr": attr.strip() or "content"},
                        resp,
                    )
                if kind == "input":
                    name, _, attr = rest.partition("@")
                    return self._extract_value(
                        {"from": "html", "mode": "input", "name": name.strip(), "attr": attr.strip() or "value"},
                        resp,
                    )
                if kind == "regex":
                    return self._extract_value({"from": "regex", "pattern": rest}, resp)
            # Bare path -> JSON path
            return self._extract_value({"from": "json", "path": s}, resp)
        if not isinstance(extract, dict):
            return None
        src = str(extract.get("from") or extract.get("type") or "").lower()
        if not src:
            if "pattern" in extract:
                src = "regex"
            elif "path" in extract:
                src = "json"
            elif "mode" in extract:
                src = "html"
            elif "name" in extract and "attr" not in extract:
                src = "header"
        if src == "json":
            data = resp.json_data()
            if data is _MISSING:
                return None
            val = _json_path(data, extract.get("path"))
            return None if val is None else str(val)
        if src == "header":
            val = resp.headers.get(str(extract.get("name") or "").lower())
            return None if val is None else str(val).strip()
        if src in ("html", "meta", "input", "selector"):
            mode = str(extract.get("mode") or ("input" if src == "input" else "meta"))
            if mode == "regex" or "pattern" in extract:
                return self._extract_value({"from": "regex", **extract}, resp)
            name = str(extract.get("name") or "")
            attr = str(extract.get("attr") or ("content" if mode == "meta" else "value"))
            parser = _TokenHTMLParser()
            try:
                parser.feed(resp.text)
            except Exception:
                return None
            candidates = parser.metas if mode == "meta" else parser.inputs
            for attrs in candidates:
                n = attrs.get("name") or attrs.get("property") or attrs.get("http-equiv") or ""
                if name and str(n).lower() != name.lower():
                    continue
                val = attrs.get(attr)
                if val:
                    return str(val).strip()
            return None
        if src == "regex":
            pattern = extract.get("pattern")
            if not pattern:
                return None
            flags = re.I if extract.get("ignore_case") else 0
            m = re.search(str(pattern), resp.text, flags)
            if not m:
                return None
            group = extract.get("group")
            try:
                if group is not None:
                    val = m.group(group)
                elif m.groups():
                    val = m.group(1)
                else:
                    val = m.group(0)
            except Exception:
                return None
            return None if val is None else str(val)
        return None

    def refresh_csrf(self, *, force: bool = False) -> str | None:
        if self.csrf_token and not force:
            return self.csrf_token
        csrf = self._csrf_config()
        if not csrf:
            return None
        fetch = csrf.get("fetch") if isinstance(csrf.get("fetch"), dict) else {}
        method = str(fetch.get("method") or "GET").upper()
        path = str(fetch.get("path") or csrf.get("path") or "/")
        extract = csrf.get("extract") or fetch.get("extract")
        if not extract:
            raise PlatformError("csrf_extract_not_configured", "auth.csrf requires an extract rule")
        url = self._build_url(
            _render_template(
                path,
                {},
                quote=False,
            )
        )
        headers = self._base_headers(url, include_cookie=True, csrf_token=None)
        resp = self._raw_http(method, url, headers, None, timeout=self.timeout, retries=self.retries)
        if resp.status >= 400:
            raise PlatformError(
                "csrf_fetch_failed",
                f"CSRF token fetch returned HTTP {resp.status}",
                status=resp.status,
                response=_response_excerpt(resp, self.settings["response_excerpt_chars"]),
            )
        token = self._extract_value(extract, resp)
        if not token:
            raise PlatformError(
                "csrf_token_not_found",
                "CSRF token not found in refresh response",
                status=resp.status,
                extract=extract,
                response=_response_excerpt(resp, self.settings["response_excerpt_chars"]),
            )
        self.csrf_token = token
        _REDACTOR.add_secret(token)
        return token

    # -- Operation request / response helpers -------------------------------
    def _get_op(self, name: str) -> dict[str, Any]:
        ops = self.adapter.get("operations") if isinstance(self.adapter.get("operations"), dict) else {}
        op = ops.get(name)
        if not isinstance(op, dict):
            raise PlatformError(
                "operation_not_configured",
                f"adapter operation not configured: {name}",
                operation=name,
            )
        return op

    def _render_params(self, op: dict[str, Any], variables: dict[str, Any]) -> dict[str, Any]:
        params_cfg = op.get("params") if isinstance(op.get("params"), dict) else {}
        location = str(params_cfg.get("location") or "none").lower()
        if location == "path":
            return {}
        fields = params_cfg.get("fields")
        if fields is None:
            # Default: send primitive operation variables as-is.
            out = {
                k: v
                for k, v in variables.items()
                if not str(k).startswith("_") and isinstance(v, (str, int, float, bool, type(None)))
            }
        else:
            out = {}
            for target, spec in fields.items():
                if isinstance(spec, str):
                    out[str(target)] = _render_template(spec, variables)
                elif isinstance(spec, (int, float, bool)) or spec is None:
                    out[str(target)] = spec
                elif isinstance(spec, dict):
                    if "var" in spec:
                        out[str(target)] = variables.get(str(spec["var"]), "")
                    elif "literal" in spec:
                        out[str(target)] = spec["literal"]
                    else:
                        out[str(target)] = spec
        static = params_cfg.get("static")
        if isinstance(static, dict):
            out.update(static)
        return out

    def request_operation(
        self,
        op_name: str,
        variables: dict[str, Any] | None = None,
        *,
        include_cookie: bool = True,
        extra_headers: dict[str, str] | None = None,
    ) -> tuple[HttpResponse, dict[str, Any]]:
        op = self._get_op(op_name)
        variables = dict(variables or {})
        method = str(op.get("method") or "GET").upper()
        if method not in HTTP_METHODS:
            raise PlatformError("invalid_method", f"invalid adapter method: {method}", operation=op_name)
        path_template = str(op.get("path") or "")
        path = _render_template(path_template, variables, quote=True)
        params_cfg = op.get("params") if isinstance(op.get("params"), dict) else {}
        location = str(params_cfg.get("location") or "none").lower()
        base_params = self._render_params(op, variables)
        csrf_cfg = self._csrf_config()
        needs_csrf = bool(
            csrf_cfg
            and op.get("csrf", True)
            and method not in ("GET", "HEAD", "OPTIONS")
        )
        if needs_csrf:
            token = self.refresh_csrf()
        else:
            token = self.csrf_token if csrf_cfg else None

        def attempt(token_value: str | None, refreshed: bool) -> tuple[HttpResponse, dict[str, Any]]:
            params = dict(base_params)
            if needs_csrf and csrf_cfg and csrf_cfg.get("field"):
                params[str(csrf_cfg["field"])] = token_value or ""
            url = self._build_url(path)
            headers = self._base_headers(
                url,
                include_cookie=include_cookie,
                csrf_token=token_value,
                extra_headers=extra_headers,
            )
            body: bytes | None = None
            if location == "query":
                url = _append_query(url, params)
            elif location == "form":
                body = urllib.parse.urlencode(params, doseq=True).encode("utf-8")
                headers["Content-Type"] = "application/x-www-form-urlencoded"
            elif location == "json":
                body = json.dumps(params, ensure_ascii=False).encode("utf-8")
                headers["Content-Type"] = "application/json"
            # location == "path" / "none": body stays empty
            if needs_csrf and csrf_cfg and csrf_cfg.get("header") and token_value:
                headers[str(csrf_cfg["header"])] = token_value
            resp = self._raw_http(method, url, headers, body, timeout=self.timeout, retries=self.retries)
            refresh_statuses = (
                csrf_cfg.get("refresh_on_status")
                if csrf_cfg and isinstance(csrf_cfg.get("refresh_on_status"), list)
                else None
            )
            if refresh_statuses is None:
                refresh_statuses = list(DEFAULT_AUTH_FAILURE_STATUSES)
            trigger = int(resp.status) in {int(x) for x in refresh_statuses if str(x).isdigit()} if refresh_statuses else False
            if not trigger and csrf_cfg and csrf_cfg.get("refresh_on_regex"):
                with contextlib.suppress(Exception):
                    trigger = bool(re.search(str(csrf_cfg["refresh_on_regex"]), resp.text, re.I))
            if trigger and needs_csrf and csrf_cfg and not refreshed:
                try:
                    new_token = self.refresh_csrf(force=True)
                except PlatformError as exc:
                    raise PlatformError(
                        "csrf_refresh_failed",
                        "CSRF token refresh failed after auth error",
                        original_status=resp.status,
                        refresh_error=exc.to_dict(),
                    ) from exc
                return attempt(new_token, True)
            meta = {
                "operation": op_name,
                "method": method,
                "url": self._safe_url(url),
                "status": resp.status,
                "csrf_refreshed": refreshed,
                "attempts": 2 if refreshed else 1,
            }
            return resp, meta

        return attempt(token if needs_csrf else None, False)

    def fetch_url(
        self,
        url_or_path: str,
        *,
        method: str = "GET",
        include_cookie: bool = True,
        headers: dict[str, str] | None = None,
        max_bytes: int | None = None,
    ) -> HttpResponse:
        url = self._build_url(url_or_path)
        hdrs = self._base_headers(url, include_cookie=include_cookie, csrf_token=None, extra_headers=headers)
        return self._raw_http(
            method.upper(),
            url,
            hdrs,
            None,
            timeout=self.timeout,
            retries=self.retries,
            max_bytes=max_bytes,
        )


def _response_excerpt(resp: HttpResponse, max_chars: int = 600) -> dict[str, Any]:
    text = resp.text
    truncated = len(text) > max_chars
    if truncated:
        text = text[:max_chars] + "...[truncated]"
    return {
        "status": resp.status,
        "content_type": resp.headers.get("content-type"),
        "truncated": truncated or bool(resp.truncated),
        "body": _REDACTOR.redact_text(text),
    }


def evaluate_success(op: dict[str, Any], resp: HttpResponse, max_chars: int = 600) -> tuple[bool, dict[str, Any]]:
    success = op.get("success") if isinstance(op.get("success"), dict) else None
    detail: dict[str, Any] = {"status": resp.status}
    ok = 200 <= int(resp.status) < 400
    if success is None:
        return ok, detail
    if "status_in" in success or "status" in success:
        raw = success.get("status_in", success.get("status"))
        allowed = [int(x) for x in raw] if isinstance(raw, (list, tuple, set)) else [int(raw)]
        if int(resp.status) not in allowed:
            ok = False
    elif int(resp.status) >= 400:
        ok = False
    if any(k in success for k in ("json_path", "json")):
        path = success.get("json_path", success.get("json"))
        data = resp.json_data()
        if data is _MISSING:
            raise PlatformError(
                "invalid_json_response",
                "platform response is not valid JSON",
                status=resp.status,
                content_type=resp.headers.get("content-type"),
                response=_response_excerpt(resp, max_chars),
            )
        actual = _json_path(data, path)
        detail["value"] = actual if isinstance(actual, (str, int, float, bool, type(None))) else str(actual)[:160]
        if "equals" in success and actual != success.get("equals"):
            ok = False
        if "not_equals" in success and actual == success.get("not_equals"):
            ok = False
        if "in" in success and isinstance(success.get("in"), list) and actual not in success.get("in"):
            ok = False
        if success.get("truthy") and not actual:
            ok = False
        if success.get("falsy") and actual:
            ok = False
    if "regex" in success:
        flags = re.I if success.get("ignore_case") else 0
        if not re.search(str(success["regex"]), resp.text, flags):
            ok = False
    return ok, detail


def parse_receipt(op: dict[str, Any], resp: HttpResponse, accepted: bool) -> dict[str, Any]:
    result_cfg = op.get("result") if isinstance(op.get("result"), dict) else {}
    data = resp.json_data()
    receipt: dict[str, Any] = {"accepted": bool(accepted), "http_status": resp.status}
    keys = ("message", "receipt_id", "status", "container_id", "host", "port", "host_port", "expires_at")
    if data is not _MISSING:
        for key in keys:
            path = result_cfg.get(key)
            if path:
                val = _json_path(data, path)
            else:
                val = _json_path(data, key) if isinstance(data, dict) else None
                if val is None and isinstance(data, dict):
                    for alt in (
                        {"message": ("msg", "error", "detail", "reason")}.get(key, ())
                    ):
                        if alt in data:
                            val = data[alt]
                            break
            if val is not None and isinstance(val, (str, int, float, bool)):
                receipt[key] = _REDACTOR.redact_text(str(val)) if isinstance(val, str) else val
            elif val is not None:
                receipt[key] = val
    if "message" not in receipt and not accepted:
        excerpt = _response_excerpt(resp, 240).get("body")
        if excerpt:
            receipt["message"] = _REDACTOR.redact_text(str(excerpt))
    return receipt


def _extract_host_port(data: Any, op: dict[str, Any], adapter: dict[str, Any], resp: HttpResponse) -> tuple[str | None, int | None, dict[str, Any]]:
    result_cfg = op.get("result") if isinstance(op.get("result"), dict) else {}
    host = None
    port: int | None = None
    host_path = result_cfg.get("host")
    port_path = result_cfg.get("port")
    if host_path:
        v = _json_path(data, host_path)
        if v not in (None, ""):
            host = str(v).strip()
    if port_path:
        v = _json_path(data, port_path)
        if v not in (None, ""):
            try:
                port = int(str(v).strip())
            except (TypeError, ValueError):
                port = None
    if host and port:
        return host, port, {"source": "fields"}

    combined_candidates: list[Any] = []
    for key in ("host_port", "address", "endpoint", "target", "url", "addr"):
        p = result_cfg.get(key)
        if p:
            combined_candidates.append(_json_path(data, p))
    if data is not _MISSING and isinstance(data, dict):
        for key in ("host_port", "address", "endpoint", "target", "url", "addr"):
            if key in data:
                combined_candidates.append(data.get(key))
    regex = op.get("host_port_regex") or adapter.get("host_port_regex")
    pat = re.compile(str(regex)) if regex else DEFAULT_HOST_PORT_RE
    for cand in combined_candidates:
        if cand is None:
            continue
        s = str(cand)
        if s.startswith("http://") or s.startswith("https://") or s.startswith("tcp://"):
            parsed = urllib.parse.urlsplit(s)
            if parsed.hostname and parsed.port:
                return parsed.hostname, int(parsed.port), {"source": "url", "raw": s}
        m = pat.search(s)
        if m:
            gd = m.groupdict()
            h = gd.get("host") or gd.get("ipv6") or (m.group(1) if m.groups() else None)
            p = gd.get("port") or (m.group(2) if m.group and m.lastindex and m.lastindex >= 2 else None)
            if h and p:
                try:
                    return str(h), int(p), {"source": "regex", "raw": s}
                except Exception:
                    pass
    # Last resort: search JSON text for a host:port token.
    text = resp.text
    with contextlib.suppress(Exception):
        text = json.dumps(data)
    for m in pat.finditer(text or ""):
        gd = m.groupdict()
        h = gd.get("host") or gd.get("ipv6")
        p = gd.get("port")
        if h and p:
            try:
                return str(h), int(p), {"source": "text_regex"}
            except Exception:
                pass
    return None, None, {}


# ---------------------------------------------------------------------------
# HTML discovery helpers (probe)
# ---------------------------------------------------------------------------


class _TokenHTMLParser(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.metas: list[dict[str, str]] = []
        self.inputs: list[dict[str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        d = {str(k).lower(): (v if v is not None else "") for k, v in attrs}
        if tag.lower() == "meta":
            self.metas.append(d)
        elif tag.lower() == "input":
            self.inputs.append(d)


class _PageParser(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[dict[str, Any]] = []
        self.scripts: list[str] = []
        self.styles: list[str] = []
        self.links: list[str] = []
        self.metas: list[dict[str, str]] = []
        self.inline_js: list[str] = []
        self.title: str = ""
        self._current_form: dict[str, Any] | None = None
        self._in_script = False
        self._script_buf: list[str] = []
        self._in_title = False
        self._title_buf: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        d = {str(k).lower(): (v if v is not None else "") for k, v in attrs}
        if tag == "form":
            form = {
                "action": d.get("action") or d.get("data-action") or "",
                "method": str(d.get("method") or "GET").upper(),
                "enctype": d.get("enctype") or "",
                "inputs": [],
                "id": d.get("id") or "",
            }
            self.forms.append(form)
            self._current_form = form
        elif tag in ("input", "select", "textarea", "button"):
            if self._current_form is not None:
                name = d.get("name") or d.get("id") or ""
                if name:
                    self._current_form["inputs"].append(
                        {
                            "name": name,
                            "type": str(d.get("type") or tag).lower(),
                            "has_value": bool(d.get("value")),
                            "value": d.get("value") or "",
                        }
                    )
        elif tag == "script":
            src = d.get("src")
            if src:
                self.scripts.append(src)
            else:
                self._in_script = True
                self._script_buf = []
        elif tag == "a" and d.get("href"):
            self.links.append(d.get("href"))
        elif tag == "meta":
            self.metas.append(d)
        elif tag == "link" and d.get("href"):
            self.styles.append(d.get("href"))
        elif tag == "title":
            self._in_title = True
            self._title_buf = []

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag == "form":
            self._current_form = None
        elif tag == "script" and self._in_script:
            self._in_script = False
            text = "".join(self._script_buf)
            if text.strip():
                self.inline_js.append(text)
            self._script_buf = []
        elif tag == "title" and self._in_title:
            self._in_title = False
            self.title = "".join(self._title_buf).strip()
            self._title_buf = []

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self._script_buf.append(data)
        if self._in_title:
            self._title_buf.append(data)


def _extract_js_endpoints(js_text: str, page_url: str) -> list[tuple[str, str, list[str], str]]:
    """Return (method, path, params, source_label) guesses from JS text."""
    page_origin = _origin(page_url)
    out: list[tuple[str, str, list[str], str]] = []
    found: set[str] = set()
    for m in re.finditer(r"([\"'`])([^\"'`\s]{1,300})\1", js_text):
        raw = m.group(2).strip()
        if not raw or len(raw) > 300:
            continue
        if raw.startswith("//") or raw.startswith("#"):
            continue
        if raw.startswith("data:") or raw.startswith("javascript:"):
            continue
        url = None
        if raw.startswith("/"):
            url = urllib.parse.urljoin(page_url, raw)
        elif raw.startswith("http://") or raw.startswith("https://"):
            url = raw
        elif re.match(r"^[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.?&=:{}$-]+)+$", raw):
            url = urllib.parse.urljoin(page_url, "/" + raw)
        if not url or _origin(url) != page_origin:
            continue
        parsed = urllib.parse.urlsplit(url)
        path = parsed.path or "/"
        if STATIC_EXT_RE.search(path):
            continue
        low = path.lower()
        if not (path.startswith("/api") or any(k in low for k in KEYWORDS) or "$" in path or "{" in path):
            continue
        # String concatenation like '/api/attachments/' + id -> '/api/attachments/{id}'.
        suffix = ""
        if raw.endswith("/"):
            concat = re.match(r"\s*\+\s*([A-Za-z_$][A-Za-z0-9_$]*)", js_text[m.end() : m.end() + 80])
            if concat:
                suffix = "{" + concat.group(1) + "}"
        rendered_raw = raw + suffix
        if rendered_raw in found:
            continue
        found.add(rendered_raw)
        after = js_text[m.end() : m.end() + 140]
        before = js_text[max(0, m.start() - 140) : m.start()]
        mm = re.search(r"(?i)method\s*[:=]\s*[\"'](POST|PUT|PATCH|DELETE|GET)[\"']", after)
        if not mm:
            # Prefer the method closest to the path, and only fall back to a
            # method found *before* the path if it is in the same call window.
            matches = list(re.finditer(r"(?i)method\s*[:=]\s*[\"'](POST|PUT|PATCH|DELETE|GET)[\"']", before))
            mm = matches[-1] if matches else None
        if mm:
            method = mm.group(1).upper()
        else:
            method = _guess_method(path, "js")
        params = _parse_qs_names(parsed.query)
        for tok in re.findall(r"\$?\{([A-Za-z_][A-Za-z0-9_]*)\}", rendered_raw):
            if tok not in params:
                params.append(tok)
        out_path = rendered_raw if suffix else parsed.path + (("?" + parsed.query) if parsed.query else "")
        out.append((method, out_path, params, "js"))
    return out


def _guess_method(path: str, source: str = "") -> str:
    low = str(path or "").lower()
    if any(k in low for k in ("submit", "request", "release", "delete", "remove", "destroy", "create", "update", "login", "logout", "apply", "allocate", "stop", "check")):
        return "POST"
    if source == "form":
        return "POST"
    return "GET"


def _classify_endpoint(path: str, method: str) -> str | None:
    low = str(path or "").lower()
    if any(k in low for k in ("attach", "download", "file")):
        return "attachment_download"
    if "flag" in low and ("submit" in low or "check" in low or method in ("POST", "PUT", "PATCH")):
        return "flag_submit"
    if "flag" in low and method == "GET":
        return "flag_status"
    if any(k in low for k in ("container", "target", "instance")):
        if method == "DELETE" or any(k in low for k in ("release", "stop", "destroy", "delete")):
            return "container_release"
        if method == "GET" or "status" in low or "query" in low or "info" in low:
            return "container_status"
        return "container_request"
    if "challenge" in low:
        if "detail" in low or "info" in low or "{" in low or re.search(r"/(?:challenge|challenges)/[A-Za-z0-9_-]+/?$", low):
            if not any(k in low for k in ("list", "all")):
                return "challenge_detail"
        if method == "GET":
            return "challenge_list"
    if "login" in low:
        return "login"
    return None


def _draft_adapter_from_candidates(
    candidates: list[dict[str, Any]],
    page_origin: str,
    csrf_candidates: list[dict[str, Any]],
    page_path: str = "/",
    header_candidates: list[str] | None = None,
) -> dict[str, Any]:
    ops: dict[str, dict[str, Any]] = {}
    alternatives: dict[str, list[str]] = {}
    # Prefer candidates with explicit method/path and cleaner paths.
    ordered = sorted(
        candidates,
        key=lambda c: (
            0 if c.get("method") == "POST" else 1,
            len(str(c.get("path") or "")),
            str(c.get("path") or ""),
        ),
    )
    for cand in ordered:
        role = cand.get("suggested_operation") or _classify_endpoint(str(cand.get("path") or ""), str(cand.get("method") or "GET"))
        if not role or role not in (
            "challenge_list",
            "challenge_detail",
            "attachment_download",
            "container_request",
            "container_status",
            "container_release",
            "flag_submit",
        ):
            continue
        path = str(cand.get("path") or "")
        method = str(cand.get("method") or "GET").upper()
        if role in alternatives and alternatives[role]:
            alternatives[role].append(f"{method} {path}")
        else:
            alternatives[role] = [f"{method} {path}"]
            op: dict[str, Any] = {"method": method, "path": path}
            params = list(cand.get("params") or [])
            if method not in ("GET", "HEAD") and role != "attachment_download":
                loc = "form" if "form" in (cand.get("sources") or []) else "json"
                fields: dict[str, str] = {}
                for pname in params:
                    if pname in ("challenge_id", "challengeId", "id", "flag", "sub_id", "container_id", "target_id", "name"):
                        target = "challenge_id" if pname in ("challenge_id", "challengeId", "id") else pname
                        fields[target] = "{" + target + "}" if target != "flag" else "{flag}"
                if role == "flag_submit":
                    fields.setdefault("challenge_id", "{challenge_id}")
                    fields.setdefault("flag", "{flag}")
                elif role == "container_request":
                    fields.setdefault("challenge_id", "{challenge_id}")
                op["params"] = {"location": loc, "fields": fields or {"challenge_id": "{challenge_id}"}}
            elif method == "GET" and role in ("flag_submit",):
                op["params"] = {"location": "query", "fields": {"challenge_id": "{challenge_id}", "flag": "{flag}"}}
            if role in ("container_request", "container_status", "container_release"):
                op["result"] = {"host_port": "host_port"}
            if role == "flag_submit":
                op["success"] = {"json_path": "ok", "equals": True}
                op["result"] = {"message": "msg", "receipt_id": "receipt_id"}
            ops[role] = op
    draft: dict[str, Any] = {
        "version": VERSION,
        "base_url": page_origin or "",
        "allow_auto_submit": False,
        "auth": {"use_cookie": True},
        "operations": ops,
        "notes": [
            "DRAFT generated by probe; review paths/methods/fields before writing adapter.",
            "allow_auto_submit is false by default; enable only after live rehearsal.",
        ],
    }
    if csrf_candidates or header_candidates:
        first = None
        for cc in csrf_candidates:
            if cc.get("location") == "meta":
                first = {
                    "from": "html",
                    "mode": "meta",
                    "name": cc.get("name"),
                    "attr": cc.get("attr") or "content",
                }
                break
            if cc.get("location") == "form_input":
                first = {
                    "from": "html",
                    "mode": "input",
                    "name": cc.get("name"),
                    "attr": "value",
                }
                break
        header = None
        for h in header_candidates or []:
            header = h
            break
        if not header:
            for cc in csrf_candidates:
                if cc.get("location") == "header":
                    header = cc.get("name")
                    break
        csrf: dict[str, Any] = {
            "enabled": True,
            "refresh_on_status": [401, 403],
        }
        if header:
            csrf["header"] = header
        elif csrf_candidates:
            csrf["header"] = "X-CSRF-Token"
        if first:
            csrf["fetch"] = {"method": "GET", "path": page_path or "/", "extract": first}
        else:
            csrf["needs_manual_fetch_rule"] = True
        draft["auth"]["csrf"] = csrf
    if alternatives:
        draft["operation_alternatives"] = alternatives
    return draft


def _probe_har(
    cfg: dict[str, Any],
    adapter: dict[str, Any] | None,
    har_file: Path,
) -> dict[str, Any]:
    try:
        data = json.loads(har_file.read_text(encoding="utf-8"))
    except Exception as exc:
        raise PlatformError("invalid_har", f"failed to parse HAR file: {har_file}", reason=str(exc)) from exc
    log = data.get("log") if isinstance(data, dict) else None
    entries = log.get("entries") if isinstance(log, dict) else None
    if not isinstance(entries, list):
        raise PlatformError("invalid_har", "HAR file missing log.entries list")
    base_url = str((adapter or {}).get("base_url") or "").rstrip("/")
    if base_url:
        page_origin_parts = urllib.parse.urlsplit(base_url)
        base_origin = (page_origin_parts.scheme.lower(), page_origin_parts.netloc.lower())
        page_url = f"{page_origin_parts.scheme}://{page_origin_parts.netloc}/"
    else:
        base_origin = None
        page_url = ""
        for ent in entries:
            if not isinstance(ent, dict):
                continue
            req = ent.get("request") if isinstance(ent.get("request"), dict) else {}
            url = str(req.get("url") or "")
            if not url:
                continue
            rtype = str(ent.get("_resourceType") or ent.get("resourceType") or "").lower()
            if rtype in ("document", "page"):
                base_origin = _origin(url)
                page_url = url
                break
        if base_origin is None:
            for ent in entries:
                if isinstance(ent, dict) and isinstance(ent.get("request"), dict):
                    url = str(ent["request"].get("url") or "")
                    if url:
                        base_origin = _origin(url)
                        page_url = url
                        break
    if base_origin is None:
        raise PlatformError("invalid_har", "could not determine origin from HAR entries")

    endpoints: dict[tuple[str, str], dict[str, Any]] = {}
    csrf_candidates: list[dict[str, Any]] = []
    header_candidates: list[str] = []
    skipped = 0
    for ent in entries:
        if not isinstance(ent, dict):
            continue
        req = ent.get("request") if isinstance(ent.get("request"), dict) else {}
        url = str(req.get("url") or "")
        if not url or _origin(url) != base_origin:
            skipped += 1
            continue
        method = str(req.get("method") or "GET").upper()
        parsed = urllib.parse.urlsplit(url)
        path = parsed.path or "/"
        low = path.lower()
        rtype = str(ent.get("_resourceType") or ent.get("resourceType") or "").lower()
        if rtype not in ("xhr", "fetch") and method == "GET" and not any(k in low for k in KEYWORDS):
            skipped += 1
            continue
        if STATIC_EXT_RE.search(path):
            skipped += 1
            continue
        params = _parse_qs_names(parsed.query)
        # Post body parameter names only; values are intentionally discarded.
        post = req.get("postData") if isinstance(req.get("postData"), dict) else None
        if post:
            mime = str(post.get("mimeType") or "").lower()
            text = str(post.get("text") or "")
            if "json" in mime or text.lstrip().startswith(("{", "[")):
                with contextlib.suppress(Exception):
                    parsed_body = json.loads(text)
                    if isinstance(parsed_body, dict):
                        for k in parsed_body:
                            if str(k) not in params:
                                params.append(str(k))
            if isinstance(post.get("params"), list):
                for p in post["params"]:
                    if isinstance(p, dict) and p.get("name") and str(p["name"]) not in params:
                        params.append(str(p["name"]))
            if not params and "=" in text and "json" not in mime:
                for k, _v in urllib.parse.parse_qsl(text, keep_blank_values=True):
                    if k and k not in params:
                        params.append(k)
        headers = req.get("headers") if isinstance(req.get("headers"), list) else []
        for h in headers:
            if not isinstance(h, dict):
                continue
            hname = str(h.get("name") or "")
            if CSRF_NAME_RE.search(hname) and hname.lower().startswith("x-") or (
                CSRF_NAME_RE.search(hname) and any(k in hname.lower() for k in ("csrf", "xsrf"))
            ):
                cc = {"location": "header", "name": hname}
                if cc not in csrf_candidates:
                    csrf_candidates.append(cc)
                if hname not in header_candidates:
                    header_candidates.append(hname)
        key = (method, path)
        ident = path + (("?" + parsed.query) if parsed.query else "")
        cand = endpoints.get(key)
        if cand is None:
            cand = {
                "path": ident,
                "path_only": path,
                "method": method,
                "params": [],
                "query_params": _parse_qs_names(parsed.query),
                "keywords": _op_keywords(path),
                "sources": ["har"],
                "status": ent.get("response", {}).get("status") if isinstance(ent.get("response"), dict) else None,
                "suggested_operation": _classify_endpoint(path, method),
            }
            endpoints[key] = cand
        for p in params:
            if p not in cand["params"]:
                cand["params"].append(p)
        for s in ("har:xhr",):
            if s not in cand["sources"]:
                cand["sources"].append(s)
    cand_list = list(endpoints.values())
    origin_str = f"{base_origin[0]}://{base_origin[1]}"
    draft = _draft_adapter_from_candidates(
        cand_list,
        origin_str,
        csrf_candidates,
        page_path=_path_of_url(page_url) if page_url else "/",
        header_candidates=header_candidates,
    )
    return {
        "source": "har",
        "har_file": str(har_file),
        "page_url": page_url,
        "page_origin": origin_str,
        "skipped_entries": skipped,
        "endpoints": cand_list,
        "csrf_candidates": csrf_candidates,
        "param_candidates": sorted({p for c in cand_list for p in c.get("params", [])}),
        "adapter_draft": draft,
    }


def _probe_url(
    cfg: dict[str, Any],
    adapter: dict[str, Any] | None,
    creds: dict[str, Any],
    url: str,
) -> dict[str, Any]:
    settings = platform_settings(cfg)
    page_host = (urllib.parse.urlsplit(url).hostname or "").lower() or None
    client_adapter = adapter or {"base_url": f"{urllib.parse.urlsplit(url).scheme}://{urllib.parse.urlsplit(url).netloc}"}
    client = PlatformClient(
        cfg,
        client_adapter,
        creds,
        allowed_cookie_hosts={page_host} if page_host else None,
    )
    resp = client.fetch_url(url, include_cookie=True)
    if resp.status >= 400:
        raise PlatformError(
            "probe_http_error",
            f"probe page returned HTTP {resp.status}",
            status=resp.status,
            url=client._safe_url(url),
            response=_response_excerpt(resp, settings["response_excerpt_chars"]),
        )
    html_text = resp.text
    parser = _PageParser()
    with contextlib.suppress(Exception):
        parser.feed(html_text)
    page_origin = _origin(url)
    origin_str = f"{page_origin[0]}://{page_origin[1]}"
    page_path = _path_of_url(url)

    endpoints: dict[tuple[str, str], dict[str, Any]] = {}
    csrf_candidates: list[dict[str, Any]] = []
    param_tokens: set[str] = set()
    warnings: list[str] = []

    def add_endpoint(method: str, path: str, *, source: str, params: list[str] | None = None) -> None:
        method = method.upper()
        parsed = urllib.parse.urlsplit(path if "://" in path else urllib.parse.urljoin(url, path))
        clean_path = parsed.path or "/"
        if parsed.query:
            clean_path_q = clean_path + "?" + parsed.query
        else:
            clean_path_q = clean_path
        if STATIC_EXT_RE.search(clean_path):
            return
        key = (method, clean_path_q)
        cand = endpoints.get(key)
        if cand is None:
            cand = {
                "path": clean_path_q,
                "path_only": clean_path,
                "method": method,
                "params": [],
                "query_params": _parse_qs_names(parsed.query),
                "keywords": _op_keywords(clean_path),
                "sources": [],
                "suggested_operation": _classify_endpoint(clean_path, method),
            }
            endpoints[key] = cand
        if source not in cand["sources"]:
            cand["sources"].append(source)
        for p in (params or []) + _parse_qs_names(parsed.query):
            if p and p not in cand["params"]:
                cand["params"].append(p)
            if p:
                param_tokens.add(p)

    # Forms
    for form in parser.forms:
        action = str(form.get("action") or "").strip() or page_path
        abs_action = urllib.parse.urljoin(url, action)
        if _origin(abs_action) != page_origin:
            warnings.append(f"skipped cross-origin form action: {action[:120]}")
            continue
        method = str(form.get("method") or "GET").upper()
        input_names = [str(i.get("name")) for i in form.get("inputs") or [] if i.get("name")]
        add_endpoint(method, abs_action, source="form", params=input_names)
        for inp in form.get("inputs") or []:
            name = str(inp.get("name") or "")
            if name and CSRF_NAME_RE.search(name):
                cc = {"location": "form_input", "name": name, "form_action": _path_of_url(abs_action)}
                if cc not in csrf_candidates:
                    csrf_candidates.append(cc)
                _REDACTOR.add_secret(inp.get("value"))
            if inp.get("value") and name and CSRF_NAME_RE.search(name):
                _REDACTOR.add_secret(inp.get("value"))
            if name:
                param_tokens.add(name)

    # Meta tags / hidden csrf tokens
    for meta in parser.metas:
        name = meta.get("name") or meta.get("property") or meta.get("http-equiv") or ""
        content = meta.get("content") or ""
        if name and CSRF_NAME_RE.search(name):
            cc = {"location": "meta", "name": name, "attr": "content"}
            if cc not in csrf_candidates:
                csrf_candidates.append(cc)
            if content:
                _REDACTOR.add_secret(content)

    # Links
    for href in parser.links:
        raw = str(href or "").strip()
        if not raw or raw.startswith(("#", "javascript:", "mailto:", "data:")):
            continue
        abs_url = urllib.parse.urljoin(url, raw)
        if _origin(abs_url) != page_origin:
            continue
        path = urllib.parse.urlsplit(abs_url).path or "/"
        if STATIC_EXT_RE.search(path):
            continue
        low = path.lower()
        if path.startswith("/api") or any(k in low for k in KEYWORDS) or "?" in raw:
            add_endpoint("GET", abs_url, source="link")

    # Inline JS + same-origin script files
    js_blobs: list[tuple[str, str]] = [("inline_js", "\n".join(parser.inline_js))]
    scripts_info: list[dict[str, Any]] = []
    max_scripts = settings["probe_max_scripts"]
    fetched_scripts = 0
    for src in parser.scripts:
        abs_url = urllib.parse.urljoin(url, str(src))
        info: dict[str, Any] = {"src": src, "url": _REDACTOR.redact_text(abs_url), "same_origin": _origin(abs_url) == page_origin}
        if not info["same_origin"]:
            info["fetched"] = False
            info["reason"] = "cross_origin_skipped"
            scripts_info.append(info)
            continue
        if not settings["probe_fetch_scripts"] or fetched_scripts >= max_scripts:
            info["fetched"] = False
            info["reason"] = "fetch_disabled_or_limit"
            scripts_info.append(info)
            continue
        fetched_scripts += 1
        try:
            sresp = client.fetch_url(
                abs_url,
                include_cookie=False,  # scripts are same-origin static; no need to send cookies
                max_bytes=settings["probe_max_script_chars"],
            )
            info["fetched"] = True
            info["status"] = sresp.status
            if sresp.status < 400:
                text = sresp.text
                info["chars"] = len(text)
                js_blobs.append((f"script:{_path_of_url(abs_url)}", text))
            else:
                info["error"] = f"http_{sresp.status}"
        except PlatformError as exc:
            info["fetched"] = False
            info["error"] = exc.code
        scripts_info.append(info)

    header_candidates: list[str] = []
    for label, js in js_blobs:
        if not js.strip():
            continue
        for method, path, params, _src in _extract_js_endpoints(js, url):
            add_endpoint(method, path, source=label, params=params)
        for tok in PARAM_TOKEN_RE.findall(js):
            param_tokens.add(tok)
        for h in CSRF_HEADER_RE.findall(js):
            if h not in header_candidates:
                header_candidates.append(h)
        # Common csrf field names in JS
        for nm in re.findall(r"[\"']([A-Za-z0-9_-]*(?:csrf|xsrf|token)[A-Za-z0-9_-]*)[\"']", js, re.I):
            if CSRF_NAME_RE.search(nm) and len(nm) <= 64:
                if nm not in header_candidates and ("csrf" in nm.lower() or "xsrf" in nm.lower()):
                    # field-style csrf token name
                    cc = {"location": "js_field", "name": nm}
                    if cc not in csrf_candidates:
                        csrf_candidates.append(cc)
    for h in header_candidates:
        cc = {"location": "header", "name": h}
        if cc not in csrf_candidates:
            csrf_candidates.append(cc)

    for form in parser.forms:
        for inp in form.get("inputs") or []:
            nm = str(inp.get("name") or "")
            if nm and CSRF_NAME_RE.search(nm):
                # value already redacted above
                pass

    cand_list = list(endpoints.values())
    draft = _draft_adapter_from_candidates(
        cand_list,
        origin_str,
        csrf_candidates,
        page_path=page_path,
        header_candidates=header_candidates,
    )
    body_limit = settings["discover_max_body_chars"]
    body_full = html_text
    return {
        "source": "url",
        "url": _REDACTOR.redact_text(url),
        "page_origin": origin_str,
        "status": resp.status,
        "content_type": resp.headers.get("content-type"),
        "title": parser.title,
        "body_chars": len(body_full),
        "body_excerpt": body_full[:body_limit] + ("...[truncated]" if len(body_full) > body_limit else ""),
        "forms": [
            {
                "action": f.get("action"),
                "method": f.get("method"),
                "enctype": f.get("enctype"),
                "inputs": [
                    {"name": i.get("name"), "type": i.get("type"), "has_value": bool(i.get("has_value"))}
                    for i in f.get("inputs") or []
                ],
            }
            for f in parser.forms
        ],
        "scripts": scripts_info,
        "links_count": len(parser.links),
        "csrf_candidates": csrf_candidates,
        "csrf_headers": header_candidates,
        "param_candidates": sorted(param_tokens),
        "endpoints": cand_list,
        "adapter_draft": draft,
        "warnings": warnings,
    }


# ---------------------------------------------------------------------------
# Commands: cookie / adapter / doctor
# ---------------------------------------------------------------------------


def cmd_cookie_import(args: argparse.Namespace, cfg: dict[str, Any], *, action: str = "cookie_import") -> int:
    ensure_platform_dirs(cfg)
    warnings: list[str] = []
    header_arg = getattr(args, "header", None)
    file_arg = getattr(args, "file", "-")
    fmt = str(getattr(args, "format", "auto") or "auto").lower()
    domain = str(getattr(args, "domain", "") or "").strip().lower()
    source_desc = ""
    try:
        if header_arg:
            warnings.append("cookie_on_command_line_discouraged: prefer --file - reading stdin")
            if fmt == "auto":
                fmt = "header"
            raw_text = header_arg
            source_desc = "argv_header"
            _REDACTOR.add_cookie_header(header_arg)
        else:
            if file_arg in (None, "-"):
                raw_text = sys.stdin.read()
                source_desc = "stdin"
            else:
                p = Path(str(file_arg)).expanduser()
                raw_text = p.read_text(encoding="utf-8")
                source_desc = f"file:{p}"
                if fmt == "auto":
                    # Auto-detect common browser exports.
                    stripped = raw_text.lstrip()
                    if stripped.startswith("{") or stripped.startswith("["):
                        fmt = "json"
                    elif "\t" in raw_text and not re.search(r"(?i)^\s*cookie\s*:", raw_text, re.M):
                        fmt = "netscape"
                    else:
                        fmt = "header"
            if fmt == "auto":
                fmt = "header"
        if fmt == "header":
            cookies = parse_cookie_header(raw_text, domain=domain)
        elif fmt == "json":
            cookies = parse_cookie_json(raw_text, domain=domain)
        elif fmt == "netscape":
            cookies = parse_cookie_netscape(raw_text, domain=domain)
        else:
            return _emit(
                {"ok": False, "action": action, "error": {"code": "invalid_cookie_format", "message": f"unsupported format: {fmt}"}},
                2,
            )
        if not cookies:
            return _emit(
                {"ok": False, "action": action, "error": {"code": "no_cookies_parsed", "message": "no cookies found in input"}},
                2,
            )
        data = save_credentials(cfg, cookies, source_format=fmt, raw_headers=[raw_text.strip()] if fmt == "header" else None)
        summary = credentials_summary(cfg)
        result = {
            "ok": True,
            "action": action,
            "format": fmt,
            "source": source_desc,
            "imported_count": len(data["cookies"]),
            "warnings": warnings,
            "credentials": summary,
        }
        _audit(
            cfg,
            action,
            True,
            format=fmt,
            source=source_desc,
            imported_count=len(data["cookies"]),
            cookie_names=[c.get("name") for c in data["cookies"]],
            warnings=warnings,
        )
        return _emit(result)
    except Exception as exc:
        err = {"ok": False, "action": action, "error": {"code": "cookie_import_failed", "message": _REDACTOR.redact_text(str(exc))}}
        _audit(cfg, action, False, error="cookie_import_failed")
        return _emit(err, 2)


def cmd_cookie_status(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    ensure_platform_dirs(cfg)
    summary = credentials_summary(cfg)
    result = {"ok": True, "action": "cookie_status", "credentials": summary}
    _audit(cfg, "cookie_status", True, cookie_count=summary["count"], configured=summary["configured"])
    return _emit(result)


def cmd_cookie_clear(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    pdir = ensure_platform_dirs(cfg)
    path = credentials_path(cfg)
    existed = path.exists()
    count = 0
    if existed:
        with contextlib.suppress(Exception):
            data = load_credentials(cfg, tolerant=True)
            count = len(data.get("cookies") or [])
        with contextlib.suppress(FileNotFoundError):
            path.unlink()
    result = {
        "ok": True,
        "action": "cookie_clear",
        "removed": existed,
        "removed_count": count,
        "credentials": credentials_summary(cfg),
    }
    _audit(cfg, "cookie_clear", True, removed=existed, removed_count=count)
    return _emit(result)


def cmd_adapter_show(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    ensure_platform_dirs(cfg)
    path = adapter_path(cfg)
    if not path.exists():
        result = {"ok": True, "action": "adapter_show", "adapter": None, "summary": _adapter_summary(None, cfg)}
        _audit(cfg, "adapter_show", True, exists=False)
        return _emit(result)
    try:
        data = _read_json_file(path)
    except Exception as exc:
        result = {
            "ok": False,
            "action": "adapter_show",
            "error": {"code": "adapter_invalid_json", "message": str(exc)},
            "summary": _adapter_summary(None, cfg),
        }
        _audit(cfg, "adapter_show", False, error="adapter_invalid_json")
        return _emit(result, 2)
    errors = validate_adapter(data)
    summary = _adapter_summary(data if isinstance(data, dict) else None, cfg)
    result = {
        "ok": not errors,
        "action": "adapter_show",
        "path": str(path),
        "valid": not errors,
        "errors": errors,
        "summary": summary,
        "adapter": _mask_secret_keys(data),
    }
    _audit(cfg, "adapter_show", not errors, valid=not errors)
    return _emit(result, 0 if not errors else 2)


def cmd_adapter_set(args: argparse.Namespace, cfg: dict[str, Any], *, action: str = "adapter_set") -> int:
    ensure_platform_dirs(cfg)
    file_arg = getattr(args, "file", "-")
    try:
        if file_arg in (None, "-"):
            raw = sys.stdin.read()
        else:
            raw = Path(str(file_arg)).expanduser().read_text(encoding="utf-8")
        data = json.loads(raw)
    except Exception as exc:
        result = {
            "ok": False,
            "action": action,
            "error": {"code": "adapter_read_failed", "message": _REDACTOR.redact_text(str(exc))},
        }
        _audit(cfg, action, False, error="adapter_read_failed")
        return _emit(result, 2)
    errors = validate_adapter(data)
    if errors:
        result = {
            "ok": False,
            "action": action,
            "error": {"code": "adapter_invalid", "message": "adapter validation failed"},
            "errors": errors,
        }
        _audit(cfg, action, False, error="adapter_invalid", errors=errors)
        return _emit(result, 2)
    _write_secure_json(adapter_path(cfg), data, 0o600)
    summary = _adapter_summary(data, cfg)
    result = {"ok": True, "action": action, "path": str(adapter_path(cfg)), "summary": summary, "adapter": _mask_secret_keys(data)}
    _audit(cfg, action, True, operations=[o["name"] for o in summary["operations"]], base_url=summary["base_url"])
    return _emit(result)


def _ledger_records(cfg: dict[str, Any]) -> list[dict[str, Any]]:
    return common.read_jsonl(common.path_cfg(cfg, "flags_ledger"))


def _submitted_records(cfg: dict[str, Any]) -> list[dict[str, Any]]:
    """All known platform submission receipts (ops + platform tracker)."""
    out: list[dict[str, Any]] = []
    ops_path = common.path_cfg(cfg, "state_dir") / "submissions.jsonl"
    for rec in common.read_jsonl(ops_path):
        out.append(
            {
                "source": "ops",
                "challenge_id": rec.get("challenge_id"),
                "sub_id": rec.get("sub_id") or "main",
                "flag": rec.get("flag"),
                "ok": bool(rec.get("ok")),
                "reason": rec.get("reason"),
                "ts": rec.get("ts"),
            }
        )
    try:
        store = _read_json_file(submissions_path(cfg), {"submissions": []})
        for rec in (store or {}).get("submissions") or []:
            if isinstance(rec, dict):
                out.append(
                    {
                        "source": "platform",
                        "challenge_id": rec.get("challenge_id"),
                        "sub_id": rec.get("sub_id") or "main",
                        "flag_hash": rec.get("flag_hash"),
                        "ok": bool(rec.get("accepted", rec.get("ok"))),
                        "reason": rec.get("message") or rec.get("reason"),
                        "ts": rec.get("ts"),
                    }
                )
    except Exception:
        pass
    return out


def _flag_hash(flag: str) -> str:
    return hashlib.sha256(str(flag or "").encode("utf-8")).hexdigest()


def _find_local_flag_items(cfg: dict[str, Any], cid: str) -> list[dict[str, Any]]:
    cdir = common.challenge_dir(cfg, cid)
    st = common.read_status_path(cdir / "status.json")
    if not st:
        return []
    flags = common.normalize_flags(st)
    return [
        {
            "challenge_id": cid,
            "sub_id": str(item.get("id") or "main"),
            "flag": str(item.get("flag") or "").strip(),
            "verified": bool(item.get("verified")),
            "confidence": common.normalize_flag_confidence(
                item.get("flag_confidence", item.get("confidence")), default="high"
            ),
            "needs_review": bool(item.get("needs_review"))
            or str(item.get("review_status") or "").lower() in ("pending", "needs_review"),
            "platform_status": item.get("platform_status"),
            "platform_verified": bool(item.get("platform_verified")),
            "challenge_status": st.get("status"),
            "title": st.get("title"),
            "category": st.get("category"),
            "name": st.get("name"),
            "raw": item,
        }
        for item in flags
    ]


def _eligibility_reasons(
    cfg: dict[str, Any],
    *,
    cid: str,
    sub_id: str,
    flag: str,
    item: dict[str, Any] | None,
    challenge_status: str | None,
    ledger_valid: bool,
    ledger_conf: str | None,
    submitted: list[dict[str, Any]],
    allow_retry_failed: bool = False,
) -> list[str]:
    reasons: list[str] = []
    if not flag:
        return ["no_flag"]
    local_verified = bool(item and item.get("verified")) or ledger_valid
    if not local_verified:
        reasons.append("not_locally_verified")
    cond = (item or {}).get("confidence") if item else ledger_conf
    conf = common.normalize_flag_confidence(cond, default="high") if cond else "high"
    if conf == "low" or ledger_conf == "low":
        reasons.append("low_confidence")
    if (item and item.get("needs_review")) or (challenge_status == "needs_review"):
        reasons.append("needs_review")
    if item and item.get("platform_verified"):
        reasons.append("already_platform_ok")
    if item and str(item.get("platform_status") or "").lower() == "ok":
        reasons.append("already_platform_ok")
    fhash = _flag_hash(flag)
    ok_hit = False
    fail_hit = False
    for rec in submitted:
        if rec.get("challenge_id") != cid:
            continue
        same_flag = rec.get("flag_hash") == fhash or (
            rec.get("flag") is not None and str(rec.get("flag")) == flag
        )
        if not same_flag:
            continue
        if rec.get("ok"):
            ok_hit = True
        else:
            fail_hit = True
    if ok_hit:
        reasons.append("already_submitted_ok")
    elif fail_hit and not allow_retry_failed:
        reasons.append("already_submitted_fail")
    return reasons


def _collect_pending(cfg: dict[str, Any], *, allow_retry_failed: bool = False) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    ledger = _ledger_records(cfg)
    ledger_by_key: dict[tuple[str, str, str], dict[str, Any]] = {}
    for rec in ledger:
        cid = str(rec.get("challenge_id") or "")
        sub = str(rec.get("sub_id") or "main")
        flag = str(rec.get("flag") or "").strip()
        if cid and flag:
            ledger_by_key[(cid, sub, flag)] = rec
    submitted = _submitted_records(cfg)
    candidates: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str, str]] = set()
    for status_path in common.iter_challenge_status_paths(cfg):
        cid = f"{status_path.parent.parent.name}/{status_path.parent.name}"
        st = common.read_status_path(status_path)
        if not st:
            continue
        cid = str(st.get("id") or cid)
        items = _find_local_flag_items(cfg, cid)
        for item in items:
            flag = str(item.get("flag") or "").strip()
            if not flag:
                continue
            sub = str(item.get("sub_id") or "main")
            key = (cid, sub, flag)
            if key in seen_keys:
                continue
            seen_keys.add(key)
            lrec = ledger_by_key.get(key)
            ledger_valid = bool(lrec and lrec.get("valid"))
            ledger_conf = None
            if lrec:
                rawc = lrec.get("flag_confidence", lrec.get("confidence"))
                if rawc:
                    ledger_conf = common.normalize_flag_confidence(rawc, default="high")
            reasons = _eligibility_reasons(
                cfg,
                cid=cid,
                sub_id=sub,
                flag=flag,
                item=item,
                challenge_status=item.get("challenge_status"),
                ledger_valid=ledger_valid,
                ledger_conf=ledger_conf,
                submitted=submitted,
                allow_retry_failed=allow_retry_failed,
            )
            base = {
                "challenge_id": cid,
                "sub_id": sub,
                "title": item.get("title"),
                "category": item.get("category"),
                "name": item.get("name"),
                "confidence": item.get("confidence"),
                "flag": flag,
                "flag_len": len(flag),
                "flag_hash": _flag_hash(flag)[:16],
            }
            if reasons:
                base["reasons"] = reasons
                skipped.append(base)
            else:
                candidates.append(base)
    return candidates, skipped


def cmd_doctor(args: argparse.Namespace, cfg: dict[str, Any], *, action: str = "doctor") -> int:
    pdir = ensure_platform_dirs(cfg)
    creds = credentials_summary(cfg)
    adapter = None
    adapter_error = None
    try:
        adapter = load_adapter(cfg, required=False, validate=True)
    except PlatformError as exc:
        adapter_error = exc.to_dict()
    summary = _adapter_summary(adapter, cfg)
    if adapter_error:
        summary["error"] = adapter_error
        summary["valid"] = False
    candidates, skipped = _collect_pending(cfg)
    tracker = _load_container_store(cfg)
    active_containers = [c for c in tracker.get("containers", {}).values() if _container_active(c)]
    harness_leases: list[dict[str, Any]] = []
    with contextlib.suppress(Exception):
        from coordinator import Coordinator  # late import

        harness_leases = Coordinator(cfg).list_containers()
    max_slots = int((cfg.get("scheduling") or {}).get("max_containers", 2))
    slot_cids = {str(c.get("challenge_id")) for c in active_containers}
    slot_cids.update(str(x.get("challenge_id")) for x in harness_leases if x.get("challenge_id"))
    can_dry_run = bool(summary.get("valid"))
    result = {
        "ok": True,
        "action": action,
        "version": VERSION,
        "config_path": cfg.get("_config_path"),
        "platform_dir": str(pdir),
        "credentials": creds,
        "adapter": summary,
        "pending_submissions": {
            "count": len(candidates),
            "candidates": [
                {
                    "challenge_id": c["challenge_id"],
                    "sub_id": c["sub_id"],
                    "confidence": c["confidence"],
                    "flag_len": c["flag_len"],
                    "flag_hash": c["flag_hash"],
                }
                for c in candidates
            ],
            "skipped_count": len(skipped),
            "skipped_reasons": {
                r: sum(1 for s in skipped if r in (s.get("reasons") or []))
                for r in sorted({x for s in skipped for x in (s.get("reasons") or [])})
            },
        },
        "containers": {
            "max_slots": max_slots,
            "active_count": len(slot_cids),
            "active": active_containers,
            "harness_leases": harness_leases,
        },
        "ready_for_readonly": can_dry_run,
        "ready_for_auto_submit": bool(
            can_dry_run
            and summary.get("allow_auto_submit")
            and creds.get("configured")
            and summary.get("operations")
        ),
    }
    _audit(
        cfg,
        action,
        True,
        credentials_configured=creds.get("configured"),
        adapter_valid=summary.get("valid"),
        pending_count=len(candidates),
        active_containers=len(slot_cids),
    )
    return _emit(result)


# ---------------------------------------------------------------------------
# Probe command
# ---------------------------------------------------------------------------


def cmd_probe(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    pdir = ensure_platform_dirs(cfg)
    url = getattr(args, "url", None)
    har_file = getattr(args, "har", None)
    if not url and not har_file:
        return _emit(
            {
                "ok": False,
                "action": "probe",
                "error": {"code": "missing_target", "message": "provide --url <page> or --har <file>"},
            },
            2,
        )
    adapter = None
    try:
        adapter = load_adapter(cfg, required=False, validate=True)
    except PlatformError as exc:
        if url:
            _audit(cfg, "probe", False, error=exc.code)
            return _emit({"ok": False, "action": "probe", "error": exc.to_dict()}, 2)
        adapter = None
    creds = load_credentials(cfg, tolerant=True)
    _register_credentials(creds)
    settings = platform_settings(cfg)
    url_result: dict[str, Any] | None = None
    har_result: dict[str, Any] | None = None
    try:
        if url:
            url_result = _probe_url(cfg, adapter, creds, str(url))
        if har_file:
            har_result = _probe_har(cfg, adapter, Path(str(har_file)).expanduser())
    except PlatformError as exc:
        _audit(cfg, "probe", False, error=exc.code)
        return _emit({"ok": False, "action": "probe", "error": exc.to_dict()}, 2)

    endpoints_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    csrf_candidates: list[dict[str, Any]] = []
    warnings: list[str] = []
    header_candidates: list[str] = []
    origin = ""
    page_path = "/"
    page_url = ""
    if url_result:
        origin = url_result.get("page_origin") or ""
        page_path = _path_of_url(str(url_result.get("url") or url))
        page_url = str(url_result.get("url") or "")
        for c in url_result.get("endpoints") or []:
            key = (str(c.get("method")), str(c.get("path")))
            endpoints_by_key[key] = c
        for cc in url_result.get("csrf_candidates") or []:
            if cc not in csrf_candidates:
                csrf_candidates.append(cc)
        for h in url_result.get("csrf_headers") or []:
            if h not in header_candidates:
                header_candidates.append(h)
        warnings.extend(url_result.get("warnings") or [])
    if har_result:
        origin = origin or har_result.get("page_origin") or ""
        page_url = page_url or har_result.get("page_url") or ""
        for c in har_result.get("endpoints") or []:
            key = (str(c.get("method")), str(c.get("path")))
            if key in endpoints_by_key:
                dst = endpoints_by_key[key]
                for p in c.get("params") or []:
                    if p not in dst.setdefault("params", []):
                        dst["params"].append(p)
                for s in c.get("sources") or []:
                    if s not in dst.setdefault("sources", []):
                        dst["sources"].append(s)
            else:
                endpoints_by_key[key] = c
        for cc in har_result.get("csrf_candidates") or []:
            if cc not in csrf_candidates:
                csrf_candidates.append(cc)
            if cc.get("location") == "header" and cc.get("name") not in header_candidates:
                header_candidates.append(cc.get("name"))

    endpoints = list(endpoints_by_key.values())
    param_candidates = sorted({p for c in endpoints for p in c.get("params") or []})
    if url_result and har_result:
        draft = _draft_adapter_from_candidates(
            endpoints, origin, csrf_candidates, page_path=page_path, header_candidates=header_candidates
        )
    elif url_result:
        draft = url_result.get("adapter_draft")
    else:
        draft = (har_result or {}).get("adapter_draft") or {}

    saved_payload: dict[str, Any] = {
        "version": VERSION,
        "kind": "probe",
        "ts": _now_iso(),
        "sources": [
            x
            for x in (
                {"source": "url", "url": _REDACTOR.redact_text(str(url))} if url else None,
                {"source": "har", "file": str(har_file)} if har_file else None,
            )
            if x
        ],
        "page_origin": origin,
        "page_path": page_path,
        "endpoints": endpoints,
        "csrf_candidates": csrf_candidates,
        "param_candidates": param_candidates,
        "adapter_draft": draft,
        "warnings": warnings,
    }
    if url_result:
        saved_payload["url_status"] = url_result.get("status")
        saved_payload["title"] = url_result.get("title")
        saved_payload["body_excerpt"] = url_result.get("body_excerpt")
        saved_payload["forms"] = url_result.get("forms")
        saved_payload["scripts"] = url_result.get("scripts")
    if har_result:
        saved_payload["har_skipped_entries"] = har_result.get("skipped_entries")
    saved_payload = _REDACTOR.redact_obj(saved_payload)
    ts_tag = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    h = hashlib.sha1(((str(url) if url else "") + "|" + str(har_file or "")).encode("utf-8")).hexdigest()[:10]
    discover_dir = pdir / "discover"
    _mkdir_secure(discover_dir, 0o700)
    saved_path = discover_dir / f"probe_{ts_tag}_{h}.json"
    _write_secure_json(saved_path, saved_payload, 0o600)

    output: dict[str, Any] = {
        "ok": True,
        "action": "probe",
        "saved_to": str(saved_path),
        "page_origin": origin,
        "endpoints": endpoints,
        "csrf_candidates": csrf_candidates,
        "param_candidates": param_candidates,
        "adapter_draft": draft,
        "warnings": warnings,
    }
    if url_result:
        output["url"] = _REDACTOR.redact_text(str(url))
        output["status"] = url_result.get("status")
        output["title"] = url_result.get("title")
        output["forms"] = url_result.get("forms")
        output["scripts"] = url_result.get("scripts")
        output["body_excerpt"] = (_REDACTOR.redact_text(str(url_result.get("body_excerpt") or "")))[:2000]
    if har_result:
        output["har_file"] = str(har_file)
        output["har_entries_skipped"] = har_result.get("skipped_entries")
    _audit(
        cfg,
        "probe",
        True,
        url=_REDACTOR.redact_text(str(url)) if url else None,
        har=str(har_file) if har_file else None,
        endpoint_count=len(endpoints),
        csrf_count=len(csrf_candidates),
        saved_to=str(saved_path),
    )
    return _emit(output)


# ---------------------------------------------------------------------------
# Challenges pull / list
# ---------------------------------------------------------------------------


def _load_challenges_store(cfg: dict[str, Any]) -> dict[str, Any]:
    try:
        data = _read_json_file(challenges_store_path(cfg), {"version": VERSION, "challenges": {}})
        if isinstance(data, dict) and isinstance(data.get("challenges"), dict):
            return data
    except Exception:
        pass
    return {"version": VERSION, "challenges": {}}


def _save_challenges_store(cfg: dict[str, Any], data: dict[str, Any]) -> None:
    ensure_platform_dirs(cfg)
    data["version"] = VERSION
    data["updated_at"] = _now_iso()
    _write_secure_json(challenges_store_path(cfg), data, 0o600)


def _resolve_platform_id(cfg: dict[str, Any], cid: str) -> str:
    store = _load_challenges_store(cfg)
    rec = (store.get("challenges") or {}).get(cid)
    if isinstance(rec, dict) and rec.get("platform_id"):
        return str(rec["platform_id"])
    # If the caller passed a platform id, find its harness id.
    for hid, rec in (store.get("challenges") or {}).items():
        if isinstance(rec, dict) and str(rec.get("platform_id") or "") == cid:
            return str(rec.get("platform_id"))
    return cid


def _unwrap_item(data: Any, op: dict[str, Any]) -> Any:
    path = op.get("item_path") or op.get("data_path")
    if path:
        val = _json_path(data, path)
        if val is not None:
            return val
    if isinstance(data, dict):
        if isinstance(data.get("challenge"), dict):
            return data["challenge"]
        if isinstance(data.get("data"), dict):
            inner = data["data"]
            if isinstance(inner.get("challenge"), dict):
                return inner["challenge"]
            return inner
        if isinstance(data.get("item"), dict):
            return data["item"]
    return data


def _list_items_from_response(data: Any, op: dict[str, Any]) -> list[Any]:
    path = op.get("items_path")
    if path:
        val = _json_path(data, path)
        if isinstance(val, list):
            return val
        if isinstance(val, dict):
            for k in ("items", "challenges", "list", "listData"):
                if isinstance(val.get(k), list):
                    return val[k]
            return list(val.values())
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for k in ("data", "challenges", "items", "list", "listData", "results"):
            v = data.get(k)
            if isinstance(v, list):
                return v
            if isinstance(v, dict):
                for k2 in ("challenges", "items", "list", "listData"):
                    if isinstance(v.get(k2), list):
                        return v[k2]
    raise PlatformError("challenges_list_parse_failed", "could not locate challenge list in response")


def _normalize_attachment(raw: Any, idx: int) -> dict[str, Any]:
    if isinstance(raw, str):
        name = Path(urllib.parse.urlsplit(raw).path).name or f"attachment_{idx}"
        return {"id": raw, "name": name, "url": raw if raw.startswith("/") or raw.startswith("http") else None}
    if isinstance(raw, dict):
        name = (
            raw.get("name")
            or raw.get("filename")
            or raw.get("file_name")
            or Path(urllib.parse.urlsplit(str(raw.get("url") or "")).path).name
            or f"attachment_{idx}"
        )
        ident = (
            raw.get("id")
            if raw.get("id") is not None
            else raw.get("file_id")
            if raw.get("file_id") is not None
            else raw.get("attachment_id")
            if raw.get("attachment_id") is not None
            else raw.get("url")
            if raw.get("url")
            else raw.get("name")
        )
        return {"id": ident, "name": str(name), "url": raw.get("url"), "raw": raw}
    return {"id": idx, "name": f"attachment_{idx}", "url": None}


def _normalize_challenge_item(
    item: Any,
    op: dict[str, Any],
    adapter: dict[str, Any],
) -> dict[str, Any]:
    mapping = op.get("mapping") if isinstance(op.get("mapping"), dict) else {}
    if not mapping and isinstance(adapter.get("mapping"), dict):
        mapping = adapter["mapping"]

    def get(key: str, default: Any = None) -> Any:
        path = mapping.get(key)
        if path:
            val = _json_path(item, path)
            if val is not None:
                return val
        if isinstance(item, dict):
            for alt in (key, key.replace("_", "-"), key.replace("_", "")):
                if alt in item and item.get(alt) is not None:
                    return item.get(alt)
            if key == "platform_id":
                for alt in ("id", "challenge_id", "challengeId"):
                    if alt in item and item.get(alt) is not None:
                        return item.get(alt)
            if key == "description":
                for alt in ("desc", "content", "statement", "body"):
                    if alt in item and item.get(alt) is not None:
                        return item.get(alt)
        return default

    raw_category = str(get("category", "misc") or "misc").strip().lower()
    category = raw_category if raw_category in common.CATEGORIES else "misc"
    platform_id = get("platform_id")
    if platform_id is None:
        platform_id = get("id")
    if platform_id is None:
        platform_id = get("name")
    platform_id = str(platform_id if platform_id is not None else "").strip()
    name_raw = get("name")
    name = str(name_raw or platform_id or "challenge").strip()
    harness_id_mapped = get("harness_id")
    if harness_id_mapped:
        harness_id = str(harness_id_mapped)
    else:
        safe_name = re.sub(r"[^A-Za-z0-9_.-]", "_", name).strip("._") or "challenge"
        harness_id = f"{category}/{safe_name}"
    attachments_raw = get("attachments")
    if not isinstance(attachments_raw, list):
        attachments_raw = []
    attachments = [_normalize_attachment(a, i) for i, a in enumerate(attachments_raw)]
    subquestions = get("subquestions")
    if not isinstance(subquestions, (list, dict)):
        subquestions = None
    tags = get("tags")
    if isinstance(tags, str):
        tags = [t.strip() for t in tags.split(",") if t.strip()]
    if not isinstance(tags, list):
        tags = []
    interaction_raw = get("interaction") or (adapter.get("challenge_defaults") or {}).get("interaction") or "remote"
    interaction = common.normalize_interaction(interaction_raw)
    if str(interaction_raw).lower() in ("remote", "dynamic", "dynamic-container", "dynamic_container", "container", "live"):
        interaction = "remote"
    elif str(interaction_raw).lower() in ("local", "static"):
        interaction = str(interaction_raw).lower()
    title = get("title")
    if title is None:
        title = name
    description = get("description")
    if description is None:
        description = ""
    return {
        "harness_id": harness_id,
        "platform_id": platform_id or harness_id,
        "category": category,
        "platform_category": raw_category,
        "name": name,
        "title": str(title),
        "description": str(description),
        "difficulty": _normalize_difficulty(get("difficulty", "triage")),
        "points": get("points", 0) or 0,
        "tags": [str(t) for t in tags],
        "attachments": attachments,
        "subquestions": subquestions,
        "interaction": interaction,
        "raw": item if isinstance(item, dict) else {},
    }


def _fetch_challenge_list(
    cfg: dict[str, Any],
    adapter: dict[str, Any],
    creds: dict[str, Any],
) -> list[dict[str, Any]]:
    client = PlatformClient(cfg, adapter, creds)
    op = client._get_op("challenge_list")
    variables = {
        "challenge_id": "",
        "platform_id": "",
        "harness_id": "",
        "category": "",
        "name": "",
        "page": 1,
    }
    resp, meta = client.request_operation("challenge_list", variables)
    ok, detail = evaluate_success(op, resp, platform_settings(cfg)["response_excerpt_chars"])
    if not ok:
        raise PlatformError(
            "challenges_list_failed",
            f"challenge list request failed (HTTP {resp.status})",
            status=resp.status,
            detail=detail,
            response=_response_excerpt(resp, platform_settings(cfg)["response_excerpt_chars"]),
        )
    data = resp.json_data()
    if data is _MISSING:
        raise PlatformError(
            "invalid_json_response",
            "challenge list response is not valid JSON",
            status=resp.status,
            response=_response_excerpt(resp, platform_settings(cfg)["response_excerpt_chars"]),
        )
    items = _list_items_from_response(data, op)
    return [_normalize_challenge_item(item, op, adapter) for item in items]


def cmd_challenges_list(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    ensure_platform_dirs(cfg)
    try:
        adapter = load_adapter(cfg, required=True)
        creds = load_credentials(cfg, tolerant=False)
        items = _fetch_challenge_list(cfg, adapter or {}, creds)
    except PlatformError as exc:
        _audit(cfg, "challenges_list", False, error=exc.code)
        return _emit({"ok": False, "action": "challenges_list", "error": exc.to_dict()}, 2)
    out_items = [
        {
            "harness_id": x["harness_id"],
            "platform_id": x["platform_id"],
            "category": x["category"],
            "name": x["name"],
            "title": x["title"],
            "difficulty": x["difficulty"],
            "interaction": x["interaction"],
            "attachments": len(x["attachments"]),
            "description_preview": x["description"][:200],
        }
        for x in items
    ]
    result = {"ok": True, "action": "challenges_list", "count": len(out_items), "items": out_items}
    _audit(cfg, "challenges_list", True, count=len(out_items))
    return _emit(result)


def _download_attachment(
    cfg: dict[str, Any],
    client: PlatformClient,
    adapter: dict[str, Any],
    challenge: dict[str, Any],
    att: dict[str, Any],
    idx: int,
    dest_dir: Path,
) -> dict[str, Any]:
    settings = platform_settings(cfg)
    filename = _safe_filename(str(att.get("name") or f"attachment_{idx}"))
    path = dest_dir / filename
    if path.exists():
        stem, suffix = path.stem, path.suffix
        path = dest_dir / f"{stem}_{idx}{suffix}"
    ops = adapter.get("operations") if isinstance(adapter.get("operations"), dict) else {}
    vars_ = {
        "challenge_id": challenge["platform_id"],
        "platform_id": challenge["platform_id"],
        "harness_id": challenge["harness_id"],
        "attachment_id": att.get("id") if att.get("id") is not None else att.get("name"),
        "attachment_name": att.get("name"),
        "filename": filename,
        "name": filename,
        "category": challenge["category"],
    }
    if "attachment_download" in ops:
        op = client._get_op("attachment_download")
        resp, meta = client.request_operation("attachment_download", vars_)
        ok, detail = evaluate_success(op, resp, settings["response_excerpt_chars"])
        if not ok:
            raise PlatformError(
                "attachment_download_failed",
                f"attachment download failed (HTTP {resp.status})",
                attachment=att.get("name"),
                status=resp.status,
                detail=detail,
                response=_response_excerpt(resp, settings["response_excerpt_chars"]),
            )
        content = resp.body
    elif att.get("url"):
        raw_url = str(att["url"])
        # Only fetch same-origin relative URLs or URLs on the adapter base host.
        url = raw_url if raw_url.startswith("http") else client._build_url(raw_url)
        base_host = (urllib.parse.urlsplit(client.base_url).hostname or "").lower()
        target_host = (urllib.parse.urlsplit(url).hostname or "").lower()
        if base_host and target_host != base_host:
            raise PlatformError(
                "attachment_cross_origin_denied",
                "refusing to download attachment from a different origin",
                attachment=att.get("name"),
            )
        resp = client.fetch_url(url, include_cookie=True)
        if resp.status >= 400:
            raise PlatformError(
                "attachment_download_failed",
                f"attachment download failed (HTTP {resp.status})",
                attachment=att.get("name"),
                status=resp.status,
                response=_response_excerpt(resp, settings["response_excerpt_chars"]),
            )
        content = resp.body
    else:
        raise PlatformError(
            "operation_not_configured",
            "adapter operations.attachment_download is required to download attachments",
            operation="attachment_download",
        )
    if len(content) > settings["max_attachment_bytes"]:
        raise PlatformError(
            "attachment_too_large",
            f"attachment exceeds configured size cap ({settings['max_attachment_bytes']} bytes)",
            attachment=att.get("name"),
        )
    dest_dir.mkdir(parents=True, exist_ok=True)
    _write_secure_bytes(path, content, 0o600)
    return {
        "name": filename,
        "path": str(path),
        "bytes": len(content),
        "attachment_id": att.get("id"),
        "source_url": att.get("url"),
    }


def cmd_challenges_pull(args: argparse.Namespace, cfg: dict[str, Any], *, action: str | None = None) -> int:
    action = action or "challenges_pull"
    ensure_platform_dirs(cfg)
    no_intake = bool(getattr(args, "no_intake", False))
    force = bool(getattr(args, "force", False))
    keep_inbox = bool(getattr(args, "keep_inbox", False))
    wanted = getattr(args, "challenge", None)
    settings = platform_settings(cfg)
    try:
        adapter = load_adapter(cfg, required=True)
        assert adapter is not None
        creds = load_credentials(cfg, tolerant=False)
        client = PlatformClient(cfg, adapter, creds)
        store = _load_challenges_store(cfg)
        if adapter.get("operations", {}).get("challenge_list"):
            items = _fetch_challenge_list(cfg, adapter, creds)
        elif wanted:
            # Detail-only fallback for a known harness/platform id.
            category = wanted.split("/", 1)[0] if "/" in wanted else "misc"
            name = wanted.split("/", 1)[1] if "/" in wanted else wanted
            items = [
                {
                    "harness_id": wanted,
                    "platform_id": _resolve_platform_id(cfg, wanted),
                    "category": category if category in common.CATEGORIES else "misc",
                    "platform_category": category,
                    "name": name,
                    "title": name,
                    "description": "",
                    "difficulty": "triage",
                    "points": 0,
                    "tags": [],
                    "attachments": [],
                    "subquestions": None,
                    "interaction": "remote",
                    "raw": {},
                }
            ]
        else:
            raise PlatformError(
                "operation_not_configured",
                "adapter operations.challenge_list is required (or pass --challenge with challenge_detail)",
            )
    except PlatformError as exc:
        _audit(cfg, action, False, error=exc.code)
        return _emit({"ok": False, "action": action, "error": exc.to_dict()}, 2)

    if wanted:
        items = [
            x
            for x in items
            if str(x.get("harness_id")) == str(wanted) or str(x.get("platform_id")) == str(wanted)
        ]
        if not items:
            return _emit(
                {
                    "ok": False,
                    "action": action,
                    "error": {"code": "challenge_not_found", "message": f"challenge not found in platform list: {wanted}"},
                },
                2,
            )

    detail_op = adapter.get("operations", {}).get("challenge_detail") if isinstance(adapter.get("operations"), dict) else None
    inbox_root = common.path_cfg(cfg, "inbox_dir")
    out_items: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    downloaded_total = 0
    imported_total = 0
    from intake import create_challenge as intake_create  # late import to keep read-only commands light

    for base_item in items:
        item = dict(base_item)
        entry: dict[str, Any] = {
            "harness_id": item["harness_id"],
            "platform_id": item["platform_id"],
            "category": item["category"],
            "name": item["name"],
            "title": item["title"],
        }
        try:
            if isinstance(detail_op, dict):
                variables = {
                    "challenge_id": item["platform_id"],
                    "platform_id": item["platform_id"],
                    "harness_id": item["harness_id"],
                    "category": item["category"],
                    "name": item["name"],
                }
                dresp, dmeta = client.request_operation("challenge_detail", variables)
                dok, ddetail = evaluate_success(detail_op, dresp, settings["response_excerpt_chars"])
                if not dok:
                    raise PlatformError(
                        "challenge_detail_failed",
                        f"challenge detail request failed (HTTP {dresp.status})",
                        challenge=item["harness_id"],
                        status=dresp.status,
                        detail=ddetail,
                        response=_response_excerpt(dresp, settings["response_excerpt_chars"]),
                    )
                ddata = dresp.json_data()
                if ddata is _MISSING:
                    raise PlatformError(
                        "invalid_json_response",
                        "challenge detail response is not valid JSON",
                        challenge=item["harness_id"],
                        status=dresp.status,
                        response=_response_excerpt(dresp, settings["response_excerpt_chars"]),
                    )
                detail_item = _unwrap_item(ddata, detail_op)
                if isinstance(detail_item, dict):
                    detail_norm = _normalize_challenge_item({**item.get("raw", {}), **detail_item}, detail_op, adapter)
                    # Keep list-provided identity unless detail explicitly supplies each field.
                    mapping = detail_op.get("mapping") if isinstance(detail_op.get("mapping"), dict) else {}
                    for key in ("title", "description", "difficulty", "tags", "subquestions", "interaction", "points"):
                        if key in mapping or key in detail_item:
                            if detail_norm.get(key) not in (None, "", []):
                                item[key] = detail_norm[key]
                    if "attachments" in mapping or "attachments" in detail_item:
                        if detail_norm.get("attachments"):
                            item["attachments"] = detail_norm["attachments"]
            bundle_dir = inbox_root / item["category"] / _safe_filename(item["name"], "challenge")
            # Download attachments into staging inbox bundle.
            downloaded: list[dict[str, Any]] = []
            item_attachment_errors = 0
            if item.get("attachments"):
                _mkdir_secure(bundle_dir, 0o700)
                for idx, att in enumerate(item["attachments"]):
                    try:
                        info = _download_attachment(cfg, client, adapter, item, att, idx, bundle_dir)
                        downloaded.append(info)
                        downloaded_total += 1
                    except PlatformError as exc:
                        item_attachment_errors += 1
                        errors.append(
                            {
                                "challenge_id": item["harness_id"],
                                "attachment": att.get("name"),
                                "error": exc.to_dict(),
                            }
                        )
            else:
                _mkdir_secure(bundle_dir, 0o700)
            meta = {
                "category": item["category"],
                "name": item["name"],
                "title": item["title"],
                "description": item["description"],
                "difficulty": item["difficulty"],
                "points": item.get("points") or 0,
                "tags": item.get("tags") or [],
                "interaction": item["interaction"],
                "subquestions": item.get("subquestions"),
                "platform_id": item["platform_id"],
                "source": "platform",
            }
            _write_secure_json(bundle_dir / "meta.json", meta, 0o600)
            entry["bundle_dir"] = str(bundle_dir)
            entry["attachments"] = downloaded
            entry["downloaded"] = len(downloaded)
            if no_intake:
                entry["imported"] = False
                entry["challenge_dir"] = None
            elif item_attachment_errors:
                # Do not auto-import an incomplete challenge bundle; keep the
                # staging inbox dir for inspection/retry.
                entry["imported"] = False
                entry["challenge_dir"] = None
                entry["error"] = {
                    "code": "attachment_download_incomplete",
                    "message": f"{item_attachment_errors} attachment download(s) failed; skipped intake",
                }
            else:
                try:
                    status_obj = intake_create(
                        cfg,
                        category=item["category"],
                        name=item["name"],
                        title=item["title"],
                        description=item["description"],
                        difficulty=item["difficulty"],
                        points=int(item.get("points") or 0),
                        attachments=[Path(d["path"]) for d in downloaded],
                        tags=item.get("tags") or [],
                        interaction=item["interaction"],
                        subquestions=item.get("subquestions"),
                        metadata={"platform_id": item["platform_id"], "platform_source": "platform_cli"},
                        source="platform",
                        force=force,
                    )
                    entry["imported"] = True
                    entry["challenge_dir"] = str(common.challenge_dir(cfg, status_obj["id"]))
                    entry["harness_id"] = status_obj["id"]
                    imported_total += 1
                    if not keep_inbox:
                        with contextlib.suppress(Exception):
                            shutil.rmtree(bundle_dir)
                        with contextlib.suppress(Exception):
                            if bundle_dir.parent.exists() and not any(bundle_dir.parent.iterdir()):
                                bundle_dir.parent.rmdir()
                except FileExistsError:
                    entry["imported"] = False
                    entry["error"] = "challenge_already_exists (use --force to overwrite)"
                    errors.append(
                        {"challenge_id": item["harness_id"], "error": {"code": "challenge_already_exists", "message": entry["error"]}}
                    )
                except Exception as exc:
                    entry["imported"] = False
                    entry["error"] = _REDACTOR.redact_text(str(exc))
                    errors.append(
                        {"challenge_id": item["harness_id"], "error": {"code": "intake_failed", "message": entry["error"]}}
                    )
            store.setdefault("challenges", {})[item["harness_id"]] = {
                "harness_id": item["harness_id"],
                "platform_id": item["platform_id"],
                "category": item["category"],
                "name": item["name"],
                "title": item["title"],
                "difficulty": item["difficulty"],
                "interaction": item["interaction"],
                "updated_at": _now_iso(),
            }
            out_items.append(entry)
        except PlatformError as exc:
            errors.append({"challenge_id": item.get("harness_id"), "error": exc.to_dict()})
            entry["error"] = exc.to_dict()
            out_items.append(entry)
        except Exception as exc:
            err = {"code": "challenge_pull_failed", "message": _REDACTOR.redact_text(str(exc))}
            errors.append({"challenge_id": item.get("harness_id"), "error": err})
            entry["error"] = err
            out_items.append(entry)
    with contextlib.suppress(Exception):
        _save_challenges_store(cfg, store)
    ok = len(errors) == 0
    result = {
        "ok": ok,
        "action": action,
        "mode": "download_only" if no_intake else "download_and_intake",
        "count": len(out_items),
        "items": out_items,
        "errors": errors,
        "summary": {
            "fetched": len(items),
            "processed": len(out_items),
            "attachments_downloaded": downloaded_total,
            "imported": imported_total,
            "errors": len(errors),
        },
    }
    _audit(
        cfg,
        action,
        ok,
        no_intake=no_intake,
        fetched=len(items),
        imported=imported_total,
        attachments=downloaded_total,
        errors=len(errors),
    )
    return _emit(result, 0 if ok else 2)


# ---------------------------------------------------------------------------
# Container / target operations
# ---------------------------------------------------------------------------


def _load_container_store(cfg: dict[str, Any]) -> dict[str, Any]:
    try:
        data = _read_json_file(containers_path(cfg), {"version": VERSION, "containers": {}})
        if isinstance(data, dict) and isinstance(data.get("containers"), dict):
            return data
    except Exception:
        pass
    return {"version": VERSION, "containers": {}}


def _save_container_store(cfg: dict[str, Any], data: dict[str, Any]) -> None:
    ensure_platform_dirs(cfg)
    data["version"] = VERSION
    data["updated_at"] = _now_iso()
    _write_secure_json(containers_path(cfg), data, 0o600)


def _container_active(rec: Any, now: float | None = None) -> bool:
    if not isinstance(rec, dict):
        return False
    if str(rec.get("status") or "active") not in ("active",):
        return False
    exp = _parse_time(rec.get("expires_at"))
    if exp is not None and exp <= (now if now is not None else _now_ts()):
        return False
    return True


def _harness_challenge_status(cfg: dict[str, Any], cid: str) -> dict[str, Any] | None:
    try:
        return common.read_status_path(common.challenge_dir(cfg, cid) / "status.json")
    except Exception:
        return None


def _harness_lease_cids(cfg: dict[str, Any]) -> list[str]:
    out: list[str] = []
    try:
        from coordinator import Coordinator  # late import

        for item in Coordinator(cfg).list_containers():
            cid = item.get("challenge_id")
            if cid:
                out.append(str(cid))
    except Exception:
        pass
    return out


def _active_slots(cfg: dict[str, Any]) -> tuple[set[str], list[dict[str, Any]], list[str]]:
    store = _load_container_store(cfg)
    now = _now_ts()
    active_recs = [
        rec for rec in store.get("containers", {}).values() if _container_active(rec, now)
    ]
    platform_cids = {str(r.get("challenge_id")) for r in active_recs if r.get("challenge_id")}
    lease_cids = _harness_lease_cids(cfg)
    union = set(platform_cids) | set(lease_cids)
    return union, active_recs, lease_cids


def _ops_call(cfg: dict[str, Any], argv: list[str]) -> dict[str, Any]:
    try:
        import ops  # late import
    except Exception as exc:
        return {"ok": False, "code": 1, "error": f"failed to import ops: {exc}", "result": None}
    cfg_path = str(cfg.get("_config_path") or common.DEFAULT_CONFIG_PATH)
    buf = io.StringIO()
    code = 0
    try:
        with contextlib.redirect_stdout(buf):
            code = ops.main(["--config", cfg_path, *argv])
    except SystemExit as exc:
        code = int(exc.code or 0)
    except Exception as exc:
        return {"ok": False, "code": 1, "error": _REDACTOR.redact_text(str(exc)), "result": None}
    raw = buf.getvalue().strip()
    payload = None
    with contextlib.suppress(Exception):
        payload = json.loads(raw) if raw else None
    ok = code == 0 and isinstance(payload, dict) and payload.get("ok") is not False
    out = {"ok": ok, "code": code, "result": payload}
    if not ok and raw and payload is None:
        out["error"] = _REDACTOR.redact_text(raw[:500])
    return out


def _grant_command(cfg: dict[str, Any], cid: str, host: str, port: int) -> str:
    cfg_path = str(cfg.get("_config_path") or common.DEFAULT_CONFIG_PATH)
    parts = [
        "python3",
        "harness/ops.py",
        "--config",
        cfg_path,
        "target-grant",
        "--challenge",
        cid,
        "--host",
        host,
        "--port",
        str(port),
    ]
    return " ".join(shlex.quote(p) for p in parts)


def _release_command(cfg: dict[str, Any], cid: str) -> str:
    cfg_path = str(cfg.get("_config_path") or common.DEFAULT_CONFIG_PATH)
    parts = ["python3", "harness/ops.py", "--config", cfg_path, "target-release", "--challenge", cid]
    return " ".join(shlex.quote(p) for p in parts)


def cmd_container_request(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    ensure_platform_dirs(cfg)
    cid = args.challenge
    dry_run = bool(getattr(args, "dry_run", False))
    no_grant = bool(getattr(args, "no_grant", False))
    try:
        adapter = load_adapter(cfg, required=True) or {}
        st = _harness_challenge_status(cfg, cid)
        if not st:
            raise PlatformError("unknown_challenge", f"unknown challenge: {cid}")
        interaction = common.get_interaction(st)
        if interaction != "remote" and not getattr(args, "force", False):
            raise PlatformError(
                "not_remote_challenge",
                f"challenge {cid} interaction={interaction}; only remote challenges may request platform containers",
            )
        store = _load_container_store(cfg)
        existing = (store.get("containers") or {}).get(cid)
        now = _now_ts()
        if isinstance(existing, dict) and _container_active(existing, now):
            # Idempotent: do not call the platform again.
            grant_result = None
            target = st.get("target") if isinstance(st.get("target"), dict) else None
            already_granted = bool(
                target
                and str(target.get("host")) == str(existing.get("host"))
                and str(target.get("port")) == str(existing.get("port"))
            )
            if not no_grant and not dry_run and not already_granted:
                grant_result = _ops_call(
                    cfg,
                    [
                        "target-grant",
                        "--challenge",
                        cid,
                        "--host",
                        str(existing.get("host")),
                        "--port",
                        str(existing.get("port")),
                    ],
                )
            ok_reused = bool(grant_result is None or grant_result.get("ok"))
            result = {
                "ok": ok_reused,
                "action": "container_request",
                "reused": True,
                "platform_request_sent": False,
                "container": existing,
                "grant": grant_result,
                "grant_command": _grant_command(cfg, cid, str(existing.get("host")), int(existing.get("port") or 0)),
                "slots": {
                    "used": len(_active_slots(cfg)[0]),
                    "max": int((cfg.get("scheduling") or {}).get("max_containers", 2)),
                },
            }
            if not ok_reused:
                result["error"] = {
                    "code": "target_grant_failed",
                    "message": "existing platform container recorded but harness target-grant failed",
                    "grant": grant_result,
                }
            _audit(cfg, "container_request", ok_reused, challenge=cid, reused=True, host=existing.get("host"), port=existing.get("port"))
            return _emit(result, 0 if ok_reused else 2)

        slots_used, active_recs, lease_cids = _active_slots(cfg)
        max_slots = int((cfg.get("scheduling") or {}).get("max_containers", 2))
        other_slots = (slots_used - {cid}) if cid in slots_used else set(slots_used)
        if max_slots > 0 and len(other_slots) >= max_slots:
            err = PlatformError(
                "container_slot_limit",
                f"all {max_slots} target slots are in use; release a container before requesting another",
                max_slots=max_slots,
                active=[{"challenge_id": r.get("challenge_id"), "host": r.get("host"), "port": r.get("port"), "expires_at": r.get("expires_at")} for r in active_recs],
                harness_leases=lease_cids,
                hint="python3 harness/platform_cli.py container release --challenge <id>",
            )
            _audit(cfg, "container_request", False, challenge=cid, error=err.code)
            return _emit({"ok": False, "action": "container_request", "error": err.to_dict()}, 2)

        platform_id = _resolve_platform_id(cfg, cid)
        vars_ = {
            "challenge_id": platform_id,
            "platform_id": platform_id,
            "harness_id": cid,
            "name": st.get("name"),
            "category": st.get("category"),
            "hypothesis": str(getattr(args, "hypothesis", "") or ""),
        }
        if dry_run:
            result = {
                "ok": True,
                "action": "container_request",
                "dry_run": True,
                "reused": False,
                "platform_request_sent": False,
                "plan": {
                    "challenge_id": cid,
                    "platform_id": platform_id,
                    "endpoint": adapter.get("base_url"),
                    "method": str((adapter.get("operations", {}).get("container_request") or {}).get("method", "POST")).upper(),
                    "path": (adapter.get("operations", {}).get("container_request") or {}).get("path"),
                },
                "slots": {"used": len(slots_used), "max": max_slots},
            }
            _audit(cfg, "container_request", True, challenge=cid, dry_run=True)
            return _emit(result)

        creds = load_credentials(cfg, tolerant=False)
        client = PlatformClient(cfg, adapter, creds)
        op = client._get_op("container_request")
        resp, meta = client.request_operation("container_request", vars_)
        settings = platform_settings(cfg)
        ok, detail = evaluate_success(op, resp, settings["response_excerpt_chars"])
        data = resp.json_data()
        receipt = parse_receipt(op, resp, ok)
        if not ok:
            err = PlatformError(
                "container_request_rejected",
                f"platform rejected container request (HTTP {resp.status})",
                status=resp.status,
                detail=detail,
                receipt=receipt,
                response=_response_excerpt(resp, settings["response_excerpt_chars"]),
            )
            _audit(cfg, "container_request", False, challenge=cid, error=err.code, status=resp.status)
            return _emit({"ok": False, "action": "container_request", "error": err.to_dict(), "receipt": receipt}, 2)
        if data is _MISSING:
            err = PlatformError(
                "invalid_json_response",
                "container response is not valid JSON",
                status=resp.status,
                response=_response_excerpt(resp, settings["response_excerpt_chars"]),
            )
            _audit(cfg, "container_request", False, challenge=cid, error=err.code, status=resp.status)
            return _emit({"ok": False, "action": "container_request", "error": err.to_dict()}, 2)
        host, port, parse_meta = _extract_host_port(data, op, adapter, resp)
        if not host or not port:
            err = PlatformError(
                "container_address_parse_failed",
                "could not parse host:port from platform response",
                status=resp.status,
                receipt=receipt,
                response=_response_excerpt(resp, settings["response_excerpt_chars"]),
                hint="configure operations.container_request.result + host_port_regex in adapter",
            )
            _audit(cfg, "container_request", False, challenge=cid, error=err.code, status=resp.status)
            return _emit({"ok": False, "action": "container_request", "error": err.to_dict(), "receipt": receipt}, 2)
        result_cfg = op.get("result") if isinstance(op.get("result"), dict) else {}
        exp_path = result_cfg.get("expires_at")
        expires_raw = _json_path(data, exp_path) if exp_path else receipt.get("expires_at")
        expires_at = _normalize_expiry(expires_raw)
        container_id = receipt.get("container_id")
        record = {
            "challenge_id": cid,
            "platform_id": platform_id,
            "host": host,
            "port": int(port),
            "expires_at": expires_at,
            "container_id": container_id,
            "status": "active",
            "requested_at": _now_iso(),
            "request_meta": {k: v for k, v in meta.items() if k != "headers"},
            "receipt": {k: v for k, v in receipt.items() if k in ("message", "receipt_id", "status", "container_id")},
            "address_source": parse_meta,
        }
        store.setdefault("containers", {})[cid] = record
        _save_container_store(cfg, store)
        grant_result = None
        if not no_grant:
            grant_result = _ops_call(
                cfg,
                ["target-grant", "--challenge", cid, "--host", host, "--port", str(port)],
            )
        ok_all = bool(grant_result is None or grant_result.get("ok"))
        result = {
            "ok": ok_all,
            "action": "container_request",
            "reused": False,
            "platform_request_sent": True,
            "container": record,
            "receipt": receipt,
            "grant": grant_result,
            "grant_command": _grant_command(cfg, cid, host, int(port)),
            "slots": {"used": len(_active_slots(cfg)[0]), "max": max_slots},
        }
        if not ok_all:
            result["error"] = {
                "code": "target_grant_failed",
                "message": "platform container created but harness target-grant failed",
                "grant": grant_result,
            }
        _audit(
            cfg,
            "container_request",
            ok_all,
            challenge=cid,
            host=host,
            port=int(port),
            expires_at=expires_at,
            target_granted=bool(grant_result and grant_result.get("ok")),
        )
        return _emit(result, 0 if ok_all else 2)
    except PlatformError as exc:
        _audit(cfg, "container_request", False, challenge=cid, error=exc.code)
        return _emit({"ok": False, "action": "container_request", "error": exc.to_dict()}, 2)


def cmd_container_status(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    ensure_platform_dirs(cfg)
    cid = getattr(args, "challenge", None)
    store = _load_container_store(cfg)
    now = _now_ts()
    remote_result: dict[str, Any] | None = None
    warnings: list[str] = []
    try:
        adapter = load_adapter(cfg, required=False, validate=True)
    except PlatformError as exc:
        adapter = None
        warnings.append(f"adapter_invalid: {exc.code}")
    if cid and adapter and isinstance(adapter.get("operations"), dict) and "container_status" in adapter["operations"]:
        try:
            creds = load_credentials(cfg, tolerant=False)
            client = PlatformClient(cfg, adapter, creds)
            op = client._get_op("container_status")
            platform_id = _resolve_platform_id(cfg, cid)
            st = _harness_challenge_status(cfg, cid) or {}
            vars_ = {
                "challenge_id": platform_id,
                "platform_id": platform_id,
                "harness_id": cid,
                "name": st.get("name"),
                "category": st.get("category"),
            }
            resp, meta = client.request_operation("container_status", vars_)
            settings = platform_settings(cfg)
            ok, detail = evaluate_success(op, resp, settings["response_excerpt_chars"])
            data = resp.json_data()
            if ok and data is not _MISSING:
                host, port, _pm = _extract_host_port(data, op, adapter, resp)
                result_cfg = op.get("result") if isinstance(op.get("result"), dict) else {}
                exp_path = result_cfg.get("expires_at")
                expires_raw = _json_path(data, exp_path) if exp_path else None
                expires_at = _normalize_expiry(expires_raw)
                rec = (store.get("containers") or {}).get(cid)
                if isinstance(rec, dict):
                    if host and port:
                        rec["host"] = host
                        rec["port"] = int(port)
                        rec["address_source"] = "status_query"
                    if expires_at:
                        rec["expires_at"] = expires_at
                    rec["last_checked_at"] = _now_iso()
                remote_result = {
                    "ok": True,
                    "status": resp.status,
                    "host": host,
                    "port": port,
                    "expires_at": expires_at,
                    "receipt": parse_receipt(op, resp, True),
                    "meta": meta,
                }
                _save_container_store(cfg, store)
            else:
                remote_result = {
                    "ok": False,
                    "status": resp.status,
                    "detail": detail,
                    "response": _response_excerpt(resp, settings["response_excerpt_chars"]),
                }
        except PlatformError as exc:
            remote_result = {"ok": False, "error": exc.to_dict()}
            warnings.append(f"container_status_error: {exc.code}")
    active_recs = [r for r in (store.get("containers") or {}).values() if _container_active(r, now)]
    all_recs = [r for r in (store.get("containers") or {}).values()]
    lease_cids = _harness_lease_cids(cfg)
    max_slots = int((cfg.get("scheduling") or {}).get("max_containers", 2))
    slot_cids = {str(r.get("challenge_id")) for r in active_recs if r.get("challenge_id")} | set(lease_cids)
    chosen = cid if cid else None
    if cid:
        record = (store.get("containers") or {}).get(cid)
        active_recs = [record] if isinstance(record, dict) and _container_active(record, now) else []
    result = {
        "ok": True,
        "action": "container_status",
        "challenge": cid,
        "active": active_recs,
        "records": all_recs if not cid else ([store.get("containers", {}).get(cid)] if (store.get("containers") or {}).get(cid) else []),
        "harness_leases": lease_cids,
        "remote": remote_result,
        "warnings": warnings,
        "slots": {"used": len(slot_cids), "max": max_slots},
    }
    _audit(cfg, "container_status", True, challenge=chosen, active_count=len(active_recs), slots_used=len(slot_cids))
    return _emit(result)


def cmd_container_release(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    ensure_platform_dirs(cfg)
    cid = args.challenge
    dry_run = bool(getattr(args, "dry_run", False))
    no_ops_release = bool(getattr(args, "no_release", False))
    try:
        adapter = load_adapter(cfg, required=True) or {}
        store = _load_container_store(cfg)
        rec = (store.get("containers") or {}).get(cid)
        if not isinstance(rec, dict):
            err = PlatformError(
                "no_container_record",
                f"no platform container recorded for {cid}",
                hint="container status lists tracked containers",
            )
            _audit(cfg, "container_release", False, challenge=cid, error=err.code)
            return _emit({"ok": False, "action": "container_release", "error": err.to_dict()}, 2)
        if str(rec.get("status") or "active") != "active":
            result = {
                "ok": True,
                "action": "container_release",
                "challenge": cid,
                "already_released": True,
                "released": False,
                "platform_request_sent": False,
                "container": rec,
                "release_command": _release_command(cfg, cid),
            }
            _audit(cfg, "container_release", True, challenge=cid, already_released=True)
            return _emit(result)
        platform_id = rec.get("platform_id") or _resolve_platform_id(cfg, cid)
        st = _harness_challenge_status(cfg, cid) or {}
        vars_ = {
            "challenge_id": platform_id,
            "platform_id": platform_id,
            "harness_id": cid,
            "container_id": rec.get("container_id") or platform_id,
            "name": st.get("name"),
            "category": st.get("category"),
        }
        if dry_run:
            result = {
                "ok": True,
                "action": "container_release",
                "dry_run": True,
                "challenge": cid,
                "platform_request_sent": False,
                "plan": {
                    "endpoint": adapter.get("base_url"),
                    "method": str((adapter.get("operations", {}).get("container_release") or {}).get("method", "POST")).upper(),
                    "path": (adapter.get("operations", {}).get("container_release") or {}).get("path"),
                    "container": rec,
                },
                "release_command": _release_command(cfg, cid),
            }
            _audit(cfg, "container_release", True, challenge=cid, dry_run=True)
            return _emit(result)
        creds = load_credentials(cfg, tolerant=False)
        client = PlatformClient(cfg, adapter, creds)
        op = client._get_op("container_release")
        resp, meta = client.request_operation("container_release", vars_)
        settings = platform_settings(cfg)
        ok, detail = evaluate_success(op, resp, settings["response_excerpt_chars"])
        receipt = parse_receipt(op, resp, ok)
        if not ok:
            err = PlatformError(
                "container_release_rejected",
                f"platform rejected container release (HTTP {resp.status})",
                status=resp.status,
                detail=detail,
                receipt=receipt,
                response=_response_excerpt(resp, settings["response_excerpt_chars"]),
            )
            _audit(cfg, "container_release", False, challenge=cid, error=err.code, status=resp.status)
            return _emit({"ok": False, "action": "container_release", "error": err.to_dict(), "receipt": receipt}, 2)
        rec["status"] = "released"
        rec["released_at"] = _now_iso()
        rec["release_receipt"] = {k: v for k, v in receipt.items() if k in ("message", "receipt_id", "status")}
        store.setdefault("containers", {})[cid] = rec
        _save_container_store(cfg, store)
        ops_result = None
        if not no_ops_release:
            ops_result = _ops_call(cfg, ["target-release", "--challenge", cid])
        ok_all = bool(ops_result is None or ops_result.get("ok"))
        result = {
            "ok": ok_all,
            "action": "container_release",
            "challenge": cid,
            "released": True,
            "platform_request_sent": True,
            "container": rec,
            "receipt": receipt,
            "target_release": ops_result,
            "release_command": _release_command(cfg, cid),
        }
        if not ok_all:
            result["error"] = {
                "code": "target_release_failed",
                "message": "platform container released but harness target-release failed",
                "target_release": ops_result,
            }
        _audit(cfg, "container_release", ok_all, challenge=cid, target_release_ok=bool(ops_result and ops_result.get("ok")))
        return _emit(result, 0 if ok_all else 2)
    except PlatformError as exc:
        _audit(cfg, "container_release", False, challenge=cid, error=exc.code)
        return _emit({"ok": False, "action": "container_release", "error": exc.to_dict()}, 2)


# ---------------------------------------------------------------------------
# Submit / submit-pending / sync
# ---------------------------------------------------------------------------


def _resolve_flag_submission_mode(args: argparse.Namespace, adapter: dict[str, Any] | None) -> tuple[bool, str]:
    explicit_dry = bool(getattr(args, "dry_run", False))
    if explicit_dry:
        return False, "dry_run"
    if bool(getattr(args, "apply", False)) or bool(getattr(args, "confirm", False)):
        return True, "apply"
    if adapter and bool(adapter.get("allow_auto_submit", False)):
        return True, "adapter_auto"
    return False, "dry_run"


def _record_platform_submission(
    cfg: dict[str, Any],
    *,
    cid: str,
    platform_id: str,
    sub_id: str,
    flag: str,
    accepted: bool,
    verdict: str,
    receipt: dict[str, Any],
    ops_recorded: bool,
) -> None:
    ensure_platform_dirs(cfg)
    try:
        store = _read_json_file(submissions_path(cfg), {"version": VERSION, "submissions": []})
        if not isinstance(store, dict) or not isinstance(store.get("submissions"), list):
            store = {"version": VERSION, "submissions": []}
    except Exception:
        store = {"version": VERSION, "submissions": []}
    store["submissions"].append(
        {
            "ts": _now_iso(),
            "challenge_id": cid,
            "platform_id": platform_id,
            "sub_id": sub_id,
            "flag_hash": _flag_hash(flag),
            "flag_len": len(flag),
            "accepted": bool(accepted),
            "verdict": verdict,
            "receipt_id": receipt.get("receipt_id"),
            "message": receipt.get("message"),
            "http_status": receipt.get("http_status"),
            "ops_recorded": bool(ops_recorded),
        }
    )
    store["version"] = VERSION
    store["updated_at"] = _now_iso()
    _write_secure_json(submissions_path(cfg), store, 0o600)


def _is_auth_or_challenge_response(
    op: dict[str, Any],
    adapter: dict[str, Any],
    resp: HttpResponse,
    accepted: bool,
) -> bool:
    if accepted:
        return False
    auth_cfg = adapter.get("auth") if isinstance(adapter.get("auth"), dict) else {}
    statuses = auth_cfg.get("auth_failure_statuses")
    if not isinstance(statuses, list):
        statuses = list(DEFAULT_AUTH_FAILURE_STATUSES)
    status_set = {int(x) for x in statuses if str(x).isdigit()}
    text = resp.text
    if DEFAULT_CHALLENGE_PATTERN.search(text):
        return True
    pattern = auth_cfg.get("challenge_regex")
    if pattern:
        with contextlib.suppress(Exception):
            if re.search(str(pattern), text, re.I):
                return True
    if int(resp.status) in status_set:
        data = resp.json_data()
        # A JSON business rejection (e.g. {"ok": false, "msg": "wrong flag"})
        # can legitimately arrive with 403; only treat it as auth when JSON is
        # absent or the CSRF layer was involved.
        if data is _MISSING or not isinstance(data, dict) or resp.status == 401:
            return True
        if ((adapter.get("auth") or {}).get("csrf") or {}).get("enabled"):
            return True
    return False


def _submit_one(
    cfg: dict[str, Any],
    adapter: dict[str, Any],
    client: PlatformClient,
    candidate: dict[str, Any],
    *,
    apply: bool,
    force: bool = False,
) -> dict[str, Any]:
    cid = candidate["challenge_id"]
    sub_id = candidate.get("sub_id") or "main"
    flag = candidate["flag"]
    platform_id = candidate.get("platform_id") or _resolve_platform_id(cfg, cid)
    st = _harness_challenge_status(cfg, cid) or {}
    item_out: dict[str, Any] = {
        "challenge_id": cid,
        "platform_id": platform_id,
        "sub_id": sub_id,
        "title": candidate.get("title"),
        "confidence": candidate.get("confidence"),
        "flag": flag,
        "flag_len": len(flag),
        "flag_hash": _flag_hash(flag)[:16],
        "sent": False,
        "accepted": None,
        "recorded": False,
    }
    if not apply:
        item_out["plan"] = "would_submit"
        item_out["verdict"] = "planned"
        item_out["endpoint"] = {
            "base_url": adapter.get("base_url"),
            "method": str((adapter.get("operations", {}).get("flag_submit") or {}).get("method", "POST")).upper(),
            "path": (adapter.get("operations", {}).get("flag_submit") or {}).get("path"),
        }
        return item_out

    platform_id = _resolve_platform_id(cfg, cid)
    item_out["platform_id"] = platform_id
    vars_ = {
        "challenge_id": platform_id,
        "platform_id": platform_id,
        "harness_id": cid,
        "sub_id": sub_id,
        "flag": flag,
        "name": st.get("name") or candidate.get("name"),
        "category": st.get("category") or candidate.get("category"),
    }
    op = client._get_op("flag_submit")
    settings = platform_settings(cfg)
    try:
        resp, meta = client.request_operation("flag_submit", vars_)
    except PlatformError as exc:
        item_out.update(
            {
                "sent": False,
                "accepted": False,
                "verdict": "error",
                "recorded": False,
                "needs_human": True,
                "error": exc.to_dict(),
            }
        )
        return item_out
    item_out["sent"] = True
    item_out["request"] = {k: v for k, v in meta.items() if k != "headers"}
    try:
        ok_receipt, detail = evaluate_success(op, resp, settings["response_excerpt_chars"])
    except PlatformError as exc:
        # Non-JSON response / malformed body: operational ambiguity, do not
        # mark the flag as platform-rejected.
        item_out.update(
            {
                "accepted": False,
                "verdict": "error",
                "recorded": False,
                "needs_human": True,
                "error": exc.to_dict(),
            }
        )
        return item_out
    if _is_auth_or_challenge_response(op, adapter, resp, ok_receipt):
        err = PlatformError(
            "platform_auth_or_challenge_required",
            "platform response indicates login/CSRF/captcha/2FA requirement; human action needed",
            status=resp.status,
            response=_response_excerpt(resp, settings["response_excerpt_chars"]),
        )
        item_out.update(
            {
                "accepted": False,
                "verdict": "needs_human",
                "recorded": False,
                "needs_human": True,
                "error": err.to_dict(),
            }
        )
        return item_out
    receipt = parse_receipt(op, resp, ok_receipt)
    item_out["receipt"] = receipt
    item_out["response"] = _response_excerpt(resp, min(300, settings["response_excerpt_chars"]))
    reason = _REDACTOR.redact_text(str(receipt.get("message") or ("platform confirmed" if ok_receipt else "platform rejected")))
    ops_args = [
        "flag-result",
        "--challenge",
        cid,
        "--sub",
        sub_id,
        "--flag",
        flag,
        "--ok" if ok_receipt else "--fail",
        "--reason",
        reason,
    ]
    ops_result = _ops_call(cfg, ops_args)
    item_out["ops"] = {
        "ok": ops_result.get("ok"),
        "code": ops_result.get("code"),
        "status": (ops_result.get("result") or {}).get("status") if isinstance(ops_result.get("result"), dict) else None,
        "progress": (ops_result.get("result") or {}).get("progress") if isinstance(ops_result.get("result"), dict) else None,
    }
    item_out["recorded"] = bool(ops_result.get("ok"))
    item_out["accepted"] = bool(ok_receipt)
    item_out["verdict"] = "confirmed" if ok_receipt else "rejected"
    if not ops_result.get("ok"):
        item_out["ops_error"] = ops_result.get("error") or ops_result.get("result")
    _record_platform_submission(
        cfg,
        cid=cid,
        platform_id=platform_id,
        sub_id=sub_id,
        flag=flag,
        accepted=ok_receipt,
        verdict=item_out["verdict"],
        receipt=receipt,
        ops_recorded=bool(ops_result.get("ok")),
    )
    return item_out


def _run_submission_batch(
    cfg: dict[str, Any],
    adapter: dict[str, Any] | None,
    candidates: list[dict[str, Any]],
    skipped: list[dict[str, Any]],
    *,
    apply: bool,
    mode: str,
    action: str,
    adapter_configured: bool,
) -> dict[str, Any]:
    client: PlatformClient | None = None
    if apply:
        assert adapter is not None
        creds = load_credentials(cfg, tolerant=False)
        client = PlatformClient(cfg, adapter, creds)
        # Validate operation before processing batch.
        try:
            client._get_op("flag_submit")
        except PlatformError as exc:
            return {
                "ok": False,
                "action": action,
                "mode": mode,
                "apply": apply,
                "error": exc.to_dict(),
                "summary": {"planned": 0, "sent": 0, "accepted": 0, "rejected": 0, "errors": 1, "skipped": len(skipped)},
            }
    items: list[dict[str, Any]] = []
    summary = {
        "planned": 0,
        "sent": 0,
        "accepted": 0,
        "rejected": 0,
        "errors": 0,
        "skipped": len(skipped),
        "needs_human": 0,
    }
    for cand in candidates:
        cand2 = dict(cand)
        cand2["platform_id"] = _resolve_platform_id(cfg, cand["challenge_id"])
        item = _submit_one(cfg, adapter or {}, client, cand2, apply=apply)  # type: ignore[arg-type]
        if apply and client is None:
            item = {
                **cand2,
                "sent": False,
                "accepted": False,
                "verdict": "error",
                "recorded": False,
                "error": {"code": "client_unavailable", "message": "HTTP client unavailable"},
            }
        if not apply:
            summary["planned"] += 1
        else:
            if item.get("sent"):
                summary["sent"] += 1
            if item.get("accepted") is True:
                summary["accepted"] += 1
            elif item.get("verdict") == "rejected":
                summary["rejected"] += 1
            elif item.get("verdict") in ("error", "needs_human"):
                summary["errors"] += 1
                if item.get("needs_human"):
                    summary["needs_human"] += 1
            if item.get("verdict") in ("confirmed", "rejected") and not item.get("recorded"):
                summary["errors"] += 1
                summary["needs_human"] += 1
        items.append(item)
    ok = summary["errors"] == 0
    _audit(
        cfg,
        action,
        ok,
        mode=mode,
        apply=apply,
        adapter_allow_auto_submit=bool((adapter or {}).get("allow_auto_submit", False)),
        adapter_configured=adapter_configured,
        **{
            "planned": summary["planned"],
            "sent": summary["sent"],
            "accepted": summary["accepted"],
            "rejected": summary["rejected"],
            "errors": summary["errors"],
            "skipped": summary["skipped"],
            "items": [
                {
                    "challenge_id": i.get("challenge_id"),
                    "sub_id": i.get("sub_id"),
                    "verdict": i.get("verdict"),
                    "accepted": i.get("accepted"),
                    "flag_hash": i.get("flag_hash"),
                }
                for i in items
            ],
        },
    )
    return {
        "ok": ok,
        "action": action,
        "mode": mode,
        "apply": apply,
        "adapter_allow_auto_submit": bool((adapter or {}).get("allow_auto_submit", False)),
        "adapter_configured": adapter_configured,
        "items": items,
        "skipped": skipped,
        "summary": summary,
    }


def _explicit_candidate(cfg: dict[str, Any], cid: str, flag: str, sub_id: str) -> dict[str, Any] | None:
    st = _harness_challenge_status(cfg, cid)
    if not st:
        return None
    items = _find_local_flag_items(cfg, cid)
    match = None
    for item in items:
        if item.get("flag") == flag and (sub_id in (None, "", item.get("sub_id"))):
            match = item
            break
    if match is None:
        for item in items:
            if item.get("flag") == flag:
                match = item
                break
    if match:
        return {
            "challenge_id": cid,
            "sub_id": sub_id or match.get("sub_id") or "main",
            "flag": flag,
            "confidence": match.get("confidence"),
            "verified": match.get("verified"),
            "needs_review": match.get("needs_review"),
            "platform_status": match.get("platform_status"),
            "platform_verified": match.get("platform_verified"),
            "challenge_status": match.get("challenge_status"),
            "title": match.get("title"),
            "category": match.get("category"),
            "name": match.get("name"),
            "item": match,
        }
    return {
        "challenge_id": cid,
        "sub_id": sub_id or "main",
        "flag": flag,
        "confidence": None,
        "verified": False,
        "needs_review": False,
        "platform_status": None,
        "platform_verified": False,
        "challenge_status": st.get("status"),
        "title": st.get("title"),
        "category": st.get("category"),
        "name": st.get("name"),
        "item": None,
    }


def _run_explicit_submit(
    args: argparse.Namespace,
    cfg: dict[str, Any],
    *,
    action: str = "submit",
    adapter: dict[str, Any] | None = None,
    adapter_configured: bool = False,
) -> int:
    cid = args.challenge
    flag = str(getattr(args, "flag", "") or "").strip()
    sub_raw = getattr(args, "sub", None)
    sub_id = str(sub_raw) if sub_raw not in (None, "") else ""
    force = bool(getattr(args, "force", False))
    retry_failed = bool(getattr(args, "retry_failed", False))
    st = _harness_challenge_status(cfg, cid)
    if not st:
        return _emit(
            {"ok": False, "action": action, "error": {"code": "unknown_challenge", "message": f"unknown challenge: {cid}"}},
            2,
        )
    if not flag:
        return _emit(
            {"ok": False, "action": action, "error": {"code": "missing_flag", "message": "--flag is required for explicit submit"}},
            2,
        )
    cand = _explicit_candidate(cfg, cid, flag, sub_id)
    assert cand is not None
    apply, mode = _resolve_flag_submission_mode(args, adapter)
    if apply and not adapter_configured:
        return _emit(
            {
                "ok": False,
                "action": action,
                "mode": mode,
                "error": {
                    "code": "adapter_not_configured",
                    "message": "adapter is required for --apply submit",
                },
            },
            2,
        )
    ledger_rec = None
    for rec in _ledger_records(cfg):
        if str(rec.get("challenge_id") or "") != cid:
            continue
        if str(rec.get("flag") or "").strip() != flag:
            continue
        rec_sub = str(rec.get("sub_id") or "main")
        if sub_id and rec_sub != str(cand["sub_id"]):
            continue
        if not sub_id and rec_sub != str(cand["sub_id"]) and cand.get("item") is not None:
            continue
        ledger_rec = rec
        if not sub_id and cand.get("item") is None:
            cand["sub_id"] = rec_sub
        if rec_sub == str(cand["sub_id"]):
            break
    ledger_valid = bool(ledger_rec and ledger_rec.get("valid"))
    ledger_conf = None
    if ledger_rec:
        rawc = ledger_rec.get("flag_confidence", ledger_rec.get("confidence"))
        if rawc:
            ledger_conf = common.normalize_flag_confidence(rawc, default="high")
    submitted = _submitted_records(cfg)
    reasons = _eligibility_reasons(
        cfg,
        cid=cid,
        sub_id=str(cand["sub_id"]),
        flag=flag,
        item=cand.get("item"),
        challenge_status=st.get("status"),
        ledger_valid=ledger_valid,
        ledger_conf=ledger_conf,
        submitted=submitted,
        allow_retry_failed=retry_failed,
    )
    if reasons and not force:
        result = {
            "ok": False,
            "action": action,
            "mode": mode,
            "apply": False,
            "error": {
                "code": "flag_not_eligible",
                "message": "flag does not satisfy local verification/confidence/dedupe rules",
                "reasons": reasons,
                "hint": "use --force only for an explicit operator override",
            },
            "item": {
                "challenge_id": cid,
                "sub_id": cand["sub_id"],
                "flag": flag,
                "confidence": cand.get("confidence"),
                "reasons": reasons,
            },
        }
        _audit(cfg, action, False, challenge=cid, sub_id=cand["sub_id"], error="flag_not_eligible", reasons=reasons, flag_hash=_flag_hash(flag)[:16])
        return _emit(result, 2)
    if apply and adapter is None:
        adapter = load_adapter(cfg, required=True)
    # Submit only this candidate through the batch machinery (with empty skipped).
    batch = _run_submission_batch(
        cfg,
        adapter,
        [cand],
        [],
        apply=apply,
        mode=mode,
        action=action,
        adapter_configured=adapter_configured,
    )
    item = (batch.get("items") or [None])[0]
    result = {
        "ok": bool(batch.get("ok")),
        "action": action,
        "mode": mode,
        "apply": apply,
        "adapter_allow_auto_submit": batch.get("adapter_allow_auto_submit"),
        "adapter_configured": adapter_configured,
        "item": item,
        "summary": batch.get("summary"),
    }
    if batch.get("error"):
        result["error"] = batch["error"]
    if item:
        result["sent"] = item.get("sent")
        result["accepted"] = item.get("accepted")
        result["verdict"] = item.get("verdict")
        result["recorded"] = item.get("recorded")
    return _emit(result, 0 if result["ok"] else 2)


def cmd_submit(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    ensure_platform_dirs(cfg)
    pending_mode = bool(getattr(args, "pending", False) or getattr(args, "from_ledger", False))
    challenge = getattr(args, "challenge", None)
    flag = getattr(args, "flag", None)
    adapter = None
    adapter_configured = False
    try:
        adapter = load_adapter(cfg, required=False, validate=True)
        adapter_configured = adapter is not None
    except PlatformError as exc:
        if not pending_mode and flag and str(flag).strip() and not bool(getattr(args, "dry_run", False)):
            return _emit({"ok": False, "action": "submit", "error": exc.to_dict()}, 2)
        adapter = None
        adapter_configured = False
        if not pending_mode:
            adapter_err = exc.to_dict()
        else:
            adapter_err = exc.to_dict()
        if pending_mode:
            return _emit({"ok": False, "action": "submit", "error": adapter_err}, 2)
    if flag and str(flag).strip() and not pending_mode:
        return _run_explicit_submit(args, cfg, action="submit", adapter=adapter, adapter_configured=adapter_configured)
    # Pending / from-ledger mode (also supports --challenge filter without --flag).
    apply, mode = _resolve_flag_submission_mode(args, adapter)
    if apply and not adapter_configured:
        return _emit(
            {
                "ok": False,
                "action": "submit",
                "mode": mode,
                "error": {"code": "adapter_not_configured", "message": "adapter is required for --apply submit"},
            },
            2,
        )
    candidates, skipped = _collect_pending(cfg, allow_retry_failed=bool(getattr(args, "retry_failed", False)))
    if challenge:
        skipped.extend({**c, "reasons": (c.get("reasons") or []) + ["filtered_by_challenge"]} for c in candidates if c["challenge_id"] != challenge)
        candidates = [c for c in candidates if c["challenge_id"] == challenge]
    batch = _run_submission_batch(
        cfg,
        adapter,
        candidates,
        skipped,
        apply=apply,
        mode=mode,
        action="submit_pending" if pending_mode else "submit",
        adapter_configured=adapter_configured,
    )
    return _emit(batch, 0 if batch.get("ok") else 2)


def cmd_submit_pending(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    ensure_platform_dirs(cfg)
    adapter = None
    adapter_configured = False
    try:
        adapter = load_adapter(cfg, required=False, validate=True)
        adapter_configured = adapter is not None
    except PlatformError as exc:
        return _emit({"ok": False, "action": "submit_pending", "error": exc.to_dict()}, 2)
    apply, mode = _resolve_flag_submission_mode(args, adapter)
    if apply and not adapter_configured:
        return _emit(
            {
                "ok": False,
                "action": "submit_pending",
                "mode": mode,
                "error": {"code": "adapter_not_configured", "message": "adapter is required for --apply submit-pending"},
            },
            2,
        )
    candidates, skipped = _collect_pending(cfg, allow_retry_failed=bool(getattr(args, "retry_failed", False)))
    batch = _run_submission_batch(
        cfg,
        adapter,
        candidates,
        skipped,
        apply=apply,
        mode=mode,
        action="submit_pending",
        adapter_configured=adapter_configured,
    )
    return _emit(batch, 0 if batch.get("ok") else 2)


def cmd_sync(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    ensure_platform_dirs(cfg)
    adapter = None
    adapter_configured = False
    try:
        adapter = load_adapter(cfg, required=False, validate=True)
        adapter_configured = adapter is not None
    except PlatformError as exc:
        return _emit({"ok": False, "action": "sync", "error": exc.to_dict()}, 2)
    apply, mode = _resolve_flag_submission_mode(args, adapter)
    if apply and not adapter_configured:
        return _emit(
            {
                "ok": False,
                "action": "sync",
                "mode": mode,
                "error": {"code": "adapter_not_configured", "message": "adapter is required for --apply sync"},
            },
            2,
        )
    candidates, skipped = _collect_pending(cfg, allow_retry_failed=bool(getattr(args, "retry_failed", False)))
    batch = _run_submission_batch(
        cfg,
        adapter,
        candidates,
        skipped,
        apply=apply,
        mode=mode,
        action="submit_pending",
        adapter_configured=adapter_configured,
    )
    # Container status (local + harness leases; remote query only with challenge arg).
    store = _load_container_store(cfg)
    now = _now_ts()
    active_recs = [r for r in (store.get("containers") or {}).values() if _container_active(r, now)]
    lease_cids = _harness_lease_cids(cfg)
    max_slots = int((cfg.get("scheduling") or {}).get("max_containers", 2))
    slot_cids = {str(r.get("challenge_id")) for r in active_recs if r.get("challenge_id")} | set(lease_cids)
    result = {
        "ok": bool(batch.get("ok")),
        "action": "sync",
        "mode": mode,
        "apply": apply,
        "adapter_allow_auto_submit": bool((adapter or {}).get("allow_auto_submit", False)),
        "adapter_configured": adapter_configured,
        "submissions": batch,
        "containers": {
            "active": active_recs,
            "harness_leases": lease_cids,
            "slots": {"used": len(slot_cids), "max": max_slots},
        },
    }
    _audit(
        cfg,
        "sync",
        bool(result["ok"]),
        mode=mode,
        apply=apply,
        sent=(batch.get("summary") or {}).get("sent"),
        accepted=(batch.get("summary") or {}).get("accepted"),
        errors=(batch.get("summary") or {}).get("errors"),
        active_containers=len(slot_cids),
    )
    return _emit(result, 0 if result["ok"] else 2)


# ---------------------------------------------------------------------------
# Argument parser / main
# ---------------------------------------------------------------------------


class JsonArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # type: ignore[override]
        print(
            json.dumps(
                {
                    "ok": False,
                    "action": "cli",
                    "error": {
                        "code": "usage_error",
                        "message": _REDACTOR.redact_text(str(message)),
                    },
                },
                ensure_ascii=False,
            )
        )
        raise SystemExit(2)


def _add_common(p: argparse.ArgumentParser) -> argparse.ArgumentParser:
    p.add_argument("--config", default=argparse.SUPPRESS)
    p.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    return p


def build_parser() -> argparse.ArgumentParser:
    ap = JsonArgumentParser(description="CTF platform operations CLI (JSON stdout)")
    ap.add_argument("--config", default=None)
    ap.add_argument("--json", action="store_true", default=False)
    sub = ap.add_subparsers(dest="cmd", required=True, parser_class=JsonArgumentParser)

    p = sub.add_parser("doctor", help="platform config/credential status (redacted)")
    _add_common(p)
    p.set_defaults(handler=cmd_doctor)

    p = sub.add_parser("status", help="alias for doctor")
    _add_common(p)
    p.set_defaults(handler=cmd_doctor, action_name="status")

    # cookie
    pc = sub.add_parser("cookie", help="cookie credential store (state/platform, 0600)")
    csub = pc.add_subparsers(dest="subcmd", required=True, parser_class=JsonArgumentParser)
    p = csub.add_parser("status", help="show cookie presence/expiry/length only")
    _add_common(p)
    p.set_defaults(handler=cmd_cookie_status)
    p = csub.add_parser("import", aliases=["set"], help="import Cookie header/JSON/Netscape from file or stdin")
    _add_common(p)
    p.add_argument("--file", default="-", help="input file path, or - for stdin (preferred)")
    p.add_argument("--format", choices=("auto", "header", "json", "netscape"), default="auto")
    p.add_argument("--domain", default="", help="optional cookie domain when importing a raw header")
    p.add_argument("--header", default=None, help="raw Cookie header (discouraged: leaks in process list/history)")
    p.set_defaults(handler=cmd_cookie_import)
    p = csub.add_parser("clear", help="delete stored cookies")
    _add_common(p)
    p.set_defaults(handler=cmd_cookie_clear)

    # adapter
    pa = sub.add_parser("adapter", help="platform adapter config (state/platform/adapter.json)")
    asub = pa.add_subparsers(dest="subcmd", required=True, parser_class=JsonArgumentParser)
    p = asub.add_parser("show", help="show adapter + validation summary")
    _add_common(p)
    p.set_defaults(handler=cmd_adapter_show)
    p = asub.add_parser("set", aliases=["import"], help="set/import adapter JSON from file or stdin")
    _add_common(p)
    p.add_argument("--file", default="-", help="adapter JSON file, or - for stdin")
    p.set_defaults(handler=cmd_adapter_set)

    # probe / discover
    for name in ("probe", "discover"):
        p = sub.add_parser(name, help="discover platform endpoints from a page or HAR")
        _add_common(p)
        p.add_argument("--url", default=None, help="page URL to fetch with stored cookies")
        p.add_argument("--har", default=None, help="browser HAR file to analyze")
        p.set_defaults(handler=cmd_probe)

    # challenges
    pch = sub.add_parser("challenges", help="list/pull platform challenges into inbox/intake")
    chsub = pch.add_subparsers(dest="subcmd", required=True, parser_class=JsonArgumentParser)
    p = chsub.add_parser("list", help="list platform challenges")
    _add_common(p)
    p.set_defaults(handler=cmd_challenges_list)
    for name in ("pull", "fetch"):
        p = chsub.add_parser(name, help="pull challenges + attachments (and intake)")
        _add_common(p)
        p.add_argument("--challenge", default=None, help="only pull one challenge (harness or platform id)")
        p.add_argument("--no-intake", action="store_true", help="download files to state/inbox only")
        p.add_argument("--keep-inbox", action="store_true", help="keep staging bundle after intake")
        p.add_argument("--force", action="store_true", help="overwrite existing challenge on intake")
        p.set_defaults(handler=cmd_challenges_pull)

    # container / targets
    for group in ("container", "targets"):
        pco = sub.add_parser(group, help="dynamic container/target request/status/release")
        cosub = pco.add_subparsers(dest="subcmd", required=True, parser_class=JsonArgumentParser)
        p = cosub.add_parser("request", help="request a platform container and grant target")
        _add_common(p)
        p.add_argument("--challenge", required=True)
        p.add_argument("--hypothesis", default="")
        p.add_argument("--dry-run", action="store_true")
        p.add_argument("--no-grant", action="store_true", help="do not call ops.py target-grant")
        p.add_argument("--force", action="store_true", help="allow non-remote challenge (not recommended)")
        p.set_defaults(handler=cmd_container_request)
        p = cosub.add_parser("status", help="show container/target slots and optional remote status")
        _add_common(p)
        p.add_argument("--challenge", default=None)
        p.set_defaults(handler=cmd_container_status)
        p = cosub.add_parser("release", help="release platform container and target")
        _add_common(p)
        p.add_argument("--challenge", required=True)
        p.add_argument("--dry-run", action="store_true")
        p.add_argument("--no-release", action="store_true", help="do not call ops.py target-release")
        p.set_defaults(handler=cmd_container_release)

    # submit
    p = sub.add_parser("submit", help="submit an explicit flag or pending verified flags")
    _add_common(p)
    p.add_argument("--challenge", default=None)
    p.add_argument("--flag", default=None)
    p.add_argument("--sub", default=None)
    p.add_argument("--pending", action="store_true", help="process pending verified flags")
    p.add_argument("--from-ledger", action="store_true", help="process pending verified flags")
    p.add_argument("--apply", action="store_true")
    p.add_argument("--confirm", action="store_true")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--force", action="store_true")
    p.add_argument("--retry-failed", action="store_true")
    p.set_defaults(handler=cmd_submit)

    p = sub.add_parser("submit-pending", help="one-shot submit all eligible verified pending flags")
    _add_common(p)
    p.add_argument("--apply", action="store_true")
    p.add_argument("--confirm", action="store_true")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--retry-failed", action="store_true")
    p.set_defaults(handler=cmd_submit_pending)

    p = sub.add_parser("sync", help="one-shot submit-pending + container status")
    _add_common(p)
    p.add_argument("--apply", action="store_true")
    p.add_argument("--confirm", action="store_true")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--retry-failed", action="store_true")
    p.set_defaults(handler=cmd_sync)

    return ap


def main(argv: list[str] | None = None) -> int:
    global _REDACTOR
    _REDACTOR = Redactor()
    argv = list(sys.argv[1:] if argv is None else argv)
    top_config = None
    for i, tok in enumerate(argv):
        if tok == "--config" and i + 1 < len(argv):
            top_config = argv[i + 1]
        elif tok.startswith("--config="):
            top_config = tok.split("=", 1)[1]
    ap = build_parser()
    try:
        args = ap.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code or 0) if isinstance(exc.code, int) and exc.code == 0 else int(exc.code or 2)
    config_path = top_config or getattr(args, "config", None)
    try:
        cfg = common.load_config(config_path)
    except Exception as exc:
        return _emit(
            {
                "ok": False,
                "action": getattr(args, "cmd", "cli"),
                "error": {"code": "config_load_failed", "message": _REDACTOR.redact_text(str(exc))},
            },
            2,
        )
    # Pre-register stored cookie secrets so they can never appear in output/errors.
    with contextlib.suppress(Exception):
        _register_credentials(load_credentials(cfg, tolerant=True))
    handler = getattr(args, "handler", None)
    if handler is None:
        return _emit(
            {"ok": False, "action": getattr(args, "cmd", "cli"), "error": {"code": "unknown_command", "message": "unknown command"}},
            2,
        )
    action = getattr(args, "action_name", None) or getattr(args, "cmd", "platform")
    try:
        if handler is cmd_doctor:
            return handler(args, cfg, action=action)
        return handler(args, cfg)
    except PlatformError as exc:
        with contextlib.suppress(Exception):
            _audit(cfg, str(action), False, error=exc.code)
        return _emit({"ok": False, "action": action, "error": exc.to_dict()}, 2)
    except Exception as exc:
        with contextlib.suppress(Exception):
            _audit(cfg, str(action), False, error="internal_error")
        return _emit(
            {
                "ok": False,
                "action": action,
                "error": {"code": "internal_error", "message": _REDACTOR.redact_text(str(exc))},
            },
            2,
        )


if __name__ == "__main__":
    raise SystemExit(main())
