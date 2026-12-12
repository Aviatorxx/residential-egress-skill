#!/usr/bin/env python3
"""Residential Egress CLI — zero-dependency stdlib toolkit for AI agents and humans.

Provides deterministic, machine-readable (--json) helpers for:
  1. Environment diagnostics (`doctor`)
  2. Exit IP stability, ISP/hosting/proxy, PTR, and audit-ledger verification (`check-ip`)
  3. OpenVPN (.ovpn) security auditing & sanitization (`ovpn-audit`)
  4. URnetwork Operator API workflows (`urnetwork login|locations|providers|create|list|remove|rotate|export`)
  5. VPN Gate asset triage, safe residential harvesting, and Mihomo subscription generation
     (`vpngate decide|harvest|build-sub`)

Requires Python 3.9+ standard library only. Uses `curl --config -` (stdin) for proxy
probes. Use --proxy-stdin or --proxy-user-stdin to keep secrets out of Python argv.
"""

from __future__ import annotations

import argparse
import base64
import csv
import datetime as dt
import io
import ipaddress
import json
import os
import re
import shutil
import socket
import tempfile
import threading
import http.client
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

VERSION = "2.1.0"
URNETWORK_API_BASE = os.environ.get("URNETWORK_API_BASE", "https://api.bringyour.com").rstrip("/")
VPNGATE_FEED_URL = os.environ.get("VPNGATE_FEED_URL", "https://www.vpngate.net/api/iphone/")
DEFAULT_CONFIG_DIR = Path(
    os.environ.get("RESIDENTIAL_EGRESS_CONFIG_DIR", str(Path.home() / ".config" / "residential-egress"))
)
DEFAULT_URNETWORK_CREDS = DEFAULT_CONFIG_DIR / "urnetwork.json"
MIN_MIHOMO_VERSION = (1, 19, 34)

# Dangerous OpenVPN directives capable of arbitrary command execution or host tampering
OVPN_CRITICAL_DIRECTIVES = {
    "config": "Loads an external configuration that was not audited.",
    "iproute": "Selects an external networking command.",
    "capath": "References a local trust directory.",
    "pkcs11-providers": "Loads an external PKCS#11 provider.",
    "providers": "Loads external cryptographic providers.",
    "engine": "Selects an external cryptographic engine.",
    "client-crresponse": "Executes a client challenge handler.",
    "auth-user-pass": "References credentials or prompts for secrets.",
    "askpass": "Reads a private key passphrase.",
    "http-proxy-user-pass": "References local proxy credentials.",
    "script-security": "Allows OpenVPN to execute external binaries/scripts (RCE vector on untrusted configs).",
    "up": "Executes arbitrary command after TUN/TAP device opens.",
    "down": "Executes arbitrary command after TUN/TAP device closes.",
    "route-up": "Executes arbitrary command after routes are added.",
    "route-pre-down": "Executes arbitrary command before routes are removed.",
    "ipchange": "Executes arbitrary command when remote IP changes.",
    "client-connect": "Executes arbitrary command on client connect.",
    "client-disconnect": "Executes arbitrary command on client disconnect.",
    "learn-address": "Executes arbitrary command when learning client address.",
    "auth-user-pass-verify": "Executes arbitrary script for credential verification.",
    "tls-verify": "Executes arbitrary command during TLS certificate verification.",
    "tls-crypt-v2-verify": "Executes arbitrary command for tls-crypt-v2 metadata verification.",
    "plugin": "Loads arbitrary shared library (.so/.dll) into the OpenVPN process.",
    "setenv": "Injects environment variables into hook scripts.",
    "setenv-safe": "Injects environment variables into hook scripts.",
}

OVPN_WARNING_DIRECTIVES = {
    "management": "Opens a management interface socket/port; verify bind address.",
    "cd": "Changes working directory before initialization.",
    "chroot": "Alters filesystem root; review before running as root.",
    "writepid": "Writes PID to an arbitrary path specified by the config.",
    "log": "Writes logs to a config-specified path.",
    "log-append": "Appends logs to a config-specified path.",
    "status": "Writes status output to a config-specified path.",
    "up-restart": "Re-runs up/down scripts on restart.",
    "down-pre": "Runs down script before closing TUN/TAP.",
    "allow-pull-fqdn": "Allows server to push DNS-resolved routes/endpoints.",
}

# Known residential broadband PTR suffixes (heuristic positive signal, not absolute proof)
RESIDENTIAL_PTR_PATTERNS = [
    r"\.sbcglobal\.net$",
    r"\.hsd\d+\.[a-z]{2}\.comcast\.net$",
    r"\.comcast\.net$",
    r"\.res\.spectrum\.com$",
    r"\.rr\.com$",
    r"\.fios\.verizon\.net$",
    r"\.verizon\.net$",
    r"\.cox\.net$",
    r"\.centurylink\.net$",
    r"\.frontiernet\.net$",
    r"\.att\.net$",
    r"\.pavlovmedia\.net$",
    r"\.googlefiber\.net$",
    r"\.optimum\.net$",
    r"\.charter\.com$",
    r"\.bbtec\.net$",
    r"\.mesh\.ad\.jp$",
    r"\.ocn\.ne\.jp$",
    r"\.home\.ne\.jp$",
    r"\.dion\.ne\.jp$",
    r"\.so-net\.ne\.jp$",
    r"\.plala\.or\.jp$",
    r"\.vectant\.ne\.jp$",
    r"\.ucom\.ne\.jp$",
    r"\.iij\.ad\.jp$",
    r"\.iij4u\.or\.jp$",
    r"\.flets-east\.jp$",
    r"\.flets-west\.jp$",
    r"\.eonet\.ne\.jp$",
    r"\.zaq\.ne\.jp$",
    r"\.biglobe\.ne\.jp$",
    r"\.btcentralplus\.com$",
    r"\.virginm\.net$",
    r"\.zen\.co\.uk$",
    r"\.skybroadband\.com$",
    r"\.plus\.com$",
    r"\.t-ipconnect\.de$",
    r"\.vodafone\.de$",
    r"\.proxad\.net$",
    r"\.wanadoo\.fr$",
    r"\.telus\.net$",
    r"\.rogers\.com$",
    r"\.hinet\.net$",
    r"\.kornet\.net$",
    r"\.hanaro\.com$",
    r"\.skbroadband\.com$",
    r"\.dacom\.net$",
    r"\.lgdacom\.net$",
    r"\.boranet\.net$",
    r"\.powercomm\.com$",
]

# Known datacenter / cloud PTR or org signals
DATACENTER_PATTERNS = [
    r"amazonaws\.com$",
    r"googleusercontent\.com$",
    r"digitalocean\.com$",
    r"vultr\.com$",
    r"linode\.com$",
    r"hetzner\.",
    r"ovh\.(net|com)$",
    r"contabo\.",
    r"oraclecloud\.com$",
    r"azure\.com$",
    r"cloudflare\.com$",
    r"choopa\.net$",
]

PUBLIC_RELAY_PATTERNS = [
    r"^public-vpn-\d+",
    r"\.opengw\.net$",
]


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def mask_secret(value: Optional[str]) -> str:
    return "***" if value else ""


def mask_proxy_url(url: Optional[str], auth_token: Optional[str] = None) -> str:
    if not url:
        return ""
    try:
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname or ""
        # Only retain a known public suffix. Even short or numeric labels can be tokens.
        suffix = ".proxy.bringyour.com" if host.endswith(".proxy.bringyour.com") else ""
        port = f":{parts.port}" if parts.port else ""
        return f"{parts.scheme}://***{suffix}{port}"
    except ValueError:
        return "***"


class ResponseError(ValueError):
    """An upstream response failed validation."""


class InputError(ValueError):
    """A fixed diagnostic safe for display in JSON and text."""


def checked_url(value: str, *, proxy: bool = False, loopback: bool = False):
    if not value or re.search(r'[\s\x00-\x1f\x7f"\\]', value):
        raise InputError("Invalid URL characters.")
    try:
        parts = urllib.parse.urlsplit(value)
        host, port = parts.hostname, parts.port
    except ValueError:
        raise InputError("Invalid URL or port.") from None
    if not host or port == 0 or parts.fragment:
        raise InputError("A valid host and port without a fragment are required.")
    if proxy:
        if (
            parts.scheme not in ("http", "https", "socks5", "socks5h")
            or parts.path not in ("", "/")
            or parts.query
        ):
            raise InputError("Expected an HTTP(S) or SOCKS5(H) proxy without a path or query.")
    elif parts.username is not None or not (
        parts.scheme == "https" or (loopback and parts.scheme == "http" and host in ("127.0.0.1", "::1"))
    ):
        raise InputError("Expected an HTTPS endpoint without userinfo.")
    return parts


def private_write(path: Path, data: str, *, replace: bool = False) -> None:
    """Publish a complete private file. Never follow an existing output symlink."""
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise InputError("Refusing a symlink or special output file.")
    fd, tmp = tempfile.mkstemp(dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if replace:
            os.replace(tmp, path)
        else:
            os.link(tmp, path)  # fail atomically if another writer won
    finally:
        Path(tmp).unlink(missing_ok=True)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def read_object(response, limit: int = 4_194_304) -> Dict[str, Any]:
    data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Oversized response")
    value = json.loads(data)
    if not isinstance(value, dict):
        raise ValueError("Expected an object")
    return value


def parse_semver(text: str) -> Optional[Tuple[int, int, int]]:
    m = re.search(r"v?(\d+)\.(\d+)\.(\d+)", text)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def print_output(data: Any, as_json: bool, human_lines: Optional[List[str]] = None) -> None:
    if as_json:
        print(json.dumps(data, indent=2, ensure_ascii=False))
    elif human_lines is not None:
        print(
            "\n".join(
                "".join(c if c.isprintable() or c == "\n" else "?" for c in line) for line in human_lines
            )
        )
    else:
        print(json.dumps(data, indent=2, ensure_ascii=False))


def fail(message: str, as_json: bool = False, code: int = 1, details: Optional[Dict[str, Any]] = None) -> int:
    payload: Dict[str, Any] = {"ok": False, "error": message}
    if details:
        payload["details"] = details
    if as_json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(f"Error: {message}", file=sys.stderr)
        if details:
            for k, v in details.items():
                print(f"  {k}: {v}", file=sys.stderr)
    return code


# ---------------------------------------------------------------------------
# 1. Environment Diagnostics (`doctor`)
# ---------------------------------------------------------------------------


def detect_binary_version(cmd: List[str]) -> Tuple[bool, Optional[str]]:
    exe = shutil.which(cmd[0])
    if not exe:
        return False, None
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        out = (proc.stdout or proc.stderr or "").strip().splitlines()
        return proc.returncode == 0, out[0] if out else "installed"
    except Exception:
        return False, "unusable"


def detect_installed_skills() -> Dict[str, List[str]]:
    home = Path.home()
    roots = {
        "agents": home / ".agents" / "skills",
        "claude": home / ".claude" / "skills",
        "codex": home / ".codex" / "skills",
        "hermes": home / ".hermes" / "skills",
        "grok": home / ".grok" / "skills",
        "gemini": home / ".gemini" / "config" / "skills",
        "cursor": home / ".cursor" / "skills",
        "openclaw": home / ".openclaw" / "skills",
    }
    found: Dict[str, List[str]] = {}
    targets = ("residential-egress", "vpngate-auto-sub", "vpngate-home", "urnetwork")
    for agent_name, root in roots.items():
        if not root.exists():
            continue
        hits = [name for name in targets if (root / name).exists()]
        if hits:
            found[agent_name] = hits
    return found


def cmd_doctor(args: argparse.Namespace) -> int:
    py_ok = sys.version_info >= (3, 9)
    curl_ok, curl_ver = detect_binary_version(["curl", "-q", "--version"])
    git_ok, git_ver = detect_binary_version(["git", "--version"])
    npx_ok, npx_ver = detect_binary_version(["npx", "--version"])
    mihomo_ok, mihomo_ver = detect_binary_version(["mihomo", "-v"])
    openvpn_ok, openvpn_ver = detect_binary_version(["openvpn", "--version"])

    mihomo_semver = parse_semver(mihomo_ver or "") if mihomo_ok else None
    mihomo_meets_min = bool(mihomo_semver and mihomo_semver >= MIN_MIHOMO_VERSION)

    env_api_key = bool(os.environ.get("URNETWORK_API_KEY"))
    env_jwt = bool(os.environ.get("URNETWORK_JWT"))
    creds_exists = DEFAULT_URNETWORK_CREDS.exists() or DEFAULT_URNETWORK_CREDS.is_symlink()
    creds_perms_ok = private_credentials_file()
    token, source = load_urnetwork_token()

    installed_skills = detect_installed_skills()

    warnings: List[str] = []
    if not py_ok:
        warnings.append("Python 3.9+ is recommended.")
    if not curl_ok:
        warnings.append("curl not found; HTTPS-to-proxy and SOCKS5 probes require curl.")
    if mihomo_ok and not mihomo_meets_min:
        warnings.append(
            f"Mihomo {mihomo_ver} is below 1.19.34 — OpenVPN outbounds for VPN Gate will fail until upgraded."
        )
    if creds_exists and not creds_perms_ok:
        warnings.append("Ignoring credentials. Check ownership, file type and permissions (0600).")
    elif creds_exists and not token:
        warnings.append("Credentials are unreadable or missing a token.")

    result = {
        "ok": py_ok and curl_ok,
        "cli_version": VERSION,
        "python": {"version": sys.version.split()[0], "ok": py_ok},
        "tools": {
            "curl": {"installed": curl_ok, "version": curl_ver},
            "git": {"installed": git_ok, "version": git_ver},
            "npx": {"installed": npx_ok, "version": npx_ver},
            "mihomo": {
                "installed": mihomo_ok,
                "version": mihomo_ver,
                "min_required": "1.19.34",
                "meets_min": mihomo_meets_min if mihomo_ok else None,
            },
            "openvpn": {"installed": openvpn_ok, "version": openvpn_ver},
        },
        "urnetwork_auth": {
            "env_URNETWORK_API_KEY": env_api_key,
            "env_URNETWORK_JWT": env_jwt,
            "creds_file": str(DEFAULT_URNETWORK_CREDS),
            "creds_file_exists": creds_exists,
            "creds_file_perms_ok": creds_perms_ok if creds_exists else None,
            "ready": bool(token),
            "source": source,
        },
        "installed_skills": installed_skills,
        "warnings": warnings,
    }

    lines = [
        f"Residential Egress CLI v{VERSION} — Environment Doctor",
        f"  Python   : {result['python']['version']} ({'OK' if py_ok else 'NEEDS 3.9+'})",
        f"  curl     : {curl_ver if curl_ok else 'MISSING'}",
        f"  git      : {git_ver if git_ok else 'missing'}",
        f"  npx      : {npx_ver if npx_ok else 'missing (use ./install.sh fallback)'}",
        f"  mihomo   : {mihomo_ver if mihomo_ok else 'not installed (needed >= 1.19.34 for VPN Gate)'}",
        f"  openvpn  : {openvpn_ver if openvpn_ok else 'not installed'}",
        f"  URnetwork: {'READY' if result['urnetwork_auth']['ready'] else 'not configured (run `urnetwork login` or connect MCP https://mcp.bringyour.com)'}",
    ]
    if installed_skills:
        lines.append(f"  Skills   : {installed_skills}")
    if warnings:
        lines.append("Warnings:")
        lines.extend(f"  - {w}" for w in warnings)

    print_output(result, args.json, lines)
    return 0 if result["ok"] else 1


# ---------------------------------------------------------------------------
# 2. Exit IP Verification & Quality Scoring (`check-ip`)
# ---------------------------------------------------------------------------


def probe_exit_ip_once(
    proxy: Optional[str],
    proxy_user: Optional[str],
    timeout: int,
    endpoint: str = "https://api.ipify.org?format=json",
) -> Tuple[Optional[str], Optional[int], Optional[str]]:
    """Use an explicit route, never a fallback that could bypass the proxy."""
    checked_url(endpoint, loopback=True)
    if proxy is not None:
        parsed = checked_url(proxy, proxy=True)
        if parsed.username is not None and proxy_user is not None:
            raise InputError("Choose one source of proxy authentication.")
    if proxy_user is not None and (
        not proxy or ":" not in proxy_user or re.search(r"[\x00-\x1f\x7f]", proxy_user)
    ):
        raise InputError("Proxy credentials require a proxy and a single user:password line.")
    curl = shutil.which("curl")
    if not curl:
        return None, None, "curl required"
    config = ["silent", "fail", "globoff", "max-filesize = 4096", f"max-time = {timeout}"]
    for key, value in (("url", endpoint), ("proxy", proxy or ""), ("proxy-user", proxy_user)):
        if value is not None:
            escaped = value.replace("\\", "\\\\").replace('"', '\\"')
            config.append(f'{key} = "{escaped}"')
    # Empty --noproxy overrides NO_PROXY. Empty proxy disables ambient proxy selection.
    start = time.monotonic()
    try:
        proc = subprocess.run(
            [curl, "-q", "--noproxy", "", "--config", "-"],
            input="\n".join(config) + "\n",
            capture_output=True,
            text=True,
            timeout=timeout + 3,
            env={k: v for k, v in os.environ.items() if not k.startswith("URNETWORK_")},
        )
    except subprocess.TimeoutExpired:
        return None, None, "Probe timed out"
    except (OSError, UnicodeError):
        return None, None, "Probe execution failed"
    elapsed = int((time.monotonic() - start) * 1000)
    if proc.returncode:
        # Neither stderr nor arbitrary upstream bodies are safe to log.
        return None, elapsed, f"curl exit {proc.returncode}"
    body = proc.stdout.strip()
    try:
        if body.startswith("{"):
            body = json.loads(body).get("ip")
        if not isinstance(body, str) or "%" in body:
            raise ValueError
        return str(ipaddress.ip_address(body.strip())), elapsed, None
    except (ValueError, RecursionError):
        return None, elapsed, "Invalid IP echo response"


def public_ip(ip: str) -> bool:
    addr = ipaddress.ip_address(ip)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        return False
    return addr.is_global and not addr.is_multicast and not addr.is_reserved and "%" not in ip


def reverse_dns(ip: str, timeout: int) -> str:
    names = []

    def resolve():
        try:
            names.append(socket.gethostbyaddr(ip)[0])
        except (OSError, UnicodeError):
            pass

    worker = threading.Thread(target=resolve, daemon=True)
    worker.start()
    worker.join(timeout)
    return names[0] if names else ""


def lookup_ip_metadata(ip_str: str, timeout: int = 10) -> Dict[str, Any]:
    """Query IPQuery over TLS via host network (never via candidate --proxy)."""
    if not public_ip(ip_str):
        return {"lookup_error": "Non-public address"}
    meta = {"source": "ipquery.io"}
    try:
        req = urllib.request.Request(
            f"https://api.ipquery.io/{ip_str}?format=json",
            headers={"User-Agent": f"residential-egress-cli/{VERSION}"},
        )
        client = urllib.request.build_opener(NoRedirect())
        with client.open(req, timeout=timeout) as response:
            data = read_object(response, 65536)
        if not isinstance(data.get("ip"), str) or ipaddress.ip_address(data["ip"]) != ipaddress.ip_address(
            ip_str
        ):
            raise ValueError
        isp, loc, risk = (data.get(k) for k in ("isp", "location", "risk"))
        if not all(isinstance(x, dict) for x in (isp, loc, risk)):
            raise ValueError
        fields = dict(
            isp=isp.get("isp"),
            org=isp.get("org"),
            country=loc.get("country"),
            countryCode=loc.get("country_code"),
            city=loc.get("city"),
            regionName=loc.get("state"),
        )
        fields["as"] = isp.get("asn")
        meta.update({k: v.strip() for k, v in fields.items() if isinstance(v, str) and v.isprintable()})
        flags = [risk.get("is_" + k) for k in ("vpn", "proxy", "tor")]
        meta["proxy"] = (
            True if any(x is True for x in flags) else False if all(x is False for x in flags) else None
        )
        for key, field in (("hosting", "is_datacenter"), ("mobile", "is_mobile")):
            flag = risk.get(field)
            meta[key] = flag if isinstance(flag, bool) else None
        meta["reverse"] = reverse_dns(ip_str, timeout)
    except urllib.error.HTTPError as exc:
        meta["lookup_error"] = f"Metadata HTTP {exc.code}"
    except (ValueError, OSError, http.client.HTTPException, RecursionError):
        meta["lookup_error"] = "Metadata unavailable or invalid"
    return meta


def classify_exit_ip(
    ips: List[str],
    meta: Dict[str, Any],
    *,
    attempts: Optional[int] = None,
    expected_country: Optional[str] = None,
    expected_ip: Optional[str] = None,
) -> Dict[str, Any]:
    """Count failures in the denominator. A static lookup is never a stability test."""
    unique_ips = list(dict.fromkeys(ips))
    attempts = len(ips) if attempts is None else attempts
    stable = attempts >= 3 and attempts == len(ips) and len(unique_ips) == 1
    reasons: List[str] = []
    ptr = (meta.get("reverse") or "").lower().strip(".")
    isp = (meta.get("isp") or "").lower()
    org = (meta.get("org") or "").lower()
    hosting = meta.get("hosting")
    proxy_flag = meta.get("proxy")
    mobile = meta.get("mobile")

    is_public_relay = any(re.search(pat, ptr) for pat in PUBLIC_RELAY_PATTERNS)
    is_dc_ptr = any(re.search(pat, ptr) for pat in DATACENTER_PATTERNS)
    is_dc_text = any(
        kw in f"{isp} {org}"
        for kw in (
            "amazon",
            "aws",
            "google cloud",
            "digitalocean",
            "vultr",
            "linode",
            "akamai connected cloud",
            "hetzner",
            "ovh",
            "oracle cloud",
            "microsoft corporation",
            "choopa",
            "contabo",
            "datacenter",
            "hosting",
        )
    )
    is_res_ptr = any(re.search(pat, ptr) for pat in RESIDENTIAL_PTR_PATTERNS)

    if len(unique_ips) > 1:
        reasons.append(
            f"Exit IP rotated across probes ({len(unique_ips)} distinct IPs: {', '.join(unique_ips)})."
        )
    if is_public_relay:
        reasons.append(f"Reverse DNS `{ptr}` matches known public relay range (high shared-IP risk).")
    if hosting is True:
        reasons.append("Metadata reports `hosting=true` (datacenter/cloud ASN).")
    elif is_dc_ptr or is_dc_text:
        reasons.append("ISP/Org/PTR matches a known cloud or datacenter provider.")
    if proxy_flag is True:
        reasons.append("Metadata reports `proxy=true` (VPN, proxy or Tor signal).")
    if is_res_ptr:
        reasons.append(f"Reverse DNS `{ptr}` matches a consumer broadband naming pattern.")
    if mobile is True:
        reasons.append("Metadata reports `mobile=true` (cellular carrier exit).")

    if attempts == 0:
        reasons.append("Address lookup only. No probes were run.")
    elif not stable and len(unique_ips) < 2:
        reasons.append("Stability needs at least three identical successful probes and no failures.")
    if meta.get("lookup_error"):
        reasons.append(meta["lookup_error"])
    mismatch = expected_ip and any(ip != expected_ip for ip in unique_ips)
    country = (meta.get("countryCode") or "").upper()
    wrong_country = expected_country and country and country != expected_country
    if mismatch:
        reasons.append("Observed IP differs from the expected IP.")
    if wrong_country:
        reasons.append("Reported country differs from the expected country.")
    if not unique_ips:
        verdict = "PROBE_FAILED"
    elif len(unique_ips) > 1:
        verdict = "UNSTABLE_ROTATING"
    elif mismatch or wrong_country:
        verdict = "TARGET_MISMATCH"
    elif is_public_relay:
        verdict = "PUBLIC_RELAY_REJECT"
    elif hosting is True or is_dc_ptr or is_dc_text:
        verdict = "DATACENTER_REJECT"
    elif proxy_flag is True:
        verdict = "PROXY_FLAGGED"
    elif mobile is True:
        verdict = "MOBILE_NETWORK"
    elif not attempts:
        verdict = "LOOKUP_ONLY"
    elif not stable:
        verdict = "INSUFFICIENT_PROBES"
    elif (
        meta.get("lookup_error")
        or not public_ip(unique_ips[0])
        or not (isp or org)
        or any(x is not False for x in (hosting, proxy_flag, mobile))
        or not re.fullmatch("[A-Z]{2}", country)
        or not is_res_ptr
    ):
        verdict = "UNKNOWN_NEEDS_MANUAL_CHECK"
        reasons.append("Incomplete public IP, ISP, country, risk flags or broadband PTR evidence.")
    else:
        verdict = "RESIDENTIAL_CANDIDATE"
        reasons.append("Consistent broadband signals. Ownership and reputation remain unverified.")

    return {
        "verdict": verdict,
        "passes_checks": verdict == "RESIDENTIAL_CANDIDATE",
        "stable": stable,
        "successful_probes": len(ips) if attempts else 0,
        "attempted_probes": attempts,
        "ptr_residential_signal": is_res_ptr,
        "reasons": reasons,
    }


def append_ledger(ledger_path: Path, entry: Dict[str, Any]) -> None:
    ledger_path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    flags = os.O_APPEND | os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(ledger_path, flags, 0o600), "a", encoding="utf-8") as fh:
        info = os.fstat(fh.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or info.st_uid != os.getuid()
            or info.st_mode & 0o077
        ):
            raise InputError("Ledger must be a private, single-link regular file (chmod 600).")
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")


def canonical_ip(value: str) -> str:
    if "%" in value:
        raise InputError("Scoped addresses are unsupported.")
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        raise InputError("Invalid IP address.") from None


def cmd_check_ip(args: argparse.Namespace) -> int:
    probes: List[Dict[str, Any]] = []
    observed_ips: List[str] = []
    if not (1 <= args.repeat <= 30 and 0 <= args.interval <= 300 and 1 <= args.timeout <= 120):
        raise InputError("Expected repeat 1–30, interval 0–300 and timeout 1–120.")
    if args.expect_country is not None and not re.fullmatch("[A-Za-z]{2}", args.expect_country):
        raise InputError("Expected a two-letter country code.")
    if args.expect_country and args.no_metadata:
        raise InputError("Country comparison requires metadata.")
    if not re.fullmatch(r"[\w .-]{0,80}", args.label):
        raise InputError("Use a short label without URLs or credentials.")
    expected_ip = canonical_ip(args.expect_ip) if args.expect_ip is not None else None
    if args.urnetwork_client_id is not None:
        if args.proxy_user is not None or args.proxy_user_stdin or not args.urnetwork_client_id:
            raise InputError("A hosted proxy ID selects its own credentials.")
        match = hosted_client(args.urnetwork_client_id, args.token_env)
        args.proxy = match["proxy_client"].get("https_proxy_url")
        if not args.proxy or checked_url(args.proxy, proxy=True).scheme != "https":
            raise ResponseError("Hosted proxy has no usable HTTPS URL.")
    elif args.token_env is not None:
        raise InputError("--token-env requires --urnetwork-client-id.")
    if args.proxy_stdin and args.proxy_user_stdin:
        raise InputError("Use only one stdin reader.")
    if args.proxy_stdin:
        args.proxy = sys.stdin.read().rstrip("\r\n")
    if args.proxy_user_stdin:
        args.proxy_user = sys.stdin.read().rstrip("\r\n")
    if args.proxy_user is not None and not args.proxy:
        raise InputError("Proxy credentials require a proxy URL.")
    if args.label and args.proxy:
        parts = checked_url(args.proxy, proxy=True)
        sensitive = [parts.username, parts.password, (parts.hostname or "").split(".")[0]]
        if args.proxy_user:
            sensitive.extend(args.proxy_user.split(":", 1))
        if any(v and len(v) >= 4 and v.lower() in args.label.lower() for v in sensitive):
            raise InputError("Label contains proxy connection details.")
    if args.ip is not None:
        observed_ips = [canonical_ip(args.ip)]
    else:
        for i in range(args.repeat):
            ip_val, latency_ms, err = probe_exit_ip_once(
                args.proxy, args.proxy_user, args.timeout, args.probe_url
            )
            probes.append({"attempt": i + 1, "ip": ip_val, "latency_ms": latency_ms, "error": err})
            if ip_val:
                observed_ips.append(ip_val)
            if i < args.repeat - 1 and args.interval > 0:
                time.sleep(args.interval)

    primary_ip = observed_ips[0] if observed_ips else None
    meta = {}
    if args.no_metadata:
        meta = {"lookup_error": "Metadata disabled"}
    elif primary_ip and len(set(observed_ips)) == 1:
        meta = lookup_ip_metadata(primary_ip, timeout=args.timeout)
    assessment = classify_exit_ip(
        observed_ips,
        meta,
        attempts=len(probes),
        expected_country=(args.expect_country or "").upper(),
        expected_ip=expected_ip,
    )

    scamalytics_url = (
        f"https://scamalytics.com/ip/{primary_ip}"
        if primary_ip and public_ip(primary_ip) and not args.no_metadata
        else None
    )
    result = {
        "ok": bool(primary_ip) and (not args.strict or assessment["passes_checks"]),
        "schema_version": 2,
        "mode": "lookup" if args.ip is not None else "proxy" if args.proxy else "direct",
        "expected_country": (args.expect_country or "").upper() or None,
        "expected_ip": expected_ip,
        "timestamp_utc": utc_now_iso(),
        "label": args.label,
        "proxy_masked": mask_proxy_url(args.proxy) if args.proxy else None,
        "exit_ip": primary_ip,
        "unique_ips": list(dict.fromkeys(observed_ips)),
        "probes": probes,
        "metadata": {
            "source": meta.get("source"),
            "country": meta.get("country"),
            "country_code": meta.get("countryCode"),
            "region": meta.get("regionName"),
            "city": meta.get("city"),
            "isp": meta.get("isp"),
            "org": meta.get("org"),
            "as": meta.get("as"),
            "reverse_dns": meta.get("reverse"),
            "hosting": meta.get("hosting"),
            "proxy": meta.get("proxy"),
            "mobile": meta.get("mobile"),
            "lookup_error": meta.get("lookup_error"),
        },
        "assessment": assessment,
        "manual_checks": {
            "scamalytics_url": scamalytics_url,
        },
    }

    if args.ledger:
        ledger_entry = {
            "timestamp_utc": result["timestamp_utc"],
            "label": args.label,
            "exit_ip": primary_ip,
            "stable": assessment["stable"],
            "mobile": meta.get("mobile"),
            "source": meta.get("source"),
            "lookup_error": meta.get("lookup_error"),
            "country_code": meta.get("countryCode"),
            "isp": meta.get("isp"),
            "as": meta.get("as"),
            "reverse_dns": meta.get("reverse"),
            "hosting": meta.get("hosting"),
            "proxy": meta.get("proxy"),
            "verdict": assessment["verdict"],
            "schema_version": 2,
            "mode": result["mode"],
            "successful_probes": assessment["successful_probes"],
            "attempted_probes": assessment["attempted_probes"],
            "passes_checks": assessment["passes_checks"],
        }
        append_ledger(Path(args.ledger), ledger_entry)
        result["ledger_recorded"] = str(args.ledger)

    lines = [
        f"Exit IP Audit — Verdict: {assessment['verdict']}",
        f"  Exit IP    : {primary_ip or 'NONE'} (stable={assessment['stable']}, probes={assessment['successful_probes']}/{len(probes)})",
        f"  Location   : {meta.get('city') or '?'}, {meta.get('regionName') or '?'}, {meta.get('countryCode') or '?'}",
        f"  ISP / Org  : {meta.get('isp') or '?'} / {meta.get('org') or '?'}",
        f"  ASN        : {meta.get('as') or '?'}",
        f"  Reverse DNS: {meta.get('reverse') or '(none)'}",
        f"  Flags      : hosting={meta.get('hosting')}, proxy={meta.get('proxy')}, mobile={meta.get('mobile')}",
        f"  Checks met: {assessment['passes_checks']}",
        f"  Fraud Check: {scamalytics_url or 'N/A'}",
        "  Reasons    :",
    ]
    lines.extend(f"    - {r}" for r in assessment["reasons"])
    if args.ledger:
        lines.append(f"  Ledger     : appended to {args.ledger}")

    print_output(result, args.json, lines)
    return 0 if result["ok"] else (3 if primary_ip else 1)


# ---------------------------------------------------------------------------
# 3. OpenVPN Security Auditor & Sanitizer (`ovpn-audit`)
# ---------------------------------------------------------------------------

INLINE_DATA = {
    "ca",
    "cert",
    "key",
    "extra-certs",
    "tls-auth",
    "tls-crypt",
    "tls-crypt-v2",
    "pkcs12",
    "secret",
    "crl-verify",
    "dh",
    "peer-fingerprint",
}
# Limit generated copies to a small client-side subset. Unknown syntax needs a human.
CLIENT_OPTIONS = set(
    """
client dev dev-type proto remote remote-random remote-random-hostname resolv-retry
nobind persist-key persist-tun cipher auth data-ciphers data-ciphers-fallback
remote-cert-tls remote-cert-ku remote-cert-eku verify-x509-name tls-client
tls-version-min tls-version-max tls-cipher tls-ciphersuites key-direction
auth-nocache connect-retry connect-retry-max connect-timeout server-poll-timeout
ping ping-restart keepalive verb mute mute-replay-warnings explicit-exit-notify
tun-mtu mssfix sndbuf rcvbuf fast-io float reneg-sec pull route-nopull
pull-filter auth-retry retry tls-timeout proto-force lport rport port
""".split()
)


def audit_ovpn_text(text: str) -> Dict[str, Any]:
    findings = []
    cleaned = []
    inline = None
    connection = False
    blocked = False
    text = text.removeprefix("\ufeff").replace("\r\n", "\n")
    if not text.strip() or re.search(r"[\x00-\x08\x0b-\x1f\x7f]", text):
        raise InputError("Empty profile or unsupported control characters.")

    def finding(line, severity, directive, reason):
        findings.append(dict(line=line, severity=severity, directive=directive, reason=reason))

    for number, raw in enumerate(text.split("\n"), 1):
        line = raw.strip(" \t")
        if len(raw.encode()) > 255:
            raise InputError("Profile line exceeds the supported length.")
        if inline:
            if line == f"</{inline}>":
                inline = None
            elif "<" in line or ">" in line:
                raise InputError("Malformed inline data block.")
            cleaned.append(raw)
            continue
        if not line or line.startswith(("#", ";")):
            cleaned.append(raw)
            continue
        if line == "<connection>" and not connection:
            connection = True
        elif line == "</connection>" and connection:
            connection = False
        elif line.startswith("<"):
            if line[1:-1] not in INLINE_DATA or not line.endswith(">") or connection:
                raise InputError("Unknown, nested or mismatched inline block.")
            inline = line[1:-1]
        else:
            # Quoted option names and escapes have version-specific parsing rules.
            match = re.match(r"""^(?:"([^"]+)"|'([^']+)'|([a-zA-Z0-9_-]+))(?:[ \t]|$)""", line)
            if not match:
                raise InputError("Unsupported option syntax.")
            key = next(x for x in match.groups() if x is not None).lower().removeprefix("--")
            if key in OVPN_CRITICAL_DIRECTIVES or key in INLINE_DATA:
                finding(
                    number, "critical", key, OVPN_CRITICAL_DIRECTIVES.get(key, "External file reference.")
                )
                cleaned.append("# Removed restricted directive: " + key)
                continue
            if key in OVPN_WARNING_DIRECTIVES:
                finding(number, "warning", key, OVPN_WARNING_DIRECTIVES[key])
                cleaned.append("# Removed review directive: " + key)
                continue
            if key not in CLIENT_OPTIONS:
                finding(number, "unsupported", "unknown", "Review this line manually before use.")
                blocked = True
        cleaned.append(raw)
    if inline or connection:
        raise InputError("Unclosed inline or connection block.")
    return {
        "no_flagged_options": not findings,
        "critical_count": sum(f["severity"] == "critical" for f in findings),
        "warning_count": sum(f["severity"] == "warning" for f in findings),
        "unsupported_count": sum(f["severity"] == "unsupported" for f in findings),
        "findings": findings,
        "sanitized_text": None if blocked else "\n".join(cleaned),
    }


def cmd_ovpn_audit(args: argparse.Namespace) -> int:
    if args.input == "-":
        raw = sys.stdin.buffer.read(2_097_153)
    else:
        with Path(args.input).open("rb") as source:
            raw = source.read(2_097_153)
    if len(raw) > 2_097_152:
        raise InputError("Profile exceeds 2 MiB.")
    try:
        if args.base64:
            raw = base64.b64decode(b"".join(raw.split()), validate=True)
        audit = audit_ovpn_text(raw.decode("utf-8"))
    except InputError:
        raise
    except ValueError:
        raise InputError("Malformed Base64 or invalid UTF-8 profile.") from None
    sanitized_written = None
    output = audit["sanitized_text"]
    if args.sanitize_out and output is not None and audit_ovpn_text(output)["no_flagged_options"]:
        private_write(Path(args.sanitize_out), output)
        sanitized_written = args.sanitize_out

    result = {
        "ok": audit["no_flagged_options"] or bool(sanitized_written),
        "no_flagged_options": audit["no_flagged_options"],
        "critical_count": audit["critical_count"],
        "warning_count": audit["warning_count"],
        "unsupported_count": audit["unsupported_count"],
        "review_required": True,
        "findings": audit["findings"],
        "sanitized_out": sanitized_written,
    }

    lines = [
        f"OpenVPN Config Audit — {'NO FLAGGED OPTIONS' if audit['no_flagged_options'] else 'REVIEW FINDINGS'}",
        f"  Critical : {audit['critical_count']}",
        f"  Warnings : {audit['warning_count']}",
    ]
    for f in audit["findings"]:
        lines.append(f"  [{f['severity'].upper()}] L{f['line']} `{f['directive']}` — {f['reason']}")
    if sanitized_written:
        lines.append(f"  Sanitized: wrote filtered copy for review (0600) to {sanitized_written}")

    print_output(result, args.json, lines)
    if not audit["no_flagged_options"] and not sanitized_written:
        return 2
    return 0


# ---------------------------------------------------------------------------
# 4. URnetwork Operator API Client (`urnetwork ...`)
# ---------------------------------------------------------------------------


def private_credentials_file() -> bool:
    try:
        st = DEFAULT_URNETWORK_CREDS.lstat()
        return (
            stat.S_ISREG(st.st_mode)
            and not st.st_mode & 0o077
            and st.st_uid == os.getuid()
            and st.st_nlink == 1
            and not DEFAULT_CONFIG_DIR.is_symlink()
        )
    except OSError:
        return False


def load_urnetwork_token(explicit_env: Optional[str] = None) -> Tuple[Optional[str], Optional[str]]:
    names = (explicit_env,) if explicit_env else ("URNETWORK_API_KEY", "URNETWORK_JWT")
    for name in names:
        value = os.environ.get(name, "").strip()
        if value and value.isascii() and value.isprintable() and " " not in value:
            return value, f"env:{name}"
    if not explicit_env and private_credentials_file():
        try:
            fd = os.open(DEFAULT_URNETWORK_CREDS, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as fh:
                info = os.fstat(fd)
                if (
                    not stat.S_ISREG(info.st_mode)
                    or info.st_uid != os.getuid()
                    or info.st_mode & 0o077
                    or info.st_nlink != 1
                ):
                    return None, None
                data = read_object(fh, 65536)
            token = data.get("api_key") or data.get("by_jwt")
            if isinstance(token, str) and re.fullmatch(r"[!-~]+", token):
                return token, f"file:{DEFAULT_URNETWORK_CREDS}"
        except (OSError, ValueError, RecursionError):
            pass
    return None, None


def save_urnetwork_creds(payload: Dict[str, Any]) -> Path:
    # Never merge an old account's preferred API key into a new JWT login.
    DEFAULT_CONFIG_DIR.mkdir(parents=True, mode=0o700, exist_ok=True)
    info = DEFAULT_CONFIG_DIR.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
        raise InputError("Use a private config directory owned by the current user.")
    data = {**payload, "updated_at_utc": utc_now_iso()}
    private_write(DEFAULT_URNETWORK_CREDS, json.dumps(data, indent=2) + "\n", replace=True)
    return DEFAULT_URNETWORK_CREDS


def urnetwork_request(
    method: str,
    path: str,
    token: Optional[str] = None,
    body: Optional[Dict[str, Any]] = None,
    timeout: int = 20,
    extra_headers: Optional[Dict[str, str]] = None,
) -> Tuple[int, Dict[str, Any]]:
    base = checked_url(URNETWORK_API_BASE, loopback=True)
    if base.query:
        raise InputError("API base cannot contain a query.")
    url = f"{URNETWORK_API_BASE}{path}"
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": f"residential-egress-cli/{VERSION}",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if extra_headers:
        headers.update(extra_headers)

    data_bytes = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data_bytes, headers=headers, method=method.upper())
    client = urllib.request.build_opener(NoRedirect())
    try:
        with client.open(req, timeout=timeout) as resp:
            status = resp.getcode()
            return status, {} if status == 204 else read_object(resp)
    except urllib.error.HTTPError as exc:
        with exc:
            try:
                return exc.code, read_object(exc)
            except (ValueError, RecursionError):
                return exc.code, {"error": True}


def diagnose_urnetwork_error(status: int, resp: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """URnetwork reports plan limits as HTTP 200 with an `error` object — check both."""
    err = resp.get("error")
    if (
        200 <= status < 300
        and (err is None or err is False)
        and resp.get("ok") is not False
        and resp.get("success") is not False
    ):
        return None
    # Avoid echoing arbitrary server messages (including reflected Authorization).
    flags = ("upgrade_required", "client_limit_exceeded", "no_unique_supply", "rate_limited")
    safe = {k: True for k in flags if isinstance(err, dict) and err.get(k) is True}
    hint = "Check parameters and account state before retrying."
    if status == 429 or safe.get("rate_limited"):
        hint = "Rate limited. Stop and wait for the provider's retry window."
    elif status == 402 or safe.get("upgrade_required") or safe.get("client_limit_exceeded"):
        hint = "Plan or client limit. Inspect the account before any removal or purchase."
    elif safe.get("no_unique_supply"):
        hint = "No unique supply for this location."
    elif status in (401, 403):
        hint = "Check account JWT or API key."
    return {"http_status": status, "api_error": safe, "hint": hint}


def build_auth_client_payload(
    location_id: Optional[str] = None,
    provider_client_id: Optional[str] = None,
    country_code: Optional[str] = None,
    best_available: bool = False,
    description: Optional[str] = None,
    lock_caller_ip: bool = False,
    unique_exit: bool = False,
    replace_mode: Optional[str] = None,
    exit_class: Optional[str] = None,
    enable_wg: bool = False,
    wg_preshared_key: bool = False,
) -> Dict[str, Any]:
    """Construct exact OpenAPI-compliant AuthNetworkClientArgs payload."""
    if sum(map(bool, (location_id, provider_client_id, country_code, best_available))) != 1:
        raise InputError("Supply exactly one target.")
    if country_code and not re.fullmatch("[A-Za-z]{2}", country_code):
        raise InputError("Use a two-letter country code.")
    if provider_client_id and unique_exit:
        raise InputError("--unique-exit cannot be combined with a provider --client-id.")
    if replace_mode and not unique_exit:
        raise InputError("--replace-mode requires --unique-exit.")
    if wg_preshared_key and not enable_wg:
        raise InputError("--wg-preshared-key requires --enable-wg.")
    initial_state: Dict[str, Any] = {}
    if provider_client_id:
        initial_state["location"] = {"connect_location_id": {"client_id": provider_client_id}}
    elif location_id:
        initial_state["location"] = {"connect_location_id": {"location_id": location_id}}
    elif best_available:
        initial_state["location"] = {"connect_location_id": {"best_available": True}}
    elif country_code:
        initial_state["country_code"] = country_code.strip().upper()
    else:
        raise ValueError("One of --location-id, --client-id, --country, or --best-available is required.")

    proxy_config: Dict[str, Any] = {"initial_device_state": initial_state}
    if lock_caller_ip:
        proxy_config["lock_caller_ip"] = True
    if unique_exit:
        proxy_config["unique_exit"] = True
        if replace_mode:
            proxy_config["unique_exit_replace"] = replace_mode
    if exit_class:
        proxy_config["exit_class"] = exit_class
    if enable_wg:
        proxy_config["enable_wg"] = True
        if wg_preshared_key:
            proxy_config["wg_preshared_key"] = True

    payload: Dict[str, Any] = {"proxy_config": proxy_config}
    if description:
        payload["description"] = description
    return payload


def sanitize_proxy_client(pc: Dict[str, Any], reveal: bool) -> Dict[str, Any]:
    if reveal:
        return dict(pc)
    out = {
        k: v
        for k, v in pc.items()
        if k in ("http_proxy_port", "https_proxy_port", "socks_proxy_port", "keepalive_seconds")
        and isinstance(v, int)
    }
    out["auth_token"] = mask_secret(pc.get("auth_token"))
    for key in ("https_proxy_url", "http_proxy_url", "socks_proxy_url"):
        if pc.get(key):
            out[key] = mask_proxy_url(pc[key])
    if pc.get("wg_config"):
        out["wg_config"] = {"client_private_key": "<REDACTED>", "config": "<REDACTED>"}
    return out


def format_proxy_export(
    pc: Dict[str, Any],
    fmt: str,
    protocol: str = "https",
    name: str = "URnetwork-Residential",
    reveal: bool = False,
) -> Dict[str, Any]:
    """Generate client-ready config snippets with accurate TLS settings."""
    token = pc.get("auth_token") or ""
    shown_token = token if reveal else mask_secret(token)
    host = pc.get("proxy_host") or ""
    key = "socks" if protocol == "socks5" else protocol
    port = pc.get(f"{key}_proxy_port")
    uri = pc.get(f"{key}_proxy_url")
    if not uri:
        raise InputError("Requested proxy URL is unavailable. Check your plan and protocol.")
    parts = checked_url(uri, proxy=True)
    if parts.scheme != protocol and not (protocol == "socks5" and parts.scheme == "socks5h"):
        raise InputError("Proxy protocol mismatch.")
    if (
        not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", host)
        or type(port) is not int
        or not 1 <= port <= 65535
    ):
        raise InputError("Missing or invalid proxy host or port.")
    if not re.fullmatch(r"[A-Za-z0-9._~+/=-]+", token) or token.lower() in host.lower().split("."):
        raise InputError("Missing or invalid proxy credentials.")
    if not name.isprintable() or token in name or "://" in name:
        raise InputError("Invalid display name.")
    if fmt == "curl":
        # A curl config fragment can be saved with --out and read via curl -q -K FILE.
        scheme = "socks5h" if protocol == "socks5" else protocol
        snippet = "\n".join(
            [
                'noproxy = ""',
                f'proxy = "{scheme}://{host}:{port}"',
                f'proxy-user = "{shown_token}:"',
                'url = "https://api.ipify.org"',
            ]
        )
    elif fmt == "clash":
        kind = "socks5" if protocol == "socks5" else "http"
        snippet = "\n".join(
            [
                f"- name: {json.dumps(name, ensure_ascii=False)}",
                f"  type: {kind}",
                f"  server: {json.dumps(host)}",
                f"  port: {port}",
                f"  username: {json.dumps(shown_token)}",
                '  password: ""',
            ]
        )
        if protocol == "https":
            snippet += f"\n  tls: true\n  sni: {json.dumps(host)}\n  skip-cert-verify: false"
        else:
            snippet += "\n  udp: true" if protocol == "socks5" else "\n  tls: false"
    elif fmt == "shadowrocket":
        if any(c in name for c in ",=[]#;"):
            raise InputError("Unsupported Shadowrocket display name.")
        snippet = f"{name} = {protocol}, {host}, {port}, username={shown_token}, password="
    else:
        raise InputError("Unsupported export format.")

    return {
        "format": fmt,
        "protocol": protocol,
        "name": name,
        "revealed": reveal,
        "snippet": snippet,
    }


def cmd_urnetwork_login(args: argparse.Namespace) -> int:
    auth_code = args.code
    if args.code_stdin:
        auth_code = sys.stdin.read().strip()
    if not auth_code or not auth_code.isprintable():
        return fail(
            "Provide --code <AUTH_CODE> or --code-stdin (generate at https://ur.io/app/account/settings).",
            as_json=args.json,
        )

    req_id = str(uuid.uuid4())
    status, resp = urnetwork_request(
        "POST", "/auth/code-login", body={"auth_code": auth_code, "request_id": req_id}
    )
    diag = diagnose_urnetwork_error(status, resp)
    if diag:
        return fail("URnetwork code-login failed.", as_json=args.json, details=diag)

    by_jwt = resp.get("by_jwt")
    if not isinstance(by_jwt, str) or not re.fullmatch(r"[!-~]+", by_jwt):
        return fail("Response did not include by_jwt.", as_json=args.json)

    api_key = None
    api_key_id = None
    if args.mint_api_key:
        k_status, k_resp = urnetwork_request(
            "POST",
            "/account/api-key",
            token=by_jwt,
            body={"name": args.key_name or "residential-egress-agent"},
        )
        k_diag = diagnose_urnetwork_error(k_status, k_resp)
        if k_diag:
            return fail("Logged in, but minting API key failed.", as_json=args.json, details=k_diag)
        api_key = k_resp.get("api_key")
        api_key_id = k_resp.get("id")
        if not isinstance(api_key, str) or not re.fullmatch(r"[!-~]+", api_key):
            return fail("Key issuance unconfirmed. Inspect the account before retrying.", as_json=args.json)

    saved_path = None
    if args.save:
        to_save: Dict[str, Any] = {"by_jwt": by_jwt}
        if api_key:
            to_save["api_key"] = api_key
            to_save["api_key_id"] = api_key_id
        saved_path = str(save_urnetwork_creds(to_save))

    result = {
        "ok": True,
        "by_jwt": by_jwt if args.reveal else mask_secret(by_jwt),
        "api_key": (api_key if args.reveal else mask_secret(api_key)) if api_key else None,
        "api_key_id": api_key_id,
        "saved_to": saved_path,
        "revealed": bool(args.reveal),
    }
    lines = [
        "URnetwork Authentication Succeeded",
        f"  JWT     : {result['by_jwt']}",
        f"  API Key : {result['api_key'] or '(not minted; pass --mint-api-key for long-lived urn_... key)'}",
        f"  Saved   : {saved_path or 'not saved (pass --save to store with chmod 600)'}",
    ]
    print_output(result, args.json, lines)
    return 0


def response_rows(resp, key):
    rows = resp.get(key)
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise ResponseError("Missing or invalid API list. Account state is unknown.")
    return rows


def cmd_urnetwork_locations(args: argparse.Namespace) -> int:
    token = load_urnetwork_token(args.token_env)[0] if args.token_env else None
    if args.query:
        body: Dict[str, Any] = {"query": args.query}
        if args.rank:
            body["rank_mode"] = args.rank
        status, resp = urnetwork_request("POST", "/network/find-provider-locations", token=token, body=body)
    else:
        status, resp = urnetwork_request("GET", "/network/provider-locations", token=token)

    diag = diagnose_urnetwork_error(status, resp)
    if diag:
        return fail("Failed to query URnetwork locations.", as_json=args.json, details=diag)

    locs = response_rows(resp, "locations")
    if args.type:
        locs = [x for x in locs if x.get("location_type") == args.type]
    locs.sort(key=lambda x: (bool(x.get("stable")), int(x.get("provider_count") or 0)), reverse=True)
    locs = locs[: max(1, int(args.limit))]

    simplified = [
        {
            "location_id": x.get("location_id"),
            "location_type": x.get("location_type"),
            "name": x.get("name"),
            "country_code": x.get("country_code"),
            "provider_count": x.get("provider_count"),
            "stable": x.get("stable"),
        }
        for x in locs
    ]
    result = {"ok": True, "count": len(simplified), "locations": simplified}
    lines = [f"URnetwork Locations ({len(simplified)} shown):"]
    for item in simplified:
        lines.append(
            f"  [{item['location_type']:7s}] {item['name']} ({item['country_code']}) "
            f"| providers={item['provider_count']} | stable={item['stable']} | id={item['location_id']}"
        )
    print_output(result, args.json, lines)
    return 0


def cmd_urnetwork_providers(args: argparse.Namespace) -> int:
    token, _ = load_urnetwork_token(args.token_env)
    if not token:
        return fail(
            "URnetwork token required (set URNETWORK_API_KEY / URNETWORK_JWT or run `urnetwork login --save`).",
            as_json=args.json,
        )

    body: Dict[str, Any] = {
        "specs": [{"location_id": args.location_id}],
        "count": max(1, int(args.count)),
        "rank_mode": args.rank,
    }
    if args.exclude:
        body["exclude_client_ids"] = args.exclude

    status, resp = urnetwork_request("POST", "/network/find-providers2", token=token, body=body)
    diag = diagnose_urnetwork_error(status, resp)
    if diag:
        return fail("Failed to enumerate URnetwork providers.", as_json=args.json, details=diag)

    providers = response_rows(resp, "providers")
    providers.sort(key=lambda p: (int(p.get("tier", 999)), -int(p.get("estimated_bytes_per_second") or 0)))

    rows = [
        {
            "client_id": p.get("client_id"),
            "tier": p.get("tier"),
            "estimated_mbps": (
                round((int(p.get("estimated_bytes_per_second") or 0) * 8) / 1_000_000, 2)
                if p.get("has_estimated_bytes_per_second")
                else None
            ),
        }
        for p in providers
    ]
    result = {"ok": True, "location_id": args.location_id, "count": len(rows), "providers": rows}
    lines = [f"URnetwork Providers for location {args.location_id} ({len(rows)} found; tier 0 = best):"]
    for r in rows:
        speed = f"{r['estimated_mbps']} Mbps" if r["estimated_mbps"] is not None else "unmeasured"
        lines.append(f"  tier={r['tier']} | speed={speed:>10s} | client_id={r['client_id']}")
    print_output(result, args.json, lines)
    return 0


def cmd_urnetwork_create(args: argparse.Namespace) -> int:
    payload = build_auth_client_payload(
        location_id=args.location_id,
        provider_client_id=args.client_id,
        country_code=args.country,
        best_available=args.best_available,
        description=args.description,
        lock_caller_ip=args.lock_caller_ip,
        unique_exit=args.unique_exit,
        replace_mode=args.replace_mode,
        exit_class=args.exit_class,
        enable_wg=args.enable_wg,
        wg_preshared_key=args.wg_preshared_key,
    )

    if args.dry_run:
        print_output({"ok": True, "dry_run": True, "payload": payload}, args.json)
        return 0
    token, _ = load_urnetwork_token(args.token_env)
    if not token:
        return fail("URnetwork token required.", as_json=args.json)
    status, resp = urnetwork_request("POST", "/network/auth-client", token=token, body=payload)
    diag = diagnose_urnetwork_error(status, resp)
    if diag:
        return fail("URnetwork proxy creation failed.", as_json=args.json, details=diag)

    pcr = resp.get("proxy_config_result") or {}
    if not resp.get("client_id") or not isinstance(pcr, dict) or not pcr.get("https_proxy_url"):
        return fail("Incomplete create response. Check urnetwork list before retrying.", as_json=args.json)
    notes: List[str] = []
    if args.enable_wg and not pcr.get("wg_config"):
        notes.append("WireGuard config was not issued (WireGuard requires UR Pro; do not retry).")
    if not pcr.get("socks_proxy_url"):
        notes.append("SOCKS5 URL not issued (Free tier provides HTTPS proxy only; SOCKS5 requires UR Pro).")

    safe_pcr = sanitize_proxy_client(pcr, reveal=args.reveal)
    result = {
        "ok": True,
        "client_id": resp.get("client_id"),
        "proxy_config_result": safe_pcr,
        "notes": notes,
        "revealed": bool(args.reveal),
    }
    lines = [
        f"URnetwork Proxy Created — client_id: {result['client_id']}",
        f"  HTTPS URL  : {safe_pcr.get('https_proxy_url') or '(none)'}",
        f"  HTTP URL   : {safe_pcr.get('http_proxy_url') or '(none)'}",
        f"  SOCKS5 URL : {safe_pcr.get('socks_proxy_url') or '(Pro only)'}",
        f"  Auth Token : {safe_pcr.get('auth_token') or '(none)'}",
        f"  Keepalive  : {safe_pcr.get('keepalive_seconds')}s",
    ]
    if notes:
        lines.append("Notes:")
        lines.extend(f"  - {n}" for n in notes)
    if not args.reveal:
        lines.append("  (Credentials masked. Use urnetwork export --out to save privately.)")

    print_output(result, args.json, lines)
    return 0


def cmd_urnetwork_list(args: argparse.Namespace) -> int:
    token, _ = load_urnetwork_token(args.token_env)
    if not token:
        return fail("URnetwork token required.", as_json=args.json)

    status, resp = urnetwork_request("GET", "/network/proxies", token=token)
    diag = diagnose_urnetwork_error(status, resp)
    if diag:
        return fail("Failed to list URnetwork proxies.", as_json=args.json, details=diag)

    clients = response_rows(resp, "clients")
    items = []
    plan = resp.get("plan") or {}
    if not args.reveal:
        plan = {k: v for k, v in plan.items() if isinstance(v, (bool, int))}
    for c in clients:
        pc = c.get("proxy_client") or {}
        desc = c.get("description") or ""
        if not args.reveal and ("://" in desc or (pc.get("auth_token") and pc["auth_token"] in desc)):
            desc = "***"
        items.append(
            {
                "client_id": c.get("client_id"),
                "description": desc,
                "create_time": c.get("create_time"),
                "pro_features": [item for item in c.get("pro_features") or [] if isinstance(item, str)],
                "exit": {k: v for k, v in (c.get("exit") or {}).items() if k in ("country_code", "state")},
                "proxy_client": sanitize_proxy_client(pc, reveal=args.reveal) if pc else None,
            }
        )

    result = {"ok": True, "count": len(items), "plan": plan, "proxies": items}
    lines = [f"URnetwork Active Hosted Proxies ({len(items)}):"]
    if plan:
        lines.append(f"  Plan: {json.dumps(plan, ensure_ascii=False)}")
    for item in items:
        pc = item["proxy_client"] or {}
        exit_info = item.get("exit") or {}
        exit_str = (
            f" exit={exit_info.get('country_code','?')}/{exit_info.get('state','?')}" if exit_info else ""
        )
        lines.append(
            f"  - client_id={item['client_id']} | desc={item['description'] or '-'} "
            f"| https={pc.get('https_proxy_url') or '-'}{exit_str}"
        )
    print_output(result, args.json, lines)
    return 0


def cmd_urnetwork_remove(args: argparse.Namespace) -> int:
    token, _ = load_urnetwork_token(args.token_env)
    if not token:
        return fail("URnetwork token required.", as_json=args.json)

    status, resp = urnetwork_request(
        "POST", "/network/remove-client", token=token, body={"client_id": args.client_id}
    )
    diag = diagnose_urnetwork_error(status, resp)
    if diag:
        return fail("Failed to remove URnetwork client.", as_json=args.json, details=diag)

    # OpenAPI RemoveNetworkClientResult returns HTTP 200 `{}` (no `error`) on success.
    if status != 204 and resp and resp.get("removed", resp.get("success")) is not True:
        return fail("Removal was not confirmed. Check the current list before retrying.", as_json=args.json)
    result = {"ok": True, "removed_client_id": args.client_id}
    print_output(result, args.json, [f"Removed URnetwork proxy client: {args.client_id}"])
    return 0


def cmd_urnetwork_rotate(args: argparse.Namespace) -> int:
    token, _ = load_urnetwork_token(args.token_env)
    if not token:
        return fail("URnetwork token required.", as_json=args.json)

    status, resp = urnetwork_request(
        "POST", "/network/proxy/rotate-exit", token=token, body={"client_id": args.client_id}
    )
    diag = diagnose_urnetwork_error(status, resp)
    if diag:
        return fail("Failed to rotate unique-exit proxy.", as_json=args.json, details=diag)

    # OpenAPI RotateProxyExitResult returns HTTP 200 `{"exit": {...}}` on success.
    exit_obj = resp.get("exit") if isinstance(resp.get("exit"), dict) else None
    if status != 204 and exit_obj is None and resp.get("rotated", resp.get("success")) is not True:
        return fail("Rotation was not confirmed. Check the exit before retrying.", as_json=args.json)
    safe_exit = (
        {
            k: v
            for k, v in exit_obj.items()
            if k in ("exit_id", "country_code", "region", "city", "state", "replace_mode", "exit_since")
            and isinstance(v, str)
        }
        if exit_obj is not None
        else None
    )
    result: Dict[str, Any] = {"ok": True, "client_id": args.client_id}
    if safe_exit is not None:
        result["exit"] = safe_exit
    print_output(result, args.json, [f"Rotated unique-exit proxy {args.client_id} (allow ~20s to settle)."])
    return 0


def hosted_client(client_id: str, token_env: Optional[str]) -> Dict[str, Any]:
    """Resolve an existing proxy in memory, never creating a replacement."""
    token, _ = load_urnetwork_token(token_env)
    if not token:
        raise ResponseError("URnetwork token required.")
    status, resp = urnetwork_request("GET", "/network/proxies", token=token)
    diag = diagnose_urnetwork_error(status, resp)
    if diag:
        raise ResponseError("Failed to fetch URnetwork proxies. " + diag["hint"])
    for client in response_rows(resp, "clients"):
        if client.get("client_id") == client_id and isinstance(client.get("proxy_client"), dict):
            return client
    raise ResponseError("Hosted proxy client ID not found.")


def cmd_urnetwork_export(args: argparse.Namespace) -> int:
    match = hosted_client(args.client_id, args.token_env)
    exported = format_proxy_export(
        match["proxy_client"],
        fmt=args.format,
        protocol=args.protocol,
        name=args.name or match.get("description") or "URnetwork-Residential",
        reveal=args.reveal or bool(args.out),
    )

    if args.out:
        private_write(Path(args.out), exported["snippet"] + "\n")
        print_output(
            {"ok": True, "saved_to": args.out, "revealed": False, "format": args.format},
            args.json,
            [f"Private export written to {args.out}"],
        )
        return 0
    result = {"ok": True, "client_id": args.client_id, **exported}
    lines = [
        f"# Export ({exported['format']} / {exported['protocol']}){'' if args.reveal else ' [MASKED — add --reveal for live credentials]'}",
        exported["snippet"],
    ]
    print_output(result, args.json, lines)
    return 0


# ---------------------------------------------------------------------------
# 5. VPN Gate (`vpngate-auto-sub` / `vpngate-home`) Asset Triage (`vpngate decide`)
# ---------------------------------------------------------------------------


def recommend_vpngate_mode(
    overseas: bool,
    has_vps: bool,
    has_airport: bool,
    has_cloudflare: bool,
) -> Dict[str, Any]:
    if not any((overseas, has_vps, has_airport, has_cloudflare)):
        return {"mode": None}
    if overseas:
        return {
            "mode": 3,
            "name": "Direct Subscription (海外直连)",
            "summary": "No OpenVPN interference overseas; generate Mihomo YAML directly and refresh on schedule.",
            "upstream_repo": "https://github.com/erick-hj010/vpngate-auto-sub",
            "install_skill": "npx skills add erick-hj010/vpngate-auto-sub",
            "primary_script": "scripts/build_clash.py --country JP --out vpngate-jp.yaml",
            "requirements": ["Mihomo / FlClash core >= 1.19.34"],
            "pinning_note": "Verify the selected route before reporting a stable exit.",
        }
    if has_vps:
        return {
            "mode": 2,
            "name": "Foreign Linux VPS Gateway (境外小机网关 — Recommended for automation)",
            "summary": "VPS harvests, health-checks, rotates, and pins exits automatically; client connects via one stable entry.",
            "upstream_repo": "https://github.com/erick-hj010/vpngate-auto-sub",
            "install_skill": "npx skills add erick-hj010/vpngate-auto-sub",
            "primary_script": "scripts/harvest.py + scripts/build_clash.py + systemd/cron (every 30 min)",
            "requirements": [
                "Foreign Linux VPS (512 MB+ RAM, 1 vCPU, root/sudo, non-sleeping)",
                "Unrestricted outbound high TCP/UDP ports to VPN Gate nodes",
                "Mihomo >= 1.19.34 on VPS (and OpenVPN + flock)",
            ],
            "pinning_note": "Check that loss of a pinned exit fails closed.",
        }
    if has_airport:
        return {
            "mode": 1,
            "name": "Airport Merge (机场合并 · dialer-proxy)",
            "summary": "Existing airport proxy carries traffic out of restricted networks; VPN Gate home IP acts as final exit via dialer-proxy.",
            "upstream_repo": "https://github.com/erick-hj010/vpngate-auto-sub",
            "install_skill": "npx skills add erick-hj010/vpngate-auto-sub",
            "primary_script": "scripts/build_clash.py --country JP --out vpngate-jp.yaml + templates/airport-merge.yaml",
            "requirements": [
                "Working Mihomo/Clash airport subscription",
                "Local client Mihomo core >= 1.19.34 (e.g. FlClash)",
            ],
            "pinning_note": "Verify route selection and fallback behavior.",
        }
    return {
        "mode": 4,
        "name": "Cloudflare Worker Front (Worker 前置 · Zero Server)",
        "summary": "Uses a free Cloudflare Worker as the front hop with zero VPS and zero airport subscription.",
        "upstream_repo": "https://github.com/erick-hj010/vpngate-auto-sub",
        "install_skill": "npx skills add erick-hj010/vpngate-auto-sub",
        "primary_script": "scripts/deploy_worker.py + scripts/build_clash.py",
        "requirements": [
            "Free Cloudflare account"
            + (" (ready)" if has_cloudflare else " (sign up free at dash.cloudflare.com)"),
            "Local client Mihomo core >= 1.19.34",
        ],
        "pinning_note": "Check account limits before deployment.",
    }


def cmd_vpngate_decide(args: argparse.Namespace) -> int:
    rec = recommend_vpngate_mode(
        overseas=args.overseas,
        has_vps=args.has_vps,
        has_airport=args.has_airport,
        has_cloudflare=args.has_cloudflare,
    )
    if rec["mode"] is None:
        print_output(
            {
                "ok": False,
                "mode": None,
                "error": "No confirmed deployment asset.",
                "options": ["--overseas", "--has-vps", "--has-airport", "--has-cloudflare"],
            },
            args.json,
            ["Confirm client connectivity or a deployment asset first."],
        )
        return 2
    result = {"ok": True, **rec}
    lines = [
        f"VPN Gate Recommended Deployment — Mode {rec['mode']}: {rec['name']}",
        f"  Why     : {rec['summary']}",
        f"  Install : {rec['install_skill']}",
        f"  Repo    : {rec['upstream_repo']}",
        f"  Scripts : {rec['primary_script']}",
        f"  Pinning : {rec['pinning_note']}",
        "  Requires:",
    ]
    lines.extend(f"    - {r}" for r in rec["requirements"])
    print_output(result, args.json, lines)
    return 0


MIHOMO_IGNORED_OVPN_OPTIONS = {
    "comp-lzo",
    "compress",
    "route",
    "route-delay",
    "redirect-gateway",
    "dhcp-option",
}
MIHOMO_ALLOWED_CIPHERS = {
    "AES-128-CBC",
    "AES-192-CBC",
    "AES-256-CBC",
    "AES-128-GCM",
    "AES-192-GCM",
    "AES-256-GCM",
    "CHACHA20-POLY1305",
}
MIHOMO_ALLOWED_AUTHS = {"SHA1", "SHA224", "SHA256", "SHA384", "SHA512", "MD5"}
VPNGATE_DC_KEYWORDS = (
    "amazon",
    "aws",
    "google cloud",
    "digitalocean",
    "vultr",
    "linode",
    "akamai connected cloud",
    "hetzner",
    "ovh",
    "oracle cloud",
    "microsoft corporation",
    "choopa",
    "contabo",
    "datacenter",
    "hosting",
    "sakura internet",
    "gmo internet",
    "conoha",
    "kagoya",
    "idc frontier",
    "alibaba",
    "tencent",
    "huawei cloud",
)


def parse_countries_arg(raw: str) -> List[str]:
    codes: List[str] = []
    for part in (raw or "").split(","):
        cc = part.strip().upper()
        if not cc:
            continue
        if not re.fullmatch(r"[A-Z]{2}", cc):
            raise InputError("Use comma-separated two-letter ISO country codes (e.g. JP or JP,KR).")
        if cc not in codes:
            codes.append(cc)
    if not codes:
        raise InputError("Provide at least one two-letter ISO country code.")
    return codes


def fetch_vpngate_csv(
    *,
    feed_url: str = VPNGATE_FEED_URL,
    csv_file: Optional[str] = None,
    proxy: Optional[str] = None,
    proxy_user: Optional[str] = None,
    timeout: int = 20,
) -> str:
    """Fetch VPN Gate CSV via local file, HTTPS direct, or proxied curl (no secret args)."""
    max_bytes = 16 * 1024 * 1024
    if csv_file:
        path = Path(csv_file)
        with path.open("rb") as fh:
            raw = fh.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise InputError("VPN Gate CSV file exceeds 16 MiB.")
        return raw.decode("utf-8", errors="replace")

    parts = checked_url(feed_url, loopback=True)
    if proxy:
        checked_url(proxy, proxy=True)
        if proxy_user is not None and (
            ":" not in proxy_user or re.search(r"[\x00-\x1f\x7f]", proxy_user)
        ):
            raise InputError("Proxy credentials require a single user:password line.")
        curl = shutil.which("curl")
        if not curl:
            raise ResponseError("curl is required to fetch VPN Gate via --proxy.")
        config = [
            "silent",
            "fail",
            "globoff",
            f"max-filesize = {max_bytes}",
            f"max-time = {timeout}",
            f'user-agent = "residential-egress-cli/{VERSION}"',
        ]
        for key, value in (("url", feed_url), ("proxy", proxy), ("proxy-user", proxy_user)):
            if value is not None:
                escaped = value.replace("\\", "\\\\").replace('"', '\\"')
                config.append(f'{key} = "{escaped}"')
        try:
            proc = subprocess.run(
                [curl, "-q", "--noproxy", "", "--config", "-"],
                input="\n".join(config) + "\n",
                capture_output=True,
                timeout=timeout + 5,
                env={k: v for k, v in os.environ.items() if not k.startswith("URNETWORK_")},
            )
        except subprocess.TimeoutExpired:
            raise ResponseError("VPN Gate feed fetch timed out.") from None
        if proc.returncode:
            raise ResponseError(
                f"Failed to fetch VPN Gate feed via proxy (curl exit {proc.returncode})."
            )
        if len(proc.stdout) > max_bytes:
            raise ResponseError("VPN Gate feed exceeded 16 MiB limit.")
        return proc.stdout.decode("utf-8", errors="replace")

    req = urllib.request.Request(
        feed_url,
        headers={"User-Agent": f"residential-egress-cli/{VERSION}"},
    )
    handlers = [NoRedirect()]
    if parts.hostname in ("127.0.0.1", "::1"):
        handlers.append(urllib.request.ProxyHandler({}))
    client = urllib.request.build_opener(*handlers)
    try:
        with client.open(req, timeout=timeout) as resp:
            raw = resp.read(max_bytes + 1)
    except urllib.error.HTTPError as exc:
        raise ResponseError(f"VPN Gate feed HTTP {exc.code}.") from None
    except (OSError, http.client.HTTPException) as exc:
        raise ResponseError(
            "VPN Gate feed unreachable directly. Retry with --proxy or --csv-file."
        ) from exc
    if len(raw) > max_bytes:
        raise ResponseError("VPN Gate feed exceeded 16 MiB limit.")
    return raw.decode("utf-8", errors="replace")


def parse_pem_block(block: str) -> Optional[str]:
    lines = [ln.strip() for ln in block.strip().splitlines() if ln.strip()]
    if len(lines) < 3:
        return None
    if not (lines[0].startswith("-----BEGIN ") and lines[0].endswith("-----")):
        return None
    if not (lines[-1].startswith("-----END ") and lines[-1].endswith("-----")):
        return None
    if any(not ln.isascii() or not ln.isprintable() for ln in lines):
        return None
    return "\n".join(lines)


def parse_ovpn_for_mihomo(ovpn_b64: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Decode, audit, and extract strictly typed Mihomo `type: openvpn` parameters."""
    if not ovpn_b64 or len(ovpn_b64) > 700_000:
        return None, "ovpn_invalid_size"
    try:
        raw = base64.b64decode("".join(ovpn_b64.split()), validate=True)
        if len(raw) > 524_288:
            return None, "ovpn_invalid_size"
        text = raw.decode("utf-8")
        audit = audit_ovpn_text(text)
    except (ValueError, InputError):
        return None, "ovpn_malformed"

    if audit["critical_count"] > 0 or audit["warning_count"] > 0:
        return None, "ovpn_audit_rejected"

    # Re-verify any unsupported finding line is strictly inside MIHOMO_IGNORED_OVPN_OPTIONS.
    text_lines = text.removeprefix("\ufeff").replace("\r\n", "\n").split("\n")
    for finding in audit["findings"]:
        if finding["severity"] != "unsupported":
            return None, "ovpn_audit_rejected"
        raw_line = text_lines[finding["line"] - 1].strip(" \t")
        match = re.match(r"""^([a-zA-Z0-9_-]+)(?:[ \t]|$)""", raw_line)
        if not match or match.group(1).lower().removeprefix("--") not in MIHOMO_IGNORED_OVPN_OPTIONS:
            return None, "ovpn_unsupported_directive"

    server: Optional[str] = None
    port: Optional[int] = None
    proto = "udp"
    dev = "tun"
    cipher: Optional[str] = None
    auth: Optional[str] = None
    key_direction: Optional[str] = None
    blocks: Dict[str, List[str]] = {}
    current_block: Optional[str] = None

    for raw_line in text_lines:
        line = raw_line.strip(" \t")
        if current_block:
            if line == f"</{current_block}>":
                current_block = None
            else:
                blocks[current_block].append(raw_line)
            continue
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("<") and line.endswith(">") and not line.startswith("</"):
            tag = line[1:-1]
            if tag in ("ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2"):
                current_block = tag
                blocks[tag] = []
            continue
        parts = line.split()
        if not parts:
            continue
        key = parts[0].lower().removeprefix("--")
        if key == "remote" and len(parts) >= 3 and server is None:
            cand_host, cand_port = parts[1], parts[2]
            if not re.fullmatch(r"[A-Za-z0-9._:-]+", cand_host):
                return None, "ovpn_invalid_remote"
            try:
                p_num = int(cand_port)
            except ValueError:
                return None, "ovpn_invalid_port"
            if not 1 <= p_num <= 65535:
                return None, "ovpn_invalid_port"
            server, port = cand_host, p_num
            if len(parts) >= 4:
                p_hint = parts[3].lower()
                if p_hint.startswith("tcp"):
                    proto = "tcp"
                elif p_hint.startswith("udp"):
                    proto = "udp"
        elif key == "proto" and len(parts) >= 2:
            p_val = parts[1].lower()
            if p_val.startswith("tcp"):
                proto = "tcp"
            elif p_val.startswith("udp"):
                proto = "udp"
            else:
                return None, "ovpn_unsupported_proto"
        elif key == "dev" and len(parts) >= 2:
            d_val = parts[1].lower()
            if d_val.startswith("tun"):
                dev = "tun"
            else:
                return None, "ovpn_unsupported_dev"
        elif key == "cipher" and len(parts) >= 2:
            c_val = parts[1].upper()
            if c_val in MIHOMO_ALLOWED_CIPHERS:
                cipher = c_val
        elif key == "auth" and len(parts) >= 2:
            a_val = parts[1].upper()
            if a_val in MIHOMO_ALLOWED_AUTHS:
                auth = a_val
        elif key == "key-direction" and len(parts) >= 2 and parts[1] in ("0", "1"):
            key_direction = parts[1]

    if not server or not port or "ca" not in blocks:
        return None, "ovpn_missing_required_fields"

    parsed_blocks: Dict[str, str] = {}
    for b_key, b_lines in blocks.items():
        pem = parse_pem_block("\n".join(b_lines))
        if not pem:
            return None, f"ovpn_invalid_{b_key}_pem"
        parsed_blocks[b_key] = pem

    cfg: Dict[str, Any] = {
        "server": server,
        "port": port,
        "proto": proto,
        "dev": dev,
        "ca": parsed_blocks["ca"],
    }
    if cipher:
        cfg["cipher"] = cipher
    if auth:
        cfg["auth"] = auth
    for opt_key in ("cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2"):
        if opt_key in parsed_blocks:
            cfg[opt_key] = parsed_blocks[opt_key]
    if key_direction and "tls-auth" in parsed_blocks:
        cfg["key-direction"] = key_direction
    return cfg, None


def screen_vpngate_metadata(
    meta: Dict[str, Any], *, expected_country: Optional[str] = None, allow_mobile: bool = False
) -> Tuple[bool, str, bool]:
    """Screen a candidate IP using HTTPS IPQuery + local rDNS before adding it to a pool."""
    if meta.get("lookup_error"):
        return False, "metadata_unavailable", False
    ptr = (meta.get("reverse") or "").lower().strip(".")
    isp = (meta.get("isp") or "").lower()
    org = (meta.get("org") or "").lower()
    cc = (meta.get("countryCode") or "").upper()
    if expected_country and cc and cc != expected_country:
        return False, "country_mismatch", False
    if any(re.search(pat, ptr) for pat in PUBLIC_RELAY_PATTERNS):
        return False, "public_relay_ptr", False
    if meta.get("hosting") is True:
        return False, "hosting_flag", False
    if any(re.search(pat, ptr) for pat in DATACENTER_PATTERNS) or any(
        kw in f"{isp} {org}" for kw in VPNGATE_DC_KEYWORDS
    ):
        return False, "datacenter_signal", False
    if meta.get("proxy") is True:
        return False, "proxy_flag", False
    if meta.get("mobile") is True and not allow_mobile:
        return False, "mobile_network", False
    if meta.get("hosting") is not False or meta.get("proxy") is not False:
        return False, "incomplete_risk_flags", False
    ptr_res = any(re.search(pat, ptr) for pat in RESIDENTIAL_PTR_PATTERNS)
    return True, "metadata_clean", ptr_res


def parse_vpngate_csv_rows(csv_text: str) -> List[Dict[str, str]]:
    lines = [
        ln
        for ln in csv_text.replace("\r\n", "\n").splitlines()
        if ln.strip() and not ln.startswith("*")
    ]
    if not lines:
        return []
    if lines[0].startswith("#"):
        lines[0] = lines[0][1:]
    reader = csv.DictReader(io.StringIO("\n".join(lines)))
    return [row for row in reader if isinstance(row, dict) and row.get("IP")]


def harvest_vpngate_nodes(
    csv_text: str,
    *,
    countries: List[str],
    per_country: int = 8,
    min_speed_mbps: float = 10.0,
    max_ping_ms: int = 250,
    proto: str = "any",
    no_metadata: bool = False,
    allow_mobile: bool = False,
    timeout: int = 10,
) -> Dict[str, Any]:
    rows = parse_vpngate_csv_rows(csv_text)
    rejected: Dict[str, int] = {}

    def bump(reason: str) -> None:
        rejected[reason] = rejected.get(reason, 0) + 1

    grouped: Dict[str, List[Tuple[int, int, Dict[str, str]]]] = {c: [] for c in countries}
    seen_ips = set()

    for row in rows:
        cc = (row.get("CountryShort") or "").strip().upper()
        if cc not in grouped:
            continue
        ip_str = (row.get("IP") or "").strip()
        try:
            ipaddress.ip_address(ip_str)
            if not public_ip(ip_str):
                bump("non_public_ip")
                continue
        except ValueError:
            bump("invalid_ip")
            continue
        if ip_str in seen_ips:
            continue
        seen_ips.add(ip_str)
        try:
            speed_bps = int(float((row.get("Speed") or "0").strip()))
        except ValueError:
            speed_bps = 0
        speed_mbps = speed_bps / 1_000_000.0
        if speed_mbps < min_speed_mbps:
            bump("below_min_speed")
            continue
        ping_raw = (row.get("Ping") or "").strip()
        ping_ms: Optional[int] = None
        if ping_raw and ping_raw != "-":
            try:
                ping_ms = int(float(ping_raw))
            except ValueError:
                ping_ms = None
        if ping_ms is not None and ping_ms > max_ping_ms:
            bump("above_max_ping")
            continue
        try:
            score = int(float((row.get("Score") or "0").strip()))
        except ValueError:
            score = 0
        grouped[cc].append((score, speed_bps, row))

    candidates: List[Dict[str, Any]] = []
    counts_by_country: Dict[str, int] = {c: 0 for c in countries}

    for cc in countries:
        grouped[cc].sort(key=lambda item: (item[0], item[1]), reverse=True)
        for score, speed_bps, row in grouped[cc]:
            if counts_by_country[cc] >= per_country:
                break
            ovpn_cfg, err = parse_ovpn_for_mihomo(row.get("OpenVPN_ConfigData_Base64") or "")
            if err or ovpn_cfg is None:
                bump(err or "ovpn_parse_failed")
                continue
            if proto != "any" and ovpn_cfg["proto"] != proto:
                bump("proto_filtered")
                continue

            ip_str = (row.get("IP") or "").strip()
            meta: Dict[str, Any] = {}
            ptr_res = False
            meta_status = "skipped_no_metadata"
            if not no_metadata:
                meta = lookup_ip_metadata(ip_str, timeout=timeout)
                ok_meta, reason, ptr_res = screen_vpngate_metadata(
                    meta, expected_country=cc, allow_mobile=allow_mobile
                )
                if not ok_meta:
                    bump(reason)
                    continue
                meta_status = reason

            counts_by_country[cc] += 1
            idx = counts_by_country[cc]
            speed_mbps = round(speed_bps / 1_000_000.0, 1)
            ping_raw = (row.get("Ping") or "").strip()
            ping_val = int(float(ping_raw)) if ping_raw.isdigit() else None
            node_name = f"{cc}-Home-{idx:02d}-{int(round(speed_mbps))}Mbps"

            candidates.append(
                {
                    "name": node_name,
                    "country": cc,
                    "ip": ip_str,
                    "hostname": (row.get("HostName") or "").strip(),
                    "score": score,
                    "speed_mbps": speed_mbps,
                    "ping_ms": ping_val,
                    "isp": meta.get("isp") or "",
                    "asn": meta.get("as") or "",
                    "reverse_dns": meta.get("reverse") or "",
                    "metadata_status": meta_status,
                    "ptr_residential_match": ptr_res,
                    "ovpn_audit": "passed",
                    "mihomo_openvpn": ovpn_cfg,
                }
            )

    return {
        "ok": bool(candidates),
        "countries": countries,
        "total_csv_rows": len(rows),
        "selected_count": len(candidates),
        "counts_by_country": counts_by_country,
        "rejected_summary": rejected,
        "metadata_checked": not no_metadata,
        "live_verified": False,
        "candidates": candidates,
        "next_step": "Import into Mihomo >= 1.19.34, pin one node in Residential-Pin, and verify with check-ip --strict.",
    }


def redact_harvest_candidates(candidates: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    redacted = []
    for item in candidates:
        copy = {k: v for k, v in item.items() if k != "mihomo_openvpn"}
        cfg = item.get("mihomo_openvpn") or {}
        copy["mihomo_openvpn"] = {
            k: ("<REDACTED>" if k in ("key", "tls-auth", "tls-crypt", "tls-crypt-v2") else v)
            for k, v in cfg.items()
        }
        redacted.append(copy)
    return redacted


def format_yaml_multiline(indent: str, key: str, value: str) -> List[str]:
    out = [f"{indent}{key}: |"]
    for line in value.splitlines():
        out.append(f"{indent}  {line}")
    return out


def render_mihomo_subscription(
    candidates: List[Dict[str, Any]],
    *,
    dialer_proxy: Optional[str] = None,
    full_config: bool = False,
    mask_keys: bool = False,
    test_url: str = "https://www.gstatic.com/generate_204",
    interval: int = 180,
    failover_interval: int = 120,
) -> str:
    if not candidates:
        raise InputError("No candidate nodes available to build a Mihomo subscription.")
    if dialer_proxy is not None:
        if not dialer_proxy.strip() or not dialer_proxy.isprintable() or any(c in dialer_proxy for c in "\r\n"):
            raise InputError("Invalid --dialer-proxy name.")
    checked_url(test_url)

    lines: List[str] = [
        f"# Generated by residential-egress v{VERSION} (Mihomo >= 1.19.34)",
        "# Volunteer home-broadband candidates screened via ovpn-audit + HTTPS IPQuery/rDNS.",
        "# Pin one node in Residential-Pin and verify with `egress.py check-ip --strict` before critical sessions.",
        "",
    ]
    if full_config:
        lines.extend(
            [
                "mixed-port: 7890",
                "allow-lan: false",
                "mode: rule",
                "log-level: info",
                "",
            ]
        )

    lines.append("proxies:")
    by_country: Dict[str, List[str]] = {}
    all_names: List[str] = []

    for cand in candidates:
        name = cand["name"]
        cc = cand["country"]
        cfg = cand["mihomo_openvpn"]
        all_names.append(name)
        by_country.setdefault(cc, []).append(name)

        lines.append(f"  - name: {json.dumps(name, ensure_ascii=False)}")
        lines.append("    type: openvpn")
        lines.append(f"    server: {json.dumps(cfg['server'])}")
        lines.append(f"    port: {int(cfg['port'])}")
        lines.append(f"    proto: {json.dumps(cfg['proto'])}")
        lines.append(f"    dev: {json.dumps(cfg.get('dev', 'tun'))}")
        lines.append("    udp: true")
        if cfg.get("cipher"):
            lines.append(f"    cipher: {json.dumps(cfg['cipher'])}")
        if cfg.get("auth"):
            lines.append(f"    auth: {json.dumps(cfg['auth'])}")
        if dialer_proxy:
            lines.append(f"    dialer-proxy: {json.dumps(dialer_proxy, ensure_ascii=False)}")
        for pem_key in ("ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2"):
            if cfg.get(pem_key):
                val = "<REDACTED>" if (mask_keys and pem_key != "ca") else cfg[pem_key]
                lines.extend(format_yaml_multiline("    ", pem_key, val))
        if cfg.get("key-direction") and cfg.get("tls-auth"):
            lines.append(f"    key-direction: {json.dumps(cfg['key-direction'])}")

    lines.append("")
    lines.append("proxy-groups:")

    pin_members = ["Residential-Failover", "Residential-Auto"]
    if len(by_country) > 1:
        pin_members.extend(f"{cc}-Residential" for cc in by_country)
    pin_members.extend(all_names)

    lines.append('  - name: "Residential-Pin"')
    lines.append("    type: select")
    lines.append("    proxies:")
    for m in pin_members:
        lines.append(f"      - {json.dumps(m, ensure_ascii=False)}")

    lines.append('  - name: "Residential-Failover"')
    lines.append("    type: fallback")
    lines.append(f"    url: {json.dumps(test_url)}")
    lines.append(f"    interval: {int(failover_interval)}")
    lines.append("    proxies:")
    for m in all_names:
        lines.append(f"      - {json.dumps(m, ensure_ascii=False)}")

    lines.append('  - name: "Residential-Auto"')
    lines.append("    type: url-test")
    lines.append(f"    url: {json.dumps(test_url)}")
    lines.append(f"    interval: {int(interval)}")
    lines.append("    tolerance: 80")
    lines.append("    proxies:")
    for m in all_names:
        lines.append(f"      - {json.dumps(m, ensure_ascii=False)}")

    if len(by_country) > 1:
        for cc, names in by_country.items():
            lines.append(f'  - name: {json.dumps(f"{cc}-Residential")}')
            lines.append("    type: url-test")
            lines.append(f"    url: {json.dumps(test_url)}")
            lines.append(f"    interval: {int(interval)}")
            lines.append("    tolerance: 80")
            lines.append("    proxies:")
            for m in names:
                lines.append(f"      - {json.dumps(m, ensure_ascii=False)}")

    if full_config:
        lines.extend(["", "rules:", "  - MATCH,Residential-Pin"])

    return "\n".join(lines) + "\n"


def read_optional_proxy_args(args: argparse.Namespace) -> Tuple[Optional[str], Optional[str]]:
    if getattr(args, "proxy_stdin", False) and getattr(args, "proxy_user_stdin", False):
        raise InputError("Use only one stdin reader.")
    proxy = args.proxy
    if getattr(args, "proxy_stdin", False):
        proxy = sys.stdin.read().rstrip("\r\n")
        if not proxy:
            raise InputError("Proxy URL from stdin is empty.")
    proxy_user = None
    if getattr(args, "proxy_user_stdin", False):
        proxy_user = sys.stdin.read().rstrip("\r\n")
        if not proxy:
            raise InputError("Proxy credentials require a proxy URL.")
    if not 1 <= args.timeout <= 120:
        raise InputError("Expected timeout between 1 and 120 seconds.")
    if args.min_speed_mbps < 0 or args.max_ping_ms < 0:
        raise InputError("Speed and ping thresholds must be non-negative.")
    return proxy, proxy_user


def cmd_vpngate_harvest(args: argparse.Namespace) -> int:
    countries = parse_countries_arg(args.countries)
    if not 1 <= args.per_country <= 50:
        raise InputError("Use --per-country between 1 and 50.")
    proxy, proxy_user = read_optional_proxy_args(args)
    csv_text = fetch_vpngate_csv(
        feed_url=args.feed_url,
        csv_file=args.csv_file,
        proxy=proxy,
        proxy_user=proxy_user,
        timeout=args.timeout,
    )
    harvested = harvest_vpngate_nodes(
        csv_text,
        countries=countries,
        per_country=args.per_country,
        min_speed_mbps=args.min_speed_mbps,
        max_ping_ms=args.max_ping_ms,
        proto=args.proto,
        no_metadata=args.no_metadata,
        allow_mobile=args.allow_mobile,
        timeout=args.timeout,
    )
    if args.out_json:
        private_write(Path(args.out_json), json.dumps(harvested, indent=2, ensure_ascii=False) + "\n")
    public_result = {
        **harvested,
        "candidates": redact_harvest_candidates(harvested["candidates"]),
    }
    if args.out_json:
        public_result["saved_to"] = args.out_json

    lines = [
        f"VPN Gate Harvest — {harvested['selected_count']} candidate(s) across {', '.join(countries)} "
        f"(from {harvested['total_csv_rows']} CSV rows, live_verified=False)"
    ]
    for c in public_result["candidates"]:
        cfg = c["mihomo_openvpn"]
        ptr_tag = " [broadband PTR]" if c["ptr_residential_match"] else ""
        lines.append(
            f"  - {c['name']} | {c['ip']}:{cfg['port']}/{cfg['proto']} | {c['speed_mbps']} Mbps | "
            f"ISP={c['isp'] or '?'}{ptr_tag}"
        )
    if harvested["rejected_summary"]:
        lines.append(f"  Rejected: {json.dumps(harvested['rejected_summary'], ensure_ascii=False)}")
    if args.out_json:
        lines.append(f"  Saved   : {args.out_json} (0600)")
    print_output(public_result, args.json, lines)
    return 0 if harvested["ok"] else 3


def cmd_vpngate_build_sub(args: argparse.Namespace) -> int:
    if args.from_json:
        data = json.loads(Path(args.from_json).read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("candidates"), list):
            raise InputError("Invalid harvest JSON file.")
        harvested = data
        candidates = data["candidates"]
    else:
        countries = parse_countries_arg(args.countries)
        if not 1 <= args.per_country <= 50:
            raise InputError("Use --per-country between 1 and 50.")
        proxy, proxy_user = read_optional_proxy_args(args)
        csv_text = fetch_vpngate_csv(
            feed_url=args.feed_url,
            csv_file=args.csv_file,
            proxy=proxy,
            proxy_user=proxy_user,
            timeout=args.timeout,
        )
        harvested = harvest_vpngate_nodes(
            csv_text,
            countries=countries,
            per_country=args.per_country,
            min_speed_mbps=args.min_speed_mbps,
            max_ping_ms=args.max_ping_ms,
            proto=args.proto,
            no_metadata=args.no_metadata,
            allow_mobile=args.allow_mobile,
            timeout=args.timeout,
        )
        candidates = harvested["candidates"]

    if not candidates:
        return fail("No clean residential VPN Gate candidates matched the filters.", args.json, code=3)

    if args.out and not args.dry_run:
        yaml_text = render_mihomo_subscription(
            candidates,
            dialer_proxy=args.dialer_proxy,
            full_config=args.full_config,
            mask_keys=False,
        )
        private_write(Path(args.out), yaml_text)
        result = {
            "ok": True,
            "saved_to": args.out,
            "node_count": len(candidates),
            "counts_by_country": harvested.get("counts_by_country", {}),
            "dialer_proxy": args.dialer_proxy,
            "full_config": bool(args.full_config),
            "groups": ["Residential-Pin", "Residential-Failover", "Residential-Auto"],
            "live_verified": False,
        }
        print_output(
            result,
            args.json,
            [
                f"Mihomo subscription written privately (0600) to {args.out}",
                f"  Nodes  : {len(candidates)} ({harvested.get('counts_by_country', {})})",
                "  Groups : Residential-Pin (select), Residential-Failover (fallback), Residential-Auto (url-test)",
                "  Next   : Import into Mihomo >= 1.19.34, pin a node, then run `egress.py check-ip --strict`.",
            ],
        )
        return 0

    preview_yaml = render_mihomo_subscription(
        candidates,
        dialer_proxy=args.dialer_proxy,
        full_config=args.full_config,
        mask_keys=not args.reveal,
    )
    result = {
        "ok": True,
        "dry_run": bool(args.dry_run),
        "revealed": bool(args.reveal),
        "node_count": len(candidates),
        "counts_by_country": harvested.get("counts_by_country", {}),
        "dialer_proxy": args.dialer_proxy,
        "full_config": bool(args.full_config),
        "live_verified": False,
        "yaml": preview_yaml,
    }
    print_output(result, args.json, [preview_yaml.rstrip()])
    return 0


# ---------------------------------------------------------------------------
# Argument Parser
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = CLIParser(
        prog="egress.py",
        description="Residential Egress CLI — deterministic helper for URnetwork, VPN Gate, and exit IP verification.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    # doctor
    p_doc = sub.add_parser(
        "doctor", help="Check local tools, Mihomo >= 1.19.34, auth state, and installed skills."
    )
    p_doc.add_argument("--json", action="store_true", help="Output structured JSON.")
    p_doc.set_defaults(func=cmd_doctor)

    # check-ip
    p_ip = sub.add_parser(
        "check-ip", help="Verify exit IP stability, ISP/hosting/proxy flags, PTR, and record ledger."
    )
    route = p_ip.add_mutually_exclusive_group()
    route.add_argument("--proxy", help="Non-secret proxy URL. For secrets use --proxy-stdin.")
    route.add_argument("--proxy-stdin", action="store_true", help="Read a proxy URL from stdin.")
    route.add_argument(
        "--urnetwork-client-id",
        help="Check an existing hosted HTTPS proxy by ID without exporting credentials.",
    )
    p_ip.add_argument("--token-env", help="Select an account token for --urnetwork-client-id.")
    route.add_argument("--ip", help="Inspect an IP without measuring stability.")
    auth = p_ip.add_mutually_exclusive_group()
    auth.add_argument("--proxy-user", help="Legacy user:password (visible in argv).")
    auth.add_argument("--proxy-user-stdin", action="store_true", help="Read user:password from stdin.")
    p_ip.add_argument("--expect-country", help="Compare the reported country with a two-letter code.")
    p_ip.add_argument("--expect-ip", help="Compare with a previously observed IP.")
    p_ip.add_argument("--no-metadata", action="store_true", help="Disable IPQuery and reverse DNS.")
    p_ip.add_argument("--strict", action="store_true", help="Exit 3 unless every evidence check passes.")
    p_ip.add_argument(
        "--repeat", type=int, default=3, help="Number of exit probes to detect rotation (default: 3)."
    )
    p_ip.add_argument("--interval", type=float, default=1.5, help="Seconds between probes (default: 1.5).")
    p_ip.add_argument("--timeout", type=int, default=15, help="Per-probe timeout in seconds (default: 15).")
    p_ip.add_argument(
        "--probe-url",
        default="https://api.ipify.org?format=json",
        help="IP echo URL used for exit probes (default: https://api.ipify.org?format=json).",
    )
    p_ip.add_argument("--ledger", help="Optional JSONL file path to append sanitized audit record.")
    p_ip.add_argument("--label", default="", help="Optional label stored in the audit ledger.")
    p_ip.add_argument("--json", action="store_true", help="Output structured JSON.")
    p_ip.set_defaults(func=cmd_check_ip)

    # ovpn-audit
    p_ovpn = sub.add_parser(
        "ovpn-audit", help="Audit (and optionally sanitize) an .ovpn config for unsafe directives."
    )
    p_ovpn.add_argument("input", help="Path to .ovpn file or '-' for stdin.")
    p_ovpn.add_argument(
        "--base64", action="store_true", help="Base64-decode input first (e.g. VPN Gate CSV column)."
    )
    p_ovpn.add_argument("--sanitize-out", help="Write a new filtered copy for review (0600).")
    p_ovpn.add_argument("--json", action="store_true", help="Output structured JSON.")
    p_ovpn.set_defaults(func=cmd_ovpn_audit)

    # urnetwork
    p_ur = sub.add_parser("urnetwork", help="Manage URnetwork residential proxies via api.bringyour.com.")
    ur_sub = p_ur.add_subparsers(dest="ur_cmd", required=True)

    p_ur_login = ur_sub.add_parser("login", help="Exchange 5-minute auth code for JWT and optional API key.")
    code_input = p_ur_login.add_mutually_exclusive_group(required=True)
    code_input.add_argument("--code", help="Short-lived auth code from https://ur.io/app/account/settings.")
    code_input.add_argument(
        "--code-stdin", action="store_true", help="Read auth code from stdin (safer than argv)."
    )
    p_ur_login.add_argument(
        "--mint-api-key", action="store_true", help="Also create a long-lived urn_... API key."
    )
    p_ur_login.add_argument(
        "--key-name", default="residential-egress-agent", help="Label for minted API key."
    )
    p_ur_login.add_argument(
        "--save", action="store_true", help=f"Save credentials (chmod 600) to {DEFAULT_URNETWORK_CREDS}."
    )
    p_ur_login.add_argument("--reveal", action="store_true", help="Print unmasked JWT/API key.")
    p_ur_login.add_argument("--json", action="store_true", help="Output structured JSON.")
    p_ur_login.set_defaults(func=cmd_urnetwork_login)

    p_ur_locs = ur_sub.add_parser("locations", help="Search or list active URnetwork provider locations.")
    p_ur_locs.add_argument("--query", help="Search query (e.g. 'United States', 'Japan', 'Tokyo').")
    p_ur_locs.add_argument(
        "--type", choices=["country", "region", "city"], help="Filter by exact location_type."
    )
    p_ur_locs.add_argument("--rank", choices=["quality", "speed"], default="quality", help="Ranking bucket.")
    p_ur_locs.add_argument("--limit", type=int, default=20, help="Maximum locations to display.")
    p_ur_locs.add_argument("--token-env", help="Optional custom env var name holding URnetwork token.")
    p_ur_locs.add_argument("--json", action="store_true", help="Output structured JSON.")
    p_ur_locs.set_defaults(func=cmd_urnetwork_locations)

    p_ur_prov = ur_sub.add_parser(
        "providers", help="Enumerate individual providers in a location for pinning."
    )
    p_ur_prov.add_argument(
        "--location-id", required=True, help="Target location_id from `urnetwork locations`."
    )
    p_ur_prov.add_argument(
        "--count", type=int, default=10, help="Number of providers to sample (default: 10)."
    )
    p_ur_prov.add_argument("--rank", choices=["quality", "speed"], default="quality", help="Ranking mode.")
    p_ur_prov.add_argument("--exclude", nargs="*", help="Provider client_ids to exclude.")
    p_ur_prov.add_argument("--token-env", help="Optional custom env var name holding URnetwork token.")
    p_ur_prov.add_argument("--json", action="store_true", help="Output structured JSON.")
    p_ur_prov.set_defaults(func=cmd_urnetwork_providers)

    p_ur_create = ur_sub.add_parser("create", help="Provision a hosted URnetwork residential proxy.")
    loc_group = p_ur_create.add_mutually_exclusive_group(required=True)
    loc_group.add_argument("--location-id", help="Country/region/city location_id.")
    loc_group.add_argument(
        "--client-id", help="Pin to a specific provider client_id (from `urnetwork providers`)."
    )
    loc_group.add_argument("--country", help="Two-letter ISO country code (e.g. US, JP, GB).")
    loc_group.add_argument(
        "--best-available", action="store_true", help="Let URnetwork pick best available location."
    )
    p_ur_create.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview the payload offline without authentication or changes.",
    )
    p_ur_create.add_argument("--description", default="residential-egress", help="Device label.")
    p_ur_create.add_argument(
        "--lock-caller-ip", action="store_true", help="Restrict proxy access to caller's IP subnet."
    )
    p_ur_create.add_argument(
        "--unique-exit", action="store_true", help="UR Pro: dedicate one unique exit IP."
    )
    p_ur_create.add_argument(
        "--replace-mode", choices=["auto", "manual", "strict"], help="UR Pro: unique_exit_replace mode."
    )
    p_ur_create.add_argument(
        "--exit-class", choices=["residential"], help="UR Pro: require residential exit class."
    )
    p_ur_create.add_argument(
        "--enable-wg", action="store_true", help="UR Pro: also generate WireGuard config."
    )
    p_ur_create.add_argument(
        "--wg-preshared-key", action="store_true", help="UR Pro: include WireGuard preshared key."
    )
    p_ur_create.add_argument("--token-env", help="Optional custom env var name holding URnetwork token.")
    p_ur_create.add_argument("--reveal", action="store_true", help="Show unmasked credentials.")
    p_ur_create.add_argument("--json", action="store_true", help="Output structured JSON.")
    p_ur_create.set_defaults(func=cmd_urnetwork_create)

    p_ur_list = ur_sub.add_parser("list", help="List active hosted URnetwork proxies and plan status.")
    p_ur_list.add_argument("--token-env", help="Optional custom env var name holding URnetwork token.")
    p_ur_list.add_argument("--reveal", action="store_true", help="Show unmasked credentials.")
    p_ur_list.add_argument("--json", action="store_true", help="Output structured JSON.")
    p_ur_list.set_defaults(func=cmd_urnetwork_list)

    p_ur_rm = ur_sub.add_parser("remove", help="Remove a hosted proxy client to free a slot.")
    p_ur_rm.add_argument("--client-id", required=True, help="Client ID to remove.")
    p_ur_rm.add_argument("--token-env", help="Optional custom env var name holding URnetwork token.")
    p_ur_rm.add_argument("--json", action="store_true", help="Output structured JSON.")
    p_ur_rm.set_defaults(func=cmd_urnetwork_remove)

    p_ur_rot = ur_sub.add_parser("rotate", help="Rotate exit on a UR Pro unique-exit proxy.")
    p_ur_rot.add_argument("--client-id", required=True, help="Unique-exit proxy client ID.")
    p_ur_rot.add_argument("--token-env", help="Optional custom env var name holding URnetwork token.")
    p_ur_rot.add_argument("--json", action="store_true", help="Output structured JSON.")
    p_ur_rot.set_defaults(func=cmd_urnetwork_rotate)

    p_ur_exp = ur_sub.add_parser(
        "export", help="Export proxy snippet for curl, Clash/Mihomo, or Shadowrocket."
    )
    p_ur_exp.add_argument("--client-id", required=True, help="Proxy client ID to export.")
    p_ur_exp.add_argument("--format", choices=["curl", "clash", "shadowrocket"], required=True)
    p_ur_exp.add_argument("--protocol", choices=["https", "http", "socks5"], default="https")
    p_ur_exp.add_argument("--name", help="Display name in exported client config.")
    p_ur_exp.add_argument("--token-env", help="Optional custom env var name holding URnetwork token.")
    output = p_ur_exp.add_mutually_exclusive_group()
    output.add_argument("--out", help="Save live credentials to a new private file without printing them.")
    output.add_argument("--reveal", action="store_true", help="Include raw auth token in exported snippet.")
    p_ur_exp.add_argument("--json", action="store_true", help="Output structured JSON.")
    p_ur_exp.set_defaults(func=cmd_urnetwork_export)

    # vpngate
    p_vg = sub.add_parser(
        "vpngate", help="VPN Gate asset triage, residential harvesting, and Mihomo subscription builder."
    )
    vg_sub = p_vg.add_subparsers(dest="vg_cmd", required=True)
    p_vg_dec = vg_sub.add_parser(
        "decide", help="Pick the right deployment mode (1-4) from available user assets."
    )
    p_vg_dec.add_argument(
        "--overseas", action="store_true", help="User is outside restricted networks (direct OpenVPN works)."
    )
    p_vg_dec.add_argument(
        "--has-vps", action="store_true", help="User has a foreign Linux VPS (512MB+, open outbound ports)."
    )
    p_vg_dec.add_argument(
        "--has-airport",
        action="store_true",
        help="User has an existing working Clash/Mihomo proxy subscription.",
    )
    p_vg_dec.add_argument("--has-cloudflare", action="store_true", help="User has a free Cloudflare account.")
    p_vg_dec.add_argument("--json", action="store_true", help="Output structured JSON.")
    p_vg_dec.set_defaults(func=cmd_vpngate_decide)

    def add_vpngate_source_args(sp: argparse.ArgumentParser) -> None:
        sp.add_argument(
            "--countries",
            default="JP",
            help="Comma-separated two-letter ISO country codes (default: JP, e.g. JP,KR).",
        )
        sp.add_argument("--per-country", type=int, default=8, help="Max clean candidates per country (default: 8).")
        sp.add_argument(
            "--min-speed-mbps", type=float, default=10.0, help="Minimum reported speed in Mbps (default: 10.0)."
        )
        sp.add_argument("--max-ping-ms", type=int, default=250, help="Maximum reported ping in ms (default: 250).")
        sp.add_argument(
            "--proto",
            choices=["any", "tcp", "udp"],
            default="any",
            help="Filter OpenVPN transport protocol (use tcp when chaining over TCP-only airports).",
        )
        sp.add_argument("--csv-file", help="Read a local VPN Gate CSV file instead of fetching live.")
        sp.add_argument("--feed-url", default=VPNGATE_FEED_URL, help="HTTPS VPN Gate CSV feed or mirror URL.")
        p_grp = sp.add_mutually_exclusive_group()
        p_grp.add_argument("--proxy", help="Proxy URL for fetching the VPN Gate feed.")
        p_grp.add_argument("--proxy-stdin", action="store_true", help="Read feed proxy URL from stdin.")
        sp.add_argument("--proxy-user-stdin", action="store_true", help="Read feed proxy user:pass from stdin.")
        sp.add_argument(
            "--no-metadata",
            action="store_true",
            help="Skip HTTPS IPQuery/rDNS datacenter filtering (offline CSV/ovpn-audit testing only).",
        )
        sp.add_argument("--allow-mobile", action="store_true", help="Allow mobile carrier IPs in candidate pool.")
        sp.add_argument("--timeout", type=int, default=15, help="Network timeout in seconds (default: 15).")

    p_vg_harv = vg_sub.add_parser(
        "harvest",
        help="Fetch VPN Gate CSV, audit .ovpn payloads, and screen out datacenter/public-relay IPs.",
    )
    add_vpngate_source_args(p_vg_harv)
    p_vg_harv.add_argument("--out-json", help="Save full audited candidates privately (0600) for build-sub.")
    p_vg_harv.add_argument("--json", action="store_true", help="Output structured JSON.")
    p_vg_harv.set_defaults(func=cmd_vpngate_harvest)

    p_vg_sub = vg_sub.add_parser(
        "build-sub",
        help="Generate a Mihomo >= 1.19.34 subscription with url-test/fallback failover and optional dialer-proxy.",
    )
    p_vg_sub.add_argument("--from-json", help="Build offline from a `vpngate harvest --out-json` file.")
    add_vpngate_source_args(p_vg_sub)
    p_vg_sub.add_argument(
        "--dialer-proxy",
        help="Chain every VPN Gate node through an existing airport proxy/group name (Mode 1 merge).",
    )
    p_vg_sub.add_argument(
        "--full-config",
        action="store_true",
        help="Include minimal mixed-port/mode/rules wrapper for standalone Mihomo use.",
    )
    sub_out = p_vg_sub.add_mutually_exclusive_group()
    sub_out.add_argument("--out", help="Write live Mihomo subscription privately (0600) to a new path.")
    sub_out.add_argument("--reveal", action="store_true", help="Print unmasked inline private keys to stdout.")
    p_vg_sub.add_argument("--dry-run", action="store_true", help="Preview masked YAML without writing files.")
    p_vg_sub.add_argument("--json", action="store_true", help="Output structured JSON.")
    p_vg_sub.set_defaults(func=cmd_vpngate_build_sub)

    return parser


class CLIParser(argparse.ArgumentParser):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, allow_abbrev=False, **kwargs)

    def error(self, message):
        raise InputError("Invalid arguments. See the subcommand --help for usage.")


def main(argv: Optional[List[str]] = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    as_json = "--json" in argv
    try:
        args = build_parser().parse_args(argv)
        for field in ("count", "limit"):
            value = getattr(args, field, None)
            if value is not None and not 1 <= value <= 1000:
                raise InputError("Use a count or limit between 1 and 1000.")
        return int(args.func(args))
    except InputError as exc:
        return fail(str(exc), as_json, code=2)
    except ResponseError as exc:
        return fail(str(exc), as_json)
    except FileExistsError:
        return fail("Output already exists. Choose a new path.", as_json)
    except (OSError, http.client.HTTPException, ValueError, AttributeError, TypeError, RecursionError) as exc:
        return fail(
            "I/O or response failure. Check account state before repeating a change.",
            as_json,
            details={"type": type(exc).__name__},
        )


if __name__ == "__main__":
    raise SystemExit(main())
