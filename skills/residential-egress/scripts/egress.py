#!/usr/bin/env python3
"""Residential Egress CLI — zero-dependency stdlib toolkit for AI agents and humans.

Provides deterministic, machine-readable (--json) helpers for:
  1. Environment diagnostics (`doctor`)
  2. Exit IP stability, ISP/hosting/proxy, PTR, and audit-ledger verification (`check-ip`)
  3. OpenVPN (.ovpn) security auditing & sanitization (`ovpn-audit`)
  4. URnetwork Operator API workflows (`urnetwork login|locations|providers|create|list|remove|rotate|export`)
  5. VPN Gate (vpngate-auto-sub / vpngate-home) 4-mode asset triage (`vpngate decide`)

Requires Python 3.9+ standard library only. Uses `curl --config -` (stdin) for proxy
probes so proxy credentials are never exposed in process arguments (`ps`).
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import ipaddress
import json
import os
import re
import shutil
import socket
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

VERSION = "1.0.0"
URNETWORK_API_BASE = os.environ.get("URNETWORK_API_BASE", "https://api.bringyour.com").rstrip("/")
DEFAULT_CONFIG_DIR = Path(
    os.environ.get("RESIDENTIAL_EGRESS_CONFIG_DIR", str(Path.home() / ".config" / "residential-egress"))
)
DEFAULT_URNETWORK_CREDS = DEFAULT_CONFIG_DIR / "urnetwork.json"
MIN_MIHOMO_VERSION = (1, 19, 34)

# Dangerous OpenVPN directives capable of arbitrary command execution or host tampering
OVPN_CRITICAL_DIRECTIVES = {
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
    r"\.bbtec\.net$",
    r"\.mesh\.ad\.jp$",
    r"\.ocn\.ne\.jp$",
    r"\.home\.ne\.jp$",
    r"\.dion\.ne\.jp$",
    r"\.so-net\.ne\.jp$",
    r"\.plala\.or\.jp$",
    r"\.vectant\.ne\.jp$",
    r"\.ucom\.ne\.jp$",
    r"\.btcentralplus\.com$",
    r"\.virginm\.net$",
    r"\.zen\.co\.uk$",
    r"\.t-ipconnect\.de$",
    r"\.vodafone\.de$",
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


def mask_secret(value: Optional[str], keep_prefix: int = 4, keep_suffix: int = 4) -> str:
    if not value:
        return ""
    if len(value) <= keep_prefix + keep_suffix + 2:
        return "***"
    return f"{value[:keep_prefix]}...{value[-keep_suffix:]}"


def mask_proxy_url(url: Optional[str], auth_token: Optional[str] = None) -> str:
    if not url:
        return ""
    masked = url
    if auth_token and auth_token in masked:
        masked = masked.replace(auth_token, mask_secret(auth_token))
    parsed = urllib.parse.urlsplit(masked)
    host = parsed.hostname or ""
    # URnetwork HTTPS proxies encode auth_token as the leading DNS label (<token>.proxy.host)
    if host and host.count(".") >= 2:
        first_label, rest = host.split(".", 1)
        if len(first_label) >= 16 and not first_label.isdigit() and "..." not in first_label:
            host = f"{mask_secret(first_label)}.{rest}"
    netloc = host
    if parsed.port:
        netloc = f"{netloc}:{parsed.port}"
    if parsed.username or parsed.password:
        netloc = f"***@{netloc}"
    return urllib.parse.urlunsplit((parsed.scheme, netloc, parsed.path, parsed.query, parsed.fragment))


def parse_semver(text: str) -> Optional[Tuple[int, int, int]]:
    m = re.search(r"v?(\d+)\.(\d+)\.(\d+)", text)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def print_output(data: Any, as_json: bool, human_lines: Optional[List[str]] = None) -> None:
    if as_json:
        print(json.dumps(data, indent=2, ensure_ascii=False))
    elif human_lines is not None:
        print("\n".join(human_lines))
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
        return True, out[0] if out else "installed"
    except Exception:
        return True, "installed"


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
    curl_ok, curl_ver = detect_binary_version(["curl", "--version"])
    git_ok, git_ver = detect_binary_version(["git", "--version"])
    npx_ok, npx_ver = detect_binary_version(["npx", "--version"])
    mihomo_ok, mihomo_ver = detect_binary_version(["mihomo", "-v"])
    openvpn_ok, openvpn_ver = detect_binary_version(["openvpn", "--version"])

    mihomo_semver = parse_semver(mihomo_ver or "") if mihomo_ok else None
    mihomo_meets_min = bool(mihomo_semver and mihomo_semver >= MIN_MIHOMO_VERSION)

    env_api_key = bool(os.environ.get("URNETWORK_API_KEY"))
    env_jwt = bool(os.environ.get("URNETWORK_JWT"))
    creds_exists = DEFAULT_URNETWORK_CREDS.exists()
    creds_perms_ok = True
    if creds_exists:
        mode = stat.S_IMODE(DEFAULT_URNETWORK_CREDS.stat().st_mode)
        creds_perms_ok = (mode & 0o077) == 0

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
        warnings.append(f"{DEFAULT_URNETWORK_CREDS} permissions are too open; run `chmod 600 {DEFAULT_URNETWORK_CREDS}`.")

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
            "ready": env_api_key or env_jwt or creds_exists,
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
    return 0


# ---------------------------------------------------------------------------
# 2. Exit IP Verification & Quality Scoring (`check-ip`)
# ---------------------------------------------------------------------------

def scrub_secrets(text: str, proxy: Optional[str] = None, proxy_user: Optional[str] = None) -> str:
    """Prevent proxy tokens or userinfo from leaking in curl/urllib error strings."""
    cleaned = text
    if proxy:
        masked = mask_proxy_url(proxy)
        cleaned = cleaned.replace(proxy, masked)
        parsed = urllib.parse.urlsplit(proxy)
        if parsed.username:
            cleaned = cleaned.replace(parsed.username, "***")
        if parsed.password:
            cleaned = cleaned.replace(parsed.password, "***")
        # URnetwork HTTPS proxy embeds auth_token as the first DNS label (<token>.<host>)
        if parsed.hostname and "." in parsed.hostname:
            first_label = parsed.hostname.split(".", 1)[0]
            if len(first_label) >= 16 and not first_label.isdigit():
                cleaned = cleaned.replace(first_label, mask_secret(first_label))
    if proxy_user:
        raw_user = proxy_user.split(":", 1)[0]
        if raw_user and len(raw_user) >= 4:
            cleaned = cleaned.replace(raw_user, mask_secret(raw_user))
    return cleaned


def probe_exit_ip_once(
    proxy: Optional[str],
    proxy_user: Optional[str],
    timeout: int,
    endpoint: str = "https://api.ipify.org?format=json",
) -> Tuple[Optional[str], Optional[int], Optional[str]]:
    """Return (ip_str, latency_ms, error_msg)."""
    t0 = time.monotonic()
    curl_bin = shutil.which("curl")

    if curl_bin:
        # Pass proxy credentials via stdin config (`-K -`) so they never appear in `ps`.
        cfg_lines = [
            "silent",
            "show-error",
            "fail",
            f"max-time = {int(timeout)}",
            f'url = "{endpoint}"',
        ]
        if proxy:
            safe_proxy = proxy.replace("\\", "\\\\").replace('"', '\\"')
            cfg_lines.append(f'proxy = "{safe_proxy}"')
        if proxy_user:
            safe_user = proxy_user.replace("\\", "\\\\").replace('"', '\\"')
            cfg_lines.append(f'proxy-user = "{safe_user}"')
        cfg_text = "\n".join(cfg_lines) + "\n"

        try:
            proc = subprocess.run(
                [curl_bin, "--config", "-"],
                input=cfg_text,
                capture_output=True,
                text=True,
                timeout=timeout + 5,
            )
        except subprocess.TimeoutExpired:
            return None, None, f"Timed out after {timeout}s"
        except Exception as exc:
            return None, None, scrub_secrets(str(exc), proxy, proxy_user)

        latency_ms = int((time.monotonic() - t0) * 1000)
        if proc.returncode != 0:
            err = (proc.stderr or "").strip() or f"curl exited with {proc.returncode}"
            return None, latency_ms, scrub_secrets(err, proxy, proxy_user)

        body = (proc.stdout or "").strip()
        try:
            parsed = json.loads(body)
            ip_str = str(parsed.get("ip", "")).strip()
        except json.JSONDecodeError:
            ip_str = body.strip()

        try:
            ipaddress.ip_address(ip_str)
            return ip_str, latency_ms, None
        except ValueError:
            return None, latency_ms, f"Unexpected non-IP probe body: {body[:120]}"

    # Fallback: Python stdlib urllib (supports direct & plain HTTP proxies only)
    if proxy and (proxy.startswith("socks") or proxy.startswith("https://")):
        return None, None, "curl is required for HTTPS-to-proxy or SOCKS5 probes"

    handlers: List[Any] = []
    if proxy:
        proxy_url = proxy
        if proxy_user and "@" not in proxy:
            parts = urllib.parse.urlsplit(proxy)
            proxy_url = urllib.parse.urlunsplit(
                (parts.scheme, f"{proxy_user}@{parts.netloc}", parts.path, parts.query, parts.fragment)
            )
        handlers.append(urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url}))
    opener = urllib.request.build_opener(*handlers)
    try:
        with opener.open(endpoint, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace").strip()
        latency_ms = int((time.monotonic() - t0) * 1000)
        ip_str = str(json.loads(body).get("ip", "")).strip()
        ipaddress.ip_address(ip_str)
        return ip_str, latency_ms, None
    except Exception as exc:
        return None, None, scrub_secrets(str(exc), proxy, proxy_user)


def lookup_ip_metadata(ip_str: str, timeout: int = 10) -> Dict[str, Any]:
    """Query ip-api.com directly (outside proxy) and fall back to local PTR if needed."""
    ipaddress.ip_address(ip_str)  # strict validation against SSRF/path injection
    fields = "status,message,country,countryCode,regionName,city,isp,org,as,asname,reverse,mobile,proxy,hosting,query"
    url = f"http://ip-api.com/json/{urllib.parse.quote(ip_str)}?fields={fields}"
    meta: Dict[str, Any] = {"source": "ip-api.com"}
    try:
        req = urllib.request.Request(url, headers={"User-Agent": f"residential-egress-cli/{VERSION}"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        if data.get("status") == "success":
            meta.update(data)
        else:
            meta["lookup_error"] = data.get("message", "ip-api returned failure")
    except Exception as exc:
        meta["lookup_error"] = str(exc)

    if not meta.get("reverse"):
        try:
            host, _, _ = socket.gethostbyaddr(ip_str)
            meta["reverse"] = host
        except Exception:
            meta.setdefault("reverse", "")
    return meta


def classify_exit_ip(
    ips: List[str],
    meta: Dict[str, Any],
) -> Dict[str, Any]:
    """Pure deterministic classifier for exit IP quality & stability."""
    unique_ips = list(dict.fromkeys(ips))
    stable = len(unique_ips) == 1
    reasons: List[str] = []

    if not unique_ips:
        return {
            "verdict": "PROBE_FAILED",
            "suitable_for_registration": False,
            "stable": False,
            "reasons": ["No successful exit IP probe responses."],
        }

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

    if not stable:
        reasons.append(f"Exit IP rotated across probes ({len(unique_ips)} distinct IPs: {', '.join(unique_ips)}).")
    if is_public_relay:
        reasons.append(f"Reverse DNS `{ptr}` matches known public relay range (high shared-IP risk).")
    if hosting is True:
        reasons.append("ip-api reports `hosting=true` (datacenter/cloud ASN).")
    elif is_dc_ptr or is_dc_text:
        reasons.append("ISP/Org/PTR matches a known cloud or datacenter provider.")
    if proxy_flag is True:
        reasons.append("ip-api reports `proxy=true` (known VPN/proxy database hit; demote or verify fraud score).")
    if is_res_ptr:
        reasons.append(f"Reverse DNS `{ptr}` matches a consumer broadband naming pattern.")
    if mobile is True:
        reasons.append("ip-api reports `mobile=true` (cellular carrier exit).")

    if is_public_relay:
        verdict = "PUBLIC_RELAY_REJECT"
        suitable = False
    elif hosting is True or is_dc_ptr or is_dc_text:
        verdict = "DATACENTER_REJECT"
        suitable = False
    elif not stable:
        verdict = "UNSTABLE_ROTATING"
        suitable = False
    elif meta.get("lookup_error") and not ptr:
        verdict = "UNKNOWN_NEEDS_MANUAL_CHECK"
        suitable = False
    elif proxy_flag is True:
        verdict = "RESIDENTIAL_PROXY_FLAGGED"
        suitable = False  # Needs manual Scamalytics check before strict registration
    else:
        verdict = "CLEAN_RESIDENTIAL"
        suitable = True

    if not reasons:
        reasons.append("Stable single exit IP with non-hosting ISP metadata.")

    return {
        "verdict": verdict,
        "suitable_for_registration": suitable,
        "stable": stable,
        "ptr_residential_signal": is_res_ptr,
        "reasons": reasons,
    }


def append_ledger(ledger_path: Path, entry: Dict[str, Any]) -> None:
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    with ledger_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")


def cmd_check_ip(args: argparse.Namespace) -> int:
    probes: List[Dict[str, Any]] = []
    observed_ips: List[str] = []

    if args.ip:
        try:
            ipaddress.ip_address(args.ip.strip())
        except ValueError:
            return fail(f"Invalid IP address: {args.ip}", as_json=args.json)
        observed_ips = [args.ip.strip()]
        probes = [{"attempt": 1, "ip": args.ip.strip(), "latency_ms": 0, "error": None}]
    else:
        repeat = max(1, int(args.repeat))
        for i in range(repeat):
            ip_val, latency_ms, err = probe_exit_ip_once(
                proxy=args.proxy,
                proxy_user=args.proxy_user,
                timeout=args.timeout,
                endpoint=args.probe_url,
            )
            probes.append({"attempt": i + 1, "ip": ip_val, "latency_ms": latency_ms, "error": err})
            if ip_val:
                observed_ips.append(ip_val)
            if i < repeat - 1 and args.interval > 0:
                time.sleep(args.interval)

    primary_ip = observed_ips[0] if observed_ips else None
    meta = lookup_ip_metadata(primary_ip, timeout=args.timeout) if primary_ip else {}
    assessment = classify_exit_ip(observed_ips, meta)

    scamalytics_url = f"https://scamalytics.com/ip/{primary_ip}" if primary_ip else None
    result = {
        "ok": assessment["verdict"] != "PROBE_FAILED",
        "timestamp_utc": utc_now_iso(),
        "label": args.label,
        "proxy_masked": mask_proxy_url(args.proxy) if args.proxy else "direct",
        "exit_ip": primary_ip,
        "unique_ips": list(dict.fromkeys(observed_ips)),
        "probes": probes,
        "metadata": {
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
            "recommended_fraud_score_max": 10,
        },
    }

    if args.ledger:
        ledger_entry = {
            "timestamp_utc": result["timestamp_utc"],
            "label": args.label,
            "exit_ip": primary_ip,
            "stable": assessment["stable"],
            "country_code": meta.get("countryCode"),
            "isp": meta.get("isp"),
            "as": meta.get("as"),
            "reverse_dns": meta.get("reverse"),
            "hosting": meta.get("hosting"),
            "proxy": meta.get("proxy"),
            "verdict": assessment["verdict"],
            "suitable_for_registration": assessment["suitable_for_registration"],
        }
        append_ledger(Path(args.ledger), ledger_entry)
        result["ledger_recorded"] = str(args.ledger)

    lines = [
        f"Exit IP Audit — Verdict: {assessment['verdict']}",
        f"  Exit IP    : {primary_ip or 'NONE'} (stable={assessment['stable']}, probes={len(observed_ips)}/{len(probes)})",
        f"  Location   : {meta.get('city') or '?'}, {meta.get('regionName') or '?'}, {meta.get('countryCode') or '?'}",
        f"  ISP / Org  : {meta.get('isp') or '?'} / {meta.get('org') or '?'}",
        f"  ASN        : {meta.get('as') or '?'}",
        f"  Reverse DNS: {meta.get('reverse') or '(none)'}",
        f"  Flags      : hosting={meta.get('hosting')}, proxy={meta.get('proxy')}, mobile={meta.get('mobile')}",
        f"  Reg-Ready  : {'YES (verify fraud score <= 10)' if assessment['suitable_for_registration'] else 'NO'}",
        f"  Fraud Check: {scamalytics_url or 'N/A'}",
        "  Reasons    :",
    ]
    lines.extend(f"    - {r}" for r in assessment["reasons"])
    if args.ledger:
        lines.append(f"  Ledger     : appended to {args.ledger}")

    print_output(result, args.json, lines)
    return 0 if result["ok"] else 1


# ---------------------------------------------------------------------------
# 3. OpenVPN Security Auditor & Sanitizer (`ovpn-audit`)
# ---------------------------------------------------------------------------

def audit_ovpn_text(text: str) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    sanitized_lines: List[str] = []
    in_inline_block = False
    inline_end_tag: Optional[str] = None

    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()

        # Preserve inline certificate/key blocks (<ca>...</ca>, <cert>...</cert>, etc.) untouched
        if in_inline_block:
            sanitized_lines.append(raw_line)
            if inline_end_tag and stripped.lower() == inline_end_tag:
                in_inline_block = False
                inline_end_tag = None
            continue

        m_tag = re.match(r"^<([a-zA-Z0-9_-]+)>$", stripped)
        if m_tag:
            in_inline_block = True
            inline_end_tag = f"</{m_tag.group(1).lower()}>"
            sanitized_lines.append(raw_line)
            continue

        if not stripped or stripped.startswith("#") or stripped.startswith(";"):
            sanitized_lines.append(raw_line)
            continue

        directive = stripped.split()[0].lower().lstrip("-")
        if directive in OVPN_CRITICAL_DIRECTIVES:
            findings.append(
                {
                    "line": line_no,
                    "severity": "critical",
                    "directive": directive,
                    "raw": stripped,
                    "reason": OVPN_CRITICAL_DIRECTIVES[directive],
                }
            )
            sanitized_lines.append(f"# [STRIPPED BY residential-egress ovpn-audit] {raw_line}")
        elif directive in OVPN_WARNING_DIRECTIVES:
            findings.append(
                {
                    "line": line_no,
                    "severity": "warning",
                    "directive": directive,
                    "raw": stripped,
                    "reason": OVPN_WARNING_DIRECTIVES[directive],
                }
            )
            sanitized_lines.append(raw_line)
        else:
            sanitized_lines.append(raw_line)

    critical_count = sum(1 for f in findings if f["severity"] == "critical")
    warning_count = sum(1 for f in findings if f["severity"] == "warning")
    return {
        "safe": critical_count == 0,
        "critical_count": critical_count,
        "warning_count": warning_count,
        "findings": findings,
        "sanitized_text": "\n".join(sanitized_lines) + ("\n" if text.endswith("\n") else ""),
    }


def cmd_ovpn_audit(args: argparse.Namespace) -> int:
    try:
        if args.input == "-":
            raw = sys.stdin.read()
        else:
            raw = Path(args.input).read_text(encoding="utf-8", errors="replace")
    except Exception as exc:
        return fail(f"Failed to read input: {exc}", as_json=args.json)

    if args.base64:
        try:
            raw = base64.b64decode(raw.strip()).decode("utf-8", errors="replace")
        except Exception as exc:
            return fail(f"Failed to base64-decode input: {exc}", as_json=args.json)

    audit = audit_ovpn_text(raw)
    sanitized_written = None
    if args.sanitize_out:
        out_path = Path(args.sanitize_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(audit["sanitized_text"], encoding="utf-8")
        os.chmod(out_path, 0o600)
        sanitized_written = str(out_path)

    result = {
        "ok": audit["safe"] or bool(sanitized_written),
        "safe_as_is": audit["safe"],
        "critical_count": audit["critical_count"],
        "warning_count": audit["warning_count"],
        "findings": audit["findings"],
        "sanitized_out": sanitized_written,
    }

    lines = [
        f"OpenVPN Config Audit — {'SAFE' if audit['safe'] else 'UNSAFE DIRECTIVES DETECTED'}",
        f"  Critical : {audit['critical_count']}",
        f"  Warnings : {audit['warning_count']}",
    ]
    for f in audit["findings"]:
        lines.append(f"  [{f['severity'].upper()}] L{f['line']} `{f['directive']}` — {f['reason']}")
    if sanitized_written:
        lines.append(f"  Sanitized: wrote safe copy (chmod 600) to {sanitized_written}")

    print_output(result, args.json, lines)
    if not audit["safe"] and not sanitized_written:
        return 2
    return 0


# ---------------------------------------------------------------------------
# 4. URnetwork Operator API Client (`urnetwork ...`)
# ---------------------------------------------------------------------------

def load_urnetwork_token(explicit_env: Optional[str] = None) -> Tuple[Optional[str], Optional[str]]:
    """Return (token, source_description)."""
    if explicit_env:
        val = os.environ.get(explicit_env)
        if val:
            return val.strip(), f"env:{explicit_env}"
        return None, None
    for env_name in ("URNETWORK_API_KEY", "URNETWORK_JWT"):
        val = os.environ.get(env_name)
        if val:
            return val.strip(), f"env:{env_name}"
    if DEFAULT_URNETWORK_CREDS.exists():
        try:
            data = json.loads(DEFAULT_URNETWORK_CREDS.read_text(encoding="utf-8"))
            token = data.get("api_key") or data.get("by_jwt")
            if token:
                return str(token).strip(), f"file:{DEFAULT_URNETWORK_CREDS}"
        except Exception:
            pass
    return None, None


def save_urnetwork_creds(payload: Dict[str, Any]) -> Path:
    DEFAULT_CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(DEFAULT_CONFIG_DIR, 0o700)
    existing: Dict[str, Any] = {}
    if DEFAULT_URNETWORK_CREDS.exists():
        try:
            existing = json.loads(DEFAULT_URNETWORK_CREDS.read_text(encoding="utf-8"))
        except Exception:
            existing = {}
    existing.update(payload)
    existing["updated_at_utc"] = utc_now_iso()
    DEFAULT_URNETWORK_CREDS.write_text(json.dumps(existing, indent=2) + "\n", encoding="utf-8")
    os.chmod(DEFAULT_URNETWORK_CREDS, 0o600)
    return DEFAULT_URNETWORK_CREDS


def urnetwork_request(
    method: str,
    path: str,
    token: Optional[str] = None,
    body: Optional[Dict[str, Any]] = None,
    timeout: int = 20,
    extra_headers: Optional[Dict[str, str]] = None,
) -> Tuple[int, Dict[str, Any]]:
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
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = resp.getcode()
            raw = resp.read().decode("utf-8", errors="replace")
            return status, json.loads(raw) if raw.strip() else {}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw) if raw.strip() else {"error": {"message": str(exc)}}
        except json.JSONDecodeError:
            parsed = {"error": {"message": raw or str(exc)}}
        return exc.code, parsed


def diagnose_urnetwork_error(status: int, resp: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """URnetwork reports plan limits as HTTP 200 with an `error` object — check both."""
    err = resp.get("error")
    if status >= 400 and not err:
        err = {"message": f"HTTP {status}"}
    if not err:
        return None
    if not isinstance(err, dict):
        err = {"message": str(err)}

    hint = "Inspect the API error message and verify credentials/parameters."
    if err.get("upgrade_required"):
        hint = (
            "Plan limit reached (Free tier allows 1 active hosted proxy, ~5 creates/min, "
            "HTTPS proxy only). Remove unused proxies via `urnetwork list` + `urnetwork remove`, "
            "or upgrade to UR Pro (ur.io or x402 `pro_1month`). Do not retry in a tight loop."
        )
    elif err.get("client_limit_exceeded"):
        hint = (
            "Hard cap on provisioned clients reached. Release unused clients with "
            "`urnetwork list` + `urnetwork remove` before retrying."
        )
    elif err.get("no_unique_supply"):
        hint = "No unused unique exit available in that location; try a broader country/region or best-available."
    elif err.get("rate_limited"):
        hint = "Rate limited (proxy rotate allows 1/min, 60/day; create allows ~5/min on free). Wait before retrying."
    elif status == 403:
        hint = "Forbidden — ensure you are using an account JWT or API key (not a client JWT)."

    return {"http_status": status, "api_error": err, "hint": hint}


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
    out = dict(pc)
    if reveal:
        return out
    token = pc.get("auth_token")
    if token:
        out["auth_token"] = mask_secret(token)
    for k in ("https_proxy_url", "http_proxy_url", "socks_proxy_url"):
        if out.get(k):
            out[k] = mask_proxy_url(out[k], auth_token=token)
    if isinstance(out.get("wg_config"), dict):
        wg = dict(out["wg_config"])
        for secret_k in ("client_private_key", "preshared_key", "config"):
            if wg.get(secret_k):
                wg[secret_k] = "<REDACTED — pass --reveal to print>"
        out["wg_config"] = wg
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
    https_port = pc.get("https_proxy_port")
    http_port = pc.get("http_proxy_port")
    socks_port = pc.get("socks_proxy_port")
    https_url = pc.get("https_proxy_url") or ""
    http_url = pc.get("http_proxy_url") or ""
    socks_url = pc.get("socks_proxy_url") or ""

    if protocol == "socks5" and not socks_url:
        raise ValueError("SOCKS5 proxy URL is empty (SOCKS5 requires UR Pro).")
    if protocol == "https" and not https_url:
        raise ValueError("HTTPS proxy URL is missing on this proxy.")
    if protocol == "http" and not http_url:
        raise ValueError("HTTP proxy URL is missing on this proxy.")

    if fmt == "curl":
        if protocol == "https":
            url = https_url if reveal else mask_proxy_url(https_url, token)
            snippet = f'curl -s --proxy "{url}" https://api.ipify.org'
        elif protocol == "http":
            snippet = (
                f'curl -s --proxy "http://{host}:{http_port}" '
                f'--proxy-user "{shown_token}:" https://api.ipify.org'
            )
        else:
            snippet = (
                f'curl -s --proxy "socks5h://{host}:{socks_port}" '
                f'--proxy-user "{shown_token}:" https://api.ipify.org'
            )
    elif fmt == "clash":
        if protocol == "https":
            # Critical: TLS=true ONLY on https_proxy_port; username=auth_token, empty password
            snippet = "\n".join(
                [
                    f'- name: "{name}"',
                    "  type: http",
                    f"  server: {host}",
                    f"  port: {https_port}",
                    f'  username: "{shown_token}"',
                    '  password: ""',
                    "  tls: true",
                    f"  sni: {host}",
                    "  skip-cert-verify: false",
                ]
            )
        elif protocol == "http":
            # Critical: TLS=false on plain http_proxy_port (prevents TLS handshake failures!)
            snippet = "\n".join(
                [
                    f'- name: "{name}"',
                    "  type: http",
                    f"  server: {host}",
                    f"  port: {http_port}",
                    f'  username: "{shown_token}"',
                    '  password: ""',
                    "  tls: false",
                ]
            )
        else:
            snippet = "\n".join(
                [
                    f'- name: "{name}"',
                    "  type: socks5",
                    f"  server: {host}",
                    f"  port: {socks_port}",
                    f'  username: "{shown_token}"',
                    '  password: ""',
                    "  udp: true",
                ]
            )
    elif fmt == "shadowrocket":
        if protocol == "https":
            snippet = f"{name} = https, {host}, {https_port}, username={shown_token}, password="
        elif protocol == "http":
            snippet = f"{name} = http, {host}, {http_port}, username={shown_token}, password="
        else:
            snippet = f"{name} = socks5, {host}, {socks_port}, username={shown_token}, password="
    else:
        raise ValueError(f"Unsupported format: {fmt}")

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
    if not auth_code:
        return fail("Provide --code <AUTH_CODE> or --code-stdin (generate at https://ur.io/app/account/settings).", as_json=args.json)

    req_id = str(uuid.uuid4())
    status, resp = urnetwork_request("POST", "/auth/code-login", body={"auth_code": auth_code, "request_id": req_id})
    diag = diagnose_urnetwork_error(status, resp)
    if diag:
        return fail("URnetwork code-login failed.", as_json=args.json, details=diag)

    by_jwt = resp.get("by_jwt")
    if not by_jwt:
        return fail("Response did not include by_jwt.", as_json=args.json, details={"response": resp})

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


def cmd_urnetwork_locations(args: argparse.Namespace) -> int:
    token, _ = load_urnetwork_token(args.token_env)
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

    locs = resp.get("locations") or []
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
        return fail("URnetwork token required (set URNETWORK_API_KEY / URNETWORK_JWT or run `urnetwork login --save`).", as_json=args.json)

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

    providers = resp.get("providers") or []
    providers.sort(key=lambda p: (int(p.get("tier", 999)), -int(p.get("estimated_bytes_per_second") or 0)))

    rows = [
        {
            "client_id": p.get("client_id"),
            "tier": p.get("tier"),
            "estimated_mbps": round((int(p.get("estimated_bytes_per_second") or 0) * 8) / 1_000_000, 2)
            if p.get("has_estimated_bytes_per_second")
            else None,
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
    token, _ = load_urnetwork_token(args.token_env)
    if not token:
        return fail("URnetwork token required (set URNETWORK_API_KEY / URNETWORK_JWT or run `urnetwork login --save`).", as_json=args.json)

    try:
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
    except ValueError as exc:
        return fail(str(exc), as_json=args.json)

    status, resp = urnetwork_request("POST", "/network/auth-client", token=token, body=payload)
    diag = diagnose_urnetwork_error(status, resp)
    if diag:
        return fail("URnetwork proxy creation failed.", as_json=args.json, details=diag)

    pcr = resp.get("proxy_config_result") or {}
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
        lines.append("  (Credentials masked. Re-run with --reveal or use `urnetwork export --reveal` when importing.)")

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

    clients = resp.get("clients") or []
    items = []
    for c in clients:
        pc = c.get("proxy_client") or {}
        items.append(
            {
                "client_id": c.get("client_id"),
                "description": c.get("description"),
                "create_time": c.get("create_time"),
                "pro_features": c.get("pro_features") or [],
                "exit": c.get("exit"),
                "proxy_client": sanitize_proxy_client(pc, reveal=args.reveal) if pc else None,
            }
        )

    result = {"ok": True, "count": len(items), "plan": resp.get("plan"), "proxies": items}
    lines = [f"URnetwork Active Hosted Proxies ({len(items)}):"]
    if resp.get("plan"):
        lines.append(f"  Plan: {json.dumps(resp['plan'], ensure_ascii=False)}")
    for item in items:
        pc = item["proxy_client"] or {}
        exit_info = item.get("exit") or {}
        exit_str = f" exit={exit_info.get('country_code','?')}/{exit_info.get('state','?')}" if exit_info else ""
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

    status, resp = urnetwork_request("POST", "/network/remove-client", token=token, body={"client_id": args.client_id})
    diag = diagnose_urnetwork_error(status, resp)
    if diag:
        return fail("Failed to remove URnetwork client.", as_json=args.json, details=diag)

    result = {"ok": True, "removed_client_id": args.client_id, "response": resp}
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

    result = {"ok": True, "client_id": args.client_id, "response": resp}
    print_output(result, args.json, [f"Rotated unique-exit proxy {args.client_id} (allow ~20s to settle)."])
    return 0


def cmd_urnetwork_export(args: argparse.Namespace) -> int:
    token, _ = load_urnetwork_token(args.token_env)
    if not token:
        return fail("URnetwork token required.", as_json=args.json)

    status, resp = urnetwork_request("GET", "/network/proxies", token=token)
    diag = diagnose_urnetwork_error(status, resp)
    if diag:
        return fail("Failed to fetch URnetwork proxies.", as_json=args.json, details=diag)

    match = None
    for c in resp.get("clients") or []:
        if c.get("client_id") == args.client_id:
            match = c
            break
    if not match or not match.get("proxy_client"):
        return fail(f"Proxy client_id not found: {args.client_id}", as_json=args.json)

    try:
        exported = format_proxy_export(
            match["proxy_client"],
            fmt=args.format,
            protocol=args.protocol,
            name=args.name or match.get("description") or "URnetwork-Residential",
            reveal=args.reveal,
        )
    except ValueError as exc:
        return fail(str(exc), as_json=args.json)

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
    if overseas:
        return {
            "mode": 3,
            "name": "Direct Subscription (海外直连)",
            "summary": "No OpenVPN interference overseas; generate Mihomo YAML directly and refresh on schedule.",
            "upstream_repo": "https://github.com/erick-hj010/vpngate-auto-sub",
            "install_skill": "npx skills add erick-hj010/vpngate-auto-sub",
            "primary_script": "scripts/build_clash.py --country JP --out vpngate-jp.yaml",
            "requirements": ["Mihomo / FlClash core >= 1.19.34"],
            "pinning_note": "Manually select one node in the residential group before registration/login.",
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
            "pinning_note": "Supports dedicated fail-closed pinned entry for login/registration sessions.",
        }
    if has_airport:
        return {
            "mode": 1,
            "name": "Airport Merge (机场合并 · dialer-proxy)",
            "summary": "Existing airport proxy carries traffic out of restricted networks; VPN Gate home IP acts as final exit via dialer-proxy.",
            "upstream_repo": "https://github.com/erick-hj010/vpngate-auto-sub",
            "install_skill": "npx skills add erick-hj010/vpngate-auto-sub",
            "primary_script": "scripts/build_clash.py --country JP --out vpngate-jp.yaml + templates/airport-merge.yaml",
            "requirements": ["Working Mihomo/Clash airport subscription", "Local client Mihomo core >= 1.19.34 (e.g. FlClash)"],
            "pinning_note": "No dedicated fail-closed port; manually pin a single residential node before sensitive sessions.",
        }
    return {
        "mode": 4,
        "name": "Cloudflare Worker Front (Worker 前置 · Zero Server)",
        "summary": "Uses a free Cloudflare Worker as the front hop with zero VPS and zero airport subscription.",
        "upstream_repo": "https://github.com/erick-hj010/vpngate-auto-sub",
        "install_skill": "npx skills add erick-hj010/vpngate-auto-sub",
        "primary_script": "scripts/deploy_worker.py + scripts/build_clash.py",
        "requirements": [
            "Free Cloudflare account" + (" (ready)" if has_cloudflare else " (sign up free at dash.cloudflare.com)"),
            "Local client Mihomo core >= 1.19.34",
        ],
        "pinning_note": "Manually pin one node during login/registration; upgrade to Mode 2 if you want unattended 24/7 harvesting.",
    }


def cmd_vpngate_decide(args: argparse.Namespace) -> int:
    rec = recommend_vpngate_mode(
        overseas=args.overseas,
        has_vps=args.has_vps,
        has_airport=args.has_airport,
        has_cloudflare=args.has_cloudflare,
    )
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


# ---------------------------------------------------------------------------
# Argument Parser
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="egress.py",
        description="Residential Egress CLI — deterministic helper for URnetwork, VPN Gate, and exit IP verification.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    # doctor
    p_doc = sub.add_parser("doctor", help="Check local tools, Mihomo >= 1.19.34, auth state, and installed skills.")
    p_doc.add_argument("--json", action="store_true", help="Output structured JSON.")
    p_doc.set_defaults(func=cmd_doctor)

    # check-ip
    p_ip = sub.add_parser("check-ip", help="Verify exit IP stability, ISP/hosting/proxy flags, PTR, and record ledger.")
    p_ip.add_argument("--proxy", help="Proxy URL (https://..., http://host:port, socks5h://host:port).")
    p_ip.add_argument("--proxy-user", help='Proxy auth "TOKEN:" (passed via curl stdin config, hidden from ps).')
    p_ip.add_argument("--ip", help="Inspect a known IP directly without probing through a proxy.")
    p_ip.add_argument("--repeat", type=int, default=3, help="Number of exit probes to detect rotation (default: 3).")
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
    p_ovpn = sub.add_parser("ovpn-audit", help="Audit (and optionally sanitize) an .ovpn config for unsafe directives.")
    p_ovpn.add_argument("input", help="Path to .ovpn file or '-' for stdin.")
    p_ovpn.add_argument("--base64", action="store_true", help="Base64-decode input first (e.g. VPN Gate CSV column).")
    p_ovpn.add_argument("--sanitize-out", help="Write a stripped safe copy (chmod 600) to this path.")
    p_ovpn.add_argument("--json", action="store_true", help="Output structured JSON.")
    p_ovpn.set_defaults(func=cmd_ovpn_audit)

    # urnetwork
    p_ur = sub.add_parser("urnetwork", help="Manage URnetwork residential proxies via api.bringyour.com.")
    ur_sub = p_ur.add_subparsers(dest="ur_cmd", required=True)

    p_ur_login = ur_sub.add_parser("login", help="Exchange 5-minute auth code for JWT and optional API key.")
    p_ur_login.add_argument("--code", help="Short-lived auth code from https://ur.io/app/account/settings.")
    p_ur_login.add_argument("--code-stdin", action="store_true", help="Read auth code from stdin (safer than argv).")
    p_ur_login.add_argument("--mint-api-key", action="store_true", help="Also create a long-lived urn_... API key.")
    p_ur_login.add_argument("--key-name", default="residential-egress-agent", help="Label for minted API key.")
    p_ur_login.add_argument("--save", action="store_true", help=f"Save credentials (chmod 600) to {DEFAULT_URNETWORK_CREDS}.")
    p_ur_login.add_argument("--reveal", action="store_true", help="Print unmasked JWT/API key.")
    p_ur_login.add_argument("--json", action="store_true", help="Output structured JSON.")
    p_ur_login.set_defaults(func=cmd_urnetwork_login)

    p_ur_locs = ur_sub.add_parser("locations", help="Search or list active URnetwork provider locations.")
    p_ur_locs.add_argument("--query", help="Search query (e.g. 'United States', 'Japan', 'Tokyo').")
    p_ur_locs.add_argument("--type", choices=["country", "region", "city"], help="Filter by exact location_type.")
    p_ur_locs.add_argument("--rank", choices=["quality", "speed"], default="quality", help="Ranking bucket.")
    p_ur_locs.add_argument("--limit", type=int, default=20, help="Maximum locations to display.")
    p_ur_locs.add_argument("--token-env", help="Optional custom env var name holding URnetwork token.")
    p_ur_locs.add_argument("--json", action="store_true", help="Output structured JSON.")
    p_ur_locs.set_defaults(func=cmd_urnetwork_locations)

    p_ur_prov = ur_sub.add_parser("providers", help="Enumerate individual providers in a location for pinning.")
    p_ur_prov.add_argument("--location-id", required=True, help="Target location_id from `urnetwork locations`.")
    p_ur_prov.add_argument("--count", type=int, default=10, help="Number of providers to sample (default: 10).")
    p_ur_prov.add_argument("--rank", choices=["quality", "speed"], default="quality", help="Ranking mode.")
    p_ur_prov.add_argument("--exclude", nargs="*", help="Provider client_ids to exclude.")
    p_ur_prov.add_argument("--token-env", help="Optional custom env var name holding URnetwork token.")
    p_ur_prov.add_argument("--json", action="store_true", help="Output structured JSON.")
    p_ur_prov.set_defaults(func=cmd_urnetwork_providers)

    p_ur_create = ur_sub.add_parser("create", help="Provision a hosted URnetwork residential proxy.")
    loc_group = p_ur_create.add_mutually_exclusive_group(required=True)
    loc_group.add_argument("--location-id", help="Country/region/city location_id.")
    loc_group.add_argument("--client-id", help="Pin to a specific provider client_id (from `urnetwork providers`).")
    loc_group.add_argument("--country", help="Two-letter ISO country code (e.g. US, JP, GB).")
    loc_group.add_argument("--best-available", action="store_true", help="Let URnetwork pick best available location.")
    p_ur_create.add_argument("--description", default="residential-egress", help="Device label.")
    p_ur_create.add_argument("--lock-caller-ip", action="store_true", help="Restrict proxy access to caller's IP subnet.")
    p_ur_create.add_argument("--unique-exit", action="store_true", help="UR Pro: dedicate one unique exit IP.")
    p_ur_create.add_argument("--replace-mode", choices=["auto", "manual", "strict"], help="UR Pro: unique_exit_replace mode.")
    p_ur_create.add_argument("--exit-class", choices=["residential"], help="UR Pro: require residential exit class.")
    p_ur_create.add_argument("--enable-wg", action="store_true", help="UR Pro: also generate WireGuard config.")
    p_ur_create.add_argument("--wg-preshared-key", action="store_true", help="UR Pro: include WireGuard preshared key.")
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

    p_ur_exp = ur_sub.add_parser("export", help="Export proxy snippet for curl, Clash/Mihomo, or Shadowrocket.")
    p_ur_exp.add_argument("--client-id", required=True, help="Proxy client ID to export.")
    p_ur_exp.add_argument("--format", choices=["curl", "clash", "shadowrocket"], required=True)
    p_ur_exp.add_argument("--protocol", choices=["https", "http", "socks5"], default="https")
    p_ur_exp.add_argument("--name", help="Display name in exported client config.")
    p_ur_exp.add_argument("--token-env", help="Optional custom env var name holding URnetwork token.")
    p_ur_exp.add_argument("--reveal", action="store_true", help="Include raw auth token in exported snippet.")
    p_ur_exp.add_argument("--json", action="store_true", help="Output structured JSON.")
    p_ur_exp.set_defaults(func=cmd_urnetwork_export)

    # vpngate
    p_vg = sub.add_parser("vpngate", help="Asset-triage helper for erick-hj010/vpngate-auto-sub (vpngate-home).")
    vg_sub = p_vg.add_subparsers(dest="vg_cmd", required=True)
    p_vg_dec = vg_sub.add_parser("decide", help="Pick the right deployment mode (1-4) from available user assets.")
    p_vg_dec.add_argument("--overseas", action="store_true", help="User is outside restricted networks (direct OpenVPN works).")
    p_vg_dec.add_argument("--has-vps", action="store_true", help="User has a foreign Linux VPS (512MB+, open outbound ports).")
    p_vg_dec.add_argument("--has-airport", action="store_true", help="User has an existing working Clash/Mihomo proxy subscription.")
    p_vg_dec.add_argument("--has-cloudflare", action="store_true", help="User has a free Cloudflare account.")
    p_vg_dec.add_argument("--json", action="store_true", help="Output structured JSON.")
    p_vg_dec.set_defaults(func=cmd_vpngate_decide)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
