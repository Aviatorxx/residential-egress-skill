# Changelog

All notable changes to `residential-egress-skill` are documented here.

## [2.1.0] — 2026-12-12

### Added

- **Native VPN Gate residential harvesting (`vpngate harvest`)**: parses VPN Gate CSV feeds (direct HTTPS, proxied via `--proxy` / `--proxy-stdin`, or offline via `--csv-file`), filters multi-country pools (e.g. `--countries JP,KR --per-country 8`), runs `ovpn-audit` on every Base64 payload to drop RCE/warning/unknown directives, and screens out datacenter/hosting/public-relay IPs via HTTPS `api.ipquery.io` + local rDNS (including expanded Korean residential broadband PTR patterns).
- **Native Mihomo `>= 1.19.34` auto-failover subscription builder (`vpngate build-sub`)**: emits safe `type: openvpn` YAML with `Residential-Pin` (`select`), `Residential-Failover` (`fallback`), `Residential-Auto` (`url-test`), per-country groups, optional `--dialer-proxy` airport chaining, `--full-config`, `--dry-run` masked preview, and private `0600` output via `--out`.
- Offline regression tests covering CSV parsing, malicious `.ovpn` rejection, datacenter/public-relay filtering, multi-country `JP,KR` harvesting, Mihomo failover YAML generation, key masking, and loopback proxied CSV fetching.

## [2.0.0] — 2026-12-12

### Breaking changes

- A positive exit result is now `RESIDENTIAL_CANDIDATE`. Replace `suitable_for_registration` with `assessment.passes_checks`. Static addresses cannot establish stability. The minimum is three identical successful observations with zero failures.
- HTTPS IPQuery replaces the HTTP metadata endpoint. Use `--no-metadata` to disable IP and PTR lookups. Live probes require curl.
- Profile scans replace `safe_as_is` with `no_flagged_options`. Filtered copies remove warnings and critical directives, require a new path and refuse unsupported syntax.
- Curl exports are config files for `curl -q -K FILE`. Login replaces stale saved keys. The installer requires `--backup` to replace a conflicting target.

### Added

- Explicit IP and country comparisons, strict exit status, structured errors and evidence counts.
- Private proxy input, direct-to-file export, restricted ledgers and offline create previews.
- Anonymous supply checks by default, OpenAPI-aligned `remove-client` (`{}`) and `rotate-exit` (`{"exit": ...}`) validation, expanded consumer broadband PTR patterns (including Zen Internet, Pavlov Media, IIJ, NTT FLET'S), and explicit VPN Gate asset requirements.
- Host-network HTTPS IPQuery lookup compatibility behind system/corporate proxies without routing through the candidate `--proxy`.
- Port-free regression tests (52 total) and CI with mandatory socket integration tests.

## [1.0.0] — 2026-12-11

### Added
- **Zero-dependency Python 3.9+ CLI (`skills/residential-egress/scripts/egress.py`)**:
  - `doctor`: Checks Python, `curl`, `git`, `npx`, Mihomo ≥ 1.19.34 compatibility, OpenVPN, URnetwork auth state, and installed skills.
  - `check-ip`: Multi-probe exit IP stability check (hiding proxy credentials via `curl --config -`), direct `ip-api.com` + PTR lookup, deterministic quality verdict, Scamalytics link, and sanitized JSONL audit ledger.
  - `ovpn-audit`: Detects and optionally strips dangerous OpenVPN directives (`script-security`, `up`, `down`, `plugin`, `tls-verify`, etc.) with Base64 support for VPN Gate configs.
  - `urnetwork`: Full Operator API CLI (`login`, `locations`, `providers`, `create`, `list`, `remove`, `rotate`, `export` for `curl` / Clash-Mihomo / Shadowrocket) verified against `https://ur.io/openapi.yml`.
  - `vpngate decide`: Deterministic 4-mode asset triage for `erick-hj010/vpngate-auto-sub` (`vpngate-home`).
- **Portable Agent Skill layout (`skills/residential-egress/`)** compatible with `npx skills add` across 20+ agent harnesses, plus progressive-disclosure references (`references/urnetwork-api.md`, `references/vpngate-modes.md`, `references/ip-verification.md`).
- **Universal zero-Node fallback installer (`install.sh`)** supporting Claude Code, Codex, Hermes, Grok, Antigravity, Cursor, OpenClaw, and `~/.agents/skills`.
- **URnetwork MCPv2 config (`.mcp.json`)**, offline unit test suite (`tests/test_egress.py`), `SECURITY.md`, MIT `LICENSE`, and bilingual `README.md` / `README.zh-CN.md`.

### Fixed (from 2026-12-10 initial draft)
- Corrected URnetwork `/network/auth-client` JSON payload nesting (`proxy_config.initial_device_state.location.connect_location_id`) against live OpenAPI schema.
- Documented URnetwork's HTTP 200 `error` object contract (`upgrade_required`, `client_limit_exceeded`), `GET /network/proxies` `clients[]` response shape, HTTPS-only free tier (SOCKS5 & WireGuard are UR Pro only), and exact Clash/Mihomo `tls: true/false` mapping.

## [0.1.0] — 2026-12-10

- Initial draft skill synthesizing VPN Gate (`vpngate-auto-sub`) and URnetwork public sources, noting URnetwork's free-tier cap of 1 active hosted proxy, security filtering notes, and validation procedures.
