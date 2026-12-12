<h1 align="center"><img src="docs/assets/cover.webp" width="1180" alt="residential-egress"></h1>

<p align="center"><strong>Home broadband exits, measured with evidence before you trust them.</strong></p>

<p align="center">An agent skill and zero-dependency Python 3.9+ CLI for URnetwork and VPN Gate. It verifies exit IP stability across three full probes, inspects HTTPS IPQuery metadata and reverse DNS, audits raw OpenVPN profiles against a client whitelist, and exports private client configs without printing tokens.</p>

<p align="center">
  <strong>English</strong> · <a href="README.zh-CN.md">简体中文</a> · <a href="#quick-start">Quick start</a> · <a href="#real-exit-example">Real example</a> · <a href="#picking-a-source">Sources</a> · <a href="#what-changed-in-20">What changed in 2.0</a> · <a href="#boundaries">Boundaries</a>
</p>

## Quick start

Install into Claude Code, Codex, Hermes, Muse, Grok Bot, Cursor, Antigravity, OpenClaw, or any `SKILL.md` agent:

```bash
npx skills add Aviatorxx/residential-egress-skill
```

Check your local environment and try offline preview commands (no account or `pip install` needed; live probes require `curl`):

```bash
CLI=skills/residential-egress/scripts/egress.py
python3 "$CLI" doctor
python3 "$CLI" urnetwork create --country JP --dry-run --json
python3 "$CLI" vpngate decide --has-vps --json
```

<details>
<summary>Install or upgrade without Node.js (conflict-safe shell installer)</summary>

```bash
git clone https://github.com/Aviatorxx/residential-egress-skill.git
cd residential-egress-skill
./install.sh --target agents --dry-run --backup
./install.sh --target agents --backup
python3 "$HOME/.agents/skills/residential-egress/scripts/egress.py" --version
```

`install.sh` refuses to clobber an existing skill directory unless `--backup` is passed, prints where the previous copy was archived, and supports `--target claude,codex,hermes`, `--copy`, and `--uninstall`.

</details>

[![Observed v2.0 CLI output showing anonymous URnetwork supply, OpenVPN whitelist audit, IPQuery HTTPS datacenter rejection, and strict hosted proxy check](docs/assets/terminal-demo.webp)](docs/assets/terminal-demo.webp)

*Observed `egress.py v2.0.0` checks. Left: anonymous URnetwork country supply and `ovpn-audit` removing restricted hooks while re-checking the filtered `0600` file. Right: IPQuery HTTPS rejecting `1.1.1.1` as a datacenter alongside a strict 3/3 check against a hosted UK residential exit.*

## Real exit example

`egress.py` measures route stability, country, ASN/ISP flags, and reverse DNS locally without promising third-party IP reputation. Pairing it with an external check like IPPure or Scamalytics shows what a clean residential exit looks like in practice: `AS13037 - Zen Internet Ltd` (`zen.co.uk`, `82.68.0.0 - 82.69.255.255`), native + residential tags, 80.22% human traffic ratio, all five geolocation databases agreeing on United Kingdom, and a **1%** IPPure risk score.

<p align="center">
  <a href="docs/assets/example-ippure-uk.webp"><img src="docs/assets/example-ippure-uk.webp" width="760" alt="IPPure verification example: AS13037 Zen Internet Ltd, native residential UK IP, 1% risk score"></a>
</p>

## Asking your agent

Once installed, tell your agent what you already have and which country you want to exit from. It will check live supply, preview payloads offline, keep credentials off command arguments, and report missing evidence rather than guessing.

- *"Check live US supply on URnetwork, preview a pinned create payload offline, then check the hosted proxy in memory with `--expect-country US --strict` and write the Clash config to `~/us-egress.yaml`."*
- *"Harvest top 8 Japan + 8 Korea non-datacenter VPN Gate candidates (audit every `.ovpn` first), build a Mihomo auto-failover subscription chained via my `Airport` group to `~/jp-kr-home.yaml`, then verify my active exit on `http://127.0.0.1:7890`."*
- *"I have a Hong Kong Linux VPS (1 vCPU, 1 GB RAM). Pick the right `vpngate-auto-sub` deployment mode and verify my local listener on `http://127.0.0.1:7890` against Japan."*
- *"Audit `candidate.ovpn`, write a filtered `0600` copy for review, and check whether my proxy keeps the same IP across two sessions."*

## Picking a source

| Source | Good for | Real constraints |
| --- | --- | --- |
| **URnetwork Operator API** (`api.bringyour.com`) | Pinning a single US or European residential HTTPS exit, checking it in memory by `--urnetwork-client-id`, and exporting private `0600` client configs. Live supply has ~20,300 US providers. | Always check `urnetwork list` for current account plan and active slots before creating. Free plans are typically limited to 1 active HTTPS proxy (SOCKS5, WireGuard, and `unique_exit` require Pro). Japan currently has only ~2 to 3 providers. |
| **URnetwork MCPv2** (`mcp.bringyour.com`) | Quick geo-aware web fetches inside MCP-capable harnesses via browser OAuth (`providerLocations` and `fetch`). | `fetch` executes on URnetwork's server, which sees the URL, page body, and cookies. Enable separately via [`.mcp.json`](.mcp.json). |
| **VPN Gate (built-in `vpngate harvest` / `build-sub` + [`vpngate-auto-sub`](https://github.com/erick-hj010/vpngate-auto-sub))** | Harvesting multi-country (e.g. JP/KR) non-datacenter pools with `ovpn-audit` + HTTPS IPQuery/rDNS filtering, building Mihomo `url-test` / `fallback` / `select` subscriptions with optional `--dialer-proxy` airport chaining, or triaging VPS/Worker automation. | Volunteer nodes drop often. Direct OpenVPN handshakes or `vpngate.net` feeds can be blocked from restricted networks (pass `--proxy` / `--proxy-stdin`), the actual Mihomo core must be **>= 1.19.34**, and a remote VPS does not imply local direct connectivity (`--has-vps`, not `--overseas`). |

Check live country supply anonymously before creating an account:

```bash
python3 skills/residential-egress/scripts/egress.py urnetwork locations --query "Japan" --type country --json
```

## What changed in 2.0

1. **All three probes must succeed.** Three requested probes with one success now report `1/3` (`INSUFFICIENT_PROBES`), never stable. Static `--ip` lookups return `LOOKUP_ONLY` with zero probes.
2. **Evidence-based verdicts and `--strict`.** The highest verdict is `RESIDENTIAL_CANDIDATE` (`assessment.passes_checks: true`), requiring 3/3 identical probes, public IP, country, ISP, negative hosting/proxy/mobile flags, and consumer broadband PTR evidence. With `--strict`, unmet checks return exit code `3`. Add `--expect-country CC` and `--expect-ip ADDR` to catch wrong regions or cross-session drift.
3. **HTTPS metadata and zero-leak credential handling.** IP metadata queries `api.ipquery.io` over HTTPS (never falling back to plain HTTP; pass `--no-metadata` to skip lookups). Check hosted URnetwork proxies in memory with `--urnetwork-client-id ID`, pass private proxy URLs or credentials via `--proxy-stdin` / `--proxy-user-stdin`, preview creations with `--dry-run`, and export directly to a new `0600` file via `urnetwork export --out PATH`.
4. **Whitelist OpenVPN auditing.** `ovpn-audit` enforces a client directive whitelist, validates `<connection>` and inline certificate blocks, rejects unsupported syntax rather than writing a misleading file, re-scans filtered output before publishing, and keeps `review_required: true`.
5. **OpenAPI-aligned mutations and backup-safe installs.** `urnetwork remove` and `rotate` match live `ur.io/openapi.yml` response schemas (`{}` and `{"exit": ...}`), `login --save` replaces stale keys cleanly, and `install.sh` protects existing folders unless `--backup` is given.

<details>
<summary>Common CLI commands (v2.0)</summary>

```bash
CLI="python3 skills/residential-egress/scripts/egress.py"

# Check an existing local Clash/FlClash listener against Japan in strict mode
$CLI check-ip --proxy http://127.0.0.1:7890 --expect-country JP --strict --json

# Check an existing URnetwork hosted proxy in memory (no credential printing)
$CLI check-ip --urnetwork-client-id "$PROXY_ID" --expect-country GB --strict --json

# Re-check later for cross-session IP drift and record to a private 0600 JSONL ledger
$CLI check-ip --proxy http://127.0.0.1:7890 --expect-ip "$PREV_IP" --ledger "$HOME/egress-audit.jsonl" --strict --json

# Authenticate privately, inspect active slots, preview create offline, and export to a new 0600 file
printf '%s' "<AUTH_CODE>" | $CLI urnetwork login --code-stdin --save --json
$CLI urnetwork list --json
$CLI urnetwork create --country US --dry-run --json
$CLI urnetwork export --client-id "$PROXY_ID" --format clash --protocol https --out "$HOME/egress-private.yaml"

# curl format writes a config file loaded via `curl -q -K FILE`
$CLI urnetwork export --client-id "$PROXY_ID" --format curl --protocol https --out "$HOME/egress.curlrc"
curl -q -K "$HOME/egress.curlrc"

# Audit a downloaded .ovpn file (or Base64 VPN Gate string via `- --base64`)
$CLI ovpn-audit candidate.ovpn --sanitize-out "$HOME/filtered.ovpn" --json

# Harvest clean JP + KR VPN Gate candidates (audited .ovpn + HTTPS IPQuery/rDNS) and build a Mihomo 0600 subscription
$CLI vpngate harvest --countries JP,KR --per-country 8 --proxy http://127.0.0.1:7890 --out-json "$HOME/vpngate-pool.json" --json
$CLI vpngate build-sub --from-json "$HOME/vpngate-pool.json" --dialer-proxy "Airport" --out "$HOME/vpngate-jp-kr.yaml" --json
```

</details>

<details>
<summary>Migrating from v1.0 & running the 52 offline + loopback tests</summary>

- Read `assessment.passes_checks` instead of `suitable_for_registration`; top verdict is now `RESIDENTIAL_CANDIDATE` (exit `3` on `--strict` failure).
- In `ovpn-audit`, read `no_flagged_options`, `unsupported_count`, and `review_required` instead of `safe_as_is`.
- `urnetwork export --format curl` outputs a `curl -q -K FILE` config fragment instead of a shell command.
- Existing credentials and ledgers must be private (`0600`) single-link files owned by the current user.

```bash
REQUIRE_LOOPBACK_TESTS=1 python3 -m unittest discover -s tests -v
```

The test suite runs 52 tests using Python's standard `unittest`, synthetic fixtures, isolated temp homes, and two local loopback HTTP/proxy servers (also run automatically in GitHub Actions across Python 3.9, 3.12, and 3.14).

</details>

## Boundaries

Volunteer home connections run around 1 to 5 Mbps and can drop anytime. `egress.py` cannot certify household ownership, third-party fraud scores, or future availability; re-test pinned exits across time with `--expect-ip` and check reputation externally (IPPure / Scamalytics) before strict signups.

URnetwork hosted proxies and MCP `fetch` terminate on URnetwork's servers, and volunteer relays are run by strangers. Keep target URLs on `https://`, keep banking, payments, and primary passwords off public residential relays, and respect each provider's terms and quotas. See [SECURITY.md](SECURITY.md) and [references/ip-verification.md](skills/residential-egress/references/ip-verification.md).

[MIT License](LICENSE) · [Changelog](CHANGELOG.md) · [Security](SECURITY.md) · [Agent instructions](skills/residential-egress/SKILL.md) · Upstream: [URnetwork](https://ur.io) · [vpngate-auto-sub](https://github.com/erick-hj010/vpngate-auto-sub) · [VPN Gate](https://www.vpngate.net/)
