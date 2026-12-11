<h1 align="center"><img src="docs/assets/cover.webp" width="1180" alt="residential-egress"></h1>

<p align="center"><strong>Clean home broadband exits, checked before you trust them.</strong></p>

<p align="center">An agent skill and zero-dependency Python CLI for URnetwork and VPN Gate. It provisions or triages residential exits, audits raw OpenVPN configs for command hooks, and verifies the exit IP three times before handing anything back.</p>

<p align="center">
  <strong>English</strong> · <a href="README.zh-CN.md">简体中文</a> · <a href="#quick-start">Quick start</a> · <a href="#real-exit-example">Real example</a> · <a href="#picking-a-source">Sources</a> · <a href="#what-egresspy-catches">What it catches</a> · <a href="#boundaries">Boundaries</a>
</p>

## Quick start

Install the skill into your coding agent (Claude Code, Codex, Hermes, Muse, Grok Bot, Cursor, Antigravity, OpenClaw, and other `SKILL.md` harnesses):

```bash
npx skills add Aviatorxx/residential-egress-skill
```

Check your local setup. The bundled CLI uses the Python 3.9+ standard library only, so no virtual environment or `pip install` is needed.

```bash
python3 skills/residential-egress/scripts/egress.py doctor
```

<details>
<summary>Install without Node.js (shell installer)</summary>

```bash
git clone https://github.com/Aviatorxx/residential-egress-skill.git
cd residential-egress-skill
./install.sh
```

`install.sh` detects existing agent skill directories under `~` and symlinks `skills/residential-egress`. Pass `--target claude,codex,hermes` to pick specific harnesses, `--copy` instead of symlinks, `--dry-run` to preview, or `--uninstall` to remove it.

</details>

[![Live CLI output showing URnetwork country supply, OpenVPN directive auditing, and exit IP verdicts](docs/assets/terminal-demo.webp)](docs/assets/terminal-demo.webp)

*Observed output from `egress.py`. Left: live URnetwork country counts (no login required) and `ovpn-audit` stripping `script-security` and `up` hooks. Right: datacenter rejection on `1.1.1.1` alongside a verified residential check.*

## Real exit example

A passing residential exit looks like this on IPPure after running through the workflow: `AS13037 - Zen Internet Ltd` (`zen.co.uk`, `82.68.0.0 - 82.69.255.255`), native + residential tags, 80.22% human traffic ratio, all five geolocation databases agreeing on United Kingdom, and an IPPure risk score of **1%**.

<p align="center">
  <a href="docs/assets/example-ippure-uk.webp"><img src="docs/assets/example-ippure-uk.webp" width="760" alt="IPPure verification example: AS13037 Zen Internet Ltd, native residential UK IP, 1% risk score"></a>
</p>

## Asking your agent

Once installed, state what you have and where you want to exit. Your agent will run `doctor`, check live supply or triage your assets, and verify the exit before giving you a client config.

- *"Pin a clean US residential exit on URnetwork's free tier, check the IP 3 times, and export a Clash block."*
- *"I have a Hong Kong Linux VPS (1 vCPU, 1 GB RAM). Set up a Japanese home-broadband pool via `vpngate-auto-sub` with a fail-closed entry for signups."*
- *"Check whether `candidate.ovpn` is safe to run locally, strip anything dangerous, and audit my proxy's exit IP."*

## Picking a source

Live counts and plan limits verified in December 2026:

| Source | Good for | Real constraints |
| --- | --- | --- |
| **URnetwork Operator API** (`api.bringyour.com`) | Pinning a single US or European residential HTTPS exit for signups or scripts. Live query shows ~20,300 US providers (`tier: 0` selectable). | Free tier gives **30 GiB/day**, **1 active hosted proxy**, and **HTTPS only** (~5 creates/min). SOCKS5, WireGuard, and `unique_exit` require UR Pro. Japan currently has only ~3 active providers. |
| **URnetwork MCPv2** (`mcp.bringyour.com`) | Quick geo-aware web fetches inside MCP-capable harnesses via browser OAuth (`providerLocations` and `fetch`). | `fetch` executes on URnetwork's server, which sees the URL, page body, and cookies. Copy [`.mcp.json`](.mcp.json) to enable it. |
| **VPN Gate via [`vpngate-auto-sub`](https://github.com/erick-hj010/vpngate-auto-sub)** | Building a self-refreshing Japanese (or chosen country) residential pool on Mihomo across 4 modes (airport merge, foreign VPS gateway, overseas direct, Cloudflare Worker front). | Volunteer nodes drop often. Mainland direct OpenVPN handshakes get blocked, clients need **Mihomo >= 1.19.34**, and `public-vpn-*` relays should be kept out of registration traffic. |

You can check live URnetwork supply by country without creating an account:

```bash
python3 skills/residential-egress/scripts/egress.py urnetwork locations --query "Japan" --type country
```

## What `egress.py` catches

Most agent attempts at residential proxy setup fail on the same five quirks, so `egress.py` handles them deterministically and prints `--json` on every subcommand.

1. **Nested `auth-client` payloads.** URnetwork refuses a top-level `location` field with `"Invalid location"`. The CLI serializes the exact OpenAPI path (`proxy_config.initial_device_state.location.connect_location_id`).
2. **HTTP 200 quota errors.** Plan limits on `/network/auth-client` come back as HTTP 200 with an `error` object (`upgrade_required: true`), and Free accounts silently return an empty `socks_proxy_url`. The CLI flags both and stops agents from retrying in a loop.
3. **Clash TLS mismatches.** `urnetwork export --format clash` writes `tls: true` on `https_proxy_port` and `tls: false` on plain `http_proxy_port`, avoiding TLS handshake errors on import.
4. **Unsafe OpenVPN hooks.** `ovpn-audit` inspects `.ovpn` files (and `--base64` VPN Gate strings) for execution directives (`script-security`, `up`, `down`, `plugin`, `tls-verify`, and related hooks) while leaving inline `<ca>`/`<cert>` blocks intact. Passing `--sanitize-out` writes a stripped `chmod 600` copy.
5. **Silent IP drift and credential leaks.** `check-ip` feeds `--proxy` and `--proxy-user` to `curl --config -` over stdin so tokens stay out of `ps`, masks URnetwork subdomain tokens even inside DNS failure errors, runs 3 sequential probes to catch rotating exits, queries `ip-api.com` directly outside the proxy, and rejects `hosting=true` and `public-vpn-*` hostnames.

<details>
<summary>Manual CLI commands (URnetwork, VPN Gate triage, IP audit, .ovpn sanitizer)</summary>

```bash
CLI="python3 skills/residential-egress/scripts/egress.py"

# URnetwork: exchange a 5-min auth code from https://ur.io/app/account/settings and store (chmod 600)
printf '%s' "<AUTH_CODE>" | $CLI urnetwork login --code-stdin --mint-api-key --save

# Pick a country location_id, list tier-0 providers, and pin one
$CLI urnetwork locations --query "United States" --type country
$CLI urnetwork providers --location-id "<LOCATION_ID>" --count 10 --rank quality
$CLI urnetwork create --client-id "<PROVIDER_CLIENT_ID>" --description "us-pinned"

# Inspect slots, export client config (add --reveal only when importing privately), or free a slot
$CLI urnetwork list
$CLI urnetwork export --client-id "<PROXY_CLIENT_ID>" --format clash --protocol https --reveal
$CLI urnetwork remove --client-id "<PROXY_CLIENT_ID>"

# VPN Gate: pick one of the 4 vpngate-auto-sub modes from what you have
$CLI vpngate decide --has-vps --json

# Audit an untrusted .ovpn file (exit code 2 if unsafe and --sanitize-out is omitted)
$CLI ovpn-audit downloaded.ovpn --sanitize-out safe.ovpn --json

# Verify exit stability and append a sanitized record to a local JSONL ledger
$CLI check-ip --proxy "https://<TOKEN>.<HOST>:<PORT>" --repeat 3 --ledger ./egress-audit.jsonl
```

</details>

<details>
<summary>Skill layout and offline tests</summary>

Everything the agent needs lives inside `skills/residential-egress/` (`SKILL.md`, `scripts/egress.py`, `references/`, and `evals/`), so `npx skills add` installs a self-contained directory without pulling repository docs or tests.

```bash
python3 -m unittest discover -s tests -v
```

The test suite runs offline using Python's standard `unittest` and local mock HTTP/proxy servers (22 tests covering OpenAPI serialization, HTTP 200 error diagnosis, token scrubbing, Clash TLS exports, `.ovpn` sanitization, and rotating-exit detection).

</details>

## Boundaries

Volunteer home connections run around 1 to 5 Mbps and can disconnect without warning. Re-test pinned exits after 10 minutes and check `scamalytics.com/ip/<IP>` (aim for fraud score <= 10) before strict account signups.

URnetwork hosted proxies and MCP `fetch` terminate on URnetwork's infrastructure, and volunteer exits are operated by strangers. Keep target URLs on `https://`, never send banking, payment details, or primary passwords through public residential pools, and stay within each provider's terms and free limits. Details are in [SECURITY.md](SECURITY.md).

[MIT License](LICENSE) · [Changelog](CHANGELOG.md) · [Security](SECURITY.md) · Upstream: [URnetwork](https://ur.io) · [vpngate-auto-sub](https://github.com/erick-hj010/vpngate-auto-sub) · [VPN Gate](https://www.vpngate.net/)
