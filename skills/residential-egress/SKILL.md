---
name: residential-egress
description: >-
  Guides agents to provision, audit, and verify clean residential (home broadband)
  IP egress pools using URnetwork (Operator API / MCPv2) and VPN Gate
  (erick-hj010/vpngate-auto-sub). Use when the user needs home broadband IPs,
  clean US/JP residential proxies, Mihomo/Clash/Shadowrocket residential exits,
  exit IP quality verification, or OpenVPN config security auditing.
license: MIT
metadata:
  version: "1.0.0"
  homepage: https://github.com/Aviatorxx/residential-egress-skill
---

# Residential Egress — Clean Home Broadband IP Pools

Acquire, pin, export, and verify clean residential (home broadband) exit IPs from public volunteer networks (**URnetwork** and **VPN Gate**) for geo-sensitive or anti-detection tasks where datacenter ranges fail.

All deterministic actions are packaged in the bundled zero-dependency Python 3.9+ CLI: [`scripts/egress.py`](./scripts/egress.py). Resolve `<SKILL_DIR>` to the directory containing this `SKILL.md` (never assume the user's current working directory is `<SKILL_DIR>`), and prefer `--json` over hand-crafting raw `curl` payloads.

## Hard Rules (Read First)

1. **Always verify before handoff.** Never deliver a residential exit without running `check-ip --repeat 3 --json` to confirm IP stability, non-hosting ISP metadata, and PTR/proxy flags.
2. **Protect secrets.** Never echo, log, or commit `URNETWORK_API_KEY`, `URNETWORK_JWT`, or proxy `auth_token` values. `egress.py` masks credentials by default and passes proxy auth to `curl` via stdin (`--config -`). Only pass `--reveal` when the user explicitly requests a copyable client config.
3. **Never execute untrusted `.ovpn` files raw.** Always run `ovpn-audit` (and `--sanitize-out` if critical directives appear) before passing any OpenVPN config to a local OpenVPN binary.
4. **Threat model discipline.** Volunteer home exits are slow (~1–5 Mbps) and transient; hosted URnetwork proxies and MCP `fetch` terminate on URnetwork's servers. Always use `https://` targets and **never** route banking, payment, or high-privilege credentials through public volunteer relays.
5. **Lawful personal use only.** Respect each service's terms and free-tier quotas. Never loop proxy creation on quota errors or spend over x402 without explicit human approval.

---

## Step 0: Preflight Environment Check

Run once at the start of any workflow:

```bash
python3 <SKILL_DIR>/scripts/egress.py doctor --json
```

Inspect `tools.curl`, `tools.mihomo.meets_min` (VPN Gate OpenVPN outbounds require **Mihomo ≥ 1.19.34**), `urnetwork_auth.ready`, and `installed_skills`. For remote-VPS deployments (VPN Gate Mode 2), missing local `mihomo`/`openvpn` is expected — check those binaries on the target VPS and client app instead.

---

## Step 1: Select the Right Source

| User Goal | Best Source | Why & Current Free Limits (Verified Dec 2026) |
| --- | --- | --- |
| Quick geo-aware web read in an MCP-capable agent | **URnetwork MCPv2** (`https://mcp.bringyour.com`) | OAuth sign-in, zero API key; exposes `providerLocations` + `fetch`. Note: server sees fetched page/cookies. |
| Clean pinned US/JP/global HTTPS proxy (registration, anti-bot checks, Clash/Shadowrocket) | **URnetwork Operator API** (`scripts/egress.py urnetwork`) | True P2P residential exits; pin to a specific provider `client_id`. Free tier: **30 GiB/day**, **1 active hosted proxy**, **HTTPS only** (~5 creates/min). SOCKS5, WireGuard, and `unique_exit` require **UR Pro**. |
| Long-term Japanese (or selected country) residential Mihomo pool with auto-rotation | **VPN Gate + `vpngate-auto-sub`** (`vpngate-home`) | Public volunteer list, 4 deployment modes, automated harvesting/ranking/failover. Requires **Mihomo ≥ 1.19.34**; avoid `public-vpn-*` relays. |

---

## Step 2A: URnetwork Workflow (API + Pinning)

Full OpenAPI schemas, HTTP 200 error rules, Pro features, and x402 notes: [references/urnetwork-api.md](./references/urnetwork-api.md).

1. **Check live country supply first (no login required).** `urnetwork locations` works anonymously — check whether the target country has enough supply before asking the user to authenticate. Always filter `--type country` for the canonical deduplicated country `provider_count` (region/city rows overlap and do not sum to the country total):
   ```bash
   python3 <SKILL_DIR>/scripts/egress.py urnetwork locations --query "United States" --type country --json
   ```
   Optional flags: omit `--query` to list all active locations, or pass `--rank quality|speed` and `--limit N`.
2. **Authenticate (one-time, only when provisioning/listing proxies).** Ask the user to generate a 5-minute auth code at `https://ur.io/app/account/settings`, then exchange and store it with `chmod 600`:
   ```bash
   printf '%s' "<AUTH_CODE>" | python3 <SKILL_DIR>/scripts/egress.py urnetwork login \
     --code-stdin --mint-api-key --save --json
   ```
3. **Check active slots** (free tier caps at **1 active hosted proxy**):
   ```bash
   python3 <SKILL_DIR>/scripts/egress.py urnetwork list --json
   ```
   If a stale proxy occupies the slot, remove it first:
   ```bash
   python3 <SKILL_DIR>/scripts/egress.py urnetwork remove --client-id "<OLD_CLIENT_ID>" --json
   ```
4. **Pick a top-tier provider to pin** (`tier: 0` is cleanest and fastest):
   ```bash
   python3 <SKILL_DIR>/scripts/egress.py urnetwork providers --location-id "<LOCATION_ID>" --count 10 --rank quality --json
   ```
5. **Provision the pinned proxy** (pass `--client-id` from Step 4 for a stable exit, or `--location-id` for a country pool):
   ```bash
   python3 <SKILL_DIR>/scripts/egress.py urnetwork create \
     --client-id "<PROVIDER_CLIENT_ID>" \
     --description "agent-us-pinned" --json
   ```
   - **Check `ok` and `details.api_error`**: URnetwork returns plan limits as **HTTP 200** with an `error` object (`upgrade_required: true`). Never retry in a loop.
   - **Prefer HTTPS proxy (`https_proxy_url`)**: works on all plans with TLS-to-proxy and no extra auth header. Do not request SOCKS5 or WireGuard on Free tier (they silently return empty/null).
6. **Export client config** (automatically sets `tls: true` for HTTPS port and `tls: false` for plain HTTP port):
   ```bash
   python3 <SKILL_DIR>/scripts/egress.py urnetwork export \
     --client-id "<PROXY_CLIENT_ID>" --format clash --protocol https --reveal
   ```
   Supported `--format`: `curl`, `clash`, `shadowrocket`.

---

## Step 2B: VPN Gate Workflow (`vpngate-auto-sub`)

Full 4-mode asset-triage guide and VPS checklist: [references/vpngate-modes.md](./references/vpngate-modes.md).

1. **Inventory user assets first** — distinguish the user's *client network* from their remote servers: pass `--overseas` ONLY if the user's own local client network can dial OpenVPN directly without interference (a user inside mainland China who rents a Hong Kong/Tokyo VPS passes `--has-vps`, NOT `--overseas`):
   ```bash
   python3 <SKILL_DIR>/scripts/egress.py vpngate decide --has-vps --json
   # Flags: --overseas (local client unrestricted) | --has-vps | --has-airport | --has-cloudflare
   ```
2. **Install the official upstream skill/repo** (do not reimplement its harvester):
   ```bash
   npx skills add erick-hj010/vpngate-auto-sub
   # or: git clone https://github.com/erick-hj010/vpngate-auto-sub.git
   ```
3. **Follow the matched mode** in `vpngate-auto-sub/SKILL.md`:
   - Mode 1 (Airport Merge): `scripts/build_clash.py` + `templates/airport-merge.yaml` (`dialer-proxy`)
   - Mode 2 (Foreign VPS Gateway): `scripts/harvest.py` + `scripts/build_clash.py` + 30-min cron/systemd (supports dedicated fail-closed pinned entry)
   - Mode 3 (Overseas Direct): `scripts/build_clash.py --country JP --out vpngate-jp.yaml`
   - Mode 4 (Cloudflare Worker Front): `scripts/deploy_worker.py` + `scripts/build_clash.py`
4. **Enforce client core & OpenVPN hygiene**:
   - Confirm Mihomo / FlClash core is **≥ 1.19.34** (older cores show all OpenVPN nodes red/failed).
   - Audit any raw `.ovpn` (or Base64 VPN Gate payload via `- --base64`) before local OpenVPN execution:
     ```bash
     python3 <SKILL_DIR>/scripts/egress.py ovpn-audit candidate.ovpn --sanitize-out safe.ovpn --json
     ```
     Exit codes: without `--sanitize-out`, returns exit `2` (`ok: false`) if `critical_count > 0`; with `--sanitize-out`, strips critical RCE/hook directives, writes a `chmod 600` copy (even when already clean), and returns exit `0` (`ok: true`, while `safe_as_is` reports the original file's safety). `warning_count` flags review-only directives (`management`, `cd`, `chroot`, `writepid`, `log`, `status`, `allow-pull-fqdn`) without stripping them.

---

## Step 3: Mandatory Exit Verification Gate

Before any critical session (registration, verification, geo-gated access), verify stability and IP reputation:

```bash
python3 <SKILL_DIR>/scripts/egress.py check-ip \
  --proxy "<HTTPS_OR_HTTP_PROXY_URL>" \
  --repeat 3 \
  --label "us-pinned-test" \
  --ledger "./egress-audit.jsonl" \
  --json
```

Pass criteria (full rubric in [references/ip-verification.md](./references/ip-verification.md)):

- `assessment.verdict == "CLEAN_RESIDENTIAL"` and `assessment.stable == true` (all 3 probes return the exact same IP).
- `metadata.hosting == false` and PTR is not a cloud provider or `public-vpn-*` relay.
- Open `manual_checks.scamalytics_url` and confirm **Fraud Score ≤ 10** with no major blacklist hits.
- For pinned sessions, re-run `check-ip` after **10 minutes** to verify the volunteer device has not rotated or dropped.

---

## Troubleshooting Quick Map

| Symptom | Root Cause | Action |
| --- | --- | --- |
| `Invalid auth code` | Auth code expired (5-min TTL) | Regenerate at `ur.io/app/account/settings` and exchange immediately |
| `Invalid location` on `auth-client` | Wrong JSON nesting (e.g. missing `initial_device_state`) | Use `scripts/egress.py urnetwork create` |
| HTTP 200 with `upgrade_required: true` | Free tier cap (1 active proxy or ~5 creates/min) | Run `urnetwork list` + `urnetwork remove`, wait 60s, or upgrade |
| `socks_proxy_url` empty / `wg_config` null | SOCKS5 & WireGuard are UR Pro only | Use `--protocol https` on Free tier; do not retry |
| TLS handshake error in Clash/Mihomo | `tls: true` applied to plain `http_proxy_port` | Regenerate via `urnetwork export --format clash` |
| All VPN Gate nodes red in Clash/FlClash | Mihomo core `< 1.19.34` or mainland direct OpenVPN block | Upgrade client core ≥ 1.19.34; switch from Mode 3 to Mode 1/2/4 |
| Verdict `UNSTABLE_ROTATING` | Non-pinned pool or volunteer reboot | Pin via `--client-id` (URnetwork) or fail-closed entry (VPN Gate Mode 2) |
