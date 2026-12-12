---
name: residential-egress
description: >-
  Inspect residential exit IP stability and network metadata, audit untrusted
  OpenVPN profiles, manage URnetwork proxies, and harvest or build Mihomo
  auto-failover subscriptions from VPN Gate. Use for home broadband proxy
  checks, 家宽出口核验, .ovpn review, 日本/韩国家宽订阅 or URnetwork/VPN Gate
  exports to Mihomo, Clash and Shadowrocket.
license: MIT
metadata:
  version: "2.1.0"
  homepage: https://github.com/Aviatorxx/residential-egress-skill
---

# Residential Egress

Resolve `CLI` to the absolute path of `scripts/egress.py` beside this file. Run
`python3 "$CLI" <command> --json`. Use `doctor` for environment or installation
issues. A profile review or offline preview does not require login, curl or a VPN.

## Choose the smallest workflow

- **Inspect an address** with `check-ip --ip ADDRESS`. This is a metadata lookup.
  It cannot establish stability. For a live route use the checks below.
- **Review a profile locally** with `ovpn-audit FILE` or `ovpn-audit - --base64`.
  Report line numbers and categories only. For a filtered copy specify a new path
  with `--sanitize-out`. Unsupported syntax blocks output. Even a successful scan
  requires review of certificates, routing, DNS and trust before execution.
  Never execute a downloaded profile as part of an audit.
- **Plan or build VPN Gate pools** using `vpngate decide` with confirmed assets only
  (`--has-vps`, `--overseas`, `--has-airport`, `--has-cloudflare`; report missing
  prerequisites if none). To harvest residential candidates and build a Mihomo
  `>= 1.19.34` subscription with `url-test` / `fallback` failover and optional
  airport `dialer-proxy` chaining natively, run `vpngate harvest` or
  `vpngate build-sub` (pass `--proxy` / `--proxy-stdin` if `vpngate.net` is blocked
  directly, `--dry-run` to preview masked YAML, and `--out NEW_PATH` for a private
  `0600` file). Every `.ovpn` payload is audited before inclusion and datacenter IPs
  are screened via HTTPS IPQuery + rDNS. Harvested pools are unverified candidates
  until checked live with `check-ip --strict`. See [deployment checks](references/vpngate-modes.md).
- **Manage URnetwork** using the workflow below. For an explicitly requested MCP
  web read, remember the remote fetch service sees URLs, cookies and contents.

## URnetwork

1. Check current supply anonymously with `urnetwork locations --query Japan --type country`.
   Country, region and city counts overlap. A provider tier is not IP evidence.
2. Preview a creation offline with `urnetwork create --country JP --dry-run`.
   For account operations check `doctor` and `urnetwork list`. If needed, have the user
   enter a code privately from [account settings](https://ur.io/app/account/settings)
   using `urnetwork login --code-stdin --save`. Saving replaces the previous account
   credentials. Mint a persistent key only on request.
3. For pinning, `urnetwork providers --location-id LOCATION_ID` returns **provider IDs**.
   Use one with `urnetwork create --client-id PROVIDER_ID` when authorized. The result
   identifies the **hosted proxy** for export, removal and rotation. Never remove an
   existing proxy merely to free a slot. Stop on quota, payment or ambiguous responses.
   Check current state before repeating a mutation, even after a timeout.
4. Check the existing hosted route in memory with
   `check-ip --urnetwork-client-id PROXY_ID --expect-country JP --strict`.
   This fetches the HTTPS URL without displaying credentials. Use the requested country.
5. For an authorized private export, use `urnetwork export --client-id PROXY_ID
   --format clash --protocol https --out NEW_PATH` outside the repo. Without `--out`
   the preview is masked. Avoid `--reveal` in chat and logs. See the
   [API and protocol reference](references/urnetwork-api.md) for other formats.

## Report evidence

For a local client listener, run the following with its actual port and requested country.

```sh
python3 "$CLI" check-ip --proxy http://127.0.0.1:7890 --expect-country JP --strict --json
```

For credential-bearing URLs use `--proxy-stdin` from a private source, or use
`--proxy-user-stdin` with a non-secret proxy address. Never put tokens in labels,
command arguments, chat or logs. Without a proxy the probe is direct. Metadata
goes directly to IPQuery and the local resolver. Use `--no-metadata` for a
probe-only check. Neither a check nor an export authorizes account changes.

Report observed IP, successful/attempted probes, country, ISP, flags and any
missing evidence. `assessment.passes_checks` means a candidate only. Do not
promise a residential identity, reputation, future stability or account eligibility.
For a later comparison add `--expect-ip PREVIOUS_IP`. If live verification is
unavailable, clearly label the route unverified. See [verdicts and exit codes](references/ip-verification.md).

Treat volunteer relays as untrusted. Use HTTPS targets, respect service terms
and quotas, and keep sensitive sessions off public relays.
