# Security Policy & Operational Boundaries

## Credential Hygiene

- Never commit `urnetwork.json`, `.ovpn` profiles, `egress-audit.jsonl`, API keys (`urn_...`), JWTs, or proxy URLs containing `auth_token` to Git or share them in issues/logs.
- `egress.py` masks tokens and proxy URLs by default. Pass `--reveal` only when writing directly into your private local client.
- Prefer `urnetwork login --code-stdin --save` and `urnetwork export --out NEW_PATH`. New credential directories use 0700 and private files use 0600. A new login replaces local credentials without revoking previous keys on the server.
- Use `--proxy-stdin` for a private URL or `--proxy-user-stdin` for credentials. Legacy command-line values remain visible in Python process arguments and may persist in shell history.
- Keep config directories, output parents, binaries and environment variables under your control. A custom `URNETWORK_API_BASE` receives credentials. Only use a trusted endpoint. HTTP loopback is for tests.
- Live probes contact the selected echo service. Metadata and PTR checks are direct and reveal the queried IP to IPQuery and your resolver. Use `--no-metadata` to disable them. Labels and audit histories are private data.

## OpenVPN Config Safety

Run `ovpn-audit` locally on standalone profiles. It is a limited static scanner.
It does not authenticate the server, validate PKI, simulate pushed routes, or
guarantee that a filtered file will connect. Review the exact file before use.
A copy may retain inline secrets. See the [supported audit workflow](skills/residential-egress/references/vpngate-modes.md).

## Threat Model & Acceptable Use

- **Hosted proxies & MCP `fetch`:** URnetwork hosted proxies and `https://mcp.bringyour.com` `fetch` terminate on URnetwork's servers (see `https://ur.io/docs/threat-model`). Always use `https://` target URLs so destination traffic remains encrypted end-to-end.
- **Volunteer home exits:** Treat both VPN Gate and URnetwork volunteer nodes as scarce, untrusted third-party relays. **Never** route banking, payment processing, crypto seed phrases, or primary password-manager credentials through them.
- **Compliance:** This toolkit is strictly for lawful personal use (geo-testing, personal account management, network research). Respect each upstream provider's Terms of Service and free-tier quotas.

## Reporting Issues

Do not post live proxy credentials or private IPs in public GitHub issues. Redact tokens before opening an issue.
