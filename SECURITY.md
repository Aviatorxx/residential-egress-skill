# Security Policy & Operational Boundaries

## Credential Hygiene

- Never commit `urnetwork.json`, `.ovpn` profiles, `egress-audit.jsonl`, API keys (`urn_...`), JWTs, or proxy URLs containing `auth_token` to Git or share them in issues/logs.
- `egress.py` masks tokens and proxy URLs by default. Pass `--reveal` only when writing directly into your private local client.
- Credentials saved with `urnetwork login --save` are stored in `~/.config/residential-egress/urnetwork.json` with `0700` directory and `0600` file permissions.
- `check-ip` passes `--proxy` and `--proxy-user` to `curl --config -` over `stdin` so secrets do not appear in process argument tables (`ps`).

## OpenVPN Config Safety

Untrusted `.ovpn` files from public volunteer lists can carry command-execution directives (`script-security`, `up`, `down`, `plugin`, `tls-verify`, etc.).

- Always prefer official `erick-hj010/vpngate-auto-sub` scripts (which strip unsafe directives) or Mihomo's native OpenVPN outbound.
- Before invoking a local `openvpn` binary on any standalone `.ovpn` file, run:
  ```bash
  python3 skills/residential-egress/scripts/egress.py ovpn-audit raw.ovpn --sanitize-out safe.ovpn
  ```

## Threat Model & Acceptable Use

- **Hosted proxies & MCP `fetch`:** URnetwork hosted proxies and `https://mcp.bringyour.com` `fetch` terminate on URnetwork's servers (see `https://ur.io/docs/threat-model`). Always use `https://` target URLs so destination traffic remains encrypted end-to-end.
- **Volunteer home exits:** Treat both VPN Gate and URnetwork volunteer nodes as scarce, untrusted third-party relays. **Never** route banking, payment processing, crypto seed phrases, or primary password-manager credentials through them.
- **Compliance:** This toolkit is strictly for lawful personal use (geo-testing, personal account management, network research). Respect each upstream provider's Terms of Service and free-tier quotas.

## Reporting Issues

Do not post live proxy credentials or private IPs in public GitHub issues. Redact tokens before opening an issue.
