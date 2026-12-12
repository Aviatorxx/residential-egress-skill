<h1 align="center"><img src="docs/assets/cover.webp" width="1180" alt="Residential Egress"></h1>

[简体中文](README.zh-CN.md) · [Agent instructions](skills/residential-egress/SKILL.md) · [Security](SECURITY.md) · [Changes](CHANGELOG.md)

# Residential Egress 2.0

Check whether a route keeps the same public IP, inspect network signals, and audit
OpenVPN profiles before import. The self-contained agent skill also manages
URnetwork hosted proxies and helps choose a VPN Gate deployment.

**Three requested probes with one success are reported as 1/3, never stable.**
The CLI distinguishes observed evidence from missing data. It cannot certify
home ownership, IP reputation or future availability.

## Start from this checkout

Use Python 3.9+ on macOS or Linux. No pip packages are required. Live probes
require curl. These first commands are local and require no account.

```sh
CLI=skills/residential-egress/scripts/egress.py
python3 "$CLI" doctor
python3 "$CLI" urnetwork create --country JP --dry-run --json
python3 "$CLI" vpngate decide --has-vps --json
```

### Install for an agent

```sh
./install.sh --target agents --dry-run --backup
./install.sh --target agents --backup
python3 "$HOME/.agents/skills/residential-egress/scripts/egress.py" --version
```

Default installation links to this checkout. Keep it in place or use `--copy`.
Use `--target claude,codex` for specific clients. The installer refuses conflicting
destinations unless `--backup` is supplied. It prints the previous installation's
location. Uninstall removes matching symlinks and archives managed copies.
For the version on the default GitHub branch, use
`npx skills add Aviatorxx/residential-egress-skill` and verify the installed version.

## Common tasks

| Task | How to proceed |
| --- | --- |
| Verify a local client | Run the check below with its actual HTTP listener and expected country. |
| Inspect an existing IP | `check-ip --ip ADDRESS` reports metadata only. No stability claim. |
| Inspect a downloaded profile | `ovpn-audit candidate.ovpn --sanitize-out filtered.ovpn --json` creates a reviewed subset for manual inspection. Unsupported options block output. |
| Plan VPN Gate | [Compare four deployment modes](skills/residential-egress/references/vpngate-modes.md). A remote VPS does not imply direct local connectivity. |
| Manage URnetwork | [Review API operations](skills/residential-egress/references/urnetwork-api.md). Check live supply and available slots before creation. |
| Optional MCP read | [MCP configuration](.mcp.json) is separate. The remote service can see fetched content and cookies. |

```sh
python3 "$CLI" check-ip --proxy http://127.0.0.1:7890 --expect-country JP --strict --json
python3 "$CLI" urnetwork locations --query Japan --type country --json
```

For secrets, pass a proxy URL through `--proxy-stdin` or proxy authentication
through `--proxy-user-stdin`. To detect changes across sessions add `--expect-ip ADDRESS`.
IP metadata goes directly to IPQuery over HTTPS, with local reverse DNS. Use
`--no-metadata` to measure only the route. See [privacy, verdicts and exit codes](skills/residential-egress/references/ip-verification.md).

To check an existing URnetwork hosted proxy without exposing its URL, use

```sh
python3 "$CLI" check-ip --urnetwork-client-id "$PROXY_ID" --expect-country JP --strict --json
```

### Private export

```sh
python3 "$CLI" urnetwork export --client-id "$PROXY_ID" --format clash --out "$HOME/egress-private.yaml"
```

The output file contains credentials and must be new. Omit `--out` for a masked
preview. For curl, use `--format curl` and load the resulting file with `curl -q -K FILE`.

## Migrating from 1.0

- Read `assessment.passes_checks`. The highest verdict is now `RESIDENTIAL_CANDIDATE`.
  With `--strict`, exit 3 means the measurement did not meet all checks.
- Review `no_flagged_options`, `unsupported_count` and `review_required` in profile scans.
  Filtering removes warnings as well as critical directives. It cannot validate certificates.
- Review saved credentials and ledgers. Files with group or public permissions are rejected.
  Saving a new login replaces the previous local credentials.
- The [terminal capture](docs/assets/terminal-demo.webp) and [IPPure example](docs/assets/example-ippure-uk.webp)
  are historical v1 examples. They do not describe v2 JSON output.

## Development

```sh
python3 -m unittest discover -s tests -v
```

Tests use synthetic responses, isolated files and two local loopback servers.
Restricted environments can run the port-free suite. CI requires both server tests.

[MIT license](LICENSE)
