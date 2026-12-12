# Exit checks in v2

An address and an observed route answer different questions. `--ip` skips all
probes. `--repeat` defaults to 3 and accepts 1–30. Each live attempt uses curl
with an explicit proxy or direct route, ignoring curlrc, ambient proxy selection
and NO_PROXY. A VPN or system tunnel can still affect the route. A local proxy
can itself select a direct upstream. Check the client's routing policy separately.

## What leaves the machine

- Live checks contact `https://api.ipify.org?format=json` by default. A custom
  HTTPS `--probe-url` must return a literal address or a JSON object with an
  `ip` string. Literal loopback HTTP is supported for isolated testing.
- For one unique public address, the CLI contacts [IPQuery](https://ipquery.io/developers/api)
  over HTTPS using the host's normal network path (never the candidate `--proxy`)
  and looks up reverse DNS using the local resolver.
  The service sees the queried IP and the caller's network address. The CLI
  checks response identity, combines VPN, proxy and Tor into one flag, and
  preserves missing values. No automatic fallback to plain HTTP.
- `--no-metadata` disables both lookups. It cannot support `--expect-country`.
  An optional manual lookup link is only a link. The CLI never retrieves a fraud score.

## Reading a result

`schema_version: 2`. For diagnostics, `ok` means a valid address was available,
including one supplied via `--ip`. Always inspect `assessment` and
`metadata.lookup_error`. In strict mode `ok` also requires `passes_checks`.

| Verdict | Interpretation |
| --- | --- |
| `PROBE_FAILED` | No valid reply. Check curl, route and endpoint. |
| `UNSTABLE_ROTATING` | Multiple IPs. No single lookup represents the run. |
| `TARGET_MISMATCH` | Observed address or known country differs from the requested value. |
| `PUBLIC_RELAY_REJECT` / `DATACENTER_REJECT` | Public relay PTR, hosting flag or cloud signal. |
| `PROXY_FLAGGED` / `MOBILE_NETWORK` | A proxy, VPN, Tor or cellular signal was reported. |
| `LOOKUP_ONLY` | Supplied address with no live samples. Risk signals may take precedence. |
| `INSUFFICIENT_PROBES` | Fewer than three identical successes or any failed attempt. |
| `UNKNOWN_NEEDS_MANUAL_CHECK` | Missing, conflicting or insufficient evidence. |
| `RESIDENTIAL_CANDIDATE` | All checks below passed. This remains a heuristic. |

`stable` requires at least three probes, all successful, all identical.
`passes_checks` additionally requires a public address, a country code,
ISP or organization, a known consumer PTR suffix, explicitly negative hosting,
proxy and mobile flags, no conflicting signals and any requested target match.
PTR patterns are incomplete and can misclassify networks. Missing PTR can
exclude legitimate home connections. Record that uncertainty.

Exit codes for `check-ip` are 0 for success, 1 for operational failure, 2 for
invalid arguments, and 3 for a result that misses `--strict`. To compare
sessions, repeat with `--expect-ip ADDRESS` and optionally `--expect-country JP`.
A single run cannot certify future stability.

`--ledger PATH` appends one JSON object per run with timestamp, mode, label,
IP, probe counts, flags, ISP, ASN, PTR and verdict. Use a private path outside
the repository and a non-sensitive label. The file contains IP history.
Existing ledgers must be private regular files owned by the caller with a
single hard link. Review old v1 ledgers before restricting permissions to 0600.
