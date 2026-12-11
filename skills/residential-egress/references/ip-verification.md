# Exit IP Quality Verification Rubric & Audit Ledger

Always verify a residential exit **before** using it for geo-sensitive or anti-detection tasks, and re-verify before each subsequent session.

---

## 1. Automated Verification Command

```bash
python3 scripts/egress.py check-ip \
  --proxy "https://<AUTH_TOKEN>.<HOST>:<PORT>" \
  --repeat 3 \
  --interval 1.5 \
  --label "us-att-candidate-01" \
  --ledger "./egress-audit.jsonl" \
  --json
```

For an IP address you already obtained elsewhere:

```bash
python3 scripts/egress.py check-ip --ip 203.0.113.42 --json
```

### How `check-ip` Protects Credentials & Speed
- Proxy URLs and `--proxy-user` credentials are piped to `curl --config -` over `stdin` so tokens never appear in process lists (`ps aux`).
- Exit IP probes run through the proxy (`https://api.ipify.org?format=json`), while IP metadata (`ip-api.com`) runs **directly** from your host with strict `ipaddress.ip_address()` validation — fast and resilient even on 1 Mbps volunteer links.
- Audit ledger entries strip all proxy URLs and tokens automatically.

---

## 2. Verdict Reference

| Verdict | `suitable_for_registration` | Meaning & Required Action |
| --- | --- | --- |
| `CLEAN_RESIDENTIAL` | `true` | Stable single IP across all probes, `hosting=false`, `proxy=false`, non-datacenter ISP/PTR. Still confirm Scamalytics score ≤ 10. |
| `RESIDENTIAL_PROXY_FLAGGED` | `false` | Non-hosting residential ISP, but `ip-api` flags `proxy=true` (common on public VPN Gate nodes). Acceptable for browsing/testing; inspect Scamalytics before registration. |
| `UNSTABLE_ROTATING` | `false` | Exit IP changed between probes. Do **not** use for login/registration — switch to a pinned `client_id` (URnetwork) or fail-closed entry (VPN Gate Mode 2). |
| `DATACENTER_REJECT` | `false` | `hosting=true` or known cloud ASN/PTR (AWS, GCP, Azure, DO, Vultr, Hetzner, OVH, etc.). Discard immediately. |
| `PUBLIC_RELAY_REJECT` | `false` | Reverse DNS matches `public-vpn-*` / `*.opengw.net`. Discard for any account work. |
| `UNKNOWN_NEEDS_MANUAL_CHECK` | `false` | Metadata lookup failed or returned incomplete fields. Inspect manually before trusting. |
| `PROBE_FAILED` | `false` | Proxy timed out, refused TLS, or failed authentication. Check credentials and `tls: true/false` match. |

---

## 3. Reverse DNS (PTR) Signals

Consumer residential broadband lines often expose recognizable PTR patterns (strong supporting signal, though absence of PTR does not automatically disqualify an ISP):

- **US:** `*.sbcglobal.net` (AT&T), `c-*.hsd1.*.comcast.net` (Comcast/Xfinity), `*.res.spectrum.com` (Spectrum), `*.fios.verizon.net` (Verizon FiOS), `*.cox.net`, `*.centurylink.net`
- **JP:** `*.bbtec.net` (SoftBank BB), `*.mesh.ad.jp` (BIGLOBE), `*.ocn.ne.jp` (NTT OCN), `*.home.ne.jp` (J:COM), `*.dion.ne.jp` (KDDI au), `*.so-net.ne.jp`, `*.plala.or.jp`
- **UK / DE:** `*.btcentralplus.com`, `*.virginm.net`, `*.zen.co.uk` (Zen Internet), `*.t-ipconnect.de`

---

## 4. Manual Fraud-Score & Stability Check

1. Open `manual_checks.scamalytics_url` (`https://scamalytics.com/ip/<IP>`) or check **IPPure** (`ippure.com`):
   - Target **Fraud Score ≤ 10** / **IPPure risk ≤ 15%** (e.g., `AS13037 Zen Internet Ltd`, native + residential tags, all geo DBs matching, `1%` ultra-clean).
   - Reject if listed on Spamhaus, FireHOL, or high-abuse proxy feeds.
2. **10-Minute Stability Recheck (for pinned sessions):**
   Re-run `check-ip --repeat 2` after 10 minutes. Volunteer nodes can reboot or reassign dynamic PPPoE leases; verify the IP has not drifted before starting a multi-step registration.

---

## 5. Audit Ledger Schema (`.jsonl`)

Each line appended by `--ledger` records sanitized, reproducible evidence:

```json
{
  "timestamp_utc": "2026-12-11T05:30:00Z",
  "label": "us-att-candidate-01",
  "exit_ip": "203.0.113.42",
  "stable": true,
  "country_code": "US",
  "isp": "AT&T Services",
  "as": "AS7018 AT&T Services, Inc.",
  "reverse_dns": "107-200-10-42.lightspeed.sntcca.sbcglobal.net",
  "hosting": false,
  "proxy": false,
  "verdict": "CLEAN_RESIDENTIAL",
  "suitable_for_registration": true
}
```
