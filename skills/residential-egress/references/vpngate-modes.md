# VPN Gate Deployment Modes (`erick-hj010/vpngate-auto-sub`)

Prefer the upstream skill (`vpngate-home`) from [`erick-hj010/vpngate-auto-sub`](https://github.com/erick-hj010/vpngate-auto-sub) over reimplementing VPN Gate scrapers from scratch.

```bash
# Install as an Agent Skill (20+ harnesses)
npx skills add erick-hj010/vpngate-auto-sub

# Or clone directly
git clone https://github.com/erick-hj010/vpngate-auto-sub.git
```

---

## 1. Fundamental Constraints

- **Volunteer home connections:** VPN Gate (University of Tsukuba academic project) publishes free volunteer OpenVPN nodes. Individual nodes disappear unpredictably — reliability comes from maintaining a scored pool with health checks and failover.
- **Client compatibility**. The project uses Mihomo 1.19.34 as its baseline.
  Check the actual core on the device or VPS. An app version alone is insufficient.
- **Reachability**. The client and remote VPS can have different connectivity.
  Select from confirmed assets only. Without any, the CLI returns a null mode.
- **Exit quality**. A pool label is not evidence about the current route. Verify
  the selected entry with [check-ip](ip-verification.md).

## 2. Asset-Triage Decision Matrix

Run `python3 scripts/egress.py vpngate decide --json` with the flags matching what the user actually owns:

| User's Assets | Mode | Traffic Path | Upstream Scripts / Templates | Pinning & Refresh |
| --- | --- | --- | --- | --- |
| Existing working airport subscription | **Mode 1: Airport Merge** (`--has-airport`) | Device → Airport (`dialer-proxy`) → VPN Gate Home IP → Target | `scripts/build_clash.py` + `templates/airport-merge.yaml` | Re-run every 3–7 days (or automate via cron). Manually select one node in the residential group during testing. |
| Foreign Linux VPS (512 MB+, root/sudo, unrestricted outbound UDP/TCP) | **Mode 2: VPS Gateway** (`--has-vps`) | Device → Stable VPS Entry (SS/WS/Tunnel) → VPS Mihomo → Harvested Pool → Target | `scripts/harvest.py` + `scripts/build_clash.py` + `systemd`/30-min cron | **Best automation.** Supports a dedicated fail-closed pinned entry that drops rather than silently switching IPs. |
| Located overseas (no OpenVPN blocking) | **Mode 3: Direct Subscription** (`--overseas`) | Device (Mihomo ≥ 1.19.34) → VPN Gate Home IP → Target | `scripts/build_clash.py --country JP --out vpngate-jp.yaml` | Refresh on schedule; manually pick one node for testing. |
| Confirmed Cloudflare account | **Mode 4: Cloudflare Worker Front** (`--has-cloudflare`) | Device → Cloudflare Worker → VPN Gate Home IP → Target | `scripts/deploy_worker.py` + `scripts/build_clash.py` | Check plan limits and applicable terms before deployment. |

---

## 3. VPS Verification Checklist (Mode 2)

Before deploying Mode 2 on a cheap or free foreign VPS/container, confirm every box:

- [ ] Machine is physically outside restricted networks (the jump host's own IP reputation does **not** matter — websites see the volunteer residential exit).
- [ ] **Unrestricted high-port outbound TCP & UDP**: VPN Gate nodes listen on arbitrary high ports. Containers that only allow outbound 80/443 cannot reach VPN Gate.
- [ ] **Reachable inbound path**: Public IP + open firewall port, NAT port mapping, HTTPS WebSocket ingress, or Cloudflare Named Tunnel.
- [ ] Linux (Debian/Ubuntu) with `root`/`sudo`, ≥ 512 MB RAM, 1 vCPU, and **non-sleeping** uptime.
- [ ] Dependencies installed: `python3`, `openvpn`, `curl`, `flock`, and **Mihomo ≥ 1.19.34** (`mihomo -v`).

---

## 4. OpenVPN Config Security Hygiene

Use `python3 "$CLI" ovpn-audit candidate.ovpn --json` or supply a Base64 profile
through `ovpn-audit - --base64`. Add `--sanitize-out NEW_PATH` for a private copy.

- Critical options include execution hooks, plugins and external configuration
  or credential references. Management, logging and other review options are
  warnings. Both categories are removed from a filtered copy. Inspect any
  resulting changes in behavior before using it.
- The scanner recognizes a limited client syntax. It inspects connection blocks,
  preserves supported inline certificate and key data, and refuses malformed
  blocks, control characters, input over 2 MiB or lines over 255 bytes.
  Unsupported directives block output. Inspect them at the reported source lines.
- Exit 0 means the scan found no flagged options or wrote a rechecked copy.
  Exit 2 means review is needed or input was invalid. Exit 1 means an I/O error.
  `no_flagged_options` describes only the original scan. `review_required` is always true.
  The scan does not verify certificates, DNS, pushed routes or runtime safety.
  Treat copies as secrets because they can contain inline private keys.
