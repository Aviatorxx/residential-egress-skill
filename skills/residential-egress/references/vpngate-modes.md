# VPN Gate Deployment Modes (`erick-hj010/vpngate-auto-sub`)

Prefer the official upstream skill (`vpngate-home`) from [`erick-hj010/vpngate-auto-sub`](https://github.com/erick-hj010/vpngate-auto-sub) over reimplementing VPN Gate scrapers from scratch.

```bash
# Install as an Agent Skill (20+ harnesses)
npx skills add erick-hj010/vpngate-auto-sub

# Or clone directly
git clone https://github.com/erick-hj010/vpngate-auto-sub.git
```

---

## 1. Fundamental Constraints

- **Volunteer home connections:** VPN Gate (University of Tsukuba academic project) publishes free volunteer OpenVPN nodes. Individual nodes disappear unpredictably — reliability comes from maintaining a scored pool with health checks and failover.
- **OpenVPN interference from restricted networks:** Raw OpenVPN handshakes are easily detected and dropped when dialing directly from mainland China. Modes 1, 2, and 4 solve this by placing an overseas hop in front of the OpenVPN handshake.
- **Hard client core floor:** Clash/Mihomo clients MUST run **Mihomo ≥ 1.19.34** for OpenVPN outbound support. Older cores (e.g., 1.19.19 or legacy Clash Meta for Android 2.11.37) show every OpenVPN node red/dead even when the config is valid. FlClash (current releases) ships Mihomo ≥ 1.19.34.
- **`public-vpn-*` relay penalty:** Hostnames starting with `public-vpn` are shared University of Tsukuba relays carrying thousands of users and heavily flagged by anti-fraud systems. Demote them to fallback only; never use them for registration.
- **Four-tier IP ranking built into `build_clash.py`:**
  1. Clean residential (`hosting=false`, `proxy=false`)
  2. Proxy-flagged non-hosting (`hosting=false`, `proxy=true`) — demoted, not dropped, because volunteer nodes often appear in proxy lists
  3. Unknown metadata
  4. Datacenter (`hosting=true`) — hard-demoted; only used as emergency fallback if minimum pool size cannot be met

---

## 2. Asset-Triage Decision Matrix

Run `python3 scripts/egress.py vpngate decide --json` with the flags matching what the user actually owns:

| User's Assets | Mode | Traffic Path | Upstream Scripts / Templates | Pinning & Refresh |
| --- | --- | --- | --- | --- |
| Existing working airport subscription | **Mode 1: Airport Merge** (`--has-airport`) | Device → Airport (`dialer-proxy`) → VPN Gate Home IP → Target | `scripts/build_clash.py` + `templates/airport-merge.yaml` | Re-run every 3–7 days (or automate via cron). Manually select one node in the residential group during login/registration. |
| Foreign Linux VPS (512 MB+, root/sudo, unrestricted outbound UDP/TCP) | **Mode 2: VPS Gateway** (`--has-vps`) | Device → Stable VPS Entry (SS/WS/Tunnel) → VPS Mihomo → Harvested Pool → Target | `scripts/harvest.py` + `scripts/build_clash.py` + `systemd`/30-min cron | **Best automation.** Supports a dedicated fail-closed pinned entry that drops rather than silently switching IPs. |
| Located overseas (no OpenVPN blocking) | **Mode 3: Direct Subscription** (`--overseas`) | Device (Mihomo ≥ 1.19.34) → VPN Gate Home IP → Target | `scripts/build_clash.py --country JP --out vpngate-jp.yaml` | Refresh on schedule; manually pick one node for login/registration. |
| Nothing (domestic network only, no VPS, no airport) | **Mode 4: Cloudflare Worker Front** (`--has-cloudflare`) | Device → Cloudflare Worker → VPN Gate Home IP → Target | `scripts/deploy_worker.py` + `scripts/build_clash.py` | Zero server cost; manually pin a node for sensitive sessions. |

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

Never pass raw third-party `.ovpn` profiles directly to `openvpn`. Even when using official upstream scripts, audit any standalone `.ovpn` file first:

```bash
python3 <SKILL_DIR>/scripts/egress.py ovpn-audit raw_node.ovpn --sanitize-out safe_node.ovpn --json
# Or pipe a Base64 VPN Gate OpenVPN_ConfigData_Base64 entry:
# echo "<BASE64>" | python3 <SKILL_DIR>/scripts/egress.py ovpn-audit - --base64 --sanitize-out safe_node.ovpn --json
```

- **Critical directives (`critical_count`, stripped by `--sanitize-out`; exit code `2` without `--sanitize-out`):** `script-security`, `up`, `down`, `route-up`, `route-pre-down`, `ipchange`, `client-connect`, `client-disconnect`, `learn-address`, `auth-user-pass-verify`, `tls-verify`, `tls-crypt-v2-verify`, `plugin`, `setenv`, `setenv-safe`.
- **Warning directives (`warning_count`, flagged for review, not stripped):** `management`, `cd`, `chroot`, `writepid`, `log`, `log-append`, `status`, `up-restart`, `down-pre`, `allow-pull-fqdn`.
