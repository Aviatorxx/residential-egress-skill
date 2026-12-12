"""Offline + loopback tests for native VPN Gate harvesting and Mihomo subscription building (v2.1)."""

import base64
import contextlib
import http.server
import io
import json
import stat
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from test_egress import egress


def b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


CLEAN_OVPN = """client
dev tun
proto tcp
remote 133.218.182.13 1443
resolv-retry infinite
nobind
persist-key
persist-tun
cipher AES-128-CBC
auth SHA1
comp-lzo
<ca>
-----BEGIN CERTIFICATE-----
MIIBTESTCA1234567890
-----END CERTIFICATE-----
</ca>
<cert>
-----BEGIN CERTIFICATE-----
MIIBTESTCERT1234567890
-----END CERTIFICATE-----
</cert>
<key>
-----BEGIN PRIVATE KEY-----
MIIBSUPERSECRETKEY1234567890
-----END PRIVATE KEY-----
</key>
"""

CLEAN_KR_UDP_OVPN = """client
dev tun
proto udp
remote 121.135.42.10 1194
nobind
cipher AES-256-GCM
auth SHA256
<ca>
-----BEGIN CERTIFICATE-----
MIIBTESTCAKR1234567890
-----END CERTIFICATE-----
</ca>
<key>
-----BEGIN PRIVATE KEY-----
MIIBKRSECRETKEY987654321
-----END PRIVATE KEY-----
</key>
"""

RCE_OVPN = CLEAN_OVPN + '\nscript-security 2\nup "/bin/sh -c id"\n'
UNKNOWN_OVPN = CLEAN_OVPN + "\nweird-custom-hook foo\n"


def make_csv(rows):
    header = "*vpn_servers\n#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64\n"
    body = "\n".join(",".join(map(str, r)) for r in rows)
    return header + body + "\n*\n"


SAMPLE_CSV = make_csv(
    [
        # 1. Clean JP residential broadband (high speed)
        ("vpn-jp-home", "133.218.182.13", 950000, 32, 185000000, "Japan", "JP", 12, 9999, 100, 1000, "2weeks", "Home", "", b64(CLEAN_OVPN)),
        # 2. JP datacenter IP (should be rejected by IPQuery hosting=True)
        ("vpn-jp-dc", "45.76.210.5", 990000, 12, 300000000, "Japan", "JP", 50, 9999, 500, 5000, "2weeks", "Cloud", "", b64(CLEAN_OVPN.replace("133.218.182.13", "45.76.210.5"))),
        # 3. JP malicious .ovpn with script-security/up (must be rejected BEFORE metadata lookup!)
        ("vpn-jp-rce", "126.15.22.9", 980000, 20, 220000000, "Japan", "JP", 5, 9999, 50, 500, "2weeks", "Bad", "", b64(RCE_OVPN)),
        # 4. JP unknown directive .ovpn (rejected fail-closed)
        ("vpn-jp-unk", "126.15.22.10", 970000, 25, 210000000, "Japan", "JP", 5, 9999, 50, 500, "2weeks", "Bad", "", b64(UNKNOWN_OVPN)),
        # 5. JP public university relay PTR (rejected)
        ("public-vpn-99", "219.100.37.55", 940000, 18, 150000000, "Japan", "JP", 80, 9999, 800, 8000, "2weeks", "Uni", "", b64(CLEAN_OVPN.replace("133.218.182.13", "219.100.37.55"))),
        # 6. Clean KR residential broadband (UDP)
        ("vpn-kr-home", "121.135.42.10", 880000, 45, 92000000, "Korea Republic of", "KR", 10, 9999, 100, 1000, "2weeks", "HomeKR", "", b64(CLEAN_KR_UDP_OVPN)),
        # 7. Slow JP node below min-speed-mbps
        ("vpn-jp-slow", "126.15.22.11", 700000, 40, 2000000, "Japan", "JP", 2, 9999, 10, 100, "2weeks", "Slow", "", b64(CLEAN_OVPN.replace("133.218.182.13", "126.15.22.11"))),
    ]
)

FAKE_META = {
    "133.218.182.13": dict(countryCode="JP", isp="Internet Initiative Japan", org="IIJ", hosting=False, proxy=False, mobile=False, reverse="p1001-ipngn.tokyo.iij.ad.jp", **{"as": "AS2497"}),
    "45.76.210.5": dict(countryCode="JP", isp="Vultr Holdings", org="Choopa", hosting=True, proxy=False, mobile=False, reverse="45.76.210.5.vultrusercontent.com", **{"as": "AS20473"}),
    "219.100.37.55": dict(countryCode="JP", isp="SoftEther", org="Tsukuba", hosting=False, proxy=False, mobile=False, reverse="public-vpn-99.opengw.net", **{"as": "AS59103"}),
    "121.135.42.10": dict(countryCode="KR", isp="KT Corporation", org="KT", hosting=False, proxy=False, mobile=False, reverse="121-135-42-10.kornet.net", **{"as": "AS4766"}),
}


def cli(*args, stdin=""):
    stream = io.StringIO()
    with contextlib.redirect_stdout(stream), patch("sys.stdin", io.StringIO(stdin)):
        code = egress.main([*args, "--json"])
    return code, json.loads(stream.getvalue())


class TestVpnGateHarvestAndSub(unittest.TestCase):
    def test_harvest_screens_rce_datacenter_public_relay_and_keeps_jp_kr(self):
        looked_up = []

        def fake_lookup(ip, timeout=10):
            looked_up.append(ip)
            return FAKE_META[ip]

        with tempfile.TemporaryDirectory() as folder, patch.object(
            egress, "lookup_ip_metadata", side_effect=fake_lookup
        ):
            csv_path = Path(folder) / "vpngate.csv"
            csv_path.write_text(SAMPLE_CSV, encoding="utf-8")
            out_json = Path(folder) / "pool.json"

            code, r = cli(
                "vpngate",
                "harvest",
                "--csv-file",
                str(csv_path),
                "--countries",
                "JP,KR",
                "--per-country",
                "8",
                "--out-json",
                str(out_json),
            )
            self.assertEqual(code, 0)
            self.assertTrue(r["ok"])
            self.assertFalse(r["live_verified"])
            self.assertEqual(r["counts_by_country"], {"JP": 1, "KR": 1})
            self.assertEqual([c["ip"] for c in r["candidates"]], ["133.218.182.13", "121.135.42.10"])
            self.assertTrue(all(c["ptr_residential_match"] for c in r["candidates"]))
            # Malicious .ovpn nodes must be rejected BEFORE metadata lookups
            self.assertNotIn("126.15.22.9", looked_up)
            self.assertNotIn("126.15.22.10", looked_up)
            self.assertEqual(r["rejected_summary"].get("ovpn_audit_rejected"), 1)
            self.assertEqual(r["rejected_summary"].get("ovpn_unsupported_directive"), 1)
            self.assertEqual(r["rejected_summary"].get("hosting_flag"), 1)
            self.assertEqual(r["rejected_summary"].get("public_relay_ptr"), 1)
            self.assertEqual(r["rejected_summary"].get("below_min_speed"), 1)
            # Stdout JSON must redact private keys, while 0600 file stores full keys for build-sub
            self.assertNotIn("MIIBSUPERSECRETKEY1234567890", json.dumps(r))
            self.assertEqual(stat.S_IMODE(out_json.stat().st_mode), 0o600)
            self.assertIn("MIIBSUPERSECRETKEY1234567890", out_json.read_text(encoding="utf-8"))

    def test_build_sub_generates_mihomo_failover_groups_dialer_proxy_and_0600_file(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(
            egress, "lookup_ip_metadata", side_effect=lambda ip, timeout=10: FAKE_META[ip]
        ):
            csv_path = Path(folder) / "vpngate.csv"
            csv_path.write_text(SAMPLE_CSV, encoding="utf-8")
            pool_json = Path(folder) / "pool.json"
            sub_yaml = Path(folder) / "vpngate-jp-kr.yaml"

            code, _ = cli(
                "vpngate",
                "harvest",
                "--csv-file",
                str(csv_path),
                "--countries",
                "JP,KR",
                "--out-json",
                str(pool_json),
            )
            self.assertEqual(code, 0)

            # 1. Dry-run preview masks private keys and does not write the file
            code, preview = cli(
                "vpngate",
                "build-sub",
                "--from-json",
                str(pool_json),
                "--dialer-proxy",
                "MyAirport",
                "--dry-run",
            )
            self.assertEqual(code, 0)
            self.assertTrue(preview["dry_run"])
            self.assertNotIn("MIIBSUPERSECRETKEY1234567890", preview["yaml"])
            self.assertIn("<REDACTED>", preview["yaml"])
            self.assertIn('dialer-proxy: "MyAirport"', preview["yaml"])
            self.assertIn('name: "Residential-Failover"', preview["yaml"])
            self.assertIn("type: fallback", preview["yaml"])
            self.assertIn('name: "Residential-Auto"', preview["yaml"])
            self.assertIn("type: url-test", preview["yaml"])
            self.assertIn('name: "JP-Residential"', preview["yaml"])
            self.assertIn('name: "KR-Residential"', preview["yaml"])

            # 2. Live --out writes full private keys to a 0600 file and never prints keys to stdout
            code, written = cli(
                "vpngate",
                "build-sub",
                "--from-json",
                str(pool_json),
                "--dialer-proxy",
                "MyAirport",
                "--full-config",
                "--out",
                str(sub_yaml),
            )
            self.assertEqual(code, 0)
            self.assertNotIn("MIIBSUPERSECRETKEY1234567890", json.dumps(written))
            self.assertEqual(stat.S_IMODE(sub_yaml.stat().st_mode), 0o600)
            content = sub_yaml.read_text(encoding="utf-8")
            self.assertIn("MIIBSUPERSECRETKEY1234567890", content)
            self.assertIn("MIIBKRSECRETKEY987654321", content)
            self.assertIn("mixed-port: 7890", content)
            self.assertIn("MATCH,Residential-Pin", content)

            # 3. No-clobber: refusing to overwrite an existing subscription file
            code_dup, _ = cli(
                "vpngate",
                "build-sub",
                "--from-json",
                str(pool_json),
                "--out",
                str(sub_yaml),
            )
            self.assertEqual(code_dup, 1)

    def test_proto_filter_tcp_only_and_loopback_feed_fetch(self):
        class CSVHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                data = SAMPLE_CSV.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), CSVHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with patch.object(
                egress, "lookup_ip_metadata", side_effect=lambda ip, timeout=10: FAKE_META[ip]
            ):
                code, r = cli(
                    "vpngate",
                    "harvest",
                    "--feed-url",
                    f"http://127.0.0.1:{port}/api/iphone/",
                    "--countries",
                    "JP,KR",
                    "--proto",
                    "tcp",
                )
            self.assertEqual(code, 0)
            # KR candidate is UDP so TCP-only filter keeps only JP
            self.assertEqual(r["counts_by_country"], {"JP": 1, "KR": 0})
            self.assertEqual(r["rejected_summary"].get("proto_filtered"), 1)
        finally:
            server.shutdown()
            server.server_close()

    def test_rejects_plain_http_remote_feed_and_invalid_countries(self):
        code_http, _ = cli("vpngate", "harvest", "--feed-url", "http://example.org/api/iphone/")
        self.assertEqual(code_http, 2)
        code_cc, _ = cli("vpngate", "harvest", "--countries", "JAPAN")
        self.assertEqual(code_cc, 2)
        code_stdin, _ = cli("vpngate", "harvest", "--proxy-stdin", "--proxy-user-stdin", stdin="http://127.0.0.1:7890")
        self.assertEqual(code_stdin, 2)


if __name__ == "__main__":
    unittest.main()
