from __future__ import annotations

import base64
import hashlib
from http.client import HTTPConnection
from threading import Thread
import time
import unittest
import yaml

from deployment.hkg import unified_sub_service as sub


def _sample_profiles(token: str = "test-token") -> dict:
    def pair(prefix: str, host: str) -> list[dict]:
        return [
            {
                "name": f"{prefix}·稳连",
                "type": "vless",
                "server": host,
                "port": 9445,
                "uuid": "00000000-0000-4000-8000-000000000001",
                "servername": host,
                "flow": "xtls-rprx-vision",
                "client-fingerprint": "chrome",
                "reality-opts": {"public-key": "test_pbk", "short-id": "01234567"},
                "udp": True,
            },
            {
                "name": f"{prefix}·高速",
                "type": "hysteria2",
                "server": host,
                "port": 8445,
                "ports": "30001-40000",
                "password": "test_hy2_password",
                "sni": host,
                "up": "25 Mbps",
                "down": "100 Mbps",
                "udp": True,
            },
        ]

    return {
        "token_sha256": hashlib.sha256(token.encode("utf-8")).hexdigest(),
        "hosts": {
            "sgconnect.example.com": "203.0.113.40",
            "jpconnect.example.com": "203.0.113.30",
        },
        "sg_normal": pair("新加坡", "sgconnect.example.com"),
        "jp_normal": pair("东京", "jpconnect.example.com"),
        "de_normal": pair("德国", "deconnect.example.com"),
        "la_normal": pair("洛杉矶", "laconnect.example.com"),
    }


class UnifiedSubNamingTests(unittest.TestCase):
    def test_chinese_group_and_node_names_match_across_clash_and_shadowrocket(self) -> None:
        profiles = _sample_profiles()
        red = [
            {
                "name": "外部-新加坡",
                "type": "trojan",
                "server": "sg.example.com",
                "port": 443,
                "password": "secret",
                "sni": "sg.example.com",
            }
        ]
        clash = sub.build_clash_config(profiles, red)
        groups = {g["name"]: g["proxies"] for g in clash["proxy-groups"]}

        expected_main = [
            "♻️ 自动最快",
            "🇸🇬 新加坡",
            "🇯🇵 东京",
            "🇩🇪 德国 · 法兰克福",
            "🇺🇸 美西 · 洛杉矶",
        ]
        self.assertEqual(groups["🚀 节点选择"], expected_main)
        self.assertEqual(groups["🇸🇬 新加坡"], ["新加坡·稳连", "新加坡·高速"])
        self.assertEqual(groups["🇯🇵 东京"], ["东京·稳连", "东京·高速"])
        self.assertEqual(groups["🇩🇪 德国 · 法兰克福"], ["德国·稳连", "德国·高速"])
        self.assertEqual(groups["🇺🇸 美西 · 洛杉矶"], ["洛杉矶·稳连", "洛杉矶·高速"])
        self.assertNotIn("⚡ 自家最快", groups)
        self.assertNotIn("🍀 外部备用", groups)
        self.assertNotIn("外部-新加坡", [p["name"] for p in clash["proxies"]])
        self.assertEqual(
            groups["♻️ 自动最快"],
            [
                "新加坡·稳连",
                "新加坡·高速",
                "东京·稳连",
                "东京·高速",
                "德国·稳连",
                "德国·高速",
                "洛杉矶·稳连",
                "洛杉矶·高速",
            ],
        )

        sr_text = sub.build_shadowrocket_conf(
            profiles, red, "https://laconnect.example.com/s/test-token.conf"
        )
        for node_name in groups["♻️ 自动最快"]:
            self.assertIn(f"\n{node_name} = ", sr_text)
        self.assertIn(
            "🚀 节点选择 = select," + ",".join(expected_main),
            sr_text,
        )
        self.assertNotIn("⚡ 自家最快", sr_text)
        self.assertNotIn("🍀 外部备用", sr_text)
        self.assertNotIn("外部-新加坡", sr_text)
        self.assertIn(
            "♻️ 自动最快 = url-test," + ",".join(groups["♻️ 自动最快"]) + f",url={sub.PROBE},interval=600,tolerance=80",
            sr_text,
        )
        self.assertNotIn("♻️ 自动最快 = fallback,", sr_text)

    def test_profile_title_header_is_base64_utf8_and_legacy_path_stays_compatible(self) -> None:
        profiles = _sample_profiles("tok123")

        class DummyTraffic:
            def usage(self):
                return (1700000000, 1024, 2048)

        handler = sub.make_handler(profiles, DummyTraffic())
        server = sub.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            conn = HTTPConnection("127.0.0.1", server.server_port, timeout=5)
            try:
                conn.request(
                    "GET",
                    "/s/tok123/HKG-DE-LA.yaml",
                    headers={"Host": "laconnect.example.com", "User-Agent": "clash-verge/2.0"},
                )
                resp = conn.getresponse()
                body = resp.read()
                self.assertEqual(resp.status, 200)
                title_hdr = resp.getheader("Profile-Title") or ""
                self.assertTrue(title_hdr.startswith("base64:"))
                decoded = base64.b64decode(title_hdr.split("base64:", 1)[1]).decode("utf-8")
                self.assertEqual(decoded, "多地区订阅")
                parsed = yaml.safe_load(body)
                self.assertEqual(parsed["proxy-groups"][0]["name"], "🚀 节点选择")
            finally:
                conn.close()
        finally:
            server.shutdown()
            server.server_close()
            time.sleep(0.05)

    def test_sniffer_override_destination_and_local_routing(self) -> None:
        profiles = _sample_profiles()
        clash = sub.build_clash_config(profiles, [])
        self.assertTrue(clash["sniffer"]["enable"])
        self.assertTrue(clash["sniffer"]["override-destination"])
        self.assertIn("+.push.apple.com", clash["sniffer"]["skip-domain"])
        sr = sub.build_shadowrocket_conf(profiles, [], "https://laconnect.example.com/s/test-token.conf")
        for domain in ("local", "lan", "home.arpa"):
            self.assertIn(f"DOMAIN-SUFFIX,{domain},DIRECT", clash["rules"])
            self.assertIn(f"DOMAIN-SUFFIX,{domain},DIRECT", sr)
            self.assertEqual(clash["dns"]["nameserver-policy"]["+." + domain], ["system"])
        for host in ("chrome.cloudflare-dns.com", "mozilla.cloudflare-dns.com"):
            self.assertIn(f"DOMAIN,{host},REJECT", clash["rules"])
            self.assertIn(f"DOMAIN,{host},REJECT", sr)

    def test_ai_media_groups_failover_tun_ipv6_tailscale_and_etag(self) -> None:
        profiles = _sample_profiles("tok-batch2")
        red = [
            {
                "name": "外部-新加坡",
                "type": "trojan",
                "server": "sg.example.com",
                "port": 443,
                "password": "secret",
                "sni": "sg.example.com",
            }
        ]
        clash = sub.build_clash_config(profiles, red)
        groups_by_name = {g["name"]: g for g in clash["proxy-groups"]}

        # AI group: non-EU JP -> SG -> US default order; DE manual only (no 外部备用)
        self.assertEqual(
            groups_by_name["🤖 AI 服务"]["proxies"],
            ["🇯🇵 东京", "🇸🇬 新加坡", "🇺🇸 美西 · 洛杉矶", "🇩🇪 德国 · 法兰克福"],
        )
        # Media & Downloads group: unlimited LA -> DE first; SG/JP manual fallback (no 外部备用)
        self.assertEqual(
            groups_by_name["🎬 媒体与下载"]["proxies"],
            ["🇺🇸 美西 · 洛杉矶", "🇩🇪 德国 · 法兰克福", "🇸🇬 新加坡", "🇯🇵 东京"],
        )

        # Dual-region fallback: AI still defaults to non-EU US before DE
        dual_profiles = {k: v for k, v in profiles.items() if k not in ("sg_normal", "jp_normal", "hosts")}
        dual_clash = sub.build_clash_config(dual_profiles, [])
        dual_groups = {g["name"]: g["proxies"] for g in dual_clash["proxy-groups"]}
        self.assertEqual(dual_groups["🤖 AI 服务"], ["🇺🇸 美西 · 洛杉矶", "🇩🇪 德国 · 法兰克福"])
        self.assertEqual(dual_groups["🎬 媒体与下载"], ["🇺🇸 美西 · 洛杉矶", "🇩🇪 德国 · 法兰克福"])

        # Stabilized single-layer url-test (interval=600, tolerance=80, lazy=True) with zero nested auto group
        for name in ("🇸🇬 新加坡", "🇯🇵 东京", "🇩🇪 德国 · 法兰克福", "🇺🇸 美西 · 洛杉矶", "♻️ 自动最快"):
            grp = groups_by_name[name]
            self.assertEqual(grp["type"], "url-test")
            self.assertEqual(grp["interval"], 600)
            self.assertEqual(grp["tolerance"], 80)
            self.assertIs(grp["lazy"], True)
        self.assertIs(groups_by_name["♻️ 自动最快"].get("hidden"), True)
        self.assertNotIn("⚡ 自家最快", groups_by_name)
        self.assertNotIn("🍀 外部备用", groups_by_name)

        # Clash TUN mixed stack, Tailscale 100.64.0.0/10 exclude, IPv6 private DIRECT, TFO off
        self.assertEqual(clash["tun"]["stack"], "mixed")
        self.assertIn("100.64.0.0/10", clash["tun"]["route-exclude-address"])
        for cidr6 in ("::1/128", "fc00::/7", "fe80::/10"):
            self.assertIn(f"IP-CIDR6,{cidr6},DIRECT,no-resolve", clash["rules"])
        for node in clash["proxies"]:
            if node["type"] in ("vless", "trojan"):
                self.assertNotIn("tfo", node)
        for domain in ("openai.com", "claude.ai", "gemini.google.com", "labs.google", "antigravity.google", "githubcopilot.com"):
            self.assertIn(f"DOMAIN-SUFFIX,{domain},🤖 AI 服务", clash["rules"])
        for domain in ("googlevideo.com", "youtube.com", "huggingface.co", "cdn-lfs.huggingface.co", "registry-1.docker.io", "ghcr.io"):
            self.assertIn(f"DOMAIN-SUFFIX,{domain},🎬 媒体与下载", clash["rules"])

        # Shadowrocket parity & strict zero 100.64.0.0/10
        sr_text = sub.build_shadowrocket_conf(
            profiles, red, "https://laconnect.example.com/s/tok-batch2.conf"
        )
        self.assertNotIn("100.64.0.0/10", sr_text)
        self.assertIn(
            "🤖 AI 服务 = select,🇯🇵 东京,🇸🇬 新加坡,🇺🇸 美西 · 洛杉矶,🇩🇪 德国 · 法兰克福\n",
            sr_text,
        )
        self.assertIn(
            "🎬 媒体与下载 = select,🇺🇸 美西 · 洛杉矶,🇩🇪 德国 · 法兰克福,🇸🇬 新加坡,🇯🇵 东京\n",
            sr_text,
        )
        self.assertNotIn("🍀 外部备用", sr_text)
        self.assertIn("interval=600,tolerance=80", sr_text)
        self.assertNotIn("interval=300,tolerance=30", sr_text)
        self.assertIn("DOMAIN-SUFFIX,openai.com,🤖 AI 服务", sr_text)
        self.assertIn("DOMAIN-SUFFIX,googlevideo.com,🎬 媒体与下载", sr_text)

        # HTTP ETag / 304 Not Modified on /rules/china-domains.list & DE SR mirror on install page
        class DummyTraffic:
            def usage(self):
                return (1700000000, 1024, 2048)

        handler = sub.make_handler(profiles, DummyTraffic())
        server = sub.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            conn = HTTPConnection("127.0.0.1", server.server_port, timeout=5)
            try:
                conn.request(
                    "GET",
                    "/s/tok-batch2/rules/china-domains.list",
                    headers={"Host": "laconnect.example.com"},
                )
                resp = conn.getresponse()
                body = resp.read()
                self.assertEqual(resp.status, 200)
                etag = resp.getheader("ETag")
                self.assertTrue(etag and etag.startswith('"') and etag.endswith('"'))
                self.assertEqual(resp.getheader("Cache-Control"), "no-store")
                self.assertNotIn(b"openai.com", body)
                self.assertNotIn(b"youtube.com", body)

                for inm in (etag, f"W/{etag}", f'"other", {etag}'):
                    conn.request(
                        "GET",
                        "/s/tok-batch2/rules/china-domains.list",
                        headers={"Host": "laconnect.example.com", "If-None-Match": inm},
                    )
                    r304 = conn.getresponse()
                    self.assertEqual(r304.status, 304)
                    self.assertEqual(r304.getheader("ETag"), etag)
                    self.assertEqual(r304.getheader("Cache-Control"), "no-store")
                    self.assertEqual(r304.read(), b"")

                conn.request(
                    "GET",
                    "/s/tok-batch2/HKG-DE-LA.yaml?format=install",
                    headers={"Host": "laconnect.example.com"},
                )
                r_html = conn.getresponse()
                html_body = r_html.read().decode("utf-8")
                self.assertEqual(r_html.status, 200)
                self.assertIn("https://deconnect.example.com/s/tok-batch2.conf", html_body)
                self.assertIn("shadowrocket://config/add/https://deconnect.example.com/s/tok-batch2.conf", html_body)
            finally:
                conn.close()
        finally:
            server.shutdown()
            server.server_close()
            time.sleep(0.05)

    def test_extra_https_proxy_rendered_in_clash_and_shadowrocket_without_auto_pool(self) -> None:
        profiles = _sample_profiles("tok-extra")
        profiles["extra_proxies"] = [
            {
                "name": "🇺🇸 美国 · AT&T 净链",
                "type": "http",
                "server": "extra.example.com",
                "port": 8443,
                "username": "demo_user",
                "password": "demo_pass",
                "tls": True,
                "sni": "extra.example.com",
                "skip-cert-verify": False,
            }
        ]
        clash = sub.build_clash_config(profiles, [])
        groups = {g["name"]: g["proxies"] for g in clash["proxy-groups"]}
        node_names = [p["name"] for p in clash["proxies"]]

        self.assertIn("🇺🇸 美国 · AT&T 净链", node_names)
        self.assertIn("🇺🇸 美国 · AT&T 净链", groups["🚀 节点选择"])
        self.assertIn("🇺🇸 美国 · AT&T 净链", groups["🤖 AI 服务"])
        self.assertNotIn("🇺🇸 美国 · AT&T 净链", groups["♻️ 自动最快"])
        self.assertNotIn("🇺🇸 美国 · AT&T 净链", groups["🎬 媒体与下载"])
        self.assertIn("DOMAIN,extra.example.com,DIRECT", clash["rules"])
        self.assertEqual(clash["dns"]["nameserver-policy"]["extra.example.com"], list(sub.DOMESTIC_DOH))
        self.assertIn("extra.example.com", clash["dns"]["fake-ip-filter"])
        self.assertNotIn("extra.example.com", clash["hosts"])

        sr_text = sub.build_shadowrocket_conf(
            profiles, [], "https://laconnect.example.com/s/tok-extra.conf"
        )
        self.assertIn(
            "\n🇺🇸 美国 · AT&T 净链 = https,extra.example.com,8443,demo_user,demo_pass,sni=extra.example.com,allowInsecure=0",
            sr_text,
        )
        self.assertIn("🇺🇸 美西 · 洛杉矶,🇺🇸 美国 · AT&T 净链", sr_text)
        self.assertNotIn("🇺🇸 美国 · AT&T 净链,新加坡·稳连", sr_text)
        self.assertIn("DOMAIN,extra.example.com,DIRECT", sr_text)
        self.assertIn("extra.example.com", sr_text.split("always-real-ip =", 1)[1].split("\n", 1)[0])
        self.assertNotIn("100.64.0.0/10", sr_text)


if __name__ == "__main__":
    unittest.main()
