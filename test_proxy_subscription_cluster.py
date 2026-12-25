from __future__ import annotations

from copy import deepcopy
import hashlib
import http.client
import inspect
import io
import json
import os
from pathlib import Path
from types import SimpleNamespace
import shutil
import sqlite3
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from unittest.mock import patch

import yaml
from deployment.hkg import unified_sub_service as sub
from test_unified_sub_naming import _sample_profiles


def profile(four=True):
    data = _sample_profiles()
    data.pop("sg_normal")
    data["hosts"].pop("sgconnect.example.com")
    if four:
        data["kr_normal"] = json.loads(json.dumps(data["jp_normal"], ensure_ascii=False)
                                      .replace("jpconnect", "krconnect").replace("东京", "首尔"))
        data["hosts"]["krconnect.example.com"] = "203.0.113.50"
    else:
        data.pop("jp_normal")
        data["hosts"].pop("jpconnect.example.com")
    return data


class Fixture(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)


class ShadowrocketTests(Fixture):
    def test_vless_flow_mapping_and_trojan_no_fast_open(self):
        self.assertEqual(sub.SR_VLESS_FLOW_MAP, {"xtls-rprx-direct": "1", "xtls-rprx-vision": "2"})
        base_vless = deepcopy(profile(False)["la_normal"][0])
        base_vless.pop("udp", None)

        vision_line = sub.shadowrocket_node(dict(base_vless, flow="xtls-rprx-vision"))
        self.assertIn(",xtls=2,", vision_line)
        self.assertTrue(vision_line.endswith(",allowInsecure=0,udp=1"))
        for forbidden in ("flow=", "public-key=", "short-id=", "fast-open=true"):
            self.assertNotIn(forbidden, vision_line)

        direct_line = sub.shadowrocket_node(dict(base_vless, flow="xtls-rprx-direct", udp=False))
        self.assertIn(",xtls=1,", direct_line)
        self.assertTrue(direct_line.endswith(",allowInsecure=0,udp=0"))
        self.assertNotIn("flow=", direct_line)

        for empty_flow in ("", None):
            no_flow_line = sub.shadowrocket_node(dict(base_vless, flow=empty_flow))
            self.assertNotIn("xtls=", no_flow_line)
            self.assertNotIn("flow=", no_flow_line)
        omitted_flow = deepcopy(base_vless)
        omitted_flow.pop("flow", None)
        self.assertNotIn("xtls=", sub.shadowrocket_node(omitted_flow))

        for unknown_flow in ("xtls-rprx-vision-udp443", "xtls-rprx-splice", "vision", "   ", 123):
            with self.subTest(flow=unknown_flow):
                with self.assertRaisesRegex(ValueError, "unsupported Shadowrocket VLESS flow"):
                    sub.shadowrocket_node(dict(base_vless, flow=unknown_flow))

        trojan_node = {
            "name": "外部-美国",
            "type": "trojan",
            "server": "trojan.example",
            "port": 443,
            "password": "secret",
            "sni": "trojan.example",
            "alpn": ["h2"],
        }
        trojan_line = sub.shadowrocket_node(trojan_node)
        self.assertNotIn("fast-open=true", trojan_line)
        self.assertIn(",alpn=h2,allowInsecure=0,udp=0", trojan_line)
        self.assertTrue(sub.shadowrocket_node(dict(trojan_node, udp=True)).endswith(",udp=1"))

        fake_red = SimpleNamespace(get=lambda: {"selected": trojan_node})
        red_clash = sub.red_nodes_from_source(fake_red)
        self.assertFalse(red_clash[0].get("tfo"))
        clash_cfg = sub.build_clash_config(profile(False), red_clash)
        for n in clash_cfg["proxies"]:
            if n["type"] in ("vless", "trojan"):
                self.assertFalse(n.get("tfo"))

    def test_general_dns_deadlock_wechat_and_tailscale_protection(self):
        p = profile(True)
        managed_url = "https://laconnect.example.com/s/tok123.conf"
        sr = sub.build_shadowrocket_conf(p, [], managed_url)
        lines = sr.splitlines()
        gen_start = lines.index("[General]") + 1
        gen_end = lines.index("", gen_start)
        general = dict(line.split(" = ", 1) for line in lines[gen_start:gen_end])

        self.assertEqual(general["update-url"], managed_url)
        self.assertEqual(general["bypass-system"], "true")
        self.assertEqual(
            general["skip-proxy"],
            "localhost, *.local, 127.0.0.1, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, "
            "captive.apple.com, *.ls.apple.com",
        )
        self.assertEqual(general["ipv6"], "false")
        self.assertEqual(general["prefer-ipv6"], "false")
        self.assertEqual(general["dns-server"], ", ".join(sub.SR_DNS_SERVERS))
        self.assertEqual(general["direct-dns-server"], general["dns-server"])
        self.assertIn("system", general["proxy-dns-server"])
        self.assertEqual(general["fallback-dns-server"], "system")
        self.assertNotIn("#proxy=", general["fallback-dns-server"])
        self.assertNotIn(sub.G_MAIN, general["fallback-dns-server"])
        self.assertEqual(general["dns-direct-system"], "true")
        self.assertEqual(general["dns-fallback-system"], "true")
        self.assertEqual(general["dns-direct-fallback-proxy"], "false")
        self.assertNotIn("hijack-dns", general)
        self.assertEqual(general["udp-policy-not-supported-behaviour"], "DIRECT")
        self.assertEqual(general["private-ip-answer"], "true")

        for key in ("skip-proxy", "tun-excluded-routes"):
            items = [x.strip() for x in general[key].split(",") if x.strip()]
            self.assertNotIn("100.64.0.0/10", items)
            self.assertEqual(len(items), len(set(items)))
        self.assertNotIn("100.64.0.0/10", sr)

        real_ip = [x.strip() for x in general["always-real-ip"].split(",") if x.strip()]
        self.assertEqual(len(real_ip), len(set(real_ip)))
        self.assertEqual(real_ip[:2], ["jpconnect.example.com", "krconnect.example.com"])
        for required in (
            "laconnect.example.com", "deconnect.example.com",
            "*.lan", "*.local", "*.localdomain", "*.home.arpa", "localhost",
            "localhost.ptlogin2.qq.com", "*.msftconnecttest.com", "*.msftncsi.com",
            "captive.apple.com", "connectivitycheck.gstatic.com",
            "*.ntp.org", "*.pool.ntp.org", "time.apple.com", "time.windows.com",
            "*.push.apple.com", "stun.l.google.com", "stun.voip.blackberry.com",
            "global.stun.twilio.com", "stun.cloudflare.com",
            "*.cn", "*.qq.com", "*.weixin.qq.com", "*.wechat.com",
            "*.servicewechat.com", "*.tenpay.com", "*.wechatpay.com",
            "*.qpic.cn", "*.qlogo.cn",
        ):
            self.assertIn(required, real_ip)

    def test_sync_domestic_suffixes_rule_order_and_managed_url_edges(self):
        self.assertIn("home.arpa", sub.DIRECT_SUFFIXES)
        p = profile(True)
        cfg = sub.build_clash_config(p, [])
        self.assertIn("DOMAIN-SUFFIX,home.arpa,DIRECT", cfg["rules"])
        self.assertEqual(cfg["dns"]["nameserver-policy"]["+.home.arpa"], ["system"])
        self.assertIn("+.home.arpa", cfg["dns"]["fake-ip-filter"])

        required_domestic = {
            "servicewechat.com", "tenpay.com", "wechatpay.com", "weixin.com",
            "weixinbridge.com", "weixinsxy.com", "wechatlegal.net", "wechatos.net",
            "iot-tencent.com", "qpic.cn", "qlogo.cn", "tencent-cloud.net",
            "tencentyun.com", "tencentcloudapi.com", "qcloudimg.com",
            "cdntips.com", "cdntips.net", "dnsv1.com",
            "guahao.com", "91160.com", "haodf.com", "dxy.com", "wedoctor.com", "jdhealth.com",
            "95516.com", "unionpay.com", "cmbchina.com", "ccb.com", "abchina.com", "jdpay.com",
            "huaweicloud.com", "myhuaweicloud.com", "baidubce.com", "bcebos.com",
            "qiniucdn.com", "clouddn.com", "qbox.me", "upyun.com", "upaiyun.com",
        }
        self.assertGreater(len(sub.DOMESTIC_SUFFIXES), 75)
        self.assertEqual(len(sub.DOMESTIC_SUFFIXES), len(set(sub.DOMESTIC_SUFFIXES)))
        self.assertTrue(required_domestic <= set(sub.DOMESTIC_SUFFIXES))
        for other in (sub.APPLE_PROXY_SUFFIXES, sub.SR_AD_SUFFIXES, sub.SR_LEAK_CHECK_SUFFIXES, sub.DIRECT_SUFFIXES):
            self.assertFalse(set(sub.DOMESTIC_SUFFIXES) & set(other))

        sr = sub.build_shadowrocket_conf(p, [], "https://laconnect.example.com/s/tok996.conf")
        rules = [line for line in sr.splitlines()[sr.splitlines().index("[Rule]") + 1:] if line]
        expected_dset = "DOMAIN-SET,https://laconnect.example.com/s/tok996/rules/china-domains.list,DIRECT"
        ordered_anchors = [
            "DOMAIN,laconnect.example.com,DIRECT",
            "DOMAIN-SUFFIX,home.arpa,DIRECT",
            "DOMAIN,iosapps.itunes.apple.com,DIRECT",
            f"DOMAIN-SUFFIX,apps.apple.com,{sub.G_MAIN}",
            "DOMAIN-SUFFIX,icloud.com,DIRECT",
            f"DOMAIN-SUFFIX,browserleaks.com,{sub.G_MAIN}",
            f"DOMAIN-SUFFIX,ipleak.net,{sub.G_MAIN}",
            f"DOMAIN-SUFFIX,doubleclick.net,{sub.G_ADS}",
            "DOMAIN-SUFFIX,servicewechat.com,DIRECT",
            "DOMAIN-SUFFIX,guahao.com,DIRECT",
            "DOMAIN-SUFFIX,cn,DIRECT",
            expected_dset,
            "IP-CIDR,192.0.2.10/32,DIRECT,no-resolve",
            "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
            "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
            "GEOIP,CN,DIRECT",
            f"FINAL,{sub.G_MAIN}",
        ]
        indices = [rules.index(anchor) for anchor in ordered_anchors]
        self.assertEqual(indices, sorted(indices))
        self.assertNotIn("IP-CIDR,100.64.0.0/10,DIRECT,no-resolve", rules)

        # managed_url with ?query, #fragment, plain path, trailing slash
        for raw_url, expected_rule in (
            ("https://laconnect.example.com/s/tok996.conf?v=1", expected_dset),
            ("https://laconnect.example.com/s/tok996.conf#frag", expected_dset),
            ("https://laconnect.example.com/s/tok996.conf?v=1#frag", expected_dset),
            ("http://127.0.0.1:18082/s/plain", "DOMAIN-SET,http://127.0.0.1:18082/s/plain/rules/china-domains.list,DIRECT"),
            ("https://localhost/", "DOMAIN-SET,https://localhost/rules/china-domains.list,DIRECT"),
        ):
            with self.subTest(managed_url=raw_url):
                rendered_sr = sub.build_shadowrocket_conf(p, [], raw_url)
                self.assertIn(expected_rule, rendered_sr.splitlines())

        # Invalid / empty-host / comma / control-char / sentinel managed_url must safely omit DOMAIN-SET
        for bad_url in (
            "url",
            "",
            "shadowrocket://local",
            "https://",
            "https:///s/tok.conf",
            "https://:443/s/tok.conf",
            "https://?v=1",
            "https://laconnect.example.com/s/a,b.conf",
            "https://laconnect.example.com/s/a b.conf",
            "https://laconnect.example.com/s/a\nb.conf",
            "https://laconnect.example.com/s/a\x00b.conf",
        ):
            with self.subTest(bad_url=bad_url):
                sr_no_dset = sub.build_shadowrocket_conf(p, [], bad_url)
                self.assertFalse(any(line.startswith("DOMAIN-SET,") for line in sr_no_dset.splitlines()))

    def test_china_domain_cache_sanitization_hardening_and_concurrency(self):
        from threading import Barrier, Event, Thread
        import typing
        # Python 3.9 reflection safety (no PEP 604 X | Y runtime issues)
        self.assertTrue(typing.get_type_hints(sub.sanitize_china_domains))
        self.assertTrue(typing.get_type_hints(sub.ChinaDomainCache.__init__))

        valid_entries = [f".dom{i}.example.com" for i in range(1005)]
        raw_upstream = "\ufeff" + "\n".join([
            "# NAME: ChinaMaxNoIP",
            "",
            "  .GUAHAO.COM  ",
            ".guahao.com",
            "91160.com",
            ".doubleclick.net",
            "stats.g.doubleclick.net",
            "notdoubleclick.net",
            ".browserleaks.com",
            "sub.browserleaks.com",
            "ipleak.net",
            ".apps.apple.com",
            "itunes.apple.com",
            "ad.qq.com",
            "sub.ad.qq.com",
            ".qq.com",
            ".weixin.qq.com",
            ".servicewechat.com",
            *valid_entries,
        ]) + "\r\n"
        cleaned_list = sub.sanitize_china_domains(raw_upstream)
        self.assertIn(".guahao.com", cleaned_list)
        self.assertEqual(cleaned_list.count(".guahao.com"), 1)
        self.assertIn("91160.com", cleaned_list)
        self.assertIn("notdoubleclick.net", cleaned_list)
        self.assertIn(".qq.com", cleaned_list)
        self.assertIn(".weixin.qq.com", cleaned_list)
        self.assertIn(".servicewechat.com", cleaned_list)
        for stripped in (".doubleclick.net", "stats.g.doubleclick.net", ".browserleaks.com",
                         "sub.browserleaks.com", "ipleak.net", ".apps.apple.com",
                         "itunes.apple.com", "ad.qq.com", "sub.ad.qq.com"):
            self.assertNotIn(stripped, cleaned_list)
        self.assertFalse(any(line.startswith("#") for line in cleaned_list))
        # Direct BOM-prefixed string with min_entries=1 succeeds
        self.assertEqual(sub.sanitize_china_domains("\ufeff# comment\n.servicewechat.com\n", min_entries=1), [".servicewechat.com"])

        # Reject numeric TLD, BSD/iOS inet_aton forms, #! directive, \u2028/\u2029, injections, control chars, truncation
        base_1005 = "\n".join(valid_entries) + "\n"
        for bad_payload in (
            base_1005 + "foo.123\n",
            base_1005 + "127.1\n",
            base_1005 + "192.168.01.1\n",
            base_1005 + ".10.0.1\n",
            base_1005 + "1.2.3.999\n",
            base_1005 + "192.0.2.45\n",
            base_1005 + ".127.0.0.1\n",
            "#!MANAGED-CONFIG https://evil.example/a.conf\n" + base_1005,
            base_1005 + "a.com\u2028b.com\n",
            base_1005 + "# note\u2029FINAL,DIRECT\n",
            base_1005 + "DOMAIN-KEYWORD,stripe,DIRECT\n",
            base_1005 + "USER-AGENT,TikTok*,DIRECT\n",
            base_1005 + "evil.com,DIRECT\n",
            base_1005 + "evil.com # inline\n",
            base_1005 + "[Rule]\n",
            base_1005 + "<html>error</html>\n",
            base_1005 + "localhost\n",
            base_1005 + "-bad.com\n",
            base_1005 + "bad..com\n",
            base_1005 + "evil.com\rinjected.com\n",
            base_1005 + "evil\x00.com\n",
            base_1005 + ("a" * 52 + ".") * 5 + "com\n",
            "\n".join(valid_entries[:999]) + "\n",
        ):
            with self.subTest(snippet=bad_payload[-40:]):
                with self.assertRaises(ValueError):
                    sub.sanitize_china_domains(bad_payload)

        # 1. Truncated 1-line disk cache must be REJECTED (<1000), fall back to 86 builtin domains, and trigger self-heal
        trunc_path = self.root / "trunc.list"
        trunc_path.write_text(".only-one-truncated.com\n", encoding="utf-8")
        heal_event = Event()
        heal_calls = []

        def heal_fetcher(url, timeout, max_bytes):
            heal_calls.append(1)
            heal_event.set()
            return raw_upstream.encode("utf-8")

        trunc_cache = sub.ChinaDomainCache(trunc_path, fetcher=heal_fetcher)
        initial_body = trunc_cache.get_bytes()
        self.assertIn(b".servicewechat.com\n", initial_body)
        self.assertNotIn(b".only-one-truncated.com\n", initial_body)
        self.assertTrue(heal_event.wait(timeout=2))
        deadline = time.monotonic() + 3
        while trunc_cache._refreshing and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(len(heal_calls), 1)
        self.assertIn(b".dom1004.example.com\n", trunc_cache.get_bytes())

        # 2. Cold start non-blocking + 16-thread Barrier concurrency (single fetch)
        gate = Event()
        started = Event()
        calls = []

        def slow_fetcher(url, timeout, max_bytes):
            calls.append((url, timeout, max_bytes))
            started.set()
            gate.wait(timeout=5)
            return raw_upstream.encode("utf-8")

        cache_path = self.root / "state" / "sr-china-domains.list"
        t0 = time.monotonic()
        cache = sub.ChinaDomainCache(cache_path, fetcher=slow_fetcher)
        cold_bytes = cache.get_bytes()
        self.assertLess(time.monotonic() - t0, 0.5)
        self.assertIn(b".servicewechat.com\n", cold_bytes)
        self.assertNotIn(b"doubleclick.net", cold_bytes)
        self.assertTrue(started.wait(timeout=2))

        barrier = Barrier(16)
        results = []
        def worker():
            barrier.wait(timeout=2)
            results.append(cache.get_bytes())
        threads = [Thread(target=worker) for _ in range(16)]
        for th in threads:
            th.start()
        for th in threads:
            th.join(timeout=2)
        self.assertEqual(len(results), 16)
        self.assertEqual(len(calls), 1)

        gate.set()
        deadline = time.monotonic() + 3
        while cache._refreshing and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertFalse(cache._refreshing)
        self.assertTrue(cache_path.is_file())
        self.assertEqual(stat.S_IMODE(cache_path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(cache_path.parent.stat().st_mode), 0o700)
        self.assertEqual(list(cache_path.parent.glob("*.tmp")), [])
        warm_bytes = cache.get_bytes()
        self.assertIn(b".dom1004.example.com\n", warm_bytes)

        # 3. Disk st_mtime_ns hot-reload: valid update loads into memory; deletion or truncation NEVER wipes valid memory
        hot_entries = "\n".join(f".hot{i}.example.com" for i in range(1008)) + "\n"
        hot_tmp = self.root / "state" / ".hot-swap"
        hot_tmp.write_text(hot_entries, encoding="utf-8")
        future_t = time.time() + 1.0
        os.utime(hot_tmp, (future_t - 2.0, future_t - 2.0))
        os.replace(hot_tmp, cache_path)
        hot_bytes = cache.get_bytes()
        self.assertIn(b".hot1007.example.com\n", hot_bytes)

        # Truncate disk file while in retry backoff -> memory MUST retain 1008 valid entries
        cache._retry_after = time.time() + 600
        cache_path.write_text(".truncated-after-load.com\n", encoding="utf-8")
        self.assertEqual(cache.get_bytes(), hot_bytes)
        # Delete disk file while in retry backoff -> memory MUST STILL retain 1008 valid entries
        cache_path.unlink()
        self.assertEqual(cache.get_bytes(), hot_bytes)

        # Restore valid disk file before clock-rollback and poison tests
        cache._retry_after = 0.0
        cache._fetcher = lambda u, t, m: raw_upstream.encode("utf-8")
        cache.refresh_once()
        before_disk = cache_path.read_bytes()

        # 4. Clock rollback / future mtime triggers refresh (bidirectional freshness window)
        rb_event = Event()
        rb_calls = []

        def rb_fetcher(u, t, m):
            rb_calls.append(1)
            rb_event.set()
            return raw_upstream.encode("utf-8")

        cache._fetcher = rb_fetcher
        cache._updated_at = time.time() + 7200  # simulates system clock jumped backwards
        cache._retry_after = 0.0
        _ = cache.get_bytes()
        self.assertTrue(rb_event.wait(timeout=2))
        deadline = time.monotonic() + 3
        while cache._refreshing and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(len(rb_calls), 1)
        # Also test future disk mtime loaded on startup
        fut_path = self.root / "future-mtime.list"
        fut_path.write_bytes(before_disk)
        fut_ts = time.time() + 7200
        os.utime(fut_path, (fut_ts, fut_ts))
        fut_ev = Event()
        fut_cache = sub.ChinaDomainCache(fut_path, fetcher=lambda u, t, m: (fut_ev.set(), raw_upstream.encode("utf-8"))[1])
        _ = fut_cache.get_bytes()
        self.assertTrue(fut_ev.wait(timeout=2))
        deadline = time.monotonic() + 3
        while fut_cache._refreshing and time.monotonic() < deadline:
            time.sleep(0.01)

        # 5. Thread.start() raising RuntimeError resets _refreshing=False without crashing
        boom_cache = sub.ChinaDomainCache(self.root / "thread-boom.list", fetcher=lambda *a: raw_upstream.encode("utf-8"))
        with patch.object(sub.Thread, "start", side_effect=RuntimeError("can't start new thread")):
            body_safe = boom_cache.get_bytes()
            self.assertIn(b".servicewechat.com\n", body_safe)
            self.assertFalse(boom_cache._refreshing)
            self.assertFalse(boom_cache.trigger_refresh(force=True))
            self.assertFalse(boom_cache._refreshing)

        # 6. Read-only STATE_DIRECTORY (0500): refresh_once() still updates memory latest rules & logs safely without crashing
        ro_dir = self.root / "readonly-state"
        ro_dir.mkdir(mode=0o700)
        self.addCleanup(lambda: ro_dir.chmod(0o700) if ro_dir.exists() else None)
        ro_dir.chmod(0o500)
        ro_cache = sub.ChinaDomainCache(ro_dir / "sr-china-domains.list", fetcher=lambda *a: raw_upstream.encode("utf-8"))
        with self.assertLogs(level="WARNING") as ro_logs:
            ro_bytes = ro_cache.refresh_once()
        self.assertIn(b".dom1004.example.com\n", ro_bytes)
        self.assertEqual(ro_cache.get_bytes(), ro_bytes)
        self.assertTrue(any("PermissionError" in line or "OSError" in line for line in ro_logs.output))

        # 7. Poisoned / truncated / oversized upstream must keep existing valid cache + backoff 300s
        for bad_payload in (
            b"DOMAIN-KEYWORD,stripe,DIRECT\n" + raw_upstream.encode("utf-8"),
            b".only-one.com\n",
            b"a" * (sub.SR_CHINA_DOMAINS_MAX_BYTES + 1),
        ):
            cache._fetcher = lambda u, t, m, payload=bad_payload: payload
            with self.assertRaises(ValueError):
                cache.refresh_once()
            self.assertEqual(cache_path.read_bytes(), before_disk)
            self.assertEqual(cache.get_bytes(), before_disk)

        backoff_calls = []
        def failing_fetcher(u, t, m):
            backoff_calls.append(1)
            raise OSError("network unreachable")
        cache._fetcher = failing_fetcher
        cache._updated_at = time.time() - sub.SR_CHINA_DOMAINS_REFRESH_INTERVAL - 10
        cache._retry_after = 0.0
        _ = cache.get_bytes()
        deadline = time.monotonic() + 2
        while cache._refreshing and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(len(backoff_calls), 1)
        self.assertGreater(cache._retry_after, time.time() + 200)
        _ = cache.get_bytes()
        self.assertEqual(len(backoff_calls), 1)
        self.assertEqual(cache.get_bytes(), before_disk)

        # 8. Symlink target ignored on load & rejected on write
        real_target = self.root / "unrelated.txt"
        real_target.write_text("keep", encoding="utf-8")
        sym_path = self.root / "sym.list"
        sym_path.symlink_to(real_target)
        sym_cache = sub.ChinaDomainCache(sym_path, fetcher=lambda *a: raw_upstream.encode("utf-8"))
        with self.assertRaises(ValueError):
            sym_cache.refresh_once()
        self.assertFalse(sym_cache.refresh(force=True))
        self.assertEqual(real_target.read_text(encoding="utf-8"), "keep")

        # 9. Pre-flight scheme/host validation & anti HTTPS->HTTP downgrade redirect
        local_probe = self.root / "secret-local-file.txt"
        local_probe.write_text("do-not-open", encoding="utf-8")
        for bad_src in (f"file://{local_probe}", "ftp://example.com/list", "https://", "http:///only-path"):
            with self.subTest(bad_src=bad_src), self.assertRaises(ValueError):
                sub._fetch_china_domains(bad_src, 15, sub.SR_CHINA_DOMAINS_MAX_BYTES)

        # Direct redirect handler verification: blocks https->http downgrade & non-http(s) targets; allows https->https
        redir = sub._SafeChinaDomainsRedirectHandler()
        https_req = sub.urllib.request.Request("https://raw.githubusercontent.com/a/b.list")
        with self.assertRaisesRegex(ValueError, "降级重定向"):
            redir.redirect_request(https_req, None, 302, "Found", {}, "http://downgrade.example/b.list")
        with self.assertRaisesRegex(ValueError, "非 HTTP/HTTPS"):
            redir.redirect_request(https_req, None, 302, "Found", {}, f"file://{local_probe}")
        with self.assertRaisesRegex(ValueError, "非 HTTP/HTTPS"):
            redir.redirect_request(https_req, None, 302, "Found", {}, "https:///no-host")
        ok_req = redir.redirect_request(https_req, None, 302, "Found", {}, "https://cdn.example/c.list")
        self.assertEqual(ok_req.full_url, "https://cdn.example/c.list")
        rel_req = redir.redirect_request(https_req, None, 302, "Found", {}, "/relative/c.list")
        self.assertEqual(rel_req.full_url, "https://raw.githubusercontent.com/relative/c.list")

        # Real local HTTP 302 -> file:// and ftp:// redirects blocked by opener before touching target
        class RedirectServer(sub.BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass
            def do_GET(self):
                self.send_response(302)
                if self.path == "/ftp":
                    self.send_header("Location", "ftp://example.invalid/china.list")
                else:
                    self.send_header("Location", f"file://{local_probe}")
                self.end_headers()

        rsrv = sub.ThreadingHTTPServer(("127.0.0.1", 0), RedirectServer)
        rth = Thread(target=rsrv.serve_forever, daemon=True)
        rth.start()
        self.addCleanup(rsrv.server_close)
        self.addCleanup(rth.join, 2)
        self.addCleanup(rsrv.shutdown)
        with self.assertRaises((ValueError, sub.urllib.error.HTTPError)):
            sub._fetch_china_domains(f"http://127.0.0.1:{rsrv.server_port}/file", 5, sub.SR_CHINA_DOMAINS_MAX_BYTES)
        with self.assertRaisesRegex(ValueError, "非 HTTP/HTTPS"):
            sub._fetch_china_domains(f"http://127.0.0.1:{rsrv.server_port}/ftp", 5, sub.SR_CHINA_DOMAINS_MAX_BYTES)

        # Default opener.open path enforces timeout=15, status==200, and 5 MiB limit
        class FakeResp:
            def __init__(self, payload, status=200, final_url="https://raw.githubusercontent.com/ok.list"):
                self._buf = io.BytesIO(payload)
                self.status = status
                self._url = final_url
            def geturl(self):
                return self._url
            def read(self, n=-1):
                return self._buf.read(n)
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False

        class FakeOpener:
            def __init__(self, resp):
                self.resp = resp
                self.seen_timeout = None
            def open(self, req, timeout=None):
                self.seen_timeout = timeout
                return self.resp

        urlopen_path = self.root / "urlopen-cache.list"
        u_cache = sub.ChinaDomainCache(urlopen_path)
        ok_opener = FakeOpener(FakeResp(raw_upstream.encode("utf-8")))
        with patch.object(sub.urllib.request, "build_opener", return_value=ok_opener):
            u_cache.refresh_once()
            self.assertEqual(ok_opener.seen_timeout, 15)
        self.assertEqual(stat.S_IMODE(urlopen_path.stat().st_mode), 0o600)
        for bad_resp in (
            FakeResp(b"a" * (sub.SR_CHINA_DOMAINS_MAX_BYTES + 2)),
            FakeResp(raw_upstream.encode("utf-8"), status=502),
            FakeResp(raw_upstream.encode("utf-8"), final_url="http://downgraded.example/list"),
        ):
            with patch.object(sub.urllib.request, "build_opener", return_value=FakeOpener(bad_resp)):
                with self.assertRaises(ValueError):
                    u_cache.refresh_once()

    def test_http_china_domains_route_auth_head_and_no_token_leak(self):
        from threading import Thread
        token = "secret-tok-996-never-leak"
        p = profile(False)
        p["token_sha256"] = hashlib.sha256(token.encode("utf-8")).hexdigest()

        # 1. Backward-compatible make_handler(..., china_domains=None) omitted kwarg
        compat_srv = sub.ThreadingHTTPServer(("127.0.0.1", 0), sub.make_handler(p, None))
        compat_th = Thread(target=compat_srv.serve_forever, daemon=True)
        compat_th.start()
        self.addCleanup(compat_srv.server_close)
        self.addCleanup(compat_th.join, 2)
        self.addCleanup(compat_srv.shutdown)

        def call_srv(port, method, host_hdr, path):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
            try:
                conn.request(method, path, headers={"Host": host_hdr})
                resp = conn.getresponse()
                return resp.status, dict(resp.getheaders()), resp.read()
            finally:
                conn.close()

        for host_hdr in (
            "laconnect.example.com", "deconnect.example.com",
        ):
            st, hdrs, body = call_srv(compat_srv.server_port, "GET", host_hdr, f"/s/{token}/rules/china-domains.list")
            self.assertEqual(st, 200)
            self.assertEqual(hdrs.get("Content-Type"), "text/plain; charset=utf-8")
            self.assertEqual(hdrs.get("Cache-Control"), "no-store")
            self.assertEqual(hdrs.get("Referrer-Policy"), "no-referrer")
            self.assertEqual(hdrs.get("X-Content-Type-Options"), "nosniff")
            self.assertEqual(hdrs.get("X-Frame-Options"), "DENY")
            self.assertEqual(int(hdrs["Content-Length"]), len(body))
            self.assertIn(b".servicewechat.com\n", body)
            self.assertNotIn(token.encode("utf-8"), body)

            st_h, hdrs_h, body_h = call_srv(compat_srv.server_port, "HEAD", host_hdr, f"/s/{token}/rules/china-domains.list")
            self.assertEqual(st_h, 200)
            self.assertEqual(hdrs_h.get("Content-Length"), str(len(body)))
            self.assertEqual(body_h, b"")

        for bad_host, bad_path in (
            ("evil.invalid", f"/s/{token}/rules/china-domains.list"),
            ("laconnect.example.com", "/s/wrong/rules/china-domains.list"),
            ("laconnect.example.com", "/s//rules/china-domains.list"),
            ("laconnect.example.com", f"/s/{token}/nested/rules/china-domains.list"),
            ("laconnect.example.com", f"/s/{token}/rules/china-domains.list/extra"),
            ("laconnect.example.com", f"/s/{token}/rules/china-domains.list?extra=1"),
            ("laconnect.example.com", f"/other/{token}/rules/china-domains.list"),
        ):
            st_bad, hdrs_bad, body_bad = call_srv(compat_srv.server_port, "GET", bad_host, bad_path)
            self.assertEqual(st_bad, 404)
            self.assertNotIn(token.encode("utf-8"), body_bad)
            self.assertNotIn(token, str(hdrs_bad))

        # 2. Thread.start() RuntimeError during HTTP GET returns 200 fallback (NOT 503) and resets _refreshing=False
        th_cache = sub.ChinaDomainCache(self.root / "http-thread-err.list", fetcher=lambda *a: b"")
        th_srv = sub.ThreadingHTTPServer(("127.0.0.1", 0), sub.make_handler(p, None, china_domains=th_cache))
        th_srv_thread = Thread(target=th_srv.serve_forever, daemon=True)
        th_srv_thread.start()
        self.addCleanup(th_srv.server_close)
        self.addCleanup(th_srv_thread.join, 2)
        self.addCleanup(th_srv.shutdown)
        class FailingThread:
            def __init__(self, *args, **kwargs):
                pass
            def start(self):
                raise RuntimeError("thread cap")
        with patch.object(sub, "Thread", FailingThread):
            st_th, _, body_th = call_srv(
                th_srv.server_port, "GET", "laconnect.example.com", f"/s/{token}/rules/china-domains.list"
            )
        self.assertEqual(st_th, 200)
        self.assertIn(b".servicewechat.com\n", body_th)
        self.assertFalse(th_cache._refreshing)

        # 3. Exception during get_bytes() returns 503 and logs zero token characters
        class BrokenCache:
            def get_bytes(self):
                raise RuntimeError(f"boom-{token}")

        err_srv = sub.ThreadingHTTPServer(("127.0.0.1", 0), sub.make_handler(p, None, china_domains=BrokenCache()))
        err_th = Thread(target=err_srv.serve_forever, daemon=True)
        err_th.start()
        self.addCleanup(err_srv.server_close)
        self.addCleanup(err_th.join, 2)
        self.addCleanup(err_srv.shutdown)
        with self.assertLogs(level="ERROR") as captured:
            st_err, hdrs_err, body_err = call_srv(
                err_srv.server_port, "GET", "laconnect.example.com", f"/s/{token}/rules/china-domains.list"
            )
        self.assertEqual(st_err, 503)
        self.assertNotIn(token.encode("utf-8"), body_err)
        self.assertNotIn(token, str(hdrs_err))
        self.assertNotIn(token, "\n".join(captured.output))



class MirrorTests(unittest.TestCase):
    def test_normalized_sr_domain_set_compat_and_strict_validation(self):
        token = "tok_norm_check_996"
        la_url = f"https://{sub.PRIMARY_LA_DOMAIN}/s/{token}.conf"
        de_url = f"https://{sub.PRIMARY_DE_DOMAIN}/s/{token}.conf"
        la_rules = f"https://{sub.PRIMARY_LA_DOMAIN}/s/{token}/rules/china-domains.list"
        de_rules = f"https://{sub.PRIMARY_DE_DOMAIN}/s/{token}/rules/china-domains.list"

        # Legacy config without DOMAIN-SET remains accepted
        legacy_la = f"#!MANAGED-CONFIG {la_url} interval=21600 strict=false\n[General]\nupdate-url = {la_url}\n[Rule]\nFINAL,DIRECT\n".encode()
        legacy_de = legacy_la.replace(la_url.encode(), de_url.encode())
        self.assertEqual(sub.normalized_sr(legacy_la, "la", token), sub.normalized_sr(legacy_de, "de", token))

        # New config with same-origin DOMAIN-SET normalizes identically and strips token completely
        new_la = f"#!MANAGED-CONFIG {la_url} interval=21600 strict=false\n[General]\nupdate-url = {la_url}\n[Rule]\nDOMAIN-SET,{la_rules},DIRECT\nFINAL,DIRECT\n".encode()
        new_de = f"#!MANAGED-CONFIG {de_url} interval=21600 strict=false\n[General]\nupdate-url = {de_url}\n[Rule]\nDOMAIN-SET,{de_rules},DIRECT\nFINAL,DIRECT\n".encode()
        norm_la = sub.normalized_sr(new_la, "la", token)
        norm_de = sub.normalized_sr(new_de, "de", token)
        self.assertEqual(norm_la, norm_de)
        self.assertIn(b"DOMAIN-SET,<mirror>/rules/china-domains.list,DIRECT", norm_la)
        self.assertNotIn(token.encode(), norm_la)

        # Leading whitespace, lowercase domain-set, wrong section, wrong host/token/policy, external URL, duplicate must fail closed
        for bad in (
            new_la.replace(b"DOMAIN-SET,", b"  DOMAIN-SET,"),
            new_la.replace(b"DOMAIN-SET,", b"domain-set,"),
            new_la.replace(b"DOMAIN-SET,", b"  Domain-Set,"),
            new_la.replace(la_rules.encode(), de_rules.encode()),
            new_la.replace(la_rules.encode(), f"https://{'other.example.com'}/s/{token}/rules/china-domains.list".encode()),
            new_la.replace(la_rules.encode(), b"https://raw.githubusercontent.com/blackmatrix7/x.list"),
            new_la.replace(la_rules.encode(), f"https://{sub.PRIMARY_LA_DOMAIN}/s/wrongtok/rules/china-domains.list".encode()),
            new_la.replace(b",DIRECT\nFINAL", b",PROXY\nFINAL"),
            new_la.replace(b"FINAL,DIRECT\n", f"DOMAIN-SET,{la_rules},DIRECT\nFINAL,DIRECT\n".encode()),
            f"#!MANAGED-CONFIG {la_url} interval=21600 strict=false\n[General]\nupdate-url = {la_url}\nDOMAIN-SET,{la_rules},DIRECT\n[Rule]\nFINAL,DIRECT\n".encode(),
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    sub.normalized_sr(bad, "la", token)

class LocalRendererTests(unittest.TestCase):
    def test_custom_ports_and_optional_hopping(self):
        sample = Path(__file__).parent / "scripts/regions.example.json"
        keys = json.loads(sample.read_text())["regions"]["de"]
        with patch.dict(os.environ, VPS_STABLE_PORT="8443", VPS_FAST_PORT="443", VPS_HOP_PORTS=""):
            stable, fast = sub.client("de", keys)
            self.assertEqual((stable["port"], fast["port"]), (8443, 443))
            self.assertNotIn("ports", fast)
            os.environ["VPS_HOP_PORTS"] = "30001-40000"
            self.assertEqual(sub.client("de", keys)[1]["ports"], "30001-40000")
            for bad in ("40000-30001", "12-65536", "1-3,other"):
                os.environ["VPS_HOP_PORTS"] = bad
                with self.assertRaises(ValueError):
                    sub.client("de", keys)
            os.environ.update(VPS_HOP_PORTS="", VPS_FAST_PORT="65536")
            with self.assertRaises(ValueError):
                sub.client("de", keys)

    def test_pair_names_and_permissions(self):
        from scripts.render_subscription import render
        from deployment.hkg import monitor, mac_latency_monitor
        sample = Path(__file__).parent / "scripts/regions.example.json"
        doc = json.loads(sample.read_text())
        with tempfile.TemporaryDirectory() as work:
            out = Path(work) / "client"
            render(doc, out)
            with self.assertRaises(FileExistsError):
                render(doc, out)
            for item in out.iterdir():
                self.assertEqual(stat.S_IMODE(item.stat().st_mode), 0o600)
            self.assertNotIn(doc["token"], (out / "profile").read_text())
            with self.assertRaises(ValueError):
                sub.validate_live(json.loads((out / "profile").read_text()))
            config = yaml.safe_load((out / "clash.yaml").read_text())
            sr = (out / "shadowrocket.conf").read_text()
            names = [node["name"] for node in config["proxies"]]
            self.assertEqual(len(names), 8)
            for code in doc["regions"]:
                for mode in ("稳连", "高速"):
                    name = sub.REGIONS[code] + "·" + mode
                    self.assertIn(name, names)
                    self.assertIn(name + " = ", sr)
            for extract in (monitor.selected_nodes, mac_latency_monitor.extract_hkg_nodes):
                self.assertEqual(set(extract(config)), {"vless", "hysteria2"})

    def test_reject_duplicate_private_and_wrong_domain(self):
        for address in ("10.0.0.1", "192.0.2.10", "203.0.113.30"):
            invalid = _sample_profiles()
            invalid["hosts"]["sgconnect.example.com"] = address
            with self.assertRaises(ValueError):
                sub.build_clash_config(invalid, [])
        invalid = _sample_profiles()
        invalid["sg_normal"][0]["server"] = "unknown.example.com"
        with self.assertRaises(ValueError):
            sub.build_shadowrocket_conf(invalid, [], "https://laconnect.example.com/s/test.conf")
