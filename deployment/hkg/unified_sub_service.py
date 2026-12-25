#!/usr/bin/env python3
"""Render a shared Clash and Shadowrocket subscription from external credentials."""
from __future__ import annotations

import base64
from copy import deepcopy
import datetime as dt
import hashlib
import hmac
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
import stat
import tempfile
from threading import Lock, Thread
import time
from typing import Callable, FrozenSet, List, Optional, Set, Union
from urllib.parse import parse_qs, quote, urlencode, urljoin, urlsplit, urlunsplit
import urllib.request

import yaml

from vpn_subscription import read_sample, save_atomic
if __package__:
    from .red_subscription import RedSubscription
else:
    from red_subscription import RedSubscription


ThreadingHTTPServer.request_queue_size = 128

TITLE = "HKG-DE-LA"
DISPLAY_NAME = os.getenv("VPS_TITLE", "多地区订阅")


def node_domain(code):
    domain = os.getenv("VPS_" + code.upper() + "_DOMAIN", code + "connect.example.com").lower()
    if not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", domain):
        raise ValueError("节点域名不合法")
    return domain


PRIMARY_LA_DOMAIN = node_domain("la")
PRIMARY_DE_DOMAIN = node_domain("de")
LA_SERVER_IP = os.getenv("VPS_LA_IP", "192.0.2.10")
DE_SERVER_IP = os.getenv("VPS_DE_IP", "198.51.100.20")
OWN_FIXED_HOSTS = {PRIMARY_LA_DOMAIN: LA_SERVER_IP, PRIMARY_DE_DOMAIN: DE_SERVER_IP}
OWN_SERVER_IPS = tuple(OWN_FIXED_HOSTS.values())
DOMAIN = os.environ.get("HKG_SUB_DOMAIN", PRIMARY_LA_DOMAIN)
MIRROR_DOMAIN = os.environ.get("HKG_MIRROR_DOMAIN", PRIMARY_DE_DOMAIN)
INTERFACE = os.environ.get("HKG_INTERFACE", "eth0").strip()
BANDWIDTH_MBIT = int(os.environ.get("HKG_BANDWIDTH_MBIT", "30"))
PROBE = "https://cp.cloudflare.com/generate_204"


def settings(name, defaults):
    return tuple(v.strip() for v in os.getenv(name, defaults).split(",") if v.strip())


DOMESTIC_DNS = settings("VPS_BOOTSTRAP_DNS", "system")
DOMESTIC_DOH = ["https://doh.pub/dns-query#DIRECT", "https://dns.alidns.com/dns-query#DIRECT"]
OVERSEAS_DNS = settings("VPS_OVERSEAS_DNS", "https://cloudflare-dns.com/dns-query,https://dns.google/dns-query")
SR_VLESS_FLOW_MAP = {"xtls-rprx-direct": "1", "xtls-rprx-vision": "2"}
SR_DNS_SERVERS = settings("VPS_SR_DNS", "system,https://doh.pub/dns-query,https://dns.alidns.com/dns-query")
SR_PROXY_DNS_SERVERS = DOMESTIC_DNS
SR_FALLBACK_DNS_SERVERS = ("system",)
SR_HIJACK_DNS = settings("VPS_SR_HIJACK_DNS", "")
SR_SKIP_PROXY = (
    "localhost",
    "*.local",
    "127.0.0.1",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "captive.apple.com",
    "*.ls.apple.com",
)
SR_ALWAYS_REAL_IP = (
    PRIMARY_LA_DOMAIN,
    PRIMARY_DE_DOMAIN,
    "*.lan",
    "*.local",
    "*.localdomain",
    "*.home.arpa",
    "localhost",
    "localhost.ptlogin2.qq.com",
    "*.msftconnecttest.com",
    "*.msftncsi.com",
    "captive.apple.com",
    "connectivitycheck.gstatic.com",
    "*.ntp.org",
    "*.pool.ntp.org",
    "time.apple.com",
    "time.windows.com",
    "*.push.apple.com",
    "stun.l.google.com",
    "stun.voip.blackberry.com",
    "global.stun.twilio.com",
    "stun.cloudflare.com",
    "*.cn",
    "*.qq.com",
    "*.weixin.qq.com",
    "*.wechat.com",
    "*.servicewechat.com",
    "*.tenpay.com",
    "*.wechatpay.com",
    "*.qpic.cn",
    "*.qlogo.cn",
)
SR_LEAK_CHECK_SUFFIXES = (
    "browserleaks.com",
    "ipleak.net",
)
SR_CHINA_DOMAINS_URL = (
    "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/"
    "rule/Shadowrocket/ChinaMaxNoIP/ChinaMaxNoIP_Domain.list"
)
SR_CHINA_DOMAINS_SUFFIX = "/rules/china-domains.list"
SR_CHINA_DOMAINS_FILENAME = "sr-china-domains.list"
SR_CHINA_DOMAINS_MAX_BYTES = 5242880  # 5 MiB
SR_CHINA_DOMAINS_MIN_ENTRIES = 1000
SR_CHINA_DOMAINS_TIMEOUT = 15
SR_CHINA_DOMAINS_REFRESH_INTERVAL = 86400
SR_CHINA_DOMAINS_RETRY_BACKOFF = 300

DIRECT_HOSTS = (*OWN_FIXED_HOSTS, "doh.pub", "dns.alidns.com")
DIRECT_SUFFIXES = ("local", "lan", "home.arpa", *settings("VPS_DIRECT_SUFFIXES", ""))
# Apple: app binary downloads & iCloud CDN stay DIRECT (full ISP speed across CN/TR/US);
# App Store browsing/API/purchase metadata go via main proxy for smooth US/TR/CN switching.
APPLE_DIRECT_HOSTS = (
    "iosapps.itunes.apple.com",
    "osxapps.itunes.apple.com",
)
APPLE_PROXY_SUFFIXES = (
    "apps.apple.com",
    "itunes.apple.com",
)
APPLE_DIRECT_SUFFIXES = (
    "icloud.com",
    "icloud-content.com",
    "apple-cloudkit.com",
    "cdn-apple.com",
    "aaplimg.com",
    "mzstatic.com",
)
# from bypassing split-DNS and resolving domestic GeoDNS sites to overseas Cloudflare IPs.
BROWSER_DOH_REJECT_HOSTS = (
    "chrome.cloudflare-dns.com",
    "mozilla.cloudflare-dns.com",
)
# Curated lightweight, zero-false-positive ad domains for Shadowrocket (avoids umeng & mmstat.com)
SR_AD_SUFFIXES = (
    "doubleclick.net",
    "googlesyndication.com",
    "googleadservices.com",
    "adservice.google.com",
    "pagead2.googlesyndication.com",
    "appsflyer.com",
    "adjust.com",
    "applovin.com",
    "vungle.com",
    "pangle.io",
    "pangolin-sdk-toutiao.com",
    "unityads.unity3d.com",
    "criteo.com",
    "taboola.com",
    "outbrain.com",
    "openx.net",
    "ad.qq.com",
    "e.qq.com",
    "gdt.qq.com",
    "pos.baidu.com",
    "cpro.baidu.com",
    "union.baidu.com",
    "ad.xiaomi.com",
    "cupid.iqiyi.com",
    "ad.m.iqiyi.com",
)
# Dedicated AI services (default non-EU JP/SG/US to avoid cross-region IP hopping & EU limits)
AI_PROXY_SUFFIXES = (
    # OpenAI / ChatGPT
    "openai.com",
    "chatgpt.com",
    "oaistatic.com",
    "oaiusercontent.com",
    "sora.com",
    # Anthropic / Claude
    "anthropic.com",
    "claude.ai",
    "claude.com",
    "claudeusercontent.com",
    # Google Gemini / AI Studio / Antigravity / Flow / Labs / NotebookLM / DeepMind
    "gemini.google.com",
    "aistudio.google.com",
    "makersuite.google.com",
    "generativelanguage.googleapis.com",
    "alkalimakersuite-pa.clients6.google.com",
    "proactivebackend-pa.googleapis.com",
    "aisandbox-pa.googleapis.com",
    "labs.google",
    "labs.google.com",
    "notebooklm.google",
    "notebooklm.google.com",
    "deepmind.google",
    "deepmind.com",
    "antigravity.google",
    "cloudcode-pa.googleapis.com",
    "daily-cloudcode-pa.sandbox.googleapis.com",
    # Perplexity / Cursor / GitHub Copilot / OpenRouter / xAI
    "perplexity.ai",
    "pplx.ai",
    "cursor.sh",
    "cursor.com",
    "githubcopilot.com",
    "copilot.github.com",
    "copilot-proxy.githubusercontent.com",
    "openrouter.ai",
    "x.ai",
    "grok.com",
)
# Heavy streaming media & model/package/container downloads (default unlimited LA/DE first)
MEDIA_DOWNLOAD_SUFFIXES = (
    "googlevideo.com",
    "youtube.com",
    "ytimg.com",
    "youtu.be",
    "netflix.com",
    "nflxvideo.net",
    "nflxso.net",
    "nflximg.net",
    "twitch.tv",
    "ttvnw.net",
    "disneyplus.com",
    "disney-plus.net",
    "dssott.com",
    "bamgrid.com",
    "huggingface.co",
    "cdn-lfs.huggingface.co",
    "hf.co",
    "release-assets.githubusercontent.com",
    "objects.githubusercontent.com",
    "codeload.github.com",
    "registry-1.docker.io",
    "production.cloudflare.docker.com",
    "ghcr.io",
)
SR_CHINA_DOMAINS_DENYLIST = frozenset((
    *SR_LEAK_CHECK_SUFFIXES,
    *APPLE_PROXY_SUFFIXES,
    *SR_AD_SUFFIXES,
    *AI_PROXY_SUFFIXES,
    *MEDIA_DOWNLOAD_SUFFIXES,
))
SR_CHINA_DOMAIN_RE = re.compile(
    r"\.?[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?)+",
    re.ASCII,
)
EXCLUDE_CIDRS = tuple(str(ipaddress.ip_network(v)) for v in settings("VPS_EXCLUDE_CIDRS", ""))

DOMESTIC_SUFFIXES = (
    "baidu.com", "bilibili.com", "bilivideo.com", "hdslb.com", "zhihu.com", "zhimg.com",
    "qq.com", "weixin.qq.com", "wechat.com", "gtimg.com", "tencent.com", "qcloud.com", "myqcloud.com",
    "taobao.com", "tmall.com", "alicdn.com", "aliyun.com", "aliyuncs.com",
    "jd.com", "360buyimg.com", "163.com", "126.com", "netease.com",
    "douyin.com", "bytedance.com", "byteimg.com", "toutiao.com",
    "xiaohongshu.com", "xhscdn.com", "meituan.com", "dianping.com",
    "weibo.com", "sina.com.cn", "dingtalk.com", "feishu.cn", "wps.cn",
    "xiaomi.com", "mi.com", "huawei.com", "pinduoduo.com", "yangkeduo.com",
    "ctrip.com", "amap.com", "iqiyi.com", "youku.com", "douban.com",
    # WeChat / Mini-Program / Tencent Cloud core
    "servicewechat.com", "tenpay.com", "wechatpay.com", "weixin.com",
    "weixinbridge.com", "weixinsxy.com", "wechatlegal.net", "wechatos.net",
    "iot-tencent.com", "qpic.cn", "qlogo.cn",
    "tencent-cloud.net", "tencentyun.com", "tencentcloudapi.com",
    "qcloudimg.com", "cdntips.com", "cdntips.net", "dnsv1.com",
    # Medical registration & health platforms
    "guahao.com", "91160.com", "haodf.com", "dxy.com", "wedoctor.com", "jdhealth.com",
    # Domestic banks / payments / cloud & CDN
    "95516.com", "unionpay.com", "cmbchina.com", "ccb.com", "abchina.com", "jdpay.com",
    "huaweicloud.com", "myhuaweicloud.com", "baidubce.com", "bcebos.com",
    "qiniucdn.com", "clouddn.com", "qbox.me", "upyun.com", "upaiyun.com",
)

G_MAIN = "🚀 节点选择"
GROUP_AI = "🤖 AI 服务"
GROUP_MEDIA = "🎬 媒体与下载"
G_ADS = "🛡️ 广告拦截"
G_AUTO = "♻️ 自动最快"
G_DE = "🇩🇪 德国 · 法兰克福"
G_US = "🇺🇸 美西 · 洛杉矶"
G_RED = "🍀 外部备用"


def normalized_sr(data, region, token):
    domain = {"la": PRIMARY_LA_DOMAIN, "de": PRIMARY_DE_DOMAIN}[region]
    def require(valid, reason):
        if not valid:
            raise ValueError(reason)
    lines = data.splitlines(keepends=True)
    url = f"https://{domain}/s/{token}.conf".encode()
    require(len(lines) >= 3, "小火箭更新地址不符")
    for i, expected in ((0, b"#!MANAGED-CONFIG " + url + b" interval=21600 strict=false"), (2, b"update-url = " + url)):
        require(lines[i].rstrip(b"\r\n") == expected, "小火箭更新地址不符")
        lines[i] = lines[i].replace(url, b"<mirror>")
    in_rule = False
    domain_set_count = 0
    rules_prefix = f"https://{domain}/s/{token}".encode()
    expected_domain_set = b"DOMAIN-SET," + rules_prefix + b"/rules/china-domains.list,DIRECT"
    for i in range(len(lines)):
        stripped = lines[i].strip()
        if stripped.startswith(b"[") and stripped.endswith(b"]"):
            in_rule = stripped == b"[Rule]"
            continue
        if stripped.upper().startswith(b"DOMAIN-SET,"):
            require(in_rule and lines[i].rstrip(b"\r\n") == expected_domain_set, "小火箭国内域名规则地址不符")
            lines[i] = lines[i].replace(rules_prefix, b"<mirror>", 1)
            domain_set_count += 1
    require(domain_set_count <= 1, "小火箭国内域名规则重复")
    return b"".join(lines)


REGIONS = {"jp": "东京", "sg": "新加坡", "kr": "首尔", "la": "洛杉矶", "de": "德国"}


def client(code, keys, domain=None):
    """Build one localized pair using client credentials only."""
    domain = domain or node_domain(code)
    city = REGIONS[code]
    stable = int(os.getenv("VPS_STABLE_PORT", "9445"))
    fast = int(os.getenv("VPS_FAST_PORT", "8445"))
    if not all(1 <= port <= 65535 for port in (stable, fast)):
        raise ValueError("节点端口超出范围")
    hopping = {}
    ports = os.getenv("VPS_HOP_PORTS", "").strip()
    if ports:
        if not re.fullmatch(r"[1-9]\d{0,4}-[1-9]\d{0,4}", ports):
            raise ValueError("跳跃端口范围无效")
        start, end = map(int, ports.split("-"))
        if not start < end <= 65535:
            raise ValueError("跳跃端口范围无效")
        hopping = {"ports": ports, "hop-interval": 60}
    return [
        {"name": city+"·稳连", "server": domain, "port": stable, "type": "vless",
         "uuid": keys["uuid"], "flow": "xtls-rprx-vision", "tls": True, "udp": True,
         "servername": domain, "client-fingerprint": "chrome",
         "reality-opts": {"public-key": keys["public"], "short-id": keys["short"]}},
        {"name": city+"·高速", "server": domain, "port": fast, "type": "hysteria2",
         "password": keys["password"], "sni": domain, **hopping, "alpn": ["h3"],
         "up": "80 Mbps", "down": "90 Mbps"},
    ]


def usage_size(count):
    if count >= 10**9:
        return f"{count/10**9:.2f}GB"
    if count >= 10**6:
        return f"{count/10**6:.0f}MB"
    if count >= 10**3:
        return f"{count/10**3:.0f}KB"
    return f"{count}B"


def _is_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def resolve_managed_host(request_host, sub_domain=None):
    """Never use an untrusted Host header as an update URL."""
    return (sub_domain or DOMAIN).strip().lower() or PRIMARY_LA_DOMAIN


class Traffic:
    def __init__(self, path):
        self.path = path
        self.lock = Lock()
        if path.exists():
            self.state = json.loads(path.read_text(encoding="utf-8"))
        else:
            sample = read_sample(INTERFACE)
            self.state = {"since": sample["time"], "last": sample, "rx": 0, "tx": 0}
            save_atomic(path, self.state)

    def sample(self):
        with self.lock:
            current = read_sample(INTERFACE)
            previous = self.state["last"]
            if current["time"] < previous["time"]:
                current = {**current, "time": previous["time"]}
            updated = {**self.state, "last": current}
            for direction in ("rx", "tx"):
                counter = current[direction]
                old = previous[direction]
                if current["boot_id"] == previous["boot_id"] and counter >= old:
                    counter -= old
                updated[direction] += counter
            save_atomic(self.path, updated)
            self.state = updated

    def periodic(self):
        while True:
            time.sleep(60)
            try:
                self.sample()
            except OSError as error:
                logging.warning("流量采样失败: %s", type(error).__name__)

    def usage(self):
        with self.lock:
            s = self.state
            return s["since"], s["rx"], s["tx"]


def red_nodes_from_source(red_sub):
    if not red_sub:
        return []
    saved = red_sub.get()
    if not saved:
        return []
    items = saved.get("selected_list") or ([saved["selected"]] if saved.get("selected") else [])
    result = []
    used_names = set()
    for idx, item in enumerate(items, 1):
        if not isinstance(item, dict) or not item.get("server"):
            continue
        region = next((r for r in ("日本", "美国", "新加坡") if r in item.get("name", "")), "")
        base = f"外部-{region}" if region else f"外部-{idx}"
        name = base if base not in used_names else f"{base}-{idx}"
        used_names.add(name)
        node = deepcopy(item)
        node["name"] = name
        node.pop("tfo", None)
        result.append(node)
    return result


EXAMPLES = tuple(map(ipaddress.ip_network, ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")))


def profile_ipv4(value):
    if not isinstance(value, str):
        raise ValueError("需要公网地址")
    ip = ipaddress.IPv4Address(value)
    if any(ip in block for block in EXAMPLES):
        return str(ip)
    if not ip.is_global or ip.is_multicast or ip.is_reserved or not int(ip) >> 24:
        raise ValueError("需要公网单播地址")
    return str(ip)


EDGE_GROUPS = (("sg", "🇸🇬 新加坡", "新"), ("jp", "🇯🇵 东京", "日"), ("kr", "🇰🇷 首尔", "韩"))


def edge_options(profiles):
    groups, hosts = {}, {}
    for code, label, _place in EDGE_GROUPS:
        nodes = deepcopy(profiles.get(code + "_normal") or [])
        if not nodes:
            continue
        host = node_domain(code)
        mapping = profiles.get("hosts", {})
        value = mapping.get(host) or profiles.get(code + "_static_ip") or profiles.get(code + "_ip")
        for node in nodes:
            value = value or node.get("static_ip") or node.get("ip")
            if node.get("server") != host:
                raise ValueError("节点域名不符")
            node.pop("static_ip", None)
            node.pop("ip", None)
        hosts[host] = profile_ipv4(value)
        groups[label] = nodes
    direct = [*hosts, *DIRECT_HOSTS]
    addresses = [*OWN_SERVER_IPS, *hosts.values()]
    if len(set(addresses)) != len(addresses) or len(OWN_FIXED_HOSTS) != 2 or hosts.keys() & OWN_FIXED_HOSTS.keys():
        raise ValueError("节点地址重复")
    return groups, hosts, G_AUTO, direct


def build_clash_config(profiles, red_nodes):
    de_normal = deepcopy(profiles["de_normal"])
    la_normal = deepcopy(profiles["la_normal"])
    edge, hosts, auto, direct = edge_options(profiles)
    raw_extra = profiles.get("extra_proxies") or []
    if not isinstance(raw_extra, list):
        raise ValueError("extra_proxies 必须为列表")
    extra_nodes, extra_hosts, seen_extra_hosts = [], [], set()
    for item in raw_extra:
        if not isinstance(item, dict):
            raise ValueError("extra_proxies 节点必须为对象")
        node = deepcopy(item)
        name = str(node.get("name") or "").strip()
        kind = str(node.get("type") or "").strip()
        server = str(node.get("server") or "").strip()
        port = node.get("port")
        if not name or kind not in ("http", "vless", "hysteria2", "trojan") or not server or type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("extra_proxies 节点缺少必要字段或类型不受支持")
        node["name"], node["type"], node["server"] = name, kind, server
        extra_nodes.append(node)
        try:
            ipaddress.ip_address(server)
            is_ip_host = True
        except ValueError:
            is_ip_host = False
        if not is_ip_host and server not in seen_extra_hosts:
            seen_extra_hosts.add(server)
            extra_hosts.append(server)
    direct = list(dict.fromkeys([*direct, *extra_hosts]))
    own_cidrs = list(dict.fromkeys(
        f"{profile_ipv4(ip)}/32" for ip in (*OWN_SERVER_IPS, *hosts.values())
    ))
    extra = [n for nodes in edge.values() for n in nodes]
    for n in de_normal + la_normal + extra + extra_nodes:
        if n.get("type") in ("vless", "trojan"):
            n.pop("tfo", None)

    all_own = de_normal + la_normal + extra
    proxies = all_own + extra_nodes

    de_names = [n["name"] for n in de_normal]
    la_names = [n["name"] for n in la_normal]
    auto_own_names = [n["name"] for n in extra] + de_names + la_names
    extra_proxy_names = [n["name"] for n in extra_nodes]

    main_choices = [auto, *edge, G_DE, G_US, *extra_proxy_names]
    ai_edge_order = [
        label for label in ("🇯🇵 东京", "🇸🇬 新加坡", "🇰🇷 首尔")
        if label in edge
    ]
    ai_choices = [*ai_edge_order, G_US, *extra_proxy_names, G_DE]
    media_choices = [G_US, G_DE, *edge]

    groups = [
        {
            "name": G_MAIN,
            "type": "select",
            "proxies": main_choices,
        },
        {
            "name": GROUP_AI,
            "type": "select",
            "proxies": ai_choices,
        },
        {
            "name": GROUP_MEDIA,
            "type": "select",
            "proxies": media_choices,
        },
        {
            "name": G_ADS,
            "type": "select",
            "proxies": ["REJECT", "DIRECT"],
        },
    ]
    for label, nodes in edge.items():
        groups.append({"name": label, "type": "url-test", "proxies": [n["name"] for n in nodes],
                       "url": PROBE, "interval": 600, "tolerance": 80, "lazy": True})
    groups.extend([
        {
            "name": G_DE,
            "type": "url-test",
            "proxies": de_names,
            "url": PROBE,
            "interval": 600,
            "tolerance": 80,
            "lazy": True,
        },
        {
            "name": G_US,
            "type": "url-test",
            "proxies": la_names,
            "url": PROBE,
            "interval": 600,
            "tolerance": 80,
            "lazy": True,
        },
    ])

    # Single hidden auto url-test group over all own nodes (no nested middle group)
    groups.append({
        "name": G_AUTO,
        "type": "url-test",
        "hidden": True,
        "proxies": auto_own_names,
        "url": PROBE,
        "interval": 600,
        "tolerance": 80,
        "lazy": True,
    })

    rules = (
        [f"DOMAIN,{h},DIRECT" for h in direct]
        + [f"DOMAIN-SUFFIX,{s},DIRECT" for s in DIRECT_SUFFIXES]
        + [f"DOMAIN,{h},DIRECT" for h in APPLE_DIRECT_HOSTS]
        + [f"DOMAIN-SUFFIX,{s},{G_MAIN}" for s in APPLE_PROXY_SUFFIXES]
        + [f"DOMAIN-SUFFIX,{s},DIRECT" for s in APPLE_DIRECT_SUFFIXES]
        + [f"DOMAIN,{h},REJECT" for h in BROWSER_DOH_REJECT_HOSTS]
        + [f"GEOSITE,category-ads-all,{G_ADS}"]
        + [f"DOMAIN-SUFFIX,{s},{GROUP_AI}" for s in AI_PROXY_SUFFIXES]
        + [f"DOMAIN-SUFFIX,{s},{GROUP_MEDIA}" for s in MEDIA_DOWNLOAD_SUFFIXES]
        + [f"DOMAIN-SUFFIX,{s},DIRECT" for s in DOMESTIC_SUFFIXES]
        + [
            "DOMAIN-SUFFIX,cn,DIRECT",
            *(f"IP-CIDR,{cidr},DIRECT,no-resolve" for cidr in own_cidrs),
            "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
            "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
            "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
            "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
            "IP-CIDR6,::1/128,DIRECT,no-resolve",
            "IP-CIDR6,fc00::/7,DIRECT,no-resolve",
            "IP-CIDR6,fe80::/10,DIRECT,no-resolve",
            "GEOSITE,CN,DIRECT",
            "GEOIP,CN,DIRECT,no-resolve",
            f"MATCH,{G_MAIN}",
        ]
    )
    rules = list(dict.fromkeys(rules))

    overseas_dns = [f"{u}#{G_MAIN}" for u in OVERSEAS_DNS]
    return {
        "mode": "rule",
        "mixed-port": 7890,
        "allow-lan": False,
        "bind-address": "127.0.0.1",
        "ipv6": True,
        "log-level": "info",
        "find-process-mode": "strict",
        "geodata-mode": True,
        "geo-auto-update": True,
        "geo-update-interval": 168,
        "profile": {"store-selected": True, "store-fake-ip": True},
        "hosts": {
            **hosts,
            **OWN_FIXED_HOSTS,
        },
        "tun": {
            "enable": True,
            "stack": "mixed",
            "auto-route": True,
            "auto-detect-interface": True,
            "dns-hijack": ["any:53", "tcp://any:53"],
            "route-exclude-address": list(dict.fromkeys(["10.0.0.0/8", "100.64.0.0/10", *EXCLUDE_CIDRS, *own_cidrs])),
        },
        "sniffer": {
            "enable": True,
            "parse-pure-ip": True,
            "force-dns-mapping": True,
            "override-destination": True,
            "skip-domain": ["+.push.apple.com", "+.local", "+.lan"],
            "sniff": {
                "TLS": {"ports": [443, 8443]},
                "QUIC": {"ports": [443, 8443]},
                "HTTP": {"ports": [80, "8080-8880"]},
            },
        },
        "dns": {
            "enable": True,
            "listen": "127.0.0.1:1053",
            "ipv6": False,
            "enhanced-mode": "fake-ip",
            "fake-ip-range": "198.18.0.1/16",
            "use-hosts": True,
            "use-system-hosts": False,
            "respect-rules": True,
            "default-nameserver": list(DOMESTIC_DNS),
            "proxy-server-nameserver": list(DOMESTIC_DOH),
            "direct-nameserver": list(DOMESTIC_DOH),
            "direct-nameserver-follow-policy": True,
            "nameserver": overseas_dns,
            "fallback": [],
            "nameserver-policy": {
                **{host: list(DOMESTIC_DOH) for host in extra_hosts if host not in hosts},
                **{host: list(DOMESTIC_DOH) for host in hosts},
                "+.browserleaks.com,+.ipleak.net": overseas_dns,
                "geosite:cn": list(DOMESTIC_DOH),
                "+.cn": list(DOMESTIC_DOH),
                **{"+." + s: ["system"] for s in DIRECT_SUFFIXES},
                **{name: list(DOMESTIC_DOH) for name in OWN_FIXED_HOSTS},
                ",".join(f"+.{s}" for s in APPLE_DIRECT_SUFFIXES): list(DOMESTIC_DOH),
                "iosapps.itunes.apple.com,osxapps.itunes.apple.com": list(DOMESTIC_DOH),
            },
            "fake-ip-filter": list(dict.fromkeys([
                *hosts,
                *extra_hosts,
                "*.lan", "+.lan", "*.local", "+.local", "+.localdomain", "+.home.arpa", "localhost",
                "localhost.ptlogin2.qq.com",
                "+.msftconnecttest.com", "+.msftncsi.com",
                *OWN_FIXED_HOSTS,
                "*.ntp.org", "+.pool.ntp.org", "*.push.apple.com", "time.apple.com", "time.windows.com",
                "captive.apple.com", "connectivitycheck.gstatic.com",
                "stun.l.google.com", "stun.voip.blackberry.com",
                "global.stun.twilio.com", "stun.cloudflare.com",
                "doh.pub", "dns.alidns.com", "geosite:cn",
                *APPLE_DIRECT_HOSTS,
                *(f"+.{s}" for s in APPLE_DIRECT_SUFFIXES),
                *(f"+.{s}" for s in DIRECT_SUFFIXES),
            ])),
        },
        "proxies": proxies,
        "proxy-groups": groups,
        "rules": rules,
    }


def shadowrocket_node(node):
    import re
    kind = node["type"]
    if kind == "vless":
        reality = node["reality-opts"]
        flow = node.get("flow")
        if flow is None or flow == "":
            xtls_opt = None
        elif isinstance(flow, str) and flow in SR_VLESS_FLOW_MAP:
            xtls_opt = f"xtls={SR_VLESS_FLOW_MAP[flow]}"
        else:
            raise ValueError(f"unsupported Shadowrocket VLESS flow: {flow}")
        options = [
            f"password={node['uuid']}", "tls=true", f"peer={node['servername']}",
            *([xtls_opt] if xtls_opt else []),
            f"pbk={reality['public-key']}",
            f"sid={reality['short-id']}", f"fingerprint={node['client-fingerprint']}",
        ]
    elif kind == "hysteria2":
        options = [f"auth={node['password']}", f"peer={node['sni']}", "alpn=h3"]
        if node.get("ports"):
            options.append(f"mport={node['ports']}")
        for key, sr_key in (("up", "upmbps"), ("down", "downmbps")):
            num = str(node.get(key, "")).strip().split()[0] if node.get(key) else ""
            if num.isdigit():
                options.append(f"{sr_key}={num}")
    elif kind == "trojan":
        options = [f"password={node['password']}", f"peer={node['sni']}"]
        if node.get("alpn"):
            options.append(f"alpn={node['alpn'][0]}")
    elif kind == "http":
        is_tls = bool(node.get("tls"))
        sr_kind = "https" if is_tls else "http"
        fields = [sr_kind, node["server"], str(node["port"])]
        if node.get("username") and node.get("password"):
            fields.extend([str(node["username"]), str(node["password"])])
        if is_tls:
            if node.get("sni"):
                fields.append(f"sni={node['sni']}")
            fields.append("allowInsecure=1" if node.get("skip-cert-verify") else "allowInsecure=0")
        display_name = re.sub(r"(?<![A-Za-z])LA(?![A-Za-z])", "US", node["name"])
        return display_name + " = " + ",".join(fields)
    else:
        raise ValueError(f"unsupported Shadowrocket type: {kind}")
    udp = "1" if node.get("udp", kind in ("hysteria2", "vless")) else "0"
    fields = [kind, node["server"], str(node["port"]), *options, "allowInsecure=0", f"udp={udp}"]
    display_name = re.sub(r"(?<![A-Za-z])LA(?![A-Za-z])", "US", node["name"])
    return display_name + " = " + ",".join(fields)


def build_shadowrocket_conf(profiles, red_nodes, managed_url):
    de_normal = profiles["de_normal"]
    la_normal = profiles["la_normal"]
    edge, hosts, auto, direct = edge_options(profiles)
    raw_extra = profiles.get("extra_proxies") or []
    if not isinstance(raw_extra, list):
        raise ValueError("extra_proxies 必须为列表")
    extra_nodes, extra_hosts, seen_extra_hosts = [], [], set()
    for item in raw_extra:
        if not isinstance(item, dict):
            raise ValueError("extra_proxies 节点必须为对象")
        node = deepcopy(item)
        name = str(node.get("name") or "").strip()
        kind = str(node.get("type") or "").strip()
        server = str(node.get("server") or "").strip()
        port = node.get("port")
        if not name or kind not in ("http", "vless", "hysteria2", "trojan") or not server or type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("extra_proxies 节点缺少必要字段或类型不受支持")
        node["name"], node["type"], node["server"] = name, kind, server
        extra_nodes.append(node)
        try:
            ipaddress.ip_address(server)
            is_ip_host = True
        except ValueError:
            is_ip_host = False
        if not is_ip_host and server not in seen_extra_hosts:
            seen_extra_hosts.add(server)
            extra_hosts.append(server)
    direct = list(dict.fromkeys([*direct, *extra_hosts]))
    own_cidrs = list(dict.fromkeys(
        f"{profile_ipv4(ip)}/32" for ip in (*OWN_SERVER_IPS, *hosts.values())
    ))
    sr_excluded_routes = list(dict.fromkeys((
        "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
        *EXCLUDE_CIDRS,
        *own_cidrs,
    )))
    sr_always_real_ip = list(dict.fromkeys((
        *hosts,
        *extra_hosts,
        *SR_ALWAYS_REAL_IP,
    )))
    china_domains_url = None
    if (
        isinstance(managed_url, str)
        and managed_url.startswith(("http://", "https://"))
        and "," not in managed_url
        and not any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in managed_url)
    ):
        clean_url = managed_url.split("#", 1)[0].split("?", 1)[0]
        scheme_sep = clean_url.find("://")
        after_scheme = clean_url[scheme_sep + 3:]
        authority = after_scheme.split("/", 1)[0]
        host_part = authority.rsplit("@", 1)[-1]
        if host_part.startswith("["):
            valid_host = "]" in host_part and len(host_part.split("]", 1)[0]) > 1
        else:
            valid_host = bool(host_part.split(":", 1)[0])
        if valid_host:
            if "/" in after_scheme and clean_url.endswith(".conf"):
                china_domains_url = clean_url[:-5].rstrip("/") + SR_CHINA_DOMAINS_SUFFIX
            else:
                china_domains_url = clean_url.rstrip("/") + SR_CHINA_DOMAINS_SUFFIX
    sr_rules = list(dict.fromkeys([
        *(f"DOMAIN,{h},DIRECT" for h in direct),
        *(f"DOMAIN-SUFFIX,{s},DIRECT" for s in DIRECT_SUFFIXES),
        *(f"DOMAIN,{h},DIRECT" for h in APPLE_DIRECT_HOSTS),
        *(f"DOMAIN-SUFFIX,{s},{G_MAIN}" for s in APPLE_PROXY_SUFFIXES),
        *(f"DOMAIN-SUFFIX,{s},DIRECT" for s in APPLE_DIRECT_SUFFIXES),
        *(f"DOMAIN,{h},REJECT" for h in BROWSER_DOH_REJECT_HOSTS),
        *(f"DOMAIN-SUFFIX,{s},{G_MAIN}" for s in SR_LEAK_CHECK_SUFFIXES),
        *(f"DOMAIN-SUFFIX,{s},{G_ADS}" for s in SR_AD_SUFFIXES),
        *(f"DOMAIN-SUFFIX,{s},{GROUP_AI}" for s in AI_PROXY_SUFFIXES),
        *(f"DOMAIN-SUFFIX,{s},{GROUP_MEDIA}" for s in MEDIA_DOWNLOAD_SUFFIXES),
        *(f"DOMAIN-SUFFIX,{s},DIRECT" for s in DOMESTIC_SUFFIXES),
        "DOMAIN-SUFFIX,cn,DIRECT",
        *([f"DOMAIN-SET,{china_domains_url},DIRECT"] if china_domains_url else []),
        *(f"IP-CIDR,{cidr},DIRECT,no-resolve" for cidr in own_cidrs),
        "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
        "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
        "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
        "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
        "GEOIP,CN,DIRECT",
        f"FINAL,{G_MAIN}",
    ]))
    extra = [n for nodes in edge.values() for n in nodes]
    all_nodes = de_normal + la_normal + extra + extra_nodes

    import re
    sr_name = lambda name: re.sub(r"(?<![A-Za-z])LA(?![A-Za-z])", "US", name)
    de_names = [sr_name(n["name"]) for n in de_normal]
    la_names = [sr_name(n["name"]) for n in la_normal]
    auto_own_names = [sr_name(n["name"]) for n in extra] + de_names + la_names
    extra_sr_names = [sr_name(n["name"]) for n in extra_nodes]

    main_opts = [auto, *edge, G_DE, G_US, *extra_sr_names]
    ai_edge_order = [
        label for label in ("🇯🇵 东京", "🇸🇬 新加坡", "🇰🇷 首尔")
        if label in edge
    ]
    ai_opts = [*ai_edge_order, G_US, *extra_sr_names, G_DE]
    media_opts = [G_US, G_DE, *edge]

    lines = [
        f"#!MANAGED-CONFIG {managed_url} interval=21600 strict=false",
        "[General]",
        f"update-url = {managed_url}",
        "bypass-system = true",
        "skip-proxy = " + ", ".join(SR_SKIP_PROXY),
        "tun-excluded-routes = " + ", ".join(sr_excluded_routes),
        "ipv6 = false",
        "prefer-ipv6 = false",
        "dns-server = " + ", ".join(SR_DNS_SERVERS),
        "direct-dns-server = " + ", ".join(SR_DNS_SERVERS),
        "proxy-dns-server = " + ", ".join(SR_PROXY_DNS_SERVERS),
        "fallback-dns-server = " + ", ".join(SR_FALLBACK_DNS_SERVERS),
        "dns-direct-system = true",
        "dns-fallback-system = true",
        "dns-direct-fallback-proxy = false",
        *(["hijack-dns = " + ", ".join(SR_HIJACK_DNS)] if SR_HIJACK_DNS else []),
        "udp-policy-not-supported-behaviour = DIRECT",
        "private-ip-answer = true",
        "always-real-ip = " + ", ".join(sr_always_real_ip),
        "",
        "[Proxy]",
        *(shadowrocket_node(n) for n in all_nodes),
        "",
        "[Proxy Group]",
        f"{G_MAIN} = select," + ",".join(main_opts),
        f"{GROUP_AI} = select," + ",".join(ai_opts),
        f"{GROUP_MEDIA} = select," + ",".join(media_opts),
        f"{G_ADS} = select,REJECT,DIRECT",
    ]
    for label, nodes in edge.items():
        lines.append(f"{label} = url-test," + ",".join(sr_name(n["name"]) for n in nodes)
                     + f",url={PROBE},interval=600,tolerance=80")
    lines.extend([
        f"{G_DE} = url-test," + ",".join(de_names) + f",url={PROBE},interval=600,tolerance=80",
        f"{G_US} = url-test," + ",".join(la_names) + f",url={PROBE},interval=600,tolerance=80",
    ])
    lines.extend([
        f"{G_AUTO} = url-test," + ",".join(auto_own_names) + f",url={PROBE},interval=600,tolerance=80",
        "",
        "[Host]",
        *(f"{host} = {address}" for host, address in {**hosts, **OWN_FIXED_HOSTS}.items()),
        "",
        "[Rule]",
        *sr_rules,
        "",
    ])
    return "\n".join(lines)


def node_to_uri(node):
    kind = node["type"]
    name = quote(node["name"], safe="")
    if kind == "vless":
        r = node["reality-opts"]
        q = urlencode({
            "encryption": "none", "flow": node["flow"], "security": "reality",
            "sni": node["servername"], "fp": node["client-fingerprint"],
            "pbk": r["public-key"], "sid": r["short-id"], "type": "tcp",
        })
        return f"vless://{node['uuid']}@{node['server']}:{node['port']}?{q}#{name}"
    if kind == "hysteria2":
        p = {"sni": node["sni"], "alpn": "h3", "insecure": 0}
        if node.get("ports"):
            p["mport"] = node["ports"]
        return urlunsplit(("hysteria2", f"{quote(node['password'], safe='')}@{node['server']}:{node['port']}", "", urlencode(p), name))
    return ""


def build_raw_nodes(profiles):
    all_own = (
        (profiles.get("sg_normal") or [])
        + (profiles.get("jp_normal") or [])
        + (profiles.get("kr_normal") or [])
        + profiles["de_normal"]
        + profiles["la_normal"]
    )
    uris = [u for u in (node_to_uri(n) for n in all_own) if u]
    return base64.b64encode(("\n".join(uris) + "\n").encode()).decode() + "\n"


def build_install_page(
    canonical, mirror_de, managed_url, transfer, start, *, install_clash_url=None, auto=G_AUTO, mirror_sr=None
):
    clash_target = install_clash_url or canonical
    clash_uri = "clash://install-config?url=" + quote(clash_target, safe="") + "&name=" + quote(DISPLAY_NAME, safe="")
    sr_uri = "shadowrocket://config/add/" + managed_url
    sr_mirror_btn = (
        f'\n<a class="btn" href="{escape("shadowrocket://config/add/" + mirror_sr)}">导入 Shadowrocket（德国镜像）</a>'
        if mirror_sr else ""
    )
    sr_mirror_input = (
        f'\n<label style="display:block;margin-top:12px">Shadowrocket 镜像地址（德国，内容一致）</label>\n'
        f'<input readonly value="{escape(mirror_sr)}">'
        if mirror_sr else ""
    )
    return f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer">
<title>{escape(DISPLAY_NAME)}</title>
<style>
:root{{color-scheme:light dark;--bg:#f4f7fb;--ink:#162637;--card:#fff;--blue:#155bce}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--ink);font:16px/1.65 -apple-system,BlinkMacSystemFont,sans-serif}}
main{{max-width:780px;margin:32px auto;padding:0 20px}}h1{{font-size:28px;margin:0 0 8px}}
section{{margin:16px 0;padding:18px 22px;border-radius:14px;background:var(--card)}}
a.btn{{display:inline-block;margin:6px 8px 0 0;padding:9px 14px;border:1px solid var(--blue);border-radius:8px;color:var(--blue);text-decoration:none}}
input{{width:100%;padding:8px;font:inherit;margin-top:6px}}
@media(prefers-color-scheme:dark){{:root{{--bg:#101820;--ink:#edf3fb;--card:#19242e;--blue:#90baff}}}}
</style></head><body><main>
<h1>{escape(DISPLAY_NAME)}</h1>
<section>
<p><strong>🚀 节点选择</strong>：默认「{escape(auto)}」（直接从全部自家节点中按需选延迟最低，不套二级代理组）；<strong>🤖 AI 服务</strong>默认稳定非欧盟节点；<strong>🎬 媒体与下载</strong>默认走不限流美西/德国节点。</p>
<p>本机网卡统计（自 {escape(start)}）：<strong>{escape(transfer)}</strong></p>
</section>
<section>
<h2>一键导入</h2>
<a class="btn" href="{escape(clash_uri)}">导入 Clash Verge / Clash Mi</a>
<a class="btn" href="{escape(sr_uri)}">导入 Shadowrocket</a>{sr_mirror_btn}
</section>
<section>
<label>主订阅地址（美西）</label>
<input readonly value="{escape(canonical)}">
<label style="display:block;margin-top:12px">镜像订阅地址（德国，内容一致）</label>
<input readonly value="{escape(mirror_de)}">{sr_mirror_input}
</section>
</main></body></html>"""


def _domain_is_denied(host: str, denylist: FrozenSet[str] = SR_CHINA_DOMAINS_DENYLIST) -> bool:
    if host in denylist:
        return True
    pos = host.find(".")
    while pos != -1:
        if host[pos + 1:] in denylist:
            return True
        pos = host.find(".", pos + 1)
    return False


def sanitize_china_domains(
    raw_text: str,
    *,
    min_entries: int = SR_CHINA_DOMAINS_MIN_ENTRIES,
    denylist: FrozenSet[str] = SR_CHINA_DOMAINS_DENYLIST,
) -> List[str]:
    if not isinstance(raw_text, str):
        raise ValueError("国内域名名单必须为文本")
    if "\x00" in raw_text or "\u2028" in raw_text or "\u2029" in raw_text:
        raise ValueError("国内域名名单包含非法空字节或行分隔符")
    if raw_text.startswith("\ufeff"):
        raw_text = raw_text[1:]
    entries: List[str] = []
    seen: Set[str] = set()
    for raw_line in raw_text.split("\n"):
        if raw_line.endswith("\r"):
            raw_line = raw_line[:-1]
        if "\r" in raw_line:
            raise ValueError("国内域名名单包含非法回车符")
        line = raw_line.strip(" \t")
        if not line:
            continue
        if line.startswith("#"):
            if line.startswith("#!"):
                raise ValueError("国内域名名单不得包含配置指令头")
            continue
        normalized = line.lower()
        if not SR_CHINA_DOMAIN_RE.fullmatch(normalized):
            raise ValueError("国内域名名单包含非法规则或域名格式")
        bare = normalized[1:] if normalized.startswith(".") else normalized
        if len(bare) > 253 or bare.rsplit(".", 1)[-1].isdigit() or _is_ip(bare):
            raise ValueError("国内域名名单包含超长域名、纯数字顶级域或 IP 地址")
        if _domain_is_denied(bare, denylist):
            continue
        if normalized not in seen:
            seen.add(normalized)
            entries.append(normalized)
    if len(entries) < min_entries:
        raise ValueError(f"国内域名名单有效条数不足：{len(entries)} < {min_entries}")
    return entries


def fallback_china_domains_text(denylist: FrozenSet[str] = SR_CHINA_DOMAINS_DENYLIST) -> str:
    raw = "\n".join(f".{suffix.strip().lstrip('.')}" for suffix in DOMESTIC_SUFFIXES if suffix and suffix.strip())
    entries = sanitize_china_domains(raw, min_entries=1, denylist=denylist)
    return "\n".join(entries) + "\n"


def fallback_china_domains_bytes(denylist: FrozenSet[str] = SR_CHINA_DOMAINS_DENYLIST) -> bytes:
    return fallback_china_domains_text(denylist).encode("utf-8")


def _save_text_atomic(path: Path, text: str, mode: int = 0o600) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_symlink():
        raise ValueError("拒绝覆写符号链接缓存文件")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as handle:
            os.fchmod(handle.fileno(), mode)
            handle.write(text.encode("utf-8"))
            handle.flush()
            os.fsync(handle.fileno())
        if path.is_symlink():
            raise ValueError("拒绝覆写符号链接缓存文件")
        os.replace(tmp_name, path)
        try:
            dir_fd = os.open(str(path.parent), os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
    finally:
        if os.path.exists(tmp_name):
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


class _SafeChinaDomainsRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raw_dst = urlsplit(newurl)
        resolved = newurl if raw_dst.scheme else urljoin(req.full_url, newurl)
        src_scheme = urlsplit(req.full_url).scheme.lower()
        dst = urlsplit(resolved)
        dst_scheme = dst.scheme.lower()
        if dst_scheme not in ("http", "https") or not dst.netloc:
            raise ValueError("国内域名名单跳转到非 HTTP/HTTPS 或空主机地址")
        if src_scheme == "https" and dst_scheme != "https":
            raise ValueError("拒绝国内域名名单从 HTTPS 降级重定向至 HTTP")
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def _fetch_china_domains(url: str, timeout: int, max_bytes: int) -> bytes:
    parsed = urlsplit(url)
    src_scheme = parsed.scheme.lower()
    if src_scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("国内域名名单仅允许带有效主机的 HTTP/HTTPS 来源")
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "HKG-Sub-ChinaDomains/1"},
    )
    opener = urllib.request.build_opener(_SafeChinaDomainsRedirectHandler())
    with opener.open(request, timeout=timeout) as response:
        final_url = response.geturl() if hasattr(response, "geturl") else url
        if final_url:
            final_parsed = urlsplit(final_url)
            final_scheme = final_parsed.scheme.lower()
            if final_scheme not in ("http", "https") or not final_parsed.netloc:
                raise ValueError("国内域名名单跳转到非 HTTP/HTTPS 协议")
            if src_scheme == "https" and final_scheme != "https":
                raise ValueError("拒绝国内域名名单从 HTTPS 降级重定向至 HTTP")
        status = getattr(response, "status", 200)
        if status != 200:
            raise ValueError(f"上游返回非 200 状态码：{status}")
        data = response.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError("上游国内域名名单超过大小限制")
    return data


class ChinaDomainCache:
    """后台异步缓存并清洗 Shadowrocket 国内 DOMAIN-SET，永不阻塞订阅或规则请求。"""

    def __init__(
        self,
        path: Union[Path, str],
        *,
        url: str = SR_CHINA_DOMAINS_URL,
        refresh_interval: int = SR_CHINA_DOMAINS_REFRESH_INTERVAL,
        retry_backoff: int = SR_CHINA_DOMAINS_RETRY_BACKOFF,
        timeout: int = SR_CHINA_DOMAINS_TIMEOUT,
        max_bytes: int = SR_CHINA_DOMAINS_MAX_BYTES,
        min_entries: int = SR_CHINA_DOMAINS_MIN_ENTRIES,
        denylist: FrozenSet[str] = SR_CHINA_DOMAINS_DENYLIST,
        fetcher: Optional[Callable[[str, int, int], bytes]] = None,
    ):
        self.path = Path(path)
        self.url = url
        self.refresh_interval = refresh_interval
        self.retry_backoff = retry_backoff
        self.timeout = timeout
        self.max_bytes = max_bytes
        self.min_entries = min_entries
        self.denylist = denylist
        self._fetcher = fetcher or _fetch_china_domains
        self._fallback_bytes: bytes = fallback_china_domains_bytes(denylist)
        self._lock = Lock()
        self._op_lock = Lock()
        self._body: Optional[bytes] = None
        self._disk_mtime_ns: Optional[int] = None
        self._disk_sig: Optional[tuple] = None
        self._ignored_disk_sig: Optional[tuple] = None
        self._gen: int = 0
        self._updated_at: float = 0.0
        self._retry_after: float = 0.0
        self._refreshing: bool = False
        self._try_reload_disk()

    def _try_reload_disk(self) -> None:
        with self._lock:
            known_sig = self._disk_sig
            ignored_sig = self._ignored_disk_sig
            start_gen = self._gen
        try:
            st = os.lstat(self.path)
        except OSError:
            return
        if not stat.S_ISREG(st.st_mode) or st.st_size <= 0 or st.st_size > self.max_bytes:
            return
        sig = (st.st_mtime_ns, st.st_size, st.st_ino)
        if sig == known_sig or sig == ignored_sig:
            return
        try:
            raw = self.path.read_bytes()
            if len(raw) > self.max_bytes:
                raise ValueError("磁盘缓存超过大小限制")
            entries = sanitize_china_domains(
                raw.decode("utf-8-sig"),
                min_entries=self.min_entries,
                denylist=self.denylist,
            )
            encoded = ("\n".join(entries) + "\n").encode("utf-8")
            post_st = os.lstat(self.path)
            if not stat.S_ISREG(post_st.st_mode):
                return
            post_sig = (post_st.st_mtime_ns, post_st.st_size, post_st.st_ino)
            mtime_ns = post_st.st_mtime_ns
            updated_at = post_st.st_mtime
        except (OSError, UnicodeDecodeError, ValueError):
            with self._lock:
                if self._gen == start_gen:
                    self._ignored_disk_sig = sig
            return
        with self._lock:
            if self._gen == start_gen:
                self._body = encoded
                self._disk_mtime_ns = mtime_ns
                self._disk_sig = post_sig
                self._ignored_disk_sig = None
                self._updated_at = updated_at
                self._gen += 1

    def refresh_once(self) -> bytes:
        with self._op_lock:
            if self.path.is_symlink():
                raise ValueError("拒绝覆写符号链接缓存文件")
            raw = self._fetcher(self.url, self.timeout, self.max_bytes)
            if not isinstance(raw, (bytes, bytearray)) or len(raw) > self.max_bytes:
                raise ValueError("上游国内域名名单响应无效或超限")
            entries = sanitize_china_domains(
                bytes(raw).decode("utf-8-sig"),
                min_entries=self.min_entries,
                denylist=self.denylist,
            )
            clean_text = "\n".join(entries) + "\n"
            encoded = clean_text.encode("utf-8")
            now = time.time()
            with self._lock:
                self._body = encoded
                self._updated_at = now
                self._retry_after = 0.0
                self._gen += 1
            try:
                _save_text_atomic(self.path, clean_text, mode=0o600)
                try:
                    st = os.lstat(self.path)
                    if stat.S_ISREG(st.st_mode):
                        with self._lock:
                            self._disk_mtime_ns = st.st_mtime_ns
                            self._disk_sig = (st.st_mtime_ns, st.st_size, st.st_ino)
                            self._ignored_disk_sig = None
                except OSError:
                    pass
            except OSError as exc:
                logging.warning("落盘国内域名名单失败，继续保留内存最新缓存: %s", type(exc).__name__)
            return encoded

    def _run_refresh(self) -> bool:
        try:
            self.refresh_once()
            return True
        except Exception as exc:
            with self._lock:
                self._retry_after = time.time() + self.retry_backoff
            logging.warning("更新国内域名名单失败，继续使用现有缓存: %s", type(exc).__name__)
            return False
        finally:
            with self._lock:
                self._refreshing = False

    def refresh(self, *, force: bool = True) -> bool:
        with self._lock:
            if self._refreshing:
                return False
            now = time.time()
            if not force:
                if now < self._retry_after:
                    return False
                if self._body is not None and 0 <= now - self._updated_at < self.refresh_interval:
                    return False
            self._refreshing = True
        return self._run_refresh()

    def trigger_refresh(self, *, force: bool = False) -> bool:
        with self._lock:
            if self._refreshing:
                return False
            now = time.time()
            if not force:
                if now < self._retry_after:
                    return False
                if self._body is not None and 0 <= now - self._updated_at < self.refresh_interval:
                    return False
            self._refreshing = True
        try:
            Thread(target=self._run_refresh, daemon=True, name="sr-china-domains").start()
        except Exception as exc:
            with self._lock:
                self._refreshing = False
            logging.warning("启动国内域名名单后台刷新线程失败: %s", type(exc).__name__)
            return False
        return True

    def periodic(self) -> None:
        while True:
            time.sleep(min(3600, max(60, self.retry_backoff)))
            try:
                self.trigger_refresh(force=False)
            except Exception as exc:
                logging.warning("定时检查国内域名名单失败: %s", type(exc).__name__)

    def get_bytes(self) -> bytes:
        self._try_reload_disk()
        need_refresh = False
        with self._lock:
            now = time.time()
            body = self._body if self._body is not None else self._fallback_bytes
            stale = self._body is None or not (0 <= now - self._updated_at < self.refresh_interval)
            if stale and now >= self._retry_after and not self._refreshing:
                self._refreshing = True
                need_refresh = True
        if need_refresh:
            try:
                Thread(target=self._run_refresh, daemon=True, name="sr-china-domains").start()
            except Exception as exc:
                with self._lock:
                    self._refreshing = False
                logging.warning("启动国内域名名单后台刷新线程失败: %s", type(exc).__name__)
        return body

    def get_text(self) -> str:
        return self.get_bytes().decode("utf-8")


def make_handler(profiles, traffic, red_sub=None, *, sub_domain=None, mirror_domain=None, china_domains=None):
    active_domain = (sub_domain if sub_domain is not None else DOMAIN).strip() or PRIMARY_LA_DOMAIN
    active_mirror = (mirror_domain if mirror_domain is not None else MIRROR_DOMAIN).strip() or PRIMARY_DE_DOMAIN
    fallback_china_domains = fallback_china_domains_bytes() if china_domains is None else None
    allowed = {
        h.lower()
        for h in (
            active_domain,
            active_mirror,
            PRIMARY_LA_DOMAIN,
            PRIMARY_DE_DOMAIN,
        )
        if h
    }

    class Handler(BaseHTTPRequestHandler):
        timeout = 10

        def log_message(self, *_):
            pass

        def do_HEAD(self):
            self.do_GET()

        def do_GET(self):
            parsed = urlsplit(self.path)
            if not parsed.path.startswith("/s/"):
                return self.send_error(404)
            host = self.headers.get("Host", "").partition(":")[0].strip().lower()
            if host not in allowed:
                return self.send_error(404)
            path = parsed.path[3:]
            is_china_domains = path.endswith(SR_CHINA_DOMAINS_SUFFIX)
            is_conf = (not is_china_domains) and path.endswith(".conf")
            if is_china_domains:
                suffix = SR_CHINA_DOMAINS_SUFFIX
            elif is_conf:
                suffix = ".conf"
            else:
                suffix = "/" + TITLE + ".yaml"
            if not path.endswith(suffix):
                return self.send_error(404)
            token = path[:-len(suffix)]
            digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
            token_ok = hmac.compare_digest(digest, profiles["token_sha256"])
            if not token_ok or not token or "/" in token:
                return self.send_error(404)

            if is_china_domains:
                if parsed.query:
                    return self.send_error(404)
                try:
                    body = china_domains.get_bytes() if china_domains is not None else fallback_china_domains
                except Exception as exc:
                    logging.error("读取国内域名名单失败: %s", type(exc).__name__)
                    return self.send_error(503)
                etag = f'"{hashlib.sha256(body).hexdigest()[:32]}"'
                raw_inm = self.headers.get("If-None-Match", "")
                matched_etag = False
                if raw_inm:
                    for candidate in raw_inm.split(","):
                        tag = candidate.strip()
                        if tag == "*":
                            matched_etag = True
                            break
                        if tag.startswith("W/"):
                            tag = tag[2:].strip()
                        if tag == etag:
                            matched_etag = True
                            break
                if matched_etag:
                    self.send_response(304)
                    self.send_header("ETag", etag)
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Referrer-Policy", "no-referrer")
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.send_header("X-Frame-Options", "DENY")
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("ETag", etag)
                self.send_header("Cache-Control", "no-store")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)
                return

            managed_host = resolve_managed_host(host, active_domain)
            canonical = f"https://{PRIMARY_LA_DOMAIN}/s/{token}/{TITLE}.yaml"
            mirror_de = f"https://{PRIMARY_DE_DOMAIN}/s/{token}/{TITLE}.yaml"
            mirror_de_sr = f"https://{PRIMARY_DE_DOMAIN}/s/{token}.conf"
            install_clash = f"https://{managed_host}/s/{token}/{TITLE}.yaml"
            managed = f"https://{managed_host}/s/{token}.conf"
            homepage = f"https://{managed_host}/s/{token}/{TITLE}.yaml?format=install"

            requested = parse_qs(parsed.query).get("format", [""])[0]
            agent = self.headers.get("User-Agent", "").lower()
            if requested:
                kind = requested
            elif is_conf:
                kind = "shadowrocket"
            elif "text/html" in self.headers.get("Accept", "") and not any(
                x in agent for x in ("clash", "mihomo", "stash", "curl", "wget", "dart", "okhttp", "cfnetwork")
            ):
                kind = "install"
            else:
                kind = "clash"

            since, received, sent = traffic.usage()
            started = dt.datetime.fromtimestamp(since, dt.timezone(dt.timedelta(hours=8)))
            start = started.strftime("%Y-%m-%d %H:%M 北京时间")
            transfer = f"↑ {usage_size(received)} / ↓ {usage_size(sent)}"
            red_nodes = red_nodes_from_source(red_sub)

            try:
                if kind == "clash":
                    cfg = build_clash_config(profiles, red_nodes)
                    if "clash-verge" in agent:
                        text = json.dumps(cfg, ensure_ascii=False)
                    else:
                        text = yaml.safe_dump(cfg, allow_unicode=True, sort_keys=False)
                    mime, ext = "text/yaml", ".yaml"
                elif kind == "shadowrocket":
                    text = build_shadowrocket_conf(profiles, red_nodes, managed)
                    mime, ext = "text/plain", ".conf"
                elif kind == "nodes":
                    text = build_raw_nodes(profiles)
                    mime, ext = "text/plain", ".txt"
                elif kind == "install":
                    text = build_install_page(
                        canonical,
                        mirror_de,
                        managed,
                        transfer,
                        start,
                        install_clash_url=install_clash,
                        auto=edge_options(profiles)[2],
                        mirror_sr=mirror_de_sr,
                    )
                    mime, ext = "text/html", None
                else:
                    return self.send_error(400)
            except Exception as exc:
                logging.error("渲染订阅失败: %s", type(exc).__name__)
                return self.send_error(503)

            body = text.encode("utf-8")
            self.send_response(200)
            self.send_header("Subscription-Userinfo", f"upload={received}; download={sent}")
            self.send_header("Content-Type", mime + "; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Vary", "User-Agent, Accept")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            profile_title = "base64:" + base64.b64encode(DISPLAY_NAME.encode("utf-8")).decode("ascii")
            self.send_header("Profile-Update-Interval", "6")
            self.send_header("Profile-Title", profile_title)
            self.send_header("Profile-Web-Page-Url", homepage)
            if ext:
                disposition = f'attachment; filename="{TITLE}{ext}"'
                if kind == "clash" and "clash-verge" in agent:
                    disposition += "; filename*=UTF-8''" + quote(DISPLAY_NAME, safe="")
                self.send_header("Content-Disposition", disposition)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

    return Handler


def validate_live(profiles):
    _, hosts, _, _ = edge_options(profiles)
    for host, value in {**OWN_FIXED_HOSTS, **hosts}.items():
        ip = ipaddress.IPv4Address(profile_ipv4(value))
        if not ip.is_global or host.endswith(".example.com"):
            raise ValueError("上线前请提供真实的节点域名和公网地址")
    for code in ("la", "de"):
        if not profiles.get(code + "_normal") or any(
            n["server"] != node_domain(code) for n in profiles[code + "_normal"]
        ):
            raise ValueError("主节点配置缺失或域名不一致")
    if profiles.get("token_sha256") == hashlib.sha256(b"sample-only-replace-before-use").hexdigest():
        raise ValueError("不能上线使用示例订阅口令")
    if not re.fullmatch(r"[0-9a-f]{64}", profiles.get("token_sha256", "")):
        raise ValueError("缺少订阅口令摘要")


def serve():
    if {DOMAIN, MIRROR_DOMAIN} != {PRIMARY_LA_DOMAIN, PRIMARY_DE_DOMAIN}:
        raise ValueError("订阅服务需要两个不同的新域名")
    credentials = Path(os.environ["CREDENTIALS_DIRECTORY"])
    profiles = json.loads((credentials / "profile").read_text(encoding="utf-8"))
    validate_live(profiles)
    state = Path(os.environ["STATE_DIRECTORY"])
    traffic = Traffic(state / "usage.json")
    Thread(target=traffic.periodic, daemon=True).start()

    red_src = credentials / "red-source"
    red_sub = RedSubscription(red_src, state / "red-nodes.json") if (RedSubscription and red_src.exists()) else None
    if red_sub:
        Thread(target=red_sub.periodic, daemon=True, name="red-subscription").start()

    china_domains = ChinaDomainCache(state / SR_CHINA_DOMAINS_FILENAME)
    china_domains.trigger_refresh()
    Thread(target=china_domains.periodic, daemon=True, name="sr-china-domains-periodic").start()

    handler = make_handler(
        profiles,
        traffic,
        red_sub,
        sub_domain=DOMAIN,
        mirror_domain=MIRROR_DOMAIN,
        china_domains=china_domains,
    )
    port = int(os.environ.get("HKG_SUBSCRIPTION_PORT", "18082"))
    server = ThreadingHTTPServer(("127.0.0.1", port), handler)
    server.daemon_threads = True
    server.serve_forever()


if __name__ == "__main__":
    serve()
