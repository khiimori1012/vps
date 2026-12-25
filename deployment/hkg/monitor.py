#!/usr/bin/env python3
"""Read HKG's local state on the VPS and test its public services from the Mac."""

from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import datetime as dt
import fcntl
import json
import math
import os
from pathlib import Path
import posixpath
import re
import secrets
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
from urllib.parse import unquote_to_bytes, urlsplit

if __package__:
    from .serverchan import read_sendkey, submit
else:
    from serverchan import read_sendkey, submit


HKG = os.getenv("VPS_LA_IP", "192.0.2.10")
SITE = os.getenv("VPS_SITE", "ops.example.com")
DOMAIN = os.getenv("VPS_LA_DOMAIN", "laconnect.example.com")
ACTIVE_DOMAINS = (DOMAIN,)
TRACE = "https://www.cloudflare.com/cdn-cgi/trace"
MIHOMO = os.getenv("MIHOMO_BIN", "mihomo")
SERVER_STATE = Path("/var/lib/private/hkg-vps-monitor/latest.json")
SUB_STATE_DIR = Path("/run/hkg-sub-state")
FALLBACK_SUB_STATE_DIR = Path("/var/lib/private/hkg-domain-subscription")
PROJECT = Path(__file__).resolve().parents[2]
LOCAL_STATE = Path(os.getenv("VPS_MONITOR_DIR", Path.home() / ".local/state/vps"))
ACCOUNT = Path(os.getenv("VPS_SUB_FILE", Path.home() / ".config/vps/subscription.txt"))
CN = dt.timezone(dt.timedelta(hours=8))
MAX_SAMPLE_GAP_SECONDS = 25 * 60
RED_MAX_AGE_SECONDS = 1250
ALERT_RETRY_SECONDS = 15 * 60
LEDGER_KEEP_SECONDS = 90 * 86400
LOG_KEEP_DAYS = 30
NGINX_ACCESS_LOG = Path(os.getenv("VPS_ACCESS_LOG", "/var/log/nginx/ops-access.log"))
NGINX_BLOCKED_LOG = Path(os.getenv("VPS_BLOCKED_LOG", "/var/log/nginx/ops-blocked.log"))
BANDWIDTH_LIMIT_MBPS = 20
DAILY_TRAFFIC_LIMIT_GIB = 100
ABUSE_CONN_AND_BW_CONNS = 500
ABUSE_CONN_AND_BW_MBPS = 10
ABUSE_ESTABLISHED_CONNS = 1500
ABUSE_SYN_RECV_CONNS = 300
ABUSE_WEB_REQS_10M = 35000
ABUSE_WEB_5XX_10M = 500
ABUSE_WEB_429_MIN = 500
ABUSE_WEB_429_PERCENT = 5
ABUSE_WEB_5XX_MIN = 50
ABUSE_WEB_5XX_PERCENT = 1
SERVER_SAMPLE_SECONDS = 10 * 60
WEB_LOG_MAX_READ_BYTES = 64 * 1024 * 1024
WEB_LOG_COLD_LOOKBACK_BYTES = 16 * 1024 * 1024
IMMEDIATE_ALERT_CHECKS = frozenset({"带宽使用", "24 小时流量"})
RED_CHECK = "外部备用"
RED_FRESHNESS_CHECK = "外部检测更新"
UNITS = tuple(os.getenv("VPS_UNITS", "nginx.service ssh.service hkg-domain-subscription.service").split())
TIMERS = tuple(os.getenv("VPS_TIMERS", "certbot.timer").split())
PORTS = {"vless": int(os.getenv("VPS_STABLE_PORT", "9445")),
         "hysteria2": int(os.getenv("VPS_FAST_PORT", "8445"))}
NAMES = {"vless": "VLESS", "hysteria2": "Hysteria2"}
LOCAL_ALERTS = {
    "nginx.service": "网站入口服务",
    "ssh.service": "远程登录服务",
    "hkg-firewall.service": "防火墙服务",
    "hkg-domain-subscription.service": "VPN 订阅服务",
    "hkg-domain-vpn.service": "在用 VPN 服务",
    "hkg-domain-hopping.service": "Hysteria2 端口轮换",
    **{host + " 证书有效期": host + " 证书" for host in (SITE, DOMAIN)},
    "系统负载": "系统持续高负载",
    "内存余量": "可用内存低于 10%",
    "磁盘余量": "磁盘使用达到 90%",
    "流量记录": "流量统计超过 3 分钟未更新",
    "带宽使用": f"连续 10 分钟平均带宽达到 {BANDWIDTH_LIMIT_MBPS} Mbps",
    "访问异常": "网站访问异常",
    "24 小时流量": f"过去 24 小时整机双向流量达到 {DAILY_TRAFFIC_LIMIT_GIB} GiB",
    RED_CHECK: "外部备用线路异常",
    RED_FRESHNESS_CHECK: "外部备用线路的检测结果超过 20 分钟未更新",
    "Hysteria2 UDP 监听": "Hysteria2 服务端口未监听",
}
ALERT_TITLE_LABELS = {
    "nginx.service": "网站服务异常",
    "ssh.service": "SSH服务异常",
    "hkg-firewall.service": "防火墙异常",
    "hkg-domain-subscription.service": "VPN订阅异常",
    "hkg-domain-vpn.service": "VPN服务异常",
    "hkg-domain-hopping.service": "端口轮换异常",
    **{host + " 证书有效期": "HTTPS证书临期" for host in (SITE, DOMAIN)},
    "系统负载": "CPU高负载",
    "内存余量": "内存不足",
    "磁盘余量": "磁盘不足",
    "流量记录": "流量统计中断",
    "带宽使用": f"带宽超{BANDWIDTH_LIMIT_MBPS}M",
    "访问异常": "疑似爬虫或DDoS",
    "24 小时流量": f"24小时流量超{DAILY_TRAFFIC_LIMIT_GIB}G",
    RED_CHECK: "外部备用异常",
    RED_FRESHNESS_CHECK: "外部检测超时",
    "Hysteria2 UDP 监听": "VPN端口未监听",
}


def command(args, *, payload=None, timeout=15):
    return subprocess.run(args, input=payload, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          timeout=timeout, check=False)


def read_json(path):
    try:
        data = json.loads(path.read_text())
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def write_json(path, record, owner=None):
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False) as out:
        temp = Path(out.name)
        try:
            if owner is not None:
                os.fchown(out.fileno(), *owner)
            os.fchmod(out.fileno(), 0o600)
            json.dump(record, out, ensure_ascii=False)
            out.write("\n")
            out.flush()
            os.fsync(out.fileno())
            temp.replace(path)
            directory = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            temp.unlink(missing_ok=True)


def prune_jsonl(directory, now, keep_days=LOG_KEEP_DAYS):
    cutoff = (dt.datetime.fromtimestamp(now, CN) - dt.timedelta(days=keep_days)).strftime("%Y-%m-%d")
    for item in directory.glob("????-??-??.jsonl"):
        if item.stem < cutoff:
            try:
                item.unlink()
            except OSError:
                pass


def https(url, *, proxy=None, agent="Mozilla/5.0 HKG-VPS-Monitor"):
    """Keep private URLs and test proxy passwords in stdin."""
    settings = f"url = {json.dumps(url, ensure_ascii=False)}\n"
    with tempfile.TemporaryDirectory(prefix="hkg-http-") as folder:
        body, headers = (Path(folder) / name for name in ("body", "headers"))
        args = ["/usr/bin/curl", "-q", "--config", "-", "--silent", "--proto", "=https",
                "--connect-timeout", "5", "--max-time", "12", "--max-filesize", "2097152",
                "--compressed", "--user-agent", agent, "--output", str(body), "--dump-header",
                str(headers), "--write-out",
                "%{http_code} %{time_connect} %{time_appconnect} %{time_starttransfer} %{time_total} %{size_download}"]
        if proxy:
            port, password = proxy
            args += ["--noproxy", "", "--proxy", f"http://127.0.0.1:{port}"]
            settings += f'proxy-user = "probe:{password}"\n'
        else:
            args += ["--noproxy", "*"]
            if sys.platform == "darwin":
                args += ["--interface", "en0"]
        try:
            result = command(args, payload=settings.encode(), timeout=16)
        except (OSError, subprocess.TimeoutExpired) as error:
            return {"http": None, "curl": type(error).__name__}, b"", b""
        fields = result.stdout.decode().split()
        if len(fields) != 6:
            return {"http": None, "curl": result.returncode}, b"", b""
        code, tcp, tls, first, total, size = fields
        timing = {"http": int(code), "curl": result.returncode, "tcp_ms": round(float(tcp) * 1000),
                  "tls_ms": round(float(tls) * 1000), "first_ms": round(float(first) * 1000),
                  "total_ms": round(float(total) * 1000), "bytes": round(float(size))}
        return timing, body.read_bytes() if body.exists() else b"", headers.read_bytes() if headers.exists() else b""


def site_requests():
    paths = {"网站首页": ("/", 200), "网站入口": (os.getenv("VPS_ENTRY_PATH", "/__entry_health"), 204),
             "应用健康": (os.getenv("VPS_HEALTH_PATH", "/api/health"), 200)}

    def observe(item):
        label, (path, expected) = item
        result, body, headers = https(f"https://{SITE}{path}")
        ok = result["http"] == expected and result["curl"] == 0
        if label == "应用健康":
            try:
                ok = ok and json.loads(body).get("status") == "ok"
            except (ValueError, AttributeError):
                ok = False
        elif label == "网站首页":
            ok = ok and b"<title" in body.lower()
        return label, {**result, "ok": ok}

    with ThreadPoolExecutor(max_workers=3) as pool:
        return dict(pool.map(observe, paths.items()))


def selected_nodes(profile):
    found = {}
    for node in profile.get("proxies", []):
        kind = node.get("type")
        if (kind in PORTS and node.get("port") == PORTS[kind]
                and node.get("server") in (HKG, *ACTIVE_DOMAINS)
                and str(node.get("name", "")).startswith(("洛杉矶·", "美西", "LA-"))
                and not node.get("skip-cert-verify")):
            found[kind] = {**node, "server": HKG}
    return found


def vpn_requests(profile):
    nodes = selected_nodes(profile)
    results = {label: {"ok": False, "reason": "配置中未取得线路"} for label in NAMES.values()}
    if not nodes:
        return results
    password = secrets.token_urlsafe(20)
    with tempfile.TemporaryDirectory(prefix="hkg-vpn-monitor-") as directory:
        with ExitStack() as sockets:
            ports = {}
            for kind in nodes:
                listener = sockets.enter_context(socket.socket())
                listener.bind(("127.0.0.1", 0))
                ports[kind] = listener.getsockname()[1]
            config = {"mode": "rule", "allow-lan": False, "log-level": "silent", "interface-name": "en0",
                      "authentication": ["probe:" + password], "tun": {"enable": False},
                      "proxies": list(nodes.values()), "rules": ["MATCH,REJECT"],
                      "listeners": [{"type": "mixed", "name": kind, "listen": "127.0.0.1", "port": port,
                                     "proxy": nodes[kind]["name"]} for kind, port in ports.items()]}
            path = Path(directory) / "profile.json"
            write_json(path, config)
        args = [MIHOMO, "-d", directory, "-f", str(path)]
        proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            for _ in range(35):
                try:
                    for port in ports.values():
                        with socket.create_connection(("127.0.0.1", port), timeout=0.12):
                            pass
                    break
                except OSError:
                    if proc.poll() is not None:
                        raise RuntimeError("独立探测程序未启动")
                    time.sleep(0.1)
            else:
                raise RuntimeError("独立探测端口未就绪")

            def observe(item):
                kind, port = item
                timing, body, _ = https(TRACE, proxy=(port, password))
                ok = timing["curl"] == 0 and timing["http"] == 200 and f"ip={HKG}".encode() in body.splitlines()
                return NAMES[kind], {**timing, "ok": ok}

            with ThreadPoolExecutor(max_workers=len(ports)) as pool:
                results.update(pool.map(observe, ports.items()))
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
    return results


def services():
    args = ["/usr/bin/systemctl", "show", "--property=Id,ActiveState", *UNITS, *TIMERS]
    response = command(args)
    if response.returncode:
        raise RuntimeError("系统服务状态读取失败")
    data = response.stdout.decode().split("\n\n")
    states = {}
    for block in data:
        fields = dict(row.split("=", 1) for row in block.splitlines() if "=" in row)
        if "Id" in fields:
            states[fields["Id"]] = fields.get("ActiveState", "unknown")
    return {name: states.get(name, "unknown") for name in (*UNITS, *TIMERS)}


def sanitized_sub_inputs(sub_dir=None):
    """提取流量计数与外部健康摘要（剔除连接密码），新机缺文件时返回空字典。"""
    if sub_dir is None:
        sub_dir = SUB_STATE_DIR if SUB_STATE_DIR.exists() else FALLBACK_SUB_STATE_DIR
    usage = read_json(sub_dir / "usage.json")
    red = read_json(sub_dir / "red-nodes.json")
    red_summary = {}
    if red:
        red_summary = {
            "checked_at": red.get("checked_at"),
            "healthy": red.get("healthy", 0),
            "selected": bool(red.get("selected")),
        }
    return {"usage": usage, "red": red_summary}


def read_log_increment(path, cursor, *, max_bytes=WEB_LOG_MAX_READ_BYTES,
                       cold_lookback_bytes=WEB_LOG_COLD_LOOKBACK_BYTES):
    """按 inode 与字节偏移增量读取日志；冷启动仅回看末尾，轮转自动从头读。"""
    try:
        st = path.stat()
    except OSError:
        return [], None, False, True
    inode, size = st.st_ino, st.st_size
    if (isinstance(cursor, dict) and cursor.get("inode") == inode
            and isinstance(cursor.get("offset"), int) and 0 <= cursor["offset"] <= size):
        start, cold_start = cursor["offset"], False
    elif cursor is None:
        start, cold_start = max(0, size - cold_lookback_bytes), True
    else:
        start, cold_start = 0, False
    truncated = (size - start) > max_bytes
    read_limit = max_bytes if truncated else (size - start)
    lines = []
    if read_limit > 0:
        try:
            with path.open("rb") as fp:
                fp.seek(start)
                if start > 0 and cold_start:
                    fp.readline()
                chunk = fp.read(read_limit)
                if truncated:
                    # 丢弃末尾可能截断的半行，游标直接追平到当前末尾避免积压
                    last_nl = chunk.rfind(b"\n")
                    if last_nl >= 0:
                        chunk = chunk[:last_nl + 1]
                lines = chunk.splitlines()
                new_offset = size if truncated else fp.tell()
        except OSError:
            return [], cursor, False, cold_start
    else:
        new_offset = size
    return lines, {"inode": inode, "offset": new_offset}, truncated, cold_start


DEPLOY_MAINTENANCE_FILE = Path("/run/ops-deploy-maintenance.json")
MAX_MAINT_WINDOW_SECONDS = 300
MAINT_PRE_GRACE_SECONDS = 5
MAINT_POST_GRACE_SECONDS = 15
ANUBIS_CHALLENGE = b"/.within.website/x/cmd/anubis/api/pass-challenge"
LOG_TIMESTAMP = re.compile(
    rb"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?([Zz]|[+-](?:[01]\d|2[0-3]):?[0-5]\d) "
)


def _finite_time(value):
    # Very large JSON integers may overflow on conversion to a float.
    try:
        return type(value) in (int, float) and math.isfinite(value)
    except OverflowError:
        return False


def _maintenance_intervals(data, now, post_grace):
    """Both readers run standalone. Keep bounds identical, including both endpoints."""
    if not isinstance(data, dict) or not _finite_time(now):
        return []
    version = data.get("version", 1)
    rows = data.get("windows", [data])
    if type(version) is not int or version != 1 or not isinstance(rows, list):
        return []

    intervals = []
    for index, row in enumerate(rows[:64]):
        if not isinstance(row, dict):
            continue
        version = row.get("version", 1)
        if type(version) is not int or version != 1:
            continue
        start, expiry, end = row.get("started_at"), row.get("expires_at"), row.get("ended_at")
        if not (_finite_time(start) and _finite_time(expiry) and expiry > start
                and max(0, now - 7200) <= start <= now + 60):
            continue
        window_id = row.get("id", index)  # integer positions never collide with explicit strings
        if "id" in row and (not isinstance(window_id, str) or not window_id.strip()):
            continue
        stop = end + post_grace if _finite_time(end) and end >= start else expiry
        intervals.append((window_id, start - MAINT_PRE_GRACE_SECONDS,
                          min(stop, start + MAX_MAINT_WINDOW_SECONDS), row))
    return intervals


def _read_maintenance(path, now, post_grace):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return []
            with os.fdopen(fd, "rb", closefd=False) as stream:
                raw = stream.read(65537)
        finally:
            os.close(fd)
        if len(raw) > 65536:
            return []
        return _maintenance_intervals(json.loads(raw.decode("utf-8")), now, post_grace)
    except (OSError, ValueError, TypeError, OverflowError, RecursionError):
        return []


def _log_epoch(raw):
    """Never use the machine's local timezone for an ambiguous timestamp."""
    match = LOG_TIMESTAMP.match(raw)
    if not match:
        return None
    stamp, fraction, zone = match.groups()
    if fraction:
        stamp += b"." + (fraction + b"000000")[:6]
    if zone in (b"Z", b"z"):
        zone = b"+00:00"
    elif len(zone) == 5:
        zone = zone[:3] + b":" + zone[3:]
    stamp += zone
    try:
        return dt.datetime.fromisoformat(stamp.decode("ascii")).timestamp()
    except (ValueError, OSError, OverflowError):
        return None


def _gateway_windows(stamp, windows):
    if stamp is None:
        return set()
    return {key for key, start, stop, _ in windows if start <= stamp <= stop}


def _request_path(request):
    if not request.isascii() or b'"' in request:
        return b""
    parts = request.split(None, 3)
    if len(parts) != 2 and not (len(parts) == 3 and re.fullmatch(rb"HTTP/\d+(?:\.\d+)?", parts[2])):
        return b""
    if not re.fullmatch(rb"[!#$%&'*+.^_\x60|~0-9A-Za-z-]+", parts[0]):
        return b""
    if not parts[1].startswith(b"/") or not re.fullmatch(rb"[!-~]+", parts[1]):
        return b""
    return parts[1].partition(b"?")[0]


def _is_anubis_gateway_path(raw_path: bytes) -> bool:
    """Keep ambiguous gateway failures visible. Never normalize the ticket 500 path."""
    path = raw_path
    for _ in range(3):
        if b"%" not in path:
            break
        if re.search(rb"%(?![0-9A-Fa-f]{2})", path):
            return True
        path = unquote_to_bytes(path)
    if b"%" in path or re.search(rb"[\x00-\x1f\x7f]", path):
        return True

    path = path.replace(b"\\", b"/").lower()
    # A single leading slash also collapses POSIX's special double-slash root.
    normalized = posixpath.normpath(b"/" + path.lstrip(b"/"))
    # Keep the original segments too, even if a later '..' cancelled one.
    return b".within.website" in normalized or b".within.website" in path


def sample_web_traffic(state_dir, now=None, *, access_log=NGINX_ACCESS_LOG,
                       blocked_log=NGINX_BLOCKED_LOG, owner=None,
                       maintenance_file=DEPLOY_MAINTENANCE_FILE):
    """增量统计最近一轮（约 10 分钟）网站访问请求、报错、拦截与高频来源 IP。"""
    now = time.time() if now is None else now
    cursor_path = state_dir / "web_log_cursor.json"
    prior = read_json(cursor_path)
    prior_sampled_at = prior.get("sampled_at")
    acc_lines, acc_cursor, acc_trunc, acc_cold = read_log_increment(
        access_log, prior.get("access") if prior else None
    )
    blk_lines, blk_cursor, blk_trunc, blk_cold = read_log_increment(
        blocked_log, prior.get("blocked") if prior else None
    )
    cutoff_b = dt.datetime.fromtimestamp(now - 600, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S").encode("ascii")

    requests = status_5xx = status_429 = status_403 = 0
    # Compare against request time, even when the switch ended before this sample.
    windows = _read_maintenance(maintenance_file, now, MAINT_POST_GRACE_SECONDS)
    anubis_challenge_500 = maintenance_5xx_excluded = 0
    matched_window_ids = set()
    ip_counts = Counter()
    for raw in acc_lines:
        # Cold scans also see non-UTC logs. Unknown timestamps must not hide a failure.
        stamp = _log_epoch(raw) if acc_cold else None
        if stamp is not None and stamp < now - 600:
            continue
        q1 = raw.find(b' "')
        if q1 < 0:
            continue
        q2 = raw.find(b'" ', q1 + 2)
        if q2 < 0:
            continue
        # An unescaped quote in a malformed request cannot qualify for suppression.
        if not raw[q2 + 2:q2 + 3].isdigit():
            status = re.search(rb'" [1-5][0-9]{2}(?: |$)', raw[q2 + 2:])
            if status:
                q2 += 2 + status.start()
        requests += 1
        tail = raw[q2 + 2:]
        if tail.startswith(b"5"):
            path = _request_path(raw[q1 + 2:q2])
            hits = None
            # A gateway error from the challenge service remains actionable during releases.
            if (windows and path and tail.startswith((b"502 ", b"503 ", b"504 "))
                    and not _is_anubis_gateway_path(path)):
                hits = _gateway_windows(stamp if acc_cold else _log_epoch(raw), windows)
            if tail.startswith(b"500 ") and path == ANUBIS_CHALLENGE:
                anubis_challenge_500 += 1
            elif hits:
                matched_window_ids.update(hits)
                maintenance_5xx_excluded += 1
            else:
                status_5xx += 1
        elif tail.startswith(b"429 "):
            status_429 += 1
        elif tail.startswith(b"403 "):
            status_403 += 1
        cidx = tail.find(b" client=")
        if cidx >= 0:
            cend = tail.find(b" ", cidx + 8)
            ip_b = tail[cidx + 8:cend] if cend >= 0 else tail[cidx + 8:]
            if ip_b:
                ip_counts[ip_b.decode("ascii", "ignore")] += 1

    blocked_requests = 0
    for raw in blk_lines:
        if blk_cold and (len(raw) < 19 or raw[:19] < cutoff_b):
            continue
        if raw:
            blocked_requests += 1

    elapsed_s = 600 if acc_cold else (
        max(0, int(now - prior_sampled_at)) if isinstance(prior_sampled_at, (int, float)) else 600
    )
    if acc_cursor is not None or blk_cursor is not None:
        write_json(
            cursor_path,
            {"sampled_at": now, "access": acc_cursor, "blocked": blk_cursor},
            owner=owner,
        )
    has_log = acc_cursor is not None
    return {
        "sampled_at": now,
        "elapsed_s": elapsed_s,
        "valid": has_log and 60 <= elapsed_s <= MAX_SAMPLE_GAP_SECONDS,
        "requests": requests,
        "status_5xx": status_5xx,
        "anubis_challenge_500": anubis_challenge_500,
        "maintenance_5xx_excluded": maintenance_5xx_excluded,
        "maintenance_windows_matched": len(matched_window_ids),
        "status_429": status_429,
        "status_403": status_403,
        "blocked_requests": blocked_requests,
        "unique_ips": len(ip_counts),
        "top_ips": [{"ip": ip, "requests": count} for ip, count in ip_counts.most_common(3)],
        "truncated": acc_trunc or blk_trunc,
    }


def snapshot_units():
    state = Path(os.environ["STATE_DIRECTORY"])
    permissions = state.stat()
    owner = (permissions.st_uid, permissions.st_gid)
    write_json(state / "units.json", services(), owner=owner)
    write_json(state / "sub_inputs.json", sanitized_sub_inputs(), owner=owner)
    write_json(state / "web_traffic.json", sample_web_traffic(state, owner=owner), owner=owner)
    return {"unit_snapshot": True}


def cert_days(path):
    try:
        result = command(["/usr/bin/openssl", "x509", "-in", str(path), "-noout", "-enddate"])
        field, _, expiry = result.stdout.decode("ascii").strip().partition("=")
        if result.returncode == 0 and field == "notAfter":
            return int((ssl.cert_time_to_seconds(expiry) - time.time()) / 86400)
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    return None


def equipment():
    ram = {}
    for row in Path("/proc/meminfo").read_text().splitlines():
        field, _, value = row.partition(":")
        if field in ("MemTotal", "MemAvailable"):
            ram[field] = int(value.split()[0])
    disk = shutil.disk_usage("/")
    counts = dict.fromkeys((443, int(os.getenv("VPS_SSH_PORT", "22")), PORTS["vless"]), 0)
    for row in command(["ss", "-Htn", "state", "established"]).stdout.decode().splitlines():
        port = row.split()[-2].rsplit(":", 1)[-1]
        if port.isdigit() and int(port) in counts:
            counts[int(port)] += 1
    syn_recv_web = syn_recv_total = 0
    for row in command(["ss", "-Htn", "state", "syn-recv"]).stdout.decode().splitlines():
        parts = row.split()
        if len(parts) < 4:
            continue
        syn_recv_total += 1
        port = parts[-2].rsplit(":", 1)[-1]
        if port in ("80", "443"):
            syn_recv_web += 1
    udp = command(["ss", "-Hlnu"]).stdout.decode().splitlines()
    load_1m, load_5m, _ = os.getloadavg()
    return {"load_1m": round(load_1m, 2), "load_5m": round(load_5m, 2), "cpus": os.cpu_count() or 1,
            "memory_available_percent": round(ram["MemAvailable"] * 100 / ram["MemTotal"], 1),
            "disk_used_percent": round(disk.used * 100 / disk.total, 1), "disk_free_gib": round(disk.free / 1024**3, 1),
            "tcp_connections_by_port": counts,
            "syn_recv_web": syn_recv_web,
            "syn_recv_total": syn_recv_total,
            "hysteria2_udp_listening": any(re.search(rf":{PORTS['hysteria2']}\s", row) for row in udp)}


def rolling_24h_traffic(state_dir, current_rx, current_tx, now):
    """读取近两天巡检记录，分段累加过去 24 小时整机双向流量（自动跳过重启/重置跳变）。"""
    cutoff = now - 86400
    today = dt.datetime.fromtimestamp(now, CN).date()
    days = [(today - dt.timedelta(days=offset)).isoformat() for offset in (1, 0)]
    points = []
    for day in days:
        path = state_dir / f"{day}.jsonl"
        if not path.is_file():
            continue
        try:
            with path.open("r", encoding="utf-8") as fp:
                for line in fp:
                    try:
                        row = json.loads(line)
                    except ValueError:
                        continue
                    epoch = row.get("epoch")
                    tr = row.get("traffic") or {}
                    rx, tx = tr.get("rx"), tr.get("tx")
                    if (isinstance(epoch, (int, float)) and cutoff <= epoch <= now
                            and isinstance(rx, int) and isinstance(tx, int) and rx >= 0 and tx >= 0):
                        points.append((float(epoch), rx, tx))
        except OSError:
            continue
    if isinstance(current_rx, int) and isinstance(current_tx, int) and current_rx >= 0 and current_tx >= 0:
        points.append((float(now), current_rx, current_tx))
    points.sort(key=lambda item: item[0])
    if len(points) < 2:
        return {}
    drx = dtx = 0
    for (_, r1, t1), (_, r2, t2) in zip(points, points[1:]):
        if r2 >= r1:
            drx += r2 - r1
        if t2 >= t1:
            dtx += t2 - t1
    span = max(1.0, points[-1][0] - points[0][0])
    denom = max(3600.0, span)
    return {
        "window_hours": round(span / 3600, 2),
        "rx_gib": round(drx / 1024**3, 2),
        "tx_gib": round(dtx / 1024**3, 2),
        "total_gib": round((drx + dtx) / 1024**3, 2),
        "avg_rx_mbps": round(drx * 8 / denom / 1e6, 2),
        "avg_tx_mbps": round(dtx * 8 / denom / 1e6, 2),
    }


def classify_abuse(stats, traffic, web_traffic):
    """给本轮访问分级，并保留触发各项判断的实测数值。"""
    conns = stats.get("tcp_connections_by_port") or {}
    c443 = int(conns.get(443, conns.get("443", 0)) or 0)
    syn_web = int(stats.get("syn_recv_web", 0) or 0)
    max_mbps = max(float(traffic.get("rx_mbps") or 0), float(traffic.get("tx_mbps") or 0))
    web = web_traffic or {}
    web_valid = bool(web.get("valid"))
    reqs = int(web.get("requests", 0) or 0)
    err_5xx = int(web.get("status_5xx", 0) or 0)
    limited = int(web.get("status_429", 0) or 0)

    reasons = []
    if c443 >= ABUSE_ESTABLISHED_CONNS:
        reasons.append(f"443 并发连接暴涨（{c443} 条）")
    if syn_web >= ABUSE_SYN_RECV_CONNS:
        reasons.append(f"半连接洪水（SYN-RECV {syn_web} 条）")
    if web_valid:
        error_percent = 100 * err_5xx / reqs if reqs else 0
        limited_percent = 100 * limited / reqs if reqs else 0
        if reqs >= ABUSE_WEB_REQS_10M:
            reasons.append(f"近 10 分钟网站请求暴涨（{reqs:,} 次）")
        if err_5xx >= ABUSE_WEB_5XX_10M:
            reasons.append(f"近 10 分钟网站 5xx 报错暴涨（{err_5xx:,} 次）")
        elif err_5xx >= ABUSE_WEB_5XX_MIN and error_percent >= ABUSE_WEB_5XX_PERCENT:
            reasons.append(f"网站报错占比偏高（{err_5xx:,}/{reqs:,} 次请求，{error_percent:.1f}%）")
        if limited >= ABUSE_WEB_429_MIN and limited_percent >= ABUSE_WEB_429_PERCENT:
            reasons.append(f"网站大量限流（{limited:,}/{reqs:,} 次请求，{limited_percent:.1f}%）")
    if web.get("truncated"):
        reasons.append("近 10 分钟网站日志体积暴涨超 64 MB")
    severe = bool(reasons)
    if c443 >= ABUSE_CONN_AND_BW_CONNS and max_mbps >= ABUSE_CONN_AND_BW_MBPS:
        reasons.append(f"大流量多连接（443 连接 {c443} 且带宽 {max_mbps:.1f} Mbps）")
    if severe:
        return "severe", reasons
    return ("elevated" if reasons else "normal"), reasons


def evaluate_abuse(stats, traffic, web_traffic):
    """兼容按“是否正常、原因”读取巡检结果的调用。"""
    level, reasons = classify_abuse(stats, traffic, web_traffic)
    return level == "normal", reasons


def incidents(previous, checks, stamp, *, confirm_recovery=False, sample_times=None, trigger_counts=None):
    counts, active = {}, dict(previous.get("active", {}))
    sample_times = sample_times or {}
    trigger_counts = trigger_counts or {}
    prior_samples = previous.get("sample_times", {})
    prior_checks = previous.get("checks", {})
    prior_failures = previous.get("failures", {})
    events = []
    for name, ok in checks.items():
        failed = int(prior_failures.get(name, 0))
        was_ok = prior_checks.get(name) is True
        if name in sample_times:
            sampled_at, prior = sample_times[name], prior_samples.get(name)
            if sampled_at is None:
                counts[name] = 0
                continue
            if sampled_at == prior:
                counts[name] = failed
                continue
            if prior is None:
                failed, was_ok = 0, False
        counts[name] = 0 if ok else failed + 1
        needed = int(trigger_counts.get(name, 2))
        if counts[name] >= needed and name not in active:
            active[name] = stamp
            events.append({"time": stamp, "item": name, "status": "异常"})
        elif ok and name in active and (not confirm_recovery or was_ok):
            del active[name]
            events.append({"time": stamp, "item": name, "status": "恢复"})
    return counts, active, events


def server_incidents(last, checks, stamp, now, sample_times, abuse_level):
    prior_active = {name: since for name, since in last.get("active", {}).items() if name in checks}
    previous = {**last, "active": prior_active}
    prior_time = last.get("epoch", 0)
    next_round = now // SERVER_SAMPLE_SECONDS == prior_time // SERVER_SAMPLE_SECONDS + 1
    if not next_round or now - prior_time < SERVER_SAMPLE_SECONDS - 60:
        # 手动重复运行或漏掉一轮时，单次连接高峰不能算作连续两轮。
        previous["failures"] = {**last.get("failures", {}), "访问异常": 0}
        previous["checks"] = {**last.get("checks", {}), "访问异常": None}
    triggers = {name: 1 for name in IMMEDIATE_ALERT_CHECKS}
    if abuse_level == "severe":
        triggers["访问异常"] = 1
    failures, active, events = incidents(previous, checks, stamp, confirm_recovery=True,
                                         sample_times=sample_times, trigger_counts=triggers)
    severe_since = None
    if "访问异常" in active:
        # 旧记录只有一档提醒，沿用原推送记录，避免升级程序时重发。
        if "访问异常" in prior_active:
            severe_since = last.get("abuse_severe_since", prior_active["访问异常"])
        if severe_since is None and abuse_level == "severe":
            severe_since = stamp
            if "访问异常" in prior_active:
                events.append({"time": stamp, "item": "访问异常", "status": "升级为严重"})
    return failures, active, events, severe_since


def outcomes(profile):
    try:
        return vpn_requests(profile)
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        return {name: {"ok": False, "reason": type(error).__name__} for name in NAMES.values()}


def format_alert_title(triggered):
    """生成带具体告警类型的简短标题（适配 Server 酱 32 字以内清晰展示）。"""
    prefix = "洛杉矶VPS告警："
    labels = []
    for name in triggered:
        label = ALERT_TITLE_LABELS.get(name, name)
        if label not in labels:
            labels.append(label)
    if not labels:
        return "洛杉矶VPS检查异常"
    if len(labels) == 1:
        return prefix + labels[0]
    joined = prefix + "、".join(labels[:2])
    if len(labels) == 2 and len(joined) <= 32:
        return joined
    suffix = f"等{len(labels)}项"
    if len(joined) + len(suffix) <= 32:
        return joined + suffix
    return prefix + labels[0] + suffix


def format_alert_body(triggered, snapshot):
    stats, traffic = snapshot["resources"], snapshot["traffic"]
    rolling = traffic.get("rolling_24h") or {}
    web = snapshot.get("web_traffic") or {}
    abuse_reasons = snapshot.get("abuse_reasons") or []
    conns = stats.get("tcp_connections_by_port") or {}
    c443 = conns.get(443, conns.get("443", 0))
    syn_web = stats.get("syn_recv_web", 0)
    top_ips = "、".join(f'{item["ip"]}({item["requests"]}次)' for item in web.get("top_ips", [])[:3])
    abuse_parts = []
    if abuse_reasons:
        abuse_parts.append("；".join(abuse_reasons))
    abuse_parts.append(f"443 连接 {c443} / 半连接 {syn_web}")
    if web.get("valid"):
        abuse_parts.append(
            f'近 10 分钟请求 {web.get("requests", 0):,} 次'
            f'（5xx 报错 {web.get("status_5xx", 0)} / 429 限流 {web.get("status_429", 0)} / 拦爬虫 {web.get("blocked_requests", 0)}）'
        )
    abuse_parts.append(f'当前带宽 下载 {traffic.get("rx_mbps", "暂未取得")} / 上传 {traffic.get("tx_mbps", "暂未取得")} Mbps')
    if top_ips:
        abuse_parts.append(f"高频来源：{top_ips}")
    details = {
        "系统负载": f'{stats["cpus"]} 核，5 分钟平均负载 {stats["load_5m"]}',
        "内存余量": f'{stats["memory_available_percent"]}% 可用',
        "磁盘余量": f'已用 {stats["disk_used_percent"]}%，剩余 {stats["disk_free_gib"]} GiB',
        "带宽使用": f'近 10 分钟平均 下载 {traffic.get("rx_mbps", "暂未取得")} / 上传 {traffic.get("tx_mbps", "暂未取得")} Mbps',
        "访问异常": "；".join(abuse_parts),
    }
    if rolling:
        details["24 小时流量"] = (
            f'近 {rolling["window_hours"]} 小时 下载 {rolling["rx_gib"]} + 上传 {rolling["tx_gib"]} = '
            f'双向 {rolling["total_gib"]} GiB（均速 {rolling["avg_rx_mbps"]}/{rolling["avg_tx_mbps"]} Mbps）'
        )
    for host, days in snapshot["certificates_days"].items():
        details[host + " 证书有效期"] = "无法验证证书" if days is None else f"剩余约 {days} 天"
    lines = [f'- {LOCAL_ALERTS[name]}' + (f'（{details[name]}）' if name in details else '')
             for name in triggered]
    summary = "\n".join(lines)
    return f'北京时间 {snapshot["time"]}，服务器检查发现以下异常。\n\n{summary}'


def deliver_alerts(active, prior_ledger, snapshot, key_file, now, persist, sender=submit):
    """明确发送失败时隔 15 分钟重试；已接收(accepted)或结果未知(unknown)绝不重复发送。"""
    if "访问异常" in active and snapshot.get("abuse_severe_since"):
        # 严重提醒使用首次升级时间，保留原始异常起点及较低级别的发送记录。
        active = {**active, "访问异常": snapshot["abuse_severe_since"]}
    ledger = {}
    active_keys = {f"{name}:{since}" for name, since in active.items() if name in LOCAL_ALERTS}
    for key, entry in (prior_ledger or {}).items():
        if not isinstance(entry, dict):
            continue
        if entry.get("status") == "in_flight":
            entry = {**entry, "status": "unknown", "reason": "previous_attempt_interrupted"}
        if key in active_keys or now - entry.get("attempted_at", 0) < LEDGER_KEEP_SECONDS:
            ledger[key] = entry

    pending = []
    for name, since in active.items():
        if name not in LOCAL_ALERTS:
            continue
        key = f"{name}:{since}"
        entry = ledger.get(key)
        if entry is None:
            pending.append((name, key))
        elif entry.get("status") == "failed" and now - entry.get("attempted_at", 0) >= ALERT_RETRY_SECONDS:
            pending.append((name, key))

    snapshot["alert_ledger"] = ledger
    if not pending:
        persist(snapshot)
        return None

    for _, key in pending:
        ledger[key] = {"status": "in_flight", "attempted_at": now}
    persist(snapshot)

    names = [name for name, _ in pending]
    title_names = names
    if "访问异常" in names and "abuse_severe_since" in snapshot:
        label = "网站访问严重异常" if snapshot["abuse_severe_since"] else "网站连接持续偏高"
        title_names = [label if name == "访问异常" else name for name in names]
    title = format_alert_title(title_names)
    body = format_alert_body(names, snapshot)
    receipt = sender(key_file, title, body)
    for _, key in pending:
        ledger[key] = {**receipt, "attempted_at": now}
    persist(snapshot)
    return receipt


def server_run():
    state = Path(os.environ["STATE_DIRECTORY"])
    credentials = Path(os.environ["CREDENTIALS_DIRECTORY"])
    key_file = credentials / "serverchan"
    read_sendkey(key_file)
    last = read_json(state / "latest.json")
    now, stamp = time.time(), dt.datetime.now(CN).isoformat(timespec="seconds")
    sub_inputs = read_json(state / "sub_inputs.json")
    usage = sub_inputs.get("usage") if "usage" in sub_inputs else read_json(credentials / "usage")
    red = sub_inputs.get("red") if "red" in sub_inputs else read_json(credentials / "red")
    unit_states = read_json(state / "units.json")
    if set(unit_states) != set((*UNITS, *TIMERS)):
        raise RuntimeError("没有取得本轮服务状态")
    stats = equipment()
    proxy_cert = credentials / "proxy_cert"
    certificates = {
        SITE: cert_days(credentials / "certificate"),
        DOMAIN: cert_days(proxy_cert) if proxy_cert.exists() else cert_days(credentials / "certificate"),
    }
    traffic = {"rx": usage.get("rx"), "tx": usage.get("tx"),
               "meter_age_s": int(now - usage.get("last", {}).get("time", 0)),
               "since": usage.get("since")}
    prior = last.get("traffic", {})
    elapsed = now - last.get("epoch", 0)
    if 60 <= elapsed <= MAX_SAMPLE_GAP_SECONDS:
        for key in ("rx", "tx"):
            current, old = traffic[key], prior.get(key)
            if isinstance(current, int) and isinstance(old, int) and current >= old:
                traffic[key + "_mbps"] = round((current - old) * 8 / elapsed / 1e6, 2)
    rolling_24h = rolling_24h_traffic(state, traffic.get("rx"), traffic.get("tx"), now)
    if rolling_24h:
        traffic["rolling_24h"] = rolling_24h
    web_traffic = read_json(state / "web_traffic.json")
    abuse_level, abuse_reasons = classify_abuse(stats, traffic, web_traffic)
    checked_at = red.get("checked_at")
    red_age = now - checked_at if type(checked_at) in (int, float) and 0 < checked_at <= now else None
    red_fresh = red_age is not None and red_age <= RED_MAX_AGE_SECONDS
    backup = {"healthy": red.get("healthy", 0), "selected": bool(red.get("selected")),
              "age_s": int(red_age) if red_age is not None else None}
    sample_times = {RED_CHECK: checked_at if red_fresh else None}
    checks = {unit: status == "active" for unit, status in unit_states.items()}
    checks.update({host + " 证书有效期": days is not None and days >= 14 for host, days in certificates.items()})
    checks.update({
        RED_CHECK: red_fresh and backup["selected"] and backup["healthy"] > 0,
        RED_FRESHNESS_CHECK: red_fresh,
        "流量记录": 0 <= traffic["meter_age_s"] <= 180,
        "带宽使用": max(traffic.get("rx_mbps", 0), traffic.get("tx_mbps", 0)) < BANDWIDTH_LIMIT_MBPS,
        "访问异常": abuse_level == "normal",
        "24 小时流量": rolling_24h.get("total_gib", 0) < DAILY_TRAFFIC_LIMIT_GIB,
        "系统负载": stats["load_5m"] < 1.5 * stats["cpus"],
        "内存余量": stats["memory_available_percent"] >= 10,
        "磁盘余量": stats["disk_used_percent"] < 90,
        "Hysteria2 UDP 监听": stats["hysteria2_udp_listening"],
    })
    if not red and os.getenv("VPS_REQUIRE_BACKUP_NODES") != "1":
        checks.pop(RED_CHECK, None)
        checks.pop(RED_FRESHNESS_CHECK, None)

    failures, active, events, severe_since = server_incidents(
        last, checks, stamp, now, sample_times, abuse_level
    )
    history = (last.get("recent_events", []) + events)[-120:]
    snapshot = {"time": stamp, "epoch": now, "scope": "local", "services": unit_states,
                "resources": stats, "traffic": traffic, "web_traffic": web_traffic,
                "abuse_level": abuse_level, "abuse_reasons": abuse_reasons, "abuse_severe_since": severe_since,
                "certificates_days": certificates, "backup": backup,
                "checks": checks, "sample_times": sample_times, "failures": failures,
                "active": active, "recent_events": history}
    notice = deliver_alerts(
        active,
        last.get("alert_ledger"),
        snapshot,
        key_file,
        now,
        lambda data: write_json(state / "latest.json", data),
    )
    with (state / f"{stamp[:10]}.jsonl").open("a", encoding="utf-8") as out:
        print(json.dumps({**snapshot, "recent_events": events, "notice": notice}, ensure_ascii=False), file=out)
    prune_jsonl(state, now)
    return {"time": stamp, "samples_ok": all(checks.values()), "events": events, "notice": notice}


def via_ssh():
    def ssh():
        return ["ssh", "-oBatchMode=yes", "-oStrictHostKeyChecking=yes", "-p", os.getenv("VPS_SSH_PORT", "22"),
                os.getenv("VPS_SSH_USER", "opsuser") + "@" + HKG, "python3 -B -"]
    source = f"from pathlib import Path\nprint(Path({str(SERVER_STATE)!r}).read_text())\n"
    try:
        response = command(ssh(), payload=source.encode(), timeout=24)
        if response.returncode == 0:
            return json.loads(response.stdout)
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    return {}


def inspect_subscription():
    try:
        address = urlsplit(ACCOUNT.read_text().strip())
        if (address.scheme != "https" or address.netloc not in ACTIVE_DOMAINS or address.query
                or not re.fullmatch(r"/s/[A-Za-z0-9_-]{20,}/HKG-DE-LA\.yaml", address.path)):
            raise ValueError("unexpected subscription address")
        timing, payload, _ = https(address._replace(fragment="").geturl(), agent="clash-verge/v2.5.10")
        profile = json.loads(payload) if timing["http"] == 200 and timing["curl"] == 0 else {}
        return {**timing, "ok": set(selected_nodes(profile)) == set(PORTS)}, profile
    except (OSError, ValueError, subprocess.SubprocessError):
        return {"ok": False}, {}


def dns_ok(host):
    try:
        answers = command(["/usr/bin/dig", "+short", "+time=3", "+tries=1", host, "A"], timeout=7)
        values = {line.strip() for line in answers.stdout.decode().splitlines()
                  if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", line.strip())}
        return values == {HKG}
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


def external_run():
    last_file = LOCAL_STATE / "latest.json"
    last = read_json(last_file)
    now = time.time()
    stamp = dt.datetime.now(CN).isoformat(timespec="seconds")
    with ThreadPoolExecutor(max_workers=5) as pool:
        site = pool.submit(site_requests)
        snapshot = pool.submit(via_ssh)
        subscription = pool.submit(inspect_subscription)
        dns = {host: pool.submit(dns_ok, host) for host in (SITE, DOMAIN)}
        response, profile = subscription.result()
        cached_profile = LOCAL_STATE / "vpn-profile.json"
        if response["ok"]:
            write_json(cached_profile, {"proxies": list(selected_nodes(profile).values())})
        else:
            profile = read_json(cached_profile)
        vpn = pool.submit(outcomes, profile)
        website, server, protocols = site.result(), snapshot.result(), vpn.result()
        domains = {host: task.result() for host, task in dns.items()}
    checks = {name: info["ok"] for name, info in website.items()}
    if profile:
        checks.update({name: info["ok"] for name, info in protocols.items()})
    checks.update({host + " 解析": ok for host, ok in domains.items()})
    checks.update({"订阅下载": response["ok"],
                   "SSH 与服务器采样": bool(server) and now - server["epoch"] < MAX_SAMPLE_GAP_SECONDS,
                   "网站首页响应": website["网站首页"]["ok"] and website["网站首页"]["total_ms"] < 5000})
    failures, active, events = incidents(last, checks, stamp)
    marker = last.get("seen_server_time", "")
    advanced = [event for event in server.get("recent_events", []) if marker and event["time"] > marker]
    record = {"time": stamp, "public_website": website, "public_vpn": protocols, "subscription": response,
              "dns": domains, "server": server, "public_checks": checks, "failures": failures, "active": active,
              "seen_server_time": max(marker, server.get("time", "")), "events": events + advanced}
    write_json(last_file, record)
    with (LOCAL_STATE / f"{stamp[:10]}.jsonl").open("a", encoding="utf-8") as out:
        print(json.dumps(record, ensure_ascii=False), file=out)
    prune_jsonl(LOCAL_STATE, now)
    return record


def guarded_external_run():
    if not 19 <= dt.datetime.now(CN).hour < 23:
        return {"skipped": "北京时间晚高峰以外"}
    LOCAL_STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (LOCAL_STATE / "check.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return external_run()


EDGE_ALLOWANCE = 2048 * 1000**3  # Conservative decimal GB, not an invoice.


def edge_traffic(previous, now, counters, metric=None):
    """UTC billing month. Use fresh observations as a lower bound, never lose interface deltas."""
    moment = dt.datetime.fromtimestamp(now, dt.timezone.utc)
    month = moment.strftime("%Y-%m")
    same = previous.get("month") == month
    previous_used = previous["used_bytes"] if same else 0
    cloud_at = previous.get("cloud_at", -1) if same else -1
    old = previous.get("last_nic", previous.get("counters", {}))
    last_ts = previous.get("last_nic_ts", old.get("at"))
    # Pre-split ledgers have only a combined total and a timestamped interface.
    local = cloud = 0
    if same:
        local = previous.get("local_used_bytes", previous_used if cloud_at < 0 else
                             min(previous_used, old.get("rx", 0) + old.get("tx", 0)))
        cloud = previous.get("cloud_used_bytes", previous_used if cloud_at >= 0 else 0)
    aligned = previous_used
    source = "unavailable"
    if counters is not None:
        if any(type(counters[k]) is not int or counters[k] < 0 for k in ("rx", "tx")):
            raise ValueError("网卡读数不符")
        delta = counters["rx"] + counters["tx"]
        if old and old["device"] == counters["device"] and old["boot"] == counters["boot"]:
            delta = sum(counters[k] - old[k] if counters[k] >= old[k] else counters[k]
                        for k in ("rx", "tx"))
            boundary = moment.replace(day=1, hour=0, minute=0, second=0, microsecond=0).timestamp()
            if last_ts < boundary and now > last_ts:
                # Use the last valid NIC interval, even after a month of missed polls.
                elapsed = round(now * 1000000) - round(last_ts * 1000000)
                delta = delta * (round(now * 1000000) - int(boundary) * 1000000) // elapsed
        # An interval straddling a cloud observation may overlap its total.
        # Only extend a known high-water mark by strictly subsequent bytes.
        if same and last_ts is not None and last_ts >= cloud_at:
            aligned += delta
        if same and not old:
            local = 0  # No delta can be inferred from a legacy total alone.
        local += delta
        old, last_ts = dict(counters), now
        source = "interface"
    used = max(aligned, local, cloud)
    if (metric and metric.get("month") == month and type(metric.get("at")) in (int, float)
            and metric["at"] > cloud_at and 0 <= now - metric["at"] <= 1200
            and all(type(metric.get(k)) is int and metric[k] >= 0 for k in ("NetworkIn", "NetworkOut"))):
        cloud_at = metric["at"]
        observed = metric["NetworkIn"] + metric["NetworkOut"]
        cloud = max(cloud, observed)
        if observed >= used:
            used, source = observed, "lightsail"
    result = dict(month=month, used_bytes=used, allowance_bytes=EDGE_ALLOWANCE,
                  monthly_traffic_pct=100 * used / EDGE_ALLOWANCE, updated_at=moment.isoformat(),
                  local_used_bytes=local, cloud_used_bytes=cloud, last_nic=old, last_nic_ts=last_ts,
                  counters={**old, "at": last_ts} if old else {}, source=source, cloud_at=cloud_at)
    for threshold in (70, 85):
        field = f"threshold_{threshold}_reached"
        result[field] = bool(used * 100 >= threshold * EDGE_ALLOWANCE or same and previous.get(field))
    return result


def edge_step(code, last, now, checks, counters, metric, persist, key_file, sender=submit):
    city = {"jp": "东京", "kr": "首尔", "sg": "新加坡"}[code]
    if last and last["node"] != code:
        raise ValueError("巡检账本与机器不匹配")
    traffic = edge_traffic(last.get("traffic", {}), now, counters, metric)
    checks = {**checks, "流量采集": traffic["source"] != "unavailable"}
    stamp = traffic["updated_at"]
    recent = now - last.get("at", 0) <= MAX_SAMPLE_GAP_SECONDS
    counts, active, events = incidents(last if recent else {"active": last.get("active", {})},
                                       checks, stamp, confirm_recovery=True)
    # Keep a closing incident through its recovery decision, then let it expire.
    referenced = {f"{code}:{item}:{started}" for group in (last.get("active", {}), active)
                  for item, started in group.items()}
    ledger = {k: ({**v, "status": "unknown"} if v["status"] == "in_flight" else v)
              for k, v in last.get("ledger", {}).items()
              if k in referenced or now - v["attempted_at"] < LEDGER_KEEP_SECONDS or v["status"] == "failed"}
    state = dict(node=code, at=now, failures=counts, checks=checks, active=active,
                 traffic=traffic, ledger=ledger, cooldown=dict(last.get("cooldown", {})))
    pending = {}
    for level in (70, 85):
        if traffic[f"threshold_{level}_reached"]:
            key = f'{code}:{traffic["month"]}:{level}'
            pending[key] = f'{traffic["month"]} 双向流量已达 {level}%'
    # A stable incident key survives retries and lets a suppressed outage surface
    # once the cooldown ends. Never recover an outage that was never announced.
    for item, started in active.items():
        key = f"{code}:{item}:{started}"
        if key not in ledger and not checks.get(item, True) and now-state["cooldown"].get(item, -3600) >= 3600:
            pending[key] = item+"异常"
    for event in events:
        if event["status"] == "恢复":
            item = event["item"]
            incident = f'{code}:{item}:{last["active"][item]}'
            if ledger.get(incident, {}).get("status") in ("accepted", "unknown"):
                pending[f"{code}:{item}:{stamp}"] = item+"恢复"
    for key, record in list(ledger.items()):
        if record["status"] != "failed":
            continue
        title = record["title"]
        item = title[:-2]
        if ((record.get("month") and record["month"] != traffic["month"])
                or (title.endswith("异常") and key != f"{code}:{item}:{active.get(item)}")
                or (title.endswith("恢复") and (item in active or not checks.get(item, False)))):
            del ledger[key]
            continue
        if now-record["attempted_at"] >= ALERT_RETRY_SECONDS:
            pending[key] = title
    persist(state)
    for key, title in pending.items():
        # Once the website pool is managed, only the switcher sends the 70% notice.
        if os.environ.get("VPS_EDGE_SWITCHER") == "1" and key == f'{code}:{traffic["month"]}:70':
            continue
        prior = ledger.get(key)
        if prior and (prior["status"] != "failed" or now-prior["attempted_at"] < ALERT_RETRY_SECONDS):
            continue
        record = dict(status="in_flight", attempted_at=now, title=title,
                      month=traffic["month"] if title.endswith("%") else None)
        ledger[key] = record
        if title.endswith("异常"):
            state["cooldown"][title[:-2]] = now
        persist(state)
        hundredths = traffic["used_bytes"] * 10000 // traffic["allowance_bytes"]
        percentage = f"{hundredths // 100}.{hundredths % 100:02d}%"
        receipt = sender(key_file, city+" "+title, f"{stamp} 双向月流量 {percentage}")
        record["status"] = receipt.get("status", "unknown")
        persist(state)
    return state


def edge_ledger(path, code):
    if not path.exists():
        return {}
    record = json.loads(path.read_bytes())
    if (not isinstance(record, dict) or record.get("node") != code
            or not isinstance(record.get("ledger"), dict)
            or not isinstance(record.get("traffic"), dict)
            or not isinstance(record.get("active"), dict)
            or type(record.get("at")) not in (int, float)):
        raise ValueError("巡检记录损坏，保留原件等待核对")
    return record


def edge_run(code):
    folder = Path(os.getenv("VPS_EDGE_STATE", "/var/lib/vps-edge"))
    folder.mkdir(mode=0o700, exist_ok=True)
    with (folder/"monitor.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        path = folder/"state.json"
        last = edge_ledger(path, code)
        now = time.time()
        if last and now - last["at"] < SERVER_SAMPLE_SECONDS - 60:
            return {"recent": True}
        checks = {}
        for unit in os.getenv("VPS_EDGE_UNITS", "nginx ssh certbot.timer").split():
            checks[unit] = command(["systemctl", "is-active", "--quiet", unit]).returncode == 0
        expiry = cert_days(Path("/etc/letsencrypt/live")/os.getenv("VPS_" + code.upper() + "_DOMAIN", code + "connect.example.com")/"fullchain.pem")
        checks["证书"] = expiry is not None and expiry > 14
        disk = shutil.disk_usage("/")
        checks["磁盘"] = disk.free > disk.total * 0.1
        ram = {k: int(v.split()[0]) for k, v in (line.split(":", 1)
               for line in Path("/proc/meminfo").read_text().splitlines()) if k in ("MemAvailable", "MemTotal")}
        checks["内存余量"] = ram["MemAvailable"]*10 >= ram["MemTotal"]
        checks["系统负载"] = os.getloadavg()[1] < 1.5*(os.cpu_count() or 1)
        listeners = command(["ss", "-Hlnut"])
        ports = {r.split()[4].rsplit(b":", 1)[-1] for r in listeners.stdout.splitlines() if len(r.split()) >= 5}
        expected = {80, 443, *PORTS.values()}
        expected.update(int(p) for p in os.getenv("VPS_EDGE_EXTRA_PORTS", "").split())
        checks["服务监听"] = not listeners.returncode and {str(p).encode() for p in expected} <= ports
        for state, limit in (("established", ABUSE_ESTABLISHED_CONNS), ("syn-recv", ABUSE_SYN_RECV_CONNS)):
            connections = command(["ss", "-Htn", "state", state])
            checks["连接 "+state] = not connections.returncode and len(connections.stdout.splitlines()) < limit
        counters = None
        try:
            device = json.loads(command(["ip", "-j", "-4", "route", "show", "default"]).stdout)[0]["dev"]
            stats = Path("/sys/class/net") / device / "statistics"
            counters = dict(device=device, boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                            rx=int((stats/"rx_bytes").read_text()), tx=int((stats/"tx_bytes").read_text()))
        except (OSError, KeyError, IndexError, ValueError):
            pass

        def persist(state):
            write_json(path, state)
            write_json(folder/"traffic.json", state["traffic"])
        edge_step(code, last, now, checks, counters, read_json(folder/"metrics.json"), persist,
                  Path(os.getenv("VPS_EDGE_KEY_FILE", "/etc/vps/edge-sendkey")))
        return {"checked": len(checks)}


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    actions = {"units": snapshot_units, "server": server_run, "external": guarded_external_run}
    actions.update({"jp": lambda: edge_run("jp"), "kr": lambda: edge_run("kr"), "sg": lambda: edge_run("sg")})
    parser.add_argument("location", choices=actions)
    args = parser.parse_args()
    try:
        output = actions[args.location]()
        print(json.dumps(output, ensure_ascii=False))
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        print(json.dumps({"monitor_error": type(error).__name__}))
        raise SystemExit(1)
