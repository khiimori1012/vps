#!/usr/bin/env python3
"""Mac 端洛杉矶 HKG 全链路延迟与双协议（Hysteria2 / VLESS）对比监控。

设计原则：
- 仅使用物理网卡（默认 en0）与独立临时 mihomo 实例，完全不改动用户正在使用的 Clash Verge 配置。
- 网站入口请求使用 --resolve 固定解析到 HKG IP，避免本机切换第三方 Fake-IP 代理时误判。
- 只记录延迟、丢包、耗时与出口核验结果，不将任何订阅地址、密码或密钥写入日志或标准输出。
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import datetime as dt
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple


HKG_IP = os.getenv("VPS_LA_IP", "192.0.2.10")
SITE = os.getenv("VPS_SITE", "ops.example.com")
DOMAIN = os.getenv("VPS_LA_DOMAIN", "laconnect.example.com")
COMPAT_SERVERS = (HKG_IP, DOMAIN)
CHINA_REF = os.getenv("VPS_REFERENCE", "doh.pub")
PROBE_URL = "https://cp.cloudflare.com/generate_204"
TRACE_URL = "https://www.cloudflare.com/cdn-cgi/trace"
MIHOMO_BIN = os.getenv("MIHOMO_BIN", "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo")
CLASH_VERGE_DIR = Path.home() / "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev"
PROJECT = Path(__file__).resolve().parents[2]
DEFAULT_OUTPUT_DIR = Path.home() / "Library/Application Support/hkg-latency-monitor"
OUTPUT_DIR = Path(os.environ.get("HKG_MONITOR_DIR") or str(DEFAULT_OUTPUT_DIR))
FALLBACK_CACHED_PROFILE = Path(os.getenv("VPS_PROFILE", Path.home() / ".config/vps/profile.json"))
CN = dt.timezone(dt.timedelta(hours=8))
PORTS = {"vless": int(os.getenv("VPS_STABLE_PORT", "9445")),
         "hysteria2": int(os.getenv("VPS_FAST_PORT", "8445"))}
NAMES = {"vless": "VLESS", "hysteria2": "Hysteria2"}
LOG_KEEP_DAYS = 30
ROUNDS_PER_RUN = 3
EVENING_START_HOUR = 19
EVENING_END_HOUR = 23


def run_cmd(args: Sequence[str], *, payload: Optional[bytes] = None, timeout: float = 15) -> subprocess.CompletedProcess:
    return subprocess.run(
        list(args),
        input=payload,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        check=False,
    )


def write_json_atomic(path: Path, data: Any, *, mode: int = 0o600) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False) as out:
        temp = Path(out.name)
        try:
            os.fchmod(out.fileno(), mode)
            json.dump(data, out, ensure_ascii=False)
            out.write("\n")
            out.flush()
            os.fsync(out.fileno())
            temp.replace(path)
        finally:
            temp.unlink(missing_ok=True)


def prune_old_logs(directory: Path, now: float, keep_days: int = LOG_KEEP_DAYS) -> None:
    cutoff = (dt.datetime.fromtimestamp(now, CN) - dt.timedelta(days=keep_days)).strftime("%Y-%m-%d")
    for item in directory.glob("????-??-??.jsonl"):
        if item.stem < cutoff:
            try:
                item.unlink()
            except OSError:
                pass


def detect_physical_interface(preferred: str = "en0") -> Tuple[str, Optional[str]]:
    """探测活跃的物理网卡和本地默认网关，优先使用 en0。"""
    candidates = [preferred, "en1", "en2", "en3", "en4", "en5"]
    seen = set()
    for iface in candidates:
        if iface in seen:
            continue
        seen.add(iface)
        try:
            res = run_cmd(["/sbin/route", "-n", "get", "-ifscope", iface, "default"], timeout=4)
        except (OSError, subprocess.SubprocessError):
            continue
        if res.returncode != 0:
            continue
        text = res.stdout.decode("utf-8", "replace")
        gw_match = re.search(r"gateway:\s+(\d+\.\d+\.\d+\.\d+)", text)
        if_match = re.search(r"interface:\s+(\S+)", text)
        if gw_match and (not if_match or if_match.group(1) == iface):
            return iface, gw_match.group(1)
    return preferred, None


def parse_ping_output(stdout: str) -> Dict[str, Any]:
    """解析 macOS ping 输出，提取发包、收包、丢包率和延迟统计。"""
    stat_m = re.search(r"(\d+)\s+packets transmitted,\s+(\d+)\s+packets received,\s+([\d.]+)%\s+packet loss", stdout)
    rtt_m = re.search(r"round-trip min/avg/max/stddev\s*=\s*([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+)\s*ms", stdout)
    if not stat_m:
        return {"ok": False, "sent": 0, "received": 0, "loss_pct": 100.0}
    sent = int(stat_m.group(1))
    received = int(stat_m.group(2))
    loss_pct = round(float(stat_m.group(3)), 1)
    result: Dict[str, Any] = {
        "ok": received > 0,
        "sent": sent,
        "received": received,
        "loss_pct": loss_pct,
    }
    if rtt_m:
        result.update({
            "min_ms": round(float(rtt_m.group(1)), 1),
            "avg_ms": round(float(rtt_m.group(2)), 1),
            "max_ms": round(float(rtt_m.group(3)), 1),
            "stddev_ms": round(float(rtt_m.group(4)), 1),
        })
    return result


def ping_host(host: str, iface: str, *, count: int = 5, interval: float = 0.3, wait_ms: int = 2000) -> Dict[str, Any]:
    try:
        res = run_cmd(
            ["/sbin/ping", "-b", iface, "-c", str(count), "-i", str(interval), "-W", str(wait_ms), host],
            timeout=max(8.0, count * (interval + wait_ms / 1000.0) + 2.0),
        )
        return parse_ping_output(res.stdout.decode("utf-8", "replace"))
    except (OSError, subprocess.SubprocessError) as exc:
        return {"ok": False, "error": type(exc).__name__, "sent": count, "received": 0, "loss_pct": 100.0}


def curl_https(
    url: str,
    *,
    iface: Optional[str] = None,
    proxy: Optional[Tuple[int, str]] = None,
    resolve: Optional[str] = None,
    timeout_s: int = 6,
    agent: str = "Mozilla/5.0 HKG-Latency-Monitor",
) -> Tuple[Dict[str, Any], bytes, bytes]:
    """用 curl 发起 HTTPS 探测；代理口令只经 stdin 传入，不出现在进程参数中。"""
    settings = f"url = {json.dumps(url, ensure_ascii=False)}\n"
    with tempfile.TemporaryDirectory(prefix="hkg-lat-http-") as folder:
        body = Path(folder) / "body"
        headers = Path(folder) / "headers"
        args = [
            "/usr/bin/curl", "-q", "--config", "-", "--silent", "--proto", "=https",
            "--connect-timeout", "4", "--max-time", str(timeout_s), "--max-filesize", "524288",
            "--user-agent", agent, "--output", str(body), "--dump-header", str(headers),
            "--write-out", "%{http_code} %{time_connect} %{time_appconnect} %{time_starttransfer} %{time_total}",
        ]
        if resolve:
            args += ["--resolve", resolve]
        if proxy:
            port, password = proxy
            args += ["--noproxy", "", "--proxy", f"http://127.0.0.1:{port}"]
            settings += f'proxy-user = "probe:{password}"\n'
        else:
            args += ["--noproxy", "*"]
            if iface and sys.platform == "darwin":
                args += ["--interface", iface]
        try:
            res = run_cmd(args, payload=settings.encode("utf-8"), timeout=timeout_s + 4)
        except (OSError, subprocess.SubprocessError) as exc:
            return {"http": None, "curl": type(exc).__name__, "ok": False}, b"", b""
        fields = res.stdout.decode("utf-8", "replace").split()
        if len(fields) != 5:
            return {"http": None, "curl": res.returncode, "ok": False}, b"", b""
        code, tcp, tls, first, total = fields
        timing = {
            "http": int(code),
            "curl": res.returncode,
            "tcp_ms": round(float(tcp) * 1000),
            "tls_ms": round(float(tls) * 1000),
            "first_ms": round(float(first) * 1000),
            "total_ms": round(float(total) * 1000),
        }
        return (
            timing,
            body.read_bytes() if body.exists() else b"",
            headers.read_bytes() if headers.exists() else b"",
        )


def check_entry_health(iface: str) -> Dict[str, Any]:
    timing, _, headers = curl_https(
        f"https://{SITE}" + os.getenv("VPS_ENTRY_PATH", "/__entry_health"),
        iface=iface,
        resolve=f"{SITE}:443:{HKG_IP}",
        timeout_s=8,
    )
    ok = (
        timing.get("curl") == 0
        and timing.get("http") == 204
    )
    return {**timing, "ok": ok}


def _load_yaml_file(path: Path) -> Dict[str, Any]:
    try:
        import yaml  # type: ignore

        loaded = yaml.safe_load(path.read_text(encoding="utf-8", errors="replace"))
        return loaded if isinstance(loaded, dict) else {}
    except ImportError:
        ruby_code = (
            "require 'yaml'; require 'json'; "
            "d = Psych.safe_load(File.read(ARGV[0]), aliases: true); "
            "print JSON.generate(d.is_a?(Hash) ? d : {})"
        )
        res = run_cmd(["/usr/bin/ruby", "-e", ruby_code, str(path)], timeout=8)
        if res.returncode != 0:
            return {}
        try:
            loaded = json.loads(res.stdout.decode("utf-8", "replace"))
            return loaded if isinstance(loaded, dict) else {}
        except ValueError:
            return {}
    except (OSError, ValueError):
        return {}


def extract_hkg_nodes(profile: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    """只提取经过身份和端口校验的 VLESS 与 Hysteria2 节点。"""
    found: Dict[str, Dict[str, Any]] = {}
    for node in profile.get("proxies") or []:
        if not isinstance(node, dict):
            continue
        kind = node.get("type")
        if (
            kind in PORTS
            and node.get("port") == PORTS[kind]
            and node.get("server") in COMPAT_SERVERS
            and str(node.get("name", "")).startswith(("洛杉矶·", "美西", "LA-"))
            and not node.get("skip-cert-verify")
        ):
            found[kind] = {**node, "server": HKG_IP}
    return found


def load_hkg_nodes(
    clash_dir: Path = CLASH_VERGE_DIR,
    fallback_cache: Path = FALLBACK_CACHED_PROFILE,
) -> Tuple[Dict[str, Dict[str, Any]], str]:
    """优先从 Clash Verge 本地已同步的 HKG 订阅读取节点，避免额外外网拉取与改写。"""
    profiles_dir = clash_dir / "profiles"
    candidates: List[Path] = []
    index_path = clash_dir / "profiles.yaml"
    if index_path.is_file():
        index_data = _load_yaml_file(index_path)
        for item in index_data.get("items") or []:
            if not isinstance(item, dict) or item.get("type") != "remote":
                continue
            fname = item.get("file")
            if not fname:
                continue
            fpath = profiles_dir / str(fname)
            if not fpath.is_file():
                continue
            name = str(item.get("name") or "")
            if os.getenv("VPS_TITLE", "多地区订阅") in name:
                candidates.insert(0, fpath)
            else:
                candidates.append(fpath)

    for cand in candidates:
        nodes = extract_hkg_nodes(_load_yaml_file(cand))
        if set(nodes) == set(PORTS):
            return nodes, f"clash-verge:{cand.name}"

    if fallback_cache.is_file():
        try:
            cached = json.loads(fallback_cache.read_text(encoding="utf-8"))
            nodes = extract_hkg_nodes(cached)
            if set(nodes) == set(PORTS):
                return nodes, "cached-profile"
        except (OSError, ValueError):
            pass

    return {}, "not-found"


def summarize_protocol_samples(samples: Sequence[Dict[str, Any]], egress_ok: bool) -> Dict[str, Any]:
    ok_totals = [int(s["total_ms"]) for s in samples if s.get("ok") and isinstance(s.get("total_ms"), (int, float))]
    ok_firsts = [int(s["first_ms"]) for s in samples if s.get("ok") and isinstance(s.get("first_ms"), (int, float))]
    attempts = len(samples)
    ok_count = len(ok_totals)
    timeout_count = sum(1 for s in samples if not s.get("ok") and s.get("curl") in (28, "TimeoutExpired"))
    summary: Dict[str, Any] = {
        "ok": ok_count > 0 and egress_ok,
        "egress_ok": egress_ok,
        "attempts": attempts,
        "ok_count": ok_count,
        "timeout_count": timeout_count,
        "samples": list(samples),
    }
    if ok_totals:
        summary.update({
            "median_ms": round(statistics.median(ok_totals)),
            "min_ms": min(ok_totals),
            "max_ms": max(ok_totals),
            "median_first_ms": round(statistics.median(ok_firsts)) if ok_firsts else None,
        })
    return summary


def probe_vpn_protocols(
    nodes: Dict[str, Dict[str, Any]],
    iface: str,
    *,
    rounds: int = ROUNDS_PER_RUN,
    mihomo_bin: str = MIHOMO_BIN,
) -> Dict[str, Dict[str, Any]]:
    """启动完全隔离的临时 mihomo（不开 TUN、绑定物理网卡），交替对比 Hysteria2 与 VLESS。"""
    results: Dict[str, Dict[str, Any]] = {
        NAMES[kind]: {"ok": False, "reason": "未找到节点"} for kind in PORTS
    }
    if not nodes:
        return results
    if not Path(mihomo_bin).is_file():
        return {NAMES[kind]: {"ok": False, "reason": "未找到 verge-mihomo"} for kind in PORTS}

    password = secrets.token_urlsafe(20)
    ordered_kinds = [k for k in ("hysteria2", "vless") if k in nodes]
    per_kind_samples: Dict[str, List[Dict[str, Any]]] = {k: [] for k in ordered_kinds}
    egress_ok: Dict[str, bool] = {k: False for k in ordered_kinds}

    with tempfile.TemporaryDirectory(prefix="hkg-lat-mihomo-") as directory:
        with ExitStack() as sockets:
            ports: Dict[str, int] = {}
            for kind in ordered_kinds:
                sock = sockets.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
                sock.bind(("127.0.0.1", 0))
                ports[kind] = sock.getsockname()[1]
            config = {
                "mode": "rule",
                "allow-lan": False,
                "log-level": "silent",
                "interface-name": iface,
                "authentication": ["probe:" + password],
                "tun": {"enable": False},
                "proxies": [nodes[k] for k in ordered_kinds],
                "rules": ["MATCH,REJECT"],
                "listeners": [
                    {
                        "type": "mixed",
                        "name": kind,
                        "listen": "127.0.0.1",
                        "port": ports[kind],
                        "proxy": nodes[kind]["name"],
                    }
                    for kind in ordered_kinds
                ],
            }
            cfg_path = Path(directory) / "profile.json"
            write_json_atomic(cfg_path, config, mode=0o600)

        proc = subprocess.Popen(
            [mihomo_bin, "-d", directory, "-f", str(cfg_path)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            for _ in range(40):
                try:
                    for port in ports.values():
                        with socket.create_connection(("127.0.0.1", port), timeout=0.15):
                            pass
                    break
                except OSError:
                    if proc.poll() is not None:
                        raise RuntimeError("独立测速内核启动失败")
                    time.sleep(0.1)
            else:
                raise RuntimeError("独立测速端口未就绪")

            # 交替多轮测试，避免两条线路同秒互抢本地或远端带宽
            for rnd in range(rounds):
                turn_order = ordered_kinds if rnd % 2 == 0 else list(reversed(ordered_kinds))
                for kind in turn_order:
                    timing, _, _ = curl_https(PROBE_URL, proxy=(ports[kind], password), timeout_s=6)
                    ok = timing.get("curl") == 0 and timing.get("http") == 204
                    per_kind_samples[kind].append({
                        "round": rnd + 1,
                        "ok": ok,
                        "http": timing.get("http"),
                        "curl": timing.get("curl"),
                        "first_ms": timing.get("first_ms"),
                        "total_ms": timing.get("total_ms"),
                    })
                if rnd < rounds - 1:
                    time.sleep(0.8)

            # 每条协议各验一次真实出口 IP，确认没有走偏
            for kind in ordered_kinds:
                timing, body, _ = curl_https(TRACE_URL, proxy=(ports[kind], password), timeout_s=8)
                egress_ok[kind] = (
                    timing.get("curl") == 0
                    and timing.get("http") == 200
                    and f"ip={HKG_IP}".encode("ascii") in body.splitlines()
                )
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()

    for kind in ordered_kinds:
        results[NAMES[kind]] = summarize_protocol_samples(per_kind_samples[kind], egress_ok[kind])
    return results


def run_once(output_dir: Path = OUTPUT_DIR) -> Dict[str, Any]:
    now = time.time()
    now_dt = dt.datetime.fromtimestamp(now, CN)
    stamp = now_dt.isoformat(timespec="seconds")
    period = "evening" if EVENING_START_HOUR <= now_dt.hour < EVENING_END_HOUR else "offpeak"
    iface, gateway = detect_physical_interface("en0")

    if not gateway:
        record = {
            "time": stamp,
            "epoch": round(now, 1),
            "period": period,
            "interface": iface,
            "gateway": None,
            "network_ready": False,
        }
        persist_record(output_dir, record, now)
        return record

    with ThreadPoolExecutor(max_workers=4) as pool:
        f_gw = pool.submit(ping_host, gateway, iface, count=5, interval=0.25, wait_ms=1500)
        f_cn = pool.submit(ping_host, CHINA_REF, iface, count=5, interval=0.25, wait_ms=1500)
        f_hkg = pool.submit(ping_host, HKG_IP, iface, count=10, interval=0.3, wait_ms=2000)
        f_entry = pool.submit(check_entry_health, iface)
        direct_ping = {
            "gateway": f_gw.result(),
            "china_ref": f_cn.result(),
            "hkg": f_hkg.result(),
        }
        entry_health = f_entry.result()

    nodes, node_source = load_hkg_nodes()
    try:
        vpn = probe_vpn_protocols(nodes, iface, rounds=ROUNDS_PER_RUN)
    except Exception as exc:  # noqa: BLE001
        vpn = {NAMES[k]: {"ok": False, "reason": type(exc).__name__} for k in PORTS}

    record = {
        "time": stamp,
        "epoch": round(now, 1),
        "period": period,
        "interface": iface,
        "gateway": gateway,
        "network_ready": True,
        "direct_ping": direct_ping,
        "entry_health": entry_health,
        "node_source": node_source,
        "vpn": vpn,
    }
    persist_record(output_dir, record, now)
    return record


def persist_record(output_dir: Path, record: Dict[str, Any], now: float) -> None:
    output_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    write_json_atomic(output_dir / "latest.json", record, mode=0o600)
    day_file = output_dir / f"{record['time'][:10]}.jsonl"
    with day_file.open("a", encoding="utf-8") as fp:
        fp.write(json.dumps(record, ensure_ascii=False) + "\n")
    try:
        os.chmod(day_file, 0o600)
    except OSError:
        pass
    prune_old_logs(output_dir, now)


def _percentile(values: Sequence[float], pct: float) -> Optional[float]:
    if not values:
        return None
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round((len(ordered) - 1) * pct))))
    return round(ordered[idx], 1)


def summarize_records(records: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    ready = [r for r in records if r.get("network_ready")]
    skipped = len(records) - len(ready)

    def agg_bucket(bucket: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
        if not bucket:
            return {"runs": 0}
        ping_stats: Dict[str, Any] = {}
        for key in ("gateway", "china_ref", "hkg"):
            avgs = [
                r["direct_ping"][key]["avg_ms"]
                for r in bucket
                if isinstance(r.get("direct_ping", {}).get(key, {}).get("avg_ms"), (int, float))
            ]
            maxs = [
                r["direct_ping"][key]["max_ms"]
                for r in bucket
                if isinstance(r.get("direct_ping", {}).get(key, {}).get("max_ms"), (int, float))
            ]
            losses = [
                r["direct_ping"][key]["loss_pct"]
                for r in bucket
                if isinstance(r.get("direct_ping", {}).get(key, {}).get("loss_pct"), (int, float))
            ]
            ping_stats[key] = {
                "avg_ms": round(statistics.mean(avgs), 1) if avgs else None,
                "p95_avg_ms": _percentile(avgs, 0.95),
                "peak_max_ms": round(max(maxs), 1) if maxs else None,
                "avg_loss_pct": round(statistics.mean(losses), 2) if losses else None,
            }

        entry_ok = sum(1 for r in bucket if r.get("entry_health", {}).get("ok"))
        entry_ms = [
            r["entry_health"]["total_ms"]
            for r in bucket
            if r.get("entry_health", {}).get("ok") and isinstance(r.get("entry_health", {}).get("total_ms"), (int, float))
        ]

        vpn_stats: Dict[str, Any] = {}
        for proto in ("Hysteria2", "VLESS"):
            attempts = ok_count = timeouts = egress_passes = 0
            all_ms: List[int] = []
            for r in bucket:
                info = r.get("vpn", {}).get(proto) or {}
                attempts += int(info.get("attempts") or 0)
                ok_count += int(info.get("ok_count") or 0)
                timeouts += int(info.get("timeout_count") or 0)
                if info.get("egress_ok"):
                    egress_passes += 1
                for s in info.get("samples") or []:
                    if s.get("ok") and isinstance(s.get("total_ms"), (int, float)):
                        all_ms.append(int(s["total_ms"]))
            vpn_stats[proto] = {
                "sample_ok": ok_count,
                "sample_total": attempts,
                "success_pct": round(100 * ok_count / attempts, 1) if attempts else None,
                "timeouts": timeouts,
                "egress_ok_runs": egress_passes,
                "median_ms": round(statistics.median(all_ms)) if all_ms else None,
                "p95_ms": _percentile(all_ms, 0.95),
                "max_ms": max(all_ms) if all_ms else None,
            }

        hy2_faster = vless_faster = only_hy2 = only_vless = both_fail = 0
        for r in bucket:
            h = r.get("vpn", {}).get("Hysteria2") or {}
            v = r.get("vpn", {}).get("VLESS") or {}
            hm, vm = h.get("median_ms"), v.get("median_ms")
            if hm is not None and vm is not None:
                if hm < vm:
                    hy2_faster += 1
                elif vm < hm:
                    vless_faster += 1
            elif hm is not None:
                only_hy2 += 1
            elif vm is not None:
                only_vless += 1
            else:
                both_fail += 1

        return {
            "runs": len(bucket),
            "direct_ping": ping_stats,
            "entry_health": {
                "ok_runs": entry_ok,
                "median_ms": round(statistics.median(entry_ms)) if entry_ms else None,
            },
            "vpn": vpn_stats,
            "head_to_head": {
                "hy2_faster": hy2_faster,
                "vless_faster": vless_faster,
                "only_hy2_ok": only_hy2,
                "only_vless_ok": only_vless,
                "both_fail": both_fail,
            },
        }

    return {
        "total_records": len(records),
        "network_ready_runs": len(ready),
        "offline_skipped": skipped,
        "first_time": records[0]["time"] if records else None,
        "last_time": records[-1]["time"] if records else None,
        "all": agg_bucket(ready),
        "evening_19_23": agg_bucket([r for r in ready if r.get("period") == "evening"]),
        "offpeak": agg_bucket([r for r in ready if r.get("period") != "evening"]),
    }


def load_recent_records(output_dir: Path, hours: float) -> List[Dict[str, Any]]:
    cutoff = time.time() - hours * 3600
    rows: List[Dict[str, Any]] = []
    if not output_dir.is_dir():
        return rows
    for path in sorted(output_dir.glob("????-??-??.jsonl")):
        try:
            for line in path.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                item = json.loads(line)
                if isinstance(item, dict) and float(item.get("epoch") or 0) >= cutoff:
                    rows.append(item)
        except (OSError, ValueError):
            continue
    rows.sort(key=lambda r: float(r.get("epoch") or 0))
    return rows


def format_one_line(record: Dict[str, Any]) -> str:
    if not record.get("network_ready"):
        return f"[{record['time']}] 离线跳过（网卡 {record.get('interface')} 无默认网关）"
    dp = record.get("direct_ping") or {}
    hkg = dp.get("hkg") or {}
    cn = dp.get("china_ref") or {}
    gw = dp.get("gateway") or {}
    eh = record.get("entry_health") or {}
    hy2 = (record.get("vpn") or {}).get("Hysteria2") or {}
    vl = (record.get("vpn") or {}).get("VLESS") or {}
    return (
        f"[{record['time']} {record.get('period')}] "
        f"gw={gw.get('avg_ms')}ms cn={cn.get('avg_ms')}ms "
        f"hkg_ping={hkg.get('avg_ms')}/{hkg.get('max_ms')}ms(loss {hkg.get('loss_pct')}%) "
        f"entry={'OK' if eh.get('ok') else 'ERR'}({eh.get('total_ms')}ms) | "
        f"Hy2={hy2.get('ok_count')}/{hy2.get('attempts')} med={hy2.get('median_ms')}ms | "
        f"VLESS={vl.get('ok_count')}/{vl.get('attempts')} med={vl.get('median_ms')}ms"
    )


def main() -> int:
    os.umask(0o077)
    parser = argparse.ArgumentParser(description="Mac 端 HKG 全链路延迟与双协议对比监控")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("run", help="执行一轮测速并写入本地按天日志")
    p_sum = sub.add_parser("summary", help="汇总最近一段时间的监控数据")
    p_sum.add_argument("--hours", type=float, default=24.0, help="汇总最近多少小时（默认 24）")
    args = parser.parse_args()

    if args.cmd == "run":
        OUTPUT_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
        with (OUTPUT_DIR / "monitor.lock").open("a", encoding="utf-8") as lock_fp:
            try:
                fcntl.flock(lock_fp.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                print("上一轮监控尚未结束，跳过本轮")
                return 0
            record = run_once(OUTPUT_DIR)
            print(format_one_line(record))
            return 0

    rows = load_recent_records(OUTPUT_DIR, args.hours)
    print(json.dumps(summarize_records(rows), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
