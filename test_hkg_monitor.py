"""验证 HKG 本机巡检状态机、方糖推送失败自动补发、冷启动缺文件兼容与日志自动清理。"""

from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest
import unittest.mock

HKG_DIR = Path(__file__).resolve().parent / "deployment" / "hkg"
if str(HKG_DIR) not in sys.path:
    sys.path.insert(0, str(HKG_DIR))

import monitor


def sample_snapshot(stamp="2026-12-02T01:00:00+08:00"):
    return {
        "time": stamp,
        "resources": {
            "cpus": 2,
            "load_5m": 4.2,
            "memory_available_percent": 25.0,
            "disk_used_percent": 40.0,
            "disk_free_gib": 12.5,
        },
        "traffic": {"rx_mbps": 3.1, "tx_mbps": 1.2},
        "certificates_days": {"example.com": 60, "connect.example.com": 60},
    }


class MonitorTests(unittest.TestCase):
    def test_two_failures_trigger_and_two_successes_recover(self):
        state = {}
        for index, (ok, expected_events) in enumerate([
            (False, []),
            (False, [{"time": "t2", "item": "nginx.service", "status": "异常"}]),
            (False, []),
            (True, []),
            (True, [{"time": "t5", "item": "nginx.service", "status": "恢复"}]),
        ], 1):
            stamp = f"t{index}"
            checks = {"nginx.service": ok}
            failures, active, events = monitor.incidents(
                state, checks, stamp, confirm_recovery=True
            )
            self.assertEqual(events, expected_events)
            state = {"failures": failures, "active": active, "checks": checks}

    def test_definite_push_failure_retries_after_15_minutes_until_accepted(self):
        active = {"nginx.service": "2026-12-02T01:00:00+08:00"}
        saved = []
        persist = lambda snap: saved.append(dict(snap))
        calls = []

        def flaky_sender(key_file, title, body):
            calls.append((title, body))
            return {"status": "failed", "reason": "connection"} if len(calls) == 1 else {"status": "accepted", "code": 0}

        snap1 = sample_snapshot()
        r1 = monitor.deliver_alerts(active, {}, snap1, Path("/tmp/k"), 1000, persist, sender=flaky_sender)
        self.assertEqual(r1["status"], "failed")
        self.assertEqual(len(calls), 1)

        # 10 分钟后未满 15 分钟冷却，不重复请求
        snap2 = sample_snapshot()
        r2 = monitor.deliver_alerts(active, snap1["alert_ledger"], snap2, Path("/tmp/k"), 1600, persist, sender=flaky_sender)
        self.assertIsNone(r2)
        self.assertEqual(len(calls), 1)

        # 20 分钟后满 15 分钟冷却，自动补发成功
        snap3 = sample_snapshot()
        r3 = monitor.deliver_alerts(active, snap2["alert_ledger"], snap3, Path("/tmp/k"), 2222, persist, sender=flaky_sender)
        self.assertEqual(r3["status"], "accepted")
        self.assertEqual(len(calls), 2)

        # 后续持续故障期间不再重复发送
        snap4 = sample_snapshot()
        r4 = monitor.deliver_alerts(active, snap3["alert_ledger"], snap4, Path("/tmp/k"), 4000, persist, sender=flaky_sender)
        self.assertIsNone(r4)
        self.assertEqual(len(calls), 2)

    def test_unknown_or_interrupted_push_never_blindly_resends(self):
        active = {"nginx.service": "2026-12-02T01:00:00+08:00"}
        key = "nginx.service:2026-12-02T01:00:00+08:00"
        for status in ("unknown", "in_flight"):
            snap = sample_snapshot()
            prior = {key: {"status": status, "attempted_at": 1000}}
            res = monitor.deliver_alerts(
                active, prior, snap, Path("/tmp/k"), 5000, lambda _: None,
                sender=lambda *_: self.fail("结果不明或中断的推送严禁盲目重发"),
            )
            self.assertIsNone(res)
            self.assertEqual(snap["alert_ledger"][key]["status"], "unknown")

    def test_cold_start_missing_sub_files_and_password_stripping(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            self.assertEqual(monitor.sanitized_sub_inputs(root), {"usage": {}, "red": {}})
            (root / "usage.json").write_text('{"rx": 10, "tx": 20}')
            (root / "red-nodes.json").write_text(
                '{"checked_at": 1800000000, "healthy": 3, "selected": {"name": "外部美国", "password": "secret"}}'
            )
            extracted = monitor.sanitized_sub_inputs(root)
            self.assertEqual(extracted["usage"], {"rx": 10, "tx": 20})
            self.assertEqual(extracted["red"], {"checked_at": 1800000000, "healthy": 3, "selected": True})
            self.assertNotIn("secret", str(extracted))

    def test_prune_jsonl_keeps_recent_30_days_only(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            old_file = root / "2026-10-15.jsonl"
            recent_file = root / "2026-11-28.jsonl"
            state_file = root / "latest.json"
            for item in (old_file, recent_file, state_file):
                item.write_text("{}\n")
            now = monitor.dt.datetime(2026, 12, 2, 1, 0, tzinfo=monitor.CN).timestamp()
            monitor.prune_jsonl(root, now, keep_days=30)
            self.assertFalse(old_file.exists())
            self.assertTrue(recent_file.exists())
            self.assertTrue(state_file.exists())

    def test_immediate_trigger_for_10min_20mbps_and_two_round_recovery(self):
        state = {}
        triggers = {name: 1 for name in monitor.IMMEDIATE_ALERT_CHECKS}
        for index, (ok, expected_events) in enumerate([
            (False, [{"time": "t1", "item": "带宽使用", "status": "异常"}]),
            (False, []),
            (True, []),
            (True, [{"time": "t4", "item": "带宽使用", "status": "恢复"}]),
        ], 1):
            checks = {"带宽使用": ok}
            failures, active, events = monitor.incidents(
                state, checks, f"t{index}", confirm_recovery=True, trigger_counts=triggers
            )
            self.assertEqual(events, expected_events)
            state = {"failures": failures, "active": active, "checks": checks}

    def test_evaluate_abuse_rules_and_normal_baseline(self):
        base_stats = {"tcp_connections_by_port": {443: 60}, "syn_recv_web": 2}
        base_traffic = {"rx_mbps": 1.3, "tx_mbps": 2.4}
        base_web = {"valid": True, "requests": 12000, "status_5xx": 1, "status_429": 0, "blocked_requests": 800}
        ok, reasons = monitor.evaluate_abuse(base_stats, base_traffic, base_web)
        self.assertTrue(ok)
        self.assertEqual(reasons, [])

        # 1. 大流量 + 多连接组合（>=500 连接且 >=10 Mbps）
        ok, reasons = monitor.evaluate_abuse(
            {"tcp_connections_by_port": {443: 520}, "syn_recv_web": 0},
            {"rx_mbps": 11.2, "tx_mbps": 8.0},
            base_web,
        )
        self.assertFalse(ok)
        self.assertTrue(any("大流量多连接" in r for r in reasons))

        # 2. 超高并发连接（>=1500）
        ok, reasons = monitor.evaluate_abuse(
            {"tcp_connections_by_port": {443: 1600}, "syn_recv_web": 0},
            base_traffic,
            base_web,
        )
        self.assertFalse(ok)
        self.assertTrue(any("并发连接暴涨" in r for r in reasons))

        # 3. SYN-RECV 半连接洪水（>=300）
        ok, reasons = monitor.evaluate_abuse(
            {"tcp_connections_by_port": {443: 80}, "syn_recv_web": 350},
            base_traffic,
            base_web,
        )
        self.assertFalse(ok)
        self.assertTrue(any("半连接洪水" in r for r in reasons))

        # 4. 10 分钟请求量暴涨（>=35000）
        ok, reasons = monitor.evaluate_abuse(
            base_stats, base_traffic, {**base_web, "requests": 36000}
        )
        self.assertFalse(ok)
        self.assertTrue(any("请求暴涨" in r for r in reasons))

        # 5. 10 分钟 5xx 报错暴涨（>=500）
        ok, reasons = monitor.evaluate_abuse(
            base_stats, base_traffic, {**base_web, "status_5xx": 520}
        )
        self.assertFalse(ok)
        self.assertTrue(any("5xx 报错暴涨" in r for r in reasons))

    def test_abuse_thresholds_and_log_validity(self):
        for conns, bw, web, expected in (
            (499, 15, {}, "normal"), (500, 9.99, {}, "normal"),
            (500, 10, {}, "elevated"), (1500, 0, {}, "severe"),
            (50, 2, {"requests": 10000, "status_429": 500}, "severe"),
            (50, 2, {"requests": 10001, "status_429": 500}, "normal"),
            (50, 2, {"requests": 900, "status_429": 499}, "normal"),
            (50, 2, {"requests": 5000, "status_5xx": 50}, "severe"),
            (50, 2, {"requests": 5001, "status_5xx": 50}, "normal"),
            (50, 2, {"requests": 50, "status_5xx": 49}, "normal"),
            (50, 2, {"requests": 35000}, "severe"),
            (50, 2, {"requests": 30000, "status_5xx": 500}, "severe"),
            (50, 2, {"requests": 90000, "status_5xx": 500, "valid": False}, "normal"),
            (50, 2, {"truncated": True}, "severe"),
        ):
            with self.subTest(conns=conns, bw=bw, web=web):
                level, _ = monitor.classify_abuse(
                    {"tcp_connections_by_port": {"443": conns}}, {"tx_mbps": bw},
                    {"valid": True, **web},
                )
                self.assertEqual(level, expected)
        level, _ = monitor.classify_abuse({"syn_recv_web": 300}, {}, {})
        self.assertEqual(level, "severe")

    def test_access_alerts_across_rounds_and_escalation(self):
        def replay(rounds, previous=None):
            state = previous or {}
            sent, events = [], []
            for minute, level in rounds:
                now = minute * 60
                stamp = str(now)
                checks = {"访问异常": level == "normal"}
                failures, active, changes, severe_since = monitor.server_incidents(
                    state, checks, stamp, now, {}, level
                )
                snap = dict(sample_snapshot(stamp), checks=checks, failures=failures, active=active,
                            epoch=now, abuse_level=level, abuse_severe_since=severe_since)
                monitor.deliver_alerts(
                    active, state.get("alert_ledger", {}), snap, Path("/unused"), now, lambda _: None,
                    sender=lambda _, title, body: sent.append((minute, title)) or {"status": "accepted"},
                )
                events.extend((minute, e["status"]) for e in changes)
                state = snap
            return state, sent, events

        normal, high, severe = "normal", "elevated", "severe"
        mild_title = "洛杉矶VPS告警：网站连接持续偏高"
        severe_title = "洛杉矶VPS告警：网站访问严重异常"
        _, sent, _ = replay([(10, high), (20, normal), (30, high), (31, high), (50, high)])
        self.assertEqual(sent, [])
        _, sent, _ = replay([(19, high), (20, high)])
        self.assertEqual(sent, [])
        state, sent, events = replay([(10, high), (20, high), (30, severe), (40, high),
                                      (50, severe), (60, normal), (70, normal), (80, severe)])
        self.assertEqual(sent, [(20, mild_title), (30, severe_title), (80, severe_title)])
        self.assertIn((30, "升级为严重"), events)
        self.assertIn((70, "恢复"), events)
        self.assertEqual(state["active"], {"访问异常": str(80 * 60)})
        _, sent, _ = replay([(10, high), (20, severe)])
        self.assertEqual(sent, [(20, severe_title)])
        legacy = {"active": {"访问异常": "600"}, "epoch": 600, "checks": {"访问异常": False},
                  "failures": {"访问异常": 1},
                  "alert_ledger": {"访问异常:600": {"status": "unknown", "attempted_at": 600}}}
        _, sent, _ = replay([(20, severe), (30, high)], legacy)
        self.assertEqual(sent, [])

    def test_sample_web_traffic_cold_start_increment_and_rotation(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            acc = root / "ops-access.log"
            blk = root / "ops-blocked.log"
            t0 = monitor.dt.datetime(2026, 12, 3, 12, 10, 0, tzinfo=monitor.dt.timezone.utc).timestamp()
            acc.write_text(
                '2026-12-03T11:50:00+00:00 www.example.com "GET /" 200 100 0.1 0.1 client=192.0.2.109 limit=PASSED cache=HIT ua="x"\n'
                '2026-12-03T12:05:00+00:00 www.example.com "GET /items/1" 503 100 0.1 0.1 client=192.0.2.101 limit=PASSED cache=MISS ua="x"\n'
                '2026-12-03T12:06:00+00:00 www.example.com "GET /items/2" 429 100 0.1 0.1 client=192.0.2.101 limit=REJECTED cache=- ua="x"\n'
                '2026-12-03T12:07:00+00:00 www.example.com "GET /" 200 100 0.1 0.1 client=192.0.2.102 limit=PASSED cache=HIT ua="x"\n'
            )
            blk.write_text(
                '2026-12-03T11:40:00+00:00 www.example.com "GET /" 403 10 0.0 - client=192.0.2.103 limit=- cache=- ua="GPTBot"\n'
                '2026-12-03T12:08:00+00:00 www.example.com "GET /" 403 10 0.0 - client=192.0.2.103 limit=- cache=- ua="GPTBot"\n'
            )
            # 冷启动只统计近 10 分钟（跳过 11:50 和 11:40 的旧记录）
            first = monitor.sample_web_traffic(root, now=t0, access_log=acc, blocked_log=blk)
            self.assertTrue(first["valid"])
            self.assertEqual(first["requests"], 3)
            self.assertEqual(first["status_5xx"], 1)
            self.assertEqual(first["status_429"], 1)
            self.assertEqual(first["blocked_requests"], 1)
            self.assertEqual(first["top_ips"][0], {"ip": "192.0.2.101", "requests": 2})

            # 第二轮仅读取追加增量
            with acc.open("a") as fp:
                fp.write('2026-12-03T12:15:00+00:00 www.example.com "GET /" 200 100 0.1 0.1 client=192.0.2.104 limit=PASSED cache=HIT ua="x"\n')
            second = monitor.sample_web_traffic(root, now=t0 + 600, access_log=acc, blocked_log=blk)
            self.assertTrue(second["valid"])
            self.assertEqual(second["requests"], 1)
            self.assertEqual(second["status_5xx"], 0)
            self.assertEqual(second["top_ips"][0]["ip"], "192.0.2.104")

            # 日志轮转（替换为新文件，inode 变化）自动从头读取
            acc.unlink()
            acc.write_text('2026-12-03T12:25:00+00:00 www.example.com "GET /" 502 100 0.1 0.1 client=192.0.2.105 limit=PASSED cache=- ua="x"\n')
            third = monitor.sample_web_traffic(root, now=t0 + 1200, access_log=acc, blocked_log=blk)
            self.assertTrue(third["valid"])
            self.assertEqual(third["requests"], 1)
            self.assertEqual(third["status_5xx"], 1)

    def test_rolling_24h_traffic_handles_span_and_counter_reset(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            now = monitor.dt.datetime(2026, 12, 3, 21, 0, tzinfo=monitor.CN).timestamp()
            gib = 1024**3
            (root / "2026-12-02.jsonl").write_text(
                monitor.json.dumps({"epoch": now - 90000, "traffic": {"rx": 1 * gib, "tx": 1 * gib}}) + "\n"
                + monitor.json.dumps({"epoch": now - 80000, "traffic": {"rx": 10 * gib, "tx": 20 * gib}}) + "\n"
                + monitor.json.dumps({"epoch": now - 40000, "traffic": {"rx": 50 * gib, "tx": 60 * gib}}) + "\n"
            )
            # 模拟计数器重置后再增长 20 GiB RX + 15 GiB TX
            (root / "2026-12-03.jsonl").write_text(
                monitor.json.dumps({"epoch": now - 20000, "traffic": {"rx": 5 * gib, "tx": 5 * gib}}) + "\n"
            )
            result = monitor.rolling_24h_traffic(root, 25 * gib, 20 * gib, now)
            # (50-10) + (25-5) = 60 GiB RX; (60-20) + (20-5) = 55 GiB TX; total = 115 GiB
            self.assertEqual(result["rx_gib"], 60.0)
            self.assertEqual(result["tx_gib"], 55.0)
            self.assertEqual(result["total_gib"], 115.0)
            self.assertGreaterEqual(result["total_gib"], monitor.DAILY_TRAFFIC_LIMIT_GIB)

    def test_format_alert_body_includes_abuse_and_24h_details(self):
        snap = sample_snapshot()
        snap["resources"]["tcp_connections_by_port"] = {443: 820}
        snap["resources"]["syn_recv_web"] = 12
        snap["traffic"] = {
            "rx_mbps": 21.5,
            "tx_mbps": 18.2,
            "rolling_24h": {
                "window_hours": 24.0,
                "rx_gib": 55.0,
                "tx_gib": 52.0,
                "total_gib": 107.0,
                "avg_rx_mbps": 5.47,
                "avg_tx_mbps": 5.17,
            },
        }
        snap["web_traffic"] = {
            "valid": True,
            "requests": 42000,
            "status_5xx": 120,
            "status_429": 30,
            "blocked_requests": 900,
            "top_ips": [{"ip": "192.0.2.45", "requests": 1500}],
        }
        snap["abuse_reasons"] = ["大流量多连接（443 连接 820 且带宽 21.5 Mbps）"]
        body = monitor.format_alert_body(["带宽使用", "访问异常", "24 小时流量"], snap)
        self.assertIn("20 Mbps", body)
        self.assertIn("443 连接 820", body)
        self.assertIn("192.0.2.45(1500次)", body)
        self.assertIn("双向 107.0 GiB", body)

    def test_format_alert_title_specifies_alert_types(self):
        self.assertEqual(monitor.format_alert_title(["访问异常"]), "洛杉矶VPS告警：疑似爬虫或DDoS")
        self.assertEqual(monitor.format_alert_title(["带宽使用"]), "洛杉矶VPS告警：带宽超20M")
        self.assertEqual(monitor.format_alert_title(["24 小时流量"]), "洛杉矶VPS告警：24小时流量超100G")
        combo = monitor.format_alert_title(["带宽使用", "访问异常"])
        self.assertEqual(combo, "洛杉矶VPS告警：带宽超20M、疑似爬虫或DDoS")
        self.assertLessEqual(len(combo), 32)
        many = monitor.format_alert_title(["带宽使用", "访问异常", "24 小时流量", "nginx.service"])
        self.assertIn("等4项", many)
        self.assertLessEqual(len(many), 32)
        # 验证 deliver_alerts 实际传给 sender 的就是带类型的标题
        sent_titles = []
        snap = sample_snapshot()
        monitor.deliver_alerts(
            {"访问异常": "2026-12-03T21:00:00+08:00"}, {}, snap, Path("/tmp/k"), 1000, lambda _: None,
            sender=lambda _k, title, _b: (sent_titles.append(title) or {"status": "accepted", "code": 0}),
        )
        self.assertEqual(sent_titles, ["洛杉矶VPS告警：疑似爬虫或DDoS"])


class EdgeMonitorTests(unittest.TestCase):
    def setUp(self):
        self.now = monitor.dt.datetime(2026, 12, 15, tzinfo=monitor.dt.timezone.utc).timestamp()
        self.messages = []
        self.counters = dict(device="ens5", boot="fake", rx=100, tx=200)

    def step(self, last, ok=True, pct=0, code="jp", status="accepted", fail=False):
        import copy
        moment = monitor.dt.datetime.fromtimestamp(self.now, monitor.dt.timezone.utc)
        used = (monitor.EDGE_ALLOWANCE*pct+99)//100
        metric = dict(month=moment.strftime("%Y-%m"), at=self.now, NetworkIn=used//2, NetworkOut=used-used//2)

        def submit(path, title, body):
            self.messages.append(title)
            if fail:
                raise RuntimeError("interrupted")
            return dict(status=status)

        def persist(state):
            self.saved = copy.deepcopy(state)

        result = monitor.edge_step(code, last, self.now, {"证书": ok}, self.counters,
                                   metric, persist, None, submit)
        self.now += 600
        return result

    def test_monthly_two_tiers_count_both_and_dedupe(self):
        for code in ("jp", "kr"):
            self.messages.clear()
            state = self.step({}, pct=69, code=code)
            self.assertEqual(self.messages, [])
            state = self.step(state, pct=70, code=code, status="unknown")
            self.assertTrue(state["traffic"]["threshold_70_reached"])
            self.assertFalse(state["traffic"]["threshold_85_reached"])
            for pct in (70, 85, 86, 61, 99):
                state = self.step(state, pct=pct, code=code)
            self.assertEqual(len(self.messages), 2)
            self.assertIn("70%", self.messages[0])
            self.assertIn("85%", self.messages[1])
            self.assertEqual(state["traffic"]["allowance_bytes"], 2048*1000**3)
            self.assertEqual(state["traffic"]["month"], "2026-12")

    def test_month_rollover(self):
        last = self.step({}, pct=90)
        self.now = monitor.dt.datetime(2027, 1, 1, tzinfo=monitor.dt.timezone.utc).timestamp()
        reset = self.step(last)
        self.assertFalse(reset["traffic"]["threshold_70_reached"])
        self.assertEqual(reset["traffic"]["used_bytes"], 0)
        self.step(reset, pct=90)
        self.assertEqual(len(self.messages), 4)

    def test_in_flight_record_survives_interruption(self):
        with self.assertRaises(RuntimeError):
            self.step({}, pct=71, fail=True)
        self.now += 1800
        current = self.step(self.saved, pct=75)
        self.assertEqual(len(self.messages), 1)
        self.assertEqual(next(iter(current["ledger"].values()))["status"], "unknown")

    def test_subsecond_recovery(self):
        self.now += 0.1234567
        state = {}
        for ok in (False, False, True, True):
            state = self.step(state, ok)
        self.assertEqual(self.messages, ["东京 证书异常", "东京 证书恢复"])

    def test_service_cooldown_and_recovery(self):
        last = self.step({}, False)
        self.assertEqual(self.messages, [])
        for ok in (False, False, True, True, False, False, True, True):
            last = self.step(last, ok)
        self.assertEqual(self.messages, ["东京 证书异常", "东京 证书恢复"])

    def test_failed_receipt_and_retry(self):
        state = self.step({}, pct=73, status="failed")
        state = self.step(state, pct=74)
        self.assertEqual(len(self.messages), 1)
        self.step(state, pct=74)
        self.assertEqual(len(self.messages), 2)

    def test_dynamic_counters_rebase(self):
        first = monitor.edge_traffic({}, self.now, self.counters)
        self.assertEqual(first["used_bytes"], 300)
        nxt = monitor.edge_traffic(first, self.now+600, dict(self.counters, rx=120, tx=5))
        self.assertEqual(nxt["used_bytes"], 325)
        metric = dict(NetworkIn=400, NetworkOut=300, month=first["month"], at=self.now+1200)
        cloud = monitor.edge_traffic(nxt, self.now+1200, self.counters, metric)
        self.assertEqual(cloud["used_bytes"], 700)
        stale = monitor.edge_traffic(cloud, self.now+3000, dict(self.counters, rx=105), metric)
        self.assertEqual(stale["used_bytes"], 705)
        reboot = monitor.edge_traffic(stale, self.now+3600, dict(self.counters, boot="new"))
        self.assertEqual(reboot["used_bytes"], 1005)


    def test_edge_month_start_reboot_and_exact_bytes(self):
        self.assertEqual(monitor.EDGE_ALLOWANCE, 2048000000000)
        first = monitor.edge_traffic({}, self.now, self.counters)
        jan = monitor.dt.datetime(2027, 1, 1, tzinfo=monitor.dt.timezone.utc).timestamp()
        reboot = monitor.edge_traffic(first, jan+1, dict(self.counters, boot="other"))
        self.assertEqual(reboot["used_bytes"], 300)
        for level, threshold in ((70, 1433600000000), (85, 1740800000000)):
            for delta in (-1, 0, 1):
                state = monitor.edge_traffic({}, self.now, dict(self.counters, rx=threshold+delta, tx=0))
                self.assertIs(state[f"threshold_{level}_reached"], delta >= 0)
                self.assertEqual(state["monthly_traffic_pct"] >= level, delta >= 0)

    def test_edge_cloud_lag_and_replay(self):
        metric = dict(month="2026-12", at=self.now, NetworkIn=1000000000000, NetworkOut=800000000000)
        state = {}
        for i, sample in enumerate((metric, metric, None, dict(metric, at=self.now+1800, NetworkIn=0))):
            state = monitor.edge_traffic(state, self.now+i*600, dict(self.counters, rx=100+10*i), sample)
            self.assertEqual(state["used_bytes"], 1800000000000+10*i)
            self.assertTrue(state["threshold_70_reached"] and state["threshold_85_reached"])

    def test_edge_suppressed_outage_persists(self):
        state = {}
        for ok in [False]*2+[True]*2+[False]*12+[True]*2:
            state = self.step(state, ok)
        self.assertEqual(self.messages, ["东京 证书异常", "东京 证书恢复"]*2)

    def test_edge_stale_recovery_retry_is_discarded(self):
        state = {}
        for ok in (False, False, True):
            state = self.step(state, ok)
        state = self.step(state, True, status="failed")
        for _ in range(10):
            state = self.step(state, False)
        self.assertEqual(self.messages.count("东京 证书恢复"), 1)
        self.assertIn("证书", state["active"])

    def test_edge_corrupt_ledger_never_resets(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"state.json"
            self.assertEqual(monitor.edge_ledger(path, "jp"), {})
            for data in (b"{", b"{}", b"null", b"[]"):
                path.write_bytes(data)
                with self.assertRaises(ValueError):
                    monitor.edge_ledger(path, "jp")
                self.assertEqual(path.read_bytes(), data)

    def test_edge_cloud_in_interface_gap_never_adds_overlap(self):
        gb = 10**9
        def nic(n):
            return dict(self.counters, rx=n*gb, tx=0)
        f = monitor.edge_traffic
        first = f({}, self.now, nic(100))
        sample = dict(month=first["month"], at=self.now+600, NetworkIn=800*gb, NetworkOut=0)
        gap = f(first, self.now+600, None, sample)
        self.assertEqual((gap["last_nic_ts"], gap["last_nic"]), (self.now, nic(100)))
        self.assertEqual((gap["local_used_bytes"], gap["cloud_used_bytes"]), (100*gb, 800*gb))
        state = f(gap, self.now+1200, nic(810))
        self.assertEqual((state["used_bytes"], state["monthly_traffic_pct"],
                          state["threshold_70_reached"]), (810*gb, 39.55078125, False))
        self.assertEqual(f(state, self.now+1800, nic(820), sample)["used_bytes"], 820*gb)
        aligned = f({}, self.now, nic(100), dict(sample, at=self.now))
        for i in range(1, 4):
            aligned = f(aligned, self.now+i*600, nic(100+i*10), dict(sample, at=self.now))
            self.assertEqual(aligned["used_bytes"], (800+i*10)*gb)
            self.assertEqual(aligned["local_used_bytes"], (100+i*10)*gb)
            self.assertEqual(aligned["cloud_used_bytes"], 800*gb)

    def test_edge_month_gap_keeps_last_valid_interval(self):
        jan = monitor.dt.datetime(2027, 1, 1, tzinfo=monitor.dt.timezone.utc).timestamp()
        f = monitor.edge_traffic
        first = f({}, jan-300, dict(self.counters, tx=0))
        gap = f(first, jan+1, None)
        self.assertEqual(gap["last_nic_ts"], jan-300)
        self.assertEqual(gap["last_nic"], first["last_nic"])
        for boot, expected in (("fake", 300), ("new", 700)):
            state = f(gap, jan+300, dict(self.counters, rx=700, tx=0, boot=boot))
            self.assertEqual(state["used_bytes"], expected)
            self.assertEqual(state["local_used_bytes"], expected)
        self.assertEqual(f(gap, jan+300, dict(self.counters, rx=701, tx=1))["used_bytes"], 301)

    def test_edge_legacy_ledger_migration(self):
        f = monitor.edge_traffic
        old = f({}, self.now, self.counters)
        for field in ("last_nic_ts", "last_nic", "cloud_used_bytes", "local_used_bytes"):
            old.pop(field)
        self.assertEqual(f(old, self.now+600, dict(self.counters, rx=101))["used_bytes"], 301)
        for field in ("counters", "cloud_at", "source"):
            old.pop(field)
        self.assertEqual(len(old), 7)
        self.assertEqual(f(old, self.now+600, self.counters)["used_bytes"], 300)

    def test_edge_active_receipts_outlast_retention(self):
        for status in ("unknown", "accepted"):
            self.messages.clear()
            state = {}
            def send(path, title, body):
                self.messages.append(title)
                return dict(status=status)
            def tick(ok):
                self.now += 600
                return monitor.edge_step("jp", state, self.now, {"证书": ok}, self.counters,
                                         None, lambda s: None, None, send)
            for _ in range(12962):
                state = tick(False)
            self.assertEqual(self.messages, ["东京 证书异常"])
            self.assertEqual(len(state["active"]), 1)
            key, = state["ledger"]
            self.assertEqual(state["ledger"][key]["status"], status)
            for _ in range(3):
                state = tick(True)
            self.assertNotIn(key, state["ledger"])
            self.assertEqual(self.messages, ["东京 证书异常", "东京 证书恢复"])

    def test_edge_notification_truncates_fractional_percent(self):
        for level in (70, 85):
            for delta, expected in ((-1, f"{level-1}.99%"), (0, f"{level}.00%")):
                seen = []
                def send(path, title, body):
                    seen.append(body.split()[-1])
                    return dict(status="unknown")
                counters = dict(self.counters, tx=0, rx=monitor.EDGE_ALLOWANCE*level//100+delta)
                state = {}
                for i in range(2):
                    state = monitor.edge_step("jp", state, self.now+600*i, {"证书": False}, counters,
                                              None, lambda s: None, None, send)
                self.assertEqual(seen[-1], expected)
                self.assertIs(state["traffic"][f"threshold_{level}_reached"], delta == 0)


if __name__ == "__main__":
    unittest.main()
