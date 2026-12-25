import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "deployment" / "hkg"))
import mac_latency_monitor as mlm


class TestMacLatencyMonitor(unittest.TestCase):
    def test_parse_ping_output_normal(self):
        sample = (
            "PING 192.0.2.10 (192.0.2.10): 56 data bytes\n"
            "--- 192.0.2.10 ping statistics ---\n"
            "10 packets transmitted, 10 packets received, 0.0% packet loss\n"
            "round-trip min/avg/max/stddev = 184.841/191.784/201.313/5.043 ms\n"
        )
        res = mlm.parse_ping_output(sample)
        self.assertTrue(res["ok"])
        self.assertEqual(res["sent"], 10)
        self.assertEqual(res["received"], 10)
        self.assertEqual(res["loss_pct"], 0.0)
        self.assertEqual(res["min_ms"], 184.8)
        self.assertEqual(res["avg_ms"], 191.8)
        self.assertEqual(res["max_ms"], 201.3)
        self.assertEqual(res["stddev_ms"], 5.0)

    def test_parse_ping_output_total_loss(self):
        sample = (
            "--- 192.0.2.10 ping statistics ---\n"
            "5 packets transmitted, 0 packets received, 100.0% packet loss\n"
        )
        res = mlm.parse_ping_output(sample)
        self.assertFalse(res["ok"])
        self.assertEqual(res["received"], 0)
        self.assertEqual(res["loss_pct"], 100.0)
        self.assertNotIn("avg_ms", res)

    def test_extract_hkg_nodes_filters_safely(self):
        profile = {
            "proxies": [
                {
                    "name": "洛杉矶·高速",
                    "type": "hysteria2",
                    "server": "laconnect.example.com",
                    "port": 8445,
                    "ports": "30001-40000",
                    "skip-cert-verify": False,
                },
                {
                    "name": "洛杉矶·稳连",
                    "type": "vless",
                    "server": "192.0.2.10",
                    "port": 9445,
                    "tfo": True,
                },
                {
                    "name": "家宽",
                    "type": "hysteria2",
                    "server": "192.0.2.10",
                    "port": 8445,
                },
                {
                    "name": "洛杉矶·不安全",
                    "type": "vless",
                    "server": "192.0.2.10",
                    "port": 9445,
                    "skip-cert-verify": True,
                },
            ]
        }
        nodes = mlm.extract_hkg_nodes(profile)
        self.assertEqual(set(nodes.keys()), {"hysteria2", "vless"})
        self.assertEqual(nodes["hysteria2"]["server"], mlm.HKG_IP)
        self.assertEqual(nodes["vless"]["name"], "洛杉矶·稳连")

    def test_summarize_records_splits_evening_and_offpeak(self):
        records = [
            {
                "time": "2026-12-06T09:05:00+08:00",
                "epoch": 1000,
                "period": "offpeak",
                "network_ready": True,
                "direct_ping": {
                    "gateway": {"avg_ms": 3.0, "max_ms": 4.0, "loss_pct": 0.0},
                    "china_ref": {"avg_ms": 9.0, "max_ms": 11.0, "loss_pct": 0.0},
                    "hkg": {"avg_ms": 182.0, "max_ms": 190.0, "loss_pct": 0.0},
                },
                "entry_health": {"ok": True, "total_ms": 550},
                "vpn": {
                    "Hysteria2": mlm.summarize_protocol_samples(
                        [{"ok": True, "total_ms": 200, "first_ms": 199, "curl": 0, "http": 204}], True
                    ),
                    "VLESS": mlm.summarize_protocol_samples(
                        [{"ok": True, "total_ms": 260, "first_ms": 258, "curl": 0, "http": 204}], True
                    ),
                },
            },
            {
                "time": "2026-12-06T21:05:00+08:00",
                "epoch": 2000,
                "period": "evening",
                "network_ready": True,
                "direct_ping": {
                    "gateway": {"avg_ms": 4.0, "max_ms": 8.0, "loss_pct": 0.0},
                    "china_ref": {"avg_ms": 10.0, "max_ms": 14.0, "loss_pct": 0.0},
                    "hkg": {"avg_ms": 225.0, "max_ms": 310.0, "loss_pct": 0.0},
                },
                "entry_health": {"ok": True, "total_ms": 720},
                "vpn": {
                    "Hysteria2": mlm.summarize_protocol_samples(
                        [
                            {"ok": False, "total_ms": 6000, "first_ms": 0, "curl": 28, "http": 0},
                            {"ok": True, "total_ms": 950, "first_ms": 948, "curl": 0, "http": 204},
                        ],
                        True,
                    ),
                    "VLESS": mlm.summarize_protocol_samples(
                        [
                            {"ok": True, "total_ms": 280, "first_ms": 278, "curl": 0, "http": 204},
                            {"ok": True, "total_ms": 290, "first_ms": 288, "curl": 0, "http": 204},
                        ],
                        True,
                    ),
                },
            },
            {"time": "2026-12-06T21:35:00+08:00", "epoch": 3000, "period": "evening", "network_ready": False},
        ]
        summary = mlm.summarize_records(records)
        self.assertEqual(summary["total_records"], 3)
        self.assertEqual(summary["network_ready_runs"], 2)
        self.assertEqual(summary["offline_skipped"], 1)
        self.assertEqual(summary["all"]["head_to_head"]["hy2_faster"], 1)
        self.assertEqual(summary["all"]["head_to_head"]["vless_faster"], 1)
        self.assertEqual(summary["evening_19_23"]["vpn"]["Hysteria2"]["timeouts"], 1)
        self.assertEqual(summary["evening_19_23"]["vpn"]["VLESS"]["success_pct"], 100.0)


if __name__ == "__main__":
    unittest.main()
