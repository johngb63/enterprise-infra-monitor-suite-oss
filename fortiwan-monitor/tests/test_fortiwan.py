"""FortiWAN 監控系統單元測試與端點整合測試。"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from app.collectors.demo_collector import FortiwanDemoCollector
from app.collectors.snmp_collector import compute_counter_delta, format_uptime
from app.config import load_config
from app.exporters.prometheus import render_prometheus_metrics
from app.exporters.zabbix import build_zabbix_lld, build_zabbix_stats
from app.parsers.fortiwan_cli import parse_sys_status, parse_sysinfo
from app.parsers.fortiwan_syslog import parse_fortiwan_syslog
from app.storage import Storage


class TestFortiwanParsers(unittest.TestCase):
    def test_fw_deny_tcpdump_style(self) -> None:
        line = "<134>2026-12-17 08:15:22 FW PROTO=6 SRC=185.220.101.47.51234 DST=203.0.113.186.443 ACTION=DENY TOTLEN=60"
        ev = parse_fortiwan_syslog(line, device_ip="192.168.20.253")
        self.assertEqual(ev.log_type, "FW")
        self.assertEqual(ev.action, "DENY")
        self.assertEqual(ev.severity, "warning")
        self.assertEqual(ev.protocol, "TCP")
        self.assertEqual(ev.source_ip, "185.220.101.47")
        self.assertEqual(ev.source_port, 51234)
        self.assertEqual(ev.dest_ip, "203.0.113.186")
        self.assertEqual(ev.dest_port, 443)
        self.assertEqual(ev.packet_bytes, 60)

    def test_nat_new_src(self) -> None:
        line = "2026-12-17 08:16:00 NAT PROTO=6 SRC=192.168.60.37.44120 DST=8.8.8.8.443 NEW_SRC=203.0.113.186"
        ev = parse_fortiwan_syslog(line, device_ip="192.168.20.253")
        self.assertEqual(ev.log_type, "NAT")
        self.assertEqual(ev.action, "NAT")
        self.assertEqual(ev.source_ip, "192.168.60.37")
        self.assertEqual(ev.dest_ip, "8.8.8.8")
        self.assertEqual(ev.translated_ip, "203.0.113.186")

        dnat_line = "<134>2026-12-17 17:04:55 DST ORG=203.0.113.180, NEW=192.168.10.222"
        ev2 = parse_fortiwan_syslog(dnat_line, device_ip="192.168.20.253")
        self.assertEqual(ev2.log_type, "NAT")
        self.assertEqual(ev2.action, "DNAT")
        self.assertEqual(ev2.dest_ip, "203.0.113.180")
        self.assertEqual(ev2.translated_ip, "192.168.10.222")

    def test_ar_route_fail(self) -> None:
        line = "2026-12-17 08:17:01 AR PROTO=17 SRC=192.168.20.5.53011 DST=1.1.1.1.53 AR=NONE TOTLEN=74"
        ev = parse_fortiwan_syslog(line, device_ip="192.168.20.253")
        self.assertEqual(ev.log_type, "AR")
        self.assertEqual(ev.action, "ROUTE_FAIL")
        self.assertEqual(ev.severity, "critical")
        self.assertEqual(ev.wan_index, "NONE")
        self.assertEqual(ev.protocol, "UDP")

    def test_sys_wan_fail_and_admin(self) -> None:
        ev_fail = parse_fortiwan_syslog("2026-12-17 08:18:00 SYS WAN1 health check failed: link down")
        self.assertEqual(ev_fail.log_type, "SYS")
        self.assertEqual(ev_fail.action, "WAN_FAIL")
        self.assertEqual(ev_fail.severity, "critical")
        self.assertEqual(ev_fail.wan_index, "1")

        ev_adm = parse_fortiwan_syslog("2026-12-17 08:19:00 SYS Admin login failed from 192.168.20.88")
        self.assertEqual(ev_adm.action, "ADMIN_AUTH_FAIL")
        self.assertEqual(ev_adm.source_ip, "192.168.20.88")

    def test_cli_parsers(self) -> None:
        status_out = "Version: V4.01.1-build0074 151113\nSerial Number: FWN1KB3A15000122\nModel: FWN1000B\n"
        parsed = parse_sys_status(status_out)
        self.assertEqual(parsed["firmware_version"], "V4.01.1-build0074 151113")
        self.assertEqual(parsed["serial_number"], "FWN1KB3A15000122")

        sysinfo_out = "CPU Usage: 2.5%\nMemory Usage: 31%\nDisk Usage: 1.2%\n"
        sinfo = parse_sysinfo(sysinfo_out)
        self.assertEqual(sinfo["cpu_usage_pct"], 2.5)
        self.assertEqual(sinfo["memory_usage_pct"], 31.0)
        self.assertEqual(sinfo["disk_usage_pct"], 1.2)

    def test_counter_delta_and_uptime(self) -> None:
        self.assertEqual(compute_counter_delta(100, 250, bits=32), 150)
        self.assertEqual(compute_counter_delta((1 << 32) - 10, 5, bits=32), 15)
        self.assertIn("99 天", format_uptime(99 * 86400 + 3600))

    def test_snmp_safe_str_and_ip_decoding(self) -> None:
        from app.collectors.snmp_collector import FortiwanSnmpCollector
        from app.config import FortiwanConfig

        class _FakeIp:
            def __init__(self, raw: bytes) -> None:
                self._raw = raw

            def asOctets(self) -> bytes:
                return self._raw

        c = FortiwanSnmpCollector(FortiwanConfig())
        self.assertEqual(c._safe_str(None), "")
        self.assertEqual(c._safe_ip(_FakeIp(bytes([203, 0, 113, 254]))), "203.0.113.254")
        self.assertEqual(c._safe_ip(_FakeIp(bytes([0, 0, 0, 0]))), "0.0.0.0")


class TestStorageAndExporters(unittest.TestCase):
    def test_storage_and_exporters_pipeline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "test.db"
            storage = Storage(db)
            demo = FortiwanDemoCollector()
            snap = demo.collect()
            storage.save_snapshot(snap)
            for ev in demo.generate_initial_syslog_events():
                storage.save_syslog_event(ev)

            intel = storage.get_source_ip_intelligence(window_hours=24, deny_window_minutes=15, deny_threshold=20)
            self.assertTrue(any(x["suspected_scanner"] for x in intel))

            vips = storage.get_vip_access_stats(window_hours=24)
            self.assertGreater(len(vips), 0)

            summary = storage.get_syslog_summary(window_hours=24)
            self.assertGreater(summary["fw_deny_24h"], 50)

            prom_bytes = render_prometheus_metrics(snap, intel, summary)
            prom_text = prom_bytes.decode("utf-8")
            self.assertIn("fortiwan_collector_up", prom_text)
            self.assertIn("fortiwan_wan_in_mbps", prom_text)
            self.assertIn("fortiwan_syslog_fw_deny_24h", prom_text)

            lld = build_zabbix_lld(snap)
            self.assertTrue(any(row["{#ENTITY_TYPE}"] == "WAN" for row in lld["data"]))
            self.assertTrue(any(row["{#ENTITY_TYPE}"] == "IF" for row in lld["data"]))

            zstats = build_zabbix_stats(snap, intel, summary)
            self.assertEqual(zstats["collector_up"], 1)
            self.assertEqual(zstats["wan_up_count"], 1)

    def test_config_example_loads(self) -> None:
        cfg_path = Path(__file__).resolve().parent.parent / "config.example.yaml"
        settings = load_config(cfg_path)
        self.assertEqual(settings.fortiwan.host, "192.168.20.253")
        self.assertEqual(settings.port, 8081)
        self.assertTrue(settings.fortiwan.snmp.enabled)

    def test_security_analyzer_rules(self) -> None:
        from app.analyzers.security_analyzer import analyze_security_events
        from app.analyzers.threat_intel import ThreatIntelManager, classify_ip_origin, scan_nginx_access_logs

        with tempfile.TemporaryDirectory() as tmp:
            ti = ThreatIntelManager(cache_dir=tmp, enabled=False, custom_bad_ips=["198.51.100.99"])
            nginx_log = Path(tmp) / "access.log"
            nginx_log.write_text(
                '203.0.113.77 - - [20/Dec/2026:10:15:30 +0800] "GET /.env HTTP/1.1" 404 153 "-" "Scanner"\n'
                '203.0.113.77 - - [20/Dec/2026:10:15:31 +0800] "GET /wp-login.php HTTP/1.1" 404 153 "-" "Scanner"\n'
                '203.0.113.77 - - [20/Dec/2026:10:15:32 +0800] "GET /phpmyadmin/ HTTP/1.1" 403 153 "-" "Scanner"\n',
                encoding="utf-8",
            )
            web_attacks = scan_nginx_access_logs([str(nginx_log)], window_hours=720)
            self.assertEqual(len(web_attacks), 1)
            self.assertEqual(classify_ip_origin("61.220.44.18")["code"], "TW")

            sample_events = [
                # 高危敏感埠直打 WAN1
                {"id": 1, "received_at": "2026-12-17T09:00:00+00:00", "log_type": "FW", "action": "DENY", "protocol": "TCP", "source_ip": "203.0.113.42", "source_port": 51000, "dest_ip": "203.0.113.254", "dest_port": 22, "message": "SSH deny"},
                # 多埠橫向掃描 (3 ports)
                {"id": 2, "received_at": "2026-12-17T09:01:00+00:00", "log_type": "FW", "action": "DENY", "protocol": "TCP", "source_ip": "198.51.100.60", "source_port": 51001, "dest_ip": "192.168.10.143", "dest_port": 30000, "message": "scan1"},
                {"id": 3, "received_at": "2026-12-17T09:01:05+00:00", "log_type": "FW", "action": "DENY", "protocol": "TCP", "source_ip": "198.51.100.60", "source_port": 51002, "dest_ip": "192.168.10.143", "dest_port": 29790, "message": "scan2"},
                {"id": 4, "received_at": "2026-12-17T09:01:10+00:00", "log_type": "FW", "action": "DENY", "protocol": "TCP", "source_ip": "198.51.100.60", "source_port": 51003, "dest_ip": "192.168.10.143", "dest_port": 29810, "message": "scan3"},
                # 內網外連保留位址 169.254.169.254（預設應降為 medium 提醒）
                {"id": 5, "received_at": "2026-12-17T09:02:00+00:00", "log_type": "AR", "action": "ROUTE", "protocol": "TCP", "source_ip": "192.168.60.12", "source_port": 59961, "dest_ip": "169.254.169.254", "dest_port": 80, "message": "bogon"},
                {"id": 7, "received_at": "2026-12-17T09:02:10+00:00", "log_type": "AR", "action": "ROUTE", "protocol": "UDP", "source_ip": "192.168.10.7", "source_port": 137, "dest_ip": "169.254.15.139", "dest_port": 137, "message": "nbns"},
                # 路人甲僅各掃 1 次（ASA 1 + FortiWAN 1），不應觸發 CROSS_DEVICE_ATTACK
                {"id": 8, "received_at": "2026-12-17T09:02:20+00:00", "log_type": "FW", "action": "DENY", "protocol": "TCP", "source_ip": "198.51.100.10", "source_port": 51111, "dest_ip": "203.0.113.254", "dest_port": 8080, "message": "driveby"},
                # 內網主機主動外連已知 C2 惡意 IP + 自動標出 VM 真名！
                {"id": 6, "received_at": "2026-12-17T09:02:30+00:00", "log_type": "AR", "action": "ROUTE", "protocol": "TCP", "source_ip": "192.168.30.2", "source_port": 52100, "dest_ip": "198.51.100.99", "dest_port": 443, "message": "c2"},
                # 正常背景雜訊 (10 筆)
                *[
                    {"id": 10 + i, "received_at": "2026-12-17T09:03:00+00:00", "log_type": "AR", "action": "ROUTE", "protocol": "TCP", "source_ip": "192.168.10.25", "source_port": 40000 + i, "dest_ip": "142.250.196.78", "dest_port": 443, "message": "normal"}
                    for i in range(10)
                ],
            ]
            report = analyze_security_events(
                sample_events,
                wan_ips={"203.0.113.254"},
                exposed_assets=[{"vip": "203.0.113.199", "internal_ip": "192.168.30.99", "label": "Retired-App"}],
                muted_findings={"bogon-192.168.60.12-169.254.169.254": {"note": "已知雲端 agent", "muted_at": "2026-12-17T09:10:00+00:00"}},
                asa_attack_ips={
                    "203.0.113.42": {"fail_count": 12, "users": ["admin", "root"], "last_seen": "2026-12-17T09:05:00+00:00"},
                    "198.51.100.10": {"fail_count": 1, "users": ["guest"], "last_seen": "2026-12-17T09:06:00+00:00"},
                },
                # 模擬只掃 1 次的路人甲，應被降噪門檻 (< 5 次) 過濾掉
                guest_inventory={
                    "192.168.30.2": {"name": "Core-SQL-DB", "platform": "proxmox", "host": "pve-01", "power_state": "running"},
                    "192.168.30.99": {"name": "Old-Server", "platform": "vsphere", "host": "esxi-01", "power_state": "stopped"},
                },
                threat_intel=ti,
                nginx_web_attacks=web_attacks,
                window_hours=24,
            )
            codes = {f["rule_code"] for f in report["findings"]}
            self.assertIn("SENSITIVE_PORT_ATTACK", codes)
            self.assertIn("PORT_SCAN", codes)
            self.assertIn("CROSS_DEVICE_ATTACK", codes)
            self.assertIn("INTERNAL_C2_OUTBOUND", codes)
            self.assertIn("NGINX_WEB_ATTACK", codes)
            c2_finding = next(f for f in report["findings"] if f["rule_code"] == "INTERNAL_C2_OUTBOUND")
            self.assertIn("Core-SQL-DB @ pve-01", c2_finding["title"])
            bogon_finding = next(f for f in report["findings"] if f["rule_code"] == "INTERNAL_BOGON_OUTBOUND")
            self.assertEqual(bogon_finding["severity"], "medium")
            self.assertEqual(report["summary"]["zombie_vip_count"], 1)
            self.assertEqual(report["summary"]["total_raw_logs"], 18)
            self.assertEqual(report["summary"]["muted_count"], 1)
            self.assertEqual(report["summary"]["cross_device_count"], 1)
            self.assertTrue(any(x["ip"] == "203.0.113.42" and x["urgent"] for x in report["recommended_blocklist"]))

    def test_cross_device_three_tier_grading(self) -> None:
        from app.analyzers.security_analyzer import analyze_security_events

        def _make_fw(src: str, action: str, count: int) -> list[dict]:
            return [
                {
                    "id": i + 1,
                    "received_at": "2026-12-20T08:12:00+00:00",
                    "log_type": "FW",
                    "action": action,
                    "protocol": "TCP",
                    "source_ip": src,
                    "source_port": 50000 + i,
                    "dest_ip": "203.0.113.254",
                    "dest_port": 443,
                    "message": f"{action} {i}",
                }
                for i in range(count)
            ]

        # 情境 1：截圖同款（ASA 失敗 1 次 + FortiWAN 全 DENY 10 次）→ blocked/low，不告警但保留情資
        r_low = analyze_security_events(
            _make_fw("165.154.243.124", "DENY", 10),
            asa_attack_ips={"165.154.243.124": {"fail_count": 1, "users": ["admin"], "last_seen": "2026-12-20T08:12:20+00:00"}},
            window_hours=24,
        )
        f_low = next(f for f in r_low["findings"] if f["rule_code"] == "CROSS_DEVICE_ATTACK")
        self.assertEqual(f_low["disposition"], "blocked")
        self.assertEqual(f_low["severity"], "blocked")
        self.assertIn("DENY 10 / ACCEPT 0", f_low["target_summary"])
        self.assertIn("admin", f_low["target_summary"])
        self.assertNotIn("爆破", f_low["title"])
        self.assertFalse(any(x["ip"] == "165.154.243.124" and x["urgent"] for x in r_low["recommended_blocklist"]))

        # 情境 2：ASA 失敗 3 次 + FortiWAN 全 DENY 5 次 → unblocked/medium（黃燈留意，非 urgent）
        r_med = analyze_security_events(
            _make_fw("165.154.243.125", "DENY", 5),
            asa_attack_ips={"165.154.243.125": {"fail_count": 3, "users": ["vpnuser"], "last_seen": "2026-12-20T08:12:20+00:00"}},
            window_hours=24,
        )
        f_med = next(f for f in r_med["findings"] if f["rule_code"] == "CROSS_DEVICE_ATTACK")
        self.assertEqual(f_med["disposition"], "unblocked")
        self.assertEqual(f_med["severity"], "medium")
        self.assertFalse(any(x["ip"] == "165.154.243.125" and x["urgent"] for x in r_med["recommended_blocklist"]))

        # 情境 3：ASA 失敗 1 次 + FortiWAN 有 ACCEPT → unblocked/high（已放行穿透，必須紅燈 + urgent）
        r_accept = analyze_security_events(
            _make_fw("165.154.243.126", "DENY", 4) + _make_fw("165.154.243.126", "ACCEPT", 1),
            asa_attack_ips={"165.154.243.126": {"fail_count": 1, "users": ["root"], "last_seen": "2026-12-20T08:12:20+00:00"}},
            window_hours=24,
        )
        f_accept = next(f for f in r_accept["findings"] if f["rule_code"] == "CROSS_DEVICE_ATTACK")
        self.assertEqual(f_accept["disposition"], "unblocked")
        self.assertEqual(f_accept["severity"], "high")
        self.assertIn("DENY 4 / ACCEPT 1", f_accept["target_summary"])
        self.assertTrue(any(x["ip"] == "165.154.243.126" and x["urgent"] for x in r_accept["recommended_blocklist"]))

        # 情境 4：ASA 失敗 5 次 + FortiWAN DENY 1 次 → unblocked/high（真實跨設備爆破 + urgent）
        r_bf = analyze_security_events(
            _make_fw("165.154.243.127", "DENY", 1),
            asa_attack_ips={"165.154.243.127": {"fail_count": 5, "users": ["test"], "last_seen": "2026-12-20T08:12:20+00:00"}},
            window_hours=24,
        )
        f_bf = next(f for f in r_bf["findings"] if f["rule_code"] == "CROSS_DEVICE_ATTACK")
        self.assertEqual(f_bf["severity"], "high")
        self.assertIn("爆破", f_bf["title"])
        self.assertTrue(any(x["ip"] == "165.154.243.127" and x["urgent"] for x in r_bf["recommended_blocklist"]))


if __name__ == "__main__":
    unittest.main()
