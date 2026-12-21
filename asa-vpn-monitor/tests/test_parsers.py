"""ASA CLI 解析器、Syslog 解析器、SQLite 與匯出器自動化測試。"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from app.collectors.demo_collector import (
    DEMO_ANYCONNECT_TEMPLATE,
    DEMO_IPSEC_SA_OUTPUT,
    DEMO_L2L_TEMPLATE,
    DEMO_SUMMARY_OUTPUT,
    DemoCollector,
)
from app.exporters.prometheus import render_prometheus_metrics
from app.exporters.zabbix import build_zabbix_lld, build_zabbix_stats
from app.parsers.asa_cli import (
    parse_crypto_ipsec_sa,
    parse_vpn_sessions_detail,
    parse_vpn_summary,
)
from app.parsers.asa_syslog import parse_asa_syslog
from app.storage import Storage


class TestAsaVpnMonitor(unittest.TestCase):
    def test_parse_summary(self) -> None:
        items = parse_vpn_summary(DEMO_SUMMARY_OUTPUT)
        self.assertGreaterEqual(len(items), 4)
        ac = next(x for x in items if x.vpn_type == "AnyConnect Client")
        self.assertEqual(ac.active, 4)
        self.assertEqual(ac.peak_concurrent, 26)

    def test_parse_anyconnect_and_l2l(self) -> None:
        raw_ac = DEMO_ANYCONNECT_TEMPLATE.format(
            tx1=1000, rx1=2000, tx2=3000, rx2=4000, tx3=5000, rx3=6000, tx4=7000, rx4=8000
        )
        ac_sessions = parse_vpn_sessions_detail(raw_ac, "anyconnect")
        self.assertEqual(len(ac_sessions), 4)
        first = ac_sessions[0]
        self.assertEqual(first.username, "alex.chen")
        self.assertEqual(first.public_ip, "114.32.88.19")
        self.assertEqual(first.assigned_ip, "10.200.10.21")
        self.assertEqual(first.group_policy, "GP-IT-ADMIN")
        self.assertEqual(first.tunnel_group, "TG-CORP-ANYCONNECT")
        self.assertEqual(first.bytes_tx, 1000)
        self.assertEqual(first.bytes_rx, 2000)
        self.assertIn("Mac OS X", first.client_os)
        self.assertIn("5.1.6", first.client_version)

        raw_l2l = DEMO_L2L_TEMPLATE.format(l2l_tx1=50000, l2l_rx1=60000, l2l_tx2=70000, l2l_rx2=80000)
        l2l_sessions = parse_vpn_sessions_detail(raw_l2l, "l2l")
        self.assertEqual(len(l2l_sessions), 2)
        self.assertEqual(l2l_sessions[0].public_ip, "211.75.180.12")
        self.assertEqual(l2l_sessions[0].bytes_tx, 50000)

    def test_parse_ipsec_sa(self) -> None:
        sas = parse_crypto_ipsec_sa(DEMO_IPSEC_SA_OUTPUT)
        self.assertEqual(len(sas), 2)
        self.assertEqual(sas[0].peer_ip, "211.75.180.12")
        self.assertEqual(sas[0].recv_errors, 2)
        self.assertEqual(sas[0].inbound_spi, "8F21A90C")

    def test_parse_syslog_events(self) -> None:
        ev_login = parse_asa_syslog(
            "<166>Dec 17 06:10:01 ASA5525 %ASA-6-113039: Group <TG-CORP> User <alex> IP <114.32.88.19> AnyConnect parent session started."
        )
        self.assertIsNotNone(ev_login)
        assert ev_login is not None
        self.assertEqual(ev_login.event_type, "login_success")
        self.assertEqual(ev_login.source_ip, "114.32.88.19")
        self.assertEqual(ev_login.username, "alex")

        ev_fail = parse_asa_syslog(
            "<164>Dec 17 06:20:01 ASA5525 %ASA-4-113015: AAA user authentication Rejected : reason = AAA failure : local database : user = admin : user IP = 185.220.101.44"
        )
        self.assertIsNotNone(ev_fail)
        assert ev_fail is not None
        self.assertEqual(ev_fail.event_type, "auth_failure")
        self.assertEqual(ev_fail.source_ip, "185.220.101.44")
        self.assertEqual(ev_fail.username, "admin")

        # 113012 無 user IP（例如監控程式 SSH 管理輪詢）應略過避免洗版
        ev_ssh_poll = parse_asa_syslog(
            "<166>Dec 17 15:50:01 ASA5525 %ASA-6-113012: AAA user authentication Successful : local database : user = demo_user"
        )
        self.assertIsNone(ev_ssh_poll)

        # 113012 帶 user IP（真實 VPN 本地認證成功）應歸為 login_success
        ev_local_ok = parse_asa_syslog(
            "<166>Dec 17 15:50:01 ASA5525 %ASA-6-113012: AAA user authentication Successful : local database : user = demo_user : user IP = 203.0.113.10"
        )
        self.assertIsNotNone(ev_local_ok)
        assert ev_local_ok is not None
        self.assertEqual(ev_local_ok.event_type, "login_success")
        self.assertEqual(ev_local_ok.username, "demo_user")
        self.assertEqual(ev_local_ok.source_ip, "203.0.113.10")

        # 113008 ACCEPT 交易狀態應略過，不應計為 auth_failure
        ev_accept = parse_asa_syslog(
            "<166>Dec 17 15:50:01 ASA5525 %ASA-6-113008: AAA transaction status ACCEPT : user = demo_user"
        )
        self.assertIsNone(ev_accept)

        # 713259 Session torn down 應歸為 tunnel_down 而非 ike_failure
        ev_teardown = parse_asa_syslog(
            "<165>Dec 17 15:51:01 ASA5525 %ASA-5-713259: Group = TG-RA, Username = demo_user, IP = 203.0.113.10, Session is being torn down. Reason: User Requested"
        )
        self.assertIsNotNone(ev_teardown)
        assert ev_teardown is not None
        self.assertEqual(ev_teardown.event_type, "tunnel_down")

        # 713905 (Level 6 Informational, e.g. Floating NAT-T) 不應計為 ike_failure
        ev_natt = parse_asa_syslog(
            "<190>%ASA-6-713905: Group = DefaultRAGroup, IP = 203.0.113.10, Floating NAT-T from 203.0.113.10 port 51784 to port 4500"
        )
        self.assertIsNone(ev_natt)

        # 713120 Rekeying Phase 1 應歸類為 ike_rekey 而非 tunnel_up
        ev_rekey = parse_asa_syslog(
            "<166>%ASA-6-713120: Username = demo-user01, IP = 203.0.113.55, IKE Initiator: Rekeying Phase 1, Intf Outside"
        )
        self.assertIsNotNone(ev_rekey)
        assert ev_rekey is not None
        self.assertEqual(ev_rekey.event_type, "ike_rekey")
        self.assertEqual(ev_rekey.severity, "info")

        # 713120 PHASE 2 COMPLETED：msgid=00000001 保留為 tunnel_up，後續重協商 (msgid > 1) 歸為 ike_rekey
        ev_p2_init = parse_asa_syslog(
            "<166>%ASA-6-713120: Group = DefaultRAGroup, IP = 203.0.113.55, PHASE 2 COMPLETED (msgid=00000001)"
        )
        self.assertIsNotNone(ev_p2_init)
        assert ev_p2_init is not None
        self.assertEqual(ev_p2_init.event_type, "tunnel_up")

        ev_p2_rekey = parse_asa_syslog(
            "<166>%ASA-6-713120: Group = DefaultRAGroup, Username = demo_user, IP = 203.0.113.55, PHASE 2 COMPLETED (msgid=0000000f)"
        )
        self.assertIsNotNone(ev_p2_rekey)
        assert ev_p2_rekey is not None
        self.assertEqual(ev_p2_rekey.event_type, "ike_rekey")

        # 713902 / 713903 掃描器殘缺/無效明文封包應歸類為 ike_probe，不污染 ike_failure
        ev_runt = parse_asa_syslog(
            "<164>%ASA-4-713903: IKE Receiver: Runt ISAKMP packet discarded on Port 500 from 198.51.100.77:53972"
        )
        self.assertIsNotNone(ev_runt)
        assert ev_runt is not None
        self.assertEqual(ev_runt.event_type, "ike_probe")
        self.assertEqual(ev_runt.severity, "info")

        ev_invalid_mm = parse_asa_syslog(
            "<164>%ASA-4-713902: IP = 198.51.100.88, Received clear text Main Mode packet with invalid payloads"
        )
        self.assertIsNotNone(ev_invalid_mm)
        assert ev_invalid_mm is not None
        self.assertEqual(ev_invalid_mm.event_type, "ike_probe")

        # 真正的協商異常（如 Transforms rejected）仍應保留為 ike_failure
        ev_real_ike = parse_asa_syslog(
            "<164>%ASA-4-713903: IKE Transforms rejected, transforms numbers are not monotonically increasing."
        )
        self.assertIsNotNone(ev_real_ike)
        assert ev_real_ike is not None
        self.assertEqual(ev_real_ike.event_type, "ike_failure")

    def test_storage_and_exporters(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test.db"
            storage = Storage(db_path)
            demo = DemoCollector()
            snap = demo.collect()
            storage.save_snapshot(snap)
            for ev in demo.generate_initial_syslog_events():
                storage.save_syslog_event(ev)

            intel = storage.get_source_ip_intelligence(window_hours=24, brute_window_minutes=15, brute_threshold=5)
            attacker = next(x for x in intel if x["source_ip"] == "185.220.101.44")
            self.assertTrue(attacker["suspected_bruteforce"])
            self.assertEqual(attacker["fail_24h"], 6)

            prom_text = render_prometheus_metrics(snap, intel).decode("utf-8")
            self.assertIn("asa_vpn_active_sessions", prom_text)
            self.assertIn("185.220.101.44", prom_text)

            lld = build_zabbix_lld(snap)
            self.assertEqual(len(lld["data"]), 2)
            stats = build_zabbix_stats(snap, intel)
            self.assertEqual(stats["counts"]["anyconnect"], 4)
            self.assertEqual(stats["suspected_bruteforce_count"], 1)


if __name__ == "__main__":
    unittest.main()
