"""FortiWAN FWN1000B 離線模擬資料產生器（--demo 模式）。

以 FWN1000B V4.01.1（單 WAN 遠傳 FET 203.0.113.254 + LAN 192.168.20.253）為藍本，
產生貼近實際機房運作的即時頻寬、連線數、PPS、NAT/VIP 存取與 Firewall DENY 告警樣本。
"""

from __future__ import annotations

import math
import random
from datetime import datetime, timedelta, timezone

from app.collectors.snmp_collector import format_uptime
from app.models import InterfaceStats, PollSnapshot, SyslogEvent, SystemSummary, WanLinkStatus, utc_now_iso
from app.parsers.fortiwan_syslog import parse_fortiwan_syslog


class FortiwanDemoCollector:
    """無須連線真實設備即可檢視完整儀表板與 API 的離線模擬器。"""

    def __init__(self, device_name: str = "FWN1000B-HQ (Demo)", device_host: str = "192.168.20.253") -> None:
        self.device_name = device_name
        self.device_host = device_host
        self._tick = 0
        self._uptime_base = 99 * 86400 + 14 * 3600 + 36 * 60
        self._wan_in_octets = 48_920_114_200_000
        self._wan_out_octets = 19_441_880_500_000

    def collect(self) -> PollSnapshot:
        self._tick += 1
        wave = math.sin(self._tick / 3.0)
        wan_in_mbps = round(142.5 + wave * 38.0 + random.uniform(-9.0, 12.0), 2)
        wan_out_mbps = round(68.4 + wave * 18.0 + random.uniform(-6.0, 8.0), 2)
        wan_in_mbps = max(12.0, wan_in_mbps)
        wan_out_mbps = max(6.0, wan_out_mbps)

        self._wan_in_octets += int(wan_in_mbps * 1_000_000 / 8 * 15)
        self._wan_out_octets += int(wan_out_mbps * 1_000_000 / 8 * 15)

        conns = max(900, int(1580 + wave * 240 + random.randint(-75, 95)))
        pps = max(6500, int(18500 + wave * 6500 + random.randint(-1800, 2400)))
        cpu = round(max(1.0, min(95.0, 2.5 + abs(wave) * 4.5 + random.uniform(-0.8, 1.8))), 1)
        mem = round(max(18.0, min(85.0, 31.4 + random.uniform(-0.6, 0.9))), 1)
        uptime_sec = self._uptime_base + self._tick * 15

        system = SystemSummary(
            model="FWN1000B / 2 Gbps",
            firmware_version="V4.01.1-build0074 151113",
            serial_number="FWN1KB3A15000122",
            sys_name=self.device_name,
            sys_descr="FortiWAN-1000B V4.01.1-build0074 151113 (Simulated)",
            uptime_seconds=uptime_sec,
            uptime_text=format_uptime(uptime_sec),
            connections=conns,
            active_users=random.randint(44, 62),
            pps=pps,
            cpu_usage_pct=cpu,
            memory_usage_pct=mem,
            disk_used_mb=126.4,
            disk_total_mb=939008.0,
            disk_usage_pct=0.01,
            vrrp_state="VRRP Disabled",
        )

        wan1 = WanLinkStatus(
            wan_index=1,
            name="WAN1",
            status="ok",
            ipv4_address="203.0.113.254",
            note="FET 遠傳",
            in_octets=self._wan_in_octets,
            out_octets=self._wan_out_octets,
            total_octets=self._wan_in_octets + self._wan_out_octets,
            in_mbps=wan_in_mbps,
            out_mbps=wan_out_mbps,
            total_mbps=round(wan_in_mbps + wan_out_mbps, 2),
        )

        interfaces = [
            InterfaceStats(
                if_index=1,
                name="port1",
                alias="WAN1 - FET 203.0.113.254/25",
                admin_status="up",
                oper_status="up",
                speed_mbps=1000,
                in_octets=self._wan_in_octets,
                out_octets=self._wan_out_octets,
                in_mbps=wan_in_mbps,
                out_mbps=wan_out_mbps,
                in_pps=round(pps * 0.62, 1),
                out_pps=round(pps * 0.38, 1),
                in_errors=0,
                out_errors=0,
                in_discards=2,
                out_discards=0,
            ),
            InterfaceStats(
                if_index=2,
                name="port2",
                alias="備用 WAN 埠（未接線）",
                admin_status="down",
                oper_status="down",
                speed_mbps=0,
            ),
            InterfaceStats(
                if_index=7,
                name="port7",
                alias="LAN - Core 192.168.20.253/24",
                admin_status="up",
                oper_status="up",
                speed_mbps=1000,
                in_octets=self._wan_out_octets + 1_200_000_000,
                out_octets=self._wan_in_octets + 980_000_000,
                in_mbps=round(wan_out_mbps * 1.03, 2),
                out_mbps=round(wan_in_mbps * 1.01, 2),
                in_pps=round(pps * 0.39, 1),
                out_pps=round(pps * 0.61, 1),
                in_errors=0,
                out_errors=0,
                in_discards=0,
                out_discards=0,
            ),
        ]

        return PollSnapshot(
            collected_at=utc_now_iso(),
            device_name=self.device_name,
            device_host=self.device_host,
            collector_status="ok",
            system=system,
            wan_links=[wan1],
            interfaces=interfaces,
            extra_metrics={"wan_table_source": "demo_simulated"},
        )

    def generate_initial_syslog_events(self) -> list[SyslogEvent]:
        """產生過去數小時內的擬真 FortiWAN Syslog 事件，讓儀表板啟動即有完整告警與統計。"""
        now = datetime.now(timezone.utc)
        events: list[SyslogEvent] = []

        # 1. 高頻掃描 / 攻擊來源（觸發 DENY 告警）
        attackers = [
            ("185.220.101.47", "203.0.113.186", 443, 28),
            ("45.148.10.92", "203.0.113.201", 22, 24),
            ("103.207.39.118", "203.0.113.195", 25, 19),
            ("91.240.118.164", "203.0.113.254", 3389, 11),
            ("198.235.24.130", "203.0.113.186", 8443, 6),
        ]
        for src_ip, dst_vip, dport, count in attackers:
            for i in range(count):
                ts = now - timedelta(minutes=random.randint(0, 14), seconds=random.randint(0, 59))
                spt = random.randint(20000, 62000)
                line = (
                    f"{ts.strftime('%Y-%m-%d %H:%M:%S')} FW "
                    f"PROTO=6 SRC={src_ip}.{spt} DST={dst_vip}.{dport} ACTION=DENY TOTLEN=60"
                )
                ev = parse_fortiwan_syslog(line, device_ip=self.device_host)
                ev.received_at = ts.isoformat()
                events.append(ev)

        # 2. 正常 VIP / Web / Mail / Mpos 存取（FW ACCEPT + NAT）
        vip_flows = [
            ("61.220.44.18", "203.0.113.186", 443, "192.168.60.37", 14),
            ("211.75.112.90", "203.0.113.195", 25, "192.168.10.25", 10),
            ("114.34.88.210", "203.0.113.201", 443, "192.168.20.80", 12),
            ("220.135.72.41", "203.0.113.195", 587, "192.168.10.25", 8),
        ]
        for src_ip, dst_vip, dport, internal_ip, count in vip_flows:
            for _ in range(count):
                ts = now - timedelta(minutes=random.randint(1, 180), seconds=random.randint(0, 59))
                spt = random.randint(30000, 61000)
                fw_line = (
                    f"{ts.strftime('%Y-%m-%d %H:%M:%S')} FW "
                    f"PROTO=6 SRC={src_ip}.{spt} DST={dst_vip}.{dport} ACTION=ACCEPT TOTLEN={random.randint(64, 1420)}"
                )
                ev_fw = parse_fortiwan_syslog(fw_line, device_ip=self.device_host)
                ev_fw.received_at = ts.isoformat()
                events.append(ev_fw)

                nat_line = (
                    f"{ts.strftime('%Y-%m-%d %H:%M:%S')} NAT "
                    f"PROTO=6 SRC={internal_ip}.{random.randint(32000, 60000)} DST=8.8.8.8.443 NEW_SRC={dst_vip}"
                )
                ev_nat = parse_fortiwan_syslog(nat_line, device_ip=self.device_host)
                ev_nat.received_at = ts.isoformat()
                events.append(ev_nat)

        # 3. Auto Routing 與系統事件
        ar_samples = [
            (25, "AR PROTO=6 SRC=192.168.20.51.49812 DST=142.250.196.78.443 AR=1 TOTLEN=1280"),
            (48, "AR PROTO=6 SRC=192.168.10.25.55120 DST=52.96.165.130.443 AR=1 TOTLEN=940"),
            (130, "SYS Admin login succeeded for user admin from 192.168.20.100"),
            (240, "SYS WAN1 (FET) health check latency spike recovered: status OK"),
        ]
        for mins_ago, body in ar_samples:
            ts = now - timedelta(minutes=mins_ago)
            line = f"{ts.strftime('%Y-%m-%d %H:%M:%S')} {body}"
            ev = parse_fortiwan_syslog(line, device_ip=self.device_host)
            ev.received_at = ts.isoformat()
            events.append(ev)

        events.sort(key=lambda e: e.received_at)
        return events

    def generate_tick_syslog_event(self) -> SyslogEvent | None:
        """Demo 模式下每次輪詢偶發產生 1 筆即時 Syslog，方便觀察即時更新。"""
        r = random.random()
        ts = datetime.now(timezone.utc)
        if r < 0.45:
            src_ip = random.choice(["185.220.101.47", "45.148.10.92", "103.207.39.118", "91.240.118.164"])
            dst_vip = random.choice(["203.0.113.186", "203.0.113.201", "203.0.113.195"])
            dport = random.choice([22, 25, 443, 3389, 8443])
            line = (
                f"{ts.strftime('%Y-%m-%d %H:%M:%S')} FW "
                f"PROTO=6 SRC={src_ip}.{random.randint(20000, 62000)} DST={dst_vip}.{dport} ACTION=DENY TOTLEN=60"
            )
            return parse_fortiwan_syslog(line, device_ip=self.device_host)
        if r < 0.8:
            src_ip = random.choice(["61.220.44.18", "211.75.112.90", "114.34.88.210"])
            dst_vip = random.choice(["203.0.113.186", "203.0.113.195", "203.0.113.201"])
            dport = random.choice([25, 443, 587])
            line = (
                f"{ts.strftime('%Y-%m-%d %H:%M:%S')} FW "
                f"PROTO=6 SRC={src_ip}.{random.randint(30000, 60000)} DST={dst_vip}.{dport} ACTION=ACCEPT TOTLEN={random.randint(120, 1400)}"
            )
            return parse_fortiwan_syslog(line, device_ip=self.device_host)
        return None
