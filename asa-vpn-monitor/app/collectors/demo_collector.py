"""離線模擬採集器（Demo Mode）：無須連線真實 ASA 5525-X 即可驗證所有解析、儀表板、Prometheus 與 Zabbix 功能。"""

from __future__ import annotations

import random

from app.models import PollSnapshot, SyslogEvent, utc_now_iso
from app.parsers.asa_cli import (
    parse_crypto_ipsec_sa,
    parse_vpn_sessions_detail,
    parse_vpn_summary,
)
from app.parsers.asa_syslog import parse_asa_syslog

DEMO_SUMMARY_OUTPUT = """
---------------------------------------------------------------------------
VPN Session Summary
---------------------------------------------------------------------------
                               Active : Cumulative : Peak Concur : Inactive
                             ----------------------------------------------
AnyConnect Client            :      4 :        182 :          26 :        0
  SSL/TLS/SVC                :      4 :        182 :          26
Clientless VPN               :      1 :         24 :           5 :        0
Site-to-Site VPN             :      2 :         19 :           3 :        0
  IKEv2 IPsec                :      2 :         19 :           3
IPsec IKEv2 RA               :      1 :         14 :           4 :        0
---------------------------------------------------------------------------
Totals                       :      8 :        239 :
---------------------------------------------------------------------------
"""

DEMO_ANYCONNECT_TEMPLATE = """
Session Type: AnyConnect Detailed

Username     : alex.chen              Index        : 4102
Assigned IP  : 10.200.10.21           Public IP    : 114.32.88.19
Protocol     : AnyConnect-Parent SSL-Tunnel DTLS-Tunnel
License      : AnyConnect Premium
Encryption   : AnyConnect-Parent: (1)none  SSL-Tunnel: (1)AES-GCM-256  DTLS-Tunnel: (1)AES-GCM-256
Hashing      : AnyConnect-Parent: (1)none  SSL-Tunnel: (1)SHA384  DTLS-Tunnel: (1)SHA384
Bytes Tx     : {tx1}                  Bytes Rx     : {rx1}
Group Policy : GP-IT-ADMIN            Tunnel Group : TG-CORP-ANYCONNECT
Login Time   : 08:12:44 CST Thu Dec 17 2026
Duration     : 2h:15m:08s
Inactivity   : 0h:00m:00s
VLAN Mapping : N/A                    VLAN         : none
Audt Sess ID : c0a80101000010066760b1ac
Security Grp : none

AnyConnect-Parent Tunnels: 1
SSL-Tunnel Tunnels: 1
DTLS-Tunnel Tunnels: 1

AnyConnect-Parent:
  Client Type  : AnyConnect
  Client OS    : Mac OS X 15.2
  Client Ver   : Cisco Secure Client 5.1.6.103
  TCP Src Port : 54210                  TCP Dst Port : 443

Username     : amy.chen               Index        : 4109
Assigned IP  : 10.200.10.35           Public IP    : 61.220.45.102
Protocol     : AnyConnect-Parent SSL-Tunnel DTLS-Tunnel
License      : AnyConnect Premium
Encryption   : AnyConnect-Parent: (1)none  SSL-Tunnel: (1)AES-GCM-256  DTLS-Tunnel: (1)AES-GCM-256
Hashing      : AnyConnect-Parent: (1)none  SSL-Tunnel: (1)SHA256  DTLS-Tunnel: (1)SHA256
Bytes Tx     : {tx2}                  Bytes Rx     : {rx2}
Group Policy : GP-FINANCE             Tunnel Group : TG-CORP-ANYCONNECT
Login Time   : 09:01:12 CST Thu Dec 17 2026
Duration     : 1h:26m:40s
Inactivity   : 0h:00m:04s
VLAN Mapping : N/A                    VLAN         : none
Audt Sess ID : c0a801010000100d6760bd08
Security Grp : none

AnyConnect-Parent:
  Client Type  : AnyConnect
  Client OS    : Windows 11 24H2
  Client Ver   : Cisco AnyConnect VPN Agent for Windows 4.10.08025
  TCP Src Port : 61032                  TCP Dst Port : 443

Username     : kevin.wu               Index        : 4115
Assigned IP  : 10.200.10.48           Public IP    : 223.137.14.88
Protocol     : AnyConnect-Parent SSL-Tunnel
License      : AnyConnect Premium
Encryption   : AnyConnect-Parent: (1)none  SSL-Tunnel: (1)AES-GCM-256
Hashing      : AnyConnect-Parent: (1)none  SSL-Tunnel: (1)SHA256
Bytes Tx     : {tx3}                  Bytes Rx     : {rx3}
Group Policy : GP-SALES               Tunnel Group : TG-CORP-ANYCONNECT
Login Time   : 09:42:05 CST Thu Dec 17 2026
Duration     : 0h:45m:47s
Inactivity   : 0h:01m:12s
VLAN Mapping : N/A                    VLAN         : none

AnyConnect-Parent:
  Client Type  : AnyConnect
  Client OS    : iOS 18.2
  Client Ver   : Cisco Secure Client 5.1.4
  TCP Src Port : 49811                  TCP Dst Port : 443

Username     : vendor.rd01            Index        : 4120
Assigned IP  : 10.200.20.14           Public IP    : 203.74.120.55
Protocol     : AnyConnect-Parent SSL-Tunnel DTLS-Tunnel
License      : AnyConnect Premium
Encryption   : AnyConnect-Parent: (1)none  SSL-Tunnel: (1)AES256  DTLS-Tunnel: (1)AES256
Hashing      : AnyConnect-Parent: (1)none  SSL-Tunnel: (1)SHA256  DTLS-Tunnel: (1)SHA256
Bytes Tx     : {tx4}                  Bytes Rx     : {rx4}
Group Policy : GP-VENDOR-LIMITED      Tunnel Group : TG-VENDOR-VPN
Login Time   : 10:05:31 CST Thu Dec 17 2026
Duration     : 0h:22m:21s
Inactivity   : 0h:00m:00s
VLAN Mapping : N/A                    VLAN         : none

AnyConnect-Parent:
  Client Type  : AnyConnect
  Client OS    : Ubuntu 24.04
  Client Ver   : Cisco Secure Client 5.1.5
  TCP Src Port : 51104                  TCP Dst Port : 443
"""

DEMO_L2L_TEMPLATE = """
Session Type: LAN-to-LAN Detailed

Connection   : 211.75.180.12          Index        : 102
IP Addr      : 211.75.180.12
Protocol     : IKEv2 IPsec
Encryption   : IKEv2: (1)AES256  IPsec: (1)AES-GCM-256
Hashing      : IKEv2: (1)SHA256  IPsec: (1)none
Bytes Tx     : {l2l_tx1}              Bytes Rx     : {l2l_rx1}
Login Time   : 00:05:10 CST Mon Dec 14 2026
Duration     : 3d 10h:22m:42s
Tunnel Group : 211.75.180.12          Group Policy : GP-L2L-TAICHUNG

Connection   : 59.124.210.88          Index        : 108
IP Addr      : 59.124.210.88
Protocol     : IKEv2 IPsec
Encryption   : IKEv2: (1)AES256  IPsec: (1)AES256
Hashing      : IKEv2: (1)SHA256  IPsec: (1)SHA256
Bytes Tx     : {l2l_tx2}              Bytes Rx     : {l2l_rx2}
Login Time   : 03:18:22 CST Tue Dec 15 2026
Duration     : 2d 07h:09m:30s
Tunnel Group : 59.124.210.88          Group Policy : GP-L2L-AWS-TOKYO
"""

DEMO_IPSEC_SA_OUTPUT = """
interface: outside
    Crypto map tag: outside_map, seq num: 10, local addr: 60.250.10.2
      access-list outside_cryptomap_10 extended permit ip 10.20.10.0 255.255.255.0 10.50.0.0 255.255.0.0
      local ident (addr/mask/prot/port): (10.20.10.0/255.255.255.0/0/0)
      remote ident (addr/mask/prot/port): (10.50.0.0/255.255.0.0/0/0)
      current_peer: 211.75.180.12
      #pkts encaps: 842190, #pkts encrypt: 842190, #pkts digest: 842190
      #pkts decaps: 910422, #pkts decrypt: 910422, #pkts verify: 910422
      #send errors: 0, #recv errors: 2
      current inbound spi : 8F21A90C
      current outbound spi: 4D9C12E1

    Crypto map tag: outside_map, seq num: 20, local addr: 60.250.10.2
      local ident (addr/mask/prot/port): (10.20.20.0/255.255.255.0/0/0)
      remote ident (addr/mask/prot/port): (172.31.0.0/255.255.0.0/0/0)
      current_peer: 59.124.210.88
      #pkts encaps: 412880, #pkts encrypt: 412880, #pkts digest: 412880
      #pkts decaps: 398102, #pkts decrypt: 398102, #pkts verify: 398102
      #send errors: 0, #recv errors: 0
      current inbound spi : 1A77B302
      current outbound spi: 99E01F44
"""


class DemoCollector:
    """在無 ASA 實體連線時，產生擬真且流量持續成長的 ASA 5525-X 資料。"""

    def __init__(self, device_name: str = "ASA5525-HQ (Demo)", device_host: str = "192.168.1.1") -> None:
        self.device_name = device_name
        self.device_host = device_host
        self._tick = 0

    def collect(self) -> PollSnapshot:
        self._tick += 1
        delta = self._tick * random.randint(180_000, 950_000)
        raw_ac = DEMO_ANYCONNECT_TEMPLATE.format(
            tx1=184_500_000 + delta,
            rx1=62_300_000 + delta // 2,
            tx2=45_200_000 + delta // 3,
            rx2=18_900_000 + delta // 4,
            tx3=12_400_000 + delta // 5,
            rx3=8_100_000 + delta // 6,
            tx4=29_800_000 + delta // 3,
            rx4=11_400_000 + delta // 4,
        )
        raw_l2l = DEMO_L2L_TEMPLATE.format(
            l2l_tx1=4_820_000_000 + delta * 3,
            l2l_rx1=5_190_000_000 + delta * 4,
            l2l_tx2=1_940_000_000 + delta * 2,
            l2l_rx2=2_310_000_000 + delta * 2,
        )
        sessions = parse_vpn_sessions_detail(raw_ac, "anyconnect") + parse_vpn_sessions_detail(raw_l2l, "l2l")
        summary = parse_vpn_summary(DEMO_SUMMARY_OUTPUT)
        ipsec_sas = parse_crypto_ipsec_sa(DEMO_IPSEC_SA_OUTPUT)

        return PollSnapshot(
            collected_at=utc_now_iso(),
            device_name=self.device_name,
            device_host=self.device_host,
            collector_status="ok",
            summary=summary,
            sessions=sessions,
            ipsec_sas=ipsec_sas,
            snmp_stats={
                "enabled": True,
                "status": "ok",
                "metrics": {
                    "svc_anyconnect_active_sessions": 4,
                    "l2l_active_sessions": 2,
                    "ipsec_global_active_tunnels": 2,
                    "ipsec_global_in_drops": 2,
                    "ipsec_global_out_drops": 0,
                },
            },
        )

    def generate_initial_syslog_events(self) -> list[SyslogEvent]:
        """產生一組模擬 Syslog 事件（含正常登入、斷線、暴力破解來源 IP）。"""
        samples = [
            "<166>Dec 17 06:10:01 ASA5525 %ASA-6-113039: Group <TG-CORP-ANYCONNECT> User <alex.chen> IP <114.32.88.19> AnyConnect parent session started.",
            "<166>Dec 17 06:10:02 ASA5525 %ASA-6-722051: Group <TG-CORP-ANYCONNECT> User <alex.chen> IP <114.32.88.19> IPv4 Address <10.200.10.21> IPv6 address <::> assigned to session",
            "<166>Dec 17 06:12:15 ASA5525 %ASA-6-113039: Group <TG-CORP-ANYCONNECT> User <amy.chen> IP <61.220.45.102> AnyConnect parent session started.",
            "<164>Dec 17 06:20:01 ASA5525 %ASA-4-113015: AAA user authentication Rejected : reason = AAA failure : local database : user = admin : user IP = 185.220.101.44",
            "<164>Dec 17 06:20:08 ASA5525 %ASA-4-113015: AAA user authentication Rejected : reason = AAA failure : local database : user = root : user IP = 185.220.101.44",
            "<164>Dec 17 06:20:14 ASA5525 %ASA-4-113015: AAA user authentication Rejected : reason = AAA failure : local database : user = vpn : user IP = 185.220.101.44",
            "<164>Dec 17 06:20:21 ASA5525 %ASA-4-113015: AAA user authentication Rejected : reason = AAA failure : local database : user = test : user IP = 185.220.101.44",
            "<164>Dec 17 06:20:29 ASA5525 %ASA-4-113015: AAA user authentication Rejected : reason = AAA failure : local database : user = administrator : user IP = 185.220.101.44",
            "<164>Dec 17 06:21:05 ASA5525 %ASA-4-113015: AAA user authentication Rejected : reason = AAA failure : local database : user = support : user IP = 185.220.101.44",
            "<164>Dec 17 06:25:44 ASA5525 %ASA-4-113005: AAA user authentication Rejected : reason = Invalid password : server = 10.20.10.10 : user = brian.wu : user IP = 36.228.91.17",
            "<164>Dec 17 06:28:12 ASA5525 %ASA-4-113019: Group = TG-CORP-ANYCONNECT, Username = brian.wu, IP = 36.228.91.17, Session disconnected. Session Type: SSL, Duration: 0h:42m:19s, Bytes xmt: 19402210, Bytes rcv: 8230112, Reason: User Requested",
            "<164>Dec 17 06:30:10 ASA5525 %ASA-4-713259: Group = 45.148.10.92, IP = 45.148.10.92, Session is being torn down. Reason: Phase 1 failure",
        ]
        events: list[SyslogEvent] = []
        for raw in samples:
            ev = parse_asa_syslog(raw, source_device_ip=self.device_host)
            if ev:
                events.append(ev)
        return events
