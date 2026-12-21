"""VPN 監控核心資料模型。"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class VpnSession:
    """單一作用中 VPN 工作階段完整明細。"""

    session_type: str  # anyconnect | l2l | ra-ikev1-ipsec | ra-ikev2-ipsec | webvpn
    username: str = ""
    session_index: str = ""
    public_ip: str = ""  # 來源公網 IP（最關鍵欄位）
    assigned_ip: str = ""  # ASA 配發給用戶端的內網 IP
    protocol: str = ""
    license: str = ""
    encryption: str = ""
    hashing: str = ""
    bytes_tx: int = 0
    bytes_rx: int = 0
    group_policy: str = ""
    tunnel_group: str = ""
    login_time: str = ""
    duration: str = ""
    inactivity: str = ""
    vlan_mapping: str = ""
    vlan: str = ""
    audt_sess_id: str = ""
    security_grp: str = ""
    client_type: str = ""
    client_os: str = ""
    client_version: str = ""
    udp_src_port: str = ""
    udp_dst_port: str = ""
    tcp_src_port: str = ""
    tcp_dst_port: str = ""
    local_addr: str = ""
    remote_addr: str = ""
    source: str = "ssh"  # ssh | snmp
    collected_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class VpnSummaryItem:
    """show vpn-sessiondb summary 的單一類型彙總。"""

    vpn_type: str
    active: int = 0
    cumulative: int = 0
    peak_concurrent: int = 0
    inactive: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class IpsecSaEntry:
    """show crypto ipsec sa 解析出的單一通道加密統計。"""

    interface: str = ""
    crypto_map_tag: str = ""
    peer_ip: str = ""
    local_ident: str = ""
    remote_ident: str = ""
    pkts_encaps: int = 0
    pkts_encrypt: int = 0
    pkts_decaps: int = 0
    pkts_decrypt: int = 0
    send_errors: int = 0
    recv_errors: int = 0
    inbound_spi: str = ""
    outbound_spi: str = ""
    collected_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class SyslogEvent:
    """解析後的 ASA VPN Syslog 事件。"""

    timestamp: str = field(default_factory=utc_now_iso)
    source_device_ip: str = ""
    asa_msg_id: str = ""  # 例如 113039, 113019, 113015, 713041
    severity: str = "info"  # info | warning | critical
    event_type: str = "other"  # login_success | disconnect | auth_failure | tunnel_up | tunnel_down | ike_failure | other
    source_ip: str = ""  # 連入 ASA 的外部來源 IP
    assigned_ip: str = ""
    username: str = ""
    tunnel_group: str = ""
    reason: str = ""
    bytes_tx: int = 0
    bytes_rx: int = 0
    duration: str = ""
    raw_message: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PollSnapshot:
    """一次完整輪詢的快照結果。"""

    collected_at: str = field(default_factory=utc_now_iso)
    device_name: str = ""
    device_host: str = ""
    collector_status: str = "ok"  # ok | degraded | error
    error_message: str = ""
    summary: list[VpnSummaryItem] = field(default_factory=list)
    sessions: list[VpnSession] = field(default_factory=list)
    ipsec_sas: list[IpsecSaEntry] = field(default_factory=list)
    snmp_stats: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "collected_at": self.collected_at,
            "device_name": self.device_name,
            "device_host": self.device_host,
            "collector_status": self.collector_status,
            "error_message": self.error_message,
            "summary": [s.to_dict() for s in self.summary],
            "sessions": [s.to_dict() for s in self.sessions],
            "ipsec_sas": [sa.to_dict() for sa in self.ipsec_sas],
            "snmp_stats": self.snmp_stats,
        }
