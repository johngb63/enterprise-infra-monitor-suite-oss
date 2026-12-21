"""FortiWAN 監控資料模型定義。"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class SystemSummary:
    """對應 FortiWAN System > Summary 與 SNMP 系統資訊。"""

    model: str = ""
    firmware_version: str = ""
    serial_number: str = ""
    sys_name: str = ""
    sys_descr: str = ""
    uptime_seconds: int = 0
    uptime_text: str = ""
    connections: int | None = None
    active_users: int | None = None
    pps: int | None = None
    cpu_usage_pct: float | None = None
    memory_usage_pct: float | None = None
    disk_used_mb: float | None = None
    disk_total_mb: float | None = None
    disk_usage_pct: float | None = None
    vrrp_state: str = "Unknown"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class WanLinkStatus:
    """FortiWAN WAN 線路狀態與即時頻寬（來源：FORTINET-FORTIWAN-MIB / IF-MIB）。"""

    wan_index: int
    name: str
    status: str = "unknown"  # ok | failed | disabled | backup | unknown
    ipv4_address: str = ""
    note: str = ""
    in_octets: int = 0
    out_octets: int = 0
    total_octets: int = 0
    in_mbps: float = 0.0
    out_mbps: float = 0.0
    total_mbps: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class InterfaceStats:
    """實體/邏輯介面流量與錯誤統計（來源：IF-MIB）。"""

    if_index: int
    name: str
    alias: str = ""
    admin_status: str = "unknown"  # up | down | testing
    oper_status: str = "unknown"   # up | down | unknown
    speed_mbps: int = 0
    in_octets: int = 0
    out_octets: int = 0
    in_mbps: float = 0.0
    out_mbps: float = 0.0
    in_pps: float = 0.0
    out_pps: float = 0.0
    in_errors: int = 0
    out_errors: int = 0
    in_discards: int = 0
    out_discards: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PollSnapshot:
    """單次輪詢快照。"""

    collected_at: str = field(default_factory=utc_now_iso)
    device_name: str = ""
    device_host: str = ""
    collector_status: str = "ok"  # ok | degraded | error
    collector_errors: list[str] = field(default_factory=list)
    system: SystemSummary = field(default_factory=SystemSummary)
    wan_links: list[WanLinkStatus] = field(default_factory=list)
    interfaces: list[InterfaceStats] = field(default_factory=list)
    extra_metrics: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "collected_at": self.collected_at,
            "device_name": self.device_name,
            "device_host": self.device_host,
            "collector_status": self.collector_status,
            "collector_errors": self.collector_errors,
            "system": self.system.to_dict(),
            "wan_links": [w.to_dict() for w in self.wan_links],
            "interfaces": [i.to_dict() for i in self.interfaces],
            "extra_metrics": self.extra_metrics,
        }


@dataclass
class SyslogEvent:
    """解析後的 FortiWAN Syslog 事件（FW / NAT / AR / VS / BM / SYS）。"""

    received_at: str = field(default_factory=utc_now_iso)
    device_ip: str = ""
    log_type: str = "SYS"       # FW | NAT | AR | VS | BM | CL | SYS | UNKNOWN
    action: str = ""            # ACCEPT | DENY | NAT | ROUTE | FAILOVER | RECOVERY | ADMIN | INFO
    severity: str = "info"      # info | warning | critical
    protocol: str = ""          # TCP | UDP | ICMP | ...
    source_ip: str = ""
    source_port: int | None = None
    dest_ip: str = ""
    dest_port: int | None = None
    translated_ip: str = ""     # NAT NEW_SRC 或 VIP 對應內部 IP
    wan_index: str = ""         # AR=<widx|NONE>
    packet_bytes: int = 0
    message: str = ""
    raw_line: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
