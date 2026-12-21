"""網路監控標準化資料模型。"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class InterfaceInfo:
    if_index: int
    name: str
    descr: str = ""
    alias: str = ""
    admin_status: str = "unknown"   # up / down / testing
    oper_status: str = "unknown"    # up / down / testing / dormant / unknown
    speed_mbps: int = 0
    in_octets: int = 0
    out_octets: int = 0
    in_errors: int = 0
    out_errors: int = 0
    in_discards: int = 0
    out_discards: int = 0
    in_mbps: float = 0.0
    out_mbps: float = 0.0
    util_pct: float = 0.0
    in_error_delta: int = 0
    out_error_delta: int = 0
    in_discard_delta: int = 0
    out_discard_delta: int = 0
    is_critical: bool = False
    is_uplink: bool = False
    port_role: str = "access"       # uplink / critical / port-channel / svi / access
    neighbor_label: str = ""
    flap_count: int = 0
    last_change_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PortChannelInfo:
    name: str
    if_index: int = 0
    oper_status: str = "unknown"
    speed_mbps: int = 0
    expected_members: int = 0
    members: list[str] = field(default_factory=list)
    up_members: list[str] = field(default_factory=list)
    down_members: list[str] = field(default_factory=list)
    in_mbps: float = 0.0
    out_mbps: float = 0.0
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class HealthSensor:
    sensor_type: str                # psu / fan / temp / stack
    sensor_id: str
    name: str
    state_code: int = 0
    state_text: str = "unknown"     # normal / warning / critical / shutdown / notPresent / ready
    value: float | None = None
    unit: str = ""
    present: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class NeighborLink:
    protocol: str                   # cdp / lldp
    local_port: str
    remote_device: str
    remote_ip: str = ""
    remote_port: str = ""
    remote_platform: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class SwitchStatus:
    ip: str
    name: str
    sys_name: str = ""
    sys_descr: str = ""
    model: str = ""
    firmware: str = ""
    role: str = "access"            # core / distribution / 10g-agg / access
    vendor_profile: str = "cisco_ios"  # cisco_ios / cisco_smb / generic_snmp / icmp_only
    monitor_mode: str = "snmp"      # snmp / icmp
    note: str = ""
    reachable: bool = False
    icmp_ok: bool = False
    icmp_rtt_ms: float | None = None
    snmp_ok: bool = False
    error: str = ""
    uptime_seconds: int = 0
    uptime_text: str = "-"
    cpu_pct: float | None = None
    mem_used_mb: float | None = None
    mem_free_mb: float | None = None
    mem_pct: float | None = None
    max_temp_c: float | None = None
    overall_health: str = "unknown"  # ok / warning / critical / unknown
    total_ports: int = 0
    up_ports: int = 0
    down_ports: int = 0
    svi_list: list[InterfaceInfo] = field(default_factory=list)
    interfaces: list[InterfaceInfo] = field(default_factory=list)
    port_channels: list[PortChannelInfo] = field(default_factory=list)
    sensors: list[HealthSensor] = field(default_factory=list)
    neighbors: list[NeighborLink] = field(default_factory=list)
    issues: list[str] = field(default_factory=list)
    last_poll_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class NetworkAlert:
    alert_key: str
    severity: str                   # critical / warning
    category: str                   # availability / hardware / port-channel / port / traffic / error
    target: str
    title: str
    message: str
    recommendation: str = ""
    muted: bool = False
    first_seen: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class NetworkSnapshot:
    collected_at: str
    collector_status: str = "ok"
    site_name: str = ""
    switches: list[SwitchStatus] = field(default_factory=list)
    topology_nodes: list[dict[str, Any]] = field(default_factory=list)
    topology_edges: list[dict[str, Any]] = field(default_factory=list)
    alerts: list[NetworkAlert] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
