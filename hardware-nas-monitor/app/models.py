"""通用伺服器帶外硬體 (Redfish: Dell iDRAC / Fujitsu iRMC / HPE iLO / Lenovo XCC) 與 Synology NAS 監控資料模型。"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class RedfishHostStatus:
    ip: str
    name: str
    vendor_hint: str = ""  # Dell | Fujitsu | HPE | Generic
    role: str = ""
    reachable: bool = False
    error: str = ""
    collected_at: str = ""
    vendor: str = ""
    model: str = ""
    serial: str = ""
    bios_version: str = ""
    bmc_firmware: str = ""
    redfish_version: str = ""
    power_state: str = "unknown"  # On | Off | unknown
    overall_health: str = "unknown"  # ok | warning | critical | error
    cpu_count: int = 0
    cpu_model: str = ""
    memory_gib: float = 0.0
    physical_disks: list[dict[str, Any]] = field(default_factory=list)
    virtual_drives: list[dict[str, Any]] = field(default_factory=list)
    psus: list[dict[str, Any]] = field(default_factory=list)
    fans: list[dict[str, Any]] = field(default_factory=list)
    temps: list[dict[str, Any]] = field(default_factory=list)
    issues: list[str] = field(default_factory=list)


@dataclass
class SynologyNasStatus:
    ip: str
    name: str
    port: int = 5001
    reachable: bool = False
    error: str = ""
    collected_at: str = ""
    model: str = ""
    serial: str = ""
    dsm_version: str = ""
    uptime_seconds: int = 0
    sys_temp_c: int | None = None
    overall_health: str = "unknown"  # ok | warning | critical | error
    cpu_pct: float | None = None
    ram_pct: float | None = None
    fan_status: str = ""
    power_status: str = ""
    controller_status: str = ""
    pools: list[dict[str, Any]] = field(default_factory=list)
    volumes: list[dict[str, Any]] = field(default_factory=list)
    disks: list[dict[str, Any]] = field(default_factory=list)
    issues: list[str] = field(default_factory=list)


@dataclass
class HardwareAlert:
    alert_key: str
    severity: str  # critical | warning | info
    category: str  # redfish | nas
    target: str
    title: str
    message: str
    recommendation: str = ""
    muted: bool = False
    mute_reason: str = ""


@dataclass
class HardwareSnapshot:
    collected_at: str
    collector_status: str = "ok"  # ok | degraded | error | demo
    redfish_hosts: list[RedfishHostStatus] = field(default_factory=list)
    cimc_hosts: list[dict[str, Any]] = field(default_factory=list)
    san_md3820f: dict[str, Any] | None = None
    nas_hosts: list[SynologyNasStatus] = field(default_factory=list)
    alerts: list[HardwareAlert] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
