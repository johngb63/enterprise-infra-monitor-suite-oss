"""資料模型：Guest VM 存活狀態、業務探針結果、告警與時間點快照。"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00")


@dataclass
class PortProbeResult:
    port: int
    label: str
    ok: bool
    latency_ms: float | None = None
    error: str = ""


@dataclass
class HttpCheckResult:
    id: str
    name: str
    url: str
    host_header: str = ""
    ok: bool = False
    status_code: int | None = None
    latency_ms: float | None = None
    cert_days_remaining: int | None = None
    cert_issuer: str = ""
    keyword_matched: bool = True
    verify_tls_expiry: bool = True
    error: str = ""
    checked_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class GuestStatus:
    guest_key: str  # e.g. "pve:pve:202" or "vsphere:vm-123"
    platform: str  # "proxmox" | "vsphere"
    host: str
    vm_id: str  # vmid or mo_id
    name: str
    power_state: str  # "running" | "stopped"
    expected_running: bool = True
    maintenance_until_ts: int = 0
    ip: str = ""
    ip_source: str = ""  # "agent" | "arp_mac" | "override" | ""
    mac_address: str = ""
    guest_os: str = ""
    agent_ok: bool | None = None  # True / False / None (not configured)
    agent_label: str = ""
    ping_enabled: bool = True
    ping_ok: bool | None = None
    ping_ms: float | None = None
    tcp_results: list[PortProbeResult] = field(default_factory=list)
    uptime_seconds: int | None = None
    rebooted_recently: bool = False
    cpu_pct: float | None = None
    ram_pct: float | None = None
    max_disk_pct: float | None = None
    last_good_metrics: str = ""
    host_healthy: bool = True
    suppressed_by_host: bool = False
    fail_streak: int = 0
    overall_health: str = "ok"  # "ok" | "warning" | "critical" | "maintenance" | "ignored"
    diagnosis: str = "運行正常"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class GuestAlert:
    alert_key: str
    severity: str  # "critical" | "warning"
    category: str  # "guest_down" | "guest_zombie" | "guest_reboot" | "service_port" | "http_check" | "tls_cert" | "host_root_cause"
    target: str
    title: str
    message: str
    recommendation: str = ""
    muted: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class GuestSnapshot:
    collected_at: str
    collector_status: str = "ok"
    error_messages: list[str] = field(default_factory=list)
    global_maintenance_until_ts: int = 0
    summary: dict[str, Any] = field(default_factory=dict)
    guests: list[GuestStatus] = field(default_factory=list)
    http_checks: list[HttpCheckResult] = field(default_factory=list)
    alerts: list[GuestAlert] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "collected_at": self.collected_at,
            "collector_status": self.collector_status,
            "error_messages": list(self.error_messages),
            "global_maintenance_until_ts": self.global_maintenance_until_ts,
            "summary": dict(self.summary),
            "guests": [g.to_dict() for g in self.guests],
            "http_checks": [h.to_dict() for h in self.http_checks],
            "alerts": [a.to_dict() for a in self.alerts],
        }
