"""VMware vSphere / vCenter 6.5+ 監控資料模型。"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class TriggeredAlarmItem:
    entity_type: str  # vcenter | datacenter | cluster | host | vm | datastore
    entity_name: str
    alarm_name: str
    status: str  # red | yellow | green | gray
    acknowledged: bool = False
    triggered_at: str = ""
    description: str = ""


@dataclass
class ClusterInfo:
    name: str
    datacenter: str = ""
    overall_status: str = "green"  # green | yellow | red | gray
    ha_enabled: bool = False
    drs_enabled: bool = False
    drs_behavior: str = ""
    hosts_total: int = 0
    hosts_connected: int = 0
    hosts_maintenance: int = 0
    vms_total: int = 0
    vms_powered_on: int = 0
    total_cpu_mhz: int = 0
    used_cpu_mhz: int = 0
    cpu_usage_pct: float = 0.0
    total_cpu_cores: int = 0
    total_ram_bytes: int = 0
    used_ram_bytes: int = 0
    ram_usage_pct: float = 0.0
    allocated_vcpus: int = 0
    vcpu_overcommit_ratio: float = 0.0
    allocated_ram_bytes: int = 0
    ram_overcommit_ratio: float = 0.0


@dataclass
class HardwareSensorItem:
    host: str
    name: str
    sensor_type: str  # power | fan | temp | storage | memory | system | other
    status: str  # green | yellow | red | unknown
    reading: str = ""


@dataclass
class HostMetric:
    name: str
    mo_id: str = ""
    cluster: str = ""
    datacenter: str = ""
    ip: str = ""
    note: str = ""
    connection_state: str = "connected"  # connected | disconnected | notResponding
    power_state: str = "poweredOn"
    in_maintenance_mode: bool = False
    overall_status: str = "green"  # green | yellow | red | gray
    esxi_version: str = ""
    esxi_build: str = ""
    vendor: str = ""
    hardware_model: str = ""
    cpu_model: str = ""
    cpu_sockets: int = 0
    cpu_cores: int = 0
    cpu_threads: int = 0
    cpu_total_mhz: int = 0
    cpu_used_mhz: int = 0
    cpu_usage_pct: float = 0.0
    mem_total_bytes: int = 0
    mem_used_bytes: int = 0
    mem_usage_pct: float = 0.0
    uptime_seconds: int = 0
    vm_powered_on: int = 0
    vm_powered_off: int = 0
    allocated_vcpus: int = 0
    allocated_ram_bytes: int = 0
    ntp_running: bool | None = None
    ntp_servers: list[str] = field(default_factory=list)
    nics_up: int = 0
    nics_down: int = 0
    nic_details: list[dict[str, Any]] = field(default_factory=list)
    cert_days_remaining: int | None = None
    cert_not_after: str = ""
    cert_subject: str = ""
    hw_warnings_count: int = 0
    hw_errors_count: int = 0
    storage_read_latency_ms: float | None = None
    storage_write_latency_ms: float | None = None
    triggered_alarms: list[TriggeredAlarmItem] = field(default_factory=list)
    config_issues: list[str] = field(default_factory=list)


@dataclass
class GuestDiskItem:
    disk_path: str
    capacity_bytes: int = 0
    free_bytes: int = 0
    used_bytes: int = 0
    usage_pct: float = 0.0


@dataclass
class VmDiskConfigItem:
    label: str
    capacity_gb: float = 0.0
    thin_provisioned: bool | None = None
    datastore: str = ""
    file_name: str = ""


@dataclass
class VmSnapshotItem:
    name: str
    vm_name: str
    vm_id: str
    host: str
    cluster: str
    created_at: str = ""
    age_days: float = 0.0
    quiesced: bool = False
    description: str = ""


@dataclass
class VmMetric:
    mo_id: str
    name: str
    host: str
    cluster: str = ""
    datacenter: str = ""
    power_state: str = "poweredOn"  # poweredOn | poweredOff | suspended
    overall_status: str = "green"
    template: bool = False
    guest_os: str = ""
    guest_id: str = ""
    firmware: str = "bios"  # bios | efi
    ip_addresses: list[str] = field(default_factory=list)
    networks: list[str] = field(default_factory=list)
    cpus: int = 1
    cpu_used_mhz: int = 0
    cpu_max_mhz: int = 0
    cpu_usage_pct: float = 0.0
    cpu_ready_pct: float | None = None
    mem_max_bytes: int = 0
    mem_host_consumed_bytes: int = 0
    mem_guest_active_bytes: int = 0
    mem_usage_pct: float = 0.0
    ballooned_mb: int = 0
    swapped_mb: int = 0
    disk_read_bps: float = 0.0
    disk_write_bps: float = 0.0
    net_in_bps: float = 0.0
    net_out_bps: float = 0.0
    storage_committed_bytes: int = 0
    storage_uncommitted_bytes: int = 0
    uptime_seconds: int = 0
    tools_status: str = "toolsOk"  # toolsOk | toolsOld | toolsNotRunning | toolsNotInstalled
    tools_running_status: str = "guestToolsRunning"
    consolidation_needed: bool = False
    mounted_iso: str = ""
    datastores: list[str] = field(default_factory=list)
    guest_disks: list[GuestDiskItem] = field(default_factory=list)
    virtual_disks: list[VmDiskConfigItem] = field(default_factory=list)
    is_critical: bool = False
    snapshots: list[VmSnapshotItem] = field(default_factory=list)
    config_warnings: list[str] = field(default_factory=list)


@dataclass
class DatastoreMetric:
    name: str
    mo_id: str = ""
    datacenter: str = ""
    ds_type: str = "VMFS"  # VMFS | NFS | NFS41 | vsan
    accessible: bool = True
    maintenance_mode: str = "normal"  # normal | enteringMaintenance | inMaintenance
    multiple_host_access: bool = True
    connected_hosts: int = 0
    total_hosts_mounted: int = 0
    vm_count: int = 0
    capacity_bytes: int = 0
    free_bytes: int = 0
    used_bytes: int = 0
    uncommitted_bytes: int = 0
    provisioned_bytes: int = 0
    usage_pct: float = 0.0
    overcommit_ratio: float = 0.0
    read_latency_ms: float | None = None
    write_latency_ms: float | None = None
    days_to_full_90: float | None = None
    url: str = ""


@dataclass
class MultipathLunMetric:
    host: str
    cluster: str
    lun_id: str
    display_name: str
    transport: str = "iSCSI"  # iSCSI | FC | SAS | Local
    policy: str = ""
    total_paths: int = 0
    active_paths: int = 0
    standby_paths: int = 0
    dead_paths: int = 0
    status: str = "healthy"  # healthy | degraded | critical
    paths: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class FcHbaItem:
    host: str
    cluster: str
    device: str  # vmhba3 / vmhba4
    model: str = ""
    status: str = "unknown"  # online | offline | unbound | unknown
    speed_gb: int = 0
    port_wwn: str = ""
    node_wwn: str = ""
    port_type: str = ""
    target_wwns: list[str] = field(default_factory=list)
    target_summary: str = ""


@dataclass
class Md3820fDiskItem:
    enclosure: str = "0"
    slot: str = ""
    status: str = "Optimal"
    capacity: str = ""
    media_type: str = ""
    interface_type: str = ""
    product_id: str = ""
    role: str = ""


@dataclass
class Md3820fStatus:
    enabled: bool = True
    connected: bool = False
    array_name: str = "Dell-MD3820f"
    controller_ip: str = "192.168.100.10"
    source_host: str = ""
    received_at: str = ""
    collected_at: str = ""
    age_seconds: int | None = None
    health_status: str = "pending"  # optimal | needs_attention | degraded | failed | unknown | pending
    clock_drift_seconds: int | None = None
    controller_clocks: dict[str, str] = field(default_factory=dict)
    controllers: list[dict[str, Any]] = field(default_factory=list)
    enclosures: list[dict[str, Any]] = field(default_factory=list)
    disks_total: int = 0
    disks_optimal: int = 0
    disks_hot_spare: int = 0
    disks_failed: int = 0
    disks: list[Md3820fDiskItem] = field(default_factory=list)
    virtual_disks_total: int = 0
    virtual_disks_optimal: int = 0
    virtual_disks_degraded: int = 0
    issues: list[str] = field(default_factory=list)
    raw_excerpt: str = ""


@dataclass
class CimcHostStatus:
    ip: str
    name: str
    esxi_host: str = ""
    reachable: bool = False
    error: str = ""
    collected_at: str = ""
    model: str = ""
    serial: str = ""
    firmware: str = ""
    power_state: str = "unknown"  # on | off | unknown
    overall_health: str = "unknown"  # ok | warning | critical | error | unknown
    faults_critical: int = 0
    faults_major: int = 0
    faults_minor: int = 0
    faults_warning: int = 0
    faults: list[dict[str, Any]] = field(default_factory=list)
    raid_controllers: list[dict[str, Any]] = field(default_factory=list)
    physical_disks: list[dict[str, Any]] = field(default_factory=list)
    virtual_drives: list[dict[str, Any]] = field(default_factory=list)
    batteries: list[dict[str, Any]] = field(default_factory=list)
    psus: list[dict[str, Any]] = field(default_factory=list)
    fans: list[dict[str, Any]] = field(default_factory=list)
    temps: dict[str, Any] = field(default_factory=dict)


@dataclass
class RecentTaskItem:
    key: str
    name: str
    entity_name: str
    state: str  # success | error | running | queued
    username: str = ""
    started_at: str = ""
    completed_at: str = ""
    duration_seconds: int = 0
    error_message: str = ""
    is_error: bool = False


@dataclass
class SiteSummary:
    site_name: str = ""
    vcenter_host: str = ""
    vcenter_version: str = ""
    vcenter_build: str = ""
    vcenter_api_type: str = ""
    vcenter_cert_days_remaining: int | None = None
    vcenter_cert_not_after: str = ""
    datacenters_count: int = 0
    clusters_count: int = 0
    networks_count: int = 0
    hosts_total: int = 0
    hosts_connected: int = 0
    hosts_warning_or_error: int = 0
    hosts_maintenance: int = 0
    vms_total: int = 0
    vms_powered_on: int = 0
    vms_powered_off: int = 0
    datastores_total: int = 0
    datastores_accessible: int = 0
    total_cpu_ghz: float = 0.0
    used_cpu_ghz: float = 0.0
    used_cpu_pct: float = 0.0
    total_cpu_cores: int = 0
    total_ram_bytes: int = 0
    used_ram_bytes: int = 0
    used_ram_pct: float = 0.0
    allocated_vcpus: int = 0
    vcpu_overcommit_ratio: float = 0.0
    allocated_ram_bytes: int = 0
    ram_overcommit_ratio: float = 0.0
    total_storage_bytes: int = 0
    used_storage_bytes: int = 0
    storage_usage_pct: float = 0.0
    total_snapshots: int = 0
    consolidation_needed_count: int = 0
    vcenter_alarms_red: int = 0
    vcenter_alarms_yellow: int = 0


@dataclass
class AlertItem:
    alert_key: str
    severity: str  # critical | warning | info
    category: str  # vcenter | cluster | host | vm | datastore | multipath | snapshot | cert | hardware
    target: str
    title: str
    message: str
    recommendation: str = ""
    value: float | None = None
    threshold: float | None = None
    muted: bool = False
    mute_reason: str = ""


@dataclass
class PollSnapshot:
    collected_at: str
    collector_status: str = "ok"  # ok | degraded | error | demo
    active_endpoint: str = ""
    error_messages: list[str] = field(default_factory=list)
    summary: SiteSummary = field(default_factory=SiteSummary)
    clusters: list[ClusterInfo] = field(default_factory=list)
    hosts: list[HostMetric] = field(default_factory=list)
    vms: list[VmMetric] = field(default_factory=list)
    datastores: list[DatastoreMetric] = field(default_factory=list)
    multipath_luns: list[MultipathLunMetric] = field(default_factory=list)
    fc_hbas: list[FcHbaItem] = field(default_factory=list)
    san_md3820f: Md3820fStatus | None = None
    cimc_hosts: list[CimcHostStatus] = field(default_factory=list)
    hardware_sensors: list[HardwareSensorItem] = field(default_factory=list)
    triggered_alarms: list[TriggeredAlarmItem] = field(default_factory=list)
    recent_tasks: list[RecentTaskItem] = field(default_factory=list)
    failover_simulation: list[dict[str, Any]] = field(default_factory=list)
    health_checklist: list[dict[str, Any]] = field(default_factory=list)
    waste_audit: dict[str, Any] = field(default_factory=dict)
    migration_plan: list[dict[str, Any]] = field(default_factory=list)
    alerts: list[AlertItem] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
