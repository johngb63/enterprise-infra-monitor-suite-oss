"""Proxmox VE / iSCSI / NFS / PBS 監控資料模型。"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class NodeMetric:
    name: str
    status: str = "online"  # online | offline | unknown
    ip: str = ""
    note: str = ""
    is_standalone: bool = False
    cluster_group: str = ""
    pve_version: str = ""
    kernel_version: str = ""
    cpu_model: str = ""
    cpu_cores: int = 0
    cpu_sockets: int = 1
    cpu_usage_pct: float = 0.0
    iowait_pct: float = 0.0
    load_1m: float = 0.0
    load_5m: float = 0.0
    load_15m: float = 0.0
    mem_used_bytes: int = 0
    mem_total_bytes: int = 0
    mem_usage_pct: float = 0.0
    swap_used_bytes: int = 0
    swap_total_bytes: int = 0
    swap_usage_pct: float = 0.0
    ksm_shared_bytes: int = 0
    rootfs_used_bytes: int = 0
    rootfs_total_bytes: int = 0
    rootfs_usage_pct: float = 0.0
    uptime_seconds: int = 0
    vm_running: int = 0
    vm_stopped: int = 0
    lxc_running: int = 0
    lxc_stopped: int = 0
    allocated_vcpus: int = 0
    allocated_ram_bytes: int = 0
    cert_days_remaining: int | None = None
    cert_not_after: str = ""
    ntp_synced: bool | None = None
    ntp_offset_seconds: float | None = None
    oom_kills_24h: int = 0
    oom_messages: list[str] = field(default_factory=list)
    pending_updates: int | None = None
    corosync_links: list[dict[str, Any]] = field(default_factory=list)
    ssh_collected: bool = False
    ssh_error: str = ""


@dataclass
class VmSnapshotItem:
    name: str
    vmid: int
    vm_name: str
    node: str
    snaptime: int = 0
    created_at: str = ""
    age_days: float = 0.0
    vmstate: bool = False
    description: str = ""


@dataclass
class VmMetric:
    vmid: int
    name: str
    node: str
    vm_type: str = "qemu"  # qemu | lxc
    status: str = "running"  # running | stopped | paused
    template: bool = False
    is_standalone: bool = False
    ha_state: str = ""  # started | stopped | ignored | ""
    ha_group: str = ""
    cpus: int = 1
    cpu_usage_pct: float = 0.0
    mem_used_bytes: int = 0
    mem_max_bytes: int = 0
    mem_usage_pct: float = 0.0
    disk_max_bytes: int = 0
    disk_read_bps: float = 0.0
    disk_write_bps: float = 0.0
    net_in_bps: float = 0.0
    net_out_bps: float = 0.0
    uptime_seconds: int = 0
    tags: list[str] = field(default_factory=list)
    # 深度健檢欄位（由 VM config + guest agent 取得）
    is_critical: bool = False
    onboot: bool | None = None
    agent_enabled: bool | None = None
    agent_running: bool | None = None
    ip_addresses: list[str] = field(default_factory=list)
    mounted_iso: str = ""
    cpu_type: str = ""
    balloon_mb: int | None = None
    cache_modes: list[str] = field(default_factory=list)
    discard_disabled_disks: list[str] = field(default_factory=list)
    local_disks: list[str] = field(default_factory=list)
    snapshots: list[VmSnapshotItem] = field(default_factory=list)
    config_warnings: list[str] = field(default_factory=list)


@dataclass
class StorageMetric:
    storage: str
    node: str
    storage_type: str = ""  # iscsi | lvm | lvmthin | nfs | dir | zfspool | pbs | ceph
    shared: bool = False
    status: str = "available"  # available | unavailable | unknown
    active: bool = True
    content: str = ""
    used_bytes: int = 0
    total_bytes: int = 0
    avail_bytes: int = 0
    usage_pct: float = 0.0
    days_to_full_90: float | None = None
    nfs_latency_ms: float | None = None
    nfs_mount_ok: bool | None = None


@dataclass
class DiskSmartMetric:
    node: str
    devpath: str
    model: str = ""
    serial: str = ""
    disk_type: str = ""  # ssd | hdd | nvme
    size_bytes: int = 0
    health: str = "UNKNOWN"  # PASSED | OK | FAILED | UNKNOWN
    wearout_pct: float | None = None  # 已磨損 %（越高越接近壽命終點）
    temperature_c: float | None = None
    used_by: str = ""


@dataclass
class MultipathLunMetric:
    node: str
    alias: str
    wwid: str
    vendor_product: str = ""
    size_str: str = ""
    total_paths: int = 0
    active_paths: int = 0
    failed_paths: int = 0
    status: str = "healthy"  # healthy | degraded | critical
    paths: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class IscsiSessionMetric:
    node: str
    portal: str
    target_iqn: str
    session_id: str = ""
    state: str = "LOGGED_IN"


@dataclass
class LvmThinPoolMetric:
    node: str
    vg_name: str
    lv_name: str
    size_bytes: int = 0
    data_pct: float = 0.0
    metadata_pct: float = 0.0


@dataclass
class NfsMountMetric:
    node: str
    source: str
    mountpoint: str
    fstype: str = "nfs4"
    responsive: bool = True
    latency_ms: float = 0.0
    usage_pct: float | None = None
    error: str = ""


@dataclass
class ClusterTaskMetric:
    upid: str
    node: str
    task_type: str
    vmid: str = ""
    user: str = ""
    status: str = "OK"
    starttime: int = 0
    endtime: int = 0
    duration_seconds: int = 0
    started_at: str = ""
    is_error: bool = False


@dataclass
class PbsDatastoreMetric:
    name: str
    total_bytes: int = 0
    used_bytes: int = 0
    avail_bytes: int = 0
    usage_pct: float = 0.0
    dedup_ratio: float | None = None
    gc_last_status: str = ""
    gc_last_run: str = ""
    gc_removed_bytes: int = 0
    verify_failed_count: int = 0
    verify_ok_count: int = 0
    snapshot_count: int = 0
    days_to_full_90: float | None = None


@dataclass
class BackupCoverageItem:
    vmid: int
    vm_name: str
    node: str
    vm_type: str
    vm_status: str
    is_critical: bool = False
    source: str = ""  # pbs | vzdump | none
    datastore: str = ""
    last_backup_time: int = 0
    last_backup_at: str = ""
    age_hours: float | None = None
    backup_size_bytes: int = 0
    verify_state: str = ""  # ok | failed | none | unknown
    rpo_status: str = "missing"  # ok | warn | critical | missing
    note: str = ""


@dataclass
class ClusterSummary:
    cluster_name: str = ""
    quorate: bool = True
    nodes_online: int = 0
    nodes_total: int = 0
    expected_nodes: int = 3
    quorum_votes: int = 0
    expected_votes: int = 0
    is_two_node_risk: bool = False
    ha_manager_status: str = ""
    total_cpu_cores: int = 0
    used_cpu_pct: float = 0.0
    avg_iowait_pct: float = 0.0
    total_ram_bytes: int = 0
    used_ram_bytes: int = 0
    used_ram_pct: float = 0.0
    allocated_vcpus: int = 0
    vcpu_overcommit_ratio: float = 0.0
    allocated_ram_bytes: int = 0
    ram_overcommit_ratio: float = 0.0
    vms_running: int = 0
    vms_total: int = 0
    lxc_running: int = 0
    lxc_total: int = 0
    total_disk_read_bps: float = 0.0
    total_disk_write_bps: float = 0.0
    total_net_in_bps: float = 0.0
    total_net_out_bps: float = 0.0


@dataclass
class AlertItem:
    alert_key: str
    severity: str  # critical | warning | info
    category: str  # cluster | node | vm | storage | iscsi | nfs | pbs | backup | snapshot | cert | hardware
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
    cluster: ClusterSummary = field(default_factory=ClusterSummary)
    nodes: list[NodeMetric] = field(default_factory=list)
    vms: list[VmMetric] = field(default_factory=list)
    storages: list[StorageMetric] = field(default_factory=list)
    disks: list[DiskSmartMetric] = field(default_factory=list)
    multipath_luns: list[MultipathLunMetric] = field(default_factory=list)
    iscsi_sessions: list[IscsiSessionMetric] = field(default_factory=list)
    lvm_thin_pools: list[LvmThinPoolMetric] = field(default_factory=list)
    nfs_mounts: list[NfsMountMetric] = field(default_factory=list)
    tasks: list[ClusterTaskMetric] = field(default_factory=list)
    backup_jobs: list[dict[str, Any]] = field(default_factory=list)
    # 由批次 vzdump (含 job errors) log 精準解析出每台成功備份時間：{ "node:vmid": (endtime_ts, storage) }
    vzdump_log_success: dict[str, list[Any]] = field(default_factory=dict)
    pbs_enabled: bool = False
    pbs_status: str = "disabled"  # ok | error | disabled | demo
    pbs_error: str = ""
    pbs_datastores: list[PbsDatastoreMetric] = field(default_factory=list)
    pbs_raw_backups: list[dict[str, Any]] = field(default_factory=list)
    pbs_orphan_backups: list[dict[str, Any]] = field(default_factory=list)
    backup_coverage: list[BackupCoverageItem] = field(default_factory=list)
    failover_simulation: list[dict[str, Any]] = field(default_factory=list)
    cluster_readiness: list[dict[str, Any]] = field(default_factory=list)
    alerts: list[AlertItem] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
