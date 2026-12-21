"""離線模擬模式（Demo Collector）：
無須連線真實 vCenter 6.5，內建比照 corp.local (192.168.10.21) 現場架構的擬真資料：
- 2 個 Cluster（corp.local / Cluster-B）
- 8 台 ESXi（192.168.10.39~42 正常、192.168.10.31~33,35 模擬黃燈告警情境）
- 精選現場名稱 VM（含遺忘快照、Need Consolidation、掛載 ISO、Tools 舊版、Ballooning）
- 7 個 Datastore（VMFS / NFS / Thin 超配）與 Multipath LUN 路徑降級情境
"""

from __future__ import annotations

import math
import time
from datetime import datetime, timedelta, timezone

from app.models import (
    CimcHostStatus,
    ClusterInfo,
    DatastoreMetric,
    FcHbaItem,
    GuestDiskItem,
    HardwareSensorItem,
    HostMetric,
    Md3820fDiskItem,
    Md3820fStatus,
    MultipathLunMetric,
    PollSnapshot,
    RecentTaskItem,
    SiteSummary,
    TriggeredAlarmItem,
    VmDiskConfigItem,
    VmMetric,
    VmSnapshotItem,
    utc_now_iso,
)

GB = 1024 ** 3
TB = 1024 ** 4


class VsphereDemoCollector:
    def __init__(self, site_name: str = "corp.local vSphere 6.5 (Demo)") -> None:
        self.site_name = site_name

    def collect(self) -> PollSnapshot:
        now = datetime.now(timezone.utc)
        now_iso = utc_now_iso()
        phase = time.time() / 25.0
        w1 = math.sin(phase)
        w2 = math.cos(phase * 0.7)

        # 8 台 ESXi（比照截圖：192.168.10.39~42 與 192.168.10.31~33, 35）
        host_specs = [
            ("192.168.10.39", "corp.local", "green", 16, 2200, 128, 18.5 + w1 * 3.0, 31.0 + w2 * 2.0, 142, "6.5.0", "20502893", True, 290, "主力叢集 #1"),
            ("192.168.10.40", "corp.local", "green", 16, 2200, 128, 12.4 + w2 * 2.5, 22.5 + w1 * 1.8, 142, "6.5.0", "20502893", True, 290, "主力叢集 #2"),
            ("192.168.10.41", "corp.local", "green", 16, 2200, 128, 15.8 + w1 * 2.8, 28.4 + w2 * 1.5, 118, "6.5.0", "20502893", True, 290, "主力叢集 #3"),
            ("192.168.10.42", "corp.local", "green", 16, 2200, 128, 26.2 + w2 * 4.0, 48.0 + w1 * 2.2, 118, "6.5.0", "20502893", True, 290, "主力叢集 #4（主力 DB/AP）"),
            ("192.168.10.31", "Cluster-B", "yellow", 12, 2400, 112, 14.0 + w1 * 2.0, 24.0 + w2 * 1.5, 210, "6.5.0", "13932383", True, 24, "舊叢集 #1（黃燈）"),
            ("192.168.10.32", "Cluster-B", "yellow", 12, 2400, 112, 9.5 + w2 * 1.5, 19.2 + w1 * 1.2, 210, "6.5.0", "13932383", False, 24, "舊叢集 #2（NTP 未啟）"),
            ("192.168.10.33", "Cluster-B", "yellow", 12, 2400, 112, 11.2 + w1 * 1.8, 21.0 + w2 * 1.2, 195, "6.5.0", "13932383", True, 24, "舊叢集 #3（黃燈）"),
            ("192.168.10.35", "Cluster-B", "yellow", 12, 2400, 112, 16.5 + w2 * 2.2, 27.5 + w1 * 1.5, 195, "6.5.0", "13932383", True, 11, "舊叢集 #4（憑證將到期）"),
        ]

        triggered_alarms: list[TriggeredAlarmItem] = [
            TriggeredAlarmItem(
                entity_type="host",
                entity_name="192.168.10.31",
                alarm_name="Host hardware fan / power redundancy lost",
                status="yellow",
                triggered_at=(now - timedelta(days=3)).isoformat(timespec="seconds"),
                description="電源供應器 PSU2 偵測到備援降級或未插電",
            ),
            TriggeredAlarmItem(
                entity_type="host",
                entity_name="192.168.10.32",
                alarm_name="ESXi Shell / SSH enabled on host",
                status="yellow",
                triggered_at=(now - timedelta(days=12)).isoformat(timespec="seconds"),
                description="主機 SSH 服務長期開啟且 ntpd 未執行",
            ),
            TriggeredAlarmItem(
                entity_type="host",
                entity_name="192.168.10.33",
                alarm_name="Host connection / storage path redundancy degraded",
                status="yellow",
                triggered_at=(now - timedelta(hours=18)).isoformat(timespec="seconds"),
                description="iSCSI 共享 LUN 偵測到 1 條路徑 dead，目前剩單路徑運作",
            ),
            TriggeredAlarmItem(
                entity_type="host",
                entity_name="192.168.10.35",
                alarm_name="Host certificate approaching expiration",
                status="yellow",
                triggered_at=(now - timedelta(hours=6)).isoformat(timespec="seconds"),
                description="主機 SSL 憑證剩餘 11 天到期",
            ),
        ]

        alarms_by_host: dict[str, list[TriggeredAlarmItem]] = {}
        for al in triggered_alarms:
            if al.entity_type == "host":
                alarms_by_host.setdefault(al.entity_name, []).append(al)

        hosts: list[HostMetric] = []
        for idx, (ip, cl, st, cores, mhz, ram_gb, cpu_p, ram_p, up_d, ver, bld, ntp_ok, cert_d, note) in enumerate(host_specs, 1):
            tot_mhz = cores * mhz
            used_mhz = int(tot_mhz * cpu_p / 100.0)
            mem_tot = ram_gb * GB
            mem_used = int(mem_tot * ram_p / 100.0)
            not_after = (now + timedelta(days=cert_d)).isoformat(timespec="seconds")
            hosts.append(
                HostMetric(
                    name=ip,
                    mo_id=f"host-{idx}",
                    cluster=cl,
                    datacenter="corp.local",
                    ip=ip,
                    note=note,
                    connection_state="connected",
                    power_state="poweredOn",
                    in_maintenance_mode=False,
                    overall_status=st,
                    esxi_version=ver,
                    esxi_build=bld,
                    vendor="Dell Inc." if cl == "corp.local" else "HPE",
                    hardware_model="PowerEdge R740" if cl == "corp.local" else "ProLiant DL380 Gen9",
                    cpu_model="Intel Xeon Silver 4114 @ 2.20GHz" if cl == "corp.local" else "Intel Xeon E5-2630 v4",
                    cpu_sockets=2,
                    cpu_cores=cores,
                    cpu_threads=cores * 2,
                    cpu_total_mhz=tot_mhz,
                    cpu_used_mhz=used_mhz,
                    cpu_usage_pct=round(cpu_p, 1),
                    mem_total_bytes=mem_tot,
                    mem_used_bytes=mem_used,
                    mem_usage_pct=round(ram_p, 1),
                    uptime_seconds=up_d * 86400,
                    ntp_running=ntp_ok,
                    ntp_servers=["192.168.10.1", "time.stdtime.gov.tw"],
                    nics_up=4 if cl == "corp.local" else 3,
                    nics_down=0 if cl == "corp.local" else 1,
                    cert_days_remaining=cert_d,
                    cert_not_after=not_after,
                    cert_subject=f"CN={ip}",
                    hw_warnings_count=1 if ip == "192.168.10.31" else 0,
                    hw_errors_count=0,
                    triggered_alarms=alarms_by_host.get(ip, []),
                    config_issues=(
                        [f"SSH for the host {ip} has been enabled"] if cl == "Cluster-B" else []
                    ),
                )
            )

        # 7 個 Datastore（總量約 16.16 TB，已用約 10.06 TB）
        datastores = [
            DatastoreMetric(
                name="SA3400D-iSCSI-LUN01", mo_id="ds-1", datacenter="corp.local", ds_type="VMFS",
                accessible=True, multiple_host_access=True, connected_hosts=8, total_hosts_mounted=8, vm_count=12,
                capacity_bytes=int(4.0 * TB), used_bytes=int(3.36 * TB), free_bytes=int(0.64 * TB),
                uncommitted_bytes=int(1.9 * TB), provisioned_bytes=int(5.26 * TB), usage_pct=84.0, overcommit_ratio=1.32,
                read_latency_ms=8.4, write_latency_ms=23.5,
            ),
            DatastoreMetric(
                name="SA3400D-iSCSI-LUN02", mo_id="ds-2", datacenter="corp.local", ds_type="VMFS",
                accessible=True, multiple_host_access=True, connected_hosts=8, total_hosts_mounted=8, vm_count=9,
                capacity_bytes=int(4.0 * TB), used_bytes=int(2.44 * TB), free_bytes=int(1.56 * TB),
                uncommitted_bytes=int(2.1 * TB), provisioned_bytes=int(4.54 * TB), usage_pct=61.0, overcommit_ratio=1.14,
            ),
            DatastoreMetric(
                name="NAS-NFS-PROD", mo_id="ds-3", datacenter="corp.local", ds_type="NFS",
                accessible=True, multiple_host_access=True, connected_hosts=8, total_hosts_mounted=8, vm_count=6,
                capacity_bytes=int(3.2 * TB), used_bytes=int(2.18 * TB), free_bytes=int(1.02 * TB),
                uncommitted_bytes=int(0.8 * TB), provisioned_bytes=int(2.98 * TB), usage_pct=68.1, overcommit_ratio=0.93,
            ),
            DatastoreMetric(
                name="VMFS-SSD-DB", mo_id="ds-4", datacenter="corp.local", ds_type="VMFS",
                accessible=True, multiple_host_access=True, connected_hosts=4, total_hosts_mounted=4, vm_count=5,
                capacity_bytes=int(2.0 * TB), used_bytes=int(1.22 * TB), free_bytes=int(0.78 * TB),
                uncommitted_bytes=int(3.1 * TB), provisioned_bytes=int(4.32 * TB), usage_pct=61.0, overcommit_ratio=2.16,
            ),
            DatastoreMetric(
                name="NAS-ISO-BACKUP", mo_id="ds-5", datacenter="corp.local", ds_type="NFS",
                accessible=True, multiple_host_access=True, connected_hosts=8, total_hosts_mounted=8, vm_count=2,
                capacity_bytes=int(1.8 * TB), used_bytes=int(0.56 * TB), free_bytes=int(1.24 * TB),
                uncommitted_bytes=int(0.2 * TB), provisioned_bytes=int(0.76 * TB), usage_pct=31.1, overcommit_ratio=0.42,
            ),
            DatastoreMetric(
                name="Local-ESXi39", mo_id="ds-6", datacenter="corp.local", ds_type="VMFS",
                accessible=True, multiple_host_access=False, connected_hosts=1, total_hosts_mounted=1, vm_count=1,
                capacity_bytes=int(0.58 * TB), used_bytes=int(0.16 * TB), free_bytes=int(0.42 * TB),
                uncommitted_bytes=int(0.1 * TB), provisioned_bytes=int(0.26 * TB), usage_pct=27.6, overcommit_ratio=0.45,
            ),
            DatastoreMetric(
                name="Local-ESXi42", mo_id="ds-7", datacenter="corp.local", ds_type="VMFS",
                accessible=True, multiple_host_access=False, connected_hosts=1, total_hosts_mounted=1, vm_count=1,
                capacity_bytes=int(0.58 * TB), used_bytes=int(0.14 * TB), free_bytes=int(0.44 * TB),
                uncommitted_bytes=int(0.1 * TB), provisioned_bytes=int(0.24 * TB), usage_pct=24.1, overcommit_ratio=0.41,
            ),
        ]

        # 精選代表性 VM（名稱對應截圖）
        vms = [
            VmMetric(
                mo_id="vm-101", name="DataBase (42)", host="192.168.10.42", cluster="corp.local",
                datacenter="corp.local", power_state="poweredOn", guest_os="Windows Server 2019",
                ip_addresses=["192.168.10.142"], networks=["VM Network"], cpus=8, cpu_used_mhz=5600, cpu_max_mhz=17600, cpu_usage_pct=round(31.8 + w1 * 4.5, 1),
                cpu_ready_pct=6.2, disk_read_bps=28 * 1024 * 1024, disk_write_bps=42 * 1024 * 1024,
                net_in_bps=12 * 1024 * 1024, net_out_bps=18 * 1024 * 1024,
                mem_max_bytes=32 * GB, mem_host_consumed_bytes=29 * GB, mem_guest_active_bytes=26 * GB, mem_usage_pct=81.2,
                storage_committed_bytes=680 * GB, storage_uncommitted_bytes=120 * GB, uptime_seconds=88 * 86400,
                tools_status="toolsOk", tools_running_status="guestToolsRunning",
                datastores=["VMFS-SSD-DB"], is_critical=True,
                guest_disks=[
                    GuestDiskItem(disk_path="C:\\", capacity_bytes=120 * GB, free_bytes=38 * GB, used_bytes=82 * GB, usage_pct=68.3),
                    GuestDiskItem(disk_path="D:\\", capacity_bytes=500 * GB, free_bytes=35 * GB, used_bytes=465 * GB, usage_pct=93.0),
                ],
                virtual_disks=[
                    VmDiskConfigItem(label="Hard disk 1", capacity_gb=120.0, thin_provisioned=True, datastore="VMFS-SSD-DB"),
                    VmDiskConfigItem(label="Hard disk 2", capacity_gb=500.0, thin_provisioned=False, datastore="VMFS-SSD-DB"),
                ],
                snapshots=[
                    VmSnapshotItem(
                        name="pre-sql-patch-20261201", vm_name="DataBase (42)", vm_id="vm-101",
                        host="192.168.10.42", cluster="corp.local",
                        created_at=(now - timedelta(days=17)).isoformat(timespec="seconds"),
                        age_days=17.0, quiesced=True, description="SQL 更新前快照（忘記刪除）",
                    )
                ],
            ),
            VmMetric(
                mo_id="vm-102", name="AP (42)", host="192.168.10.42", cluster="corp.local",
                datacenter="corp.local", power_state="poweredOn", guest_os="Windows Server 2019",
                ip_addresses=["192.168.10.143"], cpus=4, cpu_used_mhz=2100, cpu_max_mhz=8800, cpu_usage_pct=round(23.9 + w2 * 3.2, 1),
                mem_max_bytes=16 * GB, mem_host_consumed_bytes=13 * GB, mem_guest_active_bytes=11 * GB, mem_usage_pct=68.8,
                storage_committed_bytes=240 * GB, uptime_seconds=88 * 86400,
                tools_status="toolsOk", tools_running_status="guestToolsRunning",
                datastores=["SA3400D-iSCSI-LUN01"], is_critical=True,
            ),
            VmMetric(
                mo_id="vm-103", name="CentSrv (42)", host="192.168.10.42", cluster="corp.local",
                datacenter="corp.local", power_state="poweredOn", guest_os="CentOS 7 (64-bit)",
                ip_addresses=["192.168.10.144"], cpus=4, cpu_used_mhz=1450, cpu_max_mhz=8800, cpu_usage_pct=16.5,
                mem_max_bytes=16 * GB, mem_host_consumed_bytes=11 * GB, mem_guest_active_bytes=9 * GB, mem_usage_pct=56.2,
                storage_committed_bytes=180 * GB, uptime_seconds=112 * 86400,
                tools_status="toolsOld", tools_running_status="guestToolsRunning",
                datastores=["SA3400D-iSCSI-LUN01"], is_critical=True,
            ),
            VmMetric(
                mo_id="vm-104", name="VMware vCenter 6.5", host="192.168.10.39", cluster="corp.local",
                datacenter="corp.local", power_state="poweredOn", guest_os="VMware Photon OS (64-bit)",
                ip_addresses=["192.168.10.21"], cpus=4, cpu_used_mhz=1900, cpu_max_mhz=8800, cpu_usage_pct=21.6,
                mem_max_bytes=16 * GB, mem_host_consumed_bytes=14 * GB, mem_guest_active_bytes=12 * GB, mem_usage_pct=75.0,
                storage_committed_bytes=145 * GB, uptime_seconds=135 * 86400,
                tools_status="toolsOk", tools_running_status="guestToolsRunning",
                datastores=["SA3400D-iSCSI-LUN01"], is_critical=True,
            ),
            VmMetric(
                mo_id="vm-105", name="DemoAppBI&WEB", host="192.168.10.39", cluster="corp.local",
                datacenter="corp.local", power_state="poweredOn", guest_os="Windows Server 2016",
                ip_addresses=["192.168.10.61"], cpus=8, cpu_used_mhz=4400, cpu_max_mhz=17600, cpu_usage_pct=round(25.0 + w1 * 3.0, 1),
                mem_max_bytes=24 * GB, mem_host_consumed_bytes=21 * GB, mem_guest_active_bytes=19 * GB, mem_usage_pct=79.2,
                storage_committed_bytes=420 * GB, uptime_seconds=64 * 86400,
                tools_status="toolsOk", tools_running_status="guestToolsRunning",
                consolidation_needed=True,
                datastores=["SA3400D-iSCSI-LUN02"], is_critical=True,
            ),
            VmMetric(
                mo_id="vm-106", name="ETL-DW-Prod", host="192.168.10.41", cluster="corp.local",
                datacenter="corp.local", power_state="poweredOn", guest_os="Windows Server 2016",
                ip_addresses=["192.168.10.62"], cpus=8, cpu_used_mhz=5100, cpu_max_mhz=17600, cpu_usage_pct=29.0,
                mem_max_bytes=32 * GB, mem_host_consumed_bytes=28 * GB, mem_guest_active_bytes=25 * GB, mem_usage_pct=78.1,
                ballooned_mb=640,
                storage_committed_bytes=560 * GB, uptime_seconds=64 * 86400,
                tools_status="toolsOk", tools_running_status="guestToolsRunning",
                datastores=["SA3400D-iSCSI-LUN02"], is_critical=True,
            ),
            VmMetric(
                mo_id="vm-107", name="Web-Portal-01", host="192.168.10.40", cluster="corp.local",
                datacenter="corp.local", power_state="poweredOn", guest_os="Ubuntu Linux (64-bit)",
                ip_addresses=["192.168.10.51"], cpus=4, cpu_used_mhz=980, cpu_max_mhz=8800, cpu_usage_pct=11.1,
                mem_max_bytes=8 * GB, mem_host_consumed_bytes=5 * GB, mem_guest_active_bytes=4 * GB, mem_usage_pct=50.0,
                storage_committed_bytes=110 * GB, uptime_seconds=95 * 86400,
                tools_status="toolsOk", tools_running_status="guestToolsRunning",
                mounted_iso="[Local-ESXi42] ISO/ubuntu-22.04.iso",
                datastores=["NAS-NFS-PROD"], is_critical=True,
            ),
            VmMetric(
                mo_id="vm-108", name="VPN-Gateway-01", host="192.168.10.40", cluster="corp.local",
                datacenter="corp.local", power_state="poweredOn", guest_os="Ubuntu Linux (64-bit)",
                ip_addresses=["192.168.10.55"], cpus=2, cpu_used_mhz=420, cpu_max_mhz=4400, cpu_usage_pct=9.5,
                mem_max_bytes=4 * GB, mem_host_consumed_bytes=2 * GB, mem_guest_active_bytes=1 * GB, mem_usage_pct=35.0,
                storage_committed_bytes=45 * GB, uptime_seconds=120 * 86400,
                tools_status="toolsOk", tools_running_status="guestToolsRunning",
                datastores=["SA3400D-iSCSI-LUN01"], is_critical=True,
            ),
            VmMetric(
                mo_id="vm-109", name="Uptime-Kuma", host="192.168.10.39", cluster="corp.local",
                datacenter="corp.local", power_state="poweredOn", guest_os="Ubuntu Linux (64-bit)",
                ip_addresses=["192.168.10.88"], cpus=2, cpu_used_mhz=310, cpu_max_mhz=4400, cpu_usage_pct=7.0,
                mem_max_bytes=4 * GB, mem_host_consumed_bytes=2 * GB, mem_guest_active_bytes=1 * GB, mem_usage_pct=28.0,
                storage_committed_bytes=32 * GB, uptime_seconds=45 * 86400,
                tools_status="toolsOk", tools_running_status="guestToolsRunning",
                datastores=["NAS-NFS-PROD"], is_critical=False,
            ),
            VmMetric(
                mo_id="vm-110", name="App-Web-01", host="192.168.10.41", cluster="corp.local",
                datacenter="corp.local", power_state="poweredOn", guest_os="Ubuntu Linux (64-bit)",
                ip_addresses=["192.168.10.65"], cpus=4, cpu_used_mhz=1120, cpu_max_mhz=8800, cpu_usage_pct=12.7,
                mem_max_bytes=8 * GB, mem_host_consumed_bytes=6 * GB, mem_guest_active_bytes=5 * GB, mem_usage_pct=62.5,
                storage_committed_bytes=120 * GB, uptime_seconds=74 * 86400,
                tools_status="toolsNotRunning", tools_running_status="guestToolsNotRunning",
                datastores=["SA3400D-iSCSI-LUN02"], is_critical=True,
            ),
            VmMetric(
                mo_id="vm-111", name="Proxmox-39", host="192.168.10.39", cluster="corp.local",
                datacenter="corp.local", power_state="poweredOn", guest_os="Debian GNU/Linux 12",
                ip_addresses=["192.168.10.139"], cpus=4, cpu_used_mhz=820, cpu_max_mhz=8800, cpu_usage_pct=9.3,
                mem_max_bytes=16 * GB, mem_host_consumed_bytes=10 * GB, mem_guest_active_bytes=8 * GB, mem_usage_pct=50.0,
                storage_committed_bytes=160 * GB, uptime_seconds=30 * 86400,
                tools_status="toolsNotInstalled", tools_running_status="guestToolsNotRunning",
                datastores=["Local-ESXi39"], is_critical=False,
            ),
            VmMetric(
                mo_id="vm-112", name="CentSrv-Old", host="192.168.10.31", cluster="Cluster-B",
                datacenter="corp.local", power_state="poweredOn", guest_os="CentOS 7 (64-bit)",
                ip_addresses=["192.168.10.131"], cpus=4, cpu_used_mhz=1250, cpu_max_mhz=9600, cpu_usage_pct=13.0,
                mem_max_bytes=16 * GB, mem_host_consumed_bytes=12 * GB, mem_guest_active_bytes=9 * GB, mem_usage_pct=56.2,
                storage_committed_bytes=210 * GB, uptime_seconds=180 * 86400,
                tools_status="toolsOld", tools_running_status="guestToolsRunning",
                datastores=["SA3400D-iSCSI-LUN01"], is_critical=True,
                snapshots=[
                    VmSnapshotItem(
                        name="before-erp-upgrade", vm_name="CentSrv-Old", vm_id="vm-112",
                        host="192.168.10.31", cluster="Cluster-B",
                        created_at=(now - timedelta(days=41)).isoformat(timespec="seconds"),
                        age_days=41.0, quiesced=False, description="ERP 升級前快照（已超過 30 天）",
                    )
                ],
            ),
            VmMetric(
                mo_id="vm-113", name="Veeam One", host="192.168.10.40", cluster="corp.local",
                datacenter="corp.local", power_state="poweredOff", guest_os="Windows Server 2019",
                cpus=4, mem_max_bytes=16 * GB, storage_committed_bytes=190 * GB,
                tools_status="toolsNotRunning", tools_running_status="guestToolsNotRunning",
                datastores=["NAS-ISO-BACKUP"], is_critical=False,
            ),
        ]

        host_lookup = {h.name: h for h in hosts}
        for v in vms:
            h = host_lookup.get(v.host)
            if not h:
                continue
            if v.power_state == "poweredOn":
                h.vm_powered_on += 1
                h.allocated_vcpus += v.cpus
                h.allocated_ram_bytes += v.mem_max_bytes
            else:
                h.vm_powered_off += 1

        # Multipath LUN 範例
        multipath_luns = [
            MultipathLunMetric(
                host="192.168.10.39", cluster="corp.local", lun_id="naa.6001405a1b2c3d01",
                display_name="SYNOLOGY iSCSI Disk (LUN01)", transport="iSCSI", policy="VMW_PSP_RR",
                total_paths=2, active_paths=2, standby_paths=0, dead_paths=0, status="healthy",
            ),
            MultipathLunMetric(
                host="192.168.10.42", cluster="corp.local", lun_id="naa.6001405a1b2c3d01",
                display_name="SYNOLOGY iSCSI Disk (LUN01)", transport="iSCSI", policy="VMW_PSP_RR",
                total_paths=2, active_paths=2, standby_paths=0, dead_paths=0, status="healthy",
            ),
            MultipathLunMetric(
                host="192.168.10.33", cluster="Cluster-B", lun_id="naa.6001405a1b2c3d01",
                display_name="SYNOLOGY iSCSI Disk (LUN01)", transport="iSCSI", policy="VMW_PSP_MRU",
                total_paths=2, active_paths=1, standby_paths=0, dead_paths=1, status="degraded",
            ),
        ]

        hardware_sensors = [
            HardwareSensorItem(
                host="192.168.10.31", name="Power Supply 2 Status", sensor_type="power",
                status="yellow", reading="Redundancy Lost / AC Lost",
            )
        ]

        recent_tasks = [
            RecentTaskItem(
                key="task-101", name="VirtualMachine.createSnapshot", entity_name="DemoAppBI&WEB",
                state="error", username="veeam-backup@vsphere.local",
                started_at=(now - timedelta(hours=4)).isoformat(timespec="seconds"),
                completed_at=(now - timedelta(hours=4) + timedelta(seconds=42)).isoformat(timespec="seconds"),
                duration_seconds=42,
                error_message="An error occurred while consolidating disks: msg.snapshot.error-QUIESCINGERROR",
                is_error=True,
            ),
            RecentTaskItem(
                key="task-102", name="VirtualMachine.migrate", entity_name="AP (42)",
                state="success", username="Administrator@VSPHERE.LOCAL",
                started_at=(now - timedelta(hours=9)).isoformat(timespec="seconds"),
                completed_at=(now - timedelta(hours=9) + timedelta(seconds=18)).isoformat(timespec="seconds"),
                duration_seconds=18,
            ),
        ]

        # 彙總 Cluster
        clusters_map: dict[str, ClusterInfo] = {
            "corp.local": ClusterInfo(
                name="corp.local", datacenter="corp.local", overall_status="green",
                ha_enabled=True, drs_enabled=True, drs_behavior="fullyAutomated",
            ),
            "Cluster-B": ClusterInfo(
                name="Cluster-B", datacenter="corp.local", overall_status="yellow",
                ha_enabled=True, drs_enabled=False, drs_behavior="manual",
            ),
        }
        for h in hosts:
            ci = clusters_map[h.cluster]
            ci.hosts_total += 1
            ci.hosts_connected += 1
            ci.total_cpu_mhz += h.cpu_total_mhz
            ci.used_cpu_mhz += h.cpu_used_mhz
            ci.total_cpu_cores += h.cpu_cores
            ci.total_ram_bytes += h.mem_total_bytes
            ci.used_ram_bytes += h.mem_used_bytes
            ci.allocated_vcpus += h.allocated_vcpus
            ci.allocated_ram_bytes += h.allocated_ram_bytes
            ci.vms_powered_on += h.vm_powered_on
            ci.vms_total += h.vm_powered_on + h.vm_powered_off

        for ci in clusters_map.values():
            ci.cpu_usage_pct = round((ci.used_cpu_mhz / ci.total_cpu_mhz) * 100.0, 1)
            ci.ram_usage_pct = round((ci.used_ram_bytes / ci.total_ram_bytes) * 100.0, 1)
            ci.vcpu_overcommit_ratio = round(ci.allocated_vcpus / ci.total_cpu_cores, 2)
            ci.ram_overcommit_ratio = round(ci.allocated_ram_bytes / ci.total_ram_bytes, 2)

        tot_mhz = sum(h.cpu_total_mhz for h in hosts)
        used_mhz = sum(h.cpu_used_mhz for h in hosts)
        tot_ram = sum(h.mem_total_bytes for h in hosts)
        used_ram = sum(h.mem_used_bytes for h in hosts)
        tot_st = sum(d.capacity_bytes for d in datastores)
        used_st = sum(d.used_bytes for d in datastores)
        tot_cores = sum(h.cpu_cores for h in hosts)
        alloc_vcpus = sum(h.allocated_vcpus for h in hosts)
        alloc_ram = sum(h.allocated_ram_bytes for h in hosts)

        summary = SiteSummary(
            site_name=self.site_name,
            vcenter_host="192.168.10.21",
            vcenter_version="6.5.0",
            vcenter_build="20988749",
            vcenter_api_type="VirtualCenter",
            vcenter_cert_days_remaining=265,
            vcenter_cert_not_after=(now + timedelta(days=265)).isoformat(timespec="seconds"),
            datacenters_count=1,
            clusters_count=2,
            networks_count=3,
            hosts_total=len(hosts),
            hosts_connected=len(hosts),
            hosts_warning_or_error=sum(1 for h in hosts if h.overall_status in ("yellow", "red")),
            hosts_maintenance=0,
            vms_total=len(vms),
            vms_powered_on=sum(1 for v in vms if v.power_state == "poweredOn"),
            vms_powered_off=sum(1 for v in vms if v.power_state != "poweredOn"),
            datastores_total=len(datastores),
            datastores_accessible=len(datastores),
            total_cpu_ghz=round(tot_mhz / 1000.0, 2),
            used_cpu_ghz=round(used_mhz / 1000.0, 2),
            used_cpu_pct=round((used_mhz / tot_mhz) * 100.0, 1),
            total_cpu_cores=tot_cores,
            total_ram_bytes=tot_ram,
            used_ram_bytes=used_ram,
            used_ram_pct=round((used_ram / tot_ram) * 100.0, 1),
            allocated_vcpus=alloc_vcpus,
            vcpu_overcommit_ratio=round(alloc_vcpus / tot_cores, 2),
            allocated_ram_bytes=alloc_ram,
            ram_overcommit_ratio=round(alloc_ram / tot_ram, 2),
            total_storage_bytes=tot_st,
            used_storage_bytes=used_st,
            storage_usage_pct=round((used_st / tot_st) * 100.0, 1),
            total_snapshots=sum(len(v.snapshots) for v in vms),
            consolidation_needed_count=sum(1 for v in vms if v.consolidation_needed),
            vcenter_alarms_red=sum(1 for a in triggered_alarms if a.status == "red"),
            vcenter_alarms_yellow=sum(1 for a in triggered_alarms if a.status == "yellow"),
        )

        fc_hbas = [
            FcHbaItem(
                host="192.168.10.31", cluster="Cluster-B", device="vmhba4",
                model="QLogic ISP2672 16Gb FC", status="online", speed_gb=16,
                port_wwn="21:00:00:24:ff:11:22:31", port_type="pointToPoint",
                target_wwns=["20:22:00:aa:bb:cc:dd:01"], target_summary="Ctrl 1 Port 1 (20:22:00:aa:bb:cc:dd:01)",
            ),
            FcHbaItem(
                host="192.168.10.32", cluster="Cluster-B", device="vmhba4",
                model="QLogic ISP2672 16Gb FC", status="online", speed_gb=16,
                port_wwn="21:00:00:24:ff:11:22:32", port_type="pointToPoint",
                target_wwns=["20:12:00:aa:bb:cc:dd:01"], target_summary="Ctrl 0 Port 1 (20:12:00:aa:bb:cc:dd:01)",
            ),
        ]
        san_md3820f = Md3820fStatus(
            enabled=True,
            connected=True,
            array_name="Dell-MD3820f",
            controller_ip="192.168.100.10",
            source_host="MGMT-STATION-01",
            received_at=now_iso,
            collected_at=now_iso,
            age_seconds=12,
            health_status="optimal",
            clock_drift_seconds=-120,
            controllers=[
                {"slot": "Slot 0", "status": "Optimal", "ip": "192.168.100.10", "firmware": "08.25.14.60", "battery": "Optimal"},
                {"slot": "Slot 1", "status": "Optimal", "ip": "", "firmware": "08.25.14.60", "battery": "Optimal"},
            ],
            disks_total=12,
            disks_optimal=12,
            disks_hot_spare=1,
            disks_failed=0,
            disks=[
                Md3820fDiskItem(enclosure="0", slot="0", status="Optimal", capacity="900 GB", media_type="HDD", interface_type="SAS", product_id="ST900MM0006", role="Assigned"),
                Md3820fDiskItem(enclosure="0", slot="11", status="Optimal", capacity="900 GB", media_type="HDD", interface_type="SAS", product_id="ST900MM0006", role="Hot Spare"),
            ],
            virtual_disks_total=2,
            virtual_disks_optimal=2,
            virtual_disks_degraded=0,
        )
        cimc_hosts = [
            CimcHostStatus(
                ip="192.168.100.32", name="ESXi-32 (192.168.10.32)", esxi_host="192.168.10.32",
                reachable=True, collected_at=now_iso, model="UCSC-C220-M4S", serial="SN-UCS-DEMO02",
                firmware="3.0(3c)", power_state="on", overall_health="ok",
                psus=[{"id": "1", "presence": "equipped", "operability": "operable", "power": "on", "input_w": "120", "output_w": "105"}],
                temps={"ambient_c": "23", "front_c": "24", "rear_c": "35"},
            ),
        ]

        return PollSnapshot(
            collected_at=now_iso,
            collector_status="demo",
            active_endpoint="demo://192.168.10.21/sdk",
            summary=summary,
            clusters=list(clusters_map.values()),
            hosts=hosts,
            vms=vms,
            datastores=datastores,
            multipath_luns=multipath_luns,
            fc_hbas=fc_hbas,
            san_md3820f=san_md3820f,
            cimc_hosts=cimc_hosts,
            hardware_sensors=hardware_sensors,
            triggered_alarms=triggered_alarms,
            recent_tasks=recent_tasks,
        )
