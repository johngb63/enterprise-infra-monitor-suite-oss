"""Offline demo collector simulating a 2-node Proxmox VE cluster with iSCSI, NFS, and PBS."""

from __future__ import annotations

import math
import random
import time
from datetime import datetime, timezone

from app.collectors.pve_collector import ProxmoxApiCollector
from app.models import (
    ClusterSummary,
    ClusterTaskMetric,
    DiskSmartMetric,
    IscsiSessionMetric,
    LvmThinPoolMetric,
    MultipathLunMetric,
    NfsMountMetric,
    NodeMetric,
    PbsDatastoreMetric,
    PollSnapshot,
    StorageMetric,
    VmMetric,
    VmSnapshotItem,
    utc_now_iso,
)

GB = 1024 ** 3
TB = 1024 ** 4
MB = 1024 ** 2


class ProxmoxDemoCollector:
    """無須連線真實 PVE / PBS，即可展示完整的 Proxmox VE 戰情室。"""

    def __init__(self, cluster_name: str = "demo-cluster", expected_nodes: int = 3) -> None:
        self.cluster_name = cluster_name
        self.expected_nodes = expected_nodes
        self._tick = 0

    def collect(self) -> PollSnapshot:
        self._tick += 1
        now_ts = int(time.time())
        w1 = math.sin(self._tick / 2.2)
        w2 = math.cos(self._tick / 1.7)
        jitter = lambda base, amp: round(max(0.5, base + amp * w1 + random.uniform(-amp * 0.25, amp * 0.25)), 2)

        # ── 現場兩台節點：pve 與 pve1（月底預計擴充第 3 節點） ──
        pve = NodeMetric(
            name="pve",
            status="online",
            ip="192.168.10.37",
            note="主力節點 #1（202 db-prod-01 / 203 app-prod-01 / 204 core-svc-01）",
            pve_version="pve-manager/9.1.1",
            kernel_version="Linux 6.14.8-1-pve",
            cpu_model="Intel(R) Xeon(R) Silver 4314 CPU @ 2.40GHz",
            cpu_cores=32,
            cpu_sockets=2,
            cpu_usage_pct=jitter(8.5, 3.2),
            iowait_pct=jitter(6.8, 2.5),
            load_1m=round(2.4 + w1 * 0.6, 2),
            load_5m=round(2.1 + w2 * 0.4, 2),
            load_15m=1.95,
            mem_used_bytes=int(77.7 * GB),
            mem_total_bytes=int(128 * GB),
            mem_usage_pct=60.7,
            swap_used_bytes=int(0.2 * GB),
            swap_total_bytes=int(8 * GB),
            swap_usage_pct=2.5,
            ksm_shared_bytes=int(1.8 * GB),
            rootfs_used_bytes=int(16.3 * GB),
            rootfs_total_bytes=int(100 * GB),
            rootfs_usage_pct=16.3,
            uptime_seconds=86400 * 69 + 13 * 3600 + self._tick * 30,
            cert_days_remaining=148,
            cert_not_after="2027-05-14",
            ntp_synced=True,
            ntp_offset_seconds=0.003,
            oom_kills_24h=0,
            pending_updates=3,
            corosync_links=[
                {"link_id": 0, "addr": "192.168.10.37", "connected": True},
                {"link_id": 1, "addr": "10.10.0.37", "connected": True},
            ],
            ssh_collected=True,
        )

        pve1 = NodeMetric(
            name="pve1",
            status="online",
            ip="192.168.10.36",
            note="主力節點 #2（100 dev-01 / 103 PBS）",
            pve_version="pve-manager/9.1.1",
            kernel_version="Linux 6.14.8-1-pve",
            cpu_model="Intel(R) Xeon(R) Silver 4314 CPU @ 2.40GHz",
            cpu_cores=32,
            cpu_sockets=2,
            cpu_usage_pct=jitter(5.2, 2.4),
            iowait_pct=jitter(13.4, 3.2),
            load_1m=round(1.9 + w2 * 0.5, 2),
            load_5m=1.65,
            load_15m=1.42,
            mem_used_bytes=int(58.6 * GB),
            mem_total_bytes=int(128 * GB),
            mem_usage_pct=45.8,
            swap_used_bytes=int(0.1 * GB),
            swap_total_bytes=int(8 * GB),
            swap_usage_pct=1.25,
            ksm_shared_bytes=int(1.1 * GB),
            rootfs_used_bytes=int(31.4 * GB),
            rootfs_total_bytes=int(100 * GB),
            rootfs_usage_pct=31.4,
            uptime_seconds=86400 * 82 + 10 * 3600 + self._tick * 30,
            cert_days_remaining=25,
            cert_not_after="2027-01-11",
            ntp_synced=True,
            ntp_offset_seconds=0.009,
            oom_kills_24h=0,
            pending_updates=5,
            corosync_links=[
                {"link_id": 0, "addr": "192.168.10.36", "connected": True},
                {"link_id": 1, "addr": "10.10.0.36", "connected": True},
            ],
            ssh_collected=True,
        )

        # ── 現場 7 台 VM（5 運行中、2 關機） ──
        vms = [
            VmMetric(
                vmid=202,
                name="db-prod-01",
                node="pve",
                vm_type="qemu",
                status="running",
                ha_state="",
                cpus=4,
                cpu_usage_pct=jitter(14.8, 4.5),
                mem_used_bytes=int(21.2 * GB),
                mem_max_bytes=int(32 * GB),
                mem_usage_pct=66.2,
                disk_max_bytes=int(1.2 * TB),
                disk_read_bps=round((52 + 14 * w1) * MB, 1),
                disk_write_bps=round((78 + 20 * w2) * MB, 1),
                net_in_bps=round((11.5 + 2.5 * w1) * MB, 1),
                net_out_bps=round((16.0 + 3.5 * w2) * MB, 1),
                uptime_seconds=86400 * 99 + 13 * 3600,
                tags=["prod", "sql", "critical"],
                is_critical=True,
                onboot=True,
                agent_enabled=True,
                agent_running=True,
                ip_addresses=["10.20.10.42"],
                cpu_type="x86-64-v2-AES",
                balloon_mb=0,
                snapshots=[
                    VmSnapshotItem(
                        name="pre-sql-patch",
                        vmid=202,
                        vm_name="db-prod-01",
                        node="pve",
                        snaptime=now_ts - 14 * 86400,
                        created_at=datetime.fromtimestamp(now_ts - 14 * 86400, tz=timezone.utc).strftime("%Y-%m-%d %H:%M"),
                        age_days=14.0,
                        vmstate=True,
                        description="資料庫更新前快照（忘記刪除）",
                    )
                ],
                config_warnings=["標記為關鍵 VM 但尚未加入 Cluster HA 保護"],
            ),
            VmMetric(
                vmid=203,
                name="app-prod-01",
                node="pve",
                vm_type="qemu",
                status="running",
                ha_state="",
                cpus=8,
                cpu_usage_pct=jitter(9.2, 3.0),
                mem_used_bytes=int(8.6 * GB),
                mem_max_bytes=int(32 * GB),
                mem_usage_pct=27.0,
                disk_max_bytes=int(500 * GB),
                disk_read_bps=round((14 + 4 * w2) * MB, 1),
                disk_write_bps=round((10 + 3 * w1) * MB, 1),
                net_in_bps=round((7.4 + 2.0 * w1) * MB, 1),
                net_out_bps=round((9.1 + 2.5 * w2) * MB, 1),
                uptime_seconds=86400 * 26 + 11 * 3600,
                tags=["prod", "ap"],
                is_critical=True,
                onboot=True,
                agent_enabled=True,
                agent_running=True,
                ip_addresses=["10.20.10.43"],
                cpu_type="x86-64-v2-AES",
                balloon_mb=0,
                config_warnings=["標記為關鍵 VM 但尚未加入 Cluster HA 保護"],
            ),
            VmMetric(
                vmid=204,
                name="core-svc-01",
                node="pve",
                vm_type="qemu",
                status="running",
                ha_state="",
                cpus=8,
                cpu_usage_pct=jitter(5.6, 2.0),
                mem_used_bytes=int(6.6 * GB),
                mem_max_bytes=int(24 * GB),
                mem_usage_pct=27.3,
                disk_max_bytes=int(400 * GB),
                disk_read_bps=round((7.2 + 2.0 * w1) * MB, 1),
                disk_write_bps=round((5.5 + 1.5 * w2) * MB, 1),
                net_in_bps=round((3.8 + 0.9 * w1) * MB, 1),
                net_out_bps=round((3.2 + 0.8 * w2) * MB, 1),
                uptime_seconds=86400 * 61 + 5 * 3600,
                tags=["prod"],
                is_critical=True,
                onboot=True,
                agent_enabled=True,
                agent_running=True,
                ip_addresses=["10.20.10.44"],
                cpu_type="x86-64-v2-AES",
                balloon_mb=0,
                config_warnings=[],
            ),
            VmMetric(
                vmid=100,
                name="dev-01",
                node="pve1",
                vm_type="qemu",
                status="running",
                ha_state="",
                cpus=8,
                cpu_usage_pct=jitter(12.9, 4.0),
                mem_used_bytes=0,  # 模擬現場截圖記憶體顯示 0.0%
                mem_max_bytes=int(32 * GB),
                mem_usage_pct=0.0,
                disk_max_bytes=int(500 * GB),
                disk_read_bps=round((16 + 5 * w1) * MB, 1),
                disk_write_bps=round((19 + 6 * w2) * MB, 1),
                net_in_bps=round((5.2 + 1.2 * w1) * MB, 1),
                net_out_bps=round((4.1 + 1.1 * w2) * MB, 1),
                uptime_seconds=86400 * 59 + 20 * 3600,
                tags=["dev"],
                is_critical=False,
                onboot=True,
                agent_enabled=False,
                agent_running=False,
                ip_addresses=[],
                mounted_iso="ISO:iso/virtio-win.iso",
                cpu_type="x86-64-v2-AES",
                balloon_mb=-1,
                config_warnings=[
                    "仍掛載光碟 ISO（ISO:iso/virtio-win.iso），會阻擋線上遷移 (Live Migration)",
                    "未啟用 qemu-guest-agent，PBS 備份無法執行 fs-freeze 凍結檔案系統",
                ],
            ),
            VmMetric(
                vmid=103,
                name="PBS",
                node="pve1",
                vm_type="qemu",
                status="running",
                ha_state="",
                cpus=4,
                cpu_usage_pct=jitter(3.7, 1.5),
                mem_used_bytes=int(11.7 * GB),
                mem_max_bytes=int(16 * GB),
                mem_usage_pct=73.0,
                disk_max_bytes=int(100 * GB),
                disk_read_bps=round((8.5 + 3 * w2) * MB, 1),
                disk_write_bps=round((24 + 9 * w1) * MB, 1),
                net_in_bps=round((18.0 + 5 * w2) * MB, 1),
                net_out_bps=round((2.5 + 0.8 * w1) * MB, 1),
                uptime_seconds=86400 * 62 + 10 * 3600,
                tags=["backup", "pbs"],
                is_critical=True,
                onboot=True,
                agent_enabled=True,
                agent_running=True,
                ip_addresses=["192.168.10.38"],
                cpu_type="x86-64-v2-AES",
                balloon_mb=0,
                config_warnings=[],
            ),
            VmMetric(
                vmid=206,
                name="Windows2019",
                node="pve1",
                vm_type="qemu",
                status="stopped",
                cpus=4,
                mem_max_bytes=int(16 * GB),
                disk_max_bytes=int(200 * GB),
            ),
            VmMetric(
                vmid=207,
                name="dev-01-scsi",
                node="pve1",
                vm_type="qemu",
                status="stopped",
                cpus=8,
                mem_max_bytes=int(32 * GB),
                disk_max_bytes=int(500 * GB),
            ),
        ]

        # ── Demo 儲存池（含 sas-ssd、vg-iscsi、pbs、nfs-shared、ISO） ──
        storages: list[StorageMetric] = []
        for nd in ("pve", "pve1"):
            storages.extend(
                [
                    StorageMetric(storage="sas-ssd", node=nd, storage_type="lvm", shared=True, status="available", active=True, content="images,rootdir", used_bytes=int(3.41 * TB), total_bytes=int(4.0 * TB), avail_bytes=int(0.59 * TB), usage_pct=85.3),
                    StorageMetric(storage="vg-iscsi", node=nd, storage_type="lvm", shared=True, status="available", active=True, content="images,rootdir", used_bytes=int(3.12 * TB), total_bytes=int(8.0 * TB), avail_bytes=int(4.88 * TB), usage_pct=39.0),
                    StorageMetric(storage="corp-iscsi", node=nd, storage_type="iscsi", shared=True, status="available", active=True, content="none", used_bytes=0, total_bytes=0, avail_bytes=0, usage_pct=0.0),
                    StorageMetric(storage="sas-ssd-iscsi", node=nd, storage_type="iscsi", shared=True, status="available", active=True, content="none", used_bytes=0, total_bytes=0, avail_bytes=0, usage_pct=0.0),
                    StorageMetric(storage="nfs-shared", node=nd, storage_type="nfs", shared=True, status="available", active=True, content="images,iso,backup", used_bytes=int(0.496 * TB), total_bytes=int(4.0 * TB), avail_bytes=int(3.504 * TB), usage_pct=12.4, nfs_latency_ms=round(11.2 + abs(w1) * 4.5, 1), nfs_mount_ok=True),
                    StorageMetric(storage="ISO", node=nd, storage_type="nfs", shared=True, status="available", active=True, content="iso,vztmpl", used_bytes=int(44 * GB), total_bytes=int(2.0 * TB), avail_bytes=int(1.95 * TB), usage_pct=2.2, nfs_latency_ms=round(8.4 + abs(w2) * 3.0, 1), nfs_mount_ok=True),
                    StorageMetric(storage="pbs", node=nd, storage_type="pbs", shared=True, status="available", active=True, content="backup", used_bytes=int(6.28 * TB), total_bytes=int(10.0 * TB), avail_bytes=int(3.72 * TB), usage_pct=62.8),
                    StorageMetric(storage="esxi40", node=nd, storage_type="esxi", shared=True, status="available", active=True, content="import", used_bytes=0, total_bytes=0, avail_bytes=0, usage_pct=0.0),
                    StorageMetric(storage="esxi42", node=nd, storage_type="esxi", shared=True, status="available", active=True, content="import", used_bytes=0, total_bytes=0, avail_bytes=0, usage_pct=0.0),
                ]
            )
        storages.extend(
            [
                StorageMetric(storage="local", node="pve", storage_type="dir", shared=False, status="available", active=True, content="iso,vztmpl,backup", used_bytes=int(16.3 * GB), total_bytes=int(100 * GB), avail_bytes=int(83.7 * GB), usage_pct=16.3),
                StorageMetric(storage="local-lvm", node="pve", storage_type="lvmthin", shared=False, status="available", active=True, content="images,rootdir", used_bytes=0, total_bytes=int(360 * GB), avail_bytes=int(360 * GB), usage_pct=0.0),
                StorageMetric(storage="local", node="pve1", storage_type="dir", shared=False, status="available", active=True, content="iso,vztmpl,backup", used_bytes=int(31.4 * GB), total_bytes=int(100 * GB), avail_bytes=int(68.6 * GB), usage_pct=31.4),
                StorageMetric(storage="local-lvm", node="pve1", storage_type="lvmthin", shared=False, status="available", active=True, content="images,rootdir", used_bytes=int(80.3 * GB), total_bytes=int(360 * GB), avail_bytes=int(279.7 * GB), usage_pct=22.3),
            ]
        )

        disks = [
            DiskSmartMetric(node="pve", devpath="/dev/nvme0n1", model="INTEL SSDPF2KX019TZ", serial="PHAC1234001", disk_type="nvme", size_bytes=int(1.92 * TB), health="PASSED", wearout_pct=11.0, temperature_c=36.0, used_by="LVM"),
            DiskSmartMetric(node="pve1", devpath="/dev/nvme0n1", model="INTEL SSDPF2KX019TZ", serial="PHAC2234001", disk_type="nvme", size_bytes=int(1.92 * TB), health="PASSED", wearout_pct=16.0, temperature_c=38.0, used_by="LVM"),
            DiskSmartMetric(node="pve1", devpath="/dev/sda", model="SAMSUNG MZ7L3480HCHQ", serial="S64GNE0R881", disk_type="ssd", size_bytes=int(480 * GB), health="PASSED", wearout_pct=82.0, temperature_c=34.0, used_by="Boot/Root"),
        ]

        multipath_luns = [
            MultipathLunMetric(
                node="pve",
                alias="sa3400d-sas-ssd",
                wwid="36001405a1b2c3d4e5f6000000000001",
                vendor_product="SYNOLOGY,Storage",
                size_str="4.0T",
                total_paths=4,
                active_paths=4,
                failed_paths=0,
                status="healthy",
                paths=[
                    {"hctl": "3:0:0:1", "device": "sdb", "dm_state": "active", "chk_state": "ready", "op_status": "running", "healthy": True},
                    {"hctl": "4:0:0:1", "device": "sdc", "dm_state": "active", "chk_state": "ready", "op_status": "running", "healthy": True},
                    {"hctl": "5:0:0:1", "device": "sdd", "dm_state": "active", "chk_state": "ghost", "op_status": "running", "healthy": True},
                    {"hctl": "6:0:0:1", "device": "sde", "dm_state": "active", "chk_state": "ghost", "op_status": "running", "healthy": True},
                ],
            ),
            MultipathLunMetric(
                node="pve1",
                alias="sa3400d-sas-ssd",
                wwid="36001405a1b2c3d4e5f6000000000001",
                vendor_product="SYNOLOGY,Storage",
                size_str="4.0T",
                total_paths=4,
                active_paths=3,
                failed_paths=1,
                status="degraded",
                paths=[
                    {"hctl": "3:0:0:1", "device": "sdb", "dm_state": "active", "chk_state": "ready", "op_status": "running", "healthy": True},
                    {"hctl": "4:0:0:1", "device": "sdc", "dm_state": "failed", "chk_state": "faulty", "op_status": "offline", "healthy": False},
                    {"hctl": "5:0:0:1", "device": "sdd", "dm_state": "active", "chk_state": "ghost", "op_status": "running", "healthy": True},
                    {"hctl": "6:0:0:1", "device": "sde", "dm_state": "active", "chk_state": "ghost", "op_status": "running", "healthy": True},
                ],
            ),
        ]

        iscsi_sessions = [
            IscsiSessionMetric(node="pve", portal="10.1.10.101:3260", target_iqn="iqn.2000-01.com.synology:SA3400D.sas-ssd", session_id="1"),
            IscsiSessionMetric(node="pve", portal="10.1.10.102:3260", target_iqn="iqn.2000-01.com.synology:SA3400D.corp-iscsi", session_id="2"),
            IscsiSessionMetric(node="pve1", portal="10.1.10.101:3260", target_iqn="iqn.2000-01.com.synology:SA3400D.sas-ssd", session_id="1"),
            IscsiSessionMetric(node="pve1", portal="10.1.10.102:3260", target_iqn="iqn.2000-01.com.synology:SA3400D.corp-iscsi", session_id="2"),
        ]

        lvm_thin_pools = [
            LvmThinPoolMetric(node="pve", vg_name="pve", lv_name="data", size_bytes=int(360 * GB), data_pct=0.0, metadata_pct=4.5),
            LvmThinPoolMetric(node="pve1", vg_name="pve", lv_name="data", size_bytes=int(360 * GB), data_pct=22.3, metadata_pct=71.2),
        ]

        nfs_mounts = [
            NfsMountMetric(node="pve", source="192.168.10.101:/volume1/nfs-shared", mountpoint="/mnt/pve/nfs-shared", fstype="nfs4", responsive=True, latency_ms=round(11.2 + abs(w1) * 4.0, 1), usage_pct=12.4),
            NfsMountMetric(node="pve1", source="192.168.10.101:/volume1/nfs-shared", mountpoint="/mnt/pve/nfs-shared", fstype="nfs4", responsive=True, latency_ms=round(14.8 + abs(w2) * 4.5, 1), usage_pct=12.4),
        ]

        pbs_datastores = [
            PbsDatastoreMetric(
                name="pbs",
                total_bytes=int(10.0 * TB),
                used_bytes=int(6.28 * TB),
                avail_bytes=int(3.72 * TB),
                usage_pct=62.8,
                dedup_ratio=5.86,
                gc_last_status="OK",
                gc_last_run=datetime.fromtimestamp(now_ts - 16 * 3600, tz=timezone.utc).isoformat(timespec="seconds"),
                gc_removed_bytes=int(192 * GB),
                verify_ok_count=68,
                verify_failed_count=0,
                snapshot_count=68,
            )
        ]

        pbs_raw_backups = [
            {"datastore": "pbs", "backup_type": "vm", "backup_id": "202", "backup_time": now_ts - 5 * 3600, "size_bytes": int(780 * GB), "verify_state": "ok"},
            {"datastore": "pbs", "backup_type": "vm", "backup_id": "203", "backup_time": now_ts - 5 * 3600, "size_bytes": int(215 * GB), "verify_state": "ok"},
            {"datastore": "pbs", "backup_type": "vm", "backup_id": "204", "backup_time": now_ts - 6 * 3600, "size_bytes": int(180 * GB), "verify_state": "ok"},
            # 100 dev-01 刻意設為無備份紀錄以示範裸奔偵測；103 PBS 會自動套用排除規則不誤報
        ]

        tasks = [
            ClusterTaskMetric(
                upid="UPID:pve1:0001A2B3:00001001:67601000:vzdump:100:root@pam:",
                node="pve1",
                task_type="vzdump",
                vmid="100",
                user="root@pam",
                status="ERROR: VM 100 qmp command 'guest-fsfreeze-freeze' failed - guest agent is not running",
                starttime=now_ts - 6 * 3600,
                endtime=now_ts - 6 * 3600 + 35,
                duration_seconds=35,
                started_at=datetime.fromtimestamp(now_ts - 6 * 3600, tz=timezone.utc).isoformat(timespec="seconds"),
                is_error=True,
            ),
            ClusterTaskMetric(
                upid="UPID:pve:0001A110:00000900:67600800:vzdump:202:root@pam:",
                node="pve",
                task_type="vzdump",
                vmid="202",
                user="root@pam",
                status="OK",
                starttime=now_ts - 5 * 3600 - 390,
                endtime=now_ts - 5 * 3600,
                duration_seconds=390,
                started_at=datetime.fromtimestamp(now_ts - 5 * 3600 - 390, tz=timezone.utc).isoformat(timespec="seconds"),
                is_error=False,
            ),
        ]

        summary = ClusterSummary(
            cluster_name=self.cluster_name,
            quorate=True,
            expected_nodes=self.expected_nodes,
            ha_manager_status="master: pve (active)",
        )
        nodes = [pve, pve1]
        ProxmoxApiCollector._summarize_cluster(summary, nodes, vms)

        return PollSnapshot(
            collected_at=utc_now_iso(),
            collector_status="demo",
            active_endpoint="demo://192.168.10.37:8006",
            cluster=summary,
            nodes=nodes,
            vms=vms,
            storages=storages,
            disks=disks,
            multipath_luns=multipath_luns,
            iscsi_sessions=iscsi_sessions,
            lvm_thin_pools=lvm_thin_pools,
            nfs_mounts=nfs_mounts,
            tasks=tasks,
            pbs_enabled=True,
            pbs_status="demo",
            pbs_datastores=pbs_datastores,
            pbs_raw_backups=pbs_raw_backups,
        )
