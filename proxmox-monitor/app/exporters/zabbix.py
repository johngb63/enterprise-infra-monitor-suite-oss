"""Zabbix HTTP Agent / Low-Level Discovery (LLD) 匯出器。"""

from __future__ import annotations

from typing import Any

from app.models import PollSnapshot


def build_zabbix_lld(snapshot: PollSnapshot | None, resource_type: str = "all") -> dict[str, Any]:
    """輸出標準 Zabbix LLD JSON（`{"data": [...]}`），支援 node / vm / storage / multipath / pbs / all。"""
    if snapshot is None:
        return {"data": []}

    rows: list[dict[str, str]] = []
    if resource_type in ("all", "node"):
        for n in snapshot.nodes:
            rows.append({"{#TYPE}": "node", "{#NODE}": n.name, "{#IP}": n.ip})
    if resource_type in ("all", "vm"):
        for vm in snapshot.vms:
            if vm.template:
                continue
            rows.append(
                {
                    "{#TYPE}": vm.vm_type,
                    "{#VMID}": str(vm.vmid),
                    "{#VMNAME}": vm.name,
                    "{#NODE}": vm.node,
                }
            )
    if resource_type in ("all", "storage"):
        for st in snapshot.storages:
            rows.append(
                {
                    "{#TYPE}": "storage",
                    "{#NODE}": st.node,
                    "{#STORAGE}": st.storage,
                    "{#STTYPE}": st.storage_type,
                }
            )
    if resource_type in ("all", "multipath"):
        for lun in snapshot.multipath_luns:
            rows.append(
                {
                    "{#TYPE}": "multipath",
                    "{#NODE}": lun.node,
                    "{#ALIAS}": lun.alias,
                    "{#WWID}": lun.wwid,
                }
            )
    if resource_type in ("all", "pbs"):
        for ds in snapshot.pbs_datastores:
            rows.append({"{#TYPE}": "pbs", "{#DATASTORE}": ds.name})

    return {"data": rows}


def build_zabbix_stats(snapshot: PollSnapshot | None) -> dict[str, Any]:
    """輸出給 Zabbix HTTP Agent Dependent Items 解析的扁平化彙總 JSON。"""
    if snapshot is None:
        return {"status": "initializing"}

    c = snapshot.cluster
    return {
        "collected_at": snapshot.collected_at,
        "collector_status": snapshot.collector_status,
        "cluster": {
            "name": c.cluster_name,
            "quorate": 1 if c.quorate else 0,
            "nodes_online": c.nodes_online,
            "nodes_total": c.nodes_total,
            "used_cpu_pct": c.used_cpu_pct,
            "avg_iowait_pct": c.avg_iowait_pct,
            "used_ram_pct": c.used_ram_pct,
            "vcpu_overcommit_ratio": c.vcpu_overcommit_ratio,
            "ram_overcommit_ratio": c.ram_overcommit_ratio,
            "vms_running": c.vms_running,
            "lxc_running": c.lxc_running,
            "alerts_critical": sum(1 for a in snapshot.alerts if a.severity == "critical" and not a.muted),
            "alerts_warning": sum(1 for a in snapshot.alerts if a.severity == "warning" and not a.muted),
        },
        "nodes": {
            n.name: {
                "up": 1 if n.status == "online" else 0,
                "cpu_pct": n.cpu_usage_pct,
                "iowait_pct": n.iowait_pct,
                "ram_pct": n.mem_usage_pct,
                "swap_pct": n.swap_usage_pct,
                "load_1m": n.load_1m,
                "cert_days_remaining": n.cert_days_remaining,
                "oom_kills_24h": n.oom_kills_24h,
            }
            for n in snapshot.nodes
        },
        "vms": {
            (f"{vm.node}:{vm.vmid}" if vm.is_standalone else str(vm.vmid)): {
                "name": vm.name,
                "node": vm.node,
                "running": 1 if vm.status == "running" else 0,
                "cpu_pct": vm.cpu_usage_pct,
                "ram_pct": vm.mem_usage_pct,
                "disk_read_bps": vm.disk_read_bps,
                "disk_write_bps": vm.disk_write_bps,
                "net_in_bps": vm.net_in_bps,
                "net_out_bps": vm.net_out_bps,
                "snapshot_count": len(vm.snapshots),
            }
            for vm in snapshot.vms
            if not vm.template
        },
        "multipath": {
            f"{m.node}:{m.alias}": {
                "active_paths": m.active_paths,
                "failed_paths": m.failed_paths,
                "total_paths": m.total_paths,
                "healthy": 1 if m.status == "healthy" else 0,
            }
            for m in snapshot.multipath_luns
        },
        "lvm_thin": {
            f"{p.node}:{p.vg_name}/{p.lv_name}": {
                "data_pct": p.data_pct,
                "metadata_pct": p.metadata_pct,
            }
            for p in snapshot.lvm_thin_pools
        },
        "nfs": {
            f"{n.node}:{n.mountpoint}": {
                "responsive": 1 if n.responsive else 0,
                "latency_ms": n.latency_ms,
            }
            for n in snapshot.nfs_mounts
        },
        "pbs": {
            ds.name: {
                "usage_pct": ds.usage_pct,
                "dedup_ratio": ds.dedup_ratio,
                "verify_failed": ds.verify_failed_count,
                "snapshot_count": ds.snapshot_count,
            }
            for ds in snapshot.pbs_datastores
        },
        "backups": {
            (f"{b.node}:{b.vmid}" if any(v.node == b.node and v.vmid == b.vmid and v.is_standalone for v in snapshot.vms) else str(b.vmid)): {
                "name": b.vm_name,
                "node": b.node,
                "age_hours": b.age_hours if b.age_hours is not None else -1,
                "rpo_status": b.rpo_status,
                "verify_state": b.verify_state,
            }
            for b in snapshot.backup_coverage
        },
    }
