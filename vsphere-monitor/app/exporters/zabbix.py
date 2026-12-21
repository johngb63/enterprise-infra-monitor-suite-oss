"""Zabbix HTTP Agent / Low-Level Discovery (LLD) 匯出器。"""

from __future__ import annotations

from typing import Any

from app.models import PollSnapshot


def build_zabbix_lld(snapshot: PollSnapshot | None, resource_type: str = "all") -> dict[str, Any]:
    """輸出標準 Zabbix LLD JSON（`{"data": [...]}`），支援 cluster / host / vm / datastore / multipath / all。"""
    if snapshot is None:
        return {"data": []}

    rows: list[dict[str, str]] = []
    if resource_type in ("all", "cluster"):
        for cl in snapshot.clusters:
            rows.append({"{#TYPE}": "cluster", "{#CLUSTER}": cl.name, "{#DATACENTER}": cl.datacenter})
    if resource_type in ("all", "host"):
        for h in snapshot.hosts:
            rows.append({"{#TYPE}": "host", "{#HOST}": h.name, "{#IP}": h.ip, "{#CLUSTER}": h.cluster})
    if resource_type in ("all", "vm"):
        for v in snapshot.vms:
            if v.template:
                continue
            rows.append({"{#TYPE}": "vm", "{#MOID}": v.mo_id, "{#VMNAME}": v.name, "{#HOST}": v.host, "{#CLUSTER}": v.cluster})
    if resource_type in ("all", "datastore"):
        for ds in snapshot.datastores:
            rows.append({"{#TYPE}": "datastore", "{#DATASTORE}": ds.name, "{#DSTYPE}": ds.ds_type})
    if resource_type in ("all", "multipath"):
        for lun in snapshot.multipath_luns:
            rows.append({"{#TYPE}": "multipath", "{#HOST}": lun.host, "{#LUN}": lun.lun_id, "{#NAME}": lun.display_name})

    return {"data": rows}


def build_zabbix_stats(snapshot: PollSnapshot | None) -> dict[str, Any]:
    """輸出給 Zabbix HTTP Agent Dependent Items 解析的扁平化彙總 JSON。"""
    if snapshot is None:
        return {"status": "initializing"}

    s = snapshot.summary
    return {
        "collected_at": snapshot.collected_at,
        "collector_status": snapshot.collector_status,
        "site": {
            "name": s.site_name,
            "vcenter_host": s.vcenter_host,
            "vcenter_version": s.vcenter_version,
            "vcenter_cert_days_remaining": s.vcenter_cert_days_remaining,
            "hosts_connected": s.hosts_connected,
            "hosts_total": s.hosts_total,
            "vms_powered_on": s.vms_powered_on,
            "vms_total": s.vms_total,
            "used_cpu_pct": s.used_cpu_pct,
            "used_ram_pct": s.used_ram_pct,
            "storage_usage_pct": s.storage_usage_pct,
            "total_snapshots": s.total_snapshots,
            "consolidation_needed_count": s.consolidation_needed_count,
            "alerts_critical": sum(1 for a in snapshot.alerts if a.severity == "critical" and not a.muted),
            "alerts_warning": sum(1 for a in snapshot.alerts if a.severity == "warning" and not a.muted),
        },
        "hosts": {
            h.name: {
                "connected": 1 if h.connection_state == "connected" else 0,
                "overall_status": h.overall_status,
                "cpu_pct": h.cpu_usage_pct,
                "ram_pct": h.mem_usage_pct,
                "ntp_running": 1 if h.ntp_running else 0,
                "cert_days_remaining": h.cert_days_remaining,
                "triggered_alarms": len(h.triggered_alarms),
            }
            for h in snapshot.hosts
        },
        "vms": {
            v.mo_id: {
                "name": v.name,
                "host": v.host,
                "powered_on": 1 if v.power_state == "poweredOn" else 0,
                "cpu_pct": v.cpu_usage_pct,
                "ram_pct": v.mem_usage_pct,
                "ballooned_mb": v.ballooned_mb,
                "swapped_mb": v.swapped_mb,
                "snapshot_count": len(v.snapshots),
                "consolidation_needed": 1 if v.consolidation_needed else 0,
            }
            for v in snapshot.vms
            if not v.template
        },
        "datastores": {
            ds.name: {
                "accessible": 1 if ds.accessible else 0,
                "usage_pct": ds.usage_pct,
                "overcommit_ratio": ds.overcommit_ratio,
                "days_to_full_90": ds.days_to_full_90,
            }
            for ds in snapshot.datastores
        },
        "multipath": {
            f"{m.host}:{m.lun_id}": {
                "active_paths": m.active_paths,
                "dead_paths": m.dead_paths,
                "healthy": 1 if m.status == "healthy" else 0,
            }
            for m in snapshot.multipath_luns
        },
    }
