"""Zabbix 整合匯出器（支援 LLD 自動探索 WAN/介面與 HTTP Agent Dependent Items）。"""

from __future__ import annotations

from typing import Any

from app.models import PollSnapshot


def build_zabbix_lld(snapshot: PollSnapshot | None) -> dict[str, Any]:
    """產生 Zabbix Low-Level Discovery JSON，自動探索 WAN 線路與實體介面。"""
    if snapshot is None:
        return {"data": []}

    rows: list[dict[str, str]] = []
    for w in snapshot.wan_links:
        rows.append(
            {
                "{#ENTITY_TYPE}": "WAN",
                "{#INDEX}": str(w.wan_index),
                "{#NAME}": w.name,
                "{#IPV4}": w.ipv4_address,
                "{#NOTE}": w.note or w.name,
            }
        )
    for iface in snapshot.interfaces:
        rows.append(
            {
                "{#ENTITY_TYPE}": "IF",
                "{#INDEX}": str(iface.if_index),
                "{#NAME}": iface.name,
                "{#IPV4}": "",
                "{#NOTE}": iface.alias or iface.name,
            }
        )
    return {"data": rows}


def build_zabbix_stats(
    snapshot: PollSnapshot | None,
    source_ip_intel: list[dict[str, Any]],
    syslog_summary: dict[str, Any],
) -> dict[str, Any]:
    """產生單一 JSON 供 Zabbix HTTP Agent 主項目抓取，再由 Dependent Items 以 JSONPath 拆解。"""
    if snapshot is None:
        return {"status": "no_data", "collector_up": 0}

    wan_map = {
        str(w.wan_index): {
            "name": w.name,
            "status": w.status,
            "up": 1 if w.status == "ok" else 0,
            "ipv4": w.ipv4_address,
            "note": w.note,
            "in_mbps": w.in_mbps,
            "out_mbps": w.out_mbps,
            "total_mbps": w.total_mbps,
        }
        for w in snapshot.wan_links
    }
    if_map = {
        iface.name: {
            "if_index": iface.if_index,
            "up": 1 if iface.oper_status == "up" else 0,
            "speed_mbps": iface.speed_mbps,
            "in_mbps": iface.in_mbps,
            "out_mbps": iface.out_mbps,
            "in_errors": iface.in_errors,
            "out_errors": iface.out_errors,
        }
        for iface in snapshot.interfaces
    }

    scanners = [x["source_ip"] for x in source_ip_intel if x["suspected_scanner"]]
    return {
        "device_name": snapshot.device_name,
        "device_host": snapshot.device_host,
        "collected_at": snapshot.collected_at,
        "collector_status": snapshot.collector_status,
        "collector_up": 1 if snapshot.collector_status in {"ok", "degraded"} else 0,
        "uptime_seconds": snapshot.system.uptime_seconds,
        "cpu_usage_pct": snapshot.system.cpu_usage_pct,
        "memory_usage_pct": snapshot.system.memory_usage_pct,
        "disk_usage_pct": snapshot.system.disk_usage_pct,
        "connections": snapshot.system.connections,
        "active_users": snapshot.system.active_users,
        "pps": snapshot.system.pps,
        "wan_up_count": sum(1 for w in snapshot.wan_links if w.status == "ok"),
        "wan_total_count": len(snapshot.wan_links),
        "wan_total_in_mbps": round(sum(w.in_mbps for w in snapshot.wan_links), 2),
        "wan_total_out_mbps": round(sum(w.out_mbps for w in snapshot.wan_links), 2),
        "wan_links": wan_map,
        "interfaces": if_map,
        "fw_deny_24h": syslog_summary.get("fw_deny_24h", 0),
        "ar_route_fail_24h": syslog_summary.get("ar_route_fail_24h", 0),
        "suspected_scanner_count": len(scanners),
        "suspected_scanner_ips": scanners,
    }
