"""Prometheus /metrics 指標產生器（可直接接 Grafana）。"""

from __future__ import annotations

from typing import Any

from prometheus_client import CollectorRegistry, Gauge, generate_latest

from app.models import PollSnapshot


def render_prometheus_metrics(
    snapshot: PollSnapshot | None,
    source_ip_intel: list[dict[str, Any]],
    syslog_summary: dict[str, Any],
) -> bytes:
    """根據最新快照與 Syslog 統計輸出 Prometheus Exposition Format。"""
    registry = CollectorRegistry()

    collector_up = Gauge(
        "fortiwan_collector_up",
        "FortiWAN collector status (1=ok, 0.5=degraded, 0=error)",
        ["device", "host"],
        registry=registry,
    )
    sys_uptime = Gauge("fortiwan_system_uptime_seconds", "System uptime in seconds", ["device"], registry=registry)
    sys_cpu = Gauge("fortiwan_system_cpu_usage_percent", "System CPU usage percentage", ["device"], registry=registry)
    sys_mem = Gauge("fortiwan_system_memory_usage_percent", "System memory usage percentage", ["device"], registry=registry)
    sys_disk = Gauge("fortiwan_system_disk_usage_percent", "System disk usage percentage", ["device"], registry=registry)
    sys_conns = Gauge("fortiwan_system_connections", "Current active connections", ["device"], registry=registry)
    sys_users = Gauge("fortiwan_system_active_users", "Current active LAN/DMZ user IPs", ["device"], registry=registry)
    sys_pps = Gauge("fortiwan_system_pps", "Current packets per second", ["device"], registry=registry)

    wan_up = Gauge(
        "fortiwan_wan_link_up",
        "WAN link status (1=ok, 0.5=backup, 0=failed/disabled)",
        ["device", "wan_index", "wan_name", "ipv4", "note"],
        registry=registry,
    )
    wan_in_mbps = Gauge(
        "fortiwan_wan_in_mbps",
        "WAN inbound throughput in Mbps",
        ["device", "wan_index", "wan_name"],
        registry=registry,
    )
    wan_out_mbps = Gauge(
        "fortiwan_wan_out_mbps",
        "WAN outbound throughput in Mbps",
        ["device", "wan_index", "wan_name"],
        registry=registry,
    )

    if_up = Gauge(
        "fortiwan_interface_oper_up",
        "Interface operational status (1=up, 0=down)",
        ["device", "if_index", "if_name"],
        registry=registry,
    )
    if_in_mbps = Gauge(
        "fortiwan_interface_in_mbps",
        "Interface inbound throughput in Mbps",
        ["device", "if_index", "if_name"],
        registry=registry,
    )
    if_out_mbps = Gauge(
        "fortiwan_interface_out_mbps",
        "Interface outbound throughput in Mbps",
        ["device", "if_index", "if_name"],
        registry=registry,
    )
    if_errors = Gauge(
        "fortiwan_interface_errors_total",
        "Interface cumulative error packets",
        ["device", "if_index", "if_name", "direction"],
        registry=registry,
    )

    fw_deny_24h = Gauge("fortiwan_syslog_fw_deny_24h", "Firewall DENY events in last 24h", ["device"], registry=registry)
    scanner_count = Gauge("fortiwan_suspected_scanner_ips", "Number of suspected scanner IPs", ["device"], registry=registry)
    ip_deny = Gauge(
        "fortiwan_source_ip_deny_24h",
        "Firewall DENY count per source IP in last 24h",
        ["device", "source_ip"],
        registry=registry,
    )

    device = snapshot.device_name if snapshot else "unknown"
    host = snapshot.device_host if snapshot else "unknown"

    if snapshot is None:
        collector_up.labels(device=device, host=host).set(0)
        return generate_latest(registry)

    status_val = 1.0 if snapshot.collector_status == "ok" else (0.5 if snapshot.collector_status == "degraded" else 0.0)
    collector_up.labels(device=device, host=host).set(status_val)
    sys_uptime.labels(device=device).set(snapshot.system.uptime_seconds)

    if snapshot.system.cpu_usage_pct is not None:
        sys_cpu.labels(device=device).set(snapshot.system.cpu_usage_pct)
    if snapshot.system.memory_usage_pct is not None:
        sys_mem.labels(device=device).set(snapshot.system.memory_usage_pct)
    if snapshot.system.disk_usage_pct is not None:
        sys_disk.labels(device=device).set(snapshot.system.disk_usage_pct)
    if snapshot.system.connections is not None:
        sys_conns.labels(device=device).set(snapshot.system.connections)
    if snapshot.system.active_users is not None:
        sys_users.labels(device=device).set(snapshot.system.active_users)
    if snapshot.system.pps is not None:
        sys_pps.labels(device=device).set(snapshot.system.pps)

    for w in snapshot.wan_links:
        w_val = 1.0 if w.status == "ok" else (0.5 if w.status == "backup" else 0.0)
        wan_up.labels(
            device=device,
            wan_index=str(w.wan_index),
            wan_name=w.name,
            ipv4=w.ipv4_address,
            note=w.note,
        ).set(w_val)
        wan_in_mbps.labels(device=device, wan_index=str(w.wan_index), wan_name=w.name).set(w.in_mbps)
        wan_out_mbps.labels(device=device, wan_index=str(w.wan_index), wan_name=w.name).set(w.out_mbps)

    for iface in snapshot.interfaces:
        if_up.labels(device=device, if_index=str(iface.if_index), if_name=iface.name).set(
            1.0 if iface.oper_status == "up" else 0.0
        )
        if_in_mbps.labels(device=device, if_index=str(iface.if_index), if_name=iface.name).set(iface.in_mbps)
        if_out_mbps.labels(device=device, if_index=str(iface.if_index), if_name=iface.name).set(iface.out_mbps)
        if_errors.labels(device=device, if_index=str(iface.if_index), if_name=iface.name, direction="in").set(
            iface.in_errors
        )
        if_errors.labels(device=device, if_index=str(iface.if_index), if_name=iface.name, direction="out").set(
            iface.out_errors
        )

    fw_deny_24h.labels(device=device).set(syslog_summary.get("fw_deny_24h", 0))
    scanners = [x for x in source_ip_intel if x["suspected_scanner"]]
    scanner_count.labels(device=device).set(len(scanners))
    for item in source_ip_intel[:30]:
        if item["deny_24h"] > 0:
            ip_deny.labels(device=device, source_ip=item["source_ip"]).set(item["deny_24h"])

    return generate_latest(registry)
