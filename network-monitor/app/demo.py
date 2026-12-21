"""Offline demo data representing a generic enterprise Core + Distribution + 10G Aggregation topology."""

from __future__ import annotations

import random

from app.models import (
    HealthSensor,
    InterfaceInfo,
    NeighborLink,
    PortChannelInfo,
    SwitchStatus,
    utc_now_iso,
)


def build_demo_switches() -> list[SwitchStatus]:
    now = utc_now_iso()
    rng = random.Random()

    sw_core = SwitchStatus(
        ip="10.0.10.254",
        name="core-sw-01",
        sys_name="core-sw-01",
        model="WS-C3850-48P",
        firmware="03.06.05E",
        role="core",
        vendor_profile="cisco_ios",
        monitor_mode="snmp",
        note="Core L3 Switch",
        reachable=True,
        icmp_ok=True,
        icmp_rtt_ms=0.6,
        snmp_ok=True,
        uptime_seconds=8930700,
        uptime_text="103 天 8 小時 45 分",
        cpu_pct=round(4 + rng.uniform(0, 3), 1),
        mem_used_mb=178.5,
        mem_free_mb=621.5,
        mem_pct=22.3,
        max_temp_c=42.0,
        total_ports=48,
        up_ports=26,
        down_ports=22,
        last_poll_at=now,
        sensors=[
            HealthSensor("psu", "1009", "Switch 1 - Power Supply A, Normal", 1, "normal", present=True),
            HealthSensor("psu", "1010", "Switch 1 - Power Supply B, NotExist", 5, "notPresent", present=False),
            HealthSensor("fan", "1011", "Fan 1", 1, "normal", present=True),
            HealthSensor("fan", "1012", "Fan 2", 1, "normal", present=True),
            HealthSensor("fan", "1013", "Fan 3", 1, "normal", present=True),
            HealthSensor("temp", "1006", "Inlet Temp", 1, "normal", value=30.0, unit="°C"),
            HealthSensor("temp", "1007", "Outlet Temp", 1, "normal", value=38.0, unit="°C"),
            HealthSensor("temp", "1008", "Hotspot Temp", 1, "normal", value=42.0, unit="°C"),
            HealthSensor("stack", "1000", "Switch Member 1", 4, "ready"),
        ],
        svi_list=[
            InterfaceInfo(69, "Vl1", alias="Default", admin_status="up", oper_status="up", speed_mbps=1000, port_role="svi"),
            InterfaceInfo(70, "Vl10", alias="Mgmt/Server", admin_status="up", oper_status="up", speed_mbps=1000, port_role="svi"),
            InterfaceInfo(71, "Vl20", alias="VLAN20-VM", admin_status="up", oper_status="up", speed_mbps=1000, port_role="svi"),
            InterfaceInfo(72, "Vl30", alias="VLAN30-Storage", admin_status="up", oper_status="up", speed_mbps=1000, port_role="svi"),
            InterfaceInfo(73, "Vl40", alias="VLAN40-Corp", admin_status="up", oper_status="up", speed_mbps=1000, port_role="svi"),
            InterfaceInfo(74, "Vl50", alias="VLAN50-Guest", admin_status="up", oper_status="up", speed_mbps=1000, port_role="svi"),
        ],
        interfaces=[
            InterfaceInfo(68, "Po1", alias="To dist-sw-01 (4x1G)", admin_status="up", oper_status="up", speed_mbps=4000, in_mbps=312.4, out_mbps=286.8, util_pct=7.8, is_critical=True, is_uplink=True, port_role="port-channel"),
            InterfaceInfo(27, "Gi1/0/27", alias="To agg-sw-b", admin_status="up", oper_status="up", speed_mbps=1000, in_mbps=145.2, out_mbps=98.4, util_pct=14.5, is_critical=True, is_uplink=True, port_role="uplink", neighbor_label="agg-sw-b (te1/0/12)"),
            InterfaceInfo(28, "Gi1/0/28", alias="To agg-sw-a", admin_status="up", oper_status="up", speed_mbps=1000, in_mbps=182.6, out_mbps=121.0, util_pct=18.3, is_critical=True, is_uplink=True, port_role="uplink", neighbor_label="agg-sw-a (te1/0/12)"),
            InterfaceInfo(44, "Gi1/0/44", alias="To acc-sw-01", admin_status="up", oper_status="up", speed_mbps=1000, in_mbps=24.1, out_mbps=19.8, util_pct=2.4, is_critical=True, is_uplink=True, port_role="uplink", neighbor_label="acc-sw-01 (gi48)"),
            InterfaceInfo(45, "Gi1/0/45", alias="Po1 Member", admin_status="up", oper_status="up", speed_mbps=1000, in_mbps=78.1, out_mbps=72.0, util_pct=7.8, is_critical=True, is_uplink=True, port_role="uplink", neighbor_label="dist-sw-01 (Gi1/0/45)"),
            InterfaceInfo(46, "Gi1/0/46", alias="Po1 Member", admin_status="up", oper_status="up", speed_mbps=1000, in_mbps=76.5, out_mbps=70.1, util_pct=7.6, is_critical=True, is_uplink=True, port_role="uplink", neighbor_label="dist-sw-01 (Gi1/0/46)"),
            InterfaceInfo(47, "Gi1/0/47", alias="Po1 Member", admin_status="up", oper_status="up", speed_mbps=1000, in_mbps=79.0, out_mbps=71.2, util_pct=7.9, is_critical=True, is_uplink=True, port_role="uplink", neighbor_label="dist-sw-01 (Gi1/0/47)"),
            InterfaceInfo(48, "Gi1/0/48", alias="Po1 Member", admin_status="up", oper_status="up", speed_mbps=1000, in_mbps=78.8, out_mbps=73.5, util_pct=7.9, is_critical=True, is_uplink=True, port_role="uplink", neighbor_label="dist-sw-01 (Gi1/0/48)"),
        ],
        port_channels=[
            PortChannelInfo(
                name="Po1", if_index=68, oper_status="up", speed_mbps=4000,
                expected_members=4,
                members=["Gi1/0/45", "Gi1/0/46", "Gi1/0/47", "Gi1/0/48"],
                up_members=["Gi1/0/45", "Gi1/0/46", "Gi1/0/47", "Gi1/0/48"],
                in_mbps=312.4, out_mbps=286.8,
                note="Backbone trunk to dist-sw-01 (10.0.10.20)",
            )
        ],
        neighbors=[
            NeighborLink("cdp", "Gi1/0/27", "agg-sw-b", "10.0.10.61", "te1/0/12", "Cisco C1300-12XT-2X"),
            NeighborLink("cdp", "Gi1/0/28", "agg-sw-a", "10.0.10.60", "te1/0/12", "Cisco C1300-12XT-2X"),
            NeighborLink("cdp", "Gi1/0/44", "acc-sw-01", "", "gi48", "Cisco C1300-48T-4G"),
            NeighborLink("cdp", "Gi1/0/45", "dist-sw-01", "10.0.10.20", "Gi1/0/45", "cisco WS-C3750X-48"),
            NeighborLink("cdp", "Gi1/0/46", "dist-sw-01", "10.0.10.20", "Gi1/0/46", "cisco WS-C3750X-48"),
            NeighborLink("cdp", "Gi1/0/47", "dist-sw-01", "10.0.10.20", "Gi1/0/47", "cisco WS-C3750X-48"),
            NeighborLink("cdp", "Gi1/0/48", "dist-sw-01", "10.0.10.20", "Gi1/0/48", "cisco WS-C3750X-48"),
        ],
    )

    sw_dist = SwitchStatus(
        ip="10.0.10.20", name="dist-sw-01", sys_name="dist-sw-01",
        model="WS-C3750X-48", firmware="12.2(55)SE8", role="distribution",
        vendor_profile="cisco_ios", monitor_mode="snmp", note="Aggregation Switch",
        reachable=True, icmp_ok=True, icmp_rtt_ms=0.9, snmp_ok=True,
        uptime_seconds=12096000, uptime_text="140 天 0 小時 0 分",
        cpu_pct=20.0, mem_used_mb=95.2, mem_free_mb=160.8, mem_pct=37.2, max_temp_c=31.0,
        total_ports=48, up_ports=22, down_ports=26, last_poll_at=now,
        sensors=[
            HealthSensor("psu", "1060", "PSU 1", 1, "normal"),
            HealthSensor("psu", "1061", "PSU 2", 1, "normal"),
            HealthSensor("fan", "1058", "Fan 1", 1, "normal"),
            HealthSensor("fan", "1059", "Fan 2", 1, "normal"),
            HealthSensor("temp", "1006", "Chassis Temp", 1, "normal", value=31.0, unit="°C"),
            HealthSensor("stack", "1001", "Switch Member 1", 4, "ready"),
        ],
        interfaces=[
            InterfaceInfo(45, "Gi1/0/45", admin_status="up", oper_status="up", speed_mbps=1000, in_mbps=72.0, out_mbps=78.1, util_pct=7.8, is_critical=True, is_uplink=True, port_role="uplink", neighbor_label="core-sw-01 (Gi1/0/45)"),
            InterfaceInfo(46, "Gi1/0/46", admin_status="up", oper_status="up", speed_mbps=1000, in_mbps=70.1, out_mbps=76.5, util_pct=7.6, is_critical=True, is_uplink=True, port_role="uplink", neighbor_label="core-sw-01 (Gi1/0/46)"),
            InterfaceInfo(47, "Gi1/0/47", admin_status="up", oper_status="up", speed_mbps=1000, in_mbps=71.2, out_mbps=79.0, util_pct=7.9, is_critical=True, is_uplink=True, port_role="uplink", neighbor_label="core-sw-01 (Gi1/0/47)"),
            InterfaceInfo(48, "Gi1/0/48", admin_status="up", oper_status="up", speed_mbps=1000, in_mbps=73.5, out_mbps=78.8, util_pct=7.9, is_critical=True, is_uplink=True, port_role="uplink", neighbor_label="core-sw-01 (Gi1/0/48)"),
        ],
        neighbors=[
            NeighborLink("cdp", "Gi1/0/10", "access-sw-02", "10.0.10.240", "Gi1/0/1", "cisco C9200L-24T-4G"),
            NeighborLink("cdp", "Gi1/0/45", "core-sw-01", "10.0.10.254", "Gi1/0/45", "cisco WS-C3850-48P"),
            NeighborLink("cdp", "Gi1/0/46", "core-sw-01", "10.0.10.254", "Gi1/0/46", "cisco WS-C3850-48P"),
            NeighborLink("cdp", "Gi1/0/47", "core-sw-01", "10.0.10.254", "Gi1/0/47", "cisco WS-C3850-48P"),
            NeighborLink("cdp", "Gi1/0/48", "core-sw-01", "10.0.10.254", "Gi1/0/48", "cisco WS-C3850-48P"),
        ],
    )

    def make_c1300(ip: str, name: str, up_port: str, spd_list: list[tuple[str, int]], standby: bool = False) -> SwitchStatus:
        ifaces = [
            InterfaceInfo(i + 1, p, admin_status="up", oper_status="up", speed_mbps=spd,
                          in_mbps=0.0 if (standby and p != "te1/0/12") else (round(rng.uniform(40, 620), 1) if spd == 10000 else round(rng.uniform(5, 80), 1)),
                          out_mbps=0.0 if (standby and p != "te1/0/12") else (round(rng.uniform(35, 580), 1) if spd == 10000 else round(rng.uniform(5, 75), 1)),
                          is_critical=True, is_uplink=(p == "te1/0/12"),
                          port_role="uplink" if p == "te1/0/12" else "critical",
                          neighbor_label=f"core-sw-01 ({up_port})" if p == "te1/0/12" else "")
            for i, (p, spd) in enumerate(spd_list)
        ]
        for x in ifaces:
            x.util_pct = round(max(x.in_mbps, x.out_mbps) / x.speed_mbps * 100, 2)
        return SwitchStatus(
            ip=ip, name=name, sys_name=name, model="C1300-12XT-2X", firmware="v4.1.3.36",
            role="10g-agg", vendor_profile="cisco_smb", monitor_mode="snmp",
            note="10G Fabric B (Standby)" if standby else "10G Fabric A (Primary)",
            reachable=True, icmp_ok=True, icmp_rtt_ms=0.7, snmp_ok=True,
            uptime_seconds=8930700, uptime_text="103 天 8 小時 45 分",
            cpu_pct=1.0, total_ports=14, up_ports=5, down_ports=9, last_poll_at=now,
            sensors=[
                HealthSensor("psu", "67109185", "PSU 1", 1, "normal", present=True),
                HealthSensor("psu", "67109186", "PSU 2", 5, "notPresent", present=False),
                HealthSensor("fan", "67109249", "fan1_unit1", 1, "normal", present=True),
            ],
            interfaces=ifaces,
            neighbors=[NeighborLink("cdp", "te1/0/12", "core-sw-01", "10.0.10.254", up_port, "cisco WS-C3850-48P")],
        )

    sw_agg_a = make_c1300("10.0.10.60", "agg-sw-a", "Gi1/0/28", [("te1/0/1", 10000), ("te1/0/2", 1000), ("te1/0/3", 10000), ("te1/0/4", 10000), ("te1/0/12", 1000)], standby=False)
    labels_a = {
        "te1/0/1": "Proxmox pve-01 (10.0.10.31) 10G-A",
        "te1/0/2": "Server OOB iDRAC (10.0.11.31)",
        "te1/0/3": "Proxmox pve-02 (10.0.10.32) 10G-A",
        "te1/0/4": "Synology NAS Ctrl-A (10.0.10.101)",
    }
    for x in sw_agg_a.interfaces:
        x.alias = labels_a.get(x.name, x.alias)

    sw_agg_b = make_c1300("10.0.10.61", "agg-sw-b", "Gi1/0/27", [("te1/0/1", 10000), ("te1/0/2", 10000), ("te1/0/3", 1000), ("te1/0/4", 10000), ("te1/0/12", 1000)], standby=True)
    labels_b = {
        "te1/0/1": "Proxmox pve-01 (10.0.10.31) 10G-B (iSCSI)",
        "te1/0/2": "Proxmox pve-02 (10.0.10.32) 10G-B (iSCSI)",
        "te1/0/3": "Server OOB iDRAC (10.0.11.32)",
        "te1/0/4": "Synology NAS Ctrl-B (10.0.30.102)",
    }
    for x in sw_agg_b.interfaces:
        x.alias = labels_b.get(x.name, x.alias)

    sw_access = SwitchStatus(
        ip="10.0.10.240", name="access-sw-02", model="C9200L-24T-4G",
        role="access", vendor_profile="cisco_ios", monitor_mode="icmp",
        note="SNMP not yet enabled (ICMP liveness mode)",
        reachable=True, icmp_ok=True, icmp_rtt_ms=1.4, snmp_ok=False, last_poll_at=now,
    )
    return [sw_core, sw_dist, sw_agg_a, sw_agg_b, sw_access]
