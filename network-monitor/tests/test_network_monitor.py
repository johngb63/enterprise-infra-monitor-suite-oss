"""network-monitor 核心單元測試（純邏輯 + API 端點）。"""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.analyzers.network_analyzer import build_summary, build_topology, evaluate_alerts_and_health
from app.collectors.snmp_collector import (
    build_port_channels,
    compute_counter_deltas,
    parse_cisco_env_sensors,
)
from app.config import AlertThresholds, NetworkAppSettings, PortChannelExpectation, SwitchTargetConfig
from app.main import create_app
from app.models import HealthSensor, InterfaceInfo, NeighborLink, NetworkSnapshot, PortChannelInfo, SwitchStatus


def test_psu_not_present_is_ignored():
    sensors = parse_cisco_env_sensors(
        psu_states={"1009": "1", "1010": "5"},
        psu_descrs={"1009": "Switch 1 - Power Supply A, Normal", "1010": "Switch 1 - Power Supply B, NotExist"},
        fan_states={"1011": "1"},
        fan_descrs={"1011": "Fan 1"},
    )
    sw = SwitchStatus(
        ip="10.0.10.254", name="core-sw-01", reachable=True, snmp_ok=True, sensors=sensors
    )
    alerts = evaluate_alerts_and_health([sw], AlertThresholds())
    assert alerts == []
    assert sw.overall_health == "ok"


def test_3750x_rps_not_exist_stays_present():
    sensors = parse_cisco_env_sensors(
        psu_states={"1060": "1", "1061": "1"},
        psu_descrs={"1060": "Sw1, PS1 Normal, RPS NotExist", "1061": "Sw1, PS2 Normal, RPS NotExist"},
        fan_states={},
        fan_descrs={},
    )
    assert all(s.present for s in sensors)


def test_not_present_port_channel_is_skipped():
    cfg = SwitchTargetConfig(ip="10.0.10.60", name="c1300")
    ifaces = [InterfaceInfo(100, "Po1", admin_status="down", oper_status="notPresent", port_role="port-channel")]
    assert build_port_channels(cfg, ifaces, []) == []


def test_psu_critical_triggers_alert():
    sensors = parse_cisco_env_sensors(
        psu_states={"1009": "3"},
        psu_descrs={"1009": "Power Supply A"},
        fan_states={},
        fan_descrs={},
    )
    sw = SwitchStatus(
        ip="10.0.10.254", name="core-sw-01", reachable=True, snmp_ok=True, sensors=sensors
    )
    alerts = evaluate_alerts_and_health([sw], AlertThresholds())
    assert len(alerts) == 1
    assert alerts[0].severity == "critical"
    assert sw.overall_health == "critical"


def test_port_channel_degraded_and_member_parsing():
    cfg = SwitchTargetConfig(
        ip="10.0.10.254",
        name="3850",
        port_channels=[PortChannelExpectation(name="Po1", expected_members=4, members=["Gi1/0/45", "Gi1/0/46", "Gi1/0/47", "Gi1/0/48"])],
    )
    ifaces = [
        InterfaceInfo(68, "Po1", admin_status="up", oper_status="up", speed_mbps=3000, port_role="port-channel", is_critical=True),
        InterfaceInfo(45, "Gi1/0/45", admin_status="up", oper_status="up", speed_mbps=1000),
        InterfaceInfo(46, "Gi1/0/46", admin_status="up", oper_status="up", speed_mbps=1000),
        InterfaceInfo(47, "Gi1/0/47", admin_status="up", oper_status="up", speed_mbps=1000),
        InterfaceInfo(48, "Gi1/0/48", admin_status="up", oper_status="down", speed_mbps=1000),
    ]
    pcs = build_port_channels(cfg, ifaces, ["68.45", "68.46", "68.47", "68.48"])
    assert len(pcs) == 1
    assert len(pcs[0].up_members) == 3
    assert pcs[0].down_members == ["Gi1/0/48"]

    sw = SwitchStatus(
        ip="10.0.10.254", name="3850", reachable=True, snmp_ok=True, interfaces=ifaces, port_channels=pcs
    )
    alerts = evaluate_alerts_and_health([sw], AlertThresholds())
    assert any(a.category == "port-channel" and a.severity == "warning" for a in alerts)


def test_access_port_down_does_not_alert_but_critical_does():
    sw = SwitchStatus(
        ip="10.0.10.60",
        name="agg-sw-a",
        reachable=True,
        snmp_ok=True,
        interfaces=[
            InterfaceInfo(10, "te1/0/10", admin_status="up", oper_status="down", speed_mbps=10000, is_critical=False, port_role="access"),
            InterfaceInfo(1, "te1/0/1", admin_status="up", oper_status="down", speed_mbps=10000, is_critical=True, port_role="critical"),
        ],
    )
    alerts = evaluate_alerts_and_health([sw], AlertThresholds())
    assert len(alerts) == 1
    assert "te1/0/1" in alerts[0].title
    assert alerts[0].severity == "critical"


def test_counter_delta_and_error_alert():
    if1 = InterfaceInfo(1, "te1/0/1", oper_status="up", speed_mbps=10000, in_octets=1_000_000, out_octets=2_000_000, in_errors=100)
    state, _ = compute_counter_deltas(None, [if1], 0.0)
    if2 = InterfaceInfo(1, "te1/0/1", oper_status="up", speed_mbps=10000, in_octets=13_500_000, out_octets=2_000_000, in_errors=108)
    _, out = compute_counter_deltas(state, [if2], 10.0)
    assert out[0].in_mbps == 10.0
    assert out[0].in_error_delta == 8

    sw = SwitchStatus(ip="10.0.10.60", name="c1300", reachable=True, snmp_ok=True, interfaces=out)
    alerts = evaluate_alerts_and_health([sw], AlertThresholds(error_delta_warn=5))
    assert any(a.category == "error" for a in alerts)


def test_topology_merges_bidirectional_port_channel():
    s1 = SwitchStatus(
        ip="10.0.10.254", name="Core", reachable=True, snmp_ok=True, role="core",
        interfaces=[
            InterfaceInfo(45, "Gi1/0/45", oper_status="up", speed_mbps=1000),
            InterfaceInfo(46, "Gi1/0/46", oper_status="up", speed_mbps=1000),
        ],
        neighbors=[
            NeighborLink("cdp", "Gi1/0/45", "Dist", "10.0.10.20", "Gi1/0/45", "WS-C3750X-48"),
            NeighborLink("cdp", "Gi1/0/46", "Dist", "10.0.10.20", "Gi1/0/46", "WS-C3750X-48"),
        ],
    )
    s2 = SwitchStatus(
        ip="10.0.10.20", name="Dist", reachable=True, snmp_ok=True, role="distribution",
        interfaces=[
            InterfaceInfo(45, "Gi1/0/45", oper_status="up", speed_mbps=1000),
            InterfaceInfo(46, "Gi1/0/46", oper_status="up", speed_mbps=1000),
        ],
        neighbors=[
            NeighborLink("cdp", "Gi1/0/45", "Core", "10.0.10.254", "Gi1/0/45", "WS-C3850-48P"),
            NeighborLink("cdp", "Gi1/0/46", "Core", "10.0.10.254", "Gi1/0/46", "WS-C3850-48P"),
        ],
    )
    nodes, edges = build_topology([s1, s2])
    assert len(nodes) == 2
    assert len(edges) == 1
    assert edges[0]["link_count"] == 2
    assert "×2" in edges[0]["label"]


def test_fastapi_demo_endpoints_and_mute(tmp_path):
    settings = NetworkAppSettings(
        site_name="Test Net",
        database_path=str(tmp_path / "net.db"),
        demo_mode=True,
    )
    app = create_app(settings)
    with TestClient(app) as client:
        assert client.get("/api/health").status_code == 200
        assert client.get("/").status_code == 200
        ov = client.get("/api/overview").json()
        assert ov["demo_mode"] is True
        assert len(ov["snapshot"]["switches"]) == 5
        assert ov["snapshot"]["summary"]["port_channels_healthy"] == 1
        assert "network_switch_up" in client.get("/metrics").text
        assert client.post("/api/alerts/mute", json={"alert_key": "net:test"}).status_code == 200
        assert client.post("/api/alerts/unmute", json={"alert_key": "net:test"}).status_code == 200
