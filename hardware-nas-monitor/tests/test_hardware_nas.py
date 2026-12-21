"""通用 Redfish (Dell iDRAC / Fujitsu iRMC) 與 Synology NAS 監控自動化測試。"""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.collectors.redfish_collector import parse_redfish_drive, parse_redfish_volume
from app.collectors.synology_collector import parse_synology_snmp, parse_synology_storage
from app.config import HardwareAppSettings, SynologyTarget
from app.main import create_app, evaluate_hardware_alerts
from app.models import HardwareSnapshot, utc_now_iso


def test_redfish_drive_and_volume_parsers() -> None:
    d_bad = parse_redfish_drive(
        {
            "Id": "Disk.Bay.1",
            "Name": "Physical Disk 0:1:1",
            "Status": {"Health": "Critical", "State": "Enabled"},
            "CapacityBytes": 600_000_000_000,
            "MediaType": "HDD",
            "Protocol": "SAS",
            "Model": "ST600MM0006",
            "FailurePredicted": True,
        }
    )
    assert d_bad["health"] == "critical"
    assert d_bad["capacity_gb"] == 600.0
    assert d_bad["failure_predicted"] is True

    vol = parse_redfish_volume(
        {
            "Id": "VD0",
            "Name": "RAID6-Data",
            "RAIDType": "RAID6",
            "CapacityBytes": 2_400_000_000_000,
            "Status": {"Health": "Warning", "State": "Enabled"},
        }
    )
    assert vol["health"] == "warning"
    assert vol["raid_type"] == "RAID6"


def test_synology_parser_and_alerts() -> None:
    tgt = SynologyTarget(ip="10.0.0.101", name="SA3400D")
    nas = parse_synology_storage(
        tgt,
        sys_data={"model": "SA3400D", "serial": "SN123", "firmware_ver": "DSM 7.2", "sys_temp": 36},
        util_data={"cpu": {"user_load": 10, "system_load": 5}, "memory": {"real_usage": 42}},
        storage_data={
            "storagePools": [{"id": "pool_1", "raidType": "raid_6", "status": "degraded", "size": {"total": 10 * 1024**4, "used": 8 * 1024**4}}],
            "volumes": [{"id": "volume_1", "display_name": "Volume 1", "fs_type": "btrfs", "status": "normal", "size": {"total": 10 * 1024**4, "used": 9.3 * 1024**4}}],
            "disks": [{"id": "sda", "name": "Drive 1", "status": "crashed", "smart_status": "failing", "temp": 59, "model": "HAT5300", "size_total": 4 * 1000**4, "exceed_bad_sector_thr": True}],
        },
    )
    assert nas.overall_health == "critical"
    assert nas.cpu_pct == 15.0
    assert len(nas.issues) >= 2

    snap = HardwareSnapshot(collected_at=utc_now_iso(), nas_hosts=[nas])
    alerts = evaluate_hardware_alerts(snap, HardwareAppSettings())
    keys = {a.alert_key for a in alerts}
    assert "nas:health:10.0.0.101" in keys
    assert "nas:vol:10.0.0.101:volume_1" in keys
    assert "nas:temp:10.0.0.101:sda" in keys


def test_fastapi_demo_and_mute() -> None:
    settings = HardwareAppSettings(demo_mode=True, auth_enabled=False)
    app = create_app(settings)
    with TestClient(app) as client:
        assert client.get("/api/health").status_code == 200
        assert client.get("/").status_code == 200
        ov = client.get("/api/overview").json()
        assert len(ov["snapshot"]["redfish_hosts"]) == 2
        assert len(ov["snapshot"]["nas_hosts"]) == 1
        assert "infra_nas_volume_usage_percent" in client.get("/metrics").text


def test_synology_snmp_parser() -> None:
    tgt = SynologyTarget(ip="10.0.0.101", name="SA3400D", mode="snmp")
    oids = {
        "1.3.6.1.4.1.6574.1.1.0": "1",
        "1.3.6.1.4.1.6574.1.2.0": "36",
        "1.3.6.1.4.1.6574.1.3.0": "1",
        "1.3.6.1.4.1.6574.1.4.1.0": "1",
        "1.3.6.1.4.1.6574.1.4.2.0": "1",
        "1.3.6.1.4.1.6574.1.5.1.0": "SA3400D",
        "1.3.6.1.4.1.6574.1.5.2.0": "SN-DEMO",
        "1.3.6.1.4.1.6574.1.5.3.0": "DSM 7.3",
        "1.3.6.1.4.1.6574.2.1.1.12.0": "Drive 1",
        "1.3.6.1.4.1.6574.2.1.1.3.0": "HAS5310-20T",
        "1.3.6.1.4.1.6574.2.1.1.4.0": "SAS",
        "1.3.6.1.4.1.6574.2.1.1.5.0": "1",
        "1.3.6.1.4.1.6574.2.1.1.6.0": "34",
        "1.3.6.1.4.1.6574.2.1.1.10.0": "0",
        "1.3.6.1.4.1.6574.2.1.1.13.0": "1",
        "1.3.6.1.4.1.6574.3.1.1.2.0": "Storage Pool 1",
        "1.3.6.1.4.1.6574.3.1.1.3.0": "1",
        "1.3.6.1.4.1.6574.3.1.1.4.0": str(5 * 1024**4),
        "1.3.6.1.4.1.6574.3.1.1.5.0": str(10 * 1024**4),
        "1.3.6.1.4.1.6574.3.1.1.2.1": "Volume 1",
        "1.3.6.1.4.1.6574.3.1.1.3.1": "1",
        "1.3.6.1.4.1.6574.3.1.1.4.1": str(1 * 1024**4),
        "1.3.6.1.4.1.6574.3.1.1.5.1": str(5 * 1024**4),
    }
    nas = parse_synology_snmp(tgt, oids)
    assert nas.overall_health == "ok"
    assert nas.model == "SA3400D"
    assert nas.sys_temp_c == 36
    assert len(nas.disks) == 1 and nas.disks[0]["temp_c"] == 34
    assert len(nas.pools) == 1 and nas.pools[0]["usage_pct"] == 50.0
    assert len(nas.volumes) == 1 and nas.volumes[0]["usage_pct"] == 80.0
