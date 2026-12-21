"""VMware vSphere 6.5+ 監控系統自動化測試（採集模擬、分析器、儲存、Teams SSRF、API 與匯出）。"""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.analyzers.vsphere_analyzer import analyze_snapshot
from app.collectors.cimc_collector import parse_cimc_classes
from app.collectors.demo_collector import VsphereDemoCollector
from app.collectors.md3820f_parser import parse_md3820f_payload
from app.config import AppSettings, CimcHostConfig, Md3820fConfig, WebAuthConfig, load_config
from app.exporters.prometheus import render_prometheus_metrics
from app.exporters.zabbix import build_zabbix_lld, build_zabbix_stats
from app.main import create_app
from app.notifiers.teams import validate_teams_webhook_url
from app.storage import Storage


def test_demo_collector_and_analyzer(tmp_path: Path) -> None:
    settings = load_config(demo_override=True)
    settings.database_path = str(tmp_path / "test.db")
    storage = Storage(settings.database_path)

    snap = VsphereDemoCollector().collect()
    storage.seed_demo_history(snap)
    analyze_snapshot(snap, settings, storage)

    assert snap.summary.hosts_total == 8
    assert snap.summary.clusters_count == 2
    assert snap.summary.datastores_total == 7
    assert len(snap.failover_simulation) == 8
    assert len(snap.health_checklist) >= 5
    # Demo 情境應檢出憑證快到期、Need Consolidation、過期快照、Multipath 降級、NTP 未啟與黃燈主機
    alert_keys = {a.alert_key for a in snap.alerts}
    assert any(k.startswith("cert:host:192.168.10.35") for k in alert_keys)
    assert any(k.startswith("vm:consolidate:") for k in alert_keys)
    assert any(k.startswith("vm:snap:") for k in alert_keys)
    assert any(k.startswith("mp:192.168.10.33:") for k in alert_keys)
    assert any(k == "host:ntp:192.168.10.32" for k in alert_keys)
    # Host 黃燈告警應納入 configIssue 詳細說明
    h32_alert = next(a for a in snap.alerts if a.alert_key == "host:status_yellow:192.168.10.32")
    assert "SSH for the host 192.168.10.32 has been enabled" in h32_alert.message
    # 新版深度指標告警：Guest Disk (D:\ 93%)、CPU Ready (6.2%)、Datastore Latency (23.5ms)
    assert any(k.startswith("vm:gdisk:vm-101:") for k in alert_keys)
    assert "vm:cpuready:vm-101" in alert_keys
    assert "ds:latency:SA3400D-iSCSI-LUN01" in alert_keys
    # 閒置空間稽核與遷移清冊
    assert snap.waste_audit["powered_off_count"] >= 1
    assert len(snap.waste_audit["datastore_breakdown"]) == 7
    assert len(snap.migration_plan) >= 10
    # Datastore 空間趨勢預測應有結果
    assert any(ds.days_to_full_90 is not None for ds in snap.datastores)


def test_teams_webhook_ssrf_validation() -> None:
    ok1, _ = validate_teams_webhook_url("https://prod-01.westus.logic.azure.com:443/workflows/abc")
    ok2, _ = validate_teams_webhook_url("https://contoso.webhook.office.com/webhookb2/xyz")
    ok3, _ = validate_teams_webhook_url("https://default.environment.api.powerplatform.com/powerautomate/flows/1")
    bad1, _ = validate_teams_webhook_url("http://contoso.webhook.office.com/webhookb2/xyz")
    bad2, _ = validate_teams_webhook_url("https://169.254.169.254/latest/meta-data/")
    bad3, _ = validate_teams_webhook_url("https://evil.example.com/hook")

    assert ok1 and ok2 and ok3
    assert not bad1 and not bad2 and not bad3


def test_exporters_prometheus_and_zabbix(tmp_path: Path) -> None:
    settings = load_config(demo_override=True)
    snap = VsphereDemoCollector().collect()
    analyze_snapshot(snap, settings, Storage(tmp_path / "exp.db"))

    prom_text = render_prometheus_metrics(snap).decode("utf-8")
    assert "vsphere_site_hosts_total" in prom_text
    assert "vsphere_host_cert_days_remaining" in prom_text
    assert "vsphere_vm_consolidation_needed" in prom_text
    assert "vsphere_multipath_dead_paths" in prom_text

    lld_all = build_zabbix_lld(snap, "all")
    assert len(lld_all["data"]) > 10
    lld_mp = build_zabbix_lld(snap, "multipath")
    assert len(lld_mp["data"]) == len(snap.multipath_luns)

    stats = build_zabbix_stats(snap)
    assert stats["site"]["hosts_total"] == 8
    assert "192.168.10.39" in stats["hosts"]
    assert "SA3400D-iSCSI-LUN01" in stats["datastores"]


def test_fastapi_endpoints_and_mute_flow(tmp_path: Path) -> None:
    settings = AppSettings(demo_mode=True, database_path=str(tmp_path / "api.db"))
    app = create_app(settings)

    with TestClient(app) as client:
        r_health = client.get("/api/health")
        assert r_health.status_code == 200
        assert r_health.json()["demo_mode"] is True

        r_idx = client.get("/")
        assert r_idx.status_code == 200
        assert "VMware vSphere" in r_idx.text
        assert r_idx.headers["X-Frame-Options"] == "DENY"

        r_ov = client.get("/api/overview?hours=24")
        assert r_ov.status_code == 200
        ov = r_ov.json()
        assert ov["snapshot"]["summary"]["hosts_total"] == 8
        assert len(ov["site_trend"]) >= 10
        assert any(l["id"] == "vsphere" for l in ov["portal_links"])

        first_alert = ov["snapshot"]["alerts"][0]["alert_key"]
        r_mute = client.post("/api/alerts/mute", json={"alert_key": first_alert, "duration_hours": 24})
        assert r_mute.status_code == 200
        ov2 = client.get("/api/overview").json()
        assert first_alert in ov2["muted_alerts"]

        r_unmute = client.post("/api/alerts/unmute", json={"alert_key": first_alert})
        assert r_unmute.status_code == 200

        assert client.get("/api/hosts/192.168.10.39/trend").status_code == 200
        assert client.get("/api/vms/vm-101/trend").status_code == 200
        assert client.get("/api/export/vms.csv").status_code == 200
        assert client.get("/api/export/migration.csv").status_code == 200
        assert client.get("/api/export/snapshots.csv").status_code == 200
        assert client.get("/api/export/alerts.csv").status_code == 200
        assert client.get("/metrics").status_code == 200
        assert client.get("/api/zabbix/lld").status_code == 200
        assert client.get("/api/zabbix/stats").status_code == 200


def test_web_auth_login_and_cookie(tmp_path: Path) -> None:
    settings = AppSettings(
        demo_mode=True,
        database_path=str(tmp_path / "auth.db"),
        web_auth=WebAuthConfig(enabled=True, username="admin", password="s3cret-password"),
    )
    app = create_app(settings)

    with TestClient(app) as client:
        # 未登入存取 API 應 401
        assert client.get("/api/overview").status_code == 401
        # 錯誤密碼登入失敗
        bad = client.post("/login", data={"username": "admin", "password": "wrong"}, headers={"Accept": "application/json"})
        assert bad.status_code == 401
        # 正確密碼登入並取得 session cookie
        good = client.post("/login", data={"username": "admin", "password": "s3cret-password"}, headers={"Accept": "application/json"})
        assert good.status_code == 200
        assert good.json()["ok"] is True
        # 登入後可存取 overview
        assert client.get("/api/overview").status_code == 200


def test_md3820f_parser_and_ingest_api(tmp_path: Path) -> None:
    sample_health = """
The RAID controller module clocks in the storage array are out of synchronization with the storage management station.
RAID Controller Module in Slot 0: Sat Dec 19 06:52:08 CST 2026
RAID Controller Module in Slot 1: Sat Dec 19 06:52:07 CST 2026
Storage Management Station: Sat Dec 19 07:14:48 CST 2026

Storage array health status = optimal.
Script execution complete.
"""
    sample_summary = """
CONTROLLERS
RAID Controller Module in Slot 0
Status: Optimal
IPv4 address: 192.168.100.10
Firmware version: 08.25.14.60
Battery status: Optimal

Total physical disks: 12
Hot spares: 1
Total virtual disks: 2
"""
    sample_disks = """
Physical Disk at Enclosure 0, Slot 0
Status: Optimal
Raw capacity: 900.0 GB
Media type: Hard Disk Drive
Interface type: SAS
Product ID: ST900MM0006
Mode: Assigned

Physical Disk at Enclosure 0, Slot 1
Status: Failed
Raw capacity: 900.0 GB
Media type: Hard Disk Drive
Interface type: SAS
Product ID: ST900MM0006
Mode: Assigned
"""
    parsed = parse_md3820f_payload(
        {
            "array_name": "Dell-MD3820f",
            "controller_ip": "192.168.100.10",
            "source_host": "MGMT-STATION-01",
            "health_raw": sample_health,
            "summary_raw": sample_summary,
            "disks_raw": sample_disks,
        }
    )
    assert parsed.connected is True
    assert parsed.health_status == "optimal"
    assert parsed.clock_drift_seconds is not None and abs(parsed.clock_drift_seconds) > 1300
    assert parsed.disks_total == 2
    assert parsed.disks_failed == 1
    assert len(parsed.controllers) == 1 and parsed.controllers[0]["ip"] == "192.168.100.10"

    # 測試真實 Dell MD3820f (08.25.11.60) show storageArray summary; 格式
    real_md3820f_summary = """
   Chassis Serial Number:                     SN-SAN-DEMO01
   Disk groups:                                1
      RAID 6 Disk Groups: 1  Virtual Disks: 1
   Standard Virtual Disks (Used/Allowed):      1 / 512
   HARDWARE SUMMARY
   Enclosures:                                  1
      System configured to use batteries:       Yes
   RAID Controller Modules:                     2
      Consistency mode:                         Duplex (dual RAID controller modules)
   Physical Disks:                              11
      Total hot spare physical disks:           1
         Standby:                               1
         In use:                                0
   RAID Controller Modules
      Location:                 Enclosure 0, Slot 0
      Current Package Version:  08.25.11.60
      Location:                 Enclosure 0, Slot 1
      Current Package Version:  08.25.11.60
   Power Supplies
      Location:                 Enclosure 0 Left
      Firmware Version:         01.00.05
      Location:                 Enclosure 0 Right
      Firmware Version:         01.00.05
   Physical Disk
      Enclosure 0, Slot 0          HGST              HUC156060CSS204      Serial Attached SCSI (SAS)     553.412 GB
      Enclosure 0, Slot 10         HGST              HUC156060CSS204      Serial Attached SCSI (SAS)     558.412 GB
"""
    real_parsed = parse_md3820f_payload({"health_raw": sample_health, "summary_raw": real_md3820f_summary})
    assert real_parsed.health_status == "optimal"
    assert len(real_parsed.controllers) == 2
    assert real_parsed.controllers[0]["firmware"] == "08.25.11.60"
    assert real_parsed.disks_total == 2
    assert real_parsed.disks_hot_spare == 1
    assert real_parsed.virtual_disks_total == 1
    assert real_parsed.disks[0].product_id == "HGST HUC156060CSS204"

    # 測試 FastAPI ingest endpoint 與 X-Ingest-Token 認證
    settings = AppSettings(
        demo_mode=True,
        database_path=str(tmp_path / "md.db"),
        web_auth=WebAuthConfig(enabled=True, username="admin", password="pw"),
        md3820f=Md3820fConfig(enabled=True, ingest_token="tok-secret-123"),
    )
    app = create_app(settings)
    with TestClient(app) as client:
        r_unauth = client.post("/api/ingest/md3820f", json={"health_raw": sample_health})
        assert r_unauth.status_code == 401
        r_ok = client.post(
            "/api/ingest/md3820f",
            json={"health_raw": sample_health, "summary_raw": sample_summary, "disks_raw": sample_disks},
            headers={"X-Ingest-Token": "tok-secret-123"},
        )
        assert r_ok.status_code == 200
        body = r_ok.json()
        assert body["health_status"] == "optimal"
        assert body["disks_failed"] == 1


def test_cimc_xml_parser_and_alerts(tmp_path: Path) -> None:
    host_cfg = CimcHostConfig(ip="192.168.100.9", name="ESXi-40 (192.168.10.40)", esxi_host="192.168.10.40")
    xmls = {
        "computeRackUnit": '<configResolveClass><outConfigs><computeRackUnit model="UCSC-C240-M4L" serial="SN-UCS-DEMO01" operPower="on"/></outConfigs></configResolveClass>',
        "firmwareRunning": '<configResolveClass><outConfigs><firmwareRunning dn="sys/rack-unit-1/mgmt/fw-system" version="3.0(3c)"/></outConfigs></configResolveClass>',
        "faultInst": '<configResolveClass><outConfigs><faultInst severity="critical" code="F0996" dn="sys/rack-unit-1/board/storage-SAS-SLOT-HBA/pd-1/fault-F0996" descr="Local disk 1 is inoperable"/></outConfigs></configResolveClass>',
        "storageLocalDisk": '<configResolveClass><outConfigs><storageLocalDisk id="1" pdStatus="Unconfigured Bad" health="Critical" coercedSize="558 GB" vendor="SEAGATE" model="ST600MM0006" predictiveFailureCount="1"/><storageLocalDisk id="2" pdStatus="Online" health="Good" coercedSize="558 GB" vendor="SEAGATE" model="ST600MM0006" predictiveFailureCount="0"/></outConfigs></configResolveClass>',
        "storageVirtualDrive": '<configResolveClass><outConfigs><storageVirtualDrive id="0" name="VD0" raidLevel="RAID 6" size="2.2 TB" vdStatus="Optimal" health="Good" writeCachePolicy="Write Through"/></outConfigs></configResolveClass>',
        "equipmentPsu": '<configResolveClass><outConfigs><equipmentPsu id="1" presence="equipped" operability="operable" power="on" output="150"/></outConfigs></configResolveClass>',
        "computeMbTempStats": '<configResolveClass><outConfigs><computeMbTempStats ambientTemp="24" frontTemp="25" rearTemp="38"/></outConfigs></configResolveClass>',
    }
    st = parse_cimc_classes(host_cfg, xmls)
    assert st.reachable is True
    assert st.model == "UCSC-C240-M4L"
    assert st.firmware == "3.0(3c)"
    assert st.overall_health == "critical"
    assert st.faults_critical == 1
    assert len(st.physical_disks) == 2

    settings = load_config(demo_override=True)
    snap = VsphereDemoCollector().collect()
    snap.cimc_hosts = [st]
    analyze_snapshot(snap, settings, Storage(tmp_path / "cimc.db"))
    keys = {a.alert_key for a in snap.alerts}
    assert "cimc:disk:192.168.100.9:slot1" in keys
    assert "cimc:faults:192.168.100.9" in keys
