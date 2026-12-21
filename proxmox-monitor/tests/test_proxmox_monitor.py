"""Proxmox VE 監控系統完整單元與整合測試。"""

from __future__ import annotations

import asyncio
from pathlib import Path

from fastapi.testclient import TestClient

from app.analyzers.cluster_analyzer import analyze_snapshot
from app.collectors.demo_collector import ProxmoxDemoCollector
from app.collectors.pve_collector import merge_extra_snapshot, parse_vm_config_risks
from app.collectors.ssh_collector import (
    parse_chrony_output,
    parse_corosync_links,
    parse_iscsi_sessions,
    parse_lvs_thin_pools,
    parse_multipath_output,
    parse_nfs_probe_output,
)
from app.config import AppSettings
from app.main import create_app
from app.models import VmMetric
from app.notifiers.teams import (
    TeamsNotifier,
    build_adaptive_card_payload,
    build_message_card_payload,
    validate_teams_webhook_url,
)
from app.storage import Storage


def test_ssh_multipath_and_storage_parsers() -> None:
    mp_raw = """
sa3400d-lun0 (36001405a1b2c3d4e5f6000000000001) dm-3 SYNOLOGY,Storage
size=8.0T features='1 queue_if_no_path' hwhandler='1 alua' wp=rw
|-+- policy='service-time 0' prio=50 status=active
| |- 3:0:0:1 sdb 8:16 active ready running
| `- 4:0:0:1 sdc 8:32 failed faulty offline
`-+- policy='service-time 0' prio=10 status=enabled
  `- 5:0:0:1 sdd 8:48 active ghost running
"""
    luns = parse_multipath_output("pve-02", mp_raw, expected_paths=2)
    assert len(luns) == 1
    assert luns[0].alias == "sa3400d-lun0"
    assert luns[0].total_paths == 3
    assert luns[0].active_paths == 2
    assert luns[0].failed_paths == 1
    assert luns[0].status == "degraded"

    iscsi_raw = "tcp: [1] 10.1.10.101:3260,1 iqn.2000-01.com.synology:SA3400D.Target-1 (non-flash)\n"
    sessions = parse_iscsi_sessions("pve-01", iscsi_raw)
    assert len(sessions) == 1
    assert sessions[0].portal == "10.1.10.101:3260"
    assert sessions[0].state == "LOGGED_IN"

    lvs_raw = """
pve|data|twi-aotz--|386547056640|39.40|76.50
pve|root|-wi-ao----|107374182400||
"""
    pools = parse_lvs_thin_pools("pve-02", lvs_raw)
    assert len(pools) == 1
    assert pools[0].vg_name == "pve"
    assert pools[0].lv_name == "data"
    assert pools[0].metadata_pct == 76.5

    nfs_raw = "192.168.10.101:/volume1/pve-nfs|/mnt/pve/nfs-nas-share|nfs4|OK|16|52%\n"
    nfss = parse_nfs_probe_output("pve-01", nfs_raw)
    assert len(nfss) == 1
    assert nfss[0].responsive is True
    assert nfss[0].latency_ms == 16.0
    assert nfss[0].usage_pct == 52.0

    chrony_raw = """
System time     : 0.000412 seconds fast of NTP time
Leap status     : Normal
"""
    synced, offset = parse_chrony_output(chrony_raw)
    assert synced is True
    assert offset is not None and abs(offset - 0.000412) < 1e-6

    coro_raw = """
LINK ID 0
\taddr\t= 192.168.10.11
\tstatus:
\t\tnodeid: 1:\tlocalhost
\t\tnodeid: 2:\tconnected
LINK ID 1
\taddr\t= 10.10.0.11
\tstatus:
\t\tnodeid: 2:\tnot connected
"""
    links = parse_corosync_links(coro_raw)
    assert len(links) == 2
    assert links[0]["connected"] is True
    assert links[1]["connected"] is False


def test_vm_config_risk_audit() -> None:
    vm = VmMetric(vmid=202, name="SQL-DB01", node="pve-01", vm_type="qemu", status="running")
    cfg = {
        "onboot": 1,
        "agent": "0",
        "cpu": "host",
        "ide2": "local:iso/win2022.iso,media=cdrom",
        "scsi0": "local-lvm:vm-202-disk-0,cache=writeback",
    }
    parse_vm_config_risks(vm, cfg, shared_storage_names={"iscsi-sa3400d-vm"}, critical_keywords=["SQL", "DB"])
    assert vm.is_critical is True
    assert "win2022.iso" in vm.mounted_iso
    assert len(vm.config_warnings) >= 5  # ISO + agent + balloon + local disk + host cpu + cache + HA


def test_analyzer_n_minus_1_and_teams_payload(tmp_path: Path) -> None:
    db = Storage(tmp_path / "test.db")
    settings = AppSettings(demo_mode=True, database_path=str(tmp_path / "test.db"))
    demo = ProxmoxDemoCollector()
    snap = demo.collect()
    db.seed_demo_history(snap)
    analyze_snapshot(snap, settings, db)

    assert len(snap.failover_simulation) == 2
    assert any(not s["quorum_survives"] for s in snap.failover_simulation)
    assert len(snap.cluster_readiness) == 7
    assert any(b.rpo_status == "missing" and b.vmid == 100 for b in snap.backup_coverage)
    assert any(b.rpo_status == "ok" and b.vmid == 103 for b in snap.backup_coverage)  # PBS 排除自我備份不誤報
    assert any(a.category == "iscsi" for a in snap.alerts)
    assert any(a.category == "snapshot" for a in snap.alerts)
    assert any(a.alert_key == "vm:100:zero_mem_report" for a in snap.alerts)
    assert not any("esxi40" in a.target for a in snap.alerts)  # esxi 遷移儲存不誤報

    # 測試 Teams Adaptive Card 與 MessageCard 格式
    ac = build_adaptive_card_payload(
        cluster_name="PVE-PROD",
        title="測試告警",
        severity="critical",
        event_type="firing",
        target="pve-02",
        category="iscsi",
        message="Multipath 降級",
        recommendation="檢查 10G 線材",
        dashboard_url="http://127.0.0.1:8082",
        occurred_at="2026-12-17T10:00:00+00:00",
    )
    assert ac["type"] == "message"
    assert ac["attachments"][0]["content"]["type"] == "AdaptiveCard"

    mc = build_message_card_payload(
        cluster_name="PVE-PROD",
        title="測試恢復",
        severity="info",
        event_type="resolved",
        target="pve-02",
        category="iscsi",
        message="已恢復",
        recommendation="",
        dashboard_url="http://127.0.0.1:8082",
        occurred_at="2026-12-17T10:05:00+00:00",
    )
    assert mc["@type"] == "MessageCard"
    assert mc["themeColor"] == "22C55E"

    # 測試狀態機記錄事件（Demo 模式不實際外發 HTTP，但會完整寫入狀態與歷史）
    notifier = TeamsNotifier(settings.teams, db, "PVE-PROD")
    asyncio.run(notifier.process_snapshot(snap, is_demo=True))
    events = db.get_alert_events(limit=50)
    assert len(events) > 0


def test_security_ssrf_and_headers(tmp_path: Path) -> None:
    # SSRF 白名單測試：阻擋內網 IP、HTTP 明文與非微軟網域
    assert validate_teams_webhook_url("http://127.0.0.1:8080/hook")[0] is False
    assert validate_teams_webhook_url("https://192.168.10.37:8006/api2/json")[0] is False
    assert validate_teams_webhook_url("https://evil.example.com/webhook")[0] is False
    assert validate_teams_webhook_url("https://contoso.webhook.office.com/webhookb2/abc")[0] is True
    assert validate_teams_webhook_url("https://prod-01.eastasia.logic.azure.com:443/workflows/123")[0] is True
    assert validate_teams_webhook_url("https://default123.environment.api.powerplatform.com/powerautomate/triggers")[0] is True

    settings = AppSettings(demo_mode=True, database_path=str(tmp_path / "sec.db"))
    app = create_app(settings)
    with TestClient(app) as client:
        resp = client.get("/")
        assert resp.headers.get("X-Content-Type-Options") == "nosniff"
        assert resp.headers.get("X-Frame-Options") == "DENY"
        assert resp.headers.get("Referrer-Policy") == "no-referrer"
        assert "Content-Security-Policy" in resp.headers

        # 透過 API 傳入內網 URL 測試 SSRF 必須被擋下
        bad_res = client.post("/api/teams/test", json={"webhook_url": "https://192.168.10.37:8006"}).json()
        assert bad_res["ok"] is False
        assert "拒絕非官方" in bad_res["error"]


def test_form_login_session_and_basic_auth(tmp_path: Path) -> None:
    from app.config import WebAuthConfig

    settings = AppSettings(
        demo_mode=True,
        database_path=str(tmp_path / "auth.db"),
        web_auth=WebAuthConfig(enabled=True, username="admin", password="secret-test-password"),
    )
    app = create_app(settings)
    with TestClient(app) as client:
        # 未登入訪問首頁應 302 導向 /login
        r0 = client.get("/", follow_redirects=False)
        assert r0.status_code == 302
        assert r0.headers["location"] == "/login"
        assert client.get("/login").status_code == 200
        assert client.get("/api/overview").status_code == 401

        # 錯誤密碼應回 401
        r_bad = client.post("/login", data={"username": "admin", "password": "wrong"}, follow_redirects=False)
        assert r_bad.status_code == 401

        # 正確密碼表單登入 -> 取得 HttpOnly Session Cookie 並成功存取 / 與 /api/overview
        r_ok = client.post(
            "/login",
            data={"username": "admin", "password": "secret-test-password"},
            follow_redirects=False,
        )
        assert r_ok.status_code == 302
        assert "pve_mon_session" in r_ok.cookies
        # 確保 Set-Cookie 值不含引號或 |（避免 Chromium 傳回帶引號 Cookie 造成驗簽失敗）
        set_cookie_hdr = r_ok.headers.get("set-cookie", "")
        assert '"' not in set_cookie_hdr and "|" not in set_cookie_hdr
        assert client.get("/").status_code == 200
        assert client.get("/api/overview").status_code == 200

        # 登出後失效
        client.get("/logout", follow_redirects=False)
        assert client.get("/api/overview").status_code == 401

        # 同時向下相容 HTTP Basic Auth（給 Zabbix / curl 使用）
        assert client.get("/api/overview", auth=("admin", "secret-test-password")).status_code == 200


def test_merge_standalone_node_and_collision_safety(tmp_path: Path) -> None:
    from app.models import NodeMetric, PollSnapshot, StorageMetric

    db = Storage(tmp_path / "standalone.db")
    settings = AppSettings(demo_mode=True, database_path=str(tmp_path / "standalone.db"))
    main_snap = ProxmoxDemoCollector().collect()

    # 模擬獨立單機 192.168.10.36：節點名故意與主 Cluster 撞名都叫 "pve"，且 VM 吃本地 local-lvm 硬碟
    standalone_vm = VmMetric(
        vmid=500, name="Standalone-DB", node="pve", vm_type="qemu", status="running", is_standalone=True
    )
    parse_vm_config_risks(
        standalone_vm,
        {"onboot": 1, "agent": "1", "cpu": "host", "balloon": 0, "scsi0": "local-lvm:vm-500-disk-0,discard=on"},
        shared_storage_names=set(),
        critical_keywords=["DB"],
    )
    # 獨立單機不該誤報「非共享本地磁碟無法 HA」或「尚未加入 Cluster HA」或「host CPU 遷移」
    assert not any("HA" in w or "Live Migration" in w or "線上遷移" in w for w in standalone_vm.config_warnings)

    extra_snap = PollSnapshot(
        collected_at=main_snap.collected_at,
        collector_status="ok",
        nodes=[NodeMetric(name="pve", status="online", ip="192.168.10.36", cpu_cores=16, mem_total_bytes=64 * 1024**3)],
        vms=[standalone_vm],
        storages=[StorageMetric(storage="local-lvm", node="pve", storage_type="lvmthin", shared=False, active=True, total_bytes=2 * 1024**4, used_bytes=1 * 1024**4, usage_pct=50.0)],
    )
    merge_extra_snapshot(main_snap, extra_snap, alias="pve-36", endpoint="https://192.168.10.36:8006", note="獨立單機（本地硬碟）")
    analyze_snapshot(main_snap, settings, db)

    node_names = [n.name for n in main_snap.nodes]
    assert "pve" in node_names and "pve-36" in node_names
    assert any(v.vmid == 500 and v.node == "pve-36" and v.is_standalone for v in main_snap.vms)
    # N-1 容災模擬只含主 Cluster 的 2 台節點，不會把獨立單機算進去
    assert len(main_snap.failover_simulation) == 2
    assert all(s["failed_node"] != "pve-36" for s in main_snap.failover_simulation)


def test_fastapi_endpoints_end_to_end(tmp_path: Path) -> None:
    settings = AppSettings(demo_mode=True, database_path=str(tmp_path / "e2e.db"))
    app = create_app(settings)

    with TestClient(app) as client:
        assert client.get("/").status_code == 200
        health = client.get("/api/health").json()
        assert health["status"] == "ok"
        assert health["demo_mode"] is True

        ov = client.get("/api/overview").json()
        assert ov["snapshot"]["cluster"]["nodes_online"] == 2
        assert len(ov["cluster_trend"]) >= 10
        assert len(ov["portal_links"]) == 4

        # 單台 VM 與 Node 趨勢
        assert len(client.get("/api/vms/202/trend").json()["points"]) > 0
        assert len(client.get("/api/nodes/pve/trend").json()["points"]) > 0

        # 靜音與解除靜音
        first_key = ov["snapshot"]["alerts"][0]["alert_key"]
        assert client.post("/api/alerts/mute", json={"alert_key": first_key, "duration_hours": 24}).status_code == 200
        ov2 = client.get("/api/overview").json()
        assert first_key in ov2["muted_alerts"]
        assert client.post("/api/alerts/unmute", json={"alert_key": first_key}).status_code == 200

        # Teams 測試端點（未填 URL 應回傳友善提示與卡片預覽）
        t_res = client.post("/api/teams/test", json={}).json()
        assert t_res["ok"] is False
        assert "preview_payload" in t_res

        # CSV / JSON / Prometheus / Zabbix 匯出
        assert client.get("/api/export/vms.csv").status_code == 200
        assert client.get("/api/export/backups.csv").status_code == 200
        assert client.get("/api/export/alerts.csv").status_code == 200
        assert client.get("/api/export/snapshot.json").status_code == 200

        prom = client.get("/metrics")
        assert prom.status_code == 200
        assert "pve_node_iowait_percent" in prom.text
        assert "pve_iscsi_multipath_active_paths" in prom.text
        assert "pve_lvmthin_metadata_percent" in prom.text
        assert "pbs_datastore_dedup_ratio" in prom.text

        lld = client.get("/api/zabbix/lld").json()
        assert len(lld["data"]) > 5
        zstats = client.get("/api/zabbix/stats").json()
        assert "multipath" in zstats
        assert "pbs" in zstats
        assert "backups" in zstats
