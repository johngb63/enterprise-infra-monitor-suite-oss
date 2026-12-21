"""單元測試：驗證預期基準線、死因交叉診斷、宿主機連坐告警抑制、死前遺言、維護視窗與 API。"""

from __future__ import annotations

import asyncio
import ssl
from pathlib import Path

import certifi
import httpx
from fastapi.testclient import TestClient
from pytest import MonkeyPatch

from app.config import GuestAppSettings, load_config
from app.main import create_app, evaluate_guest_alerts
from app.models import GuestSnapshot, GuestStatus, HttpCheckResult, PortProbeResult, utc_now_iso
from app.prober import async_http_check


def test_parent_host_suppression_folds_guest_alerts() -> None:
    """當宿主機異常時，底下多台失聯 Guest 應折疊為單一宿主機根因告警，不逐台洗版。"""
    settings = GuestAppSettings(confirm_failures=2)
    snap = GuestSnapshot(
        collected_at=utc_now_iso(),
        guests=[
            GuestStatus(
                guest_key="vsphere:vm-1", platform="vsphere", host="esxi-01", vm_id="vm-1",
                name="ERP-Web", power_state="stopped", expected_running=True,
                host_healthy=False, suppressed_by_host=True, fail_streak=3,
            ),
            GuestStatus(
                guest_key="vsphere:vm-2", platform="vsphere", host="esxi-01", vm_id="vm-2",
                name="ERP-DB", power_state="stopped", expected_running=True,
                host_healthy=False, suppressed_by_host=True, fail_streak=3,
            ),
        ],
    )
    alerts = evaluate_guest_alerts(snap, settings)
    assert len(alerts) == 1
    assert alerts[0].category == "host_root_cause"
    assert "ERP-Web" in alerts[0].message and "ERP-DB" in alerts[0].message


def test_zombie_and_port_failure_and_last_gasp() -> None:
    """驗證 OS 假死 (Zombie)、關鍵服務 Port 中斷與死前最後遺言附加文字。"""
    settings = GuestAppSettings(confirm_failures=2, tls_cert_warn_days=30, tls_cert_crit_days=7)
    snap = GuestSnapshot(
        collected_at=utc_now_iso(),
        guests=[
            GuestStatus(
                guest_key="vsphere:vm-zombie", platform="vsphere", host="esxi-02", vm_id="vm-zombie",
                name="Win-BSOD", power_state="running", expected_running=True, ip="10.0.0.50",
                agent_ok=False, ping_enabled=True, ping_ok=False, fail_streak=2,
                last_good_metrics="CPU 99.1% / RAM 98.4%",
            ),
            GuestStatus(
                guest_key="proxmox:pve:202", platform="proxmox", host="pve", vm_id="202",
                name="SQL-Prod", power_state="running", expected_running=True, ip="10.0.30.2",
                agent_ok=True, ping_enabled=True, ping_ok=True, fail_streak=2,
                tcp_results=[PortProbeResult(port=1433, label="MSSQL", ok=False, error="ConnectionRefusedError")],
                last_good_metrics="CPU 12.0% / RAM 71.0%",
            ),
        ],
        http_checks=[
            HttpCheckResult(
                id="main_web", name="官方網站", url="https://www.example.com", ok=True,
                status_code=200, latency_ms=35.0, cert_days_remaining=5, verify_tls_expiry=True,
            ),
        ],
    )
    alerts = evaluate_guest_alerts(snap, settings)
    keys = {a.alert_key: a for a in alerts}
    assert "guest:zombie:vsphere:vm-zombie" in keys
    assert "RAM 98.4%" in keys["guest:zombie:vsphere:vm-zombie"].message
    assert "guest:port_down:proxmox:pve:202" in keys
    assert "MSSQL(1433)" in keys["guest:port_down:proxmox:pve:202"].title
    assert "tls:expiring:main_web" in keys
    assert keys["tls:expiring:main_web"].severity == "critical"


def test_demo_api_and_maintenance_window(tmp_path: Path) -> None:
    """驗證 Demo 模式 API、切換預期關機與全站維護視窗功能。"""
    settings = GuestAppSettings(
        demo_mode=True,
        auth_enabled=False,
        database_path=str(tmp_path / "test_guest.db"),
    )
    app = create_app(settings)
    with TestClient(app) as client:
        r = client.get("/api/overview")
        assert r.status_code == 200
        snap = r.json()["snapshot"]
        assert snap["summary"]["guests_healthy"] == 3

        r_maint = client.post("/api/guests/maintenance", json={"guest_key": "__all__", "minutes": 60})
        assert r_maint.status_code == 200
        assert r_maint.json()["until_ts"] > 0

        r_metrics = client.get("/metrics")
        assert r_metrics.status_code == 200
        assert "infra_guest_alive" in r_metrics.text


def test_https_probes_apply_certificate_settings(tmp_path: Path, monkeypatch: MonkeyPatch) -> None:
    config = tmp_path / "config.yaml"
    config.write_text(
        "http_endpoints:\n"
        "  - url: https://default.example.test\n"
        "  - url: https://internal.example.test\n"
        f"    ca_bundle_path: '{Path(certifi.where()).as_posix()}'\n"
        "  - url: https://legacy.example.test\n"
        "    verify_ssl: false\n",
        encoding="utf-8",
    )
    settings = load_config(config)
    observed: list[bool | ssl.SSLContext] = []
    client = httpx.AsyncClient

    def mock_client(*, verify: bool | ssl.SSLContext, **kwargs) -> httpx.AsyncClient:
        observed.append(verify)
        transport = httpx.MockTransport(lambda request: httpx.Response(200))
        return client(transport=transport, **kwargs)

    monkeypatch.setattr("app.prober.httpx.AsyncClient", mock_client)
    for endpoint in settings.http_endpoints:
        endpoint.check_tls_expiry = False
        assert asyncio.run(async_http_check(endpoint)).ok

    assert observed[0] is True
    assert isinstance(observed[1], ssl.SSLContext)
    assert observed[1].check_hostname
    assert observed[1].verify_mode == ssl.CERT_REQUIRED
    assert observed[2] is False
