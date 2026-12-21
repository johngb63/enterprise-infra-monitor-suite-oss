"""統一監控入口 (SSO Portal) 自動化測試。"""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.main import BackendApp, PortalSettings, create_portal_app, rewrite_proxied_html


def test_rewrite_proxied_html_handles_all_paths() -> None:
    src = """<!DOCTYPE html><html><head><title>Demo</title></head><body>
    <div class="portal-bar">old</div>
    <a href="/api/export/vms.csv">CSV</a>
    <a href="/metrics">Metrics</a>
    <a href="/security">Sec</a>
    <a href="/logout">Out</a>
    <script>if (r.status === 401) window.location.href = "/login";</script>
    </body></html>"""
    out = rewrite_proxied_html(src, "fortiwan")
    assert 'const P="/app/fortiwan"' in out
    assert ".in-portal-frame .portal-bar{display:none!important;}" in out
    assert 'href="/app/fortiwan/api/export/vms.csv"' in out
    assert 'href="/app/fortiwan/metrics"' in out
    assert 'href="/app/fortiwan/security"' in out
    assert 'href="/logout" target="_top"' in out
    assert 'window.top.location.href = "/login"' in out


def test_sso_login_and_auth_guard() -> None:
    settings = PortalSettings(
        site_title="Test Portal",
        auth_enabled=True,
        username="admin",
        password="secret-pw",
        backends={"vsphere": BackendApp(id="vsphere", label="vSphere", url="http://127.0.0.1:18083")},
    )
    app = create_portal_app(settings)
    with TestClient(app) as client:
        assert client.get("/api/portal/health").status_code == 200
        # 未登入時首頁導向 /login，API 與代理回 401
        r_root = client.get("/", follow_redirects=False)
        assert r_root.status_code == 302 and r_root.headers["location"] == "/login"
        assert client.get("/api/portal/summary").status_code == 401
        assert client.get("/app/vsphere/api/overview").status_code == 401

        # 密碼錯誤 401
        bad = client.post("/login", data={"username": "admin", "password": "wrong"}, headers={"Accept": "application/json"})
        assert bad.status_code == 401

        # 登入成功取得 SSO Cookie
        ok = client.post("/login", data={"username": "admin", "password": "secret-pw"}, headers={"Accept": "application/json"})
        assert ok.status_code == 200 and ok.json()["ok"] is True

        # 登入後首頁可正常載入，未知 backend 回 404
        idx = client.get("/")
        assert idx.status_code == 200 and "全站即時健康總覽" in idx.text
        assert client.get("/app/nonexistent/").status_code == 404

        # 登出清除 Cookie
        lo = client.get("/logout", follow_redirects=False)
        assert lo.status_code == 302
        assert client.get("/api/portal/summary").status_code == 401
