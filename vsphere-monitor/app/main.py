"""VMware vSphere 6.5+ 全方位即時監控系統主程式（FastAPI + pyVmomi 唯讀 + Teams Webhook + Web 戰情室）。"""

from __future__ import annotations

import argparse
import asyncio
import csv
import hashlib
import hmac
import io
import logging
import secrets
import time
from contextlib import asynccontextmanager
from dataclasses import asdict
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

import uvicorn
from fastapi import Body, Depends, FastAPI, HTTPException, Query, Request, Response, status
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials

from app.analyzers.vsphere_analyzer import analyze_snapshot
from app.collectors.cimc_collector import CimcCollector
from app.collectors.demo_collector import VsphereDemoCollector
from app.collectors.md3820f_parser import md3820f_from_dict, parse_md3820f_payload, refresh_md3820f_age
from app.collectors.vsphere_collector import VsphereApiCollector
from app.config import AppSettings, load_config
from app.exporters.prometheus import render_prometheus_metrics
from app.exporters.zabbix import build_zabbix_lld, build_zabbix_stats
from app.models import CimcHostStatus, Md3820fStatus, PollSnapshot
from app.notifiers.teams import TeamsNotifier
from app.storage import Storage

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s - %(message)s",
)
logger = logging.getLogger("vsphere_monitor")

WEB_DIR = Path(__file__).parent / "web"


class VsphereMonitorEngine:
    """整合 pyVmomi 唯讀採集 / Demo / 深度分析器 / Teams Webhook 與 SQLite 的核心引擎。"""

    def __init__(self, settings: AppSettings) -> None:
        self.settings = settings
        self.storage = Storage(settings.database_path)
        self.api_collector = VsphereApiCollector(settings.vsphere)
        self.demo_collector = VsphereDemoCollector(site_name=f"{settings.vsphere.site_name} (Demo)")
        self.cimc_collector = CimcCollector(settings.cimc)
        self.teams_notifier = TeamsNotifier(
            config=settings.teams,
            storage=self.storage,
            site_name=settings.vsphere.site_name,
        )
        self.latest_snapshot: PollSnapshot | None = None
        self.latest_md3820f: Md3820fStatus | None = None
        self.latest_cimc_hosts: list[CimcHostStatus] = []
        if not settings.demo_mode and settings.md3820f.enabled:
            saved_md = self.storage.load_external_state("md3820f")
            self.latest_md3820f = md3820f_from_dict(saved_md) or Md3820fStatus(
                enabled=True,
                connected=False,
                array_name=settings.md3820f.array_name,
                controller_ip=settings.md3820f.controller_ip,
                health_status="pending",
            )
        self._poll_lock = asyncio.Lock()
        self._tasks: list[asyncio.Task[Any]] = []
        self._stopped = asyncio.Event()

    def _attach_external_collectors(self, snapshot: PollSnapshot) -> None:
        if self.settings.demo_mode:
            return
        if self.settings.md3820f.enabled:
            if self.latest_md3820f is None:
                self.latest_md3820f = Md3820fStatus(
                    enabled=True,
                    connected=False,
                    array_name=self.settings.md3820f.array_name,
                    controller_ip=self.settings.md3820f.controller_ip,
                    health_status="pending",
                )
            else:
                refresh_md3820f_age(self.latest_md3820f)
            snapshot.san_md3820f = self.latest_md3820f
        if self.settings.cimc.enabled:
            snapshot.cimc_hosts = list(self.latest_cimc_hosts)

    async def poll_cimc_once(self) -> list[CimcHostStatus]:
        if self.settings.demo_mode or not self.settings.cimc.enabled:
            return self.latest_cimc_hosts
        hosts = await asyncio.to_thread(self.cimc_collector.collect_all_sync)
        self.latest_cimc_hosts = hosts
        if self.latest_snapshot is not None:
            async with self._poll_lock:
                self._attach_external_collectors(self.latest_snapshot)
                analyze_snapshot(self.latest_snapshot, self.settings, self.storage)
        return hosts

    async def ingest_md3820f(self, payload: dict[str, Any]) -> Md3820fStatus:
        status_obj = parse_md3820f_payload(
            payload,
            default_name=self.settings.md3820f.array_name,
            default_ip=self.settings.md3820f.controller_ip,
        )
        self.latest_md3820f = status_obj
        await asyncio.to_thread(self.storage.save_external_state, "md3820f", asdict(status_obj))
        if self.latest_snapshot is not None:
            async with self._poll_lock:
                self.latest_snapshot.san_md3820f = status_obj
                analyze_snapshot(self.latest_snapshot, self.settings, self.storage)
        return status_obj

    async def poll_once(self) -> PollSnapshot:
        """執行一次完整採集、衍生分析、SQLite 儲存與 Teams 通知狀態機。"""
        async with self._poll_lock:
            if self.settings.demo_mode:
                snapshot = self.demo_collector.collect()
                self.storage.seed_demo_history(snapshot)
            else:
                snapshot = await asyncio.to_thread(self.api_collector.collect_sync)
                self._attach_external_collectors(snapshot)

            analyze_snapshot(snapshot, self.settings, self.storage)
            self.latest_snapshot = snapshot
            self.storage.save_snapshot(snapshot)
            await self.teams_notifier.process_snapshot(snapshot, is_demo=self.settings.demo_mode)
            return snapshot

    async def _poll_loop(self) -> None:
        interval = max(15, self.settings.vsphere.poll_interval_seconds)
        while not self._stopped.is_set():
            try:
                await self.poll_once()
            except Exception as exc:
                logger.exception("背景輪詢發生例外: %s", exc)
            try:
                await asyncio.wait_for(self._stopped.wait(), timeout=interval)
            except asyncio.TimeoutError:
                pass

    async def _prune_loop(self) -> None:
        while not self._stopped.is_set():
            try:
                await asyncio.to_thread(self.storage.prune_old_records, self.settings.retention_days)
            except Exception as exc:
                logger.warning("清理過期資料失敗: %s", exc)
            try:
                await asyncio.wait_for(self._stopped.wait(), timeout=3600 * 6)
            except asyncio.TimeoutError:
                pass

    async def _cimc_poll_loop(self) -> None:
        interval = max(60, self.settings.cimc.poll_interval_seconds)
        while not self._stopped.is_set():
            try:
                await self.poll_cimc_once()
            except Exception as exc:
                logger.warning("背景 Cisco IMC 輪詢發生例外: %s", exc)
            try:
                await asyncio.wait_for(self._stopped.wait(), timeout=interval)
            except asyncio.TimeoutError:
                pass

    async def start(self) -> None:
        await self.poll_once()
        self._tasks.append(asyncio.create_task(self._poll_loop(), name="vsphere-poll-loop"))
        self._tasks.append(asyncio.create_task(self._prune_loop(), name="vsphere-prune-loop"))
        if not self.settings.demo_mode and self.settings.cimc.enabled:
            self._tasks.append(asyncio.create_task(self._cimc_poll_loop(), name="cimc-poll-loop"))

    async def stop(self) -> None:
        self._stopped.set()
        for t in self._tasks:
            t.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks.clear()


def _render_login_html(site_name: str, error_msg: str = "") -> str:
    err_html = (
        f'<div style="background:rgba(239,68,68,0.16);border:1px solid rgba(239,68,68,0.45);'
        f'color:#fecaca;padding:10px 12px;border-radius:8px;margin-bottom:14px;font-size:13px;">{error_msg}</div>'
        if error_msg
        else ""
    )
    return f"""<!DOCTYPE html>
<html lang="zh-Hant">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>登入｜{site_name} 監控戰情室</title>
  <style>
    body {{
      margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
      background: #0f172a; color: #e2e8f0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Microsoft JhengHei", sans-serif;
    }}
    .card {{
      width: 100%; max-width: 390px; background: #1e293b; border: 1px solid #334155;
      border-radius: 12px; padding: 28px; box-shadow: 0 20px 50px rgba(0,0,0,0.45);
    }}
    h1 {{ margin: 0 0 6px; font-size: 19px; color: #f8fafc; }}
    .sub {{ margin: 0 0 20px; font-size: 12.5px; color: #94a3b8; }}
    label {{ display: block; font-size: 12.5px; color: #cbd5e1; margin-bottom: 6px; }}
    input {{
      width: 100%; box-sizing: border-box; padding: 10px 12px; margin-bottom: 14px;
      border-radius: 8px; border: 1px solid #334155; background: #162033; color: #f8fafc; font-size: 14px;
    }}
    input:focus {{ outline: none; border-color: #38bdf8; }}
    button {{
      width: 100%; padding: 10px; border: none; border-radius: 8px; cursor: pointer;
      background: #0284c7; color: #fff; font-size: 14px; font-weight: 600;
    }}
    button:hover {{ background: #0369a1; }}
    .foot {{ margin-top: 16px; font-size: 11.5px; color: #64748b; text-align: center; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>{site_name}</h1>
    <p class="sub">VMware vSphere 6.5+ / vCenter 即時監控戰情室</p>
    <div id="loginMsg" style="display:none;background:rgba(239,68,68,0.16);border:1px solid rgba(239,68,68,0.45);color:#fecaca;padding:10px 12px;border-radius:8px;margin-bottom:14px;font-size:13px;"></div>
    {err_html}
    <form id="loginForm" method="post" action="/login">
      <label for="username">管理帳號</label>
      <input id="username" name="username" type="text" autocomplete="username" required autofocus />
      <label for="password">密碼</label>
      <input id="password" name="password" type="password" autocomplete="current-password" required />
      <button id="loginBtn" type="submit">登入戰情室</button>
    </form>
    <div class="foot">Session 有效期 12 小時 ｜ 支援表單與 HTTP Basic Auth</div>
  </div>
  <script>
    (function() {{
      const form = document.getElementById("loginForm");
      const btn = document.getElementById("loginBtn");
      const msg = document.getElementById("loginMsg");
      form.addEventListener("submit", async function(e) {{
        e.preventDefault();
        msg.style.display = "none";
        btn.disabled = true;
        btn.textContent = "驗證中...";
        try {{
          const body = new URLSearchParams(new FormData(form));
          const resp = await fetch("/login", {{
            method: "POST",
            credentials: "same-origin",
            headers: {{ "Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json" }},
            body: body.toString()
          }});
          const data = await resp.json().catch(() => ({{}}));
          if (resp.ok && data.ok) {{
            btn.textContent = "登入成功，載入中...";
            window.location.replace("/");
            return;
          }}
          msg.textContent = data.detail || ("登入失敗 (HTTP " + resp.status + ")");
          msg.style.display = "block";
        }} catch (err) {{
          msg.textContent = "連線失敗：" + err.message;
          msg.style.display = "block";
        }} finally {{
          btn.disabled = false;
          btn.textContent = "登入戰情室";
        }}
      }});
    }})();
  </script>
</body>
</html>"""


def create_app(settings: AppSettings) -> FastAPI:
    engine = VsphereMonitorEngine(settings)
    security = HTTPBasic(auto_error=False)
    session_cookie_name = "vsphere_mon_session"
    session_ttl_seconds = 12 * 3600
    signing_key = hashlib.sha256(
        f"vsphere-monitor-session::{settings.web_auth.username}:{settings.web_auth.password}".encode("utf-8")
    ).digest()
    failed_attempts: dict[str, list[float]] = {}

    def _make_session_token(username: str) -> str:
        exp = int(time.time()) + session_ttl_seconds
        user_hex = username.encode("utf-8").hex()
        payload = f"{user_hex}.{exp}"
        sig = hmac.new(signing_key, payload.encode("utf-8"), hashlib.sha256).hexdigest()
        return f"{payload}.{sig}"

    def _verify_session_token(token: str | None) -> bool:
        if not token:
            return False
        parts = token.strip().strip('"').split(".")
        if len(parts) != 3:
            return False
        user_hex, exp_s, sig = parts
        if not exp_s.isdigit() or int(exp_s) < int(time.time()):
            return False
        try:
            user = bytes.fromhex(user_hex).decode("utf-8")
        except ValueError:
            return False
        if not secrets.compare_digest(user, settings.web_auth.username):
            return False
        expected = hmac.new(signing_key, f"{user_hex}.{exp_s}".encode("utf-8"), hashlib.sha256).hexdigest()
        return hmac.compare_digest(sig, expected)

    def _is_authenticated(request: Request, credentials: HTTPBasicCredentials | None) -> bool:
        if not settings.web_auth.enabled:
            return True
        if _verify_session_token(request.cookies.get(session_cookie_name)):
            return True
        if credentials is not None:
            user_ok = secrets.compare_digest(credentials.username, settings.web_auth.username)
            pass_ok = secrets.compare_digest(credentials.password, settings.web_auth.password)
            if user_ok and pass_ok:
                return True
        return False

    def verify_auth(
        request: Request,
        credentials: HTTPBasicCredentials | None = Depends(security),
    ) -> None:
        if _is_authenticated(request, credentials):
            return
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="需要登入驗證",
            headers={"WWW-Authenticate": 'Basic realm="VMware vSphere Monitor"'},
        )

    def verify_metrics_auth(
        request: Request,
        credentials: HTTPBasicCredentials | None = Depends(security),
    ) -> None:
        if settings.web_auth.enabled and settings.web_auth.protect_metrics:
            verify_auth(request, credentials)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        await engine.start()
        try:
            yield
        finally:
            await engine.stop()

    app = FastAPI(title="VMware vSphere Monitor", version="1.0.0", lifespan=lifespan)
    app.state.engine = engine

    @app.middleware("http")
    async def add_security_headers(request: Request, call_next: Any) -> Response:
        response: Response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none';",
        )
        return response

    @app.get("/login", response_class=HTMLResponse)
    async def login_page(request: Request) -> Response:
        if not settings.web_auth.enabled or _verify_session_token(request.cookies.get(session_cookie_name)):
            return RedirectResponse(url="/", status_code=status.HTTP_302_FOUND)
        return HTMLResponse(content=_render_login_html(settings.vsphere.site_name))

    @app.post("/login")
    async def login_submit(request: Request) -> Response:
        wants_json = "application/json" in (request.headers.get("accept") or "").lower()
        if not settings.web_auth.enabled:
            return JSONResponse({"ok": True}) if wants_json else RedirectResponse(url="/", status_code=status.HTTP_302_FOUND)
        body_text = (await request.body()).decode("utf-8", errors="replace")
        form_data = parse_qs(body_text)
        username = (form_data.get("username") or [""])[0]
        password = (form_data.get("password") or [""])[0]
        client_ip = request.client.host if request.client else "unknown"
        now = time.time()
        recent = [ts for ts in failed_attempts.get(client_ip, []) if now - ts < 300]
        failed_attempts[client_ip] = recent
        if len(recent) >= 10:
            err_text = "登入失敗次數過多，請 5 分鐘後再試。"
            if wants_json:
                return JSONResponse({"ok": False, "detail": err_text}, status_code=status.HTTP_429_TOO_MANY_REQUESTS)
            return HTMLResponse(content=_render_login_html(settings.vsphere.site_name, err_text), status_code=status.HTTP_429_TOO_MANY_REQUESTS)

        user_ok = secrets.compare_digest(username.strip(), settings.web_auth.username)
        pass_ok = secrets.compare_digest(password, settings.web_auth.password)
        if not (user_ok and pass_ok):
            recent.append(now)
            failed_attempts[client_ip] = recent
            err_text = "帳號或密碼錯誤，請重新輸入。"
            if wants_json:
                return JSONResponse({"ok": False, "detail": err_text}, status_code=status.HTTP_401_UNAUTHORIZED)
            return HTMLResponse(content=_render_login_html(settings.vsphere.site_name, err_text), status_code=status.HTTP_401_UNAUTHORIZED)

        failed_attempts.pop(client_ip, None)
        resp: Response = JSONResponse({"ok": True}) if wants_json else RedirectResponse(url="/", status_code=status.HTTP_302_FOUND)
        resp.set_cookie(
            key=session_cookie_name,
            value=_make_session_token(settings.web_auth.username),
            max_age=session_ttl_seconds,
            httponly=True,
            samesite="lax",
            secure=(request.url.scheme == "https"),
            path="/",
        )
        return resp

    @app.post("/logout")
    @app.get("/logout")
    async def logout() -> RedirectResponse:
        resp = RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)
        resp.delete_cookie(session_cookie_name)
        return resp

    @app.get("/", response_class=HTMLResponse)
    async def index(
        request: Request,
        credentials: HTTPBasicCredentials | None = Depends(security),
    ) -> Response:
        if not _is_authenticated(request, credentials):
            return RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)
        return HTMLResponse(content=(WEB_DIR / "index.html").read_text(encoding="utf-8"))

    @app.get("/api/health")
    async def health() -> dict[str, Any]:
        snap = engine.latest_snapshot
        return {
            "status": "ok",
            "demo_mode": settings.demo_mode,
            "site_name": settings.vsphere.site_name,
            "vcenter_host": settings.vsphere.host,
            "collector_status": snap.collector_status if snap else "initializing",
            "active_endpoint": snap.active_endpoint if snap else "",
            "last_collected_at": snap.collected_at if snap else None,
            "teams_enabled": settings.teams.enabled,
        }

    @app.get("/api/overview", dependencies=[Depends(verify_auth)])
    async def get_overview(hours: int = Query(24, ge=1, le=168)) -> dict[str, Any]:
        snap = engine.latest_snapshot
        return {
            "demo_mode": settings.demo_mode,
            "web_auth_enabled": settings.web_auth.enabled,
            "portal_links": [asdict(p) for p in settings.portal_links],
            "teams_config": {
                "enabled": settings.teams.enabled,
                "configured": bool(settings.teams.webhook_url),
                "format": settings.teams.format,
                "min_severity": settings.teams.min_severity,
                "cooldown_minutes": settings.teams.cooldown_minutes,
                "notify_on_resolve": settings.teams.notify_on_resolve,
            },
            "snapshot": snap.to_dict() if snap else None,
            "site_trend": engine.storage.get_site_trend(hours=hours),
            "alert_events": engine.storage.get_alert_events(limit=60),
            "muted_alerts": engine.storage.get_muted_alerts(),
        }

    @app.get("/api/hosts/{host_name}/trend", dependencies=[Depends(verify_auth)])
    async def get_host_trend(host_name: str, hours: int = Query(24, ge=1, le=168)) -> dict[str, Any]:
        return {"host": host_name, "hours": hours, "points": engine.storage.get_host_trend(host_name, hours=hours)}

    @app.get("/api/vms/{mo_id}/trend", dependencies=[Depends(verify_auth)])
    async def get_vm_trend(mo_id: str, hours: int = Query(24, ge=1, le=168)) -> dict[str, Any]:
        return {"mo_id": mo_id, "hours": hours, "points": engine.storage.get_vm_trend(mo_id, hours=hours)}

    @app.post("/api/poll-now", dependencies=[Depends(verify_auth)])
    async def poll_now() -> dict[str, Any]:
        if not settings.demo_mode and settings.cimc.enabled:
            await engine.poll_cimc_once()
        snap = await engine.poll_once()
        return {"status": "ok", "collected_at": snap.collected_at, "collector_status": snap.collector_status}

    @app.post("/api/cimc/poll-now", dependencies=[Depends(verify_auth)])
    async def cimc_poll_now() -> dict[str, Any]:
        hosts = await engine.poll_cimc_once()
        return {"status": "ok", "hosts_count": len(hosts)}

    @app.post("/api/ingest/md3820f")
    async def ingest_md3820f(
        request: Request,
        payload: dict[str, Any] = Body(...),
        credentials: HTTPBasicCredentials | None = Depends(security),
    ) -> dict[str, Any]:
        req_token = (request.headers.get("X-Ingest-Token") or "").strip()
        cfg_token = settings.md3820f.ingest_token
        token_ok = bool(cfg_token and req_token and secrets.compare_digest(req_token, cfg_token))
        if not token_ok and not _is_authenticated(request, credentials):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="需要有效的 X-Ingest-Token 或管理驗證",
            )
        st = await engine.ingest_md3820f(payload)
        return {
            "status": "ok",
            "array_name": st.array_name,
            "health_status": st.health_status,
            "disks_total": st.disks_total,
            "disks_optimal": st.disks_optimal,
            "disks_failed": st.disks_failed,
            "clock_drift_seconds": st.clock_drift_seconds,
            "issues_count": len(st.issues),
            "received_at": st.received_at,
        }

    @app.post("/api/alerts/mute", dependencies=[Depends(verify_auth)])
    async def mute_alert(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        key = str(payload.get("alert_key") or "").strip()
        if not key:
            raise HTTPException(status_code=400, detail="缺少 alert_key")
        reason = str(payload.get("reason") or "維運人員手動靜音").strip()
        dur_raw = payload.get("duration_hours")
        duration_hours = int(dur_raw) if dur_raw not in (None, "", 0) else None
        engine.storage.mute_alert(key, reason=reason, duration_hours=duration_hours)
        if engine.latest_snapshot:
            analyze_snapshot(engine.latest_snapshot, settings, engine.storage)
        return {"status": "ok", "alert_key": key}

    @app.post("/api/alerts/unmute", dependencies=[Depends(verify_auth)])
    async def unmute_alert(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        key = str(payload.get("alert_key") or "").strip()
        if not key:
            raise HTTPException(status_code=400, detail="缺少 alert_key")
        engine.storage.unmute_alert(key)
        if engine.latest_snapshot:
            analyze_snapshot(engine.latest_snapshot, settings, engine.storage)
        return {"status": "ok", "alert_key": key}

    @app.post("/api/teams/test", dependencies=[Depends(verify_auth)])
    async def test_teams_webhook(payload: dict[str, Any] = Body(default={})) -> dict[str, Any]:
        custom_url = str(payload.get("webhook_url") or "").strip() or None
        return await engine.teams_notifier.send_test_message(custom_webhook_url=custom_url)

    @app.get("/api/export/vms.csv", dependencies=[Depends(verify_auth)])
    async def export_vms_csv() -> Response:
        snap = engine.latest_snapshot
        buf = io.StringIO()
        buf.write("\ufeff")
        writer = csv.writer(buf)
        writer.writerow([
            "MO_ID", "VM名稱", "叢集", "ESXi主機", "電源狀態", "關鍵標記", "作業系統", "IP位址",
            "vCPU", "CPU%", "CPU_Ready%", "記憶體上限(GB)", "記憶體%", "Balloon(MB)", "Swap(MB)",
            "磁碟讀寫(MB/s)", "網路流量(MB/s)", "儲存已用(GB)", "Guest磁碟最高%", "Tools狀態",
            "需合併磁碟", "快照數", "掛載ISO", "健檢警示",
        ])
        if snap:
            for v in snap.vms:
                if v.template:
                    continue
                max_gd = max((gd.usage_pct for gd in v.guest_disks), default=None)
                writer.writerow([
                    v.mo_id, v.name, v.cluster, v.host, v.power_state,
                    "是" if v.is_critical else "否",
                    v.guest_os, "; ".join(v.ip_addresses),
                    v.cpus, v.cpu_usage_pct,
                    v.cpu_ready_pct if v.cpu_ready_pct is not None else "",
                    round(v.mem_max_bytes / (1024 ** 3), 2), v.mem_usage_pct,
                    v.ballooned_mb, v.swapped_mb,
                    f"{v.disk_read_bps/(1024**2):.1f}/{v.disk_write_bps/(1024**2):.1f}",
                    f"{v.net_in_bps/(1024**2):.1f}/{v.net_out_bps/(1024**2):.1f}",
                    round(v.storage_committed_bytes / (1024 ** 3), 2),
                    f"{max_gd}%" if max_gd is not None else "-",
                    v.tools_status, "是" if v.consolidation_needed else "否",
                    len(v.snapshots), v.mounted_iso, " | ".join(v.config_warnings),
                ])
        return Response(
            content=buf.getvalue().encode("utf-8"),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="vsphere_vms.csv"'},
        )

    @app.get("/api/export/snapshots.csv", dependencies=[Depends(verify_auth)])
    async def export_snapshots_csv() -> Response:
        snap = engine.latest_snapshot
        buf = io.StringIO()
        buf.write("\ufeff")
        writer = csv.writer(buf)
        writer.writerow(["VM名稱", "叢集", "ESXi主機", "快照名稱", "建立時間(UTC)", "存在天數", "Quiesced", "備註"])
        if snap:
            for v in snap.vms:
                for s in v.snapshots:
                    writer.writerow([s.vm_name, s.cluster, s.host, s.name, s.created_at, s.age_days, "是" if s.quiesced else "否", s.description])
        return Response(
            content=buf.getvalue().encode("utf-8"),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="vsphere_snapshots.csv"'},
        )

    @app.get("/api/export/migration.csv", dependencies=[Depends(verify_auth)])
    async def export_migration_csv() -> Response:
        snap = engine.latest_snapshot
        buf = io.StringIO()
        buf.write("\ufeff")
        writer = csv.writer(buf)
        writer.writerow([
            "VM名稱", "叢集", "ESXi主機", "電源狀態", "關鍵VM", "作業系統", "Firmware",
            "vCPU", "RAM(GB)", "磁碟數", "分配總容量(GB)", "實際已用(GB)", "含Thick磁碟",
            "所在Datastore", "網路PortGroup", "遷移準備度", "阻礙項", "遷移注意事項",
        ])
        if snap:
            for m in snap.migration_plan:
                writer.writerow([
                    m["name"], m["cluster"], m["host"], m["power_state"],
                    "是" if m["is_critical"] else "否", m["guest_os"], m["firmware"],
                    m["cpus"], m["ram_gb"], m["disk_count"], m["total_disk_gb"], m["committed_gb"],
                    "是" if m["has_thick"] else "否",
                    "; ".join(m["datastores"]), "; ".join(m["networks"]),
                    m["readiness"], " | ".join(m["blockers"]), " | ".join(m["notes"]),
                ])
        return Response(
            content=buf.getvalue().encode("utf-8"),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="vsphere_to_proxmox_migration.csv"'},
        )

    @app.get("/api/export/alerts.csv", dependencies=[Depends(verify_auth)])
    async def export_alerts_csv() -> Response:
        snap = engine.latest_snapshot
        buf = io.StringIO()
        buf.write("\ufeff")
        writer = csv.writer(buf)
        writer.writerow(["等級", "分類", "目標", "標題", "內容", "建議處置", "已靜音", "靜音備註"])
        if snap:
            for a in snap.alerts:
                writer.writerow([a.severity, a.category, a.target, a.title, a.message, a.recommendation, "是" if a.muted else "否", a.mute_reason])
        return Response(
            content=buf.getvalue().encode("utf-8"),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="vsphere_alerts.csv"'},
        )

    @app.get("/api/export/snapshot.json", dependencies=[Depends(verify_auth)])
    async def export_snapshot_json() -> JSONResponse:
        snap = engine.latest_snapshot
        return JSONResponse(
            content=snap.to_dict() if snap else {},
            headers={"Content-Disposition": 'attachment; filename="vsphere_snapshot.json"'},
        )

    @app.get("/metrics", dependencies=[Depends(verify_metrics_auth)])
    async def prometheus_metrics() -> PlainTextResponse:
        return PlainTextResponse(
            content=render_prometheus_metrics(engine.latest_snapshot).decode("utf-8"),
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )

    @app.get("/api/zabbix/lld", dependencies=[Depends(verify_auth)])
    async def zabbix_lld(type: str = Query("all")) -> dict[str, Any]:
        return build_zabbix_lld(engine.latest_snapshot, resource_type=type)

    @app.get("/api/zabbix/stats", dependencies=[Depends(verify_auth)])
    async def zabbix_stats() -> dict[str, Any]:
        return build_zabbix_stats(engine.latest_snapshot)

    return app


def main() -> None:
    parser = argparse.ArgumentParser(description="VMware vSphere 6.5+ 全方位即時監控系統")
    parser.add_argument("--config", type=str, default=None, help="YAML 設定檔路徑（預設自動尋找 config.yaml）")
    parser.add_argument("--demo", action="store_true", help="啟用離線模擬模式（無須連線真實 vCenter）")
    parser.add_argument("--host", type=str, default=None, help="覆寫 Web 監聽位址")
    parser.add_argument("--port", type=int, default=None, help="覆寫 Web 監聽埠號")
    args = parser.parse_args()

    settings = load_config(args.config, demo_override=args.demo)
    if args.host:
        settings.host = args.host
    if args.port:
        settings.port = args.port

    app = create_app(settings)
    logger.info(
        "啟動 VMware vSphere 監控系統 (%s) -> http://%s:%d",
        "離線 Demo 模式" if settings.demo_mode else settings.vsphere.site_name,
        settings.host,
        settings.port,
    )
    uvicorn.run(app, host=settings.host, port=settings.port, log_level="info")


if __name__ == "__main__":
    main()
