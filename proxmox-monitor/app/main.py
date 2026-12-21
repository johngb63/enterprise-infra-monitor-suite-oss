"""Proxmox VE 全方位即時監控系統主程式（FastAPI + PVE/PBS API + SSH 唯讀 + Teams Webhook + Web 戰情室）。"""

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

import uvicorn
from fastapi import Body, Depends, FastAPI, HTTPException, Query, Request, Response, status
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from urllib.parse import parse_qs

from app.analyzers.cluster_analyzer import analyze_snapshot
from app.collectors.demo_collector import ProxmoxDemoCollector
from app.collectors.pbs_collector import PbsCollector
from app.collectors.pve_collector import ProxmoxApiCollector, merge_extra_snapshot
from app.collectors.ssh_collector import ProxmoxSshCollector
from app.config import AppSettings, ProxmoxConfig, load_config
from app.exporters.prometheus import render_prometheus_metrics
from app.exporters.zabbix import build_zabbix_lld, build_zabbix_stats
from app.models import PollSnapshot
from app.notifiers.teams import TeamsNotifier
from app.storage import Storage

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s - %(message)s",
)
logger = logging.getLogger("proxmox_monitor")

WEB_DIR = Path(__file__).parent / "web"


class ProxmoxMonitorEngine:
    """整合 PVE API / PBS API / SSH 唯讀 / Demo / 深度分析器 / Teams Webhook 與 SQLite 的核心引擎。"""

    def __init__(self, settings: AppSettings) -> None:
        self.settings = settings
        self.storage = Storage(settings.database_path)
        self.pve_collector = ProxmoxApiCollector(settings.proxmox)
        self.extra_collectors: list[tuple[Any, ProxmoxApiCollector]] = [
            (
                en,
                ProxmoxApiCollector(
                    ProxmoxConfig(
                        cluster_name=en.name,
                        api_endpoints=[en.endpoint],
                        expected_nodes=1,
                        token_id=en.token_id,
                        token_secret=en.token_secret,
                        verify_ssl=en.verify_ssl,
                        ca_bundle_path=en.ca_bundle_path,
                        timeout_seconds=settings.proxmox.timeout_seconds,
                        collect_vm_config=settings.proxmox.collect_vm_config,
                        collect_node_disks=settings.proxmox.collect_node_disks,
                        collect_certificates=settings.proxmox.collect_certificates,
                        critical_vm_keywords=settings.proxmox.critical_vm_keywords,
                        ignore_storage_types=settings.proxmox.ignore_storage_types,
                        backup_exclude_vm_keywords=settings.proxmox.backup_exclude_vm_keywords,
                    ),
                    is_standalone=True,
                ),
            )
            for en in settings.proxmox.extra_nodes
            if en.enabled and en.endpoint
        ]
        self.pbs_collector = PbsCollector(settings.pbs)
        self.ssh_collector = ProxmoxSshCollector(settings.ssh)
        self.demo_collector = ProxmoxDemoCollector(
            cluster_name=f"{settings.proxmox.cluster_name} (Demo)",
            expected_nodes=settings.proxmox.expected_nodes,
        )
        self.teams_notifier = TeamsNotifier(
            config=settings.teams,
            storage=self.storage,
            cluster_name=settings.proxmox.cluster_name,
        )
        self.latest_snapshot: PollSnapshot | None = None
        self._poll_lock = asyncio.Lock()
        self._tasks: list[asyncio.Task[Any]] = []
        self._stopped = asyncio.Event()

    async def poll_once(self) -> PollSnapshot:
        """執行一次完整採集、衍生分析、SQLite 儲存與 Teams 狀態機比對。"""
        async with self._poll_lock:
            if self.settings.demo_mode:
                snapshot = self.demo_collector.collect()
                self.storage.seed_demo_history(snapshot)
            else:
                snapshot = await self.pve_collector.collect()

                # 併行採集所有額外獨立 PVE 節點並安全合併（防撞名、不混算主 Cluster Quorum/N-1）
                if self.extra_collectors:
                    extra_snaps = await asyncio.gather(
                        *[collector.collect() for _, collector in self.extra_collectors]
                    )
                    for (en, _), e_snap in zip(self.extra_collectors, extra_snaps):
                        merge_extra_snapshot(
                            snapshot,
                            e_snap,
                            alias=en.name,
                            endpoint=en.endpoint,
                            note=en.note,
                        )

                # 平行採集 PBS + SSH 唯讀底層儲存
                if self.settings.pbs.enabled:
                    snapshot.pbs_enabled = True
                    pbs_status, pbs_err, datastores, raw_backups = await self.pbs_collector.collect()
                    snapshot.pbs_status = pbs_status
                    snapshot.pbs_error = pbs_err
                    snapshot.pbs_datastores = datastores
                    snapshot.pbs_raw_backups = raw_backups

                if self.settings.ssh.enabled and snapshot.nodes:
                    # 僅對有配置於 ssh.node_hosts 或主 Cluster 的在線節點執行 SSH（獨立節點若沒配 SSH 不強連）
                    online_nodes = [
                        n for n in snapshot.nodes
                        if n.status == "online" and (not n.is_standalone or n.name in self.settings.ssh.node_hosts)
                    ]
                    ssh_results = await asyncio.gather(
                        *[
                            asyncio.to_thread(self.ssh_collector.collect_node, n.name, n.ip)
                            for n in online_nodes
                        ]
                    )
                    for node, res in zip(online_nodes, ssh_results):
                        node.ssh_collected = bool(res.get("ok"))
                        node.ssh_error = str(res.get("error") or "")
                        if res.get("ok"):
                            snapshot.multipath_luns.extend(res["multipath_luns"])
                            snapshot.iscsi_sessions.extend(res["iscsi_sessions"])
                            snapshot.lvm_thin_pools.extend(res["lvm_thin_pools"])
                            snapshot.nfs_mounts.extend(res["nfs_mounts"])
                            node.ntp_synced = res["ntp_synced"]
                            node.ntp_offset_seconds = res["ntp_offset_seconds"]
                            node.oom_messages = res["oom_messages"]
                            node.oom_kills_24h = len(res["oom_messages"])
                            node.corosync_links = res["corosync_links"]
                            # 將 NFS 延遲回填至對應的 PVE Storage 物件
                            nfs_by_mnt = {m.mountpoint: m for m in res["nfs_mounts"]}
                            for st in snapshot.storages:
                                if st.node == node.name and st.storage_type == "nfs":
                                    expected_mnt = f"{self.settings.ssh.nfs_mount_prefix.rstrip('/')}/{st.storage}"
                                    match = nfs_by_mnt.get(expected_mnt)
                                    if match:
                                        st.nfs_latency_ms = match.latency_ms
                                        st.nfs_mount_ok = match.responsive

            # 深度分析（N-1 容災、3 節點就緒度、RPO 覆蓋率、空間耗盡天數與告警）
            analyze_snapshot(snapshot, self.settings, self.storage)
            self.latest_snapshot = snapshot
            self.storage.save_snapshot(snapshot)
            await self.teams_notifier.process_snapshot(snapshot, is_demo=self.settings.demo_mode)
            return snapshot

    async def _poll_loop(self) -> None:
        interval = max(10, self.settings.proxmox.poll_interval_seconds)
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

    async def start(self) -> None:
        await self.poll_once()
        self._tasks.append(asyncio.create_task(self._poll_loop(), name="proxmox-poll-loop"))
        self._tasks.append(asyncio.create_task(self._prune_loop(), name="proxmox-prune-loop"))

    async def stop(self) -> None:
        self._stopped.set()
        for t in self._tasks:
            t.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks.clear()


def _render_login_html(cluster_name: str, error_msg: str = "") -> str:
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
  <title>登入｜{cluster_name} Proxmox VE 監控戰情室</title>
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
    <h1>{cluster_name} 監控戰情室</h1>
    <p class="sub">Proxmox VE Cluster + PBS + 儲存即時監控系統</p>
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
            headers: {{
              "Content-Type": "application/x-www-form-urlencoded",
              "Accept": "application/json"
            }},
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
    engine = ProxmoxMonitorEngine(settings)
    security = HTTPBasic(auto_error=False)
    session_cookie_name = "pve_mon_session"
    session_ttl_seconds = 12 * 3600
    # 由設定密碼與固定標記衍生簽章金鑰（單機重啟 Session 仍有效；改密碼即全數失效）
    signing_key = hashlib.sha256(
        f"pve-monitor-session::{settings.web_auth.username}:{settings.web_auth.password}".encode("utf-8")
    ).digest()
    failed_attempts: dict[str, list[float]] = {}

    def _make_session_token(username: str) -> str:
        exp = int(time.time()) + session_ttl_seconds
        # 僅使用 RFC 6265 安全字元（點號分隔、username 轉 hex），避免瀏覽器或 Starlette 自動加雙引號導致驗簽失敗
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
            headers={"WWW-Authenticate": 'Basic realm="Proxmox VE Monitor"'},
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

    app = FastAPI(
        title="Proxmox VE Cluster Monitor",
        version="1.0.0",
        lifespan=lifespan,
    )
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
        return HTMLResponse(content=_render_login_html(settings.proxmox.cluster_name))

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
        for ip_k in list(failed_attempts.keys()):
            kept = [ts for ts in failed_attempts[ip_k] if now - ts < 300]
            if kept:
                failed_attempts[ip_k] = kept
            else:
                failed_attempts.pop(ip_k, None)
        recent = failed_attempts.get(client_ip, [])
        if len(recent) >= 10:
            err_text = "登入失敗次數過多，請 5 分鐘後再試。"
            if wants_json:
                return JSONResponse({"ok": False, "detail": err_text}, status_code=status.HTTP_429_TOO_MANY_REQUESTS)
            return HTMLResponse(
                content=_render_login_html(settings.proxmox.cluster_name, err_text),
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            )

        user_ok = secrets.compare_digest(username.strip(), settings.web_auth.username)
        pass_ok = secrets.compare_digest(password, settings.web_auth.password)
        if not (user_ok and pass_ok):
            recent.append(now)
            failed_attempts[client_ip] = recent
            err_text = "帳號或密碼錯誤，請重新輸入。"
            if wants_json:
                return JSONResponse({"ok": False, "detail": err_text}, status_code=status.HTTP_401_UNAUTHORIZED)
            return HTMLResponse(
                content=_render_login_html(settings.proxmox.cluster_name, err_text),
                status_code=status.HTTP_401_UNAUTHORIZED,
            )

        failed_attempts.pop(client_ip, None)
        resp: Response = (
            JSONResponse({"ok": True})
            if wants_json
            else RedirectResponse(url="/", status_code=status.HTTP_302_FOUND)
        )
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
            "cluster_name": settings.proxmox.cluster_name,
            "collector_status": snap.collector_status if snap else "initializing",
            "active_endpoint": snap.active_endpoint if snap else "",
            "last_collected_at": snap.collected_at if snap else None,
            "pbs_enabled": settings.pbs.enabled or settings.demo_mode,
            "ssh_enabled": settings.ssh.enabled or settings.demo_mode,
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
            "cluster_trend": engine.storage.get_cluster_trend(hours=hours),
            "alert_events": engine.storage.get_alert_events(limit=60),
            "muted_alerts": engine.storage.get_muted_alerts(),
        }

    @app.get("/api/nodes/{node_name}/trend", dependencies=[Depends(verify_auth)])
    async def get_node_trend(node_name: str, hours: int = Query(24, ge=1, le=168)) -> dict[str, Any]:
        return {"node": node_name, "hours": hours, "points": engine.storage.get_node_trend(node_name, hours=hours)}

    @app.get("/api/vms/{vmid}/trend", dependencies=[Depends(verify_auth)])
    async def get_vm_trend(
        vmid: int,
        hours: int = Query(24, ge=1, le=168),
        node: str | None = Query(None),
    ) -> dict[str, Any]:
        return {
            "vmid": vmid,
            "node": node,
            "hours": hours,
            "points": engine.storage.get_vm_trend(vmid, hours=hours, node=node),
        }

    @app.post("/api/poll-now", dependencies=[Depends(verify_auth)])
    async def poll_now() -> dict[str, Any]:
        snap = await engine.poll_once()
        return {"status": "ok", "collected_at": snap.collected_at, "collector_status": snap.collector_status}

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
            "VMID", "名稱", "類型", "節點", "狀態", "關鍵標記", "HA狀態", "vCPU", "CPU%",
            "記憶體已用(GB)", "記憶體上限(GB)", "記憶體%", "磁碟讀取(MB/s)", "磁碟寫入(MB/s)",
            "網路接收(MB/s)", "網路傳送(MB/s)", "IP位址", "GuestAgent", "快照數", "掛載ISO", "健檢警示"
        ])
        if snap:
            for vm in snap.vms:
                if vm.template:
                    continue
                writer.writerow([
                    vm.vmid, vm.name, vm.vm_type, vm.node, vm.status,
                    "是" if vm.is_critical else "否",
                    vm.ha_state or "-",
                    vm.cpus, vm.cpu_usage_pct,
                    round(vm.mem_used_bytes / (1024 ** 3), 2),
                    round(vm.mem_max_bytes / (1024 ** 3), 2),
                    vm.mem_usage_pct,
                    round(vm.disk_read_bps / (1024 ** 2), 2),
                    round(vm.disk_write_bps / (1024 ** 2), 2),
                    round(vm.net_in_bps / (1024 ** 2), 2),
                    round(vm.net_out_bps / (1024 ** 2), 2),
                    "; ".join(vm.ip_addresses),
                    "正常" if vm.agent_running else ("已啟用無回應" if vm.agent_enabled else "未啟用"),
                    len(vm.snapshots),
                    vm.mounted_iso,
                    " | ".join(vm.config_warnings),
                ])
        return Response(
            content=buf.getvalue().encode("utf-8"),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="proxmox_vms.csv"'},
        )

    @app.get("/api/export/backups.csv", dependencies=[Depends(verify_auth)])
    async def export_backups_csv() -> Response:
        snap = engine.latest_snapshot
        buf = io.StringIO()
        buf.write("\ufeff")
        writer = csv.writer(buf)
        writer.writerow([
            "VMID", "名稱", "節點", "類型", "執行狀態", "關鍵VM", "備份來源", "Datastore",
            "最後備份時間(UTC)", "距今小時數(RPO)", "備份大小(GB)", "Verify狀態", "RPO評估", "說明"
        ])
        if snap:
            for b in snap.backup_coverage:
                writer.writerow([
                    b.vmid, b.vm_name, b.node, b.vm_type, b.vm_status,
                    "是" if b.is_critical else "否",
                    b.source, b.datastore, b.last_backup_at,
                    b.age_hours if b.age_hours is not None else "無紀錄",
                    round(b.backup_size_bytes / (1024 ** 3), 2) if b.backup_size_bytes else 0,
                    b.verify_state, b.rpo_status, b.note,
                ])
        return Response(
            content=buf.getvalue().encode("utf-8"),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="proxmox_backup_rpo_audit.csv"'},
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
                writer.writerow([
                    a.severity, a.category, a.target, a.title, a.message,
                    a.recommendation, "是" if a.muted else "否", a.mute_reason,
                ])
        return Response(
            content=buf.getvalue().encode("utf-8"),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="proxmox_alerts.csv"'},
        )

    @app.get("/api/export/snapshot.json", dependencies=[Depends(verify_auth)])
    async def export_snapshot_json() -> JSONResponse:
        snap = engine.latest_snapshot
        return JSONResponse(
            content=snap.to_dict() if snap else {},
            headers={"Content-Disposition": 'attachment; filename="proxmox_snapshot.json"'},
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
    parser = argparse.ArgumentParser(description="Proxmox VE Cluster 全方位即時監控系統")
    parser.add_argument("--config", type=str, default=None, help="YAML 設定檔路徑（預設自動尋找 config.yaml）")
    parser.add_argument("--demo", action="store_true", help="啟用離線模擬模式（無須連線真實 PVE / PBS）")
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
        "啟動 Proxmox VE 監控系統 (%s) -> http://%s:%d",
        "離線 Demo 模式" if settings.demo_mode else settings.proxmox.cluster_name,
        settings.host,
        settings.port,
    )
    uvicorn.run(app, host=settings.host, port=settings.port, log_level="info")


if __name__ == "__main__":
    main()
