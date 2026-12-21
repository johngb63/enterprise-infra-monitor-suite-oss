"""Cisco ASA 5525-X 全方位 VPN 監控系統主程式（FastAPI + 排程採集 + Syslog + Web 儀表板）。"""

from __future__ import annotations

import argparse
import asyncio
import logging
import secrets
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import uvicorn
from fastapi import Depends, FastAPI, HTTPException, Query, Response, status
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials

from app.collectors.demo_collector import DemoCollector
from app.collectors.snmp_collector import AsaSnmpCollector
from app.collectors.ssh_collector import AsaSshCollector
from app.collectors.syslog_listener import AsaSyslogListener
from app.config import AppSettings, load_config
from app.exporters.prometheus import render_prometheus_metrics
from app.exporters.zabbix import build_zabbix_lld, build_zabbix_stats
from app.models import PollSnapshot, SyslogEvent
from app.storage import Storage

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s - %(message)s",
)
logger = logging.getLogger("asa_vpn_monitor")

WEB_DIR = Path(__file__).parent / "web"


class MonitorEngine:
    """整合 SSH / SNMP / Syslog / Demo 與 SQLite 的核心監控引擎。"""

    def __init__(self, settings: AppSettings) -> None:
        self.settings = settings
        self.storage = Storage(settings.database_path)
        self.ssh_collector = AsaSshCollector(settings.asa)
        self.snmp_collector = AsaSnmpCollector(settings.asa)
        self.demo_collector = DemoCollector(
            device_name=f"{settings.asa.name} (Demo)",
            device_host=settings.asa.host,
        )
        self.syslog_listener = AsaSyslogListener(settings.asa.syslog, self._on_syslog_event)
        self.latest_snapshot: PollSnapshot | None = None
        self._poll_lock = asyncio.Lock()
        self._tasks: list[asyncio.Task[Any]] = []
        self._stopped = asyncio.Event()

    def _on_syslog_event(self, event: SyslogEvent) -> None:
        self.storage.save_syslog_event(event)

    async def poll_once(self) -> PollSnapshot:
        """執行一次完整的 ASA VPN 狀態輪詢並存入 SQLite。"""
        async with self._poll_lock:
            if self.settings.demo_mode:
                snapshot = self.demo_collector.collect()
            else:
                snapshot = await asyncio.to_thread(self.ssh_collector.collect)
                if self.settings.asa.snmp.enabled:
                    snapshot.snmp_stats = await self.snmp_collector.collect()

            self.latest_snapshot = snapshot
            self.storage.save_snapshot(snapshot)
            return snapshot

    async def _poll_loop(self) -> None:
        interval = max(10, self.settings.asa.ssh.poll_interval_seconds)
        while not self._stopped.is_set():
            try:
                await self.poll_once()
            except Exception as exc:
                logger.exception("背景輪詢發生未預期例外: %s", exc)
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
        if self.settings.demo_mode:
            existing = self.storage.get_recent_syslog_events(limit=1)
            if not existing:
                for ev in self.demo_collector.generate_initial_syslog_events():
                    self.storage.save_syslog_event(ev)
        else:
            await self.syslog_listener.start()

        # 啟動時先做一次輪詢，讓網頁開啟就有資料
        await self.poll_once()
        self._tasks.append(asyncio.create_task(self._poll_loop(), name="asa-poll-loop"))
        self._tasks.append(asyncio.create_task(self._prune_loop(), name="db-prune-loop"))

    async def stop(self) -> None:
        self._stopped.set()
        self.syslog_listener.stop()
        for t in self._tasks:
            t.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks.clear()


def create_app(settings: AppSettings) -> FastAPI:
    engine = MonitorEngine(settings)
    security = HTTPBasic(auto_error=False)

    def verify_auth(credentials: HTTPBasicCredentials | None = Depends(security)) -> None:
        if not settings.web_auth.enabled:
            return
        if credentials is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="需要登入驗證",
                headers={"WWW-Authenticate": 'Basic realm="ASA5525 VPN Monitor"'},
            )
        user_ok = secrets.compare_digest(credentials.username, settings.web_auth.username)
        pass_ok = secrets.compare_digest(credentials.password, settings.web_auth.password)
        if not (user_ok and pass_ok):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="帳號或密碼錯誤",
                headers={"WWW-Authenticate": 'Basic realm="ASA5525 VPN Monitor"'},
            )

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        await engine.start()
        try:
            yield
        finally:
            await engine.stop()

    app = FastAPI(
        title="Cisco ASA 5525-X VPN Monitor",
        version="1.0.0",
        lifespan=lifespan,
    )
    app.state.engine = engine

    @app.get("/", response_class=HTMLResponse, dependencies=[Depends(verify_auth)])
    async def index() -> HTMLResponse:
        html_path = WEB_DIR / "index.html"
        return HTMLResponse(content=html_path.read_text(encoding="utf-8"))

    @app.get("/api/health")
    async def health() -> dict[str, Any]:
        snap = engine.latest_snapshot
        return {
            "status": "ok",
            "demo_mode": settings.demo_mode,
            "device_name": settings.asa.name,
            "device_host": settings.asa.host,
            "collector_status": snap.collector_status if snap else "initializing",
            "last_collected_at": snap.collected_at if snap else None,
            "syslog_listening": engine.syslog_listener.is_running,
            "syslog_udp_port": settings.asa.syslog.udp_port,
        }

    @app.get("/api/overview", dependencies=[Depends(verify_auth)])
    async def get_overview() -> dict[str, Any]:
        snap = engine.latest_snapshot
        intel = engine.storage.get_source_ip_intelligence(
            window_hours=24,
            brute_window_minutes=settings.alerts.failed_login_window_minutes,
            brute_threshold=settings.alerts.failed_login_threshold,
        )
        trends = engine.storage.get_trend_history(hours=24, limit=120)
        return {
            "demo_mode": settings.demo_mode,
            "timezone": settings.timezone,
            "syslog": {
                "enabled": settings.asa.syslog.enabled,
                "listening": engine.syslog_listener.is_running,
                "udp_port": settings.asa.syslog.udp_port,
                "error": engine.syslog_listener.last_error,
            },
            "snapshot": snap.to_dict() if snap else None,
            "source_ip_intel": intel,
            "trends": trends,
            "alerts": {
                "failed_login_window_minutes": settings.alerts.failed_login_window_minutes,
                "failed_login_threshold": settings.alerts.failed_login_threshold,
                "bruteforce_count": sum(1 for x in intel if x["suspected_bruteforce"]),
                "auth_failures_24h": sum(x["fail_24h"] for x in intel),
            },
        }

    @app.post("/api/poll-now", dependencies=[Depends(verify_auth)])
    async def poll_now() -> dict[str, Any]:
        snap = await engine.poll_once()
        return {"status": snap.collector_status, "collected_at": snap.collected_at, "sessions": len(snap.sessions)}

    @app.get("/api/syslog", dependencies=[Depends(verify_auth)])
    async def get_syslog(
        limit: int = Query(default=200, ge=1, le=2000),
        event_type: str | None = Query(default=None),
        source_ip: str | None = Query(default=None),
        username: str | None = Query(default=None),
    ) -> dict[str, Any]:
        events = engine.storage.get_recent_syslog_events(
            limit=limit,
            event_type=event_type or None,
            source_ip=source_ip or None,
            username=username or None,
        )
        return {"count": len(events), "events": events}

    @app.get("/api/export/sessions.csv", dependencies=[Depends(verify_auth)])
    async def export_csv() -> Response:
        snap = engine.latest_snapshot
        rows = [s.to_dict() for s in snap.sessions] if snap else []
        csv_text = engine.storage.export_sessions_csv(rows)
        # 加上 UTF-8 BOM，讓 Windows Excel 直接開啟不亂碼
        return Response(
            content="\ufeff" + csv_text,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="asa5525_vpn_sessions.csv"'},
        )

    @app.get("/api/export/sessions.json", dependencies=[Depends(verify_auth)])
    async def export_json() -> JSONResponse:
        snap = engine.latest_snapshot
        return JSONResponse(
            content=snap.to_dict() if snap else {"sessions": []},
            headers={"Content-Disposition": 'attachment; filename="asa5525_vpn_sessions.json"'},
        )

    @app.get("/metrics", dependencies=[Depends(verify_auth)])
    async def prometheus_metrics() -> PlainTextResponse:
        intel = engine.storage.get_source_ip_intelligence(
            window_hours=24,
            brute_window_minutes=settings.alerts.failed_login_window_minutes,
            brute_threshold=settings.alerts.failed_login_threshold,
        )
        payload = render_prometheus_metrics(engine.latest_snapshot, intel)
        return PlainTextResponse(content=payload.decode("utf-8"), media_type="text/plain; version=0.0.4; charset=utf-8")

    @app.get("/api/zabbix/lld", dependencies=[Depends(verify_auth)])
    async def zabbix_lld() -> dict[str, Any]:
        return build_zabbix_lld(engine.latest_snapshot)

    @app.get("/api/zabbix/stats", dependencies=[Depends(verify_auth)])
    async def zabbix_stats() -> dict[str, Any]:
        intel = engine.storage.get_source_ip_intelligence(
            window_hours=24,
            brute_window_minutes=settings.alerts.failed_login_window_minutes,
            brute_threshold=settings.alerts.failed_login_threshold,
        )
        return build_zabbix_stats(engine.latest_snapshot, intel)

    return app


def main() -> None:
    parser = argparse.ArgumentParser(description="Cisco ASA 5525-X 全方位 VPN 監控系統")
    parser.add_argument("--config", "-c", default="config.yaml", help="YAML 設定檔路徑（預設：config.yaml）")
    parser.add_argument("--demo", action="store_true", help="啟用離線模擬模式（無須連線真實 ASA）")
    parser.add_argument("--host", default=None, help="覆寫網頁監聽位址（預設 0.0.0.0）")
    parser.add_argument("--port", type=int, default=None, help="覆寫網頁監聽埠號（預設 8080）")
    args = parser.parse_args()

    settings = load_config(args.config, demo_override=True if args.demo else None)
    if args.host:
        settings.host = args.host
    if args.port:
        settings.port = args.port

    app = create_app(settings)
    uvicorn.run(app, host=settings.host, port=settings.port, log_level="info")


if __name__ == "__main__":
    main()
