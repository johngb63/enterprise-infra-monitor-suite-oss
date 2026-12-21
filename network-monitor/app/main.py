"""企業網路交換器監控戰情室 FastAPI 主程式（支援 SNMPv2c/v3、ICMP、CDP 拓樸、Prometheus 與 SSO Portal）。"""

from __future__ import annotations

import argparse
import asyncio
import logging
import secrets
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import uvicorn
from fastapi import Body, Depends, FastAPI, HTTPException, Query, status
from fastapi.responses import HTMLResponse, PlainTextResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials

from app.analyzers.network_analyzer import build_summary, build_topology, evaluate_alerts_and_health
from app.collectors.snmp_collector import NetworkCollector
from app.config import NetworkAppSettings, load_config
from app.demo import build_demo_switches
from app.models import NetworkSnapshot, utc_now_iso
from app.storage import NetworkStorage

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s - %(message)s")
logger = logging.getLogger("network_monitor")

WEB_DIR = Path(__file__).parent / "web"


class NetworkMonitorEngine:
    def __init__(self, settings: NetworkAppSettings) -> None:
        self.settings = settings
        self.collector = NetworkCollector(
            settings.switches,
            timeout_seconds=settings.timeout_seconds,
            retries=settings.retries,
        )
        self.storage = NetworkStorage(settings.database_path, retention_days=settings.retention_days)
        self.latest_snapshot: NetworkSnapshot | None = None
        self._lock = asyncio.Lock()
        self._stopped = asyncio.Event()
        self._task: asyncio.Task[Any] | None = None

    def _finalize(self, switches: list[Any]) -> NetworkSnapshot:
        muted = self.storage.get_muted_keys()
        alerts = evaluate_alerts_and_health(switches, self.settings.alerts, muted)
        nodes, edges = build_topology(switches, self.settings.discovered_notes)
        snap = NetworkSnapshot(
            collected_at=utc_now_iso(),
            collector_status="ok",
            site_name=self.settings.site_name,
            switches=switches,
            topology_nodes=nodes,
            topology_edges=edges,
            alerts=alerts,
        )
        snap.summary = build_summary(snap)
        return snap

    async def poll_once(self) -> NetworkSnapshot:
        async with self._lock:
            if self.settings.demo_mode:
                switches = build_demo_switches()
            else:
                switches = await self.collector.collect_all()
            snap = self._finalize(switches)
            self.latest_snapshot = snap
            try:
                self.storage.save_snapshot(snap)
            except Exception as exc:
                logger.warning("寫入 SQLite 歷史紀錄失敗: %s", exc)
            return snap

    def refresh_alerts(self) -> None:
        if not self.latest_snapshot:
            return
        muted = self.storage.get_muted_keys()
        self.latest_snapshot.alerts = evaluate_alerts_and_health(
            self.latest_snapshot.switches, self.settings.alerts, muted
        )
        self.latest_snapshot.summary = build_summary(self.latest_snapshot)

    async def _loop(self) -> None:
        while not self._stopped.is_set():
            try:
                await self.poll_once()
            except Exception as exc:
                logger.warning("背景網路輪詢失敗: %s", exc)
            try:
                await asyncio.wait_for(self._stopped.wait(), timeout=self.settings.poll_interval_seconds)
            except asyncio.TimeoutError:
                pass

    async def start(self) -> None:
        await self.poll_once()
        if not self.settings.demo_mode:
            self._task = asyncio.create_task(self._loop(), name="network-poll-loop")

    async def stop(self) -> None:
        self._stopped.set()
        if self._task:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)


def create_app(settings: NetworkAppSettings) -> FastAPI:
    engine = NetworkMonitorEngine(settings)
    security = HTTPBasic(auto_error=False)

    def verify_auth(creds: HTTPBasicCredentials | None = Depends(security)) -> None:
        if not settings.auth_enabled:
            return
        if creds and secrets.compare_digest(creds.username, settings.auth_username) and secrets.compare_digest(
            creds.password, settings.auth_password
        ):
            return
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="需要驗證",
            headers={"WWW-Authenticate": 'Basic realm="Network Monitor"'},
        )

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        await engine.start()
        try:
            yield
        finally:
            await engine.stop()

    app = FastAPI(title=settings.site_name, version="1.0.0", lifespan=lifespan)

    @app.get("/api/health")
    async def health() -> dict[str, Any]:
        return {"status": "ok", "site_name": settings.site_name, "demo_mode": settings.demo_mode}

    @app.get("/", response_class=HTMLResponse, dependencies=[Depends(verify_auth)])
    async def index() -> HTMLResponse:
        return HTMLResponse(content=(WEB_DIR / "index.html").read_text(encoding="utf-8"))

    @app.get("/api/overview", dependencies=[Depends(verify_auth)])
    async def overview() -> dict[str, Any]:
        snap = engine.latest_snapshot
        return {
            "site_name": settings.site_name,
            "demo_mode": settings.demo_mode,
            "snapshot": snap.to_dict() if snap else None,
        }

    @app.get("/api/history", dependencies=[Depends(verify_auth)])
    async def history(hours: int = Query(24, ge=1, le=720), ip: str | None = None) -> dict[str, Any]:
        return {"hours": hours, "ip": ip, "rows": engine.storage.get_history(hours=hours, ip=ip)}

    @app.post("/api/poll-now", dependencies=[Depends(verify_auth)])
    async def poll_now() -> dict[str, Any]:
        snap = await engine.poll_once()
        return {"status": "ok", "collected_at": snap.collected_at, "summary": snap.summary}

    @app.post("/api/alerts/mute", dependencies=[Depends(verify_auth)])
    async def mute_alert(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        key = str(payload.get("alert_key") or "").strip()
        if not key:
            raise HTTPException(status_code=400, detail="缺少 alert_key")
        engine.storage.mute(key, str(payload.get("reason") or ""))
        engine.refresh_alerts()
        return {"status": "ok", "alert_key": key}

    @app.post("/api/alerts/unmute", dependencies=[Depends(verify_auth)])
    async def unmute_alert(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        key = str(payload.get("alert_key") or "").strip()
        engine.storage.unmute(key)
        engine.refresh_alerts()
        return {"status": "ok", "alert_key": key}

    metrics_deps = [Depends(verify_auth)] if settings.protect_metrics else []

    @app.get("/metrics", response_class=PlainTextResponse, dependencies=metrics_deps)
    async def metrics() -> PlainTextResponse:
        snap = engine.latest_snapshot
        lines: list[str] = []
        if snap:
            for sw in snap.switches:
                lbl = f'name="{sw.name}",ip="{sw.ip}",model="{sw.model}"'
                lines.append(f"network_switch_up{{{lbl}}} {1 if sw.reachable else 0}")
                lines.append(f"network_switch_snmp_up{{{lbl}}} {1 if sw.snmp_ok else 0}")
                if sw.cpu_pct is not None:
                    lines.append(f"network_switch_cpu_percent{{{lbl}}} {sw.cpu_pct}")
                if sw.mem_pct is not None:
                    lines.append(f"network_switch_mem_percent{{{lbl}}} {sw.mem_pct}")
                if sw.icmp_rtt_ms is not None:
                    lines.append(f"network_switch_rtt_ms{{{lbl}}} {sw.icmp_rtt_ms}")
                lines.append(f"network_switch_up_ports{{{lbl}}} {sw.up_ports}")
                for iface in sw.interfaces:
                    if iface.is_critical or iface.oper_status == "up":
                        il = f'name="{sw.name}",ip="{sw.ip}",iface="{iface.name}"'
                        lines.append(f"network_if_oper_up{{{il}}} {1 if iface.oper_status == 'up' else 0}")
                        lines.append(f"network_if_in_mbps{{{il}}} {iface.in_mbps}")
                        lines.append(f"network_if_out_mbps{{{il}}} {iface.out_mbps}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/plain; version=0.0.4; charset=utf-8")

    return app


def main() -> None:
    parser = argparse.ArgumentParser(description="企業網路交換器監控戰情室")
    parser.add_argument("--config", type=str, default=None)
    parser.add_argument("--demo", action="store_true")
    parser.add_argument("--host", type=str, default=None)
    parser.add_argument("--port", type=int, default=None)
    args = parser.parse_args()
    settings = load_config(args.config, demo_override=args.demo)
    if args.host:
        settings.host = args.host
    if args.port:
        settings.port = args.port
    uvicorn.run(create_app(settings), host=settings.host, port=settings.port, log_level="info")


if __name__ == "__main__":
    main()
