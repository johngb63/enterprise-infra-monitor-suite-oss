"""FortiWAN (FWN1000B) 全方位即時監控系統主程式（FastAPI + SNMP + UDP Syslog + Web 儀表板）。"""

from __future__ import annotations

import argparse
import asyncio
import csv
import io
import logging
import secrets
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import uvicorn
from fastapi import Body, Depends, FastAPI, HTTPException, Query, Response, status
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials

from app.analyzers.security_analyzer import analyze_security_events, load_asa_attack_ips
from app.analyzers.threat_intel import ThreatIntelManager, classify_ip_origin, fetch_guest_inventory_map, scan_nginx_access_logs
from app.collectors.demo_collector import FortiwanDemoCollector
from app.collectors.snmp_collector import FortiwanSnmpCollector
from app.collectors.ssh_collector import FortiwanSshCollector
from app.collectors.syslog_listener import FortiwanSyslogListener
from app.config import AppSettings, load_config
from app.exporters.prometheus import render_prometheus_metrics
from app.exporters.zabbix import build_zabbix_lld, build_zabbix_stats
from app.models import PollSnapshot, SyslogEvent, utc_now_iso
from app.storage import Storage

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s - %(message)s",
)
logger = logging.getLogger("fortiwan_monitor")

WEB_DIR = Path(__file__).parent / "web"


class MonitorEngine:
    """整合 SNMP / 可選 SSH / UDP Syslog / Demo 與 SQLite 的核心監控引擎。"""

    def __init__(self, settings: AppSettings) -> None:
        self.settings = settings
        self.storage = Storage(settings.database_path)
        self.snmp_collector = FortiwanSnmpCollector(settings.fortiwan)
        self.ssh_collector = FortiwanSshCollector(settings.fortiwan)
        self.demo_collector = FortiwanDemoCollector(
            device_name=f"{settings.fortiwan.name} (Demo)",
            device_host=settings.fortiwan.host,
        )
        self.syslog_listener = FortiwanSyslogListener(settings.fortiwan.syslog, self._on_syslog_event)
        self.threat_intel = ThreatIntelManager(
            cache_dir=Path(settings.database_path).parent,
            enabled=settings.fortiwan.threat_intel_enabled and not settings.demo_mode,
            custom_bad_ips=settings.fortiwan.custom_bad_ips,
        )
        self.guest_inventory_cache: dict[str, dict[str, Any]] = {}
        self.latest_snapshot: PollSnapshot | None = None
        self.overview_cache: dict[str, Any] | None = None
        self.security_report_cache: dict[str, Any] | None = None
        self.intel_cache: list[dict[str, Any]] | None = None
        self.syslog_summary_cache: dict[str, Any] | None = None
        self._cache_refresh_event = asyncio.Event()
        self._cache_lock = asyncio.Lock()
        self._poll_lock = asyncio.Lock()
        self._tasks: list[asyncio.Task[Any]] = []
        self._stopped = asyncio.Event()

    def _assets_as_dicts(self) -> list[dict[str, Any]]:
        return [
            {
                "vip": a.vip,
                "internal_ip": a.internal_ip,
                "label": a.label,
                "services": a.services,
                "ports": a.ports,
                "any_port": a.any_port,
                "risk_note": a.risk_note,
            }
            for a in self.settings.fortiwan.exposed_assets
        ]

    def build_security_report_sync(self, hours: int = 24) -> dict[str, Any]:
        snap = self.latest_snapshot
        wan_ips = {w.ipv4_address for w in snap.wan_links if w.ipv4_address} if snap else set()
        events = self.storage.get_events_for_security_analysis(window_hours=hours)
        muted_map = self.storage.get_muted_findings()
        asa_ips = load_asa_attack_ips(self.settings.fortiwan.asa_monitor_db_path, window_hours=hours)
        vip_hist = self.storage.get_vip_last_seen_all_time()
        nginx_attacks = scan_nginx_access_logs(self.settings.fortiwan.nginx_access_logs, window_hours=hours)
        report = analyze_security_events(
            events=events,
            wan_ips=wan_ips,
            exposed_assets=self._assets_as_dicts(),
            muted_findings=muted_map,
            asa_attack_ips=asa_ips,
            vip_all_time_hits=vip_hist,
            guest_inventory=self.guest_inventory_cache,
            threat_intel=self.threat_intel,
            nginx_web_attacks=nginx_attacks,
            window_hours=hours,
            high_freq_deny_threshold=max(5, self.settings.alerts.deny_threshold // 2),
            fanout_web_exclude_cidrs=self.settings.alerts.fanout_web_exclude_cidrs,
        )
        report["generated_at"] = utc_now_iso()
        report["device_name"] = self.settings.fortiwan.name
        report["device_host"] = self.settings.fortiwan.host
        report["asa_monitor_url"] = self.settings.fortiwan.asa_monitor_url
        report["asa_db_connected"] = bool(
            self.settings.fortiwan.asa_monitor_db_path and Path(self.settings.fortiwan.asa_monitor_db_path).exists()
        )
        return report

    def _build_overview_bundle_sync(self) -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]], dict[str, Any]]:
        settings = self.settings
        snap = self.latest_snapshot
        intel = self.storage.get_source_ip_intelligence(
            window_hours=24,
            deny_window_minutes=settings.alerts.deny_window_minutes,
            deny_threshold=settings.alerts.deny_threshold,
        )
        vip_stats = self.storage.get_vip_access_stats(window_hours=24, limit=30)
        dnat_vip_stats = self.storage.get_dnat_vip_stats(window_hours=24, limit=50)
        syslog_summary = self.storage.get_syslog_summary(window_hours=24)
        trend = self.storage.get_trend(hours=24)
        sec_report = self.build_security_report_sync(hours=24)
        sec_sum = sec_report["summary"]

        alerts_active: list[dict[str, str]] = []
        if snap:
            for w in snap.wan_links:
                if w.status == "failed":
                    alerts_active.append({"level": "critical", "title": f"{w.name} 線路中斷", "detail": f"IP {w.ipv4_address} ({w.note})"})
            if snap.system.cpu_usage_pct is not None and snap.system.cpu_usage_pct >= settings.alerts.cpu_warn_percent:
                alerts_active.append({"level": "warning", "title": "CPU 使用率偏高", "detail": f"目前 {snap.system.cpu_usage_pct}%"})
            if snap.system.disk_usage_pct is not None and snap.system.disk_usage_pct >= settings.alerts.disk_warn_percent:
                alerts_active.append({"level": "warning", "title": "硬碟空間偏高", "detail": f"目前 {snap.system.disk_usage_pct}%"})
            total_wan_mbps = sum(w.total_mbps for w in snap.wan_links)
            if settings.alerts.wan_bandwidth_mbps > 0:
                bw_pct = total_wan_mbps / settings.alerts.wan_bandwidth_mbps * 100.0
                if bw_pct >= settings.alerts.bandwidth_warn_percent:
                    alerts_active.append({"level": "warning", "title": "WAN 頻寬逼近上限", "detail": f"目前 {total_wan_mbps:.1f} Mbps ({bw_pct:.1f}%)"})

        for f in sec_report.get("findings") or []:
            if f.get("disposition") != "unblocked":
                continue
            lvl = "critical" if f.get("severity") == "high" else "warning"
            alerts_active.append(
                {
                    "id": str(f.get("id") or ""),
                    "level": lvl,
                    "target": str(f.get("raw_source_ip") or "FortiWAN"),
                    "title": str(f.get("title") or "FortiWAN 資安異常"),
                    "detail": f"{f.get('source_summary', '')} → {f.get('target_summary', '')}",
                    "recommendation": str(f.get("recommendation") or ""),
                }
            )
        if syslog_summary.get("ar_route_fail_24h", 0) > 0 and not any("AR=NONE" in a["title"] for a in alerts_active):
            alerts_active.append(
                {
                    "level": "critical",
                    "title": "Auto Routing 出現 AR=NONE 選路失敗",
                    "detail": f"過去 24 小時共 {syslog_summary['ar_route_fail_24h']} 次",
                }
            )

        for item in intel:
            orig = classify_ip_origin(item["source_ip"])
            item["origin_tag"] = orig["tag"]
            item["threat_intel"] = self.threat_intel.lookup(item["source_ip"]) or ""

        guest_labels = {ip: f"{g['name']} ({g['host']})" for ip, g in self.guest_inventory_cache.items() if g.get("name")}

        overview = {
            "demo_mode": settings.demo_mode,
            "timezone": settings.timezone,
            "asa_monitor_url": settings.fortiwan.asa_monitor_url,
            "poll_interval_seconds": settings.fortiwan.snmp.poll_interval_seconds,
            "syslog_listening": self.syslog_listener.is_running,
            "syslog_udp_port": settings.fortiwan.syslog.udp_port,
            "alert_config": {
                "deny_window_minutes": settings.alerts.deny_window_minutes,
                "deny_threshold": settings.alerts.deny_threshold,
                "wan_bandwidth_mbps": settings.alerts.wan_bandwidth_mbps,
                "bandwidth_warn_percent": settings.alerts.bandwidth_warn_percent,
            },
            "alerts_active": alerts_active,
            "snapshot": snap.to_dict() if snap else None,
            "syslog_summary": syslog_summary,
            "source_ip_intel": intel,
            "dnat_vip_stats": dnat_vip_stats,
            "vip_access_stats": vip_stats,
            "asset_labels": guest_labels
            | {a.vip: a.label for a in settings.fortiwan.exposed_assets if a.vip and a.label}
            | {a.internal_ip: a.label for a in settings.fortiwan.exposed_assets if a.internal_ip and a.label},
            "security_badge": {
                "action_required_count": sec_sum["action_required_count"],
                "blocked_count": sec_sum["blocked_count"],
                "high_count": sec_sum["high_count"],
                "medium_count": sec_sum["medium_count"],
                "total_findings": sec_sum["total_findings"],
                "noise_reduction_pct": sec_sum["noise_reduction_pct"],
            },
            "trend_24h": trend,
        }
        return overview, sec_report, intel, syslog_summary

    async def refresh_caches(self) -> dict[str, Any]:
        """於背景執行緒重算 overview / security_report 快取，避免阻塞 FastAPI 事件迴圈。"""
        async with self._cache_lock:
            overview, sec_report, intel, syslog_summary = await asyncio.to_thread(self._build_overview_bundle_sync)
            self.overview_cache = overview
            self.security_report_cache = sec_report
            self.intel_cache = intel
            self.syslog_summary_cache = syslog_summary
            return overview

    async def refresh_security_report_cache(self) -> dict[str, Any]:
        report = await asyncio.to_thread(self.build_security_report_sync, 24)
        self.security_report_cache = report
        self._cache_refresh_event.set()
        return report

    def request_cache_refresh(self) -> None:
        self._cache_refresh_event.set()

    async def _cache_loop(self) -> None:
        while not self._stopped.is_set():
            try:
                await self.refresh_caches()
            except Exception as exc:
                logger.exception("背景更新總覽快取失敗: %s", exc)
            self._cache_refresh_event.clear()
            try:
                await asyncio.wait_for(self._cache_refresh_event.wait(), timeout=15)
            except asyncio.TimeoutError:
                pass

    def _on_syslog_event(self, event: SyslogEvent) -> None:
        self.storage.save_syslog_event(event)

    async def poll_once(self) -> PollSnapshot:
        """執行一次完整的 FortiWAN 狀態輪詢並寫入 SQLite。"""
        async with self._poll_lock:
            if self.settings.demo_mode:
                snapshot = self.demo_collector.collect()
                tick_ev = self.demo_collector.generate_tick_syslog_event()
                if tick_ev is not None:
                    self.storage.save_syslog_event(tick_ev)
            else:
                snapshot = await self.snmp_collector.collect()
                if self.settings.fortiwan.ssh.enabled:
                    ssh_res = await asyncio.to_thread(self.ssh_collector.collect)
                    snapshot.extra_metrics["ssh_supplement"] = ssh_res
                    data = ssh_res.get("data", {})
                    if data.get("firmware_version"):
                        snapshot.system.firmware_version = data["firmware_version"]
                    if data.get("serial_number"):
                        snapshot.system.serial_number = data["serial_number"]
                    if data.get("model"):
                        snapshot.system.model = data["model"]
                    if snapshot.system.cpu_usage_pct is None and "cpu_usage_pct" in data:
                        snapshot.system.cpu_usage_pct = data["cpu_usage_pct"]
                    if snapshot.system.memory_usage_pct is None and "memory_usage_pct" in data:
                        snapshot.system.memory_usage_pct = data["memory_usage_pct"]
                    if snapshot.system.disk_usage_pct is None and "disk_usage_pct" in data:
                        snapshot.system.disk_usage_pct = data["disk_usage_pct"]

            self.latest_snapshot = snapshot
            self.storage.save_snapshot(snapshot)
            return snapshot

    async def _poll_loop(self) -> None:
        interval = max(5, self.settings.fortiwan.snmp.poll_interval_seconds)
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

    async def _intel_loop(self) -> None:
        """背景定期更新開源 C2 / 惡意 IP 情資與同機 27 台 Guest VM 資產對照表（不阻塞 HTTP 回應）。"""
        while not self._stopped.is_set():
            try:
                if not self.settings.demo_mode:
                    await asyncio.to_thread(self.threat_intel.refresh_sync, False)
                    if self.settings.fortiwan.guest_monitor_url:
                        gmap = await asyncio.to_thread(
                            fetch_guest_inventory_map,
                            self.settings.fortiwan.guest_monitor_url,
                            self.settings.web_auth.username,
                            self.settings.web_auth.password,
                        )
                        if gmap:
                            self.guest_inventory_cache = gmap
            except Exception as exc:
                logger.debug("背景更新威脅情資/資產清冊略過: %s", exc)
            try:
                await asyncio.wait_for(self._stopped.wait(), timeout=600)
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

        await self.poll_once()
        try:
            await self.refresh_caches()
        except Exception as exc:
            logger.warning("啟動預熱快取略過: %s", exc)
        self._tasks.append(asyncio.create_task(self._poll_loop(), name="fortiwan-poll-loop"))
        self._tasks.append(asyncio.create_task(self._cache_loop(), name="fortiwan-cache-loop"))
        self._tasks.append(asyncio.create_task(self._prune_loop(), name="fortiwan-prune-loop"))
        self._tasks.append(asyncio.create_task(self._intel_loop(), name="fortiwan-intel-loop"))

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
                headers={"WWW-Authenticate": 'Basic realm="FortiWAN Monitor"'},
            )
        user_ok = secrets.compare_digest(credentials.username, settings.web_auth.username)
        pass_ok = secrets.compare_digest(credentials.password, settings.web_auth.password)
        if not (user_ok and pass_ok):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="帳號或密碼錯誤",
                headers={"WWW-Authenticate": 'Basic realm="FortiWAN Monitor"'},
            )

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        await engine.start()
        try:
            yield
        finally:
            await engine.stop()

    app = FastAPI(
        title="FortiWAN (FWN1000B) Monitor",
        version="1.0.0",
        lifespan=lifespan,
    )
    app.state.engine = engine

    @app.get("/", response_class=HTMLResponse, dependencies=[Depends(verify_auth)])
    async def index() -> HTMLResponse:
        html_path = WEB_DIR / "index.html"
        return HTMLResponse(content=html_path.read_text(encoding="utf-8"))

    @app.get("/security", response_class=HTMLResponse, dependencies=[Depends(verify_auth)])
    async def security_page() -> HTMLResponse:
        html_path = WEB_DIR / "security.html"
        return HTMLResponse(content=html_path.read_text(encoding="utf-8"))

    @app.get("/api/health")
    async def health() -> dict[str, Any]:
        snap = engine.latest_snapshot
        return {
            "status": "ok",
            "demo_mode": settings.demo_mode,
            "device_name": settings.fortiwan.name,
            "device_host": settings.fortiwan.host,
            "collector_status": snap.collector_status if snap else "initializing",
            "last_collected_at": snap.collected_at if snap else None,
            "syslog_listening": engine.syslog_listener.is_running,
            "syslog_udp_port": settings.fortiwan.syslog.udp_port,
            "syslog_error": engine.syslog_listener.last_error,
        }

    @app.get("/api/overview", dependencies=[Depends(verify_auth)])
    async def get_overview() -> dict[str, Any]:
        cached = engine.overview_cache
        if cached is None:
            cached = await engine.refresh_caches()
        if engine.latest_snapshot is not None:
            snap_dict = engine.latest_snapshot.to_dict()
            if cached.get("snapshot") is None or cached["snapshot"].get("collected_at") != snap_dict.get("collected_at"):
                return {**cached, "snapshot": snap_dict}
        return cached

    @app.get("/api/security/report", dependencies=[Depends(verify_auth)])
    async def get_security_report(hours: int = Query(default=24, ge=1, le=168)) -> dict[str, Any]:
        if hours == 24 and engine.security_report_cache is not None:
            return engine.security_report_cache
        if hours == 24:
            await engine.refresh_caches()
            if engine.security_report_cache is not None:
                return engine.security_report_cache
        return await asyncio.to_thread(engine.build_security_report_sync, hours)

    @app.post("/api/security/mute", dependencies=[Depends(verify_auth)])
    async def mute_security_finding(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        fid = str(payload.get("finding_id", "")).strip()
        if not fid:
            raise HTTPException(status_code=400, detail="缺少 finding_id")
        note = str(payload.get("note", "")).strip()
        await asyncio.to_thread(engine.storage.mute_finding, fid, note)
        await engine.refresh_security_report_cache()
        return {"status": "ok", "finding_id": fid}

    @app.post("/api/security/unmute", dependencies=[Depends(verify_auth)])
    async def unmute_security_finding(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        fid = str(payload.get("finding_id", "")).strip()
        if not fid:
            raise HTTPException(status_code=400, detail="缺少 finding_id")
        await asyncio.to_thread(engine.storage.unmute_finding, fid)
        await engine.refresh_security_report_cache()
        return {"status": "ok", "finding_id": fid}

    @app.get("/api/export/blocklist.txt", dependencies=[Depends(verify_auth)])
    async def export_blocklist_txt(hours: int = Query(default=24, ge=1, le=168)) -> Response:
        if hours == 24 and engine.security_report_cache is not None:
            report = engine.security_report_cache
        else:
            report = await asyncio.to_thread(engine.build_security_report_sync, hours)
        lines = [
            f"# FortiWAN Inbound/Outbound Recommended Blocklist (last {hours}h, generated {report['generated_at']})",
            "# 說明：FortiWAN 為企業總出口（ASA 僅做 VPN），建議直接於 FortiWAN Firewall 建立黑名單規則阻斷以下高危公網 IP",
            "# Format: IP  # [優先度] 來源屬性 / 情資庫 / 命中次數 / 原因",
        ]
        for item in report.get("recommended_blocklist", []):
            urg = "[優先封鎖] " if item.get("urgent") else "[掃描攔截] "
            ti = f" [{item['threat_intel']}]" if item.get("threat_intel") else ""
            orig = item.get("origin", "")
            lines.append(f"{item['ip']}  # {urg}{orig}{ti} | {item['hits']} hits ({', '.join(item['reasons'])})")
        body = "\n".join(lines) + "\n"
        return Response(
            content=body.encode("utf-8"),
            media_type="text/plain; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="fortiwan_blocklist_{hours}h.txt"'},
        )

    @app.get("/api/export/security.csv", dependencies=[Depends(verify_auth)])
    async def export_security_csv(hours: int = Query(default=24, ge=1, le=168)) -> Response:
        if hours == 24 and engine.security_report_cache is not None:
            report = engine.security_report_cache
        else:
            report = await asyncio.to_thread(engine.build_security_report_sync, hours)
        buf = io.StringIO()
        buf.write("\ufeff")
        writer = csv.writer(buf)
        writer.writerow(
            [
                "disposition",
                "severity",
                "category",
                "rule_code",
                "title",
                "source",
                "target",
                "event_count",
                "first_seen",
                "last_seen",
                "reason",
                "recommendation",
            ]
        )
        for f in report["findings"]:
            writer.writerow(
                [
                    f.get("disposition_label", ""),
                    f["severity"],
                    f["category"],
                    f["rule_code"],
                    f["title"],
                    f["source_summary"],
                    f["target_summary"],
                    f["event_count"],
                    f["first_seen"],
                    f["last_seen"],
                    f["reason"],
                    f["recommendation"],
                ]
            )
        return Response(
            content=buf.getvalue().encode("utf-8"),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="fortiwan_security_{hours}h.csv"'},
        )

    @app.get("/api/syslog", dependencies=[Depends(verify_auth)])
    async def get_syslog(
        limit: int = Query(default=150, ge=1, le=1000),
        source_ip: str = Query(default=""),
        dest_ip: str = Query(default=""),
        log_type: str = Query(default=""),
        action: str = Query(default=""),
        search: str = Query(default=""),
    ) -> dict[str, Any]:
        events = await asyncio.to_thread(
            engine.storage.get_recent_syslog_events,
            limit=limit,
            source_ip=source_ip.strip(),
            dest_ip=dest_ip.strip(),
            log_type=log_type.strip(),
            action=action.strip(),
            search=search.strip(),
        )
        return {"count": len(events), "events": events}

    @app.post("/api/poll-now", dependencies=[Depends(verify_auth)])
    async def poll_now() -> dict[str, Any]:
        snap = await engine.poll_once()
        return {"status": snap.collector_status, "collected_at": snap.collected_at, "errors": snap.collector_errors}

    @app.get("/api/export/interfaces.csv", dependencies=[Depends(verify_auth)])
    async def export_interfaces_csv() -> Response:
        snap = engine.latest_snapshot
        buf = io.StringIO()
        buf.write("\ufeff")
        writer = csv.writer(buf)
        writer.writerow(
            [
                "if_index",
                "name",
                "alias",
                "admin_status",
                "oper_status",
                "speed_mbps",
                "in_mbps",
                "out_mbps",
                "in_pps",
                "out_pps",
                "in_errors",
                "out_errors",
                "in_discards",
                "out_discards",
            ]
        )
        if snap:
            for i in snap.interfaces:
                writer.writerow(
                    [
                        i.if_index,
                        i.name,
                        i.alias,
                        i.admin_status,
                        i.oper_status,
                        i.speed_mbps,
                        i.in_mbps,
                        i.out_mbps,
                        i.in_pps,
                        i.out_pps,
                        i.in_errors,
                        i.out_errors,
                        i.in_discards,
                        i.out_discards,
                    ]
                )
        return Response(
            content=buf.getvalue().encode("utf-8"),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="fortiwan_interfaces.csv"'},
        )

    @app.get("/api/export/syslog.csv", dependencies=[Depends(verify_auth)])
    async def export_syslog_csv(limit: int = Query(default=500, ge=1, le=5000)) -> Response:
        events = await asyncio.to_thread(engine.storage.get_recent_syslog_events, limit=limit)
        buf = io.StringIO()
        buf.write("\ufeff")
        writer = csv.writer(buf)
        writer.writerow(
            [
                "received_at",
                "log_type",
                "action",
                "severity",
                "protocol",
                "source_ip",
                "source_port",
                "dest_ip",
                "dest_port",
                "translated_ip",
                "wan_index",
                "packet_bytes",
                "message",
            ]
        )
        for ev in events:
            writer.writerow(
                [
                    ev["received_at"],
                    ev["log_type"],
                    ev["action"],
                    ev["severity"],
                    ev["protocol"],
                    ev["source_ip"],
                    ev["source_port"] or "",
                    ev["dest_ip"],
                    ev["dest_port"] or "",
                    ev["translated_ip"],
                    ev["wan_index"],
                    ev["packet_bytes"],
                    ev["message"],
                ]
            )
        return Response(
            content=buf.getvalue().encode("utf-8"),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="fortiwan_syslog.csv"'},
        )

    @app.get("/api/export/snapshot.json", dependencies=[Depends(verify_auth)])
    async def export_snapshot_json() -> JSONResponse:
        snap = engine.latest_snapshot
        return JSONResponse(
            content=snap.to_dict() if snap else {},
            headers={"Content-Disposition": 'attachment; filename="fortiwan_snapshot.json"'},
        )

    @app.get("/metrics")
    async def metrics() -> PlainTextResponse:
        if engine.intel_cache is not None and engine.syslog_summary_cache is not None:
            intel = engine.intel_cache
            syslog_summary = engine.syslog_summary_cache
        else:
            intel = await asyncio.to_thread(
                engine.storage.get_source_ip_intelligence,
                window_hours=24,
                deny_window_minutes=settings.alerts.deny_window_minutes,
                deny_threshold=settings.alerts.deny_threshold,
            )
            syslog_summary = await asyncio.to_thread(engine.storage.get_syslog_summary, window_hours=24)
        payload = render_prometheus_metrics(engine.latest_snapshot, intel, syslog_summary)
        return PlainTextResponse(content=payload.decode("utf-8"), media_type="text/plain; version=0.0.4; charset=utf-8")

    @app.get("/api/zabbix/lld")
    async def zabbix_lld() -> dict[str, Any]:
        return build_zabbix_lld(engine.latest_snapshot)

    @app.get("/api/zabbix/stats")
    async def zabbix_stats() -> dict[str, Any]:
        if engine.intel_cache is not None and engine.syslog_summary_cache is not None:
            intel = engine.intel_cache
            syslog_summary = engine.syslog_summary_cache
        else:
            intel = await asyncio.to_thread(
                engine.storage.get_source_ip_intelligence,
                window_hours=24,
                deny_window_minutes=settings.alerts.deny_window_minutes,
                deny_threshold=settings.alerts.deny_threshold,
            )
            syslog_summary = await asyncio.to_thread(engine.storage.get_syslog_summary, window_hours=24)
        return build_zabbix_stats(engine.latest_snapshot, intel, syslog_summary)

    return app


def main() -> None:
    parser = argparse.ArgumentParser(description="FortiWAN (FWN1000B) 全方位即時監控系統")
    parser.add_argument("--config", default="config.yaml", help="YAML 設定檔路徑（預設 config.yaml）")
    parser.add_argument("--demo", action="store_true", help="啟用離線模擬模式（無須連線真實 FortiWAN）")
    parser.add_argument("--host", default=None, help="覆寫 Web 綁定位址")
    parser.add_argument("--port", type=int, default=None, help="覆寫 Web 連接埠")
    args = parser.parse_args()

    settings = load_config(config_path=args.config, demo_override=args.demo)
    if args.host:
        settings.host = args.host
    if args.port:
        settings.port = args.port

    app = create_app(settings)
    uvicorn.run(app, host=settings.host, port=settings.port, log_level="info")


if __name__ == "__main__":
    main()
