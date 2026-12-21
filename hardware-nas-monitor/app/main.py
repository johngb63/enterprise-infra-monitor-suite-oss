"""通用實體硬體 (Redfish) 與 Synology NAS 監控服務主程式（FastAPI）。"""

from __future__ import annotations

import argparse
import asyncio
import base64
import logging
import secrets
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
import uvicorn
from fastapi import Body, Depends, FastAPI, HTTPException, status
from fastapi.responses import HTMLResponse, PlainTextResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials

from app.collectors.redfish_collector import RedfishCollector
from app.collectors.synology_collector import SynologyCollector
from app.config import HardwareAppSettings, load_config
from app.models import HardwareAlert, HardwareSnapshot, RedfishHostStatus, SynologyNasStatus, utc_now_iso

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s - %(message)s")
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)
logger = logging.getLogger("hardware_nas_monitor")

WEB_DIR = Path(__file__).parent / "web"


def evaluate_hardware_alerts(
    snap: HardwareSnapshot,
    settings: HardwareAppSettings,
    muted_keys: set[str] | None = None,
) -> list[HardwareAlert]:
    muted = muted_keys or set()
    alerts: list[HardwareAlert] = []

    def add(key: str, sev: str, cat: str, target: str, title: str, msg: str, rec: str = "") -> None:
        alerts.append(
            HardwareAlert(
                alert_key=key,
                severity=sev,
                category=cat,
                target=target,
                title=title,
                message=msg,
                recommendation=rec,
                muted=key in muted,
            )
        )

    for h in snap.redfish_hosts:
        if not h.reachable:
            add(
                f"redfish:unreachable:{h.ip}",
                "warning",
                "redfish",
                f"{h.name} ({h.ip})",
                f"帶外管理卡無法連線或驗證失敗 ({h.name})",
                h.error or "Redfish 無法存取",
                "請檢查帶外網路 443 連通性與 Redfish 唯讀帳號密碼。",
            )
            continue
        if h.overall_health in ("critical", "warning"):
            sev = "critical" if h.overall_health == "critical" else "warning"
            detail = "；".join(h.issues[:3]) or f"Redfish 系統整體健康度為 {h.overall_health}"
            add(
                f"redfish:health:{h.ip}",
                sev,
                "redfish",
                f"{h.name} ({h.ip})",
                f"伺服器實體硬體異常：{h.name} ({h.vendor} {h.model})".strip(),
                detail,
                "請登入 iDRAC / iRMC / iLO 檢視實體硬碟、RAID、電源與風扇詳細紀錄。",
            )

    for nas in snap.nas_hosts:
        if not nas.reachable:
            add(
                f"nas:unreachable:{nas.ip}",
                "warning",
                "nas",
                f"{nas.name} ({nas.ip})",
                f"Synology NAS 無法連線或登入失敗 ({nas.name})",
                nas.error or "DSM API 無法存取",
                "請確認 5001 埠連通性與無 2FA 的監控帳號權限。",
            )
            continue
        if nas.overall_health in ("critical", "warning"):
            sev = "critical" if nas.overall_health == "critical" else "warning"
            detail = "；".join(nas.issues[:3]) or f"NAS 健康狀態為 {nas.overall_health}"
            add(
                f"nas:health:{nas.ip}",
                sev,
                "nas",
                f"{nas.name} ({nas.ip})",
                f"Synology NAS 硬體/儲存異常 ({nas.model or nas.name})",
                detail,
                "請立即登入 Synology DSM 儲存空間管理員檢查硬碟 S.M.A.R.T. 與 RAID 集區狀態！",
            )
        for v in nas.volumes:
            if v.get("ignore_capacity_alert"):
                continue
            pct = float(v.get("usage_pct") or 0.0)
            if pct >= settings.nas_volume_crit_pct:
                add(
                    f"nas:vol:{nas.ip}:{v['id']}",
                    "critical",
                    "nas",
                    f"{nas.name} / {v['display_name']}",
                    f"NAS 儲存空間即將耗盡 ({pct}%)",
                    f"已用 {v['used_tb']} TB / {v['total_tb']} TB ({v['fs_type']})",
                    "請儘速清理舊備份或擴充儲存集區，避免 iSCSI / VM 寫入中斷。",
                )
            elif pct >= settings.nas_volume_warn_pct:
                add(
                    f"nas:vol:{nas.ip}:{v['id']}",
                    "warning",
                    "nas",
                    f"{nas.name} / {v['display_name']}",
                    f"NAS 儲存空間水位偏高 ({pct}%)",
                    f"已用 {v['used_tb']} TB / {v['total_tb']} TB",
                    "留意容量增長速率並提前規劃擴充。",
                )
        for d in nas.disks:
            tc = d.get("temp_c")
            if tc is not None and tc >= settings.disk_temp_crit_c:
                add(
                    f"nas:temp:{nas.ip}:{d['id']}",
                    "critical",
                    "nas",
                    f"{nas.name} / {d['name']}",
                    f"NAS 硬碟溫度過高 ({tc}°C)",
                    f"{d['name']} ({d['model']}) 溫度達 {tc}°C，超過警戒值 {settings.disk_temp_crit_c}°C。",
                    "請立即檢查 NAS 散熱風扇與機房空調溫度。",
                )
            elif tc is not None and tc >= settings.disk_temp_warn_c:
                add(
                    f"nas:temp:{nas.ip}:{d['id']}",
                    "warning",
                    "nas",
                    f"{nas.name} / {d['name']}",
                    f"NAS 硬碟溫度偏高 ({tc}°C)",
                    f"{d['name']} ({d['model']}) 目前 {tc}°C。",
                    "持續觀察散熱狀況。",
                )

    sev_ord = {"critical": 0, "warning": 1, "info": 2}
    alerts.sort(key=lambda a: (a.muted, sev_ord.get(a.severity, 9), a.category, a.target))
    return alerts


def build_demo_snapshot() -> HardwareSnapshot:
    now_iso = utc_now_iso()
    return HardwareSnapshot(
        collected_at=now_iso,
        collector_status="demo",
        redfish_hosts=[
            RedfishHostStatus(
                ip="10.0.1.43", name="PVE-Node01 (Dell iDRAC)", vendor_hint="Dell", role="Proxmox VE",
                reachable=True, collected_at=now_iso, vendor="Dell", model="PowerEdge R740",
                serial="DEMO-DL01", bios_version="2.18.1", bmc_firmware="6.10.30.00", redfish_version="1.20.1",
                power_state="On", overall_health="ok", cpu_count=2, memory_gib=256.0,
                physical_disks=[{"name": "Disk 0", "health": "ok", "state": "Enabled", "capacity_gb": 480.0, "media_type": "SSD", "protocol": "SATA", "model": "DELLBOSS"}],
                virtual_drives=[{"name": "VD0", "raid_type": "RAID1", "capacity_gb": 480.0, "health": "ok", "state": "Enabled"}],
                psus=[{"name": "PSU 1", "health": "ok", "state": "Enabled", "output_w": 140}, {"name": "PSU 2", "health": "ok", "state": "Enabled", "output_w": 135}],
                temps=[{"name": "Inlet Temp", "celsius": 23, "health": "ok"}],
            ),
            RedfishHostStatus(
                ip="10.0.1.41", name="ESXi-Node01 (Fujitsu iRMC)", vendor_hint="Fujitsu", role="VMware ESXi",
                reachable=True, collected_at=now_iso, vendor="Fujitsu", model="PRIMERGY RX2540 M4",
                serial="DEMO-FJ01", bios_version="V5.0.0.12", bmc_firmware="2.75P", redfish_version="1.9.0",
                power_state="On", overall_health="ok", cpu_count=2, memory_gib=192.0,
                psus=[{"name": "PSU 1", "health": "ok", "state": "Enabled", "output_w": 118}],
                temps=[{"name": "Ambient", "celsius": 24, "health": "ok"}],
            ),
        ],
        nas_hosts=[
            SynologyNasStatus(
                ip="10.0.0.101", name="Synology SA3400D (Demo)", port=5001, reachable=True,
                collected_at=now_iso, model="SA3400D", serial="DEMO-SYNO1", dsm_version="DSM 7.2",
                uptime_seconds=86400 * 42, sys_temp_c=34, overall_health="ok", cpu_pct=12.4, ram_pct=38.2,
                pools=[{"id": "reuse_1", "raid_type": "raid_6", "status": "normal", "total_tb": 21.8, "used_tb": 11.4, "usage_pct": 52.3}],
                volumes=[{"id": "volume_1", "display_name": "Volume 1", "fs_type": "btrfs", "status": "normal", "total_tb": 21.0, "used_tb": 11.2, "usage_pct": 53.3}],
                disks=[
                    {"id": "sda", "name": "Drive 1", "slot": "1", "model": "HAT5300-4T", "status": "normal", "smart_status": "normal", "temp_c": 33, "size_tb": 4.0, "exceed_bad_sector": False, "is_ssd": False},
                    {"id": "sdb", "name": "Drive 2", "slot": "2", "model": "HAT5300-4T", "status": "normal", "smart_status": "normal", "temp_c": 34, "size_tb": 4.0, "exceed_bad_sector": False, "is_ssd": False},
                ],
            ),
        ],
    )


class HardwareMonitorEngine:
    def __init__(self, settings: HardwareAppSettings) -> None:
        self.settings = settings
        self.rf_collector = RedfishCollector(settings.redfish_targets, timeout_seconds=settings.timeout_seconds)
        self.syno_collector = SynologyCollector(settings.synology_targets, timeout_seconds=settings.timeout_seconds)
        self.latest_snapshot: HardwareSnapshot | None = None
        self.muted_keys: set[str] = set()
        self._lock = asyncio.Lock()
        self._stopped = asyncio.Event()
        self._task: asyncio.Task[Any] | None = None

    async def _fetch_upstream_hardware(self) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
        """若設定 upstream_vsphere_url（同機整合），直接讀取既有的 Cisco IMC 與 Dell MD3820f 狀態，不重複輪詢設備。"""
        base = self.settings.upstream_vsphere_url
        if not base:
            return [], None
        headers: dict[str, str] = {}
        if self.settings.auth_username and self.settings.auth_password:
            tok = base64.b64encode(f"{self.settings.auth_username}:{self.settings.auth_password}".encode()).decode()
            headers["Authorization"] = f"Basic {tok}"
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                r = await client.get(f"{base}/api/overview?hours=6", headers=headers)
                r.raise_for_status()
                up_snap = (r.json() or {}).get("snapshot") or {}
                return list(up_snap.get("cimc_hosts") or []), up_snap.get("san_md3820f")
        except Exception as exc:
            logger.debug("讀取 upstream_vsphere_url 硬體摘要略過: %s", exc)
            return [], None

    async def poll_once(self) -> HardwareSnapshot:
        async with self._lock:
            if self.settings.demo_mode:
                snap = build_demo_snapshot()
            else:
                (rf_res, nas_res, up_res) = await asyncio.gather(
                    asyncio.to_thread(self.rf_collector.collect_all_sync),
                    asyncio.to_thread(self.syno_collector.collect_all_sync),
                    self._fetch_upstream_hardware(),
                )
                cimc_hosts, san_md = up_res
                snap = HardwareSnapshot(
                    collected_at=utc_now_iso(),
                    collector_status="ok",
                    redfish_hosts=rf_res,
                    cimc_hosts=cimc_hosts,
                    san_md3820f=san_md,
                    nas_hosts=nas_res,
                )
            snap.alerts = evaluate_hardware_alerts(snap, self.settings, self.muted_keys)
            self.latest_snapshot = snap
            return snap

    async def _loop(self) -> None:
        while not self._stopped.is_set():
            try:
                await self.poll_once()
            except Exception as exc:
                logger.warning("背景硬體輪詢失敗: %s", exc)
            try:
                await asyncio.wait_for(self._stopped.wait(), timeout=self.settings.poll_interval_seconds)
            except asyncio.TimeoutError:
                pass

    async def start(self) -> None:
        if self.settings.demo_mode:
            await self.poll_once()
        else:
            self.latest_snapshot = HardwareSnapshot(collected_at=utc_now_iso(), collector_status="ok")
            self._task = asyncio.create_task(self._loop(), name="hardware-poll-loop")

    async def stop(self) -> None:
        self._stopped.set()
        if self._task:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)


def create_app(settings: HardwareAppSettings) -> FastAPI:
    engine = HardwareMonitorEngine(settings)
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
            headers={"WWW-Authenticate": 'Basic realm="Hardware & NAS Monitor"'},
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

    @app.post("/api/poll-now", dependencies=[Depends(verify_auth)])
    async def poll_now() -> dict[str, Any]:
        snap = await engine.poll_once()
        return {"status": "ok", "collected_at": snap.collected_at}

    @app.post("/api/alerts/mute", dependencies=[Depends(verify_auth)])
    async def mute_alert(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        key = str(payload.get("alert_key") or "").strip()
        if not key:
            raise HTTPException(status_code=400, detail="缺少 alert_key")
        engine.muted_keys.add(key)
        if engine.latest_snapshot:
            engine.latest_snapshot.alerts = evaluate_hardware_alerts(engine.latest_snapshot, settings, engine.muted_keys)
        return {"status": "ok", "alert_key": key}

    @app.post("/api/alerts/unmute", dependencies=[Depends(verify_auth)])
    async def unmute_alert(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        key = str(payload.get("alert_key") or "").strip()
        engine.muted_keys.discard(key)
        if engine.latest_snapshot:
            engine.latest_snapshot.alerts = evaluate_hardware_alerts(engine.latest_snapshot, settings, engine.muted_keys)
        return {"status": "ok", "alert_key": key}

    @app.get("/metrics", response_class=PlainTextResponse)
    async def metrics() -> PlainTextResponse:
        snap = engine.latest_snapshot
        lines: list[str] = []
        if snap:
            for h in snap.redfish_hosts:
                up = 1 if h.reachable else 0
                ok = 1 if h.overall_health == "ok" else 0
                lines.append(f'infra_redfish_reachable{{name="{h.name}",ip="{h.ip}",vendor="{h.vendor}"}} {up}')
                lines.append(f'infra_redfish_healthy{{name="{h.name}",ip="{h.ip}",vendor="{h.vendor}"}} {ok}')
            for n in snap.nas_hosts:
                up = 1 if n.reachable else 0
                ok = 1 if n.overall_health == "ok" else 0
                lines.append(f'infra_nas_reachable{{name="{n.name}",ip="{n.ip}",model="{n.model}"}} {up}')
                lines.append(f'infra_nas_healthy{{name="{n.name}",ip="{n.ip}",model="{n.model}"}} {ok}')
                for v in n.volumes:
                    lines.append(f'infra_nas_volume_usage_percent{{name="{n.name}",volume="{v["id"]}"}} {v["usage_pct"]}')
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/plain; version=0.0.4; charset=utf-8")

    return app


def main() -> None:
    parser = argparse.ArgumentParser(description="通用 Redfish 硬體與 Synology NAS 監控服務")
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
    app = create_app(settings)
    uvicorn.run(app, host=settings.host, port=settings.port, log_level="info")


if __name__ == "__main__":
    main()
