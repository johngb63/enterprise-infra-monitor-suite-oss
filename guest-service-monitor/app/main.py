"""Guest VM 與關鍵業務服務智慧存活監控主服務（FastAPI）。

核心能力：
1. 自動從同機 proxmox-monitor (:8082) 與 vsphere-monitor (:8083) 同步所有 Guest 清單與狀態。
2. 智慧預期運行基準 (Expected-Running Baseline)：自動記住應開機的 VM，支援一鍵切換預期關機或維護模式。
3. 免開 Agent 的 Proxmox MAC -> ARP 二層自動反查 IP。
4. 多訊號交叉死因診斷：非預期關機 / OS 藍屏假死 (Zombie) / 網路失聯 / 非預期重開機 (Uptime 歸零) / 關鍵服務 Port 中斷。
5. 宿主機連坐告警抑制 (Parent-Child Dependency)：若 ESXi 或 Proxmox 節點本身離線，自動折疊底下所有 Guest 告警為單一根因告警，拒絕告警風暴。
6. 死前最後遺言 (Last Gasp Metrics)：告警訊息直接附上當機前最後一筆正常 CPU / RAM / 磁碟數據。
7. HTTP/HTTPS 業務健康與 TLS 憑證到期監控。
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import logging
import secrets
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
import uvicorn
from fastapi import Body, Depends, FastAPI, HTTPException, status
from fastapi.responses import HTMLResponse, PlainTextResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials

from app.config import GuestAppSettings, GuestOverride, PortRule, UpstreamMonitorConfig, load_config
from app.models import GuestAlert, GuestSnapshot, GuestStatus, HttpCheckResult, PortProbeResult, utc_now_iso
from app.prober import async_http_check, async_ping, async_tcp_probe, discover_pve_mac_ips_sync
from app.storage import GuestStateStore

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s - %(message)s")
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)
logger = logging.getLogger("guest_service_monitor")

WEB_DIR = Path(__file__).parent / "web"


def _pick_primary_ipv4(ips: list[str] | None) -> str:
    for ip in ips or []:
        s = str(ip).strip()
        if not s or ":" in s or s.startswith("127.") or s.startswith("169.254."):
            continue
        if s.startswith("10.1.") or s.startswith("192.168.") or s.startswith("172."):
            return s
    for ip in ips or []:
        s = str(ip).strip()
        if s and ":" not in s and not s.startswith("127.") and not s.startswith("169.254."):
            return s
    return ""


def _format_metrics_snapshot(cpu_pct: float | None, ram_pct: float | None, max_disk_pct: float | None) -> str:
    parts: list[str] = []
    if cpu_pct is not None:
        parts.append(f"CPU {round(cpu_pct, 1)}%")
    if ram_pct is not None:
        parts.append(f"RAM {round(ram_pct, 1)}%")
    if max_disk_pct is not None:
        parts.append(f"磁碟最高 {round(max_disk_pct, 1)}%")
    return " / ".join(parts)


def evaluate_guest_alerts(
    snap: GuestSnapshot,
    settings: GuestAppSettings,
    muted_keys: set[str] | None = None,
) -> list[GuestAlert]:
    muted = muted_keys or set()
    now_ts = int(time.time())
    in_global_maint = snap.global_maintenance_until_ts > now_ts
    alerts: list[GuestAlert] = []

    def add(key: str, sev: str, cat: str, target: str, title: str, msg: str, rec: str = "") -> None:
        alerts.append(
            GuestAlert(
                alert_key=key,
                severity=sev,
                category=cat,
                target=target,
                title=title,
                message=msg,
                recommendation=rec,
                muted=(key in muted) or in_global_maint,
            )
        )

    # 1. 宿主機異常連坐折疊（Parent-Child Dependency）
    suppressed_by_host: dict[str, list[str]] = {}
    for g in snap.guests:
        if g.suppressed_by_host and g.expected_running:
            suppressed_by_host.setdefault(f"{g.platform}:{g.host}", []).append(g.name)

    for host_id, vm_names in suppressed_by_host.items():
        plat, hname = host_id.split(":", 1)
        sample = "、".join(vm_names[:5]) + (f" 等共 {len(vm_names)} 台" if len(vm_names) > 5 else f"（共 {len(vm_names)} 台）")
        add(
            f"guest:host_down:{host_id}",
            "critical",
            "host_root_cause",
            f"{hname} ({plat})",
            f"宿主機異常連帶影響 Guest VM：{hname}",
            f"因宿主機 {hname} 離線或異常，已自動抑制底下 Guest 重複告警：{sample}。",
            "請優先排查該實體宿主機電源、網路與儲存連線。",
        )

    # 2. 個別 Guest 存活與服務探針告警
    for g in snap.guests:
        if not g.expected_running or g.suppressed_by_host:
            continue
        in_vm_maint = g.maintenance_until_ts > now_ts
        if in_vm_maint:
            continue

        last_gasp = f"（死前最後狀態：{g.last_good_metrics}）" if g.last_good_metrics else ""

        if g.power_state != "running":
            if g.fail_streak >= settings.confirm_failures:
                add(
                    f"guest:power_off:{g.guest_key}",
                    "critical",
                    "guest_down",
                    f"{g.name} ({g.host})",
                    f"VM 非預期關機：{g.name}",
                    f"原本應開機運行的 {g.name} 目前狀態為 {g.power_state}！{last_gasp}",
                    "若為計畫性停機，可於「Guest 與關鍵服務」頁面將該 VM 切換為「預期關機」或靜音。",
                )
            continue

        # Power is running: check Zombie / Ping / Port / Unexpected Reboot
        if g.ping_enabled and g.ip and g.ping_ok is False and g.fail_streak >= settings.confirm_failures:
            if g.agent_ok is False:
                add(
                    f"guest:zombie:{g.guest_key}",
                    "critical",
                    "guest_zombie",
                    f"{g.name} ({g.ip})",
                    f"VM 疑似藍屏 / 系統死當：{g.name}",
                    f"電源雖為開機，但 Ping ({g.ip}) 無回應且 Guest Agent/Tools 已斷線！{last_gasp}",
                    "請開啟 Hypervisor Console 檢查是否發生 BSOD、Kernel Panic 或卡在開機畫面。",
                )
            else:
                add(
                    f"guest:net_lost:{g.guest_key}",
                    "critical",
                    "guest_down",
                    f"{g.name} ({g.ip})",
                    f"VM 網路失聯 (Ping 無回應)：{g.name}",
                    f"VM 電源開啟但連續 {g.fail_streak} 次無法 Ping 通 {g.ip}。{last_gasp}",
                    "請檢查 Guest 內部網路卡、VLAN、IP 衝突或系統負載卡死狀況。",
                )
            continue

        # 若 Ping 正常（或停用 Ping），檢查關鍵 TCP 服務 Port
        failed_ports = [p for p in g.tcp_results if not p.ok]
        if failed_ports and g.fail_streak >= settings.confirm_failures:
            p_desc = "、".join(f"{p.label}({p.port})" for p in failed_ports)
            add(
                f"guest:port_down:{g.guest_key}",
                "critical",
                "service_port",
                f"{g.name} ({g.ip})",
                f"VM 關鍵服務無回應：{g.name} — {p_desc}",
                f"作業系統網路在線 ({g.ip})，但關鍵服務埠 {p_desc} 無法連線！{last_gasp}",
                "請登入系統檢查對應資料庫 / IIS / Web / 認證服務是否停止或崩潰。",
            )

        # 非預期重開機警告（Uptime 剛歸零）
        if g.rebooted_recently:
            up_min = round((g.uptime_seconds or 0) / 60.0, 1)
            add(
                f"guest:rebooted:{g.guest_key}",
                "warning",
                "guest_reboot",
                f"{g.name} ({g.ip or g.host})",
                f"偵測到 VM 剛剛重新開機：{g.name}",
                f"{g.name} 目前已恢復運行，但 Uptime 僅 {up_min} 分鐘（較前次紀錄大幅歸零）。",
                "請確認是否為排程更新重啟，或檢查系統事件日誌有無異常重開 (Event ID 41/6008)。",
            )

    # 3. HTTP / HTTPS 業務端點與 TLS 憑證到期告警
    for h in snap.http_checks:
        if not h.ok:
            add(
                f"http:down:{h.id}",
                "critical",
                "http_check",
                f"{h.name} ({h.host_header or h.url})",
                f"網站 / 業務系統異常：{h.name}",
                f"探測 {h.url} 失敗（狀態碼 {h.status_code or '-'}）：{h.error or '無回應'}",
                "請檢查反向代理 (Nginx/IIS)、後端服務進程與資料庫連線。",
            )
        elif h.latency_ms is not None and h.latency_ms >= settings.http_slow_warn_ms:
            add(
                f"http:slow:{h.id}",
                "warning",
                "http_check",
                f"{h.name} ({h.host_header or h.url})",
                f"網站回應緩慢：{h.name} ({h.latency_ms} ms)",
                f"HTTP {h.status_code} 回應耗時 {h.latency_ms} ms，超過警戒值 {settings.http_slow_warn_ms} ms。",
                "請留意後端應用程式負載或資料庫慢查詢。",
            )

        if h.verify_tls_expiry and h.cert_days_remaining is not None:
            if h.cert_days_remaining <= settings.tls_cert_crit_days:
                add(
                    f"tls:expiring:{h.id}",
                    "critical",
                    "tls_cert",
                    f"{h.name} ({h.host_header or h.url})",
                    f"HTTPS 憑證即將過期：{h.name}（僅剩 {h.cert_days_remaining} 天）",
                    f"TLS 憑證將於 {h.cert_days_remaining} 天後到期！過期將導致瀏覽器與 API 阻斷連線。",
                    "請立即檢查 Let's Encrypt / Certbot 自動續期或更新商用 SSL 憑證。",
                )
            elif h.cert_days_remaining <= settings.tls_cert_warn_days:
                add(
                    f"tls:expiring:{h.id}",
                    "warning",
                    "tls_cert",
                    f"{h.name} ({h.host_header or h.url})",
                    f"HTTPS 憑證到期提醒：{h.name}（剩餘 {h.cert_days_remaining} 天）",
                    f"TLS 憑證剩餘 {h.cert_days_remaining} 天到期。",
                    "請提前確認自動續期排程是否正常。",
                )

    sev_ord = {"critical": 0, "warning": 1, "info": 2}
    alerts.sort(key=lambda a: (a.muted, sev_ord.get(a.severity, 9), a.category, a.target))
    return alerts


def build_demo_snapshot(settings: GuestAppSettings) -> GuestSnapshot:
    now_iso = utc_now_iso()
    guests = [
        GuestStatus(
            guest_key="proxmox:pve-01:202", platform="proxmox", host="pve-01", vm_id="202",
            name="Core-SQL-DB", power_state="running", expected_running=True, ip="10.0.30.2",
            ip_source="agent", guest_os="Windows Server 2022", agent_ok=True, agent_label="QGA 正常",
            ping_ok=True, ping_ms=0.6,
            tcp_results=[PortProbeResult(port=1433, label="MSSQL", ok=True, latency_ms=1.1)],
            uptime_seconds=86400 * 65, cpu_pct=14.2, ram_pct=68.5,
            last_good_metrics="CPU 14.2% / RAM 68.5%", overall_health="ok", diagnosis="運行與服務正常",
        ),
        GuestStatus(
            guest_key="proxmox:pve-01:203", platform="proxmox", host="pve-01", vm_id="203",
            name="Core-App-Web", power_state="running", expected_running=True, ip="10.0.30.3",
            ip_source="agent", guest_os="Ubuntu 24.04", agent_ok=True, agent_label="QGA 正常",
            ping_ok=True, ping_ms=0.5,
            tcp_results=[PortProbeResult(port=80, label="HTTP", ok=True, latency_ms=0.8), PortProbeResult(port=443, label="HTTPS", ok=True, latency_ms=1.2)],
            uptime_seconds=86400 * 30, cpu_pct=8.4, ram_pct=44.1,
            last_good_metrics="CPU 8.4% / RAM 44.1%", overall_health="ok", diagnosis="運行與服務正常",
        ),
        GuestStatus(
            guest_key="vsphere:vm-108", platform="vsphere", host="10.0.0.41", vm_id="vm-108",
            name="ERP-Portal", power_state="running", expected_running=True, ip="10.0.60.11",
            ip_source="agent", guest_os="Windows Server 2019", agent_ok=True, agent_label="Tools 正常",
            ping_ok=True, ping_ms=0.9,
            tcp_results=[PortProbeResult(port=443, label="HTTPS", ok=True, latency_ms=1.5)],
            uptime_seconds=86400 * 92, cpu_pct=11.0, ram_pct=52.3, max_disk_pct=61.0,
            last_good_metrics="CPU 11.0% / RAM 52.3% / 磁碟最高 61.0%", overall_health="ok", diagnosis="運行與服務正常",
        ),
    ]
    http_checks = [
        HttpCheckResult(
            id="corp_web", name="企業官方網站", url="https://www.example.com", ok=True,
            status_code=200, latency_ms=42.5, cert_days_remaining=58, checked_at=now_iso,
        ),
        HttpCheckResult(
            id="erp_web", name="ERP 內部系統", url="https://10.0.60.11", ok=True,
            status_code=200, latency_ms=18.2, cert_days_remaining=120, checked_at=now_iso,
        ),
    ]
    snap = GuestSnapshot(
        collected_at=now_iso,
        collector_status="demo",
        summary={
            "guests_total": len(guests),
            "guests_monitored": len(guests),
            "guests_healthy": len(guests),
            "guests_down": 0,
            "ports_total": 4,
            "ports_ok": 4,
            "http_total": len(http_checks),
            "http_ok": len(http_checks),
            "min_cert_days": 58,
        },
        guests=guests,
        http_checks=http_checks,
    )
    snap.alerts = evaluate_guest_alerts(snap, settings)
    return snap


class GuestServiceEngine:
    def __init__(self, settings: GuestAppSettings) -> None:
        self.settings = settings
        self.store = GuestStateStore(settings.database_path)
        self.latest_snapshot: GuestSnapshot | None = None
        self._fail_streaks: dict[str, int] = {}
        self._http_fail_streaks: dict[str, int] = {}
        self._mac_cache: dict[str, str] = {}
        self._arp_ip_cache: dict[str, str] = {}
        self._last_arp_ts: float = 0.0
        self._lock = asyncio.Lock()
        self._stopped = asyncio.Event()
        self._task: asyncio.Task[Any] | None = None

    def _find_override(self, guest_key: str, vm_name: str) -> GuestOverride:
        if guest_key in self.settings.guest_overrides:
            return self.settings.guest_overrides[guest_key]
        if vm_name in self.settings.guest_overrides:
            return self.settings.guest_overrides[vm_name]
        return GuestOverride()

    async def _fetch_upstream(self, client: httpx.AsyncClient, cfg: UpstreamMonitorConfig) -> dict[str, Any] | None:
        if not cfg.url:
            return None
        headers: dict[str, str] = {}
        if cfg.auth_enabled and cfg.username and cfg.password:
            tok = base64.b64encode(f"{cfg.username}:{cfg.password}".encode("utf-8")).decode("ascii")
            headers["Authorization"] = f"Basic {tok}"
        r = await client.get(f"{cfg.url}/api/overview", headers=headers, timeout=15.0)
        r.raise_for_status()
        return (r.json() or {}).get("snapshot") or {}

    async def _maybe_refresh_arp(self) -> None:
        if not self.settings.arp_discovery_enabled or not self.settings.pve_mac_nodes:
            return
        now = time.time()
        if self._mac_cache and (now - self._last_arp_ts) < self.settings.arp_Refresh_interval_seconds:
            return
        try:
            g_macs, m_ips = await asyncio.to_thread(
                discover_pve_mac_ips_sync, self.settings.pve_mac_nodes, self.settings.arp_subnets
            )
            if g_macs:
                self._mac_cache.update(g_macs)
            if m_ips:
                self._arp_ip_cache.update(m_ips)
            self._last_arp_ts = now
        except Exception as exc:
            logger.debug("ARP 探索更新略過: %s", exc)

    async def poll_once(self) -> GuestSnapshot:
        async with self._lock:
            if self.settings.demo_mode:
                snap = build_demo_snapshot(self.settings)
                self.latest_snapshot = snap
                return snap

            await self._maybe_refresh_arp()
            errors: list[str] = []
            pve_snap: dict[str, Any] | None = None
            vs_snap: dict[str, Any] | None = None

            async with httpx.AsyncClient() as client:
                res_pve, res_vs = await asyncio.gather(
                    self._fetch_upstream(client, self.settings.upstream_proxmox),
                    self._fetch_upstream(client, self.settings.upstream_vsphere),
                    return_exceptions=True,
                )
            if isinstance(res_pve, Exception):
                errors.append(f"讀取 Proxmox 上游失敗: {res_pve}")
            else:
                pve_snap = res_pve
            if isinstance(res_vs, Exception):
                errors.append(f"讀取 vSphere 上游失敗: {res_vs}")
            else:
                vs_snap = res_vs

            baselines = self.store.get_all_baselines()
            now_ts = int(time.time())
            raw_guests: list[GuestStatus] = []

            # 建立宿主機在線狀態對照表（用於連坐抑制）
            pve_node_ok: dict[str, bool] = {}
            if pve_snap:
                for nd in pve_snap.get("nodes") or []:
                    pve_node_ok[str(nd.get("name") or "")] = str(nd.get("status") or "").lower() == "online"

            vs_host_ok: dict[str, bool] = {}
            if vs_snap:
                for h in vs_snap.get("hosts") or []:
                    conn_st = str(h.get("connection_state") or "connected").lower()
                    pwr_st = str(h.get("power_state") or "poweredon").lower()
                    vs_host_ok[str(h.get("name") or "")] = (conn_st == "connected" and "on" in pwr_st)

            # 1. 整理 Proxmox Guest 清單
            if pve_snap:
                for v in pve_snap.get("vms") or []:
                    if v.get("template"):
                        continue
                    node = str(v.get("node") or "")
                    vmid = str(v.get("vmid") or "")
                    name = str(v.get("name") or f"VM-{vmid}")
                    gkey = f"proxmox:{node}:{vmid}"
                    is_run = str(v.get("status") or "").lower() == "running"
                    pwr = "running" if is_run else "stopped"
                    ov = self._find_override(gkey, name)
                    db_row = baselines.get(gkey)

                    ip = ov.ip
                    ip_src = "override" if ip else ""
                    if not ip:
                        ip = _pick_primary_ipv4(v.get("ip_addresses"))
                        if ip:
                            ip_src = "agent"
                    mac = self._mac_cache.get(gkey, "")
                    if not ip and mac and mac in self._arp_ip_cache:
                        ip = self._arp_ip_cache[mac]
                        ip_src = "arp_mac"
                    if not ip and db_row and db_row.get("cached_ip"):
                        ip = str(db_row["cached_ip"])
                        ip_src = str(db_row.get("cached_ip_source") or "cache")

                    qga_en = bool(v.get("agent_enabled"))
                    qga_run = v.get("agent_running")
                    agent_ok: bool | None = (bool(qga_run) if qga_en and qga_run is not None else None)
                    agent_lbl = "QGA 正常" if agent_ok is True else ("QGA 斷線" if agent_ok is False else "未裝 QGA (ARP 納管)")

                    raw_guests.append(
                        GuestStatus(
                            guest_key=gkey,
                            platform="proxmox",
                            host=node,
                            vm_id=vmid,
                            name=name,
                            power_state=pwr,
                            ip=ip,
                            ip_source=ip_src,
                            mac_address=mac,
                            guest_os=str(v.get("vm_type") or "qemu").upper(),
                            agent_ok=agent_ok,
                            agent_label=agent_lbl,
                            ping_enabled=ov.ping_enabled if ov.ping_enabled is not None else True,
                            uptime_seconds=int(v.get("uptime_seconds") or 0) if is_run else 0,
                            cpu_pct=float(v.get("cpu_usage_pct") or 0.0) if is_run else None,
                            ram_pct=float(v.get("mem_usage_pct") or 0.0) if is_run else None,
                            host_healthy=pve_node_ok.get(node, True),
                        )
                    )

            # 2. 整理 vSphere Guest 清單
            if vs_snap:
                for v in vs_snap.get("vms") or []:
                    if v.get("template"):
                        continue
                    host = str(v.get("host") or "")
                    moid = str(v.get("mo_id") or v.get("name") or "")
                    name = str(v.get("name") or moid)
                    gkey = f"vsphere:{moid}"
                    is_run = "on" in str(v.get("power_state") or "").lower()
                    pwr = "running" if is_run else "stopped"
                    ov = self._find_override(gkey, name)
                    db_row = baselines.get(gkey)

                    ip = ov.ip
                    ip_src = "override" if ip else ""
                    if not ip:
                        ip = _pick_primary_ipv4(v.get("ip_addresses"))
                        if ip:
                            ip_src = "agent"
                    if not ip and db_row and db_row.get("cached_ip"):
                        ip = str(db_row["cached_ip"])
                        ip_src = str(db_row.get("cached_ip_source") or "cache")

                    t_run = str(v.get("tools_running_status") or "")
                    t_st = str(v.get("tools_status") or "")
                    if "notInstalled" in t_st or t_run == "guestToolsNotInstalled":
                        agent_ok = None
                        agent_lbl = "未裝 Tools"
                    else:
                        agent_ok = t_run == "guestToolsRunning"
                        agent_lbl = "Tools 正常" if agent_ok else "Tools 未回應"

                    gdisks = v.get("guest_disks") or []
                    max_dpct = max((float(d.get("usage_pct") or 0.0) for d in gdisks), default=None) if gdisks else None

                    raw_guests.append(
                        GuestStatus(
                            guest_key=gkey,
                            platform="vsphere",
                            host=host,
                            vm_id=moid,
                            name=name,
                            power_state=pwr,
                            ip=ip,
                            ip_source=ip_src,
                            guest_os=str(v.get("guest_os") or ""),
                            agent_ok=agent_ok,
                            agent_label=agent_lbl,
                            ping_enabled=ov.ping_enabled if ov.ping_enabled is not None else True,
                            uptime_seconds=int(v.get("uptime_seconds") or 0) if is_run else 0,
                            cpu_pct=float(v.get("cpu_usage_pct") or 0.0) if is_run else None,
                            ram_pct=float(v.get("mem_usage_pct") or 0.0) if is_run else None,
                            max_disk_pct=max_dpct,
                            host_healthy=vs_host_ok.get(host, True),
                        )
                    )

            # 3. 套用 Baseline（自動註冊目前運行中 VM、維護模式、Uptime 重啟偵測、死前遺言）
            for g in raw_guests:
                ov = self._find_override(g.guest_key, g.name)
                row = baselines.get(g.guest_key)
                if row is None:
                    # 初次見到：開機中就自動納入預期運行基準，關機中就標記為不監控（免手寫清單！）
                    exp = ov.expected_running if ov.expected_running is not None else (g.power_state == "running")
                    first_run = now_ts if g.power_state == "running" else 0
                    maint_ts = 0
                    prev_up = g.uptime_seconds or 0
                    last_good = _format_metrics_snapshot(g.cpu_pct, g.ram_pct, g.max_disk_pct) if g.power_state == "running" else ""
                    manual_ov = ov.expected_running is not None
                else:
                    manual_ov = bool(row.get("manual_override"))
                    maint_ts = int(row.get("maintenance_until_ts") or 0)
                    prev_up = int(row.get("last_uptime_sec") or 0)
                    last_good = str(row.get("last_good_metrics") or "")
                    first_run = int(row.get("first_running_ts") or 0)

                    if ov.expected_running is not None:
                        exp = ov.expected_running
                    elif manual_ov:
                        exp = bool(row.get("expected_running"))
                    else:
                        exp = bool(row.get("expected_running"))
                        if g.power_state == "running":
                            if first_run == 0:
                                first_run = now_ts
                            # 新開機穩定超過門檻分鐘數 -> 自動納入保護基準
                            if not exp and (now_ts - first_run) >= self.settings.auto_enroll_running_minutes * 60:
                                exp = True
                        else:
                            first_run = 0

                g.expected_running = exp
                g.maintenance_until_ts = maint_ts
                g.last_good_metrics = last_good

                # 偵測非預期重啟：原本 Uptime > 15 分鐘，現在突然掉回 < reboot_alert_uptime_seconds 且明顯變小
                cur_up = g.uptime_seconds or 0
                if (
                    g.power_state == "running"
                    and prev_up >= 900
                    and 0 < cur_up < self.settings.reboot_alert_uptime_seconds
                    and cur_up + 120 < prev_up
                ):
                    g.rebooted_recently = True

            # 4. 平行執行所有預期運行且開機中 VM 的 ICMP Ping + 關鍵 TCP Port 探測 + HTTP 業務探測
            sem = asyncio.Semaphore(32)

            async def _probe_one_guest(g: GuestStatus) -> None:
                ov = self._find_override(g.guest_key, g.name)
                if g.power_state != "running" or not g.expected_running:
                    return
                async with sem:
                    if g.ip and g.ping_enabled:
                        g.ping_ok, g.ping_ms = await async_ping(g.ip)
                    if g.ip and ov.tcp_ports:
                        g.tcp_results = list(await asyncio.gather(*[async_tcp_probe(g.ip, r) for r in ov.tcp_ports]))

            async def _probe_one_http(ep_cfg: Any) -> HttpCheckResult:
                async with sem:
                    res = await async_http_check(ep_cfg)
                    if not res.ok:
                        st = self._http_fail_streaks.get(ep_cfg.id, 0) + 1
                        self._http_fail_streaks[ep_cfg.id] = st
                        # 若單次瞬斷重試一次確認，避免網路瞬間抖動誤報
                        if st == 1:
                            await asyncio.sleep(0.6)
                            res2 = await async_http_check(ep_cfg)
                            if res2.ok:
                                self._http_fail_streaks[ep_cfg.id] = 0
                                return res2
                    else:
                        self._http_fail_streaks[ep_cfg.id] = 0
                    return res

            _, http_results = await asyncio.gather(
                asyncio.gather(*[_probe_one_guest(g) for g in raw_guests]),
                asyncio.gather(*[_probe_one_http(ep) for ep in self.settings.http_endpoints]),
            )

            # 5. 計算每台 Guest 的連續失敗次數、連坐抑制、最終健康狀態，並寫回 SQLite
            global_maint_ts = self.store.get_global_maintenance_until()
            for g in raw_guests:
                if not g.expected_running:
                    g.overall_health = "ignored"
                    g.diagnosis = "預期關機 / 未納管"
                    self._fail_streaks[g.guest_key] = 0
                else:
                    has_hard_fail = False
                    if g.power_state != "running":
                        has_hard_fail = True
                        g.diagnosis = "非預期關機"
                    elif g.ping_enabled and g.ip and g.ping_ok is False:
                        has_hard_fail = True
                        g.diagnosis = "疑似系統藍屏 / 死當" if g.agent_ok is False else "網路失聯 (Ping 無回應)"
                    elif any(not p.ok for p in g.tcp_results):
                        has_hard_fail = True
                        bad_p = ",".join(str(p.port) for p in g.tcp_results if not p.ok)
                        g.diagnosis = f"關鍵服務埠中斷 ({bad_p})"

                    if has_hard_fail:
                        if not g.host_healthy:
                            g.suppressed_by_host = True
                            g.overall_health = "warning"
                            g.diagnosis = f"宿主機 {g.host} 異常（連坐抑制）"
                        else:
                            streak = self._fail_streaks.get(g.guest_key, 0) + 1
                            self._fail_streaks[g.guest_key] = streak
                            g.fail_streak = streak
                            if g.maintenance_until_ts > now_ts or global_maint_ts > now_ts:
                                g.overall_health = "maintenance"
                                g.diagnosis = f"維護模式中（{g.diagnosis}）"
                            elif streak >= self.settings.confirm_failures:
                                g.overall_health = "critical"
                            else:
                                g.overall_health = "warning"
                                g.diagnosis = f"{g.diagnosis}（確認中 {streak}/{self.settings.confirm_failures}）"
                    else:
                        self._fail_streaks[g.guest_key] = 0
                        g.fail_streak = 0
                        # 健康時更新「死前最後遺言」指標快照
                        fresh_metrics = _format_metrics_snapshot(g.cpu_pct, g.ram_pct, g.max_disk_pct)
                        if fresh_metrics:
                            g.last_good_metrics = fresh_metrics
                        if g.maintenance_until_ts > now_ts or global_maint_ts > now_ts:
                            g.overall_health = "maintenance"
                            g.diagnosis = "維護模式中（運行正常）"
                        elif g.rebooted_recently:
                            g.overall_health = "warning"
                            g.diagnosis = "剛剛重新開機"
                        else:
                            g.overall_health = "ok"
                            g.diagnosis = "運行正常" if not g.tcp_results else f"運行與服務埠 ({len(g.tcp_results)}) 正常"

                prev_row = baselines.get(g.guest_key) or {}
                self.store.upsert_baseline(
                    guest_key=g.guest_key,
                    name=g.name,
                    expected_running=g.expected_running,
                    manual_override=bool(prev_row.get("manual_override", False)),
                    maintenance_until_ts=g.maintenance_until_ts,
                    first_running_ts=int(prev_row.get("first_running_ts") or (now_ts if g.power_state == "running" else 0)),
                    last_uptime_sec=(g.uptime_seconds or 0) if g.power_state == "running" else int(prev_row.get("last_uptime_sec") or 0),
                    last_good_metrics=g.last_good_metrics,
                    cached_ip=g.ip,
                    cached_ip_source=g.ip_source,
                )

            # 排序：異常優先 -> 預期運行優先 -> 平台 -> 名稱
            hl_ord = {"critical": 0, "warning": 1, "maintenance": 2, "ok": 3, "ignored": 4}
            raw_guests.sort(key=lambda x: (hl_ord.get(x.overall_health, 9), x.platform, x.host, x.name))

            monitored = [g for g in raw_guests if g.expected_running]
            healthy = [g for g in monitored if g.overall_health in ("ok", "maintenance")]
            down = [g for g in monitored if g.overall_health == "critical"]
            all_ports = [p for g in monitored for p in g.tcp_results]
            cert_days_list = [h.cert_days_remaining for h in http_results if h.cert_days_remaining is not None]

            snap = GuestSnapshot(
                collected_at=utc_now_iso(),
                collector_status="error" if (len(errors) == 2 and not raw_guests) else "ok",
                error_messages=errors,
                global_maintenance_until_ts=global_maint_ts,
                summary={
                    "guests_total": len(raw_guests),
                    "guests_monitored": len(monitored),
                    "guests_healthy": len(healthy),
                    "guests_down": len(down),
                    "guests_with_ip": sum(1 for g in monitored if g.ip),
                    "ports_total": len(all_ports),
                    "ports_ok": sum(1 for p in all_ports if p.ok),
                    "http_total": len(http_results),
                    "http_ok": sum(1 for h in http_results if h.ok),
                    "min_cert_days": min(cert_days_list) if cert_days_list else None,
                },
                guests=raw_guests,
                http_checks=list(http_results),
            )
            snap.alerts = evaluate_guest_alerts(snap, self.settings, self.store.get_active_muted_keys())
            self.latest_snapshot = snap
            return snap

    async def _loop(self) -> None:
        while not self._stopped.is_set():
            try:
                await self.poll_once()
            except Exception as exc:
                logger.warning("Guest 與服務輪詢失敗: %s", exc)
            try:
                await asyncio.wait_for(self._stopped.wait(), timeout=self.settings.poll_interval_seconds)
            except asyncio.TimeoutError:
                pass

    async def start(self) -> None:
        if self.settings.demo_mode:
            await self.poll_once()
        else:
            self.latest_snapshot = GuestSnapshot(collected_at=utc_now_iso(), collector_status="ok")
            self._task = asyncio.create_task(self._loop(), name="guest-service-poll-loop")

    async def stop(self) -> None:
        self._stopped.set()
        if self._task:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)


def create_app(settings: GuestAppSettings) -> FastAPI:
    engine = GuestServiceEngine(settings)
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
            headers={"WWW-Authenticate": 'Basic realm="Guest & Service Monitor"'},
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

    @app.post("/api/guests/expected", dependencies=[Depends(verify_auth)])
    async def set_expected(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        gkey = str(payload.get("guest_key") or "").strip()
        expected = bool(payload.get("expected_running", True))
        if not gkey:
            raise HTTPException(status_code=400, detail="缺少 guest_key")
        engine.store.set_expected_running(gkey, expected)
        await engine.poll_once()
        return {"status": "ok", "guest_key": gkey, "expected_running": expected}

    @app.post("/api/guests/maintenance", dependencies=[Depends(verify_auth)])
    async def set_guest_maint(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        gkey = str(payload.get("guest_key") or "").strip()
        minutes = int(payload.get("minutes") or 60)
        if gkey == "__all__":
            until_ts = engine.store.set_global_maintenance(minutes)
        else:
            if not gkey:
                raise HTTPException(status_code=400, detail="缺少 guest_key")
            until_ts = engine.store.set_guest_maintenance(gkey, minutes)
        if engine.latest_snapshot:
            engine.latest_snapshot.global_maintenance_until_ts = engine.store.get_global_maintenance_until()
            for g in engine.latest_snapshot.guests:
                if g.guest_key == gkey:
                    g.maintenance_until_ts = until_ts
            engine.latest_snapshot.alerts = evaluate_guest_alerts(
                engine.latest_snapshot, settings, engine.store.get_active_muted_keys()
            )
        return {"status": "ok", "guest_key": gkey, "until_ts": until_ts}

    @app.post("/api/alerts/mute", dependencies=[Depends(verify_auth)])
    async def mute_alert(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        key = str(payload.get("alert_key") or "").strip()
        hours = int(payload.get("hours") or 24)
        if not key:
            raise HTTPException(status_code=400, detail="缺少 alert_key")
        engine.store.mute_alert(key, hours=hours)
        if engine.latest_snapshot:
            engine.latest_snapshot.alerts = evaluate_guest_alerts(
                engine.latest_snapshot, settings, engine.store.get_active_muted_keys()
            )
        return {"status": "ok", "alert_key": key}

    @app.post("/api/alerts/unmute", dependencies=[Depends(verify_auth)])
    async def unmute_alert(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        key = str(payload.get("alert_key") or "").strip()
        engine.store.unmute_alert(key)
        if engine.latest_snapshot:
            engine.latest_snapshot.alerts = evaluate_guest_alerts(
                engine.latest_snapshot, settings, engine.store.get_active_muted_keys()
            )
        return {"status": "ok", "alert_key": key}

    @app.get("/metrics", response_class=PlainTextResponse)
    async def metrics() -> PlainTextResponse:
        snap = engine.latest_snapshot
        lines: list[str] = []
        if snap:
            for g in snap.guests:
                if not g.expected_running:
                    continue
                up = 1 if g.overall_health in ("ok", "maintenance", "warning") and g.power_state == "running" else 0
                lines.append(
                    f'infra_guest_alive{{platform="{g.platform}",host="{g.host}",name="{g.name}",ip="{g.ip}"}} {up}'
                )
                if g.ping_ms is not None:
                    lines.append(
                        f'infra_guest_ping_ms{{platform="{g.platform}",name="{g.name}",ip="{g.ip}"}} {g.ping_ms}'
                    )
            for h in snap.http_checks:
                ok = 1 if h.ok else 0
                lines.append(f'infra_http_endpoint_up{{id="{h.id}",name="{h.name}"}} {ok}')
                if h.cert_days_remaining is not None:
                    lines.append(f'infra_tls_cert_days_remaining{{id="{h.id}",name="{h.name}"}} {h.cert_days_remaining}')
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/plain; version=0.0.4; charset=utf-8")

    return app


def main() -> None:
    parser = argparse.ArgumentParser(description="Guest VM 與關鍵業務服務智慧存活監控")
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
