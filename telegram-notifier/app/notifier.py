"""企業內網六大監控戰情室統一 Telegram 告警、早安健康日報與雙向互動 Bot。

支援：
- Cisco ASA VPN (:8080)
- FortiWAN (:8081)
- Proxmox VE Cluster (:8082)
- VMware vSphere 6.5 (:8083)
- 實體硬體 (Redfish OOB) & Synology NAS (:8084)
- Guest VM 與關鍵業務服務 (:8085)
"""

from __future__ import annotations

import argparse
import asyncio
import html
import ipaddress
import logging
import os
import re
import sqlite3
import subprocess
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
import yaml

try:
    from zoneinfo import ZoneInfo
except ImportError:
    ZoneInfo = None  # type: ignore[assignment]

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s - %(message)s",
)
# 避免 httpx INFO 日誌在 journalctl 中印出含 Telegram Bot Token 的完整 URL
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)
logger = logging.getLogger("it_telegram_notifier")

SEV_RANK = {"info": 0, "warning": 1, "critical": 2}
SEV_ICON = {"critical": "🔴", "warning": "🟡", "info": "🔵"}


def get_taipei_now(tz_name: str = "Asia/Taipei") -> datetime:
    if ZoneInfo is not None:
        try:
            return datetime.now(ZoneInfo(tz_name))
        except Exception:
            pass
    return datetime.now(timezone(timedelta(hours=8)))


@dataclass
class MonitorTarget:
    id: str
    label: str
    url: str
    public_url: str
    auth_enabled: bool = False
    username: str = "admin"
    password: str = ""


def _validate_public_ipv4(ip_str: str) -> tuple[bool, str]:
    """嚴格驗證是否為可封鎖之公網 IPv4（拒絕內網 RFC1918、Loopback 與 Link-Local，避免誤鎖）。"""
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False, "無效的 IPv4 格式"
    if not isinstance(ip_obj, ipaddress.IPv4Address):
        return False, "僅支援封鎖 IPv4"
    if (
        ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj in ipaddress.ip_network("10.0.0.0/8")
        or ip_obj in ipaddress.ip_network("172.16.0.0/12")
        or ip_obj in ipaddress.ip_network("192.168.0.0/16")
    ):
        return False, "保護網段（內網 / Loopback）禁止封鎖"
    return True, str(ip_obj)


@dataclass
class NotifierConfig:
    bot_token: str = ""
    chat_ids: list[str] = field(default_factory=list)
    min_severity: str = "critical"  # critical | warning
    cooldown_minutes: int = 60
    notify_on_resolve: bool = True
    daily_report_time: str = "08:30"
    timezone_name: str = "Asia/Taipei"
    poll_interval_seconds: int = 30
    database_path: str = "./data/telegram_notifier.db"
    block_helper_cmd: list[str] = field(default_factory=list)  # 例如 ["sudo", "-n", "/usr/local/sbin/it-mon-block"]
    monitors: dict[str, MonitorTarget] = field(default_factory=dict)


@dataclass
class NormalizedAlert:
    alert_key: str
    system_id: str
    system_label: str
    severity: str  # critical | warning | info
    target: str
    title: str
    message: str
    recommendation: str = ""
    dashboard_url: str = ""


@dataclass
class MonitorCheckResult:
    system_id: str
    label: str
    public_url: str
    online: bool
    summary_line: str
    crit_count: int = 0
    warn_count: int = 0
    alerts: list[NormalizedAlert] = field(default_factory=list)
    error: str = ""
    snapshot_ready: bool = True


def load_config(path: str | Path | None = None) -> NotifierConfig:
    raw: dict[str, Any] = {}
    if path is not None and Path(path).exists():
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    else:
        for cand in (Path("config.yaml"), Path("config.example.yaml")):
            if cand.exists():
                raw = yaml.safe_load(cand.read_text(encoding="utf-8")) or {}
                break

    tg = raw.get("telegram") or {}
    poll = raw.get("polling") or {}
    mons_raw = raw.get("monitors") or {}

    bot_token = (os.environ.get("TELEGRAM_BOT_TOKEN") or str(tg.get("bot_token") or "")).strip()
    env_chats = os.environ.get("TELEGRAM_CHAT_ID", "").strip()
    if env_chats:
        chat_ids = [c.strip() for c in env_chats.split(",") if c.strip()]
    else:
        chat_ids = [str(c).strip() for c in (tg.get("chat_ids") or []) if str(c).strip()]

    monitors: dict[str, MonitorTarget] = {}
    for mid, mraw in mons_raw.items():
        if not isinstance(mraw, dict):
            continue
        pwd_env = str(mraw.get("password_env") or "")
        pwd = (os.environ.get(pwd_env) if pwd_env else None) or os.environ.get("WEB_AUTH_PASSWORD") or str(mraw.get("password") or "")
        monitors[str(mid)] = MonitorTarget(
            id=str(mid),
            label=str(mraw.get("label") or mid),
            url=str(mraw.get("url") or "").rstrip("/"),
            public_url=str(mraw.get("public_url") or mraw.get("url") or "").rstrip("/"),
            auth_enabled=bool(mraw.get("auth_enabled", False)),
            username=str(mraw.get("username") or "admin"),
            password=str(pwd),
        )

    helper_raw = str(os.environ.get("TELEGRAM_BLOCK_HELPER") or tg.get("block_helper_cmd") or "").strip()
    block_helper_cmd = [x for x in helper_raw.split() if x] if helper_raw else []

    return NotifierConfig(
        bot_token=bot_token,
        chat_ids=chat_ids,
        min_severity=(os.environ.get("TELEGRAM_MIN_SEVERITY") or str(tg.get("min_severity") or "critical")).strip().lower(),
        cooldown_minutes=int(tg.get("cooldown_minutes") or 60),
        notify_on_resolve=bool(tg.get("notify_on_resolve", True)),
        daily_report_time=str(tg.get("daily_report_time") or "08:30").strip(),
        timezone_name=str(tg.get("timezone") or "Asia/Taipei"),
        poll_interval_seconds=max(15, int(poll.get("interval_seconds") or 30)),
        database_path=str(poll.get("database_path") or "./data/telegram_notifier.db"),
        block_helper_cmd=block_helper_cmd,
        monitors=monitors,
    )


class StateStore:
    """SQLite WAL 狀態機：記錄告警發送/恢復狀態、冷卻期、每日日報與動態門檻。"""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        return conn

    def _init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS alert_states (
                    alert_key TEXT PRIMARY KEY,
                    state TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    last_notified_ts INTEGER NOT NULL,
                    system_label TEXT NOT NULL DEFAULT '',
                    target TEXT NOT NULL DEFAULT '',
                    title TEXT NOT NULL DEFAULT '',
                    dashboard_url TEXT NOT NULL DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS meta (
                    k TEXT PRIMARY KEY,
                    v TEXT NOT NULL
                );
                """
            )

    def get_meta(self, key: str, default: str = "") -> str:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT v FROM meta WHERE k = ?", (key,)).fetchone()
        return str(row["v"]) if row else default

    def set_meta(self, key: str, val: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                (key, val),
            )

    def get_all_states(self) -> dict[str, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM alert_states").fetchall()
        return {str(r["alert_key"]): dict(r) for r in rows}

    def upsert_state(
        self,
        *,
        alert_key: str,
        state: str,
        severity: str,
        last_notified_ts: int,
        system_label: str = "",
        target: str = "",
        title: str = "",
        dashboard_url: str = "",
    ) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO alert_states (
                    alert_key, state, severity, last_notified_ts, system_label, target, title, dashboard_url
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(alert_key) DO UPDATE SET
                    state = excluded.state,
                    severity = excluded.severity,
                    last_notified_ts = excluded.last_notified_ts,
                    system_label = excluded.system_label,
                    target = excluded.target,
                    title = excluded.title,
                    dashboard_url = excluded.dashboard_url
                """,
                (alert_key, state, severity, last_notified_ts, system_label, target, title, dashboard_url),
            )


def parse_monitor_overview(target: MonitorTarget, data: dict[str, Any]) -> MonitorCheckResult:
    """將 ASA / FortiWAN / Proxmox / vSphere 的 /api/overview 轉為統一摘要與標準化告警。"""
    snap = data.get("snapshot") or {}
    alerts: list[NormalizedAlert] = []
    c_status = str(snap.get("collector_status") or "ok").lower()

    if c_status == "error":
        err_msg = str(snap.get("error_message") or "；".join(snap.get("error_messages") or []) or "採集器回報錯誤")
        alerts.append(
            NormalizedAlert(
                alert_key=f"{target.id}:collector_error",
                system_id=target.id,
                system_label=target.label,
                severity="critical",
                target=target.label,
                title=f"{target.label} 採集異常",
                message=err_msg[:260],
                dashboard_url=target.public_url,
            )
        )

    summary_line = ""
    if target.id == "asa":
        sums = snap.get("summary") or []
        active_vpn = sum(int(x.get("active") or 0) for x in sums if isinstance(x, dict))
        a_obj = data.get("alerts") or {}
        bf_cnt = int(a_obj.get("bruteforce_count") or 0)
        fail_24h = int(a_obj.get("auth_failures_24h") or 0)
        if bf_cnt > 0:
            alerts.append(
                NormalizedAlert(
                    alert_key="asa:bruteforce",
                    system_id="asa",
                    system_label=target.label,
                    severity="critical",
                    target="ASA5525-Firewall",
                    title=f"偵測到 VPN 暴力破解來源（{bf_cnt} 個 IP）",
                    message=f"近 24h 認證失敗 {fail_24h} 次，請立即檢查來源 IP 並封鎖。",
                    dashboard_url=target.public_url,
                )
            )
        summary_line = f"在線 VPN {active_vpn} 條 ｜ 24h 登入失敗 {fail_24h} ｜ 暴力破解 {bf_cnt}"

    elif target.id == "fortiwan":
        sys_obj = snap.get("system") or {}
        wans = snap.get("wan_links") or []
        sec = data.get("security_badge") or {}
        wan_parts: list[str] = []
        for w in wans:
            wname = str(w.get("name") or f"WAN{w.get('wan_index')}")
            wst = str(w.get("status") or "unknown").lower()
            mbps = float(w.get("total_mbps") or 0.0)
            wan_parts.append(f"{wname}:{wst}({mbps:.1f}Mbps)")
            if wst not in ("ok", "up", "online"):
                alerts.append(
                    NormalizedAlert(
                        alert_key=f"fortiwan:wan:{wname}",
                        system_id="fortiwan",
                        system_label=target.label,
                        severity="critical",
                        target=wname,
                        title=f"FortiWAN 外部線路異常 ({wname}: {wst})",
                        message=f"IP {w.get('ipv4_address', '-')} ({w.get('note', '')}) 狀態為 {wst}。",
                        dashboard_url=target.public_url,
                    )
                )
        for idx, item in enumerate(data.get("alerts_active") or []):
            lvl = str(item.get("level") or "warning").lower()
            sev = "critical" if lvl in ("critical", "error", "high") else "warning"
            title = str(item.get("title") or "FortiWAN 告警")
            detail = str(item.get("detail") or "")
            item_id = str(item.get("id") or "").strip()
            item_target = str(item.get("target") or "FortiWAN").strip() or "FortiWAN"
            item_rec = str(item.get("recommendation") or "").strip()
            alerts.append(
                NormalizedAlert(
                    alert_key=f"fortiwan:active:{item_id or title}",
                    system_id="fortiwan",
                    system_label=target.label,
                    severity=sev,
                    target=item_target,
                    title=title,
                    message=detail[:240],
                    recommendation=item_rec[:200],
                    dashboard_url=target.public_url,
                )
            )
        conns = sys_obj.get("connections", "-")
        users = sys_obj.get("active_users", "-")
        sec_act = sec.get("action_required_count", 0)
        summary_line = f"{', '.join(wan_parts) or '無 WAN'} ｜ 連線 {conns} / 使用者 {users} ｜ 資安待查 {sec_act}"

    elif target.id == "proxmox":
        cl = snap.get("cluster") or {}
        for a in snap.get("alerts") or []:
            if a.get("muted"):
                continue
            alerts.append(
                NormalizedAlert(
                    alert_key=f"proxmox:{a.get('alert_key')}",
                    system_id="proxmox",
                    system_label=target.label,
                    severity=str(a.get("severity") or "warning").lower(),
                    target=str(a.get("target") or "Proxmox"),
                    title=str(a.get("title") or "Proxmox 告警"),
                    message=str(a.get("message") or "")[:260],
                    recommendation=str(a.get("recommendation") or "")[:200],
                    dashboard_url=target.public_url,
                )
            )
        q_txt = "Quorum正常" if cl.get("quorate", True) else "⚠️失聯"
        summary_line = (
            f"節點 {cl.get('nodes_online', 0)}/{cl.get('nodes_total', 0)} ({q_txt}) ｜ "
            f"VM {cl.get('vms_running', 0)}/{cl.get('vms_total', 0)} ｜ "
            f"CPU {cl.get('used_cpu_pct', 0)}% / RAM {cl.get('used_ram_pct', 0)}%"
        )

    elif target.id == "vsphere":
        s = snap.get("summary") or {}
        for a in snap.get("alerts") or []:
            if a.get("muted"):
                continue
            alerts.append(
                NormalizedAlert(
                    alert_key=f"vsphere:{a.get('alert_key')}",
                    system_id="vsphere",
                    system_label=target.label,
                    severity=str(a.get("severity") or "warning").lower(),
                    target=str(a.get("target") or "vSphere"),
                    title=str(a.get("title") or "vSphere 告警"),
                    message=str(a.get("message") or "")[:260],
                    recommendation=str(a.get("recommendation") or "")[:200],
                    dashboard_url=target.public_url,
                )
            )
        extra_parts: list[str] = []
        md = snap.get("san_md3820f") or {}
        if md.get("connected"):
            extra_parts.append(f"MD3820f:{md.get('health_status', '?')}")
        cimcs = snap.get("cimc_hosts") or []
        if cimcs:
            c_ok = sum(1 for c in cimcs if c.get("reachable") and c.get("overall_health") == "ok")
            extra_parts.append(f"CIMC {c_ok}/{len(cimcs)} 正常")
        extra_str = (" ｜ " + " / ".join(extra_parts)) if extra_parts else ""
        summary_line = (
            f"ESXi {s.get('hosts_connected', 0)}/{s.get('hosts_total', 0)} ｜ "
            f"VM {s.get('vms_powered_on', 0)}/{s.get('vms_total', 0)} ｜ "
            f"CPU {s.get('used_cpu_pct', 0)}% / RAM {s.get('used_ram_pct', 0)}% / 儲存 {s.get('storage_usage_pct', 0)}%{extra_str}"
        )

    elif target.id == "hardware":
        rfs = snap.get("redfish_hosts") or []
        nases = snap.get("nas_hosts") or []
        for a in snap.get("alerts") or []:
            if a.get("muted"):
                continue
            alerts.append(
                NormalizedAlert(
                    alert_key=f"hardware:{a.get('alert_key')}",
                    system_id="hardware",
                    system_label=target.label,
                    severity=str(a.get("severity") or "warning").lower(),
                    target=str(a.get("target") or "Hardware/NAS"),
                    title=str(a.get("title") or "硬體/NAS 告警"),
                    message=str(a.get("message") or "")[:260],
                    recommendation=str(a.get("recommendation") or "")[:200],
                    dashboard_url=target.public_url,
                )
            )
        rf_ok = sum(1 for h in rfs if h.get("reachable") and h.get("overall_health") == "ok")
        nas_ok = sum(1 for n in nases if n.get("reachable") and n.get("overall_health") == "ok")
        summary_line = f"Redfish 主機 {rf_ok}/{len(rfs)} 正常 ｜ Synology NAS {nas_ok}/{len(nases)} 正常"

    elif target.id == "guests":
        s = snap.get("summary") or {}
        for a in snap.get("alerts") or []:
            if a.get("muted"):
                continue
            alerts.append(
                NormalizedAlert(
                    alert_key=f"guests:{a.get('alert_key')}",
                    system_id="guests",
                    system_label=target.label,
                    severity=str(a.get("severity") or "warning").lower(),
                    target=str(a.get("target") or "Guest/Service"),
                    title=str(a.get("title") or "Guest/服務告警"),
                    message=str(a.get("message") or "")[:260],
                    recommendation=str(a.get("recommendation") or "")[:200],
                    dashboard_url=target.public_url,
                )
            )
        min_cert = s.get("min_cert_days")
        cert_s = f" ｜ 最短憑證 {min_cert}d" if min_cert is not None else ""
        summary_line = (
            f"Guest 存活 {s.get('guests_healthy', 0)}/{s.get('guests_monitored', 0)} ｜ "
            f"服務埠 {s.get('ports_ok', 0)}/{s.get('ports_total', 0)} ｜ "
            f"網站 {s.get('http_ok', 0)}/{s.get('http_total', 0)}{cert_s}"
        )

    elif target.id == "network":
        s = snap.get("summary") or {}
        for a in snap.get("alerts") or []:
            if a.get("muted"):
                continue
            alerts.append(
                NormalizedAlert(
                    alert_key=f"network:{a.get('alert_key')}",
                    system_id="network",
                    system_label=target.label,
                    severity=str(a.get("severity") or "warning").lower(),
                    target=str(a.get("target") or "Network"),
                    title=str(a.get("title") or "網路設備告警"),
                    message=str(a.get("message") or "")[:260],
                    recommendation=str(a.get("recommendation") or "")[:200],
                    dashboard_url=target.public_url,
                )
            )
        summary_line = (
            f"交換器 {s.get('devices_online', 0)}/{s.get('devices_total', 0)} ｜ "
            f"埠 UP {s.get('up_ports', 0)}/{s.get('total_ports', 0)} ｜ "
            f"Po {s.get('port_channels_healthy', 0)}/{s.get('port_channels_total', 0)} ｜ "
            f"Uplink ↓{float(s.get('uplink_in_mbps', 0)):.1f}/↑{float(s.get('uplink_out_mbps', 0)):.1f} Mbps"
        )

    crit_cnt = sum(1 for a in alerts if a.severity == "critical")
    warn_cnt = sum(1 for a in alerts if a.severity == "warning")
    return MonitorCheckResult(
        system_id=target.id,
        label=target.label,
        public_url=target.public_url,
        online=True,
        snapshot_ready=bool(snap) and c_status not in {"degraded", "error", "initializing"},
        summary_line=summary_line,
        crit_count=crit_cnt,
        warn_count=warn_cnt,
        alerts=alerts,
    )


def format_alert_message(alert: NormalizedAlert, event_type: str = "firing") -> str:
    esc = html.escape
    now_str = get_taipei_now().strftime("%Y-%m-%d %H:%M:%S")
    if event_type == "resolved":
        return (
            f"🟢 <b>已恢復正常｜{esc(alert.system_label)}</b>\n"
            f"<b>項目：</b>{esc(alert.title)}\n"
            f"<b>目標：</b><code>{esc(alert.target)}</code>\n"
            f"<b>時間：</b>{now_str}\n"
            f"<b>戰情室：</b>{esc(alert.dashboard_url)}"
        )

    icon = SEV_ICON.get(alert.severity, "🟡")
    tag_map = {"firing": "觸發告警", "escalated": "告警升級", "reminder": "持續未解除提醒"}
    tag = tag_map.get(event_type, "告警")
    lines = [
        f"{icon} <b>[{alert.severity.upper()} / {tag}] {esc(alert.system_label)}</b>",
        f"<b>標題：</b>{esc(alert.title)}",
        f"<b>目標：</b><code>{esc(alert.target)}</code>",
        f"<b>說明：</b>{esc(alert.message)}",
    ]
    if alert.recommendation:
        lines.append(f"<b>建議：</b>{esc(alert.recommendation)}")
    lines.append(f"<b>時間：</b>{now_str}")
    if alert.dashboard_url:
        lines.append(f"<b>戰情室：</b>{esc(alert.dashboard_url)}")
    return "\n".join(lines)


def format_status_summary(results: list[MonitorCheckResult], min_severity: str, header: str = "全站監控戰情室即時健康總覽") -> str:
    esc = html.escape
    now_str = get_taipei_now().strftime("%Y-%m-%d %H:%M")
    tot_crit = sum(r.crit_count for r in results)
    tot_warn = sum(r.warn_count for r in results)
    overall = "🔴 有嚴重告警" if tot_crit > 0 else ("🟡 有警告事項" if tot_warn > 0 else "🟢 全數健康")

    lines = [
        f"📊 <b>{esc(header)}</b>",
        f"狀態：{overall}（嚴重 {tot_crit} / 警告 {tot_warn}）",
        f"時間：{now_str} ｜ 推播門檻：<code>{esc(min_severity)}</code>",
        "",
    ]
    for r in results:
        if not r.online:
            lines.append(f"🔴 <b>{esc(r.label)}</b> — 服務無回應 ({esc(r.error[:80])})")
        else:
            dot = "🔴" if r.crit_count > 0 else ("🟡" if r.warn_count > 0 else "🟢")
            lines.append(
                f"{dot} <b>{esc(r.label)}</b>（紅 {r.crit_count} / 黃 {r.warn_count}）\n"
                f"   {esc(r.summary_line)}\n"
                f"   {esc(r.public_url)}"
            )

    crit_alerts = [a for r in results for a in r.alerts if a.severity == "critical"]
    if crit_alerts:
        lines.append("\n🚨 <b>目前嚴重紅燈明細：</b>")
        for a in crit_alerts[:8]:
            lines.append(f"• [{esc(a.system_label)}] {esc(a.title)} (<code>{esc(a.target)}</code>)")

    text = "\n".join(lines)
    return text[:3900]


def format_all_alerts(results: list[MonitorCheckResult]) -> str:
    esc = html.escape
    all_alerts = [a for r in results for a in r.alerts]
    all_alerts.sort(key=lambda x: (-SEV_RANK.get(x.severity, 0), x.system_id, x.target))
    if not all_alerts:
        return "🟢 <b>目前全站監控戰情室均無任何未靜音告警！</b>"
    lines = [f"📋 <b>目前未靜音告警清單（共 {len(all_alerts)} 筆）</b>\n"]
    for a in all_alerts[:20]:
        icon = SEV_ICON.get(a.severity, "🟡")
        lines.append(f"{icon} <b>[{esc(a.system_label)}]</b> {esc(a.title)}\n   目標：<code>{esc(a.target)}</code>")
    if len(all_alerts) > 20:
        lines.append(f"\n…其餘 {len(all_alerts) - 20} 筆請於戰情室檢視。")
    return "\n".join(lines)[:3900]


class TelegramNotifierDaemon:
    def __init__(self, config: NotifierConfig) -> None:
        self.config = config
        self.store = StateStore(config.database_path)
        self._fail_streaks: dict[str, int] = {}
        self._pending_streaks: dict[str, int] = {}
        self._stopped = asyncio.Event()
        self.latest_results: list[MonitorCheckResult] = []

    def get_min_severity(self) -> str:
        saved = self.store.get_meta("min_severity", "")
        return saved if saved in ("critical", "warning") else self.config.min_severity

    async def send_telegram(self, chat_id: str, text: str) -> bool:
        if not self.config.bot_token:
            return False
        url = f"https://api.telegram.org/bot{self.config.bot_token}/sendMessage"
        payload = {
            "chat_id": chat_id,
            "text": text[:4000],
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
        }
        try:
            async with httpx.AsyncClient(timeout=12) as client:
                resp = await client.post(url, json=payload)
                if resp.status_code == 200:
                    return True
                logger.warning("Telegram sendMessage 失敗 (HTTP %s): %s", resp.status_code, resp.text[:200])
                return False
        except Exception as exc:
            logger.warning("Telegram 連線例外: %s", exc)
            return False

    async def broadcast(self, text: str) -> int:
        sent = 0
        for cid in self.config.chat_ids:
            if await self.send_telegram(cid, text):
                sent += 1
        return sent

    async def _fetch_one(self, client: httpx.AsyncClient, target: MonitorTarget) -> MonitorCheckResult:
        auth = httpx.BasicAuth(target.username, target.password) if (target.auth_enabled and target.password) else None
        try:
            resp = await client.get(f"{target.url}/api/overview", auth=auth, timeout=25)
            resp.raise_for_status()
            result = parse_monitor_overview(target, resp.json())
            self._fail_streaks[target.id] = 0
            return result
        except Exception as exc:
            streak = self._fail_streaks.get(target.id, 0) + 1
            self._fail_streaks[target.id] = streak
            err_txt = f"{type(exc).__name__}: {exc}".strip(": ")
            alerts: list[NormalizedAlert] = []
            # 連續 3 次失聯才報服務當機，避免單次重算 Syslog/重啟抖動誤報
            if streak >= 3:
                alerts.append(
                    NormalizedAlert(
                        alert_key=f"{target.id}:service_down",
                        system_id=target.id,
                        system_label=target.label,
                        severity="critical",
                        target=target.url,
                        title=f"監控戰情室服務無回應 ({target.label})",
                        message=f"連續 {streak} 次無法存取 {target.url}/api/overview：{err_txt[:160]}",
                        recommendation=f"請登入 192.168.10.88 檢查 systemctl status 服務狀態。",
                        dashboard_url=target.public_url,
                    )
                )
            return MonitorCheckResult(
                system_id=target.id,
                label=target.label,
                public_url=target.public_url,
                online=False,
                summary_line="服務無回應",
                crit_count=len(alerts),
                alerts=alerts,
                error=err_txt,
            )

    async def check_all(self) -> list[MonitorCheckResult]:
        async with httpx.AsyncClient() as client:
            tasks = [self._fetch_one(client, m) for m in self.config.monitors.values()]
            results = await asyncio.gather(*tasks)
        self.latest_results = list(results)
        return self.latest_results

    async def evaluate_and_notify(self, results: list[MonitorCheckResult]) -> dict[str, int]:
        now_ts = int(time.time())
        min_sev = self.get_min_severity()
        min_rank = SEV_RANK.get(min_sev, 2)
        cooldown_sec = max(5, self.config.cooldown_minutes) * 60
        prev_states = self.store.get_all_states()

        online_sources = {result.system_id for result in results if result.online}
        ready_sources = {result.system_id for result in results if result.online and result.snapshot_ready}
        active = {alert.alert_key: alert for result in results for alert in result.alerts}
        eligible = {key: alert for key, alert in active.items() if SEV_RANK.get(alert.severity, 0) >= min_rank}

        sent_cnt = 0
        resolved_cnt = 0

        # 防抖動：效能型瞬時指標（延遲/CPU Ready）須連續 2 次輪詢均超標才推播，避免單次尖峰洗版
        def _needs_confirm(akey: str) -> bool:
            return any(tok in akey for tok in (":ds:latency:", ":vm:cpuready:", ":vm:cpu:", ":host:cpu:"))

        for key in list(self._pending_streaks.keys()):
            if key not in eligible:
                self._pending_streaks.pop(key, None)

        for key, alert in eligible.items():
            prev = prev_states.get(key)
            if (prev is None or prev["state"] != "firing") and _needs_confirm(key):
                cnt = self._pending_streaks.get(key, 0) + 1
                self._pending_streaks[key] = cnt
                if cnt < 2:
                    continue
            should_send = False
            event_type = "firing"
            if prev is None or prev["state"] != "firing":
                should_send = True
            elif SEV_RANK.get(alert.severity, 0) > SEV_RANK.get(str(prev["severity"]), 0):
                should_send = True
                event_type = "escalated"
            elif (now_ts - int(prev["last_notified_ts"])) >= cooldown_sec:
                should_send = True
                event_type = "reminder"

            if not should_send:
                continue

            if await self.broadcast(format_alert_message(alert, event_type)) == 0:
                continue
            sent_cnt += 1
            self.store.upsert_state(
                alert_key=key,
                state="firing",
                severity=alert.severity,
                last_notified_ts=now_ts,
                system_label=alert.system_label,
                target=alert.target,
                title=alert.title,
                dashboard_url=alert.dashboard_url,
            )

        for key, prev in prev_states.items():
            # The source prefix also identifies alerts in existing SQLite databases.
            source_id, _, alert_type = key.partition(":")
            recovered_sources = online_sources if alert_type == "service_down" else ready_sources
            if prev["state"] == "firing" and key not in active and source_id in recovered_sources:
                if self.config.notify_on_resolve:
                    res_alert = NormalizedAlert(
                        alert_key=key,
                        system_id=source_id,
                        system_label=str(prev.get("system_label") or "監控系統"),
                        severity="info",
                        target=str(prev.get("target") or "-"),
                        title=str(prev.get("title") or key),
                        message="",
                        dashboard_url=str(prev.get("dashboard_url") or ""),
                    )
                    if await self.broadcast(format_alert_message(res_alert, "resolved")) == 0:
                        continue
                    resolved_cnt += 1
                self.store.upsert_state(
                    alert_key=key,
                    state="resolved",
                    severity=str(prev["severity"]),
                    last_notified_ts=now_ts,
                    system_label=str(prev.get("system_label") or ""),
                    target=str(prev.get("target") or ""),
                    title=str(prev.get("title") or ""),
                    dashboard_url=str(prev.get("dashboard_url") or ""),
                )

        return {"sent": sent_cnt, "resolved": resolved_cnt}

    async def maybe_send_daily_report(self, results: list[MonitorCheckResult]) -> bool:
        target_hhmm = self.config.daily_report_time
        if not target_hhmm or ":" not in target_hhmm:
            return False
        now = get_taipei_now(self.config.timezone_name)
        today_str = now.strftime("%Y-%m-%d")
        if self.store.get_meta("last_daily_report_date", "") == today_str:
            return False
        hh, mm = [int(x) for x in target_hhmm.split(":", 1)]
        if (now.hour, now.minute) >= (hh, mm):
            msg = format_status_summary(results, self.get_min_severity(), header="☀️ 每日早安健康日報（全站戰情室）")
            if await self.broadcast(msg) > 0:
                self.store.set_meta("last_daily_report_date", today_str)
                logger.info("已發送今日早安健康日報 (%s)", today_str)
                return True
        return False

    async def handle_command(self, chat_id: str, text: str) -> None:
        if chat_id not in self.config.chat_ids:
            logger.warning("拒絕未授權 Chat ID 的指令: %s", chat_id)
            return
        cmd = (text or "").strip().split()
        if not cmd:
            return
        head = cmd[0].lower().split("@")[0]

        if head in ("/start", "/help"):
            help_msg = (
                "🤖 <b>Enterprise IT 監控戰情室 Telegram 助理</b>\n\n"
                "可用指令：\n"
                "• <code>/status</code> — 立即查看全站戰情室健康總覽\n"
                "• <code>/alerts</code> — 列出目前所有未靜音告警（紅+黃）\n"
                "• <code>/report</code> — 立即產出完整健康日報\n"
                "• <code>/level critical</code> — 切換為僅推嚴重紅燈\n"
                "• <code>/level warning</code> — 切換為黃燈＋紅燈皆推播\n"
                "• <code>/block &lt;IP&gt; [24h]</code> — 立即於本機防火牆封鎖惡意公網 IP（預設 24h 自動解封）\n"
                "• <code>/unblock &lt;IP&gt;</code> — 解除封鎖指定 IP\n"
                "• <code>/blocked</code> — 檢視目前封鎖中的 IP 清單\n\n"
                f"目前即時推播門檻：<code>{self.get_min_severity()}</code>\n"
                f"每日早安日報時間：<code>{self.config.daily_report_time}</code> (台北時間)"
            )
            await self.send_telegram(chat_id, help_msg)
        elif head in ("/status", "/report"):
            results = await self.check_all()
            title = "全站戰情室即時健康日報" if head == "/report" else "全站戰情室即時狀態"
            await self.send_telegram(chat_id, format_status_summary(results, self.get_min_severity(), header=title))
        elif head == "/alerts":
            results = await self.check_all()
            await self.send_telegram(chat_id, format_all_alerts(results))
        elif head == "/level":
            if len(cmd) >= 2 and cmd[1].lower() in ("critical", "warning"):
                new_lvl = cmd[1].lower()
                self.store.set_meta("min_severity", new_lvl)
                await self.send_telegram(chat_id, f"✅ 已將即時推播門檻切換為：<code>{new_lvl}</code>")
            else:
                await self.send_telegram(chat_id, "用法：<code>/level critical</code> 或 <code>/level warning</code>")
        elif head in ("/block", "/unblock", "/blocked"):
            if not self.config.block_helper_cmd:
                await self.send_telegram(chat_id, "⚠️ 尚未啟用本機防火牆封鎖輔助腳本 (<code>block_helper_cmd</code>)。")
                return
            if head == "/blocked":
                r = await asyncio.to_thread(
                    subprocess.run, self.config.block_helper_cmd + ["list"], capture_output=True, text=True, timeout=8
                )
                body = html.escape((r.stdout or r.stderr or "(空)").strip()[:3500])
                await self.send_telegram(chat_id, f"🛡️ <b>目前動態封鎖清單 (nftables)</b>\n<pre>{body}</pre>")
                return
            if len(cmd) < 2:
                await self.send_telegram(chat_id, f"用法：<code>{head} &lt;公網IP&gt;</code>" + (" <code>[24h|7d]</code>" if head == "/block" else ""))
                return
            ok_ip, info_ip = _validate_public_ipv4(cmd[1])
            if not ok_ip:
                await self.send_telegram(chat_id, f"❌ 拒絕執行：{html.escape(info_ip)}")
                return
            if head == "/block":
                duration = cmd[2].lower() if len(cmd) >= 3 and re.match(r"^\d+[mhd]$", cmd[2].lower()) else "24h"
                r = await asyncio.to_thread(
                    subprocess.run, self.config.block_helper_cmd + ["add", info_ip, duration], capture_output=True, text=True, timeout=8
                )
                if r.returncode == 0:
                    await self.send_telegram(chat_id, f"🛡️ <b>已封鎖惡意 IP</b>\n目標：<code>{info_ip}</code>\n時效：<code>{duration}</code>（到期自動解除，全埠含 80/443 丟棄）")
                else:
                    msg_err = html.escape((r.stderr or r.stdout or "執行失敗").strip()[:200])
                    await self.send_telegram(chat_id, f"❌ 封鎖失敗：<code>{msg_err}</code>")
            else:
                r = await asyncio.to_thread(
                    subprocess.run, self.config.block_helper_cmd + ["del", info_ip], capture_output=True, text=True, timeout=8
                )
                if r.returncode == 0:
                    await self.send_telegram(chat_id, f"✅ 已解除封鎖：<code>{info_ip}</code>")
                else:
                    msg_err = html.escape((r.stderr or r.stdout or "執行失敗").strip()[:200])
                    await self.send_telegram(chat_id, f"❌ 解封失敗：<code>{msg_err}</code>")

    async def _poll_monitors_loop(self) -> None:
        while not self._stopped.is_set():
            try:
                results = await self.check_all()
                await self.evaluate_and_notify(results)
                await self.maybe_send_daily_report(results)
            except Exception as exc:
                logger.exception("輪詢戰情室發生例外: %s", exc)
            try:
                await asyncio.wait_for(self._stopped.wait(), timeout=self.config.poll_interval_seconds)
            except asyncio.TimeoutError:
                pass

    async def _telegram_commands_loop(self) -> None:
        if not self.config.bot_token:
            return
        # 啟動時略過歷史舊訊息，只處理啟動後的新指令
        offset = int(self.store.get_meta("last_update_id", "0") or "0")
        async with httpx.AsyncClient(timeout=35) as client:
            if offset == 0:
                try:
                    r0 = await client.get(f"https://api.telegram.org/bot{self.config.bot_token}/getUpdates", params={"timeout": 0})
                    if r0.status_code == 200:
                        items = r0.json().get("result") or []
                        if items:
                            offset = int(items[-1]["update_id"]) + 1
                            self.store.set_meta("last_update_id", str(offset))
                except Exception:
                    pass

            while not self._stopped.is_set():
                try:
                    resp = await client.get(
                        f"https://api.telegram.org/bot{self.config.bot_token}/getUpdates",
                        params={"timeout": 20, "offset": offset},
                    )
                    if resp.status_code == 200:
                        for item in resp.json().get("result") or []:
                            offset = int(item["update_id"]) + 1
                            self.store.set_meta("last_update_id", str(offset))
                            msg = item.get("message") or {}
                            chat_id = str((msg.get("chat") or {}).get("id") or "")
                            text = str(msg.get("text") or "")
                            if chat_id and text.startswith("/"):
                                await self.handle_command(chat_id, text)
                except asyncio.CancelledError:
                    break
                except Exception as exc:
                    logger.debug("Telegram getUpdates 輪詢略過: %s", exc)
                    await asyncio.sleep(5)

    async def run(self, send_welcome: bool = False) -> None:
        if send_welcome:
            results = await self.check_all()
            welcome = (
                "✅ <b>企業內網監控戰情室 Telegram 通知已正式上線！</b>\n"
                "隨時可輸入 <code>/status</code>、<code>/alerts</code>、<code>/report</code> 或 <code>/level warning|critical</code> 操作。\n\n"
                + format_status_summary(results, self.get_min_severity(), header="目前全站戰情室即時現況")
            )
            await self.broadcast(welcome)
            # 先記錄今天是否已超過日報時間，避免剛裝好下午就又發一次早安日報
            now = get_taipei_now(self.config.timezone_name)
            self.store.set_meta("last_daily_report_date", now.strftime("%Y-%m-%d"))

        logger.info(
            "啟動 it-telegram-notifier（監控 %d 套戰情室，門檻 %s，白名單 %d 個 Chat）",
            len(self.config.monitors),
            self.get_min_severity(),
            len(self.config.chat_ids),
        )
        t1 = asyncio.create_task(self._poll_monitors_loop())
        t2 = asyncio.create_task(self._telegram_commands_loop())
        await asyncio.gather(t1, t2)


def main() -> None:
    parser = argparse.ArgumentParser(description="企業內網戰情室統一 Telegram 告警與互動 Bot")
    parser.add_argument("--config", type=str, default=None, help="YAML 設定檔路徑")
    parser.add_argument("--send-welcome", action="store_true", help="啟動時發送一則連線成功與即時狀態測試訊息")
    args = parser.parse_args()

    cfg = load_config(args.config)
    daemon = TelegramNotifierDaemon(cfg)
    asyncio.run(daemon.run(send_welcome=args.send_welcome))


if __name__ == "__main__":
    main()
