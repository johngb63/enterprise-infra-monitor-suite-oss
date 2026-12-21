"""企業內網六合一統一監控入口與單一登入 (SSO) 反向代理閘道。

整合：
- Cisco ASA VPN (:8080)
- FortiWAN 流量/資安 (:8081)
- Proxmox VE Cluster (:8082)
- VMware vSphere 6.5 + Dell MD3820f + Cisco IMC (:8083)
- 實體硬體 (Redfish OOB) & Synology NAS (:8084)
- Guest VM 與關鍵業務服務 (:8085)
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import hmac
import logging
import os
import re
import secrets
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

import httpx
import uvicorn
import yaml
from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s - %(message)s",
)
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)
logger = logging.getLogger("it_monitor_portal")

WEB_DIR = Path(__file__).parent / "web"

_HOP_BY_HOP_HEADERS = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "content-encoding",
    "content-length",
    "host",
    "x-frame-options",
    "content-security-policy",
    "set-cookie",
}


@dataclass
class BackendApp:
    id: str
    label: str
    url: str
    auth_enabled: bool = False
    username: str = "admin"
    password: str = ""
    icon: str = "server"


@dataclass
class PortalSettings:
    site_title: str = "企業內網監控戰情室"
    host: str = "0.0.0.0"
    port: int = 8088
    auth_enabled: bool = True
    username: str = "admin"
    password: str = "CHANGE_ME"
    session_ttl_hours: int = 12
    backends: dict[str, BackendApp] = field(default_factory=dict)


def load_portal_config(path: str | Path | None = None) -> PortalSettings:
    raw: dict[str, Any] = {}
    if path is not None and Path(path).exists():
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    else:
        for cand in (Path("config.yaml"), Path("config.example.yaml")):
            if cand.exists():
                raw = yaml.safe_load(cand.read_text(encoding="utf-8")) or {}
                break

    p_raw = raw.get("portal") or {}
    auth_raw = raw.get("auth") or {}
    b_raw = raw.get("backends") or {}

    portal_pwd = (
        os.environ.get("PORTAL_AUTH_PASSWORD")
        or os.environ.get("WEB_AUTH_PASSWORD")
        or str(auth_raw.get("password") or "CHANGE_ME")
    )
    backends: dict[str, BackendApp] = {}
    for bid, item in b_raw.items():
        if not isinstance(item, dict):
            continue
        pwd_env = str(item.get("password_env") or "")
        bpwd = (
            (os.environ.get(pwd_env) if pwd_env else None)
            or os.environ.get("WEB_AUTH_PASSWORD")
            or str(item.get("password") or "")
        )
        backends[str(bid)] = BackendApp(
            id=str(bid),
            label=str(item.get("label") or bid),
            url=str(item.get("url") or "").rstrip("/"),
            auth_enabled=bool(item.get("auth_enabled", False)),
            username=str(item.get("username") or "admin"),
            password=str(bpwd),
            icon=str(item.get("icon") or "server"),
        )

    return PortalSettings(
        site_title=str(p_raw.get("site_title") or "企業內網監控戰情室"),
        host=str(p_raw.get("host") or "0.0.0.0"),
        port=int(p_raw.get("port") or 8088),
        auth_enabled=bool(auth_raw.get("enabled", True)),
        username=(os.environ.get("PORTAL_AUTH_USERNAME") or str(auth_raw.get("username") or "admin")).strip(),
        password=str(portal_pwd),
        session_ttl_hours=max(1, int(auth_raw.get("session_ttl_hours") or 12)),
        backends=backends,
    )


def rewrite_proxied_html(html_text: str, app_id: str) -> str:
    """改寫子系統 HTML 內的根相對路徑並注入 fetch 攔截器與嵌入樣式，使各套戰情室無縫融入單一入口。"""
    prefix = f"/app/{app_id}"

    # 1. 注入 fetch / XHR 路徑改寫 + 嵌入模式隱藏重複頂部 portal-bar
    injected = (
        f'<script data-portal-proxy="1">'
        f"(function(){{"
        f'const P="{prefix}";'
        f"const origFetch=window.fetch.bind(window);"
        f"window.fetch=function(input,init){{"
        f'if(typeof input==="string"&&input.startsWith("/")&&!input.startsWith(P+"/")){{input=P+input;}}'
        f"return origFetch(input,init).then(function(r){{"
        f'if(r.status===401&&window.top){{window.top.location.href="/login";}}'
        f"return r;}});"
        f"}};"
        f"if(window.self!==window.top){{"
        f'document.documentElement.classList.add("in-portal-frame");'
        f"}}"
        f"}})();"
        f"</script>"
        f"<style>.in-portal-frame .portal-bar{{display:none!important;}}</style>"
    )

    if re.search(r"<head[^>]*>", html_text, flags=re.IGNORECASE):
        html_text = re.sub(r"(<head[^>]*>)", r"\1" + injected, html_text, count=1, flags=re.IGNORECASE)
    else:
        html_text = injected + html_text

    # 2. 改寫 href/src/action 的 /api/...、/metrics、/security、/logout、/login
    html_text = re.sub(
        r"""(\b(?:href|src|action)\s*=\s*["'])(/(?:api/|metrics\b|security\b))""",
        rf"\1{prefix}\2",
        html_text,
        flags=re.IGNORECASE,
    )
    html_text = html_text.replace('window.location.href = "/login"', 'window.top.location.href = "/login"')
    html_text = html_text.replace("window.location.href='/login'", "window.top.location.href='/login'")
    html_text = html_text.replace('href="/logout"', 'href="/logout" target="_top"')
    return html_text


def _backend_auth_headers(backend: BackendApp) -> dict[str, str]:
    if backend.auth_enabled and backend.username and backend.password:
        tok = base64.b64encode(f"{backend.username}:{backend.password}".encode("utf-8")).decode("ascii")
        return {"Authorization": f"Basic {tok}"}
    return {}


def _summarize_backend(backend: BackendApp, data: dict[str, Any]) -> dict[str, Any]:
    snap = data.get("snapshot") or {}
    c_status = str(snap.get("collector_status") or "ok").lower()
    alerts: list[dict[str, Any]] = []
    metrics: list[dict[str, str]] = []
    status_lvl = "ok"

    if c_status == "error":
        status_lvl = "critical"
        err_msg = str(snap.get("error_message") or "；".join(snap.get("error_messages") or []) or "採集異常")
        alerts.append(
            {
                "system_id": backend.id,
                "system_label": backend.label,
                "severity": "critical",
                "target": backend.label,
                "title": f"{backend.label} 採集失敗",
                "message": err_msg[:220],
            }
        )

    if backend.id == "asa":
        sums = snap.get("summary") or []
        active_vpn = sum(int(x.get("active") or 0) for x in sums if isinstance(x, dict))
        a_obj = data.get("alerts") or {}
        bf_cnt = int(a_obj.get("bruteforce_count") or 0)
        fail_24h = int(a_obj.get("auth_failures_24h") or 0)
        metrics = [
            {"label": "在線 VPN", "value": f"{active_vpn} 條"},
            {"label": "24h 登入失敗", "value": f"{fail_24h} 次"},
            {"label": "暴力破解來源", "value": f"{bf_cnt} IP"},
        ]
        if bf_cnt > 0:
            alerts.append(
                {
                    "system_id": "asa",
                    "system_label": backend.label,
                    "severity": "critical",
                    "target": "ASA5525",
                    "title": f"偵測到 VPN 暴力破解來源（{bf_cnt} 個 IP）",
                    "message": f"近 24h 認證失敗 {fail_24h} 次",
                }
            )

    elif backend.id == "fortiwan":
        sys_obj = snap.get("system") or {}
        wans = snap.get("wan_links") or []
        sec = data.get("security_badge") or {}
        wan_up = sum(1 for w in wans if str(w.get("status") or "").lower() in ("ok", "up", "online"))
        tot_mbps = sum(float(w.get("total_mbps") or 0.0) for w in wans)
        metrics = [
            {"label": "WAN 線路", "value": f"{wan_up}/{len(wans)} 正常"},
            {"label": "總流量", "value": f"{tot_mbps:.1f} Mbps"},
            {"label": "連線 / 資安待查", "value": f"{sys_obj.get('connections', '-')} / {sec.get('action_required_count', 0)}"},
        ]
        for w in wans:
            wst = str(w.get("status") or "unknown").lower()
            if wst not in ("ok", "up", "online"):
                alerts.append(
                    {
                        "system_id": "fortiwan",
                        "system_label": backend.label,
                        "severity": "critical",
                        "target": str(w.get("name") or "WAN"),
                        "title": f"WAN 線路異常 ({wst})",
                        "message": f"IP {w.get('ipv4_address', '-')}",
                    }
                )
        for item in data.get("alerts_active") or []:
            lvl = str(item.get("level") or "warning").lower()
            sev = "critical" if lvl in ("critical", "error", "high") else "warning"
            alerts.append(
                {
                    "system_id": "fortiwan",
                    "system_label": backend.label,
                    "severity": sev,
                    "target": "FortiWAN",
                    "title": str(item.get("title") or "FortiWAN 告警"),
                    "message": str(item.get("detail") or "")[:200],
                }
            )

    elif backend.id == "proxmox":
        cl = snap.get("cluster") or {}
        metrics = [
            {"label": "節點 / Quorum", "value": f"{cl.get('nodes_online', 0)}/{cl.get('nodes_total', 0)} ({'正常' if cl.get('quorate', True) else '失聯'})"},
            {"label": "VM 開機", "value": f"{cl.get('vms_running', 0)}/{cl.get('vms_total', 0)}"},
            {"label": "CPU / RAM", "value": f"{cl.get('used_cpu_pct', 0)}% / {cl.get('used_ram_pct', 0)}%"},
        ]
        for a in snap.get("alerts") or []:
            if a.get("muted"):
                continue
            alerts.append(
                {
                    "system_id": "proxmox",
                    "system_label": backend.label,
                    "severity": str(a.get("severity") or "warning").lower(),
                    "target": str(a.get("target") or "Proxmox"),
                    "title": str(a.get("title") or "Proxmox 告警"),
                    "message": str(a.get("message") or "")[:220],
                }
            )

    elif backend.id == "vsphere":
        s = snap.get("summary") or {}
        md = snap.get("san_md3820f") or {}
        cimcs = snap.get("cimc_hosts") or []
        md_txt = f"{md.get('health_status', '-')}" if md.get("connected") else "未連線"
        c_ok = sum(1 for c in cimcs if c.get("reachable") and c.get("overall_health") == "ok")
        cimc_txt = f"{c_ok}/{len(cimcs)} 正常" if cimcs else "-"
        metrics = [
            {"label": "ESXi / VM 開機", "value": f"{s.get('hosts_connected', 0)}/{s.get('hosts_total', 0)} ｜ {s.get('vms_powered_on', 0)}/{s.get('vms_total', 0)}"},
            {"label": "CPU / RAM / 儲存", "value": f"{s.get('used_cpu_pct', 0)}% / {s.get('used_ram_pct', 0)}% / {s.get('storage_usage_pct', 0)}%"},
            {"label": "MD3820f / CIMC", "value": f"{md_txt} ｜ {cimc_txt}"},
        ]
        for a in snap.get("alerts") or []:
            if a.get("muted"):
                continue
            alerts.append(
                {
                    "system_id": "vsphere",
                    "system_label": backend.label,
                    "severity": str(a.get("severity") or "warning").lower(),
                    "target": str(a.get("target") or "vSphere"),
                    "title": str(a.get("title") or "vSphere 告警"),
                    "message": str(a.get("message") or "")[:220],
                }
            )

    elif backend.id == "hardware":
        rfs = snap.get("redfish_hosts") or []
        cimcs = snap.get("cimc_hosts") or []
        nases = snap.get("nas_hosts") or []
        md = snap.get("san_md3820f") or {}
        srv_total = len(rfs) + len(cimcs)
        srv_ok = sum(1 for h in rfs if h.get("reachable") and h.get("overall_health") == "ok") + sum(
            1 for c in cimcs if c.get("reachable") and c.get("overall_health") == "ok"
        )
        st_total = len(nases) + (1 if md.get("connected") else 0)
        st_ok = sum(1 for n in nases if n.get("reachable") and n.get("overall_health") == "ok") + (
            1 if (md.get("connected") and md.get("health_status") == "optimal" and (md.get("disks_failed") or 0) == 0) else 0
        )
        tot_disks = (
            sum(len(h.get("physical_disks") or []) for h in rfs)
            + sum(len(c.get("physical_disks") or []) for c in cimcs)
            + sum(len(n.get("disks") or []) for n in nases)
            + (int(md.get("disks_total") or 0) if md.get("connected") else 0)
        )
        metrics = [
            {"label": "實體伺服器 (OOB)", "value": f"{srv_ok}/{srv_total} 健康"},
            {"label": "儲存陣列 (SAN/NAS)", "value": f"{st_ok}/{st_total} 健康"},
            {"label": "納管實體硬碟", "value": f"{tot_disks} 顆"},
        ]
        for a in snap.get("alerts") or []:
            if a.get("muted"):
                continue
            alerts.append(
                {
                    "system_id": "hardware",
                    "system_label": backend.label,
                    "severity": str(a.get("severity") or "warning").lower(),
                    "target": str(a.get("target") or "Hardware/NAS"),
                    "title": str(a.get("title") or "硬體告警"),
                    "message": str(a.get("message") or "")[:220],
                }
            )

    elif backend.id == "guests":
        s = snap.get("summary") or {}
        min_cert = s.get("min_cert_days")
        cert_txt = f"{min_cert} 天" if min_cert is not None else "-"
        metrics = [
            {"label": "納管 Guest 存活", "value": f"{s.get('guests_healthy', 0)}/{s.get('guests_monitored', 0)} 正常"},
            {"label": "服務埠 / 網站", "value": f"{s.get('ports_ok', 0)}/{s.get('ports_total', 0)} ｜ {s.get('http_ok', 0)}/{s.get('http_total', 0)}"},
            {"label": "最短憑證效期", "value": cert_txt},
        ]
        for a in snap.get("alerts") or []:
            if a.get("muted"):
                continue
            alerts.append(
                {
                    "system_id": "guests",
                    "system_label": backend.label,
                    "severity": str(a.get("severity") or "warning").lower(),
                    "target": str(a.get("target") or "Guest/Service"),
                    "title": str(a.get("title") or "Guest 服務告警"),
                    "message": str(a.get("message") or "")[:220],
                }
            )

    elif backend.id == "network":
        s = snap.get("summary") or {}
        metrics = [
            {"label": "交換器存活 / SNMP", "value": f"{s.get('devices_online', 0)}/{s.get('devices_total', 0)} ｜ SNMP {s.get('devices_snmp_ok', 0)}"},
            {"label": "活躍埠 / Po 聚合", "value": f"{s.get('up_ports', 0)}/{s.get('total_ports', 0)} ｜ Po {s.get('port_channels_healthy', 0)}/{s.get('port_channels_total', 0)}"},
            {"label": "Uplink 流量", "value": f"↓{float(s.get('uplink_in_mbps', 0)):.1f} / ↑{float(s.get('uplink_out_mbps', 0)):.1f} Mbps"},
        ]
        for a in snap.get("alerts") or []:
            if a.get("muted"):
                continue
            alerts.append(
                {
                    "system_id": "network",
                    "system_label": backend.label,
                    "severity": str(a.get("severity") or "warning").lower(),
                    "target": str(a.get("target") or "Network"),
                    "title": str(a.get("title") or "網路設備告警"),
                    "message": str(a.get("message") or "")[:220],
                }
            )

    crit_cnt = sum(1 for a in alerts if a["severity"] == "critical")
    warn_cnt = sum(1 for a in alerts if a["severity"] == "warning")
    if crit_cnt > 0:
        status_lvl = "critical"
    elif warn_cnt > 0:
        status_lvl = "warning"

    return {
        "id": backend.id,
        "label": backend.label,
        "online": True,
        "status": status_lvl,
        "crit_count": crit_cnt,
        "warn_count": warn_cnt,
        "metrics": metrics,
        "alerts": alerts,
        "collected_at": snap.get("collected_at") or "",
    }


def _render_login_html(site_title: str, error_msg: str = "") -> str:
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
  <title>統一登入｜{site_title}</title>
  <style>
    body {{
      margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
      background: radial-gradient(circle at top, #172554 0%, #0f172a 55%, #020617 100%);
      color: #e2e8f0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Microsoft JhengHei", sans-serif;
    }}
    .card {{
      width: 100%; max-width: 410px; background: rgba(30, 41, 59, 0.92); border: 1px solid #334155;
      border-radius: 14px; padding: 30px; box-shadow: 0 24px 60px rgba(0,0,0,0.55);
    }}
    h1 {{ margin: 0 0 6px; font-size: 20px; color: #f8fafc; }}
    .sub {{ margin: 0 0 20px; font-size: 12.5px; color: #94a3b8; }}
    .pills {{ display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 18px; }}
    .pill {{ font-size: 11px; padding: 2px 8px; border-radius: 999px; background: rgba(56,189,248,0.14); border: 1px solid rgba(56,189,248,0.35); color: #7dd3fc; }}
    label {{ display: block; font-size: 12.5px; color: #cbd5e1; margin-bottom: 6px; }}
    input {{
      width: 100%; box-sizing: border-box; padding: 10px 12px; margin-bottom: 14px;
      border-radius: 8px; border: 1px solid #334155; background: #162033; color: #f8fafc; font-size: 14px;
    }}
    input:focus {{ outline: none; border-color: #38bdf8; }}
    button {{
      width: 100%; padding: 11px; border: none; border-radius: 8px; cursor: pointer;
      background: #0284c7; color: #fff; font-size: 14px; font-weight: 600;
    }}
    button:hover {{ background: #0369a1; }}
    .foot {{ margin-top: 16px; font-size: 11.5px; color: #64748b; text-align: center; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>{site_title}</h1>
    <p class="sub">單一入口登入 (SSO) — 一次登入即可無縫切換全站監控系統</p>
    <div class="pills">
      <span class="pill">Cisco ASA VPN</span>
      <span class="pill">FortiWAN</span>
      <span class="pill">Proxmox VE</span>
      <span class="pill">vSphere + MD3820f + CIMC</span>
      <span class="pill">硬體 OOB / NAS</span>
      <span class="pill">Guest 與關鍵服務</span>
      <span class="pill">網路交換器與拓樸</span>
    </div>
    <div id="loginMsg" style="display:none;background:rgba(239,68,68,0.16);border:1px solid rgba(239,68,68,0.45);color:#fecaca;padding:10px 12px;border-radius:8px;margin-bottom:14px;font-size:13px;"></div>
    {err_html}
    <form id="loginForm" method="post" action="/login">
      <label for="username">管理帳號</label>
      <input id="username" name="username" type="text" autocomplete="username" value="admin" required autofocus />
      <label for="password">密碼</label>
      <input id="password" name="password" type="password" autocomplete="current-password" required />
      <button id="loginBtn" type="submit">登入統一戰情室</button>
    </form>
    <div class="foot">單一登入 Session 有效期 12 小時</div>
  </div>
  <script>
    (function() {{
      const form = document.getElementById("loginForm");
      const btn = document.getElementById("loginBtn");
      const msg = document.getElementById("loginMsg");
      form.addEventListener("submit", async function(e) {{
        e.preventDefault();
        msg.style.display = "none";
        btn.disabled = true; btn.textContent = "驗證中...";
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
            btn.textContent = "登入成功，載入戰情室...";
            window.location.replace("/" + (window.location.hash || ""));
            return;
          }}
          msg.textContent = data.detail || ("登入失敗 (HTTP " + resp.status + ")");
          msg.style.display = "block";
        }} catch (err) {{
          msg.textContent = "連線失敗：" + err.message;
          msg.style.display = "block";
        }} finally {{
          btn.disabled = false; btn.textContent = "登入統一戰情室";
        }}
      }});
    }})();
  </script>
</body>
</html>"""


def create_portal_app(settings: PortalSettings) -> FastAPI:
    summary_cache: dict[str, Any] = {"data": None, "updated_at": 0.0}
    summary_lock = asyncio.Lock()
    stop_event = asyncio.Event()

    async def _build_summary() -> dict[str, Any]:
        async def _fetch_one(client: httpx.AsyncClient, b: BackendApp) -> dict[str, Any]:
            try:
                r = await client.get(f"{b.url}/api/overview", headers=_backend_auth_headers(b), timeout=20.0)
                r.raise_for_status()
                return _summarize_backend(b, r.json())
            except Exception as exc:
                return {
                    "id": b.id,
                    "label": b.label,
                    "online": False,
                    "status": "critical",
                    "crit_count": 1,
                    "warn_count": 0,
                    "metrics": [{"label": "狀態", "value": "服務無回應"}],
                    "alerts": [
                        {
                            "system_id": b.id,
                            "system_label": b.label,
                            "severity": "critical",
                            "target": b.label,
                            "title": f"{b.label} 無法連線",
                            "message": f"{type(exc).__name__}: {exc}"[:180],
                        }
                    ],
                    "collected_at": "",
                }

        async with httpx.AsyncClient() as client:
            results = await asyncio.gather(*[_fetch_one(client, b) for b in settings.backends.values()])

        all_alerts: list[dict[str, Any]] = []
        for r in results:
            all_alerts.extend(r.get("alerts") or [])
        sev_ord = {"critical": 0, "warning": 1, "info": 2}
        all_alerts.sort(
            key=lambda a: (sev_ord.get(a.get("severity", "info"), 9), a.get("system_id", ""), a.get("target", ""))
        )
        return {
            "site_title": settings.site_title,
            "username": settings.username,
            "auth_enabled": settings.auth_enabled,
            "systems": results,
            "alerts": all_alerts,
            "total_crit": sum(r["crit_count"] for r in results),
            "total_warn": sum(r["warn_count"] for r in results),
        }

    async def _refresh_summary_cache() -> dict[str, Any]:
        async with summary_lock:
            data = await _build_summary()
            summary_cache["data"] = data
            summary_cache["updated_at"] = time.time()
            return data

    async def _bg_summary_loop() -> None:
        while not stop_event.is_set():
            try:
                await _refresh_summary_cache()
            except Exception as exc:
                logger.debug("背景更新總覽快取略過: %s", exc)
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=15.0)
            except asyncio.TimeoutError:
                pass

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        bg_task = asyncio.create_task(_bg_summary_loop(), name="portal-summary-cache")
        try:
            yield
        finally:
            stop_event.set()
            bg_task.cancel()
            await asyncio.gather(bg_task, return_exceptions=True)

    app = FastAPI(title=settings.site_title, version="1.0.0", lifespan=lifespan)
    security = HTTPBasic(auto_error=False)
    cookie_name = "it_portal_session"
    ttl_sec = settings.session_ttl_hours * 3600
    signing_key = hashlib.sha256(
        f"it-monitor-portal-sso::{settings.username}:{settings.password}".encode("utf-8")
    ).digest()
    failed_attempts: dict[str, list[float]] = {}

    def _make_token(username: str) -> str:
        exp = int(time.time()) + ttl_sec
        u_hex = username.encode("utf-8").hex()
        payload = f"{u_hex}.{exp}"
        sig = hmac.new(signing_key, payload.encode("utf-8"), hashlib.sha256).hexdigest()
        return f"{payload}.{sig}"

    def _verify_token(token: str | None) -> bool:
        if not token:
            return False
        parts = token.strip().strip('"').split(".")
        if len(parts) != 3:
            return False
        u_hex, exp_s, sig = parts
        if not exp_s.isdigit() or int(exp_s) < int(time.time()):
            return False
        try:
            user = bytes.fromhex(u_hex).decode("utf-8")
        except ValueError:
            return False
        if not secrets.compare_digest(user, settings.username):
            return False
        expected = hmac.new(signing_key, f"{u_hex}.{exp_s}".encode("utf-8"), hashlib.sha256).hexdigest()
        return hmac.compare_digest(sig, expected)

    def _is_authed(request: Request, creds: HTTPBasicCredentials | None) -> bool:
        if not settings.auth_enabled:
            return True
        if _verify_token(request.cookies.get(cookie_name)):
            return True
        if creds is not None:
            if secrets.compare_digest(creds.username, settings.username) and secrets.compare_digest(
                creds.password, settings.password
            ):
                return True
        return False

    def require_auth(
        request: Request,
        creds: HTTPBasicCredentials | None = Depends(security),
    ) -> None:
        if _is_authed(request, creds):
            return
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="需要統一入口登入驗證",
            headers={"WWW-Authenticate": 'Basic realm="IT Monitor Portal"'},
        )

    @app.middleware("http")
    async def security_headers(request: Request, call_next: Any) -> Response:
        resp: Response = await call_next(request)
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        return resp

    @app.get("/api/portal/health")
    async def portal_health() -> dict[str, Any]:
        return {"status": "ok", "site_title": settings.site_title, "backends": list(settings.backends.keys())}

    @app.post("/api/ingest/md3820f")
    async def ingest_md3820f_passthrough(request: Request) -> Response:
        """將遠端採集主機推送的 MD3820f 唯讀資料（含 X-Ingest-Token）轉發至本機 vsphere-monitor。"""
        backend = settings.backends.get("vsphere")
        if backend is None:
            raise HTTPException(status_code=404, detail="未設定 vsphere 後端")
        fwd_headers = {"Content-Type": request.headers.get("content-type", "application/json")}
        tok = request.headers.get("X-Ingest-Token")
        if tok:
            fwd_headers["X-Ingest-Token"] = tok
        body = await request.body()
        async with httpx.AsyncClient() as client:
            up = await client.post(
                f"{backend.url}/api/ingest/md3820f",
                headers=fwd_headers,
                content=body,
                timeout=20.0,
            )
        return Response(content=up.content, status_code=up.status_code, media_type=up.headers.get("content-type", "application/json"))

    @app.get("/login", response_class=HTMLResponse)
    async def login_page(request: Request) -> Response:
        if not settings.auth_enabled or _verify_token(request.cookies.get(cookie_name)):
            return RedirectResponse(url="/", status_code=status.HTTP_302_FOUND)
        return HTMLResponse(content=_render_login_html(settings.site_title))

    @app.post("/login")
    async def login_submit(request: Request) -> Response:
        wants_json = "application/json" in (request.headers.get("accept") or "").lower()
        if not settings.auth_enabled:
            return JSONResponse({"ok": True}) if wants_json else RedirectResponse(url="/", status_code=302)
        body_text = (await request.body()).decode("utf-8", errors="replace")
        form = parse_qs(body_text)
        username = (form.get("username") or [""])[0].strip()
        password = (form.get("password") or [""])[0]
        client_ip = request.client.host if request.client else "unknown"
        now = time.time()
        recent = [ts for ts in failed_attempts.get(client_ip, []) if now - ts < 300]
        failed_attempts[client_ip] = recent
        if len(recent) >= 10:
            msg = "登入失敗次數過多，請 5 分鐘後再試。"
            return JSONResponse({"ok": False, "detail": msg}, status_code=429) if wants_json else HTMLResponse(_render_login_html(settings.site_title, msg), status_code=429)

        if not (secrets.compare_digest(username, settings.username) and secrets.compare_digest(password, settings.password)):
            recent.append(now)
            failed_attempts[client_ip] = recent
            msg = "帳號或密碼錯誤，請重新輸入。"
            return JSONResponse({"ok": False, "detail": msg}, status_code=401) if wants_json else HTMLResponse(_render_login_html(settings.site_title, msg), status_code=401)

        failed_attempts.pop(client_ip, None)
        resp: Response = JSONResponse({"ok": True}) if wants_json else RedirectResponse(url="/", status_code=302)
        resp.set_cookie(
            key=cookie_name,
            value=_make_token(settings.username),
            max_age=ttl_sec,
            httponly=True,
            samesite="lax",
            secure=(request.url.scheme == "https"),
            path="/",
        )
        return resp

    @app.get("/logout")
    @app.post("/logout")
    async def logout() -> RedirectResponse:
        resp = RedirectResponse(url="/login", status_code=302)
        resp.delete_cookie(cookie_name, path="/")
        return resp

    @app.get("/", response_class=HTMLResponse)
    async def index(
        request: Request,
        creds: HTTPBasicCredentials | None = Depends(security),
    ) -> Response:
        if not _is_authed(request, creds):
            return RedirectResponse(url="/login", status_code=302)
        return HTMLResponse(content=(WEB_DIR / "index.html").read_text(encoding="utf-8"))

    @app.get("/api/portal/summary", dependencies=[Depends(require_auth)])
    async def portal_summary(force: bool = False) -> dict[str, Any]:
        cached = summary_cache.get("data")
        if not force and cached is not None and (time.time() - float(summary_cache.get("updated_at") or 0.0)) < 60.0:
            return cached
        return await _refresh_summary_cache()

    @app.api_route(
        "/app/{app_id}",
        methods=["GET", "POST", "PUT", "DELETE", "PATCH"],
    )
    @app.api_route(
        "/app/{app_id}/{subpath:path}",
        methods=["GET", "POST", "PUT", "DELETE", "PATCH"],
    )
    async def proxy_backend(
        app_id: str,
        request: Request,
        subpath: str = "",
        creds: HTTPBasicCredentials | None = Depends(security),
    ) -> Response:
        if not _is_authed(request, creds):
            accept = (request.headers.get("accept") or "").lower()
            if "text/html" in accept and not subpath.startswith("api/"):
                return RedirectResponse(url="/login", status_code=302)
            raise HTTPException(status_code=401, detail="需要統一入口登入驗證")

        backend = settings.backends.get(app_id)
        if backend is None:
            raise HTTPException(status_code=404, detail=f"找不到系統 {app_id}")

        # 確保 /app/{app_id} 補上結尾斜線，避免相對路徑錯亂
        if request.url.path == f"/app/{app_id}" and request.method == "GET":
            return RedirectResponse(url=f"/app/{app_id}/", status_code=302)

        target_url = f"{backend.url}/{subpath.lstrip('/')}"
        if request.url.query:
            target_url = f"{target_url}?{request.url.query}"

        fwd_headers: dict[str, str] = {}
        for k, v in request.headers.items():
            kl = k.lower()
            if kl in _HOP_BY_HOP_HEADERS or kl in ("authorization", "cookie"):
                continue
            fwd_headers[k] = v
        fwd_headers.update(_backend_auth_headers(backend))

        body = await request.body()
        try:
            async with httpx.AsyncClient(follow_redirects=False) as client:
                up = await client.request(
                    method=request.method,
                    url=target_url,
                    headers=fwd_headers,
                    content=body if body else None,
                    timeout=35.0,
                )
        except Exception as exc:
            return HTMLResponse(
                content=f"<div style='padding:24px;font-family:sans-serif;color:#fca5a5;background:#0f172a;min-height:100vh;'>無法連線至 {backend.label} ({backend.url})：{type(exc).__name__}: {exc}</div>",
                status_code=502,
            )

        resp_headers = {
            k: v for k, v in up.headers.items() if k.lower() not in _HOP_BY_HOP_HEADERS
        }
        # 處理 302 導向改寫到 /app/{app_id}/
        if "location" in {k.lower() for k in resp_headers}:
            for k in list(resp_headers.keys()):
                if k.lower() == "location" and resp_headers[k].startswith("/"):
                    resp_headers[k] = f"/app/{app_id}{resp_headers[k]}"

        ctype = up.headers.get("content-type", "")
        if "text/html" in ctype.lower():
            rewritten = rewrite_proxied_html(up.text, app_id)
            return HTMLResponse(content=rewritten, status_code=up.status_code, headers=resp_headers)

        return Response(content=up.content, status_code=up.status_code, headers=resp_headers, media_type=ctype or None)

    return app


def main() -> None:
    parser = argparse.ArgumentParser(description="企業內網統一監控入口 (SSO Portal)")
    parser.add_argument("--config", type=str, default=None)
    parser.add_argument("--host", type=str, default=None)
    parser.add_argument("--port", type=int, default=None)
    args = parser.parse_args()

    settings = load_portal_config(args.config)
    if args.host:
        settings.host = args.host
    if args.port:
        settings.port = args.port

    app = create_portal_app(settings)
    logger.info("啟動統一監控入口 %s -> http://%s:%d", settings.site_title, settings.host, settings.port)
    uvicorn.run(app, host=settings.host, port=settings.port, log_level="info")


if __name__ == "__main__":
    main()
