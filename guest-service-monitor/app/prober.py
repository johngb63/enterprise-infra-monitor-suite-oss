"""非同步輕量探針：ICMP Ping、TCP 服務握手、HTTP/HTTPS 狀態碼與關鍵字、TLS 憑證到期天數、Proxmox MAC->ARP 自動探索。"""

from __future__ import annotations

import asyncio
import json
import logging
import platform
import re
import socket
import ssl
import subprocess
import time
import urllib.request
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import httpx

from app.config import HttpEndpointConfig, PortRule, PveMacDiscoveryNode
from app.models import HttpCheckResult, PortProbeResult, utc_now_iso

logger = logging.getLogger("guest_service_monitor.prober")


def _verified_tls_context(ca_bundle_path: str) -> ssl.SSLContext:
    context = ssl.create_default_context()
    if ca_bundle_path:
        context.load_verify_locations(cafile=ca_bundle_path)
    return context


async def async_ping(ip: str, timeout_sec: float = 1.2) -> tuple[bool, float | None]:
    """跨平台非同步單次 ICMP Ping（Linux / Windows 相容），無需 root raw socket 權限。"""
    if not ip:
        return False, None
    is_win = platform.system().lower().startswith("win")
    if is_win:
        cmd = ["ping", "-n", "1", "-w", str(int(timeout_sec * 1000)), ip]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, int(round(timeout_sec)))), ip]

    t0 = time.perf_counter()
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        try:
            out_bytes, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout_sec + 1.0)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.communicate()
            return False, None
        elapsed = round((time.perf_counter() - t0) * 1000.0, 1)
        if proc.returncode != 0:
            return False, None
        out_txt = out_bytes.decode("utf-8", errors="ignore")
        m = re.search(r"time[=<]\s*([0-9.]+)\s*ms", out_txt, flags=re.IGNORECASE)
        rtt = round(float(m.group(1)), 1) if m else elapsed
        return True, rtt
    except Exception:
        return False, None


async def async_tcp_probe(ip: str, rule: PortRule, timeout_sec: float = 1.8) -> PortProbeResult:
    """非同步 TCP 三向握手探測與毫秒延遲量測。"""
    t0 = time.perf_counter()
    try:
        conn = asyncio.open_connection(ip, rule.port)
        _, writer = await asyncio.wait_for(conn, timeout=timeout_sec)
        ms = round((time.perf_counter() - t0) * 1000.0, 1)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return PortProbeResult(port=rule.port, label=rule.label or f"TCP {rule.port}", ok=True, latency_ms=ms)
    except Exception as exc:
        err_name = type(exc).__name__
        return PortProbeResult(
            port=rule.port,
            label=rule.label or f"TCP {rule.port}",
            ok=False,
            error=f"{err_name}: {exc}".strip(": ")[:80],
        )


def _fetch_tls_cert_days_sync(host: str, port: int, sni_name: str, timeout_sec: float = 3.5) -> tuple[int | None, str]:
    """使用標準 SSL 連線取得遠端 X.509 憑證（相容自簽憑證），透過 cryptography 或 openssl 解析剩餘天數。"""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout_sec) as sock:
        with ctx.wrap_socket(sock, server_hostname=sni_name or host) as ssock:
            der_bytes = ssock.getpeercert(binary_form=True)
    if not der_bytes:
        return None, ""

    # 優先使用 cryptography（若環境已裝），否則使用系統 openssl x509
    try:
        from cryptography import x509  # type: ignore[import-not-found]

        cert = x509.load_der_x509_certificate(der_bytes)
        exp_dt = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=timezone.utc)
        days = int((exp_dt - datetime.now(timezone.utc)).total_seconds() // 86400)
        issuer = cert.issuer.rfc4514_string()
        return days, issuer[:80]
    except Exception:
        pass

    pem = ssl.DER_cert_to_PEM_cert(der_bytes)
    p = subprocess.run(
        ["openssl", "x509", "-noout", "-enddate", "-issuer"],
        input=pem,
        text=True,
        capture_output=True,
        timeout=3,
    )
    days_val: int | None = None
    issuer_val = ""
    for line in p.stdout.splitlines():
        if line.startswith("notAfter="):
            raw_dt = line.split("=", 1)[1].strip()
            dt = datetime.strptime(raw_dt, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days_val = int((dt - datetime.now(timezone.utc)).total_seconds() // 86400)
        elif line.startswith("issuer="):
            issuer_val = line.split("=", 1)[1].strip()[:80]
    return days_val, issuer_val


async def async_http_check(cfg: HttpEndpointConfig) -> HttpCheckResult:
    """檢查 HTTP/HTTPS 狀態碼、回應耗時、選用頁面關鍵字與 TLS 憑證剩餘天數。"""
    now_iso = utc_now_iso()
    parsed = urlparse(cfg.url)
    scheme = (parsed.scheme or "http").lower()
    host = parsed.hostname or ""
    port = parsed.port or (443 if scheme == "https" else 80)
    sni = cfg.sni_hostname or cfg.host_header or host

    headers = {"User-Agent": "Enterprise-Infra-Guest-Monitor/1.0"}
    if cfg.host_header:
        headers["Host"] = cfg.host_header

    status_code: int | None = None
    latency_ms: float | None = None
    kw_ok = True
    err_txt = ""
    http_ok = False

    # 為了正確傳遞自訂 SNI（例如對 https://127.0.0.1 測試本機多網域虛擬主機），若 host_header 與 URL IP 不同，可透過 extensions={"sni_hostname": sni}
    extensions = {"sni_hostname": sni} if (scheme == "https" and sni and sni != host) else None

    t0 = time.perf_counter()
    try:
        verify: bool | ssl.SSLContext = cfg.verify_ssl
        if cfg.verify_ssl and cfg.ca_bundle_path:
            verify = _verified_tls_context(cfg.ca_bundle_path)
        async with httpx.AsyncClient(verify=verify, follow_redirects=True, timeout=cfg.timeout_seconds) as client:
            resp = await client.get(cfg.url, headers=headers, extensions=extensions)
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 1)
            status_code = resp.status_code
            if cfg.expected_keyword and cfg.expected_keyword not in resp.text:
                kw_ok = False
                err_txt = f"頁面缺少關鍵字: {cfg.expected_keyword}"
            elif status_code in cfg.expected_statuses:
                http_ok = True
            else:
                err_txt = f"非預期 HTTP 狀態碼 {status_code}"
    except Exception as exc:
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        err_txt = f"{type(exc).__name__}: {exc}".strip(": ")[:140]

    cert_days: int | None = None
    cert_issuer = ""
    if scheme == "https" and cfg.check_tls_expiry and host:
        try:
            cert_days, cert_issuer = await asyncio.to_thread(
                _fetch_tls_cert_days_sync, host, port, sni, min(4.0, cfg.timeout_seconds)
            )
        except Exception as exc:
            logger.debug("TLS 憑證檢查略過 (%s): %s", cfg.name, exc)

    return HttpCheckResult(
        id=cfg.id,
        name=cfg.name,
        url=cfg.url,
        host_header=cfg.host_header,
        ok=http_ok and kw_ok,
        status_code=status_code,
        latency_ms=latency_ms,
        cert_days_remaining=cert_days,
        cert_issuer=cert_issuer,
        keyword_matched=kw_ok,
        verify_tls_expiry=cfg.check_tls_expiry,
        error=err_txt,
        checked_at=now_iso,
    )


def discover_pve_mac_ips_sync(nodes: list[PveMacDiscoveryNode], subnets: list[str]) -> tuple[dict[str, str], dict[str, str]]:
    """唯讀查詢 Proxmox API 取得無 QGA 之 VM 網卡 MAC，並結合本機二層 ARP 表自動反查 IP（完全免裝 Agent）。

    回傳：(guest_key -> mac, mac -> ip)
    """
    if platform.system().lower().startswith("win"):
        return {}, {}

    guest_macs: dict[str, str] = {}
    for nd in nodes:
        if not nd.endpoint or not nd.token_id or not nd.token_secret:
            continue
        base = nd.endpoint.rstrip("/")
        if not base.endswith("/api2/json"):
            base = base + "/api2/json"
        hdr = {"Authorization": f"PVEAPIToken={nd.token_id}={nd.token_secret}"}
        try:
            ctx = _verified_tls_context(nd.ca_bundle_path) if nd.verify_ssl else ssl._create_unverified_context()
            req = urllib.request.Request(f"{base}/cluster/resources?type=vm", headers=hdr)
            res = json.loads(urllib.request.urlopen(req, context=ctx, timeout=8).read()).get("data") or []
            for r in res:
                if r.get("status") != "running":
                    continue
                pve_node = str(r.get("node") or nd.name)
                vtype = str(r.get("type") or "qemu")
                vmid = str(r.get("vmid") or "")
                creq = urllib.request.Request(f"{base}/nodes/{pve_node}/{vtype}/{vmid}/config", headers=hdr)
                vc = json.loads(urllib.request.urlopen(creq, context=ctx, timeout=6).read()).get("data") or {}
                for k, val in vc.items():
                    if k.startswith("net"):
                        m = re.search(r"([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})", str(val))
                        if m:
                            mac = m.group(1).lower()
                            # 同時註冊實際節點名與設定別名（例如 pve-node01 與 pve-standalone），確保 100% 匹配
                            guest_macs[f"proxmox:{pve_node}:{vmid}"] = mac
                            guest_macs[f"proxmox:{nd.name}:{vmid}"] = mac
                            break
        except Exception as exc:
            logger.debug("Proxmox MAC 探索略過 (%s): %s", nd.name, exc)

    mac_to_ip: dict[str, str] = {}
    # 1. 先放入本機自身網卡 MAC（例如監控機本身就是其中一台 VM）
    try:
        addr_out = subprocess.check_output(["ip", "-o", "addr"], text=True, timeout=3)
        link_out = subprocess.check_output(["ip", "-o", "link"], text=True, timeout=3)
        iface_mac: dict[str, str] = {}
        for ln in link_out.splitlines():
            parts = ln.split(":", 2)
            if len(parts) >= 2:
                ifname = parts[1].strip().split("@")[0]
                mm = re.search(r"link/ether\s+([0-9a-f:]{17})", ln.lower())
                if mm:
                    iface_mac[ifname] = mm.group(1)
        for ln in addr_out.splitlines():
            parts = ln.split()
            if len(parts) >= 4 and parts[2] == "inet":
                ifname = parts[1]
                ip = parts[3].split("/")[0]
                if ifname in iface_mac and not ip.startswith("127."):
                    mac_to_ip[iface_mac[ifname]] = ip
    except Exception:
        pass

    def _collect_neigh() -> None:
        try:
            out = subprocess.check_output(["ip", "neigh"], text=True, timeout=3)
            for line in out.splitlines():
                parts = line.split()
                if "lladdr" in parts:
                    idx = parts.index("lladdr")
                    mac_to_ip[parts[idx + 1].lower()] = parts[0]
        except Exception:
            pass

    _collect_neigh()

    # 若仍有未解析到的目標 MAC，對指定同網段發送極輕量空白 UDP 封包觸發 Kernel 二層 ARP 解析（不佔頻寬、每批一個 /24 避免 ARP cache 擠出）
    needed_macs = set(guest_macs.values()) - set(mac_to_ip.keys())
    if needed_macs and subnets:
        for prefix in subnets:
            if not (set(guest_macs.values()) - set(mac_to_ip.keys())):
                break
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(0.01)
            for host_id in range(1, 255):
                try:
                    s.sendto(b"", (f"{prefix}.{host_id}", 65530))
                except Exception:
                    pass
            s.close()
            time.sleep(0.12)
            _collect_neigh()

    return guest_macs, mac_to_ip
