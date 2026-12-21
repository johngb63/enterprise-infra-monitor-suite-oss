"""設定檔載入模組：支援 YAML 與環境變數覆寫（零寫死帳密/IP，可攜式設計）。"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


@dataclass
class UpstreamMonitorConfig:
    url: str = ""
    auth_enabled: bool = True
    username: str = "admin"
    password: str = ""


@dataclass
class PortRule:
    port: int
    label: str = ""


@dataclass
class GuestOverride:
    ip: str = ""
    ping_enabled: bool | None = None
    expected_running: bool | None = None
    tcp_ports: list[PortRule] = field(default_factory=list)
    note: str = ""


@dataclass
class HttpEndpointConfig:
    id: str
    name: str
    url: str
    host_header: str = ""
    sni_hostname: str = ""
    expected_statuses: list[int] = field(default_factory=lambda: [200, 204, 301, 302, 401, 403])
    expected_keyword: str = ""
    timeout_seconds: float = 5.0
    check_tls_expiry: bool = True
    verify_ssl: bool = True
    ca_bundle_path: str = ""


@dataclass
class PveMacDiscoveryNode:
    name: str
    endpoint: str
    token_id: str = ""
    token_secret: str = ""
    verify_ssl: bool = True
    ca_bundle_path: str = ""


@dataclass
class GuestAppSettings:
    site_name: str = "企業內網 Guest VM 與關鍵業務服務存活戰情室"
    host: str = "127.0.0.1"
    port: int = 8085
    demo_mode: bool = False
    auth_enabled: bool = True
    auth_username: str = "admin"
    auth_password: str = ""
    poll_interval_seconds: int = 60
    database_path: str = "./data/guest_service_monitor.db"

    # 上游 Hypervisor 戰情室（同機 loopback 讀取，零重複負載）
    upstream_proxmox: UpstreamMonitorConfig = field(default_factory=UpstreamMonitorConfig)
    upstream_vsphere: UpstreamMonitorConfig = field(default_factory=UpstreamMonitorConfig)

    # Proxmox 無 Agent VM 之 MAC -> ARP 自動反查設定
    arp_discovery_enabled: bool = True
    arp_Refresh_interval_seconds: int = 600
    arp_subnets: list[str] = field(default_factory=list)  # e.g. ["10.1.0", "10.1.90"]
    pve_mac_nodes: list[PveMacDiscoveryNode] = field(default_factory=list)

    # 判定與防抖動門檻
    confirm_failures: int = 2  # 連續失敗幾次才轉紅燈（避免瞬間網路抖動誤報）
    auto_enroll_running_minutes: int = 20  # 新開 VM 穩定運行幾分鐘後自動納入預期運行基準
    reboot_alert_uptime_seconds: int = 600  # Uptime 突然小於此秒數且較前次大幅下降 -> 非預期重啟警告
    http_slow_warn_ms: float = 4000.0
    tls_cert_warn_days: int = 30
    tls_cert_crit_days: int = 7

    # 針對特定 VM 名稱或 guest_key 的覆寫與關鍵服務 Port 規則
    guest_overrides: dict[str, GuestOverride] = field(default_factory=dict)

    # HTTP / HTTPS 業務服務與憑證探針清單
    http_endpoints: list[HttpEndpointConfig] = field(default_factory=list)


def _parse_port_rules(raw_list: Any) -> list[PortRule]:
    rules: list[PortRule] = []
    for item in raw_list or []:
        if isinstance(item, int):
            rules.append(PortRule(port=int(item), label=f"TCP {item}"))
        elif isinstance(item, dict) and item.get("port"):
            p = int(item["port"])
            rules.append(PortRule(port=p, label=str(item.get("label") or f"TCP {p}")))
    return rules


def load_config(path: str | Path | None = None, demo_override: bool = False) -> GuestAppSettings:
    raw: dict[str, Any] = {}
    if path is not None and Path(path).exists():
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    else:
        for cand in (Path("config.yaml"), Path("config.example.yaml")):
            if cand.exists():
                raw = yaml.safe_load(cand.read_text(encoding="utf-8")) or {}
                break

    app_raw = raw.get("app") or {}
    auth_raw = raw.get("web_auth") or {}
    up_raw = raw.get("upstreams") or {}
    arp_raw = raw.get("arp_discovery") or {}
    th_raw = raw.get("thresholds") or {}

    web_pwd = (
        os.environ.get("GUEST_WEB_PASSWORD")
        or os.environ.get("WEB_AUTH_PASSWORD")
        or str(auth_raw.get("password") or "")
    )

    def _parse_upstream(sec: dict[str, Any], default_url: str, pwd_env_default: str) -> UpstreamMonitorConfig:
        pwd_env = str(sec.get("password_env") or pwd_env_default)
        pwd = os.environ.get(pwd_env) or web_pwd or str(sec.get("password") or "")
        return UpstreamMonitorConfig(
            url=str(sec.get("url") or default_url).rstrip("/"),
            auth_enabled=bool(sec.get("auth_enabled", True)),
            username=str(sec.get("username") or "admin"),
            password=str(pwd),
        )

    pve_nodes: list[PveMacDiscoveryNode] = []
    for item in arp_raw.get("pve_nodes") or []:
        if not isinstance(item, dict) or not item.get("endpoint"):
            continue
        sec_env = str(item.get("token_secret_env") or "")
        tsec = (os.environ.get(sec_env) if sec_env else None) or str(item.get("token_secret") or "")
        pve_nodes.append(
            PveMacDiscoveryNode(
                name=str(item.get("name") or "pve"),
                endpoint=str(item.get("endpoint")).rstrip("/"),
                token_id=str(os.environ.get(str(item.get("token_id_env") or ""), "") or item.get("token_id") or ""),
                token_secret=tsec,
                verify_ssl=bool(item.get("verify_ssl", True)),
                ca_bundle_path=str(item.get("ca_bundle_path") or "").strip(),
            )
        )

    overrides: dict[str, GuestOverride] = {}
    for k, v in (raw.get("guest_overrides") or {}).items():
        if not isinstance(v, dict):
            continue
        pe = v.get("ping_enabled")
        er = v.get("expected_running")
        overrides[str(k)] = GuestOverride(
            ip=str(v.get("ip") or "").strip(),
            ping_enabled=(bool(pe) if pe is not None else None),
            expected_running=(bool(er) if er is not None else None),
            tcp_ports=_parse_port_rules(v.get("tcp_ports")),
            note=str(v.get("note") or ""),
        )

    http_eps: list[HttpEndpointConfig] = []
    for idx, item in enumerate(raw.get("http_endpoints") or []):
        if not isinstance(item, dict) or not item.get("url"):
            continue
        eid = str(item.get("id") or f"http_{idx + 1}")
        st_list = [int(x) for x in (item.get("expected_statuses") or [200, 204, 301, 302, 401, 403])]
        http_eps.append(
            HttpEndpointConfig(
                id=eid,
                name=str(item.get("name") or eid),
                url=str(item.get("url")),
                host_header=str(item.get("host_header") or "").strip(),
                sni_hostname=str(item.get("sni_hostname") or item.get("host_header") or "").strip(),
                expected_statuses=st_list,
                expected_keyword=str(item.get("expected_keyword") or ""),
                timeout_seconds=float(item.get("timeout_seconds") or 5.0),
                check_tls_expiry=bool(item.get("check_tls_expiry", True)),
                verify_ssl=bool(item.get("verify_ssl", True)),
                ca_bundle_path=str(item.get("ca_bundle_path") or "").strip(),
            )
        )

    demo_flag = bool(demo_override or os.environ.get("DEMO_MODE", "").lower() in ("1", "true", "yes") or app_raw.get("demo_mode", False))

    return GuestAppSettings(
        site_name=str(app_raw.get("site_name") or "企業內網 Guest VM 與關鍵業務服務存活戰情室"),
        host=str(os.environ.get("BIND_HOST") or app_raw.get("host") or "127.0.0.1"),
        port=int(os.environ.get("BIND_PORT") or app_raw.get("port") or 8085),
        demo_mode=demo_flag,
        auth_enabled=bool(auth_raw.get("enabled", True)),
        auth_username=str(os.environ.get("WEB_AUTH_USERNAME") or auth_raw.get("username") or "admin"),
        auth_password=str(web_pwd),
        poll_interval_seconds=max(15, int(app_raw.get("poll_interval_seconds") or 60)),
        database_path=str(app_raw.get("database_path") or "./data/guest_service_monitor.db"),
        upstream_proxmox=_parse_upstream(up_raw.get("proxmox") or {}, "", "PROXMOX_WEB_PASSWORD"),
        upstream_vsphere=_parse_upstream(up_raw.get("vsphere") or {}, "", "VSPHERE_WEB_PASSWORD"),
        arp_discovery_enabled=bool(arp_raw.get("enabled", True)),
        arp_Refresh_interval_seconds=max(120, int(arp_raw.get("refresh_interval_seconds") or 600)),
        arp_subnets=[str(s).strip() for s in (arp_raw.get("subnets") or []) if str(s).strip()],
        pve_mac_nodes=pve_nodes,
        confirm_failures=max(1, int(th_raw.get("confirm_failures") or 2)),
        auto_enroll_running_minutes=max(1, int(th_raw.get("auto_enroll_running_minutes") or 20)),
        reboot_alert_uptime_seconds=max(60, int(th_raw.get("reboot_alert_uptime_seconds") or 600)),
        http_slow_warn_ms=float(th_raw.get("http_slow_warn_ms") or 4000.0),
        tls_cert_warn_days=int(th_raw.get("tls_cert_warn_days") or 30),
        tls_cert_crit_days=int(th_raw.get("tls_cert_crit_days") or 7),
        guest_overrides=overrides,
        http_endpoints=http_eps,
    )
