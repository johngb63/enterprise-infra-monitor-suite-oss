"""設定檔讀取與環境變數覆寫模組。"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


@dataclass
class WebAuthConfig:
    enabled: bool = False
    username: str = "admin"
    password: str = "CHANGE_ME"
    protect_metrics: bool = False


@dataclass
class PortalLink:
    id: str
    label: str
    url: str
    icon: str = "server"


@dataclass
class VsphereConfig:
    site_name: str = "corp.local vSphere 6.5"
    host: str = "192.168.10.21"
    port: int = 443
    username: str = "monitor@vsphere.local"
    password: str = ""
    verify_ssl: bool = False
    ca_bundle_path: str = ""
    allow_legacy_tls: bool = True
    timeout_seconds: int = 20
    poll_interval_seconds: int = 60
    collect_certificates: bool = True
    collect_multipath: bool = True
    collect_hardware_sensors: bool = True
    collect_recent_tasks: bool = True
    collect_perf_metrics: bool = True
    collect_guest_disks: bool = True
    host_notes: dict[str, str] = field(default_factory=dict)
    critical_vm_keywords: list[str] = field(
        default_factory=lambda: [
            "DataBase",
            "AP",
            "CentSrv",
            "vCenter",
            "VPN",
            "WEB",
            "BI&WEB",
            "ETL",
            "SQL",
            "ERP",
            "DC",
        ]
    )
    ignore_tools_vm_keywords: list[str] = field(
        default_factory=lambda: ["vCloudUsage", "Proxmox-"]
    )


@dataclass
class AlertsConfig:
    host_cpu_warn_pct: float = 80.0
    host_cpu_crit_pct: float = 92.0
    host_ram_warn_pct: float = 85.0
    host_ram_crit_pct: float = 94.0
    datastore_warn_pct: float = 80.0
    datastore_crit_pct: float = 90.0
    datastore_overcommit_warn_ratio: float = 2.0
    expected_multipath_paths: int = 2
    snapshot_max_age_days: int = 7
    snapshot_crit_age_days: int = 30
    cert_expire_warn_days: int = 30
    cert_expire_crit_days: int = 14
    vm_cpu_warn_pct: float = 85.0
    vm_ram_warn_pct: float = 90.0
    vm_balloon_warn_mb: float = 512.0
    vm_swap_warn_mb: float = 64.0
    vm_cpu_ready_warn_pct: float = 5.0
    vm_cpu_ready_crit_pct: float = 10.0
    guest_disk_warn_pct: float = 85.0
    guest_disk_crit_pct: float = 92.0
    datastore_latency_warn_ms: float = 20.0
    datastore_latency_crit_ms: float = 40.0
    fc_expected_online_ports: int = 1
    fc_min_speed_gb: int = 16


@dataclass
class Md3820fConfig:
    enabled: bool = True
    array_name: str = "Dell-MD3820f"
    controller_ip: str = "192.168.100.10"
    ingest_token: str = ""
    stale_warn_minutes: int = 20
    clock_drift_warn_seconds: int = 600


@dataclass
class CimcHostConfig:
    ip: str
    name: str
    esxi_host: str = ""
    username: str = ""
    password: str = ""


@dataclass
class CimcConfig:
    enabled: bool = False
    poll_interval_seconds: int = 180
    timeout_seconds: int = 12
    default_username: str = "admin"
    default_password: str = ""
    allow_legacy_tls: bool = True
    hosts: list[CimcHostConfig] = field(default_factory=list)


@dataclass
class TeamsConfig:
    enabled: bool = False
    webhook_url: str = ""
    format: str = "adaptive_card"  # adaptive_card | message_card
    min_severity: str = "warning"  # warning | critical
    cooldown_minutes: int = 30
    notify_on_resolve: bool = True
    dashboard_url: str = "http://127.0.0.1:8083"


def _default_portal_links() -> list[PortalLink]:
    return [
        PortalLink(id="asa", label="Cisco ASA VPN", url="http://127.0.0.1:8080", icon="shield"),
        PortalLink(id="fortiwan", label="FortiWAN 流量/資安", url="http://127.0.0.1:8081", icon="globe"),
        PortalLink(id="proxmox", label="Proxmox VE Cluster", url="http://127.0.0.1:8082", icon="server"),
        PortalLink(id="vsphere", label="VMware vSphere 6.5", url="http://127.0.0.1:8083", icon="layers"),
    ]


@dataclass
class AppSettings:
    demo_mode: bool = False
    host: str = "0.0.0.0"
    port: int = 8083
    database_path: str = "./data/vsphere_monitor.db"
    retention_days: int = 30
    timezone: str = "Asia/Taipei"
    web_auth: WebAuthConfig = field(default_factory=WebAuthConfig)
    portal_links: list[PortalLink] = field(default_factory=_default_portal_links)
    vsphere: VsphereConfig = field(default_factory=VsphereConfig)
    alerts: AlertsConfig = field(default_factory=AlertsConfig)
    teams: TeamsConfig = field(default_factory=TeamsConfig)
    md3820f: Md3820fConfig = field(default_factory=Md3820fConfig)
    cimc: CimcConfig = field(default_factory=CimcConfig)


def _get(d: dict[str, Any], key: str, default: Any) -> Any:
    val = d.get(key, default)
    return default if val is None else val


def load_config(path: str | Path | None = None, demo_override: bool = False) -> AppSettings:
    raw: dict[str, Any] = {}
    if path is not None:
        cfg_path = Path(path)
        if cfg_path.exists():
            raw = yaml.safe_load(cfg_path.read_text(encoding="utf-8")) or {}
    else:
        for candidate in (Path("config.yaml"), Path("config.example.yaml")):
            if candidate.exists():
                raw = yaml.safe_load(candidate.read_text(encoding="utf-8")) or {}
                break

    app_raw = raw.get("app") or {}
    auth_raw = app_raw.get("web_auth") or {}
    vs_raw = raw.get("vsphere") or {}
    alerts_raw = raw.get("alerts") or {}
    teams_raw = raw.get("teams") or {}
    md_raw = raw.get("md3820f") or {}
    cimc_raw = raw.get("cimc") or {}

    cimc_hosts: list[CimcHostConfig] = []
    for item in cimc_raw.get("hosts") or []:
        if isinstance(item, dict) and item.get("ip"):
            ip_s = str(item.get("ip")).strip()
            pwd_env = str(item.get("password_env") or "").strip()
            host_pwd = (os.environ.get(pwd_env) if pwd_env else None) or str(item.get("password") or "")
            cimc_hosts.append(
                CimcHostConfig(
                    ip=ip_s,
                    name=str(item.get("name") or ip_s).strip(),
                    esxi_host=str(item.get("esxi_host") or "").strip(),
                    username=str(item.get("username") or "").strip(),
                    password=str(host_pwd),
                )
            )

    portal_raw = raw.get("portal_links")
    if isinstance(portal_raw, list) and portal_raw:
        portal_links = [
            PortalLink(
                id=str(item.get("id", f"link-{idx}")),
                label=str(item.get("label", item.get("id", "Link"))),
                url=str(item.get("url", "#")),
                icon=str(item.get("icon", "server")),
            )
            for idx, item in enumerate(portal_raw)
            if isinstance(item, dict)
        ]
    else:
        portal_links = _default_portal_links()

    return AppSettings(
        demo_mode=bool(demo_override or _get(app_raw, "demo_mode", False)),
        host=str(_get(app_raw, "host", "0.0.0.0")),
        port=int(_get(app_raw, "port", 8083)),
        database_path=str(_get(app_raw, "database_path", "./data/vsphere_monitor.db")),
        retention_days=int(_get(app_raw, "retention_days", 30)),
        timezone=str(_get(app_raw, "timezone", "Asia/Taipei")),
        web_auth=WebAuthConfig(
            enabled=bool(_get(auth_raw, "enabled", False)),
            username=str(_get(auth_raw, "username", "admin")),
            password=os.environ.get("VSPHERE_WEB_PASSWORD") or os.environ.get("WEB_AUTH_PASSWORD", str(_get(auth_raw, "password", "CHANGE_ME"))),
            protect_metrics=bool(_get(auth_raw, "protect_metrics", False)),
        ),
        portal_links=portal_links,
        vsphere=VsphereConfig(
            site_name=str(_get(vs_raw, "site_name", "corp.local vSphere 6.5")),
            host=(os.environ.get("VSPHERE_HOST") or str(_get(vs_raw, "host", "192.168.10.21"))).strip(),
            port=int(_get(vs_raw, "port", 443)),
            username=(os.environ.get("VSPHERE_USERNAME") or str(_get(vs_raw, "username", "monitor@vsphere.local"))).strip(),
            password=(os.environ.get("VSPHERE_PASSWORD") or str(_get(vs_raw, "password", ""))),
            verify_ssl=bool(_get(vs_raw, "verify_ssl", False)),
            ca_bundle_path=str(_get(vs_raw, "ca_bundle_path", "")),
            allow_legacy_tls=bool(_get(vs_raw, "allow_legacy_tls", True)),
            timeout_seconds=int(_get(vs_raw, "timeout_seconds", 20)),
            poll_interval_seconds=int(_get(vs_raw, "poll_interval_seconds", 60)),
            collect_certificates=bool(_get(vs_raw, "collect_certificates", True)),
            collect_multipath=bool(_get(vs_raw, "collect_multipath", True)),
            collect_hardware_sensors=bool(_get(vs_raw, "collect_hardware_sensors", True)),
            collect_recent_tasks=bool(_get(vs_raw, "collect_recent_tasks", True)),
            collect_perf_metrics=bool(_get(vs_raw, "collect_perf_metrics", True)),
            collect_guest_disks=bool(_get(vs_raw, "collect_guest_disks", True)),
            host_notes={str(k): str(v) for k, v in (_get(vs_raw, "host_notes", {}) or {}).items()},
            critical_vm_keywords=[
                str(k)
                for k in _get(
                    vs_raw,
                    "critical_vm_keywords",
                    ["DataBase", "AP", "CentSrv", "vCenter", "VPN", "WEB", "BI&WEB", "ETL", "SQL", "ERP", "DC"],
                )
            ],
            ignore_tools_vm_keywords=[
                str(k) for k in _get(vs_raw, "ignore_tools_vm_keywords", ["vCloudUsage", "Proxmox-"])
            ],
        ),
        alerts=AlertsConfig(
            host_cpu_warn_pct=float(_get(alerts_raw, "host_cpu_warn_pct", 80.0)),
            host_cpu_crit_pct=float(_get(alerts_raw, "host_cpu_crit_pct", 92.0)),
            host_ram_warn_pct=float(_get(alerts_raw, "host_ram_warn_pct", 85.0)),
            host_ram_crit_pct=float(_get(alerts_raw, "host_ram_crit_pct", 94.0)),
            datastore_warn_pct=float(_get(alerts_raw, "datastore_warn_pct", 80.0)),
            datastore_crit_pct=float(_get(alerts_raw, "datastore_crit_pct", 90.0)),
            datastore_overcommit_warn_ratio=float(_get(alerts_raw, "datastore_overcommit_warn_ratio", 2.0)),
            expected_multipath_paths=int(_get(alerts_raw, "expected_multipath_paths", 2)),
            snapshot_max_age_days=int(_get(alerts_raw, "snapshot_max_age_days", 7)),
            snapshot_crit_age_days=int(_get(alerts_raw, "snapshot_crit_age_days", 30)),
            cert_expire_warn_days=int(_get(alerts_raw, "cert_expire_warn_days", 30)),
            cert_expire_crit_days=int(_get(alerts_raw, "cert_expire_crit_days", 14)),
            vm_cpu_warn_pct=float(_get(alerts_raw, "vm_cpu_warn_pct", 85.0)),
            vm_ram_warn_pct=float(_get(alerts_raw, "vm_ram_warn_pct", 90.0)),
            vm_balloon_warn_mb=float(_get(alerts_raw, "vm_balloon_warn_mb", 512.0)),
            vm_swap_warn_mb=float(_get(alerts_raw, "vm_swap_warn_mb", 64.0)),
            vm_cpu_ready_warn_pct=float(_get(alerts_raw, "vm_cpu_ready_warn_pct", 5.0)),
            vm_cpu_ready_crit_pct=float(_get(alerts_raw, "vm_cpu_ready_crit_pct", 10.0)),
            guest_disk_warn_pct=float(_get(alerts_raw, "guest_disk_warn_pct", 85.0)),
            guest_disk_crit_pct=float(_get(alerts_raw, "guest_disk_crit_pct", 92.0)),
            datastore_latency_warn_ms=float(_get(alerts_raw, "datastore_latency_warn_ms", 20.0)),
            datastore_latency_crit_ms=float(_get(alerts_raw, "datastore_latency_crit_ms", 40.0)),
            fc_expected_online_ports=int(_get(alerts_raw, "fc_expected_online_ports", 1)),
            fc_min_speed_gb=int(_get(alerts_raw, "fc_min_speed_gb", 16)),
        ),
        teams=TeamsConfig(
            enabled=bool(_get(teams_raw, "enabled", False)),
            webhook_url=os.environ.get("TEAMS_WEBHOOK_URL", str(_get(teams_raw, "webhook_url", ""))),
            format=str(_get(teams_raw, "format", "adaptive_card")),
            min_severity=str(_get(teams_raw, "min_severity", "warning")),
            cooldown_minutes=int(_get(teams_raw, "cooldown_minutes", 30)),
            notify_on_resolve=bool(_get(teams_raw, "notify_on_resolve", True)),
            dashboard_url=str(_get(teams_raw, "dashboard_url", "http://127.0.0.1:8083")),
        ),
        md3820f=Md3820fConfig(
            enabled=bool(_get(md_raw, "enabled", True)),
            array_name=str(_get(md_raw, "array_name", "Dell-MD3820f")),
            controller_ip=str(_get(md_raw, "controller_ip", "192.168.100.10")),
            ingest_token=(os.environ.get("MD3820F_INGEST_TOKEN") or str(_get(md_raw, "ingest_token", ""))).strip(),
            stale_warn_minutes=int(_get(md_raw, "stale_warn_minutes", 20)),
            clock_drift_warn_seconds=int(_get(md_raw, "clock_drift_warn_seconds", 600)),
        ),
        cimc=CimcConfig(
            enabled=bool(_get(cimc_raw, "enabled", False)),
            poll_interval_seconds=max(60, int(_get(cimc_raw, "poll_interval_seconds", 180))),
            timeout_seconds=int(_get(cimc_raw, "timeout_seconds", 12)),
            default_username=(os.environ.get("CIMC_USERNAME") or str(_get(cimc_raw, "default_username", "admin"))).strip(),
            default_password=(os.environ.get("CIMC_PASSWORD") or str(_get(cimc_raw, "default_password", ""))),
            allow_legacy_tls=bool(_get(cimc_raw, "allow_legacy_tls", True)),
            hosts=cimc_hosts,
        ),
    )
