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
class ExtraProxmoxNodeConfig:
    name: str
    endpoint: str
    token_id: str = "monitor@pve!readonly"
    token_secret: str = ""
    token_secret_env: str = ""
    verify_ssl: bool = False
    ca_bundle_path: str = ""
    note: str = ""
    enabled: bool = True


@dataclass
class ProxmoxConfig:
    cluster_name: str = "PVE-CLUSTER"
    api_endpoints: list[str] = field(default_factory=lambda: ["https://127.0.0.1:8006"])
    expected_nodes: int = 3
    token_id: str = "monitor@pve!readonly"
    token_secret: str = ""
    verify_ssl: bool = False
    ca_bundle_path: str = ""
    timeout_seconds: int = 12
    poll_interval_seconds: int = 30
    collect_vm_config: bool = True
    collect_node_disks: bool = True
    collect_certificates: bool = True
    node_notes: dict[str, str] = field(default_factory=dict)
    critical_vm_keywords: list[str] = field(
        default_factory=lambda: ["DataBase", "AP-", "CentSrv", "PBS", "DB", "SQL", "DC", "ERP"]
    )
    # 忽略空間/離線告警的儲存類型（例如遷移用 esxi 掛載）
    ignore_storage_types: list[str] = field(default_factory=lambda: ["esxi"])
    # 排除於「未備份裸奔告警」之外的 VM（例如 PBS 本身 VM，避免自我循環備份）
    backup_exclude_vm_keywords: list[str] = field(default_factory=lambda: ["PBS"])
    # 額外獨立 PVE 主機／其他 Cluster（併入同一個戰情室監控，不混算主 Cluster Quorum/N-1）
    extra_nodes: list[ExtraProxmoxNodeConfig] = field(default_factory=list)


@dataclass
class SshConfig:
    enabled: bool = False
    port: int = 22
    username: str = "pve-monitor"
    key_path: str = ""
    password: str = ""
    forced_command_mode: bool = False
    strict_host_key_checking: bool = False
    known_hosts_path: str = ""
    timeout_seconds: int = 12
    node_hosts: dict[str, str] = field(default_factory=dict)
    expected_multipath_paths: int = 2
    nfs_mount_prefix: str = "/mnt/pve/"


@dataclass
class PbsConfig:
    enabled: bool = False
    name: str = "PBS"
    endpoint: str = "https://127.0.0.1:8007"
    token_id: str = "monitor@pbs!readonly"
    token_secret: str = ""
    verify_ssl: bool = False
    ca_bundle_path: str = ""
    timeout_seconds: int = 12
    datastores: list[str] = field(default_factory=list)


@dataclass
class AlertsConfig:
    node_cpu_warn_pct: float = 80.0
    node_cpu_crit_pct: float = 92.0
    node_iowait_warn_pct: float = 12.0
    node_iowait_crit_pct: float = 25.0
    node_ram_warn_pct: float = 85.0
    node_ram_crit_pct: float = 94.0
    node_swap_warn_pct: float = 25.0
    storage_warn_pct: float = 80.0
    storage_crit_pct: float = 90.0
    lvm_thin_meta_warn_pct: float = 70.0
    lvm_thin_meta_crit_pct: float = 85.0
    nfs_latency_warn_ms: float = 150.0
    nfs_latency_crit_ms: float = 500.0
    ssd_wearout_warn_pct: float = 80.0
    ssd_wearout_crit_pct: float = 90.0
    snapshot_max_age_days: int = 7
    backup_rpo_warn_hours: float = 26.0
    backup_rpo_crit_hours: float = 50.0
    cert_expire_warn_days: int = 30
    ntp_offset_warn_seconds: float = 1.0
    vm_cpu_warn_pct: float = 85.0
    vm_ram_warn_pct: float = 90.0


@dataclass
class TeamsConfig:
    enabled: bool = False
    webhook_url: str = ""
    format: str = "adaptive_card"  # adaptive_card | message_card
    min_severity: str = "warning"  # warning | critical
    cooldown_minutes: int = 30
    notify_on_resolve: bool = True
    dashboard_url: str = "http://127.0.0.1:8082"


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
    port: int = 8082
    database_path: str = "./data/proxmox_monitor.db"
    retention_days: int = 30
    timezone: str = "Asia/Taipei"
    web_auth: WebAuthConfig = field(default_factory=WebAuthConfig)
    portal_links: list[PortalLink] = field(default_factory=_default_portal_links)
    proxmox: ProxmoxConfig = field(default_factory=ProxmoxConfig)
    ssh: SshConfig = field(default_factory=SshConfig)
    pbs: PbsConfig = field(default_factory=PbsConfig)
    alerts: AlertsConfig = field(default_factory=AlertsConfig)
    teams: TeamsConfig = field(default_factory=TeamsConfig)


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
    pve_raw = raw.get("proxmox") or {}
    ssh_raw = raw.get("ssh") or {}
    pbs_raw = raw.get("pbs") or {}
    alerts_raw = raw.get("alerts") or {}
    teams_raw = raw.get("teams") or {}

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

    settings = AppSettings(
        demo_mode=bool(demo_override or _get(app_raw, "demo_mode", False)),
        host=str(_get(app_raw, "host", "0.0.0.0")),
        port=int(_get(app_raw, "port", 8082)),
        database_path=str(_get(app_raw, "database_path", "./data/proxmox_monitor.db")),
        retention_days=int(_get(app_raw, "retention_days", 30)),
        timezone=str(_get(app_raw, "timezone", "Asia/Taipei")),
        web_auth=WebAuthConfig(
            enabled=bool(_get(auth_raw, "enabled", False)),
            username=str(_get(auth_raw, "username", "admin")),
            password=os.environ.get("PROXMOX_WEB_PASSWORD") or os.environ.get("WEB_AUTH_PASSWORD", str(_get(auth_raw, "password", "CHANGE_ME"))),
            protect_metrics=bool(_get(auth_raw, "protect_metrics", False)),
        ),
        portal_links=portal_links,
        proxmox=ProxmoxConfig(
            cluster_name=str(_get(pve_raw, "cluster_name", "PVE-CLUSTER")),
            api_endpoints=[str(u).rstrip("/") for u in _get(pve_raw, "api_endpoints", ["https://127.0.0.1:8006"])],
            expected_nodes=int(_get(pve_raw, "expected_nodes", 3)),
            token_id=os.environ.get("PVE_TOKEN_ID", str(_get(pve_raw, "token_id", "monitor@pve!readonly"))),
            token_secret=os.environ.get("PVE_TOKEN_SECRET", str(_get(pve_raw, "token_secret", ""))),
            verify_ssl=bool(_get(pve_raw, "verify_ssl", False)),
            ca_bundle_path=str(_get(pve_raw, "ca_bundle_path", "")),
            timeout_seconds=int(_get(pve_raw, "timeout_seconds", 12)),
            poll_interval_seconds=int(_get(pve_raw, "poll_interval_seconds", 30)),
            collect_vm_config=bool(_get(pve_raw, "collect_vm_config", True)),
            collect_node_disks=bool(_get(pve_raw, "collect_node_disks", True)),
            collect_certificates=bool(_get(pve_raw, "collect_certificates", True)),
            node_notes={str(k): str(v) for k, v in (_get(pve_raw, "node_notes", {}) or {}).items()},
            critical_vm_keywords=[
                str(k) for k in _get(pve_raw, "critical_vm_keywords", ["DataBase", "AP-", "CentSrv", "PBS", "DB", "SQL", "DC", "ERP"])
            ],
            ignore_storage_types=[
                str(k).lower() for k in _get(pve_raw, "ignore_storage_types", ["esxi"])
            ],
            backup_exclude_vm_keywords=[
                str(k) for k in _get(pve_raw, "backup_exclude_vm_keywords", ["PBS"])
            ],
            extra_nodes=[
                ExtraProxmoxNodeConfig(
                    name=str(item.get("name") or f"extra-{idx+1}"),
                    endpoint=str(item.get("endpoint") or "").rstrip("/"),
                    token_id=str(item.get("token_id") or "monitor@pve!readonly"),
                    token_secret=(
                        os.environ.get(str(item.get("token_secret_env") or ""), "")
                        or str(item.get("token_secret") or "")
                    ),
                    token_secret_env=str(item.get("token_secret_env") or ""),
                    verify_ssl=bool(item.get("verify_ssl", False)),
                    ca_bundle_path=str(item.get("ca_bundle_path") or ""),
                    note=str(item.get("note") or ""),
                    enabled=bool(item.get("enabled", True)),
                )
                for idx, item in enumerate(_get(pve_raw, "extra_nodes", []) or [])
                if isinstance(item, dict) and item.get("endpoint")
            ],
        ),
        ssh=SshConfig(
            enabled=bool(_get(ssh_raw, "enabled", False)),
            port=int(_get(ssh_raw, "port", 22)),
            username=str(_get(ssh_raw, "username", "pve-monitor")),
            key_path=os.environ.get("PVE_SSH_KEY_PATH", str(_get(ssh_raw, "key_path", ""))),
            password=os.environ.get("PVE_SSH_PASSWORD", str(_get(ssh_raw, "password", ""))),
            forced_command_mode=bool(_get(ssh_raw, "forced_command_mode", False)),
            strict_host_key_checking=bool(_get(ssh_raw, "strict_host_key_checking", False)),
            known_hosts_path=str(_get(ssh_raw, "known_hosts_path", "")),
            timeout_seconds=int(_get(ssh_raw, "timeout_seconds", 12)),
            node_hosts={str(k): str(v) for k, v in (_get(ssh_raw, "node_hosts", {}) or {}).items()},
            expected_multipath_paths=int(_get(ssh_raw, "expected_multipath_paths", 2)),
            nfs_mount_prefix=str(_get(ssh_raw, "nfs_mount_prefix", "/mnt/pve/")),
        ),
        pbs=PbsConfig(
            enabled=bool(_get(pbs_raw, "enabled", False)),
            name=str(_get(pbs_raw, "name", "PBS")),
            endpoint=str(_get(pbs_raw, "endpoint", "https://127.0.0.1:8007")).rstrip("/"),
            token_id=os.environ.get("PBS_TOKEN_ID", str(_get(pbs_raw, "token_id", "monitor@pbs!readonly"))),
            token_secret=os.environ.get("PBS_TOKEN_SECRET", str(_get(pbs_raw, "token_secret", ""))),
            verify_ssl=bool(_get(pbs_raw, "verify_ssl", False)),
            ca_bundle_path=str(_get(pbs_raw, "ca_bundle_path", "")),
            timeout_seconds=int(_get(pbs_raw, "timeout_seconds", 12)),
            datastores=[str(x) for x in _get(pbs_raw, "datastores", [])],
        ),
        alerts=AlertsConfig(
            node_cpu_warn_pct=float(_get(alerts_raw, "node_cpu_warn_pct", 80.0)),
            node_cpu_crit_pct=float(_get(alerts_raw, "node_cpu_crit_pct", 92.0)),
            node_iowait_warn_pct=float(_get(alerts_raw, "node_iowait_warn_pct", 12.0)),
            node_iowait_crit_pct=float(_get(alerts_raw, "node_iowait_crit_pct", 25.0)),
            node_ram_warn_pct=float(_get(alerts_raw, "node_ram_warn_pct", 85.0)),
            node_ram_crit_pct=float(_get(alerts_raw, "node_ram_crit_pct", 94.0)),
            node_swap_warn_pct=float(_get(alerts_raw, "node_swap_warn_pct", 25.0)),
            storage_warn_pct=float(_get(alerts_raw, "storage_warn_pct", 80.0)),
            storage_crit_pct=float(_get(alerts_raw, "storage_crit_pct", 90.0)),
            lvm_thin_meta_warn_pct=float(_get(alerts_raw, "lvm_thin_meta_warn_pct", 70.0)),
            lvm_thin_meta_crit_pct=float(_get(alerts_raw, "lvm_thin_meta_crit_pct", 85.0)),
            nfs_latency_warn_ms=float(_get(alerts_raw, "nfs_latency_warn_ms", 150.0)),
            nfs_latency_crit_ms=float(_get(alerts_raw, "nfs_latency_crit_ms", 500.0)),
            ssd_wearout_warn_pct=float(_get(alerts_raw, "ssd_wearout_warn_pct", 80.0)),
            ssd_wearout_crit_pct=float(_get(alerts_raw, "ssd_wearout_crit_pct", 90.0)),
            snapshot_max_age_days=int(_get(alerts_raw, "snapshot_max_age_days", 7)),
            backup_rpo_warn_hours=float(_get(alerts_raw, "backup_rpo_warn_hours", 26.0)),
            backup_rpo_crit_hours=float(_get(alerts_raw, "backup_rpo_crit_hours", 50.0)),
            cert_expire_warn_days=int(_get(alerts_raw, "cert_expire_warn_days", 30)),
            ntp_offset_warn_seconds=float(_get(alerts_raw, "ntp_offset_warn_seconds", 1.0)),
            vm_cpu_warn_pct=float(_get(alerts_raw, "vm_cpu_warn_pct", 85.0)),
            vm_ram_warn_pct=float(_get(alerts_raw, "vm_ram_warn_pct", 90.0)),
        ),
        teams=TeamsConfig(
            enabled=bool(_get(teams_raw, "enabled", False)),
            webhook_url=os.environ.get("TEAMS_WEBHOOK_URL", str(_get(teams_raw, "webhook_url", ""))),
            format=str(_get(teams_raw, "format", "adaptive_card")),
            min_severity=str(_get(teams_raw, "min_severity", "warning")),
            cooldown_minutes=int(_get(teams_raw, "cooldown_minutes", 30)),
            notify_on_resolve=bool(_get(teams_raw, "notify_on_resolve", True)),
            dashboard_url=str(_get(teams_raw, "dashboard_url", "http://127.0.0.1:8082")),
        ),
    )
    return settings
