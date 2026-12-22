"""設定檔載入與型別定義（支援環境變數覆寫機敏資訊）。"""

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


@dataclass
class CustomOidConfig:
    connections: str = ""
    pps: str = ""


@dataclass
class SnmpConfig:
    enabled: bool = True
    version: str = "2c"
    port: int = 161
    poll_interval_seconds: int = 15
    timeout_seconds: int = 5
    retries: int = 1
    community: str = "public"
    v3_user: str = ""
    v3_auth_protocol: str = "SHA"
    v3_auth_key: str = ""
    v3_priv_protocol: str = "AES"
    v3_priv_key: str = ""
    query_fortiwan_mib: bool = True
    query_host_resources: bool = True
    custom_oids: CustomOidConfig = field(default_factory=CustomOidConfig)


@dataclass
class SyslogConfig:
    enabled: bool = True
    bind_host: str = "0.0.0.0"
    udp_port: int = 514
    allowed_source_ips: list[str] = field(default_factory=list)


@dataclass
class SshConfig:
    enabled: bool = False
    port: int = 22
    username: str = "monitor"
    password: str = ""
    timeout_seconds: int = 15


@dataclass
class ExposedAssetConfig:
    vip: str
    internal_ip: str = ""
    label: str = ""
    services: str = ""
    ports: list[int] = field(default_factory=list)
    any_port: bool = False
    risk_note: str = ""


@dataclass
class FortiwanConfig:
    name: str = "FWN1000B-HQ"
    host: str = "192.168.20.253"
    model_hint: str = "FWN1000B"
    firmware_hint: str = "V4.01.1-build0074"
    wan_notes: dict[str, str] = field(default_factory=lambda: {"1": "FET 遠傳"})
    interface_notes: dict[str, str] = field(default_factory=dict)
    exposed_assets: list[ExposedAssetConfig] = field(default_factory=list)
    asa_monitor_db_path: str = ""
    asa_monitor_url: str = ""
    guest_monitor_url: str = ""
    nginx_access_logs: list[str] = field(default_factory=list)
    threat_intel_enabled: bool = True
    custom_bad_ips: list[str] = field(default_factory=list)
    snmp: SnmpConfig = field(default_factory=SnmpConfig)
    syslog: SyslogConfig = field(default_factory=SyslogConfig)
    ssh: SshConfig = field(default_factory=SshConfig)


@dataclass
class AlertConfig:
    deny_window_minutes: int = 15
    deny_threshold: int = 20
    wan_bandwidth_mbps: float = 1000.0
    bandwidth_warn_percent: float = 80.0
    cpu_warn_percent: float = 80.0
    disk_warn_percent: float = 85.0
    fanout_web_exclude_cidrs: list[str] = field(default_factory=list)


@dataclass
class AppSettings:
    demo_mode: bool = False
    host: str = "0.0.0.0"
    port: int = 8081
    database_path: str = "./data/fortiwan_monitor.db"
    retention_days: int = 30
    timezone: str = "Asia/Taipei"
    web_auth: WebAuthConfig = field(default_factory=WebAuthConfig)
    fortiwan: FortiwanConfig = field(default_factory=FortiwanConfig)
    alerts: AlertConfig = field(default_factory=AlertConfig)


def _merge(raw: dict[str, Any] | None, key: str) -> dict[str, Any]:
    if not raw or not isinstance(raw.get(key), dict):
        return {}
    return raw[key]


def load_config(config_path: str | Path | None = None, demo_override: bool = False) -> AppSettings:
    """從 YAML 載入設定並套用環境變數覆寫。"""
    raw: dict[str, Any] = {}
    if config_path is not None:
        path = Path(config_path)
        if path.exists():
            with path.open("r", encoding="utf-8") as fh:
                raw = yaml.safe_load(fh) or {}

    app_raw = _merge(raw, "app")
    auth_raw = _merge(app_raw, "web_auth")
    fw_raw = _merge(raw, "fortiwan")
    snmp_raw = _merge(fw_raw, "snmp")
    custom_oid_raw = _merge(snmp_raw, "custom_oids")
    syslog_raw = _merge(fw_raw, "syslog")
    ssh_raw = _merge(fw_raw, "ssh")
    alert_raw = _merge(raw, "alerts")

    wan_notes_raw = fw_raw.get("wan_notes")
    wan_notes = (
        {str(k): str(v) for k, v in wan_notes_raw.items()}
        if isinstance(wan_notes_raw, dict)
        else {"1": "FET 遠傳"}
    )
    if_notes_raw = fw_raw.get("interface_notes")
    interface_notes = (
        {str(k): str(v) for k, v in if_notes_raw.items()}
        if isinstance(if_notes_raw, dict)
        else {}
    )

    assets_raw = fw_raw.get("exposed_assets")
    exposed_assets: list[ExposedAssetConfig] = []
    if isinstance(assets_raw, list):
        for item in assets_raw:
            if not isinstance(item, dict) or not item.get("vip"):
                continue
            exposed_assets.append(
                ExposedAssetConfig(
                    vip=str(item.get("vip", "")),
                    internal_ip=str(item.get("internal_ip", "")),
                    label=str(item.get("label", "")),
                    services=str(item.get("services", "")),
                    ports=[int(p) for p in item.get("ports", []) if str(p).isdigit()],
                    any_port=bool(item.get("any_port", False)),
                    risk_note=str(item.get("risk_note", "")),
                )
            )

    settings = AppSettings(
        demo_mode=demo_override or bool(app_raw.get("demo_mode", False)),
        host=str(app_raw.get("host", "0.0.0.0")),
        port=int(app_raw.get("port", 8081)),
        database_path=str(app_raw.get("database_path", "./data/fortiwan_monitor.db")),
        retention_days=int(app_raw.get("retention_days", 30)),
        timezone=str(app_raw.get("timezone", "Asia/Taipei")),
        web_auth=WebAuthConfig(
            enabled=bool(auth_raw.get("enabled", False)),
            username=str(auth_raw.get("username", "admin")),
            password=os.environ.get("FORTIWAN_WEB_PASSWORD") or os.environ.get("WEB_AUTH_PASSWORD", str(auth_raw.get("password", "CHANGE_ME"))),
        ),
        fortiwan=FortiwanConfig(
            name=str(fw_raw.get("name", "FWN1000B-HQ")),
            host=os.environ.get("FORTIWAN_HOST", str(fw_raw.get("host", "192.168.20.253"))),
            model_hint=str(fw_raw.get("model_hint", "FWN1000B")),
            firmware_hint=str(fw_raw.get("firmware_hint", "V4.01.1-build0074")),
            wan_notes=wan_notes,
            interface_notes=interface_notes,
            exposed_assets=exposed_assets,
            asa_monitor_db_path=str(fw_raw.get("asa_monitor_db_path", "")),
            asa_monitor_url=str(fw_raw.get("asa_monitor_url", "")),
            guest_monitor_url=os.environ.get("GUEST_MONITOR_URL", str(fw_raw.get("guest_monitor_url", ""))),
            nginx_access_logs=[str(p) for p in (fw_raw.get("nginx_access_logs") or []) if str(p).strip()],
            threat_intel_enabled=bool(fw_raw.get("threat_intel_enabled", True)),
            custom_bad_ips=[str(ip) for ip in (fw_raw.get("custom_bad_ips") or []) if str(ip).strip()],
            snmp=SnmpConfig(
                enabled=bool(snmp_raw.get("enabled", True)),
                version=str(snmp_raw.get("version", "2c")),
                port=int(snmp_raw.get("port", 161)),
                poll_interval_seconds=int(snmp_raw.get("poll_interval_seconds", 15)),
                timeout_seconds=int(snmp_raw.get("timeout_seconds", 5)),
                retries=int(snmp_raw.get("retries", 1)),
                community=os.environ.get("FORTIWAN_SNMP_COMMUNITY", str(snmp_raw.get("community", "public"))),
                v3_user=str(snmp_raw.get("v3_user", "")),
                v3_auth_protocol=str(snmp_raw.get("v3_auth_protocol", "SHA")),
                v3_auth_key=os.environ.get("FORTIWAN_SNMP_V3_AUTH_KEY", str(snmp_raw.get("v3_auth_key", ""))),
                v3_priv_protocol=str(snmp_raw.get("v3_priv_protocol", "AES")),
                v3_priv_key=os.environ.get("FORTIWAN_SNMP_V3_PRIV_KEY", str(snmp_raw.get("v3_priv_key", ""))),
                query_fortiwan_mib=bool(snmp_raw.get("query_fortiwan_mib", True)),
                query_host_resources=bool(snmp_raw.get("query_host_resources", True)),
                custom_oids=CustomOidConfig(
                    connections=str(custom_oid_raw.get("connections", "")),
                    pps=str(custom_oid_raw.get("pps", "")),
                ),
            ),
            syslog=SyslogConfig(
                enabled=bool(syslog_raw.get("enabled", True)),
                bind_host=str(syslog_raw.get("bind_host", "0.0.0.0")),
                udp_port=int(syslog_raw.get("udp_port", 514)),
                allowed_source_ips=[str(ip) for ip in syslog_raw.get("allowed_source_ips", [])],
            ),
            ssh=SshConfig(
                enabled=bool(ssh_raw.get("enabled", False)),
                port=int(ssh_raw.get("port", 22)),
                username=str(ssh_raw.get("username", "monitor")),
                password=os.environ.get("FORTIWAN_SSH_PASSWORD", str(ssh_raw.get("password", ""))),
                timeout_seconds=int(ssh_raw.get("timeout_seconds", 15)),
            ),
        ),
        alerts=AlertConfig(
            deny_window_minutes=int(alert_raw.get("deny_window_minutes", 15)),
            deny_threshold=int(alert_raw.get("deny_threshold", 20)),
            wan_bandwidth_mbps=float(alert_raw.get("wan_bandwidth_mbps", 1000.0)),
            bandwidth_warn_percent=float(alert_raw.get("bandwidth_warn_percent", 80.0)),
            cpu_warn_percent=float(alert_raw.get("cpu_warn_percent", 80.0)),
            disk_warn_percent=float(alert_raw.get("disk_warn_percent", 85.0)),
            fanout_web_exclude_cidrs=[str(c).strip() for c in alert_raw.get("fanout_web_exclude_cidrs", []) if str(c).strip()],
        ),
    )
    return settings
