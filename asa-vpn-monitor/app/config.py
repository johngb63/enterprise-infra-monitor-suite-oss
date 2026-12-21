"""設定檔載入與環境變數覆寫模組。"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


@dataclass
class SshConfig:
    enabled: bool = True
    protocol: str = "ssh"  # 支援 "ssh" 或 "telnet"
    port: int = 22
    username: str = "vpn_monitor"
    password: str = ""
    enable_secret: str = ""
    poll_interval_seconds: int = 30
    timeout_seconds: int = 20
    collect_anyconnect: bool = True
    collect_l2l: bool = True
    collect_ra_ikev1: bool = True
    collect_ra_ikev2: bool = True
    collect_webvpn: bool = True
    collect_ipsec_sa: bool = True


@dataclass
class SyslogConfig:
    enabled: bool = True
    bind_host: str = "0.0.0.0"
    udp_port: int = 1514
    allowed_source_ips: list[str] = field(default_factory=list)


@dataclass
class SnmpConfig:
    enabled: bool = False
    version: str = "2c"
    port: int = 161
    poll_interval_seconds: int = 60
    community: str = "public"
    v3_user: str = ""
    v3_auth_protocol: str = "SHA"
    v3_auth_key: str = ""
    v3_priv_protocol: str = "AES"
    v3_priv_key: str = ""


@dataclass
class AsaConfig:
    name: str = "ASA5525-X"
    host: str = "192.168.1.1"
    ssh: SshConfig = field(default_factory=SshConfig)
    syslog: SyslogConfig = field(default_factory=SyslogConfig)
    snmp: SnmpConfig = field(default_factory=SnmpConfig)


@dataclass
class AlertConfig:
    failed_login_window_minutes: int = 15
    failed_login_threshold: int = 5
    license_warn_percent: int = 80


@dataclass
class WebAuthConfig:
    enabled: bool = False
    username: str = "admin"
    password: str = "CHANGE_ME"


@dataclass
class AppSettings:
    demo_mode: bool = False
    host: str = "0.0.0.0"
    port: int = 8080
    database_path: str = "./data/asa_vpn_monitor.db"
    retention_days: int = 30
    timezone: str = "Asia/Taipei"
    web_auth: WebAuthConfig = field(default_factory=WebAuthConfig)
    asa: AsaConfig = field(default_factory=AsaConfig)
    alerts: AlertConfig = field(default_factory=AlertConfig)


def _merge_dataclass(dc_cls: type, data: dict[str, Any] | None) -> Any:
    if not data:
        return dc_cls()
    valid_fields = {f for f in dc_cls.__dataclass_fields__}
    filtered = {k: v for k, v in data.items() if k in valid_fields}
    return dc_cls(**filtered)


def load_config(config_path: str | Path | None = None, demo_override: bool | None = None) -> AppSettings:
    """從 YAML 載入設定，並套用環境變數覆寫（保護敏感密碼）。"""
    raw: dict[str, Any] = {}
    if config_path:
        path = Path(config_path)
        if path.exists():
            with path.open("r", encoding="utf-8") as fh:
                raw = yaml.safe_load(fh) or {}

    app_raw = raw.get("app", {}) or {}
    asa_raw = raw.get("asa", {}) or {}
    alerts_raw = raw.get("alerts", {}) or {}

    ssh_cfg = _merge_dataclass(SshConfig, asa_raw.get("ssh"))
    syslog_cfg = _merge_dataclass(SyslogConfig, asa_raw.get("syslog"))
    snmp_cfg = _merge_dataclass(SnmpConfig, asa_raw.get("snmp"))
    asa_cfg = AsaConfig(
        name=asa_raw.get("name", "ASA5525-X"),
        host=asa_raw.get("host", "192.168.1.1"),
        ssh=ssh_cfg,
        syslog=syslog_cfg,
        snmp=snmp_cfg,
    )
    alerts_cfg = _merge_dataclass(AlertConfig, alerts_raw)
    web_auth_cfg = _merge_dataclass(WebAuthConfig, app_raw.get("web_auth"))

    settings = AppSettings(
        demo_mode=bool(app_raw.get("demo_mode", False)),
        host=str(app_raw.get("host", "0.0.0.0")),
        port=int(app_raw.get("port", 8080)),
        database_path=str(app_raw.get("database_path", "./data/asa_vpn_monitor.db")),
        retention_days=int(app_raw.get("retention_days", 30)),
        timezone=str(app_raw.get("timezone", "Asia/Taipei")),
        web_auth=web_auth_cfg,
        asa=asa_cfg,
        alerts=alerts_cfg,
    )

    if os.getenv("WEB_AUTH_PASSWORD"):
        settings.web_auth.password = os.environ["WEB_AUTH_PASSWORD"]

    # 環境變數覆寫（方便容器化與安全管理）
    if os.getenv("DEMO_MODE") is not None:
        settings.demo_mode = os.getenv("DEMO_MODE", "").lower() in {"1", "true", "yes", "on"}
    if demo_override is not None:
        settings.demo_mode = demo_override

    if os.getenv("ASA_HOST"):
        settings.asa.host = os.environ["ASA_HOST"]
    if os.getenv("ASA_SSH_USER"):
        settings.asa.ssh.username = os.environ["ASA_SSH_USER"]
    if os.getenv("ASA_SSH_PASSWORD"):
        settings.asa.ssh.password = os.environ["ASA_SSH_PASSWORD"]
    if os.getenv("ASA_ENABLE_SECRET"):
        settings.asa.ssh.enable_secret = os.environ["ASA_ENABLE_SECRET"]
    if os.getenv("ASA_SNMP_COMMUNITY"):
        settings.asa.snmp.community = os.environ["ASA_SNMP_COMMUNITY"]

    return settings
