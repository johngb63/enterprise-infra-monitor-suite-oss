"""設定檔載入與驗證（支援環境變數覆寫機敏資訊）。"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


@dataclass
class PortChannelExpectation:
    name: str
    expected_members: int = 2
    members: list[str] = field(default_factory=list)
    note: str = ""


@dataclass
class SwitchTargetConfig:
    ip: str
    name: str
    role: str = "access"                # core / distribution / 10g-agg / access
    model_hint: str = ""
    vendor_profile: str = "cisco_ios"   # cisco_ios / cisco_smb / generic_snmp
    monitor_mode: str = "snmp"          # snmp / icmp
    snmp_port: int = 161
    snmp_version: str = "2c"            # "2c" or "3"
    snmp_community: str = ""
    snmp_community_env: str = "NETWORK_SNMP_COMMUNITY"
    v3_user: str = ""
    v3_auth_protocol: str = "SHA"
    v3_auth_key: str = ""
    v3_priv_protocol: str = "AES"
    v3_priv_key: str = ""
    critical_ports: list[str] = field(default_factory=list)
    uplink_ports: list[str] = field(default_factory=list)
    port_labels: dict[str, str] = field(default_factory=dict)
    port_channels: list[PortChannelExpectation] = field(default_factory=list)
    note: str = ""


@dataclass
class AlertThresholds:
    cpu_warn_pct: float = 80.0
    cpu_crit_pct: float = 92.0
    mem_warn_pct: float = 85.0
    mem_crit_pct: float = 94.0
    temp_warn_c: float = 55.0
    temp_crit_c: float = 65.0
    bw_warn_pct: float = 80.0
    bw_crit_pct: float = 92.0
    error_delta_warn: int = 5
    discard_delta_warn: int = 50
    flap_window_alert: int = 3
    icmp_rtt_warn_ms: float = 50.0


@dataclass
class NetworkAppSettings:
    site_name: str = "企業網路交換器監控中心"
    host: str = "127.0.0.1"
    port: int = 8086
    database_path: str = "./data/network_monitor.db"
    retention_days: int = 30
    poll_interval_seconds: int = 30
    timeout_seconds: int = 3
    retries: int = 1
    demo_mode: bool = False
    auth_enabled: bool = False
    auth_username: str = "admin"
    auth_password: str = ""
    protect_metrics: bool = False
    default_snmp_community: str = ""
    alerts: AlertThresholds = field(default_factory=AlertThresholds)
    switches: list[SwitchTargetConfig] = field(default_factory=list)
    discovered_notes: list[dict[str, str]] = field(default_factory=list)


def _resolve_secret(direct: str, env_name: str, fallback: str = "") -> str:
    if env_name and os.environ.get(env_name):
        return os.environ[env_name].strip()
    if direct and direct not in ("CHANGE_ME", ""):
        return direct.strip()
    return fallback


def load_config(config_path: str | Path | None = None, demo_override: bool = False) -> NetworkAppSettings:
    raw: dict[str, Any] = {}
    if config_path:
        p = Path(config_path)
        if not p.exists():
            raise FileNotFoundError(f"找不到設定檔: {p}")
        raw = yaml.safe_load(p.read_text(encoding="utf-8")) or {}

    app_cfg = raw.get("app") or {}
    auth_cfg = app_cfg.get("web_auth") or {}
    snmp_defaults = raw.get("snmp_defaults") or {}
    alerts_cfg = raw.get("alerts") or {}

    default_comm = _resolve_secret(
        str(snmp_defaults.get("community") or ""),
        str(snmp_defaults.get("community_env") or "NETWORK_SNMP_COMMUNITY"),
    )

    auth_pw = _resolve_secret(
        str(auth_cfg.get("password") or ""),
        str(auth_cfg.get("password_env") or "NETWORK_WEB_PASSWORD"),
    )
    auth_enabled = bool(auth_cfg.get("enabled", False))
    if auth_enabled and not auth_pw:
        auth_pw = os.environ.get("WEB_AUTH_PASSWORD", "")

    thresholds = AlertThresholds(
        cpu_warn_pct=float(alerts_cfg.get("cpu_warn_pct", 80.0)),
        cpu_crit_pct=float(alerts_cfg.get("cpu_crit_pct", 92.0)),
        mem_warn_pct=float(alerts_cfg.get("mem_warn_pct", 85.0)),
        mem_crit_pct=float(alerts_cfg.get("mem_crit_pct", 94.0)),
        temp_warn_c=float(alerts_cfg.get("temp_warn_c", 55.0)),
        temp_crit_c=float(alerts_cfg.get("temp_crit_c", 65.0)),
        bw_warn_pct=float(alerts_cfg.get("bw_warn_pct", 80.0)),
        bw_crit_pct=float(alerts_cfg.get("bw_crit_pct", 92.0)),
        error_delta_warn=int(alerts_cfg.get("error_delta_warn", 5)),
        discard_delta_warn=int(alerts_cfg.get("discard_delta_warn", 50)),
        flap_window_alert=int(alerts_cfg.get("flap_window_alert", 3)),
        icmp_rtt_warn_ms=float(alerts_cfg.get("icmp_rtt_warn_ms", 50.0)),
    )

    switches: list[SwitchTargetConfig] = []
    for item in raw.get("switches") or []:
        pc_list = [
            PortChannelExpectation(
                name=str(pc.get("name") or ""),
                expected_members=int(pc.get("expected_members", 2)),
                members=[str(m) for m in (pc.get("members") or [])],
                note=str(pc.get("note") or ""),
            )
            for pc in (item.get("port_channels") or [])
            if pc.get("name")
        ]
        comm_env = str(item.get("snmp_community_env") or snmp_defaults.get("community_env") or "NETWORK_SNMP_COMMUNITY")
        switches.append(
            SwitchTargetConfig(
                ip=str(item["ip"]).strip(),
                name=str(item.get("name") or item["ip"]).strip(),
                role=str(item.get("role") or "access").strip(),
                model_hint=str(item.get("model_hint") or "").strip(),
                vendor_profile=str(item.get("vendor_profile") or "cisco_ios").strip(),
                monitor_mode=str(item.get("monitor_mode") or "snmp").strip(),
                snmp_port=int(item.get("snmp_port", snmp_defaults.get("port", 161))),
                snmp_version=str(item.get("snmp_version", snmp_defaults.get("version", "2c"))),
                snmp_community=_resolve_secret(str(item.get("snmp_community") or ""), comm_env, default_comm),
                snmp_community_env=comm_env,
                v3_user=str(item.get("v3_user") or os.environ.get("NETWORK_SNMP_V3_USER", "")),
                v3_auth_protocol=str(item.get("v3_auth_protocol") or "SHA"),
                v3_auth_key=_resolve_secret(str(item.get("v3_auth_key") or ""), "NETWORK_SNMP_V3_AUTH_KEY"),
                v3_priv_protocol=str(item.get("v3_priv_protocol") or "AES"),
                v3_priv_key=_resolve_secret(str(item.get("v3_priv_key") or ""), "NETWORK_SNMP_V3_PRIV_KEY"),
                critical_ports=[str(p).strip() for p in (item.get("critical_ports") or [])],
                uplink_ports=[str(p).strip() for p in (item.get("uplink_ports") or [])],
                port_labels={str(k).strip(): str(v).strip() for k, v in (item.get("port_labels") or {}).items()},
                port_channels=pc_list,
                note=str(item.get("note") or "").strip(),
            )
        )

    return NetworkAppSettings(
        site_name=str(app_cfg.get("site_name") or "企業網路交換器監控中心"),
        host=str(app_cfg.get("host") or "127.0.0.1"),
        port=int(app_cfg.get("port") or 8086),
        database_path=str(app_cfg.get("database_path") or "./data/network_monitor.db"),
        retention_days=int(app_cfg.get("retention_days") or 30),
        poll_interval_seconds=max(10, int(app_cfg.get("poll_interval_seconds") or 30)),
        timeout_seconds=int(app_cfg.get("timeout_seconds") or 3),
        retries=int(app_cfg.get("retries") or 1),
        demo_mode=True if demo_override else bool(app_cfg.get("demo_mode", False)),
        auth_enabled=auth_enabled,
        auth_username=str(auth_cfg.get("username") or "admin"),
        auth_password=auth_pw,
        protect_metrics=bool(auth_cfg.get("protect_metrics", False)),
        default_snmp_community=default_comm,
        alerts=thresholds,
        switches=switches,
        discovered_notes=[dict(x) for x in (raw.get("unmanaged_devices") or [])],
    )
