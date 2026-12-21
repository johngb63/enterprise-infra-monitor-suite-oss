"""設定檔讀取與環境變數覆寫模組（所有密碼均透過環境變數注入，不寫入 Git）。"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


@dataclass
class RedfishTarget:
    ip: str
    name: str
    vendor_hint: str = ""
    role: str = ""
    username: str = ""
    password: str = ""


@dataclass
class SynologyTarget:
    ip: str
    name: str
    mode: str = "snmp"  # snmp | dsm_api
    port: int = 5001
    snmp_port: int = 161
    snmp_version: str = "2c"  # 2c | 3
    snmp_community: str = ""
    snmp_v3_user: str = ""
    snmp_v3_auth_key: str = ""
    snmp_v3_priv_key: str = ""
    use_https: bool = True
    username: str = ""
    password: str = ""
    ignore_capacity_volumes: list[str] = field(default_factory=list)
    volume_labels: dict[str, str] = field(default_factory=dict)


@dataclass
class HardwareAppSettings:
    site_name: str = "機房實體硬體與 NAS 監控中心"
    host: str = "127.0.0.1"
    port: int = 8084
    poll_interval_seconds: int = 180
    timeout_seconds: int = 12
    demo_mode: bool = False
    auth_enabled: bool = True
    auth_username: str = "admin"
    auth_password: str = "CHANGE_ME"
    nas_volume_warn_pct: float = 80.0
    nas_volume_crit_pct: float = 90.0
    disk_temp_warn_c: int = 50
    disk_temp_crit_c: int = 58
    upstream_vsphere_url: str = ""
    redfish_targets: list[RedfishTarget] = field(default_factory=list)
    synology_targets: list[SynologyTarget] = field(default_factory=list)


def load_config(path: str | Path | None = None, demo_override: bool = False) -> HardwareAppSettings:
    raw: dict[str, Any] = {}
    if path is not None and Path(path).exists():
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    else:
        for cand in (Path("config.yaml"), Path("config.example.yaml")):
            if cand.exists():
                raw = yaml.safe_load(cand.read_text(encoding="utf-8")) or {}
                break

    app_raw = raw.get("app") or {}
    auth_raw = app_raw.get("web_auth") or {}
    al_raw = raw.get("alerts") or {}

    rf_targets: list[RedfishTarget] = []
    for item in raw.get("redfish_hosts") or []:
        if not isinstance(item, dict) or not item.get("ip"):
            continue
        u_env = str(item.get("username_env") or "").strip()
        p_env = str(item.get("password_env") or "").strip()
        user = (os.environ.get(u_env) if u_env else None) or str(item.get("username") or "")
        pwd = (os.environ.get(p_env) if p_env else None) or str(item.get("password") or "")
        rf_targets.append(
            RedfishTarget(
                ip=str(item["ip"]).strip(),
                name=str(item.get("name") or item["ip"]).strip(),
                vendor_hint=str(item.get("vendor_hint") or "").strip(),
                role=str(item.get("role") or "").strip(),
                username=user.strip(),
                password=pwd,
            )
        )

    syno_targets: list[SynologyTarget] = []
    for item in raw.get("synology_hosts") or []:
        if not isinstance(item, dict) or not item.get("ip"):
            continue
        u_env = str(item.get("username_env") or "").strip()
        p_env = str(item.get("password_env") or "").strip()
        c_env = str(item.get("snmp_community_env") or "").strip()
        v3u_env = str(item.get("snmp_v3_user_env") or "").strip()
        v3a_env = str(item.get("snmp_v3_auth_env") or "").strip()
        v3p_env = str(item.get("snmp_v3_priv_env") or "").strip()
        user = (os.environ.get(u_env) if u_env else None) or str(item.get("username") or "")
        pwd = (os.environ.get(p_env) if p_env else None) or str(item.get("password") or "")
        comm = (os.environ.get(c_env) if c_env else None) or str(item.get("snmp_community") or "")
        v3u = (os.environ.get(v3u_env) if v3u_env else None) or str(item.get("snmp_v3_user") or "")
        v3a = (os.environ.get(v3a_env) if v3a_env else None) or str(item.get("snmp_v3_auth_key") or "")
        v3p = (os.environ.get(v3p_env) if v3p_env else None) or str(item.get("snmp_v3_priv_key") or "")
        syno_targets.append(
            SynologyTarget(
                ip=str(item["ip"]).strip(),
                name=str(item.get("name") or item["ip"]).strip(),
                mode=str(item.get("mode") or ("snmp" if (comm or v3u) else "dsm_api")).strip().lower(),
                port=int(item.get("port") or 5001),
                snmp_port=int(item.get("snmp_port") or 161),
                snmp_version=str(item.get("snmp_version") or "2c").strip(),
                snmp_community=comm.strip(),
                snmp_v3_user=v3u.strip(),
                snmp_v3_auth_key=v3a.strip(),
                snmp_v3_priv_key=v3p.strip(),
                use_https=bool(item.get("use_https", True)),
                username=user.strip(),
                password=pwd,
                ignore_capacity_volumes=[str(x).strip().lower() for x in (item.get("ignore_capacity_volumes") or [])],
                volume_labels={str(k).strip().lower(): str(v).strip() for k, v in (item.get("volume_labels") or {}).items()},
            )
        )

    return HardwareAppSettings(
        site_name=str(app_raw.get("site_name") or "機房實體硬體與 NAS 監控中心"),
        host=str(app_raw.get("host") or "127.0.0.1"),
        port=int(app_raw.get("port") or 8084),
        poll_interval_seconds=max(60, int(app_raw.get("poll_interval_seconds") or 180)),
        timeout_seconds=max(5, int(app_raw.get("timeout_seconds") or 12)),
        demo_mode=bool(demo_override or app_raw.get("demo_mode", False)),
        auth_enabled=bool(auth_raw.get("enabled", True)),
        auth_username=str(auth_raw.get("username") or "admin"),
        auth_password=os.environ.get("HARDWARE_WEB_PASSWORD") or os.environ.get("WEB_AUTH_PASSWORD") or str(auth_raw.get("password") or "CHANGE_ME"),
        nas_volume_warn_pct=float(al_raw.get("nas_volume_warn_pct") or 80.0),
        nas_volume_crit_pct=float(al_raw.get("nas_volume_crit_pct") or 90.0),
        disk_temp_warn_c=int(al_raw.get("disk_temp_warn_c") or 50),
        disk_temp_crit_c=int(al_raw.get("disk_temp_crit_c") or 58),
        upstream_vsphere_url=str(app_raw.get("upstream_vsphere_url") or "").strip().rstrip("/"),
        redfish_targets=rf_targets,
        synology_targets=syno_targets,
    )
