"""Cisco ASA 5525-X SSH 唯讀 CLI 採集器（使用 Netmiko）。

僅執行唯讀診斷指令（show vpn-sessiondb / show crypto ipsec sa），絕不變更任何 ASA 設定。
"""

from __future__ import annotations

import logging
from typing import Any

from app.config import AsaConfig
from app.models import IpsecSaEntry, PollSnapshot, VpnSession, VpnSummaryItem, utc_now_iso
from app.parsers.asa_cli import (
    deduplicate_sessions,
    parse_crypto_ipsec_sa,
    parse_vpn_sessions_detail,
    parse_vpn_summary,
)

logger = logging.getLogger(__name__)


class AsaSshCollector:
    """透過 SSH 連線 ASA 5525-X 抓取完整 VPN 工作階段與 IPsec SA 狀態。"""

    def __init__(self, asa_config: AsaConfig) -> None:
        self.asa_config = asa_config

    def collect(self) -> PollSnapshot:
        snapshot = PollSnapshot(
            collected_at=utc_now_iso(),
            device_name=self.asa_config.name,
            device_host=self.asa_config.host,
            collector_status="ok",
        )
        ssh_cfg = self.asa_config.ssh
        if not ssh_cfg.enabled:
            snapshot.collector_status = "disabled"
            return snapshot

        try:
            from netmiko import ConnectHandler
        except ImportError as exc:
            snapshot.collector_status = "error"
            snapshot.error_message = f"尚未安裝 netmiko 套件：{exc}"
            return snapshot

        proto = (ssh_cfg.protocol or "ssh").strip().lower()
        device_type = "cisco_asa_telnet" if proto == "telnet" else "cisco_asa"
        port = ssh_cfg.port or (23 if proto == "telnet" else 22)

        device_params: dict[str, Any] = {
            "device_type": device_type,
            "host": self.asa_config.host,
            "port": port,
            "username": ssh_cfg.username,
            "password": ssh_cfg.password,
            "conn_timeout": ssh_cfg.timeout_seconds,
            "read_timeout_override": ssh_cfg.timeout_seconds,
            "fast_cli": False,
        }
        if ssh_cfg.enable_secret:
            device_params["secret"] = ssh_cfg.enable_secret

        sessions: list[VpnSession] = []
        summary: list[VpnSummaryItem] = []
        ipsec_sas: list[IpsecSaEntry] = []
        errors: list[str] = []

        try:
            with ConnectHandler(**device_params) as conn:
                if ssh_cfg.enable_secret:
                    conn.enable()

                # 1) 總覽統計
                try:
                    raw_summary = conn.send_command("show vpn-sessiondb summary", read_timeout=ssh_cfg.timeout_seconds)
                    summary = parse_vpn_summary(raw_summary)
                except Exception as exc:
                    errors.append(f"summary: {exc}")

                # 2) 各類型 VPN 完整工作階段明細
                detail_commands: list[tuple[bool, str, str]] = [
                    (ssh_cfg.collect_anyconnect, "anyconnect", "show vpn-sessiondb detail anyconnect"),
                    (ssh_cfg.collect_l2l, "l2l", "show vpn-sessiondb detail l2l"),
                    (ssh_cfg.collect_ra_ikev1, "ra-ikev1-ipsec", "show vpn-sessiondb detail ra-ikev1-ipsec"),
                    (ssh_cfg.collect_ra_ikev2, "ra-ikev2-ipsec", "show vpn-sessiondb detail ra-ikev2-ipsec"),
                    (ssh_cfg.collect_webvpn, "webvpn", "show vpn-sessiondb detail webvpn"),
                ]
                for enabled, sess_type, cmd in detail_commands:
                    if not enabled:
                        continue
                    try:
                        raw_out = conn.send_command(cmd, read_timeout=ssh_cfg.timeout_seconds)
                        parsed = parse_vpn_sessions_detail(raw_out, session_type=sess_type)
                        sessions.extend(parsed)
                    except Exception as exc:
                        logger.warning("執行 %s 失敗: %s", cmd, exc)
                        errors.append(f"{sess_type}: {exc}")

                # 3) IPsec SA 加密統計與錯誤計數
                if ssh_cfg.collect_ipsec_sa:
                    try:
                        raw_sa = conn.send_command("show crypto ipsec sa", read_timeout=ssh_cfg.timeout_seconds)
                        ipsec_sas = parse_crypto_ipsec_sa(raw_sa)
                    except Exception as exc:
                        logger.warning("執行 show crypto ipsec sa 失敗: %s", exc)
                        errors.append(f"ipsec_sa: {exc}")

        except Exception as exc:
            logger.error("SSH 連線 ASA (%s) 失敗: %s", self.asa_config.host, exc)
            snapshot.collector_status = "error"
            snapshot.error_message = str(exc)
            return snapshot

        snapshot.summary = summary
        snapshot.sessions = deduplicate_sessions(sessions)
        snapshot.ipsec_sas = ipsec_sas
        if errors:
            snapshot.collector_status = "degraded"
            snapshot.error_message = "; ".join(errors)

        return snapshot
