"""FortiWAN SSH 唯讀輔助採集器（可選，預設關閉）。

僅執行唯讀診斷指令：`get sys status`、`sysinfo`，絕不執行任何設定變更指令。
"""

from __future__ import annotations

import logging
from typing import Any

from app.config import FortiwanConfig
from app.parsers.fortiwan_cli import parse_sys_status, parse_sysinfo

logger = logging.getLogger(__name__)


class FortiwanSshCollector:
    """可選 SSH 唯讀採集器，用於補齊 SNMP 缺少的韌體/序號/資源欄位。"""

    def __init__(self, fw_config: FortiwanConfig) -> None:
        self.fw_config = fw_config

    def collect(self) -> dict[str, Any]:
        cfg = self.fw_config.ssh
        if not cfg.enabled:
            return {"enabled": False}
        try:
            import paramiko
        except ImportError:
            return {
                "enabled": True,
                "status": "error",
                "error": "尚未安裝 paramiko，請執行 pip install paramiko==3.5.1",
            }

        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        merged: dict[str, Any] = {"enabled": True, "status": "ok", "data": {}}
        try:
            client.connect(
                hostname=self.fw_config.host,
                port=cfg.port,
                username=cfg.username,
                password=cfg.password,
                timeout=cfg.timeout_seconds,
                allow_agent=False,
                look_for_keys=False,
            )
            for cmd, parser in (("get sys status", parse_sys_status), ("sysinfo", parse_sysinfo)):
                _, stdout, _ = client.exec_command(cmd, timeout=cfg.timeout_seconds)
                out_text = stdout.read().decode("utf-8", errors="replace")
                merged["data"].update(parser(out_text))
        except Exception as exc:
            logger.warning("SSH 唯讀查詢 FortiWAN 失敗: %s", exc)
            merged["status"] = "error"
            merged["error"] = str(exc)
        finally:
            client.close()

        return merged
