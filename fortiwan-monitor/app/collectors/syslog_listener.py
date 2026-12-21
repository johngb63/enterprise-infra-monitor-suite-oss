"""FortiWAN UDP Syslog 即時監聽器。"""

from __future__ import annotations

import asyncio
import logging
from typing import Callable

from app.config import SyslogConfig
from app.models import SyslogEvent
from app.parsers.fortiwan_syslog import parse_fortiwan_syslog

logger = logging.getLogger(__name__)


class _SyslogProtocol(asyncio.DatagramProtocol):
    def __init__(
        self,
        allowed_ips: set[str],
        on_event: Callable[[SyslogEvent], None],
    ) -> None:
        self.allowed_ips = allowed_ips
        self.on_event = on_event

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        src_ip = addr[0]
        if self.allowed_ips and src_ip not in self.allowed_ips:
            return
        try:
            text = data.decode("utf-8", errors="replace").strip()
            if not text:
                return
            for line in text.splitlines():
                if not line.strip():
                    continue
                ev = parse_fortiwan_syslog(line, device_ip=src_ip)
                self.on_event(ev)
        except Exception as exc:
            logger.debug("解析 Syslog 封包失敗 (%s): %s", src_ip, exc)


class FortiwanSyslogListener:
    """非同步 UDP Syslog 監聽服務。"""

    def __init__(
        self,
        config: SyslogConfig,
        on_event: Callable[[SyslogEvent], None],
    ) -> None:
        self.config = config
        self.on_event = on_event
        self._transport: asyncio.DatagramTransport | None = None
        self.last_error: str = ""

    @property
    def is_running(self) -> bool:
        return self._transport is not None and not self._transport.is_closing()

    async def start(self) -> None:
        if not self.config.enabled:
            logger.info("Syslog 監聽已停用")
            return
        loop = asyncio.get_running_loop()
        allowed = set(self.config.allowed_source_ips)
        try:
            transport, _ = await loop.create_datagram_endpoint(
                lambda: _SyslogProtocol(allowed, self.on_event),
                local_addr=(self.config.bind_host, self.config.udp_port),
            )
            self._transport = transport
            self.last_error = ""
            logger.info("FortiWAN UDP Syslog 監聽已啟動於 %s:%d", self.config.bind_host, self.config.udp_port)
        except OSError as exc:
            self.last_error = str(exc)
            logger.warning(
                "無法綁定 Syslog UDP %s:%d（%s）。若使用 514 埠請以系統管理員/root 執行，或改為 1514 埠。",
                self.config.bind_host,
                self.config.udp_port,
                exc,
            )

    def stop(self) -> None:
        if self._transport is not None:
            self._transport.close()
            self._transport = None
