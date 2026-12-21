"""非同步 UDP Syslog 監聽器：即時接收 ASA 5525-X VPN 事件（登入、斷線、暴力破解來源 IP）。"""

from __future__ import annotations

import asyncio
import logging
from typing import Callable

from app.config import SyslogConfig
from app.models import SyslogEvent
from app.parsers.asa_syslog import parse_asa_syslog

logger = logging.getLogger(__name__)


class _SyslogUdpProtocol(asyncio.DatagramProtocol):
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
            event = parse_asa_syslog(text, source_device_ip=src_ip)
            if event is not None:
                self.on_event(event)
        except Exception as exc:
            logger.debug("處理 Syslog 封包時發生例外: %s", exc)


class AsaSyslogListener:
    def __init__(self, config: SyslogConfig, on_event: Callable[[SyslogEvent], None]) -> None:
        self.config = config
        self.on_event = on_event
        self._transport: asyncio.DatagramTransport | None = None
        self.is_running: bool = False
        self.last_error: str = ""

    async def start(self) -> None:
        if not self.config.enabled:
            return
        loop = asyncio.get_running_loop()
        allowed = set(self.config.allowed_source_ips or [])
        try:
            transport, _ = await loop.create_datagram_endpoint(
                lambda: _SyslogUdpProtocol(allowed, self.on_event),
                local_addr=(self.config.bind_host, self.config.udp_port),
            )
            self._transport = transport
            self.is_running = True
            self.last_error = ""
            logger.info("Syslog UDP 監聽器已啟動於 %s:%d", self.config.bind_host, self.config.udp_port)
        except Exception as exc:
            self.is_running = False
            self.last_error = str(exc)
            logger.error("啟動 Syslog UDP 監聽器失敗 (%s:%d): %s", self.config.bind_host, self.config.udp_port, exc)

    def stop(self) -> None:
        if self._transport is not None:
            self._transport.close()
            self._transport = None
        self.is_running = False
