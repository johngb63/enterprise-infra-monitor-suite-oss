"""跨平台非侵入 ICMP Ping 存活與 RTT 延遲探測工具。"""

from __future__ import annotations

import asyncio
import platform
import re

_RTT_WIN_RE = re.compile(r"(?:time|時間)[=<]\s*([\d.]+)\s*ms", re.IGNORECASE)
_RTT_NIX_RE = re.compile(r"time[=<]\s*([\d.]+)\s*ms", re.IGNORECASE)


async def icmp_ping(ip: str, timeout_seconds: int = 2) -> tuple[bool, float | None]:
    """對單一 IP 發送 1 顆 ICMP Echo，回傳 (是否可達, RTT ms)。"""
    is_win = platform.system().lower().startswith("win")
    if is_win:
        cmd = ["ping", "-n", "1", "-w", str(max(500, timeout_seconds * 1000)), ip]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, timeout_seconds)), ip]

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        try:
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout_seconds + 2)
        except asyncio.TimeoutError:
            proc.kill()
            return False, None
        text = (stdout or b"").decode("utf-8", errors="ignore")
        if proc.returncode != 0:
            return False, None
        m = (_RTT_WIN_RE if is_win else _RTT_NIX_RE).search(text)
        rtt = float(m.group(1)) if m else None
        if rtt is None and is_win and "<1ms" in text.replace(" ", "").lower():
            rtt = 0.5
        return True, rtt
    except Exception:
        return False, None
