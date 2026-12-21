"""FortiWAN 唯讀 CLI 輸出解析器（可選輔助：`get sys status`、`sysinfo`）。"""

from __future__ import annotations

import re
from typing import Any


def parse_sys_status(output: str) -> dict[str, Any]:
    """解析 `get sys status` 輸出，擷取韌體版本、序號與機型。"""
    result: dict[str, Any] = {}
    for line in output.splitlines():
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        k = key.strip().lower()
        v = val.strip()
        if not v:
            continue
        if "version" in k:
            result["firmware_version"] = v
        elif "serial" in k:
            result["serial_number"] = v
        elif "model" in k or "platform" in k:
            result["model"] = v
        elif "hostname" in k:
            result["sys_name"] = v
    return result


def parse_sysinfo(output: str) -> dict[str, Any]:
    """解析 `sysinfo` 輸出，擷取 CPU / Memory / Disk 使用率。"""
    result: dict[str, Any] = {}
    m_cpu = re.search(r"CPU[^0-9]*([0-9]+(?:\.[0-9]+)?)\s*%", output, re.IGNORECASE)
    if m_cpu:
        result["cpu_usage_pct"] = float(m_cpu.group(1))
    m_mem = re.search(r"Mem(?:ory)?[^0-9]*([0-9]+(?:\.[0-9]+)?)\s*%", output, re.IGNORECASE)
    if m_mem:
        result["memory_usage_pct"] = float(m_mem.group(1))
    m_disk = re.search(r"(?:Disk|HD|Storage)[^0-9]*([0-9]+(?:\.[0-9]+)?)\s*%", output, re.IGNORECASE)
    if m_disk:
        result["disk_usage_pct"] = float(m_disk.group(1))
    return result
