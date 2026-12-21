"""FortiWAN SNMP 唯讀輪詢器（主軸採集器）。

支援標準與 Fortinet 私有 MIB：
1. SNMPv2-MIB       : sysDescr, sysUpTime, sysName
2. IF-MIB           : 介面名稱、狀態、速率、64-bit/32-bit 流量計數、單播封包數、錯誤與丟包
3. FORTINET-FORTIWAN-MIB (1.3.6.1.4.1.12356.118): fwnWanTable（WAN 狀態、IP、進出位元組）
4. HOST-RESOURCES-MIB / UCD-SNMP-MIB: CPU、記憶體、硬碟使用率
5. 自訂 Scalar OIDs : 選填 Connections / PPS（可用 scripts/probe_fortiwan_snmp.py 確認）
"""

from __future__ import annotations

import logging
import socket
import time
from typing import Any

from app.config import FortiwanConfig
from app.models import InterfaceStats, PollSnapshot, SystemSummary, WanLinkStatus, utc_now_iso

logger = logging.getLogger(__name__)

# 標準系統 Scalar OIDs
OID_SYS_DESCR = "1.3.6.1.2.1.1.1.0"
OID_SYS_UPTIME = "1.3.6.1.2.1.1.3.0"
OID_SYS_NAME = "1.3.6.1.2.1.1.5.0"

# FORTINET-CORE-MIB & FORTINET-FORTIWAN-MIB System Scalar OIDs（實機 FWN1000B V4.01.1 已驗證）
OID_FN_SYS_SERIAL = "1.3.6.1.4.1.12356.100.1.1.1.0"
OID_FWN_VRRP_STATE = "1.3.6.1.4.1.12356.118.1.1.0"
OID_FWN_CONNECTIONS = "1.3.6.1.4.1.12356.118.1.6.0"
OID_FWN_CPU_LOAD = "1.3.6.1.4.1.12356.118.1.7.0"
OID_FWN_ACTIVE_USERS = "1.3.6.1.4.1.12356.118.1.8.0"
OID_FWN_PKT_PER_SEC = "1.3.6.1.4.1.12356.118.1.9.0"

FWN_VRRP_STATE_MAP = {
    1: "VRRP Disabled",
    2: "Master",
    3: "Backup",
}

# IF-MIB Table Column Base OIDs
IF_BASE = {
    "ifDescr": "1.3.6.1.2.1.2.2.1.2",
    "ifSpeed": "1.3.6.1.2.1.2.2.1.5",
    "ifAdminStatus": "1.3.6.1.2.1.2.2.1.7",
    "ifOperStatus": "1.3.6.1.2.1.2.2.1.8",
    "ifInOctets": "1.3.6.1.2.1.2.2.1.10",
    "ifInUcastPkts": "1.3.6.1.2.1.2.2.1.11",
    "ifInDiscards": "1.3.6.1.2.1.2.2.1.13",
    "ifInErrors": "1.3.6.1.2.1.2.2.1.14",
    "ifOutOctets": "1.3.6.1.2.1.2.2.1.16",
    "ifOutUcastPkts": "1.3.6.1.2.1.2.2.1.17",
    "ifOutDiscards": "1.3.6.1.2.1.2.2.1.19",
    "ifOutErrors": "1.3.6.1.2.1.2.2.1.20",
    "ifName": "1.3.6.1.2.1.31.1.1.1.1",
    "ifHCInOctets": "1.3.6.1.2.1.31.1.1.1.6",
    "ifHCInUcastPkts": "1.3.6.1.2.1.31.1.1.1.7",
    "ifHCOutOctets": "1.3.6.1.2.1.31.1.1.1.10",
    "ifHCOutUcastPkts": "1.3.6.1.2.1.31.1.1.1.11",
    "ifHighSpeed": "1.3.6.1.2.1.31.1.1.1.15",
    "ifAlias": "1.3.6.1.2.1.31.1.1.1.18",
}

# FORTINET-FORTIWAN-MIB WAN Link Table (1.3.6.1.4.1.12356.118.2.1.2.1)
FWN_WAN_BASE = {
    "descr": "1.3.6.1.4.1.12356.118.2.1.2.1.2",
    "status": "1.3.6.1.4.1.12356.118.2.1.2.1.3",
    "ip": "1.3.6.1.4.1.12356.118.2.1.2.1.4",
    "in_octets_32": "1.3.6.1.4.1.12356.118.2.1.2.1.10",
    "out_octets_32": "1.3.6.1.4.1.12356.118.2.1.2.1.11",
    "total_octets_32": "1.3.6.1.4.1.12356.118.2.1.2.1.12",
    "in_octets_64": "1.3.6.1.4.1.12356.118.2.1.2.1.13",
    "out_octets_64": "1.3.6.1.4.1.12356.118.2.1.2.1.14",
    "total_octets_64": "1.3.6.1.4.1.12356.118.2.1.2.1.15",
}

# HOST-RESOURCES-MIB & UCD-SNMP-MIB
OID_HR_PROC_LOAD = "1.3.6.1.2.1.25.3.3.1.2"
OID_HR_STORAGE_TYPE = "1.3.6.1.2.1.25.2.3.1.2"
OID_HR_STORAGE_DESCR = "1.3.6.1.2.1.25.2.3.1.3"
OID_HR_STORAGE_UNITS = "1.3.6.1.2.1.25.2.3.1.4"
OID_HR_STORAGE_SIZE = "1.3.6.1.2.1.25.2.3.1.5"
OID_HR_STORAGE_USED = "1.3.6.1.2.1.25.2.3.1.6"

OID_UCD_CPU_IDLE = "1.3.6.1.4.1.2021.11.11.0"
OID_UCD_MEM_TOTAL = "1.3.6.1.4.1.2021.4.5.0"
OID_UCD_MEM_AVAIL = "1.3.6.1.4.1.2021.4.6.0"

FWN_WAN_STATUS_MAP = {
    1: "ok",
    2: "failed",
    3: "disabled",
    4: "backup",
    5: "unknown",
}

IF_STATUS_MAP = {
    1: "up",
    2: "down",
    3: "testing",
}


def format_uptime(seconds: int) -> str:
    if seconds <= 0:
        return "0m"
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    mins, secs = divmod(rem, 60)
    if days > 0:
        return f"{days} 天 {hours:02d}:{mins:02d}:{secs:02d}"
    return f"{hours:02d}:{mins:02d}:{secs:02d}"


def compute_counter_delta(prev: int, curr: int, bits: int = 64) -> int:
    """計算 SNMP Counter 差值，並安全處理 32-bit / 64-bit 溢位歸零。"""
    if curr >= prev:
        return curr - prev
    wrap = 1 << bits
    if prev < wrap:
        return (wrap - prev) + curr
    return 0


class FortiwanSnmpCollector:
    """透過唯讀 SNMPv2c / v3 輪詢 FortiWAN 系統、介面與 WAN 狀態。"""

    def __init__(self, fw_config: FortiwanConfig) -> None:
        self.fw_config = fw_config
        self._prev_ts: float | None = None
        self._prev_if_counters: dict[int, dict[str, int]] = {}
        self._prev_wan_counters: dict[int, dict[str, int]] = {}

    def _safe_int(self, val: Any, default: int = 0) -> int:
        try:
            return int(val)
        except (ValueError, TypeError):
            return default

    def _safe_str(self, val: Any) -> str:
        if val is None:
            return ""
        text = (val.prettyPrint() if hasattr(val, "prettyPrint") else str(val)).strip()
        if text in {"", "None", "No Such Object currently exists at this OID", "No Such Instance currently exists at this OID"}:
            return ""
        return text

    def _safe_ip(self, val: Any) -> str:
        if val is None:
            return ""
        if hasattr(val, "asOctets"):
            raw = bytes(val.asOctets())
            if len(raw) == 4:
                return socket.inet_ntoa(raw)
        if hasattr(val, "prettyPrint"):
            pretty = str(val.prettyPrint()).strip()
            if pretty.startswith("0x") and len(pretty) == 10:
                try:
                    return socket.inet_ntoa(bytes.fromhex(pretty[2:]))
                except ValueError:
                    pass
            return "" if pretty in {"None", "0.0.0.0"} else pretty
        return self._safe_str(val)

    async def _walk_column(self, engine: Any, creds: Any, transport: Any, base_oid: str) -> dict[str, Any]:
        from pysnmp.hlapi.v3arch.asyncio import ContextData, ObjectIdentity, ObjectType, bulk_walk_cmd

        out: dict[str, Any] = {}
        prefix = base_oid + "."
        async for err_ind, err_stat, _, var_binds in bulk_walk_cmd(
            engine,
            creds,
            transport,
            ContextData(),
            0,
            25,
            ObjectType(ObjectIdentity(base_oid)),
            lexicographicMode=False,
        ):
            if err_ind or err_stat:
                break
            for oid_obj, val in var_binds:
                oid_str = str(oid_obj)
                if not oid_str.startswith(prefix):
                    continue
                suffix = oid_str[len(prefix):]
                out[suffix] = val
        return out

    async def collect(self) -> PollSnapshot:
        cfg = self.fw_config.snmp
        snap = PollSnapshot(
            collected_at=utc_now_iso(),
            device_name=self.fw_config.name,
            device_host=self.fw_config.host,
            system=SystemSummary(
                model=self.fw_config.model_hint,
                firmware_version=self.fw_config.firmware_hint,
            ),
        )

        if not cfg.enabled:
            snap.collector_status = "degraded"
            snap.collector_errors.append("SNMP 輪詢未啟用")
            return snap

        try:
            from pysnmp.hlapi.v3arch.asyncio import (
                CommunityData,
                ContextData,
                ObjectIdentity,
                ObjectType,
                SnmpEngine,
                UdpTransportTarget,
                UsmUserData,
                get_cmd,
                usmAesCfb128Protocol,
                usmAesCfb256Protocol,
                usmDESPrivProtocol,
                usmHMAC192SHA256AuthProtocol,
                usmHMACMD5AuthProtocol,
                usmHMACSHAAuthProtocol,
            )
        except ImportError:
            snap.collector_status = "error"
            snap.collector_errors.append("尚未安裝 pysnmp>=7.1.0，請執行 pip install pysnmp")
            return snap

        auth_map = {
            "MD5": usmHMACMD5AuthProtocol,
            "SHA": usmHMACSHAAuthProtocol,
            "SHA256": usmHMAC192SHA256AuthProtocol,
        }
        priv_map = {
            "DES": usmDESPrivProtocol,
            "AES": usmAesCfb128Protocol,
            "AES256": usmAesCfb256Protocol,
        }

        if cfg.version == "3":
            creds = UsmUserData(
                cfg.v3_user,
                authKey=cfg.v3_auth_key or None,
                privKey=cfg.v3_priv_key or None,
                authProtocol=auth_map.get(cfg.v3_auth_protocol.upper(), usmHMACSHAAuthProtocol),
                privProtocol=priv_map.get(cfg.v3_priv_protocol.upper(), usmAesCfb128Protocol),
            )
        else:
            creds = CommunityData(cfg.community, mpModel=1)

        now_ts = time.monotonic()
        elapsed = (now_ts - self._prev_ts) if self._prev_ts is not None else 0.0
        engine = SnmpEngine()

        try:
            transport = await UdpTransportTarget.create(
                (self.fw_config.host, cfg.port),
                timeout=cfg.timeout_seconds,
                retries=cfg.retries,
            )

            # 1. 基本系統資訊（SNMPv2-MIB + FORTINET-FORTIWAN-MIB 實機已驗證 OIDs）
            scalar_oids = [OID_SYS_DESCR, OID_SYS_UPTIME, OID_SYS_NAME]
            if cfg.query_fortiwan_mib:
                scalar_oids.extend(
                    [
                        OID_FN_SYS_SERIAL,
                        OID_FWN_VRRP_STATE,
                        OID_FWN_CONNECTIONS,
                        OID_FWN_CPU_LOAD,
                        OID_FWN_ACTIVE_USERS,
                        OID_FWN_PKT_PER_SEC,
                    ]
                )
            if cfg.query_host_resources:
                scalar_oids.extend([OID_UCD_CPU_IDLE, OID_UCD_MEM_TOTAL, OID_UCD_MEM_AVAIL])
            if cfg.custom_oids.connections:
                scalar_oids.append(cfg.custom_oids.connections)
            if cfg.custom_oids.pps:
                scalar_oids.append(cfg.custom_oids.pps)

            err_ind, err_stat, _, var_binds = await get_cmd(
                engine,
                creds,
                transport,
                ContextData(),
                *[ObjectType(ObjectIdentity(o)) for o in scalar_oids],
            )
            if err_ind or err_stat:
                snap.collector_status = "error"
                snap.collector_errors.append(f"SNMP 基本查詢失敗: {err_ind or err_stat.prettyPrint()}")
                return snap

            scalars = {str(vb[0]): vb[1] for vb in var_binds}
            sys_descr = self._safe_str(scalars.get(OID_SYS_DESCR, ""))
            sys_name = self._safe_str(scalars.get(OID_SYS_NAME, ""))
            uptime_ticks = self._safe_int(scalars.get(OID_SYS_UPTIME, 0))
            uptime_sec = uptime_ticks // 100

            snap.system.sys_descr = sys_descr
            snap.system.sys_name = sys_name or self.fw_config.name
            snap.system.uptime_seconds = uptime_sec
            snap.system.uptime_text = format_uptime(uptime_sec)

            # 從 sysDescr（如 "FWN1000B V4.01.1-build0074 151113"）自動拆分機型與韌體版本
            if sys_descr:
                parts = sys_descr.split(None, 1)
                if parts:
                    snap.system.model = parts[0]
                if len(parts) > 1:
                    snap.system.firmware_version = parts[1]

            if cfg.query_fortiwan_mib:
                serial = self._safe_str(scalars.get(OID_FN_SYS_SERIAL, ""))
                if serial:
                    snap.system.serial_number = serial
                vrrp_raw = self._safe_int(scalars.get(OID_FWN_VRRP_STATE), -1)
                if vrrp_raw >= 0:
                    snap.system.vrrp_state = FWN_VRRP_STATE_MAP.get(vrrp_raw, f"State({vrrp_raw})")
                conns_raw = self._safe_int(scalars.get(OID_FWN_CONNECTIONS), -1)
                if conns_raw >= 0:
                    snap.system.connections = conns_raw
                cpu_raw = self._safe_int(scalars.get(OID_FWN_CPU_LOAD), -1)
                if cpu_raw >= 0:
                    snap.system.cpu_usage_pct = float(cpu_raw)
                users_raw = self._safe_int(scalars.get(OID_FWN_ACTIVE_USERS), -1)
                if users_raw >= 0:
                    snap.system.active_users = users_raw
                pps_raw = self._safe_int(scalars.get(OID_FWN_PKT_PER_SEC), -1)
                if pps_raw >= 0:
                    snap.system.pps = pps_raw

            if cfg.query_host_resources:
                cpu_idle_raw = scalars.get(OID_UCD_CPU_IDLE)
                if snap.system.cpu_usage_pct is None and cpu_idle_raw is not None and self._safe_str(cpu_idle_raw).isdigit():
                    snap.system.cpu_usage_pct = round(max(0.0, 100.0 - float(int(cpu_idle_raw))), 1)

                mem_total = self._safe_int(scalars.get(OID_UCD_MEM_TOTAL, 0))
                mem_avail = self._safe_int(scalars.get(OID_UCD_MEM_AVAIL, 0))
                if mem_total > 0:
                    snap.system.memory_usage_pct = round(max(0.0, (mem_total - mem_avail) / mem_total * 100.0), 1)

            if cfg.custom_oids.connections:
                val = self._safe_int(scalars.get(cfg.custom_oids.connections), -1)
                if val >= 0:
                    snap.system.connections = val
            if cfg.custom_oids.pps:
                val = self._safe_int(scalars.get(cfg.custom_oids.pps), -1)
                if val >= 0:
                    snap.system.pps = val

            # 2. HOST-RESOURCES-MIB 補齊 CPU 與硬碟
            if cfg.query_host_resources:
                if snap.system.cpu_usage_pct is None:
                    proc_loads = await self._walk_column(engine, creds, transport, OID_HR_PROC_LOAD)
                    loads = [self._safe_int(v, -1) for v in proc_loads.values()]
                    loads = [x for x in loads if x >= 0]
                    if loads:
                        snap.system.cpu_usage_pct = round(sum(loads) / len(loads), 1)

                st_desc = await self._walk_column(engine, creds, transport, OID_HR_STORAGE_DESCR)
                st_units = await self._walk_column(engine, creds, transport, OID_HR_STORAGE_UNITS)
                st_size = await self._walk_column(engine, creds, transport, OID_HR_STORAGE_SIZE)
                st_used = await self._walk_column(engine, creds, transport, OID_HR_STORAGE_USED)

                disk_total_bytes = 0
                disk_used_bytes = 0
                for idx, desc_val in st_desc.items():
                    desc = self._safe_str(desc_val).lower()
                    units = self._safe_int(st_units.get(idx, 0))
                    size = self._safe_int(st_size.get(idx, 0))
                    used = self._safe_int(st_used.get(idx, 0))
                    if units <= 0 or size <= 0:
                        continue
                    if "physical memory" in desc and snap.system.memory_usage_pct is None:
                        snap.system.memory_usage_pct = round(used / size * 100.0, 1)
                    elif desc.startswith("/") and not desc.startswith(("/dev", "/proc", "/sys", "/run")):
                        disk_total_bytes += size * units
                        disk_used_bytes += used * units

                if disk_total_bytes > 0:
                    snap.system.disk_total_mb = round(disk_total_bytes / (1024 * 1024), 1)
                    snap.system.disk_used_mb = round(disk_used_bytes / (1024 * 1024), 1)
                    snap.system.disk_usage_pct = round(disk_used_bytes / disk_total_bytes * 100.0, 2)

            # 3. IF-MIB 介面輪詢
            if_tables: dict[str, dict[str, Any]] = {}
            for col_name, base_oid in IF_BASE.items():
                if_tables[col_name] = await self._walk_column(engine, creds, transport, base_oid)

            if_indices = sorted(
                {self._safe_int(k) for k in if_tables["ifDescr"].keys() if self._safe_int(k) > 0}
            )
            new_if_counters: dict[int, dict[str, int]] = {}
            total_if_pps = 0.0

            for idx in if_indices:
                k = str(idx)
                name = self._safe_str(if_tables["ifName"].get(k)) or self._safe_str(if_tables["ifDescr"].get(k)) or f"if{idx}"
                if name.lower() in {"lo", "lo0"}:
                    continue
                alias = self._safe_str(if_tables["ifAlias"].get(k)) or self.fw_config.interface_notes.get(name, "") or self.fw_config.interface_notes.get(k, "")
                admin_st = IF_STATUS_MAP.get(self._safe_int(if_tables["ifAdminStatus"].get(k)), "unknown")
                oper_st = IF_STATUS_MAP.get(self._safe_int(if_tables["ifOperStatus"].get(k)), "unknown")

                high_speed = self._safe_int(if_tables["ifHighSpeed"].get(k), 0)
                if high_speed > 0:
                    speed_mbps = high_speed
                else:
                    speed_mbps = self._safe_int(if_tables["ifSpeed"].get(k), 0) // 1_000_000

                use_64 = k in if_tables["ifHCInOctets"] and k in if_tables["ifHCOutOctets"]
                bits = 64 if use_64 else 32
                use_64_pkts = k in if_tables["ifHCInUcastPkts"] and k in if_tables["ifHCOutUcastPkts"]
                pkt_bits = 64 if use_64_pkts else 32
                in_oct = self._safe_int(if_tables["ifHCInOctets" if use_64 else "ifInOctets"].get(k), 0)
                out_oct = self._safe_int(if_tables["ifHCOutOctets" if use_64 else "ifOutOctets"].get(k), 0)
                in_pkts = self._safe_int(if_tables["ifHCInUcastPkts" if use_64_pkts else "ifInUcastPkts"].get(k), 0)
                out_pkts = self._safe_int(if_tables["ifHCOutUcastPkts" if use_64_pkts else "ifOutUcastPkts"].get(k), 0)

                in_mbps = 0.0
                out_mbps = 0.0
                in_pps = 0.0
                out_pps = 0.0
                prev = self._prev_if_counters.get(idx)
                if prev and elapsed > 0.5:
                    d_in = compute_counter_delta(prev["in_oct"], in_oct, bits=bits)
                    d_out = compute_counter_delta(prev["out_oct"], out_oct, bits=bits)
                    d_in_p = compute_counter_delta(prev["in_pkts"], in_pkts, bits=pkt_bits)
                    d_out_p = compute_counter_delta(prev["out_pkts"], out_pkts, bits=pkt_bits)
                    in_mbps = round((d_in * 8.0) / elapsed / 1_000_000.0, 2)
                    out_mbps = round((d_out * 8.0) / elapsed / 1_000_000.0, 2)
                    in_pps = round(d_in_p / elapsed, 1)
                    out_pps = round(d_out_p / elapsed, 1)
                    if oper_st == "up":
                        total_if_pps += in_pps + out_pps

                new_if_counters[idx] = {
                    "in_oct": in_oct,
                    "out_oct": out_oct,
                    "in_pkts": in_pkts,
                    "out_pkts": out_pkts,
                }

                snap.interfaces.append(
                    InterfaceStats(
                        if_index=idx,
                        name=name,
                        alias=alias,
                        admin_status=admin_st,
                        oper_status=oper_st,
                        speed_mbps=speed_mbps,
                        in_octets=in_oct,
                        out_octets=out_oct,
                        in_mbps=in_mbps,
                        out_mbps=out_mbps,
                        in_pps=in_pps,
                        out_pps=out_pps,
                        in_errors=self._safe_int(if_tables["ifInErrors"].get(k), 0),
                        out_errors=self._safe_int(if_tables["ifOutErrors"].get(k), 0),
                        in_discards=self._safe_int(if_tables["ifInDiscards"].get(k), 0),
                        out_discards=self._safe_int(if_tables["ifOutDiscards"].get(k), 0),
                    )
                )

            if snap.system.pps is None and total_if_pps > 0:
                snap.system.pps = int(round(total_if_pps))

            self._prev_if_counters = new_if_counters

            # 4. FORTINET-FORTIWAN-MIB WAN Link Table
            new_wan_counters: dict[int, dict[str, int]] = {}
            if cfg.query_fortiwan_mib:
                fwn_tables: dict[str, dict[str, Any]] = {}
                for col_name, base_oid in FWN_WAN_BASE.items():
                    fwn_tables[col_name] = await self._walk_column(engine, creds, transport, base_oid)

                wan_indices = sorted(
                    {self._safe_int(k) for k in fwn_tables["status"].keys() if self._safe_int(k) > 0}
                    | {self._safe_int(k) for k in fwn_tables["descr"].keys() if self._safe_int(k) > 0}
                )
                for widx in wan_indices:
                    wk = str(widx)
                    status_code = self._safe_int(fwn_tables["status"].get(wk), 5)
                    wan_status_str = FWN_WAN_STATUS_MAP.get(status_code, "unknown")
                    wan_ip = self._safe_ip(fwn_tables["ip"].get(wk))
                    use_64 = wk in fwn_tables["in_octets_64"] and wk in fwn_tables["out_octets_64"]
                    bits = 64 if use_64 else 32
                    in_oct = self._safe_int(fwn_tables["in_octets_64" if use_64 else "in_octets_32"].get(wk), 0)
                    out_oct = self._safe_int(fwn_tables["out_octets_64" if use_64 else "out_octets_32"].get(wk), 0)
                    tot_oct = self._safe_int(
                        fwn_tables["total_octets_64" if use_64 else "total_octets_32"].get(wk),
                        in_oct + out_oct,
                    )
                    # FWN1000B 會固定回傳 50 個 WAN 槽位（WAN1..50），自動過濾未設定且停用的空槽位
                    if wan_status_str in {"disabled", "unknown"} and (not wan_ip or wan_ip == "0.0.0.0") and tot_oct == 0:
                        continue
                    in_mbps = 0.0
                    out_mbps = 0.0
                    prev_w = self._prev_wan_counters.get(widx)
                    if prev_w and elapsed > 0.5:
                        d_in = compute_counter_delta(prev_w["in_oct"], in_oct, bits=bits)
                        d_out = compute_counter_delta(prev_w["out_oct"], out_oct, bits=bits)
                        in_mbps = round((d_in * 8.0) / elapsed / 1_000_000.0, 2)
                        out_mbps = round((d_out * 8.0) / elapsed / 1_000_000.0, 2)

                    new_wan_counters[widx] = {"in_oct": in_oct, "out_oct": out_oct}
                    snap.wan_links.append(
                        WanLinkStatus(
                            wan_index=widx,
                            name=self._safe_str(fwn_tables["descr"].get(wk)) or f"WAN{widx}",
                            status=wan_status_str,
                            ipv4_address=wan_ip,
                            note=self.fw_config.wan_notes.get(wk, ""),
                            in_octets=in_oct,
                            out_octets=out_oct,
                            total_octets=tot_oct,
                            in_mbps=in_mbps,
                            out_mbps=out_mbps,
                            total_mbps=round(in_mbps + out_mbps, 2),
                        )
                    )

            self._prev_wan_counters = new_wan_counters
            self._prev_ts = now_ts

            # 若舊版 FortiWAN 4.01.1 未暴露 FORTINET-FORTIWAN-MIB，自動以 IF-MIB 活躍介面備援顯示
            if not snap.wan_links and snap.interfaces:
                snap.extra_metrics["wan_table_source"] = "if_mib_fallback"
                first_up = next((i for i in snap.interfaces if i.oper_status == "up"), snap.interfaces[0])
                snap.wan_links.append(
                    WanLinkStatus(
                        wan_index=1,
                        name=f"WAN1 ({first_up.name})",
                        status="ok" if first_up.oper_status == "up" else "failed",
                        ipv4_address="",
                        note=self.fw_config.wan_notes.get("1", first_up.alias),
                        in_octets=first_up.in_octets,
                        out_octets=first_up.out_octets,
                        total_octets=first_up.in_octets + first_up.out_octets,
                        in_mbps=first_up.in_mbps,
                        out_mbps=first_up.out_mbps,
                        total_mbps=round(first_up.in_mbps + first_up.out_mbps, 2),
                    )
                )
            else:
                snap.extra_metrics["wan_table_source"] = "fortiwan_mib"

        except Exception as exc:
            logger.warning("SNMP 輪詢 FortiWAN 失敗: %s", exc)
            snap.collector_status = "error"
            snap.collector_errors.append(str(exc))
        finally:
            engine.close_dispatcher()

        return snap
