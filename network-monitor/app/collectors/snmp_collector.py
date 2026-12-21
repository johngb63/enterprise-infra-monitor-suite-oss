"""企業交換器 SNMPv2c / v3 唯讀採集器。

已針對實機驗證：
- Cisco Catalyst IOS / IOS-XE（WS-C3850-48P、WS-C3750X-48、C9200L）
- Cisco Catalyst 1300 / SMB（C1300-12XT-2X、C1300-48T-4G；RADLAN MIB）
- 任何支援 IF-MIB / CDP / LLDP 的通用交換器

全程僅執行唯讀 SNMP GET / BULK WALK，不會修改任何設備設定。
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
import time
from typing import Any

from pysnmp.hlapi.v3arch.asyncio import (
    CommunityData,
    ContextData,
    ObjectIdentity,
    ObjectType,
    SnmpEngine,
    UdpTransportTarget,
    UsmUserData,
    bulk_walk_cmd,
    get_cmd,
    usmAesCfb128Protocol,
    usmAesCfb256Protocol,
    usmDESPrivProtocol,
    usmHMAC192SHA256AuthProtocol,
    usmHMACMD5AuthProtocol,
    usmHMACSHAAuthProtocol,
)

from app.collectors.icmp_collector import icmp_ping
from app.config import SwitchTargetConfig
from app.models import (
    HealthSensor,
    InterfaceInfo,
    NeighborLink,
    PortChannelInfo,
    SwitchStatus,
    utc_now_iso,
)

logger = logging.getLogger(__name__)

# 標準系統 Scalar
OID_SYS_DESCR = "1.3.6.1.2.1.1.1.0"
OID_SYS_OBJ_ID = "1.3.6.1.2.1.1.2.0"
OID_SYS_UPTIME = "1.3.6.1.2.1.1.3.0"
OID_SYS_NAME = "1.3.6.1.2.1.1.5.0"

# IF-MIB
IF_DESCR = "1.3.6.1.2.1.2.2.1.2"
IF_SPEED = "1.3.6.1.2.1.2.2.1.5"
IF_ADMIN = "1.3.6.1.2.1.2.2.1.7"
IF_OPER = "1.3.6.1.2.1.2.2.1.8"
IF_IN_OCT32 = "1.3.6.1.2.1.2.2.1.10"
IF_IN_DISC = "1.3.6.1.2.1.2.2.1.13"
IF_IN_ERR = "1.3.6.1.2.1.2.2.1.14"
IF_OUT_OCT32 = "1.3.6.1.2.1.2.2.1.16"
IF_OUT_DISC = "1.3.6.1.2.1.2.2.1.19"
IF_OUT_ERR = "1.3.6.1.2.1.2.2.1.20"
IF_NAME = "1.3.6.1.2.1.31.1.1.1.1"
IF_HC_IN = "1.3.6.1.2.1.31.1.1.1.6"
IF_HC_OUT = "1.3.6.1.2.1.31.1.1.1.10"
IF_HIGH_SPEED = "1.3.6.1.2.1.31.1.1.1.15"
IF_ALIAS = "1.3.6.1.2.1.31.1.1.1.18"
IF_STACK_STATUS = "1.3.6.1.2.1.31.1.2.1.3"

# CISCO-CDP-MIB
CDP_ADDR = "1.3.6.1.4.1.9.9.23.1.2.1.1.4"
CDP_DEV_ID = "1.3.6.1.4.1.9.9.23.1.2.1.1.6"
CDP_DEV_PORT = "1.3.6.1.4.1.9.9.23.1.2.1.1.7"
CDP_PLATFORM = "1.3.6.1.4.1.9.9.23.1.2.1.1.8"

# LLDP-MIB
LLDP_SYS_NAME = "1.0.8802.1.1.2.1.4.1.1.9"
LLDP_PORT_ID = "1.0.8802.1.1.2.1.4.1.1.7"
LLDP_PORT_DESC = "1.0.8802.1.1.2.1.4.1.1.8"
LLDP_SYS_DESC = "1.0.8802.1.1.2.1.4.1.1.10"

# Cisco IOS / IOS-XE Health MIBs
CISCO_CPU_5M = "1.3.6.1.4.1.9.9.109.1.1.1.1.8"
CISCO_MEM_USED = "1.3.6.1.4.1.9.9.48.1.1.1.5"
CISCO_MEM_FREE = "1.3.6.1.4.1.9.9.48.1.1.1.6"
CISCO_TEMP_DESCR = "1.3.6.1.4.1.9.9.13.1.3.1.2"
CISCO_TEMP_VAL = "1.3.6.1.4.1.9.9.13.1.3.1.3"
CISCO_TEMP_STATE = "1.3.6.1.4.1.9.9.13.1.3.1.6"
CISCO_FAN_DESCR = "1.3.6.1.4.1.9.9.13.1.4.1.2"
CISCO_FAN_STATE = "1.3.6.1.4.1.9.9.13.1.4.1.3"
CISCO_PSU_DESCR = "1.3.6.1.4.1.9.9.13.1.5.1.2"
CISCO_PSU_STATE = "1.3.6.1.4.1.9.9.13.1.5.1.3"
CISCO_STACK_STATE = "1.3.6.1.4.1.9.9.500.1.2.1.1.6"

# Cisco SMB / Catalyst 1300 (RADLAN) MIBs
RL_CPU_5M = "1.3.6.1.4.1.9.6.1.101.1.9.0"
RL_CPU_1M = "1.3.6.1.4.1.9.6.1.101.1.8.0"
RL_FAN_DESCR = "1.3.6.1.4.1.9.6.1.101.83.1.1.1.2"
RL_FAN_STATE = "1.3.6.1.4.1.9.6.1.101.83.1.1.1.3"
RL_PSU_DESCR = "1.3.6.1.4.1.9.6.1.101.83.1.2.1.2"
RL_PSU_STATE = "1.3.6.1.4.1.9.6.1.101.83.1.2.1.3"

ENV_STATE_MAP = {
    1: "normal",
    2: "warning",
    3: "critical",
    4: "shutdown",
    5: "notPresent",
    6: "notFunctioning",
}

STACK_STATE_MAP = {
    1: "waiting",
    2: "progressing",
    3: "added",
    4: "ready",
    5: "sdmMismatch",
    6: "verMismatch",
    7: "featureMismatch",
    8: "newMasterInit",
    9: "provisioned",
    10: "invalid",
    11: "removed",
}

ADMIN_STATUS_MAP = {1: "up", 2: "down", 3: "testing"}
OPER_STATUS_MAP = {1: "up", 2: "down", 3: "testing", 4: "unknown", 5: "dormant", 6: "notPresent", 7: "lowerLayerDown"}

AUTH_PROTO_MAP = {
    "MD5": usmHMACMD5AuthProtocol,
    "SHA": usmHMACSHAAuthProtocol,
    "SHA256": usmHMAC192SHA256AuthProtocol,
}
PRIV_PROTO_MAP = {
    "DES": usmDESPrivProtocol,
    "AES": usmAesCfb128Protocol,
    "AES256": usmAesCfb256Protocol,
}


def format_uptime(seconds: int) -> str:
    if seconds <= 0:
        return "-"
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    mins = rem // 60
    if days > 0:
        return f"{days} 天 {hours} 小時 {mins} 分"
    if hours > 0:
        return f"{hours} 小時 {mins} 分"
    return f"{mins} 分"


def _suffix(oid: str, base: str) -> str:
    prefix = base + "."
    return oid[len(prefix):] if oid.startswith(prefix) else oid


def _safe_int(val: Any, default: int = 0) -> int:
    try:
        return int(str(val).strip())
    except Exception:
        return default


def _decode_ip(val: Any) -> str:
    try:
        raw = bytes(val.asOctets())
        if len(raw) == 4:
            return str(ipaddress.IPv4Address(raw))
        if len(raw) == 16:
            return str(ipaddress.IPv6Address(raw))
    except Exception:
        pass
    txt = str(val).strip()
    return txt if txt.isprintable() else ""


def _clean_text(val: Any) -> str:
    txt = str(val).strip()
    if not txt:
        return ""
    printable_ratio = sum(1 for ch in txt if 32 <= ord(ch) <= 126 or ord(ch) >= 0x4E00) / len(txt)
    return txt if printable_ratio >= 0.8 else ""


def _extract_model_and_fw(sys_descr: str, model_hint: str) -> tuple[str, str]:
    model = model_hint
    fw = ""
    if not model:
        m = re.search(r"\((C\d{4}[A-Z0-9-]*)\)", sys_descr)
        if m:
            model = m.group(1)
        elif "C3750E" in sys_descr:
            model = "WS-C3750X-48"
        elif "CAT3K_CAA" in sys_descr:
            model = "WS-C3850"
    m_fw = re.search(r"Version\s+([^\s,]+)", sys_descr, re.IGNORECASE)
    if m_fw:
        fw = m_fw.group(1)
    return model, fw


def _normalize_port_name(name: str) -> str:
    """將 GigabitEthernet1/0/45 / TenGigabitEthernet1/0/12 轉為標準短名比較用鍵值。"""
    s = name.strip().lower()
    s = s.replace("tengigabitethernet", "te")
    s = s.replace("gigabitethernet", "gi")
    s = s.replace("fastethernet", "fa")
    s = s.replace("port-channel", "po")
    return s


def _should_keep_interface(name: str) -> bool:
    """過濾內部虛擬與雜訊介面（保留實體埠、Port-Channel 與 SVI）。"""
    n = name.strip()
    if not n:
        return False
    low = n.lower()
    if low.startswith(("nu", "null", "lo", "span", "un", "uc", "cpu", "ap", "vt", "vlan-", "gi0/0", "oob", "bluetooth", "stack")):
        return False
    # Cisco C1300 會回傳 400 筆 (含大量未使用的 Vlan / ch / tunnel)
    if low.startswith(("gi", "te", "fa", "tw", "fo", "hu", "eth", "po", "port-channel", "vl", "vlan", "ch")):
        return True
    return False


def _is_svi(name: str) -> bool:
    low = name.strip().lower()
    return bool(re.match(r"^(vl|vlan)\s*\d+$", low))


def _is_port_channel(name: str) -> bool:
    low = name.strip().lower()
    return bool(re.match(r"^(po|port-channel|ch)\s*\d+$", low))


def parse_cisco_env_sensors(
    psu_states: dict[str, Any],
    psu_descrs: dict[str, Any],
    fan_states: dict[str, Any],
    fan_descrs: dict[str, Any],
    temp_vals: dict[str, Any] | None = None,
    temp_states: dict[str, Any] | None = None,
    temp_descrs: dict[str, Any] | None = None,
    stack_states: dict[str, Any] | None = None,
) -> list[HealthSensor]:
    """純函式：將 Cisco IOS 或 C1300 RADLAN 環境 OID 字典解析為標準化 HealthSensor 清單。"""
    sensors: list[HealthSensor] = []

    for sid, raw_st in sorted(psu_states.items()):
        code = _safe_int(raw_st)
        present = code != 5  # 5 = notPresent (空電源槽不視為故障；勿用文字 notexist，因 3750X 會含 RPS NotExist)
        st_text = ENV_STATE_MAP.get(code, f"state({code})")
        desc = str(psu_descrs.get(sid) or f"PSU {sid}").strip()
        sensors.append(HealthSensor("psu", sid, desc, code, st_text, present=present))

    for sid, raw_st in sorted(fan_states.items()):
        code = _safe_int(raw_st)
        present = code != 5
        st_text = ENV_STATE_MAP.get(code, f"state({code})")
        desc = str(fan_descrs.get(sid) or f"Fan {sid}").strip()
        sensors.append(HealthSensor("fan", sid, desc, code, st_text, present=present))

    for sid, raw_val in sorted((temp_vals or {}).items()):
        val = float(_safe_int(raw_val))
        code = _safe_int((temp_states or {}).get(sid, 1), 1)
        desc = str((temp_descrs or {}).get(sid) or f"Temp Sensor {sid}").strip()
        sensors.append(HealthSensor("temp", sid, desc, code, ENV_STATE_MAP.get(code, f"state({code})"), value=val, unit="°C", present=True))

    for sid, raw_st in sorted((stack_states or {}).items()):
        code = _safe_int(raw_st)
        sensors.append(HealthSensor("stack", sid, f"Switch Member {sid}", code, STACK_STATE_MAP.get(code, f"state({code})"), present=True))

    return sensors


def compute_counter_deltas(
    prev_state: dict[str, Any] | None,
    curr_ifaces: list[InterfaceInfo],
    elapsed_sec: float,
) -> tuple[dict[str, Any], list[InterfaceInfo]]:
    """依前一次輪詢快照計算 64-bit/32-bit 流量 Mbps、使用率與錯誤/丟包增量，並偵測 Flapping。"""
    prev_ifaces: dict[str, dict[str, Any]] = (prev_state or {}).get("interfaces") or {}
    new_state_ifaces: dict[str, dict[str, Any]] = {}

    for iface in curr_ifaces:
        key = str(iface.if_index)
        prev = prev_ifaces.get(key)
        flaps = int(prev.get("flap_count", 0)) if prev else 0
        last_chg = str(prev.get("last_change_at", "")) if prev else ""

        if prev and elapsed_sec >= 1.0:
            prev_in = int(prev.get("in_octets", 0))
            prev_out = int(prev.get("out_octets", 0))
            d_in = iface.in_octets - prev_in
            d_out = iface.out_octets - prev_out
            # 防止設備重開機或 32-bit counter wrap 出現負值爆表
            if 0 <= d_in < (elapsed_sec * 100_000_000_000 / 8):
                iface.in_mbps = round((d_in * 8) / elapsed_sec / 1_000_000, 3)
            if 0 <= d_out < (elapsed_sec * 100_000_000_000 / 8):
                iface.out_mbps = round((d_out * 8) / elapsed_sec / 1_000_000, 3)
            if iface.speed_mbps > 0:
                iface.util_pct = round(min(100.0, max(iface.in_mbps, iface.out_mbps) / iface.speed_mbps * 100.0), 2)

            d_ie = iface.in_errors - int(prev.get("in_errors", 0))
            d_oe = iface.out_errors - int(prev.get("out_errors", 0))
            d_id = iface.in_discards - int(prev.get("in_discards", 0))
            d_od = iface.out_discards - int(prev.get("out_discards", 0))
            iface.in_error_delta = d_ie if d_ie > 0 else 0
            iface.out_error_delta = d_oe if d_oe > 0 else 0
            iface.in_discard_delta = d_id if d_id > 0 else 0
            iface.out_discard_delta = d_od if d_od > 0 else 0

            if prev.get("oper_status") in ("up", "down") and iface.oper_status in ("up", "down") and prev.get("oper_status") != iface.oper_status:
                flaps += 1
                last_chg = utc_now_iso()

        iface.flap_count = flaps
        iface.last_change_at = last_chg
        new_state_ifaces[key] = {
            "in_octets": iface.in_octets,
            "out_octets": iface.out_octets,
            "in_errors": iface.in_errors,
            "out_errors": iface.out_errors,
            "in_discards": iface.in_discards,
            "out_discards": iface.out_discards,
            "oper_status": iface.oper_status,
            "flap_count": flaps,
            "last_change_at": last_chg,
        }

    return {"interfaces": new_state_ifaces, "ts": time.monotonic()}, curr_ifaces


def build_port_channels(
    cfg: SwitchTargetConfig,
    interfaces: list[InterfaceInfo],
    if_stack_entries: list[str],
) -> list[PortChannelInfo]:
    """結合 config 預期成員與 ifStackStatus 動態偵測結果建立 Port-Channel 清單。"""
    by_norm = {_normalize_port_name(i.name): i for i in interfaces}
    by_idx = {str(i.if_index): i for i in interfaces}

    # 解析 ifStackStatus: "<higher_ifIndex>.<lower_ifIndex>"
    stack_members: dict[str, list[str]] = {}
    for suffix in if_stack_entries:
        parts = suffix.split(".")
        if len(parts) == 2:
            higher, lower = parts
            h_if = by_idx.get(higher)
            l_if = by_idx.get(lower)
            if h_if and l_if and _is_port_channel(h_if.name) and not _is_svi(l_if.name):
                stack_members.setdefault(h_if.name, []).append(l_if.name)

    exp_map = {_normalize_port_name(pc.name): pc for pc in cfg.port_channels}
    po_ifaces = [i for i in interfaces if _is_port_channel(i.name)]
    result: list[PortChannelInfo] = []

    for po in sorted(po_ifaces, key=lambda x: x.name):
        exp = exp_map.get(_normalize_port_name(po.name))
        members = sorted(set(stack_members.get(po.name) or (exp.members if exp else [])))
        # 跳過未建立的空 Port-Channel（例如 Cisco C1300 預設會有 Po1~Po8 為 notPresent）
        if not exp and not members and po.oper_status in ("notPresent", "unknown"):
            continue
        up_m = []
        down_m = []
        for m in members:
            mi = by_norm.get(_normalize_port_name(m))
            if mi and mi.oper_status == "up":
                up_m.append(mi.name)
            else:
                down_m.append(m)
        expected_cnt = exp.expected_members if exp else len(members)
        result.append(
            PortChannelInfo(
                name=po.name,
                if_index=po.if_index,
                oper_status=po.oper_status,
                speed_mbps=po.speed_mbps,
                expected_members=expected_cnt,
                members=members,
                up_members=up_m,
                down_members=down_m,
                in_mbps=po.in_mbps,
                out_mbps=po.out_mbps,
                note=exp.note if exp else "",
            )
        )
    return result


class NetworkCollector:
    """多台交換器 SNMPv2c/v3 + ICMP 併發唯讀採集器。"""

    def __init__(self, targets: list[SwitchTargetConfig], timeout_seconds: int = 3, retries: int = 1) -> None:
        self.targets = targets
        self.timeout_seconds = timeout_seconds
        self.retries = retries
        self._prev_counters: dict[str, dict[str, Any]] = {}

    def _build_credentials(self, cfg: SwitchTargetConfig) -> CommunityData | UsmUserData:
        if cfg.snmp_version == "3" and cfg.v3_user:
            auth_p = AUTH_PROTO_MAP.get(cfg.v3_auth_protocol.upper(), usmHMACSHAAuthProtocol)
            priv_p = PRIV_PROTO_MAP.get(cfg.v3_priv_protocol.upper(), usmAesCfb128Protocol)
            return UsmUserData(
                cfg.v3_user,
                authKey=cfg.v3_auth_key or None,
                privKey=cfg.v3_priv_key or None,
                authProtocol=auth_p,
                privProtocol=priv_p,
            )
        return CommunityData(cfg.snmp_community, mpModel=1)

    async def _walk(self, engine: SnmpEngine, creds: Any, tr: UdpTransportTarget, base_oid: str, max_items: int = 500) -> dict[str, Any]:
        out: dict[str, Any] = {}
        try:
            async for ei, es, _, vbs in bulk_walk_cmd(
                engine, creds, tr, ContextData(), 0, 25, ObjectType(ObjectIdentity(base_oid)), lexicographicMode=False
            ):
                if ei or es:
                    break
                for oid_obj, val in vbs:
                    out[_suffix(str(oid_obj), base_oid)] = val
                    if len(out) >= max_items:
                        return out
        except Exception as exc:
            logger.debug("SNMP walk %s 略過: %s", base_oid, exc)
        return out

    async def _get(self, engine: SnmpEngine, creds: Any, tr: UdpTransportTarget, oids: list[str]) -> list[Any] | None:
        try:
            ei, es, _, vbs = await get_cmd(
                engine, creds, tr, ContextData(), *[ObjectType(ObjectIdentity(o)) for o in oids]
            )
            if ei or es:
                return None
            return [vb[1] for vb in vbs]
        except Exception:
            return None

    async def collect_one(self, cfg: SwitchTargetConfig) -> SwitchStatus:
        st = SwitchStatus(
            ip=cfg.ip,
            name=cfg.name,
            model=cfg.model_hint,
            role=cfg.role,
            vendor_profile=cfg.vendor_profile,
            monitor_mode=cfg.monitor_mode,
            note=cfg.note,
            last_poll_at=utc_now_iso(),
        )

        # 1. ICMP 存活與延遲檢查（同時提供 RTT 與斷線判別）
        icmp_ok, rtt = await icmp_ping(cfg.ip, timeout_seconds=max(1, min(3, self.timeout_seconds)))
        st.icmp_ok = icmp_ok
        st.icmp_rtt_ms = rtt

        if cfg.monitor_mode == "icmp":
            st.reachable = icmp_ok
            st.overall_health = "ok" if icmp_ok else "critical"
            if not icmp_ok:
                st.error = "ICMP Ping 無回應（設備尚未開通 SNMP，目前僅執行存活監控）"
                st.issues.append("ICMP Ping 逾時")
            return st

        if not cfg.snmp_community and cfg.snmp_version != "3":
            st.reachable = icmp_ok
            st.error = f"未設定 SNMP Community（環境變數 {cfg.snmp_community_env}）"
            st.overall_health = "warning" if icmp_ok else "critical"
            return st

        engine = SnmpEngine()
        creds = self._build_credentials(cfg)
        try:
            tr = await UdpTransportTarget.create((cfg.ip, cfg.snmp_port), timeout=self.timeout_seconds, retries=self.retries)
            scalars = await self._get(engine, creds, tr, [OID_SYS_DESCR, OID_SYS_OBJ_ID, OID_SYS_UPTIME, OID_SYS_NAME])
            if not scalars:
                st.reachable = icmp_ok
                st.snmp_ok = False
                st.error = "SNMP 查詢逾時或拒絕回應"
                st.overall_health = "critical"
                st.issues.append(st.error)
                return st

            st.reachable = True
            st.snmp_ok = True
            st.sys_descr = str(scalars[0]).strip()
            st.sys_name = str(scalars[3]).strip()
            ticks = _safe_int(scalars[2])
            st.uptime_seconds = ticks // 100
            st.uptime_text = format_uptime(st.uptime_seconds)
            st.model, st.firmware = _extract_model_and_fw(st.sys_descr, cfg.model_hint)

            # 2. IF-MIB 介面與流量
            if_names = {k: str(v).strip() for k, v in (await self._walk(engine, creds, tr, IF_NAME, 500)).items()}
            if not if_names:
                if_names = {k: str(v).strip() for k, v in (await self._walk(engine, creds, tr, IF_DESCR, 500)).items()}
            if_alias = {k: str(v).strip() for k, v in (await self._walk(engine, creds, tr, IF_ALIAS, 500)).items()}
            if_admin = {k: _safe_int(v) for k, v in (await self._walk(engine, creds, tr, IF_ADMIN, 500)).items()}
            if_oper = {k: _safe_int(v) for k, v in (await self._walk(engine, creds, tr, IF_OPER, 500)).items()}
            if_hspd = {k: _safe_int(v) for k, v in (await self._walk(engine, creds, tr, IF_HIGH_SPEED, 500)).items()}
            if_spd = {k: _safe_int(v) for k, v in (await self._walk(engine, creds, tr, IF_SPEED, 500)).items()}
            hc_in = {k: _safe_int(v) for k, v in (await self._walk(engine, creds, tr, IF_HC_IN, 500)).items()}
            hc_out = {k: _safe_int(v) for k, v in (await self._walk(engine, creds, tr, IF_HC_OUT, 500)).items()}
            in32 = {} if hc_in else {k: _safe_int(v) for k, v in (await self._walk(engine, creds, tr, IF_IN_OCT32, 500)).items()}
            out32 = {} if hc_out else {k: _safe_int(v) for k, v in (await self._walk(engine, creds, tr, IF_OUT_OCT32, 500)).items()}
            in_err = {k: _safe_int(v) for k, v in (await self._walk(engine, creds, tr, IF_IN_ERR, 500)).items()}
            out_err = {k: _safe_int(v) for k, v in (await self._walk(engine, creds, tr, IF_OUT_ERR, 500)).items()}
            in_disc = {k: _safe_int(v) for k, v in (await self._walk(engine, creds, tr, IF_IN_DISC, 500)).items()}
            out_disc = {k: _safe_int(v) for k, v in (await self._walk(engine, creds, tr, IF_OUT_DISC, 500)).items()}

            crit_set = {_normalize_port_name(p) for p in cfg.critical_ports}
            uplink_set = {_normalize_port_name(p) for p in cfg.uplink_ports}
            label_map = {_normalize_port_name(k): v for k, v in cfg.port_labels.items()}

            ifaces: list[InterfaceInfo] = []
            svis: list[InterfaceInfo] = []
            for idx_s, name in if_names.items():
                if not _should_keep_interface(name):
                    continue
                idx = _safe_int(idx_s)
                norm = _normalize_port_name(name)
                spd_mbps = if_hspd.get(idx_s, 0) or (if_spd.get(idx_s, 0) // 1_000_000)
                is_svi = _is_svi(name)
                is_po = _is_port_channel(name)
                oper_s = OPER_STATUS_MAP.get(if_oper.get(idx_s, 0), "unknown")
                # Cisco C1300 會回傳大量未安裝/虛擬的 notPresent 介面 (包含未建立的 Po1~Po8 / Vlan)
                if oper_s == "notPresent" and not is_svi:
                    continue
                is_up = norm in uplink_set
                is_cr = norm in crit_set or is_up or is_po
                role = "svi" if is_svi else ("port-channel" if is_po else ("uplink" if is_up else ("critical" if is_cr else "access")))
                info = InterfaceInfo(
                    if_index=idx,
                    name=name,
                    descr=name,
                    alias=if_alias.get(idx_s, "") or label_map.get(norm, ""),
                    admin_status=ADMIN_STATUS_MAP.get(if_admin.get(idx_s, 0), "unknown"),
                    oper_status=oper_s,
                    speed_mbps=spd_mbps,
                    in_octets=hc_in.get(idx_s, in32.get(idx_s, 0)),
                    out_octets=hc_out.get(idx_s, out32.get(idx_s, 0)),
                    in_errors=in_err.get(idx_s, 0),
                    out_errors=out_err.get(idx_s, 0),
                    in_discards=in_disc.get(idx_s, 0),
                    out_discards=out_disc.get(idx_s, 0),
                    is_critical=is_cr,
                    is_uplink=is_up,
                    port_role=role,
                )
                if is_svi:
                    svis.append(info)
                else:
                    ifaces.append(info)

            # 3. 計算速率、錯誤增量與 Flapping
            prev = self._prev_counters.get(cfg.ip)
            elapsed = (time.monotonic() - float(prev["ts"])) if prev else 0.0
            new_state, ifaces = compute_counter_deltas(prev, ifaces, elapsed)
            self._prev_counters[cfg.ip] = new_state

            # 排序：關鍵/Port-Channel 優先，再依名稱
            ifaces.sort(key=lambda x: (0 if x.is_uplink else 1 if x.is_critical else 2, x.if_index))
            svis.sort(key=lambda x: x.if_index)
            st.interfaces = ifaces
            st.svi_list = svis
            phys = [i for i in ifaces if not _is_port_channel(i.name)]
            st.total_ports = len(phys)
            st.up_ports = sum(1 for i in phys if i.oper_status == "up")
            st.down_ports = st.total_ports - st.up_ports

            # 4. Port-Channel 成員動態解析
            stack_status = await self._walk(engine, creds, tr, IF_STACK_STATUS, 300)
            st.port_channels = build_port_channels(cfg, ifaces, list(stack_status.keys()))

            # 5. CDP / LLDP 鄰居探索
            cdev = await self._walk(engine, creds, tr, CDP_DEV_ID, 150)
            caddr = await self._walk(engine, creds, tr, CDP_ADDR, 150)
            cport = await self._walk(engine, creds, tr, CDP_DEV_PORT, 150)
            cplat = await self._walk(engine, creds, tr, CDP_PLATFORM, 150)
            neighbors: list[NeighborLink] = []
            seen_nb: set[tuple[str, str, str]] = set()
            if_norm_map = {_normalize_port_name(i.name): i for i in ifaces}
            for k, dev_v in sorted(cdev.items()):
                local_idx = k.split(".")[0]
                local_name = if_names.get(local_idx, f"if{local_idx}")
                rem_dev = _clean_text(dev_v) or str(dev_v).strip()
                rem_ip = _decode_ip(caddr[k]) if k in caddr else ""
                rem_port = _clean_text(cport[k]) if k in cport else ""
                rem_plat = _clean_text(cplat[k]) if k in cplat else ""
                nb_key = (local_name, rem_dev, rem_port)
                if nb_key not in seen_nb:
                    seen_nb.add(nb_key)
                    neighbors.append(NeighborLink("cdp", local_name, rem_dev, rem_ip, rem_port, rem_plat))
                    li = if_norm_map.get(_normalize_port_name(local_name))
                    if li:
                        li.neighbor_label = f"{rem_dev} ({rem_port})" if rem_port else rem_dev

            if not neighbors:
                # 若無 CDP 才嘗試 LLDP（過濾非列印字元雜訊）
                lname = await self._walk(engine, creds, tr, LLDP_SYS_NAME, 100)
                lpid = await self._walk(engine, creds, tr, LLDP_PORT_ID, 100)
                lplat = await self._walk(engine, creds, tr, LLDP_SYS_DESC, 100)
                for k, v in sorted(lname.items()):
                    rem_dev = _clean_text(v)
                    if not rem_dev:
                        continue
                    parts = k.split(".")
                    local_idx = parts[1] if len(parts) >= 2 else parts[0]
                    local_name = if_names.get(local_idx, f"if{local_idx}")
                    neighbors.append(
                        NeighborLink("lldp", local_name, rem_dev, "", _clean_text(lpid.get(k, "")), _clean_text(lplat.get(k, "")))
                    )
            st.neighbors = neighbors

            # 6. 依廠牌 Profile 採集硬體健康（CPU / 記憶體 / PSU / 風扇 / 溫度 / Stack）
            if cfg.vendor_profile == "cisco_smb":
                cpu_res = await self._get(engine, creds, tr, [RL_CPU_5M, RL_CPU_1M])
                if cpu_res:
                    c5 = _safe_int(cpu_res[0], -1)
                    c1 = _safe_int(cpu_res[1], -1)
                    if 0 <= c5 <= 100:
                        st.cpu_pct = float(c5)
                    elif 0 <= c1 <= 100:
                        st.cpu_pct = float(c1)
                psu_st = await self._walk(engine, creds, tr, RL_PSU_STATE, 20)
                psu_ds = await self._walk(engine, creds, tr, RL_PSU_DESCR, 20)
                fan_st = await self._walk(engine, creds, tr, RL_FAN_STATE, 20)
                fan_ds = await self._walk(engine, creds, tr, RL_FAN_DESCR, 20)
                st.sensors = parse_cisco_env_sensors(psu_st, psu_ds, fan_st, fan_ds)
            else:
                # Cisco IOS / IOS-XE (3850 / 3750X / 9200L)
                cpus = await self._walk(engine, creds, tr, CISCO_CPU_5M, 16)
                if cpus:
                    vals = [_safe_int(v, -1) for v in cpus.values() if 0 <= _safe_int(v, -1) <= 100]
                    if vals:
                        st.cpu_pct = float(max(vals))
                mem_u = await self._walk(engine, creds, tr, CISCO_MEM_USED, 16)
                mem_f = await self._walk(engine, creds, tr, CISCO_MEM_FREE, 16)
                if mem_u and mem_f:
                    # 取第 1 筆主要 Processor Memory Pool
                    first_k = sorted(mem_u.keys(), key=lambda x: _safe_int(x))[0]
                    used_b = _safe_int(mem_u.get(first_k, 0))
                    free_b = _safe_int(mem_f.get(first_k, 0))
                    total_b = used_b + free_b
                    if total_b > 0:
                        st.mem_used_mb = round(used_b / 1048576, 1)
                        st.mem_free_mb = round(free_b / 1048576, 1)
                        st.mem_pct = round(used_b / total_b * 100.0, 1)
                psu_st = await self._walk(engine, creds, tr, CISCO_PSU_STATE, 20)
                psu_ds = await self._walk(engine, creds, tr, CISCO_PSU_DESCR, 20)
                fan_st = await self._walk(engine, creds, tr, CISCO_FAN_STATE, 20)
                fan_ds = await self._walk(engine, creds, tr, CISCO_FAN_DESCR, 20)
                tmp_v = await self._walk(engine, creds, tr, CISCO_TEMP_VAL, 20)
                tmp_st = await self._walk(engine, creds, tr, CISCO_TEMP_STATE, 20)
                tmp_ds = await self._walk(engine, creds, tr, CISCO_TEMP_DESCR, 20)
                stk_st = await self._walk(engine, creds, tr, CISCO_STACK_STATE, 16)
                st.sensors = parse_cisco_env_sensors(psu_st, psu_ds, fan_st, fan_ds, tmp_v, tmp_st, tmp_ds, stk_st)
                temps = [s.value for s in st.sensors if s.sensor_type == "temp" and s.value is not None]
                if temps:
                    st.max_temp_c = max(temps)

            st.overall_health = "ok"
            return st
        except Exception as exc:
            st.reachable = icmp_ok
            st.snmp_ok = False
            st.error = f"採集例外: {exc}"
            st.overall_health = "critical"
            st.issues.append(st.error)
            return st
        finally:
            engine.close_dispatcher()

    async def collect_all(self) -> list[SwitchStatus]:
        return list(await asyncio.gather(*(self.collect_one(cfg) for cfg in self.targets)))
