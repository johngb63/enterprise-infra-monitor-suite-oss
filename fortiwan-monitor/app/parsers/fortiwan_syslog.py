"""FortiWAN Syslog 訊息解析器。

支援 FortiWAN 標準格式：
  {TIMESTAMP} {LOG_TYPE} {LOG_CONTENT}
涵蓋類型：
- FW  : 防火牆規則命中（ACTION=ACCEPT|DENY, 5-tuple, TOTLEN）
- NAT : NAT / VIP 轉換紀錄（5-tuple, NEW_SRC）
- AR  : Auto & Persistent Routing 選路（AR=<widx|NONE>, TOTLEN）
- VS  : Virtual Server 負載平衡紀錄
- BM  : Bandwidth Management 頻寬管理事件
- CL  : Connection Limit 連線數上限觸發
- SYS : 系統事件（WAN Link Failover / Recovery、Health Check、Admin 登入/設定異動）
"""

from __future__ import annotations

import re
from typing import Optional

from app.models import SyslogEvent, utc_now_iso

# 協定編號對應表
PROTO_NUM_MAP: dict[str, str] = {
    "1": "ICMP",
    "6": "TCP",
    "17": "UDP",
    "47": "GRE",
    "50": "ESP",
    "51": "AH",
    "58": "ICMPv6",
}

# 去除標準 RFC3164/5424 Syslog PRI 前綴 <134>
PRI_RE = re.compile(r"^<\d+>")
FORTIWAN_TYPE_RE = re.compile(
    r"\b(?P<log_type>FW|NAT|AR|VS|BM|CL|CR|MH|BL|DIP|IPMAC|TR|SYS|SLB|IPSEC)\b\s+(?P<body>.+)$"
)

# 格式 A：FortiWAN tcpdump 風格 5-tuple：PROTO=6 SRC=1.2.3.4.51234 DST=203.0.113.186.443
KV_PROTO_RE = re.compile(r"\bPROTO=([A-Za-z0-9]+)", re.IGNORECASE)
KV_SRC_DOT_RE = re.compile(r"\bSRC=(\d{1,3}(?:\.\d{1,3}){3})(?:[.:](\d+))?", re.IGNORECASE)
KV_DST_DOT_RE = re.compile(r"\bDST=(\d{1,3}(?:\.\d{1,3}){3})(?:[.:](\d+))?", re.IGNORECASE)
KV_SPT_RE = re.compile(r"\b(?:SPT|SPORT)=(\d+)", re.IGNORECASE)
KV_DPT_RE = re.compile(r"\b(?:DPT|DPORT)=(\d+)", re.IGNORECASE)

# 格式 B：箭頭風格：TCP 1.2.3.4:51234 -> 203.0.113.186:443
ARROW_TUPLE_RE = re.compile(
    r"\b(?P<proto>TCP|UDP|ICMP|GRE|ESP)\s+"
    r"(?P<src>\d{1,3}(?:\.\d{1,3}){3})(?::(?P<spt>\d+))?\s*->\s*"
    r"(?P<dst>\d{1,3}(?:\.\d{1,3}){3})(?::(?P<dpt>\d+))?",
    re.IGNORECASE,
)

ACTION_RE = re.compile(r"\bACTION=([A-Za-z0-9_\-]+)", re.IGNORECASE)
NEW_SRC_RE = re.compile(r"\bNEW_SRC=(\d{1,3}(?:\.\d{1,3}){3})(?:[.:]\d+)?", re.IGNORECASE)
NEW_DST_RE = re.compile(r"\bNEW_DST=(\d{1,3}(?:\.\d{1,3}){3})(?:[.:]\d+)?", re.IGNORECASE)
# FortiWAN V4.01.1 實機 DNAT / SNAT 格式：DST ORG=203.0.113.180, NEW=192.168.10.222 或 SRC ORG=..., NEW=...
ORG_NEW_NAT_RE = re.compile(
    r"\b(?P<dir>DST|SRC)\s+ORG=(?P<org>\d{1,3}(?:\.\d{1,3}){3})(?:[.:](?P<org_port>\d+))?,\s*"
    r"NEW=(?P<new>\d{1,3}(?:\.\d{1,3}){3})(?:[.:](?P<new_port>\d+))?",
    re.IGNORECASE,
)
AR_VAL_RE = re.compile(r"\bAR=([A-Za-z0-9_\-]+)", re.IGNORECASE)
TOTLEN_RE = re.compile(r"\b(?:TOTLEN|LEN|BYTES)=(\d+)", re.IGNORECASE)
WAN_NUM_RE = re.compile(r"\bWAN\s*#?(\d+)\b", re.IGNORECASE)
GENERIC_IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


def _to_int(val: Optional[str]) -> Optional[int]:
    if not val:
        return None
    try:
        return int(val)
    except ValueError:
        return None


def _normalize_proto(raw_proto: str) -> str:
    up = raw_proto.strip().upper()
    return PROTO_NUM_MAP.get(up, up)


def parse_fortiwan_syslog(raw_line: str, device_ip: str = "") -> SyslogEvent:
    """解析單筆 FortiWAN Syslog 字串為結構化 SyslogEvent。"""
    cleaned = PRI_RE.sub("", raw_line.strip()).strip()
    event = SyslogEvent(
        received_at=utc_now_iso(),
        device_ip=device_ip,
        raw_line=raw_line.strip(),
        message=cleaned,
    )

    m_type = FORTIWAN_TYPE_RE.search(cleaned)
    body = cleaned
    if m_type:
        event.log_type = m_type.group("log_type").upper()
        body = m_type.group("body").strip()
        event.message = body

    # 0. FortiWAN V4.01.1 實機 NAT 簡短格式（DST ORG=<VIP>, NEW=<內部IP> / SRC ORG=<內部IP>, NEW=<公網IP>）
    m_org_nat = ORG_NEW_NAT_RE.search(cleaned)
    if m_org_nat and not m_type:
        direction = m_org_nat.group("dir").upper()
        event.log_type = "NAT"
        event.action = "DNAT" if direction == "DST" else "SNAT"
        event.severity = "info"
        if direction == "DST":
            event.dest_ip = m_org_nat.group("org")
            event.dest_port = _to_int(m_org_nat.group("org_port"))
        else:
            event.source_ip = m_org_nat.group("org")
            event.source_port = _to_int(m_org_nat.group("org_port"))
        event.translated_ip = m_org_nat.group("new")
        event.message = m_org_nat.group(0)
        return event

    # 1. 解析 5-tuple（優先比對 KV 格式，次比對箭頭格式）
    m_proto = KV_PROTO_RE.search(body)
    if m_proto:
        event.protocol = _normalize_proto(m_proto.group(1))

    m_src = KV_SRC_DOT_RE.search(body)
    if m_src:
        event.source_ip = m_src.group(1)
        event.source_port = _to_int(m_src.group(2))

    m_dst = KV_DST_DOT_RE.search(body)
    if m_dst:
        event.dest_ip = m_dst.group(1)
        event.dest_port = _to_int(m_dst.group(2))

    if event.source_port is None:
        m_spt = KV_SPT_RE.search(body)
        if m_spt:
            event.source_port = _to_int(m_spt.group(1))
    if event.dest_port is None:
        m_dpt = KV_DPT_RE.search(body)
        if m_dpt:
            event.dest_port = _to_int(m_dpt.group(1))

    if not event.source_ip:
        m_arrow = ARROW_TUPLE_RE.search(body)
        if m_arrow:
            event.protocol = _normalize_proto(m_arrow.group("proto"))
            event.source_ip = m_arrow.group("src")
            event.source_port = _to_int(m_arrow.group("spt"))
            event.dest_ip = m_arrow.group("dst")
            event.dest_port = _to_int(m_arrow.group("dpt"))

    # 2. 封包長度
    m_len = TOTLEN_RE.search(body)
    if m_len:
        event.packet_bytes = int(m_len.group(1))

    # 3. 依 Log Type 判讀動作與嚴重度
    upper_body = body.upper()

    if event.log_type == "FW":
        m_act = ACTION_RE.search(body)
        action = m_act.group(1).upper() if m_act else ("DENY" if "DENY" in upper_body or "DROP" in upper_body else "ACCEPT")
        event.action = action
        event.severity = "warning" if action in {"DENY", "DROP", "BLOCK", "REJECT"} else "info"
        return event

    if event.log_type == "NAT":
        event.action = "NAT"
        m_ns = NEW_SRC_RE.search(body)
        m_nd = NEW_DST_RE.search(body)
        if m_ns:
            event.translated_ip = m_ns.group(1)
        elif m_nd:
            event.translated_ip = m_nd.group(1)
        event.severity = "info"
        return event

    if event.log_type == "AR":
        m_ar = AR_VAL_RE.search(body)
        ar_val = m_ar.group(1).upper() if m_ar else ""
        event.wan_index = ar_val
        if ar_val == "NONE":
            event.action = "ROUTE_FAIL"
            event.severity = "critical"
        else:
            event.action = "ROUTE"
            event.severity = "info"
        return event

    if event.log_type in {"BM", "CL"}:
        event.action = "LIMIT_EXCEEDED"
        event.severity = "warning"
        return event

    if event.log_type in {"VS", "SLB"}:
        event.action = "VIRTUAL_SERVER"
        event.severity = "warning" if any(k in upper_body for k in ("FAIL", "DOWN", "TIMEOUT")) else "info"
        return event

    # 4. 系統 / 健康檢查 / 管理登入事件（包含未帶明確 Log Type 前綴的一般系統訊息）
    m_wan = WAN_NUM_RE.search(body)
    if m_wan:
        event.wan_index = m_wan.group(1)

    if any(k in upper_body for k in ("LINK DOWN", "WAN", "HEALTH")) and any(
        k in upper_body for k in ("FAIL", "FAILED", "DOWN", "LOST", "OFFLINE")
    ):
        event.log_type = "SYS"
        event.action = "WAN_FAIL"
        event.severity = "critical"
    elif any(k in upper_body for k in ("LINK UP", "RECOVER", "RECOVERY", "ONLINE", "OK")) and "WAN" in upper_body:
        event.log_type = "SYS"
        event.action = "WAN_RECOVERY"
        event.severity = "info"
    elif any(k in upper_body for k in ("LOGIN", "LOGOUT", "AUTH", "ADMIN", "CONFIG", "PASSWORD")):
        event.log_type = "SYS"
        if any(k in upper_body for k in ("FAIL", "INVALID", "DENIED", "ERROR")):
            event.action = "ADMIN_AUTH_FAIL"
            event.severity = "warning"
        else:
            event.action = "ADMIN"
            event.severity = "info"
        if not event.source_ip:
            m_ip = GENERIC_IP_RE.search(body)
            if m_ip:
                event.source_ip = m_ip.group(1)
    else:
        if not m_type:
            event.log_type = "SYS"
        event.action = "INFO"
        event.severity = "warning" if any(k in upper_body for k in ("ERR", "FAIL", "WARN", "CRIT")) else "info"

    return event
