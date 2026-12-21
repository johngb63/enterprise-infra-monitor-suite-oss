"""Cisco ASA 5525-X VPN 相關 Syslog 解析器。

支援常見且關鍵的 ASA VPN Syslog ID：
- 113039: AnyConnect parent session started（登入成功 + 來源 IP）
- 113019: VPN session disconnected（斷線統計：來源 IP、時長、TX/RX、原因）
- 113015 / 113005 / 113006: AAA 認證拒絕／鎖定（抓暴力破解來源 IP）
- 113004 / 113012: AAA 認證成功（外部 AAA / 本地資料庫）
- 722022 / 722023 / 722051: AnyConnect SVC Tunnel 建立與配發 IP
- 716001 / 716002: WebVPN session started / terminated
- 713041 / 713120 / 713050 / 713259 / 713902 / 750006 / 750007 / 751011: IKEv1/IKEv2 L2L & RA SA 事件
"""

from __future__ import annotations

import re

from app.models import SyslogEvent, utc_now_iso

_ASA_HEADER_RE = re.compile(r"%ASA-(?:[a-zA-Z]+-)?(\d)-(\d{6}):\s*(.+)")
_IPV4_RE = r"(?:\d{1,3}\.){3}\d{1,3}"


def parse_asa_syslog(raw_message: str, source_device_ip: str = "") -> SyslogEvent | None:
    """解析單筆 ASA Syslog；若非 VPN 相關訊息則回傳 None。"""
    if not raw_message:
        return None

    m = _ASA_HEADER_RE.search(raw_message)
    if not m:
        return None

    level = int(m.group(1))
    msg_id = m.group(2)
    body = m.group(3).strip()

    ev = SyslogEvent(
        timestamp=utc_now_iso(),
        source_device_ip=source_device_ip,
        asa_msg_id=msg_id,
        severity="critical" if level <= 3 else ("warning" if level == 4 else "info"),
        raw_message=raw_message.strip(),
    )

    # 1) 113039: Group <Grp> User <user> IP <pub_ip> AnyConnect parent session started.
    if msg_id == "113039":
        ev.event_type = "login_success"
        ev.severity = "info"
        mm = re.search(rf"Group\s+<([^>]+)>\s+User\s+<([^>]+)>\s+IP\s+<({_IPV4_RE})>", body)
        if mm:
            ev.tunnel_group, ev.username, ev.source_ip = mm.group(1), mm.group(2), mm.group(3)
        ev.reason = "AnyConnect session started"
        return ev

    # 2) 113019: Group = <Grp>, Username = <user>, IP = <pub_ip>, Session disconnected. ...
    if msg_id == "113019":
        ev.event_type = "disconnect"
        ev.severity = "info"
        for field_name, pat in [
            ("tunnel_group", r"Group\s*=\s*([^,]+)"),
            ("username", r"Username\s*=\s*([^,]+)"),
            ("source_ip", rf"IP\s*=\s*({_IPV4_RE})"),
            ("duration", r"Duration:\s*([^,]+)"),
            ("reason", r"Reason:\s*(.+)$"),
        ]:
            mm = re.search(pat, body)
            if mm:
                setattr(ev, field_name, mm.group(1).strip())
        tx_m = re.search(r"Bytes xmt:\s*(\d+)", body)
        rx_m = re.search(r"Bytes rcv:\s*(\d+)", body)
        if tx_m:
            ev.bytes_tx = int(tx_m.group(1))
        if rx_m:
            ev.bytes_rx = int(rx_m.group(1))
        return ev

    # 3) 113015 / 113005 / 113006: 真正的 AAA 認證失敗／帳號鎖定
    if msg_id in {"113015", "113005", "113006"}:
        ev.event_type = "auth_failure"
        ev.severity = "warning"
        u_m = re.search(r"user\s*=\s*([^:\s,]+)", body, re.IGNORECASE)
        ip_m = re.search(rf"user IP\s*=\s*({_IPV4_RE})", body, re.IGNORECASE)
        r_m = re.search(r"reason\s*=\s*([^:]+)", body, re.IGNORECASE)
        if u_m:
            ev.username = u_m.group(1).strip()
        if ip_m:
            ev.source_ip = ip_m.group(1).strip()
        if r_m:
            ev.reason = r_m.group(1).strip()
        return ev

    # 4) 113004 / 113012: AAA 認證成功（僅記錄帶 user IP 的 VPN 認證，略過無 IP 的管理 SSH 輪詢登入與 113008）
    if msg_id in {"113004", "113012"}:
        ip_m = re.search(rf"user IP\s*=\s*({_IPV4_RE})", body, re.IGNORECASE)
        if not ip_m:
            return None
        ev.event_type = "login_success"
        ev.severity = "info"
        u_m = re.search(r"user\s*=\s*([^:\s,]+)", body, re.IGNORECASE)
        if u_m:
            ev.username = u_m.group(1).strip()
        ev.source_ip = ip_m.group(1).strip()
        ev.reason = "AAA local authentication successful" if msg_id == "113012" else "AAA authentication successful"
        return ev

    # 5) 722022 / 722023 / 722051: AnyConnect SVC Tunnel 與配發 IP
    if msg_id in {"722022", "722023", "722051"}:
        ev.event_type = "tunnel_up" if msg_id in {"722022", "722051"} else "disconnect"
        ev.severity = "info"
        mm = re.search(rf"Group\s+<([^>]+)>\s+User\s+<([^>]+)>\s+IP\s+<({_IPV4_RE})>", body)
        if mm:
            ev.tunnel_group, ev.username, ev.source_ip = mm.group(1), mm.group(2), mm.group(3)
        assigned_m = re.search(rf"IPv4 Address\s+<({_IPV4_RE})>", body, re.IGNORECASE)
        if assigned_m:
            ev.assigned_ip = assigned_m.group(1)
        ev.reason = body[:140]
        return ev

    # 6) 716001 / 716002: WebVPN
    if msg_id in {"716001", "716002"}:
        ev.event_type = "login_success" if msg_id == "716001" else "disconnect"
        ev.severity = "info"
        mm = re.search(rf"Group\s+<([^>]+)>\s+User\s+<([^>]+)>\s+IP\s+<({_IPV4_RE})>", body)
        if mm:
            ev.tunnel_group, ev.username, ev.source_ip = mm.group(1), mm.group(2), mm.group(3)
        ev.reason = "WebVPN started" if msg_id == "716001" else "WebVPN terminated"
        return ev

    # 7) IKEv1 / IKEv2 SA 建立、刪除、失敗（涵蓋 Site-to-Site L2L 與 IPsec RA）
    ike_up_ids = {"713041", "713120", "750006"}
    ike_down_ids = {"713050", "713259", "750007"}
    ike_fail_ids = {"713902", "713903", "751011", "750003"}

    if msg_id in (ike_up_ids | ike_down_ids | ike_fail_ids):
        body_low = body.lower()
        if msg_id in ike_up_ids:
            # 713041 明確標示 Rekeying Phase 1/2，或 713120 後續 Phase 2 重協商 (msgid != 00000001) 皆歸類為 ike_rekey
            msgid_m = re.search(r"msgid=([0-9a-fA-F]+)", body_low)
            is_phase2_rekey = (
                msg_id == "713120"
                and "phase 2 completed" in body_low
                and msgid_m is not None
                and int(msgid_m.group(1), 16) > 1
            )
            if "rekeying" in body_low or "rekey" in body_low or is_phase2_rekey:
                ev.event_type = "ike_rekey"
            else:
                ev.event_type = "tunnel_up"
            ev.severity = "info"
        elif msg_id in ike_down_ids:
            ev.event_type = "tunnel_down"
            ev.severity = "warning"
        else:
            # 區分全網掃描器的殘缺/無效明文探測封包（非真實 IKE 協商失敗或密碼猜測）
            if (
                "runt isakmp packet discarded" in body_low
                or "clear text main mode packet with invalid payloads" in body_low
            ):
                ev.event_type = "ike_probe"
                ev.severity = "info"
            else:
                ev.event_type = "ike_failure"
                ev.severity = "warning"

        grp_m = re.search(r"Group\s*=\s*([^,\s]+)", body)
        usr_m = re.search(r"Username\s*=\s*([^,\s]+)", body)
        ip_m = re.search(rf"(?:IP\s*=\s*|Remote:({_IPV4_RE})|Peer\s+({_IPV4_RE}))", body)
        if grp_m:
            ev.tunnel_group = grp_m.group(1).strip()
        if usr_m:
            ev.username = usr_m.group(1).strip()
        if ip_m:
            # 取有值的群組或直接再抽 IPv4
            ip_val = re.search(_IPV4_RE, ip_m.group(0))
            if ip_val:
                ev.source_ip = ip_val.group(0)
        if not ev.source_ip:
            any_ip = re.search(_IPV4_RE, body)
            if any_ip:
                ev.source_ip = any_ip.group(0)
        ev.reason = body[:160]
        return ev

    # 其他非 VPN 關鍵訊息略過
    return None
