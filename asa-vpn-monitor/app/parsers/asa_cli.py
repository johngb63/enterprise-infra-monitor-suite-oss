"""Cisco ASA 5525-X CLI 輸出解析器。

支援唯讀指令：
- show vpn-sessiondb summary
- show vpn-sessiondb detail anyconnect
- show vpn-sessiondb detail l2l
- show vpn-sessiondb detail ra-ikev1-ipsec
- show vpn-sessiondb detail ra-ikev2-ipsec
- show vpn-sessiondb detail webvpn
- show crypto ipsec sa
"""

from __future__ import annotations

import re
from typing import Iterable

from app.models import IpsecSaEntry, VpnSession, VpnSummaryItem, utc_now_iso

# 判斷是否為無作用中工作階段
_NO_SESSION_RE = re.compile(r"INFO:\s+There are presently no active sessions", re.IGNORECASE)

# 每個工作階段區塊起點：Username : xxx  Index : 123 或 Connection : 1.2.3.4  Index : 123
_BLOCK_START_RE = re.compile(
    r"^(Username|Connection)\s*:\s*(.+?)\s+Index\s*:\s*(\d+)\s*$",
    re.MULTILINE,
)

# 解析單行內多個 "Key : Value" 欄位（ASA 常用雙欄排版，欄間至少 2 個空白）
_KV_RE = re.compile(r"([A-Za-z0-9/ _\-\(\)\.]+?)\s*:\s*(.*?)(?=\s{2,}[A-Za-z0-9/ _\-\(\)\.]+\s*:|$)")


def _safe_int(val: str | None) -> int:
    if not val:
        return 0
    cleaned = re.sub(r"[^\d]", "", val)
    return int(cleaned) if cleaned else 0


def parse_vpn_summary(raw_output: str) -> list[VpnSummaryItem]:
    """解析 `show vpn-sessiondb summary` 輸出。"""
    items: list[VpnSummaryItem] = []
    if not raw_output:
        return items

    # 範例列（ASA 9.x 常見含冒號分隔或純空白分隔）：
    # AnyConnect Client            :      12 :       145 :        28 :         0
    # Site-to-Site VPN             :       4          18           5
    row_re = re.compile(
        r"^\s*([A-Za-z0-9 /\-\(\)]+?)\s*:\s*(\d+)\s*:?\s*(\d+)\s*:?\s*(\d+)(?:\s*:?\s*(\d+))?\s*$"
    )
    skip_labels = {"totals", "total active and inactive", "total cumulative", "device total vpn capacity", "device load"}

    for line in raw_output.splitlines():
        m = row_re.match(line)
        if not m:
            continue
        label = m.group(1).strip()
        if label.lower() in skip_labels:
            continue
        items.append(
            VpnSummaryItem(
                vpn_type=label,
                active=int(m.group(2)),
                cumulative=int(m.group(3)),
                peak_concurrent=int(m.group(4)),
                inactive=int(m.group(5)) if m.group(5) else 0,
            )
        )
    return items


def _extract_kv_pairs(line: str) -> list[tuple[str, str]]:
    """從單行文字抽取 Key/Value 對，處理 ASA 雙欄格式與特殊欄位（如 Login Time 含冒號）。"""
    stripped = line.strip()
    if not stripped or stripped.startswith("---") or stripped.startswith("==="):
        return []

    # 特殊處理 Login Time（值內含 HH:MM:SS 冒號，避免被切斷）
    if stripped.startswith("Login Time"):
        m = re.match(r"^Login Time\s*:\s*(.+)$", stripped)
        return [("Login Time", m.group(1).strip())] if m else []

    # 特殊處理 Encryption / Hashing（值內含 AnyConnect-Parent: (1)none 等冒號）
    if stripped.startswith("Encryption") or stripped.startswith("Hashing"):
        m = re.match(r"^(Encryption|Hashing)\s*:\s*(.+)$", stripped)
        return [(m.group(1), m.group(2).strip())] if m else []

    # 特殊處理 Client Ver / Client OS / Client Type
    if stripped.startswith(("Client Ver", "Client OS", "Client Type")):
        m = re.match(r"^(Client Ver|Client OS|Client Type)\s*:\s*(.+)$", stripped)
        return [(m.group(1), m.group(2).strip())] if m else []

    # 一般雙欄或單欄 Key : Value
    pairs: list[tuple[str, str]] = []
    # 先以「兩格以上空白 + 新 Key + 空白* + 冒號」切段
    parts = re.split(r"\s{2,}(?=[A-Za-z][A-Za-z0-9 /_\-\.]{1,25}\s*:)", stripped)
    for part in parts:
        if ":" not in part:
            continue
        k, v = part.split(":", 1)
        key = k.strip()
        val = v.strip()
        if key:
            pairs.append((key, val))
    return pairs


def parse_vpn_sessions_detail(raw_output: str, session_type: str) -> list[VpnSession]:
    """解析 `show vpn-sessiondb detail <type>` 完整輸出。"""
    if not raw_output or _NO_SESSION_RE.search(raw_output):
        return []

    matches = list(_BLOCK_START_RE.finditer(raw_output))
    if not matches:
        return []

    now = utc_now_iso()
    sessions: list[VpnSession] = []

    for idx, match in enumerate(matches):
        start = match.start()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(raw_output)
        block = raw_output[start:end]

        header_key = match.group(1).strip()
        header_val = match.group(2).strip()
        sess_index = match.group(3).strip()

        sess = VpnSession(
            session_type=session_type,
            username=header_val,
            session_index=sess_index,
            collected_at=now,
        )
        # L2L 的 Connection 欄位通常直接就是對端公網 IP
        if header_key == "Connection":
            sess.public_ip = header_val

        in_sub_section = False
        for line in block.splitlines()[1:]:
            raw_line = line.rstrip()
            if not raw_line.strip():
                continue

            # 偵測子區塊標題（如 "AnyConnect-Parent Tunnels: 1", "SSL-Tunnel:", "IKEv2 Tunnels: 1"）
            if re.match(r"^(AnyConnect-Parent|SSL-Tunnel|DTLS-Tunnel|IKEv1|IKEv2|IPsec|Clientless)\b", raw_line.strip()):
                in_sub_section = True
                continue

            for key, val in _extract_kv_pairs(raw_line):
                kl = key.lower()
                if kl == "assigned ip" and not sess.assigned_ip:
                    sess.assigned_ip = val
                elif kl in {"public ip", "ip addr"} and (not sess.public_ip or not in_sub_section):
                    sess.public_ip = val
                elif kl == "protocol" and not sess.protocol:
                    sess.protocol = val
                elif kl == "license" and not sess.license:
                    sess.license = val
                elif kl == "encryption" and not sess.encryption:
                    sess.encryption = val
                elif kl == "hashing" and not sess.hashing:
                    sess.hashing = val
                elif kl == "bytes tx" and not in_sub_section:
                    sess.bytes_tx = _safe_int(val)
                elif kl == "bytes rx" and not in_sub_section:
                    sess.bytes_rx = _safe_int(val)
                elif kl == "group policy" and not sess.group_policy:
                    sess.group_policy = val
                elif kl == "tunnel group" and not sess.tunnel_group:
                    sess.tunnel_group = val
                elif kl == "login time" and not sess.login_time:
                    sess.login_time = val
                elif kl == "duration" and not in_sub_section and not sess.duration:
                    sess.duration = val
                elif kl == "inactivity" and not sess.inactivity:
                    sess.inactivity = val
                elif kl == "vlan mapping" and not sess.vlan_mapping:
                    sess.vlan_mapping = val
                elif kl == "vlan" and not sess.vlan:
                    sess.vlan = val
                elif kl == "audt sess id" and not sess.audt_sess_id:
                    sess.audt_sess_id = val
                elif kl == "security grp" and not sess.security_grp:
                    sess.security_grp = val
                elif kl == "client type" and not sess.client_type:
                    sess.client_type = val
                elif kl == "client os" and not sess.client_os:
                    sess.client_os = val
                elif kl == "client ver" and not sess.client_version:
                    sess.client_version = val
                elif kl == "tcp src port" and not sess.tcp_src_port:
                    sess.tcp_src_port = val
                elif kl == "tcp dst port" and not sess.tcp_dst_port:
                    sess.tcp_dst_port = val
                elif kl == "udp src port" and not sess.udp_src_port:
                    sess.udp_src_port = val
                elif kl == "udp dst port" and not sess.udp_dst_port:
                    sess.udp_dst_port = val
                elif kl == "local addr" and not sess.local_addr:
                    sess.local_addr = val
                elif kl == "remote addr" and not sess.remote_addr:
                    sess.remote_addr = val

        # 若子區塊裡才出現 Bytes Tx/Rx 且頂層為 0，補上
        if sess.bytes_tx == 0 and sess.bytes_rx == 0:
            tx_m = re.search(r"Bytes Tx\s*:\s*(\d+)", block)
            rx_m = re.search(r"Bytes Rx\s*:\s*(\d+)", block)
            if tx_m:
                sess.bytes_tx = int(tx_m.group(1))
            if rx_m:
                sess.bytes_rx = int(rx_m.group(1))

        sessions.append(sess)

    return sessions


def parse_crypto_ipsec_sa(raw_output: str) -> list[IpsecSaEntry]:
    """解析 `show crypto ipsec sa` 輸出，擷取加解密封包與錯誤計數。"""
    if not raw_output:
        return []

    entries: list[IpsecSaEntry] = []
    now = utc_now_iso()

    # 依 "interface:" 切分大區塊，再依 "Crypto map tag:" 細分
    blocks = re.split(r"(?=^\s*Crypto map tag:)", raw_output, flags=re.MULTILINE)
    current_interface = ""

    for blk in blocks:
        if_m = re.search(r"^\s*interface:\s*(\S+)", blk, flags=re.MULTILINE)
        if if_m:
            current_interface = if_m.group(1).strip()

        cmap_m = re.search(r"Crypto map tag:\s*([^,\n]+)", blk)
        if not cmap_m:
            continue

        entry = IpsecSaEntry(
            interface=current_interface,
            crypto_map_tag=cmap_m.group(1).strip(),
            collected_at=now,
        )

        peer_m = re.search(r"current_peer[:\s]+([0-9a-fA-F\.:]+)", blk)
        if peer_m:
            entry.peer_ip = peer_m.group(1).strip()

        local_m = re.search(r"local ident \(addr/mask/prot/port\):\s*\(([^)]+)\)", blk)
        if local_m:
            entry.local_ident = local_m.group(1).strip()

        remote_m = re.search(r"remote ident \(addr/mask/prot/port\):\s*\(([^)]+)\)", blk)
        if remote_m:
            entry.remote_ident = remote_m.group(1).strip()

        def _grab_int(pattern: str) -> int:
            m = re.search(pattern, blk)
            return int(m.group(1)) if m else 0

        entry.pkts_encaps = _grab_int(r"#pkts encaps:\s*(\d+)")
        entry.pkts_encrypt = _grab_int(r"#pkts encrypt:\s*(\d+)")
        entry.pkts_decaps = _grab_int(r"#pkts decaps:\s*(\d+)")
        entry.pkts_decrypt = _grab_int(r"#pkts decrypt:\s*(\d+)")
        entry.send_errors = _grab_int(r"#send errors:\s*(\d+)")
        entry.recv_errors = _grab_int(r"#recv errors:\s*(\d+)")

        in_spi = re.search(r"current inbound spi\s*:\s*([0-9A-Fa-f]+)", blk)
        out_spi = re.search(r"current outbound spi\s*:\s*([0-9A-Fa-f]+)", blk)
        if in_spi:
            entry.inbound_spi = in_spi.group(1)
        if out_spi:
            entry.outbound_spi = out_spi.group(1)

        entries.append(entry)

    return entries


def deduplicate_sessions(sessions: Iterable[VpnSession]) -> list[VpnSession]:
    """避免同時查詢多種 detail 時出現重複 session_index。"""
    seen: set[tuple[str, str]] = set()
    result: list[VpnSession] = []
    for s in sessions:
        key = (s.session_type, s.session_index or f"{s.username}:{s.public_ip}")
        if key in seen:
            continue
        seen.add(key)
        result.append(s)
    return result
