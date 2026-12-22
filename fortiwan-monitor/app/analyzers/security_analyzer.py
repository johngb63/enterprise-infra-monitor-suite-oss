"""FortiWAN 總出口邊界 SOC 智慧資安分級與降噪分析引擎。

針對「FortiWAN 作為企業唯一對外總出口與 NAT 守門員、Cisco ASA 單純負責 VPN」之架構最佳化：
1. 區分「防火牆已攔截 (FW DENY)」與「真正需處理之未阻擋威脅（穿透 DNAT、內網外連 C2、異常外連、管理異常、Web 攻擊）」。
2. 整合開源 C2 / 殭屍網路惡意情資（Feodo Tracker / Spamhaus DROP / Emerging Threats），即時抓出內網主機中毒外連 C2。
3. 串接 Guest VM 存活戰情室清冊，將冷冰冰的內網 IP 自動標註為「VM 真名 + 虛擬化平台 + 宿主機」。
4. 監控已放行進入內網 VIP 的高頻異常連線（FW ACCEPT + NAT DNAT）與本機 Nginx Web 漏洞掃描（.env / SQLi / WebShell）。
5. 自動盤點「殭屍 / 幽靈對外 NAT 規則」（目標 VM 已關機，或長期 0 正常流量卻持續遭外網掃描）。
6. 外部來源 IP 離線標註台灣電信 / 雲端 CDN / 境外網段，產出專供 FortiWAN 防火牆封鎖之高危黑名單。
"""

from __future__ import annotations

import ipaddress
import sqlite3
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from app.analyzers.threat_intel import ThreatIntelManager, classify_ip_origin

# 高危管理與資料庫敏感埠對照表
SENSITIVE_PORTS: dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    135: "MSRPC",
    139: "NetBIOS",
    445: "SMB",
    1433: "MSSQL",
    1521: "Oracle DB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
}

# 內網外連高危埠（內網主機不該隨意對大量外網主機連線的埠）
OUTBOUND_SUSPICIOUS_PORTS: dict[int, str] = {
    22: "SSH",
    23: "Telnet",
    445: "SMB",
    1433: "MSSQL",
    3389: "RDP",
    4444: "Metasploit/C2",
    5900: "VNC",
}


def _parse_ip(ip_str: str) -> ipaddress.IPv4Address | None:
    if not ip_str:
        return None
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return ip_obj if isinstance(ip_obj, ipaddress.IPv4Address) else None
    except ValueError:
        return None


def _is_rfc1918(ip_obj: ipaddress.IPv4Address | None) -> bool:
    if ip_obj is None:
        return False
    return (
        ip_obj in ipaddress.ip_network("10.0.0.0/8")
        or ip_obj in ipaddress.ip_network("172.16.0.0/12")
        or ip_obj in ipaddress.ip_network("192.168.0.0/16")
    )


def _is_bogon_outbound(ip_obj: ipaddress.IPv4Address | None) -> tuple[bool, str]:
    """判斷目的 IP 是否屬於不應路由出外網的保留位址（如 169.254.x.x Link-Local）。"""
    if ip_obj is None:
        return False, ""
    if ip_obj.is_link_local:
        if str(ip_obj) == "169.254.169.254":
            return True, "雲端 Metadata 保留位址 (169.254.169.254)"
        return True, "Link-Local 保留網段 (169.254.0.0/16)"
    if ip_obj.is_loopback:
        return True, "Loopback 保留網段 (127.0.0.0/8)"
    if ip_obj.is_unspecified:
        return True, "未指定位址 (0.0.0.0)"
    if ip_obj.is_multicast:
        return True, "Multicast 群播位址"
    return False, ""


def load_asa_attack_ips(asa_db_path: str, window_hours: int = 24) -> dict[str, dict[str, Any]]:
    """唯讀查詢同主機上 ASA VPN 監控資料庫中的認證失敗來源 IP（作為情資匯入 FortiWAN 總出口參考）。"""
    if not asa_db_path:
        return {}
    path = Path(asa_db_path)
    if not path.exists():
        return {}
    since = (datetime.now(timezone.utc) - timedelta(hours=max(1, window_hours))).isoformat()
    try:
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=5)
        conn.row_factory = sqlite3.Row
        try:
            rows = conn.execute(
                """
                SELECT source_ip,
                       COUNT(*) AS fail_count,
                       GROUP_CONCAT(DISTINCT CASE WHEN username != '' THEN username END) AS users,
                       MAX(timestamp) AS last_seen
                FROM syslog_events
                WHERE event_type IN ('auth_failure', 'ike_failure')
                  AND source_ip IS NOT NULL AND source_ip != ''
                  AND timestamp >= ?
                GROUP BY source_ip
                """,
                (since,),
            ).fetchall()
            return {
                r["source_ip"]: {
                    "fail_count": int(r["fail_count"] or 0),
                    "users": [u for u in (r["users"] or "").split(",") if u][:6],
                    "last_seen": r["last_seen"] or "",
                }
                for r in rows
            }
        finally:
            conn.close()
    except Exception:
        return {}


def analyze_security_events(
    events: list[dict[str, Any]],
    wan_ips: set[str] | None = None,
    exposed_assets: list[dict[str, Any]] | None = None,
    muted_findings: dict[str, dict[str, str]] | None = None,
    asa_attack_ips: dict[str, dict[str, Any]] | None = None,
    vip_all_time_hits: dict[str, dict[str, Any]] | None = None,
    guest_inventory: dict[str, dict[str, Any]] | None = None,
    threat_intel: ThreatIntelManager | None = None,
    nginx_web_attacks: list[dict[str, Any]] | None = None,
    window_hours: int = 24,
    high_freq_deny_threshold: int = 10,
    port_scan_min_ports: int = 3,
    outbound_unique_dst_threshold: int = 400,
    inbound_accept_burst_threshold: int = 250,
    fanout_web_exclude_cidrs: list[str] | None = None,
) -> dict[str, Any]:
    """分析指定視窗內的 FortiWAN Syslog、威脅情資、VM 清冊與 Nginx Web 日誌，產出分級資安報告。"""
    wan_ip_set = wan_ips or set()
    assets_list = exposed_assets or []
    muted_map = muted_findings or {}
    asa_map = asa_attack_ips or {}
    vip_history_map = vip_all_time_hits or {}
    guest_map = guest_inventory or {}
    web_attacks = nginx_web_attacks or []

    ip_label_map: dict[str, str] = {}
    exposed_port_map: dict[str, set[int]] = defaultdict(set)
    exposed_any_ips: set[str] = set()

    # 先匯入 27 台 Guest VM 自動清冊（讓所有內網 IP 自動顯示 VM 名稱與宿主機！）
    for g_ip, g_info in guest_map.items():
        g_name = g_info.get("name", "")
        g_host = g_info.get("host", "")
        if g_name:
            ip_label_map[g_ip] = f"{g_name} @ {g_host}" if g_host else g_name

    for a in assets_list:
        vip = a.get("vip", "")
        internal = a.get("internal_ip", "")
        lbl = a.get("label", "")
        if vip and lbl:
            ip_label_map[vip] = lbl
        if internal and lbl and internal not in ip_label_map:
            ip_label_map[internal] = lbl
        for p in a.get("ports", []):
            if vip:
                exposed_port_map[vip].add(int(p))
            if internal:
                exposed_port_map[internal].add(int(p))
        if a.get("any_port"):
            if vip:
                exposed_any_ips.add(vip)
            if internal:
                exposed_any_ips.add(internal)

    def _fmt_ip(ip: str) -> str:
        lbl = ip_label_map.get(ip)
        return f"{ip} ({lbl})" if lbl else ip

    def _fmt_ext_ip(ip: str) -> str:
        orig = classify_ip_origin(ip)
        ti = threat_intel.lookup(ip) if threat_intel else None
        suffix_parts = []
        if orig["code"] != "LAN" and orig["tag"]:
            suffix_parts.append(orig["tag"])
        if ti:
            suffix_parts.append(f"☠️ {ti}")
        return f"{ip} [{' / '.join(suffix_parts)}]" if suffix_parts else ip

    total_raw = len(events)
    findings: list[dict[str, Any]] = []
    important_event_ids: set[int] = set()
    abnormal_internal_hosts: set[str] = set()

    # ── 規則 1：設備線路／選路／管理登入異常（SYS / AR=NONE） ──
    infra_groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for ev in events:
        lt = ev.get("log_type", "")
        act = ev.get("action", "")
        if act in {"WAN_FAIL", "ROUTE_FAIL", "ADMIN_AUTH_FAIL"} or (lt == "AR" and ev.get("wan_index") == "NONE"):
            key = act or "INFRA_ALERT"
            infra_groups[key].append(ev)

    for act_key, grp in infra_groups.items():
        for e in grp:
            if e.get("id") is not None:
                important_event_ids.add(int(e["id"]))
        title_map = {
            "WAN_FAIL": "WAN 線路健康檢查失敗／斷線事件",
            "ROUTE_FAIL": "Auto Routing 選路失敗（AR=NONE）",
            "ADMIN_AUTH_FAIL": "FortiWAN 管理介面登入失敗",
        }
        advice_map = {
            "WAN_FAIL": "請立即確認遠傳（FET）電路與實體 Port 狀態，並比對 WAN 頻寬趨勢是否歸零。",
            "ROUTE_FAIL": "所有符合條件的 WAN 線路皆不可用，請檢查 WAN Health Detection 與 Auto Routing 規則。",
            "ADMIN_AUTH_FAIL": "請核對來源 IP 是否為授權網管電腦，若為未知或外部 IP，建議立即在 FortiWAN 限縮管理存取來源。",
        }
        srcs = sorted({e.get("source_ip", "") for e in grp if e.get("source_ip")})
        findings.append(
            {
                "id": f"infra-{act_key.lower()}",
                "severity": "high",
                "threat_level": "high",
                "disposition": "unblocked",
                "disposition_label": "未阻擋／需立即處理",
                "category": "設備與管理安全",
                "rule_code": act_key,
                "title": title_map.get(act_key, f"系統重大告警 ({act_key})"),
                "source_summary": ", ".join(_fmt_ip(s) for s in srcs[:5]) if srcs else "FortiWAN 本機",
                "target_summary": "FortiWAN / WAN 總出口",
                "event_count": len(grp),
                "first_seen": min(e["received_at"] for e in grp),
                "last_seen": max(e["received_at"] for e in grp),
                "reason": f"過去 {window_hours} 小時內偵測到 {len(grp)} 次 {act_key} 關鍵系統／管理異常事件。",
                "recommendation": advice_map.get(act_key, "請檢視原始日誌並確認設備狀態。"),
                "evidence": _format_evidence(grp),
            }
        )

    # ── 規則 2 & 3 & 6：外部防火牆阻擋分析（已成功 DENY，歸入攔截情資、不觸發總覽假黃燈） ──
    deny_by_src: dict[str, list[dict[str, Any]]] = defaultdict(list)
    accept_by_src: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for ev in events:
        if ev.get("log_type") == "FW":
            src = ev.get("source_ip", "")
            if not src:
                continue
            if ev.get("action") in {"DENY", "DROP", "BLOCK", "REJECT"}:
                deny_by_src[src].append(ev)
            elif ev.get("action") == "ACCEPT":
                src_obj = _parse_ip(src)
                if src_obj and not _is_rfc1918(src_obj):
                    accept_by_src[src].append(ev)

    for src_ip, grp in deny_by_src.items():
        ports = sorted({int(e["dest_port"]) for e in grp if e.get("dest_port")})
        dest_ips = sorted({e.get("dest_ip", "") for e in grp if e.get("dest_ip")})
        sens_hits = [e for e in grp if e.get("dest_port") in SENSITIVE_PORTS]
        hits_wan_mgmt = [e for e in sens_hits if e.get("dest_ip") in wan_ip_set]
        src_display = _fmt_ext_ip(src_ip)
        ti_hit = threat_intel.lookup(src_ip) if threat_intel else None

        # 規則 2：高危敏感埠攻擊
        hit_dest_ips = sorted({e.get("dest_ip", "") for e in sens_hits if e.get("dest_ip")})
        if sens_hits and (len(sens_hits) >= 2 or bool(hits_wan_mgmt)):
            for e in sens_hits:
                if e.get("id") is not None:
                    important_event_ids.add(int(e["id"]))
            hit_ports = sorted({int(e["dest_port"]) for e in sens_hits if e.get("dest_port")})
            port_labels = [f"{p} ({SENSITIVE_PORTS[p]})" for p in hit_ports]
            target_label = ", ".join(_fmt_ip(ip) for ip in hit_dest_ips[:4])
            is_direct_wan = bool(hits_wan_mgmt)
            is_multi_vip = len(hit_dest_ips) >= 2
            exposed_matched = any(
                (e.get("dest_ip") in exposed_any_ips) or (int(e.get("dest_port") or 0) in exposed_port_map.get(e.get("dest_ip", ""), set()))
                for e in sens_hits
            )
            threat_level = "high" if (len(sens_hits) >= 3 or is_multi_vip or exposed_matched or bool(ti_hit) or (is_direct_wan and len(sens_hits) >= 2)) else "medium"
            findings.append(
                {
                    "id": f"sens-port-{src_ip}",
                    "severity": "blocked",
                    "threat_level": threat_level,
                    "disposition": "blocked",
                    "disposition_label": "FortiWAN 已攔截 (DENY)",
                    "category": "高危服務埠探測",
                    "rule_code": "SENSITIVE_PORT_ATTACK",
                    "raw_source_ip": src_ip,
                    "exposed_hit": exposed_matched,
                    "title": (
                        f"🚨 探測已對外開放 VIP 高危埠：{', '.join(port_labels[:3])}"
                        if exposed_matched and not is_multi_vip
                        else (
                            f"外部 IP 掃描多組 VIP 敏感埠：{', '.join(port_labels[:3])}（{len(hit_dest_ips)} 個 IP）"
                            if is_multi_vip
                            else (
                                f"外部 IP 直打 FortiWAN 管理／敏感埠：{', '.join(port_labels[:3])}"
                                if is_direct_wan
                                else f"外部 IP 探測高危敏感埠：{', '.join(port_labels[:3])}"
                            )
                        )
                    ),
                    "source_summary": src_display,
                    "target_summary": f"{target_label} → {', '.join(port_labels[:4])}",
                    "event_count": len(sens_hits),
                    "first_seen": min(e["received_at"] for e in sens_hits),
                    "last_seen": max(e["received_at"] for e in sens_hits),
                    "reason": (
                        f"來源 {src_display} 在 {window_hours} 小時內對高危連接埠（{', '.join(port_labels)}）"
                        f"發起 {len(sens_hits)} 次連線，已被 FortiWAN Firewall 成功攔截。"
                        + (f"（該 IP 列於知名惡意情資庫：{ti_hit}）" if ti_hit else "")
                    ),
                    "recommendation": "目前已被 FortiWAN 成功阻擋；若持續掃描，可一鍵複製封鎖清單加入 FortiWAN Firewall 黑名單群組。",
                    "evidence": _format_evidence(sens_hits),
                }
            )

        # 規則 3：多埠橫向掃描（Port Scan）
        if len(ports) >= port_scan_min_ports:
            for e in grp:
                if e.get("id") is not None:
                    important_event_ids.add(int(e["id"]))
            threat_level = "high" if (len(ports) >= 5 or bool(sens_hits) or bool(ti_hit)) else "medium"
            port_preview = ", ".join(str(p) for p in ports[:8]) + (f" 等 {len(ports)} 埠" if len(ports) > 8 else "")
            findings.append(
                {
                    "id": f"portscan-{src_ip}",
                    "severity": "blocked",
                    "threat_level": threat_level,
                    "disposition": "blocked",
                    "disposition_label": "FortiWAN 已攔截 (DENY)",
                    "category": "外部多埠掃描",
                    "rule_code": "PORT_SCAN",
                    "raw_source_ip": src_ip,
                    "title": f"外部多埠掃描（Port Scan）：{src_ip} 連續探測 {len(ports)} 個埠",
                    "source_summary": src_display,
                    "target_summary": f"{', '.join(_fmt_ip(ip) for ip in dest_ips[:3])}（埠：{port_preview}）",
                    "event_count": len(grp),
                    "first_seen": min(e["received_at"] for e in grp),
                    "last_seen": max(e["received_at"] for e in grp),
                    "reason": f"單一外部來源 {src_display} 在 {window_hours} 小時內針對 {', '.join(dest_ips[:3])} 探測了 {len(ports)} 個不同連接埠（共 {len(grp)} 次 DENY）。",
                    "recommendation": "已被 FortiWAN 阻擋；若來自境外非業務地區，可納入 FortiWAN 黑名單群組。",
                    "evidence": _format_evidence(grp),
                }
            )

        # 規則 6：高頻單埠重試
        elif len(grp) >= high_freq_deny_threshold and not sens_hits:
            for e in grp:
                if e.get("id") is not None:
                    important_event_ids.add(int(e["id"]))
            port_preview = ", ".join(str(p) for p in ports[:5]) or "-"
            findings.append(
                {
                    "id": f"highfreq-{src_ip}",
                    "severity": "blocked",
                    "threat_level": "high" if ti_hit else "medium",
                    "disposition": "blocked",
                    "disposition_label": "FortiWAN 已攔截 (DENY)",
                    "category": "高頻阻擋來源",
                    "rule_code": "HIGH_FREQ_DENY",
                    "raw_source_ip": src_ip,
                    "title": f"單一來源高頻被擋：{src_ip}（{len(grp)} 次 DENY）",
                    "source_summary": src_display,
                    "target_summary": f"{', '.join(_fmt_ip(ip) for ip in dest_ips[:3])}（埠：{port_preview}）",
                    "event_count": len(grp),
                    "first_seen": min(e["received_at"] for e in grp),
                    "last_seen": max(e["received_at"] for e in grp),
                    "reason": f"來源 {src_display} 在 {window_hours} 小時內反覆觸發 {len(grp)} 次 Firewall DENY。",
                    "recommendation": "已被 FortiWAN 攔截，無須恐慌；若屬惡意爬蟲可加入 FortiWAN 黑名單。",
                    "evidence": _format_evidence(grp),
                }
            )

    # ── 規則 8（新！）：已穿透邊界（FW ACCEPT 放行進入內網 VIP）之惡意情資 IP 或異常高頻連線 ──
    for src_ip, grp in accept_by_src.items():
        ti_hit = threat_intel.lookup(src_ip) if threat_intel else None
        orig = classify_ip_origin(src_ip)
        hit_sens_accept = [e for e in grp if int(e.get("dest_port") or 0) in {22, 23, 445, 1433, 3389, 5900}]

        # 條件 A：已知 C2 / 殭屍網路 IP 竟然被 FW ACCEPT 放行進內網！
        # 條件 B：單一境外 IP 對敏感管理埠（RDP/SSH/SMB/MSSQL）被放行 >= 3 次
        # 條件 C：單一境外非 CDN IP 短時間狂打合法 VIP 超過門檻（疑似爆破或漏洞掃描器）
        is_c2_accept = bool(ti_hit)
        is_foreign_sens_accept = (not orig["is_tw"]) and orig["code"] != "CDN" and len(hit_sens_accept) >= 3
        is_foreign_burst = (not orig["is_tw"]) and orig["code"] != "CDN" and len(grp) >= inbound_accept_burst_threshold

        if not (is_c2_accept or is_foreign_sens_accept or is_foreign_burst):
            continue

        for e in grp:
            if e.get("id") is not None:
                important_event_ids.add(int(e["id"]))
        dest_ips = sorted({e.get("dest_ip", "") for e in grp if e.get("dest_ip")})
        ports = sorted({int(e["dest_port"]) for e in grp if e.get("dest_port")})
        src_display = _fmt_ext_ip(src_ip)
        sev = "high" if (is_c2_accept or is_foreign_sens_accept) else "medium"
        title = (
            f"🚨 已知惡意情資 IP 獲放行連入 VIP：{src_ip}"
            if is_c2_accept
            else (
                f"🚨 境外 IP 獲放行連入敏感管理埠：{src_ip} → 埠 {', '.join(str(p) for p in ports[:4])}"
                if is_foreign_sens_accept
                else f"境外 IP 對開放 VIP 異常高頻連線：{src_ip}（{len(grp)} 次放行）"
            )
        )
        findings.append(
            {
                "id": f"inbound-accept-{src_ip}",
                "severity": sev,
                "threat_level": sev,
                "disposition": "unblocked",
                "disposition_label": "已放行入內網 (FW ACCEPT)",
                "category": "已放行穿透風險",
                "rule_code": "INBOUND_ALLOWED_THREAT",
                "raw_source_ip": src_ip,
                "title": title,
                "source_summary": src_display,
                "target_summary": f"{', '.join(_fmt_ip(ip) for ip in dest_ips[:3])}（埠：{', '.join(str(p) for p in ports[:6])}）",
                "event_count": len(grp),
                "first_seen": min(e["received_at"] for e in grp),
                "last_seen": max(e["received_at"] for e in grp),
                "reason": (
                    f"外部來源 {src_display} 對已開放服務發起 {len(grp)} 次連線且獲 FortiWAN 放行（ACCEPT）！"
                    + (f" 該來源命中權威威脅情資【{ti_hit}】。" if ti_hit else "")
                ),
                "recommendation": f"請確認目標主機日誌是否有異常登入或漏洞探測，並立即於 FortiWAN Firewall 封鎖 {src_ip}（若該 VIP 僅供台灣存取，建議限制來源國別或白名單）。",
                "evidence": _format_evidence(grp),
            }
        )

    # ── 規則 4 & 5 & 9：內網異常外連與「逆向抓出已穿透 DNAT 回包」分析（AR 選路日誌 + O(log N) C2 情資比對 + 27 台 VM 真名標註） ──
    bogon_by_src: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    c2_out_by_src: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    c2_inbound_reply_by_pair: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    out_sens_by_src: dict[str, list[dict[str, Any]]] = defaultdict(list)
    out_dsts_by_src: dict[str, set[str]] = defaultdict(set)
    out_events_by_src: dict[str, list[dict[str, Any]]] = defaultdict(list)

    # 常見對外服務回應來源埠（若 AR 的 source_port 屬於公開服務埠且 dest_port >= 1024，代表這是外部連入本機服務後的回包，而非本機主動外連！）
    SERVER_REPLY_PORTS = {21, 22, 25, 53, 80, 110, 143, 443, 465, 500, 587, 993, 995, 1194, 1701, 1723, 4500, 5500, 5501, 8080, 8443, 51820}

    def _fast_is_rfc1918_str(s: str) -> bool:
        if s.startswith("10.") or s.startswith("192.168."):
            return True
        if s.startswith("172."):
            p = s.split(".")
            if len(p) == 4 and p[1].isdigit() and 16 <= int(p[1]) <= 31:
                return True
        return False

    for ev in events:
        if ev.get("log_type") != "AR":
            continue
        src = ev.get("source_ip", "")
        dst = ev.get("dest_ip", "")
        if not src or not dst or not _fast_is_rfc1918_str(src):
            continue

        if dst.startswith("169.254.") or dst.startswith("127.") or dst == "0.0.0.0":
            bogon_by_src[(src, dst)].append(ev)
            abnormal_internal_hosts.add(_fmt_ip(src))
            continue

        if not _fast_is_rfc1918_str(dst):
            spt = int(ev.get("source_port") or 0)
            dpt = int(ev.get("dest_port") or 0)
            proto = str(ev.get("protocol") or "").upper()
            # 判斷是否為「對外開放服務之回包」（例如 SRC=10.x.x.x:22 -> DST=惡意IP:5470，或 PPTP GRE PROTO=47）
            is_server_reply = (
                (spt in SERVER_REPLY_PORTS and (dpt == 0 or dpt >= 1024))
                or (proto == "GRE" and src in exposed_port_map)
            )
            if threat_intel and threat_intel.lookup(dst):
                if is_server_reply:
                    c2_inbound_reply_by_pair[(dst, src)].append(ev)
                else:
                    c2_out_by_src[(src, dst)].append(ev)
                    abnormal_internal_hosts.add(_fmt_ip(src))
            if not is_server_reply:
                out_dsts_by_src[src].add(dst)
                out_events_by_src[src].append(ev)
                if dpt in OUTBOUND_SUSPICIOUS_PORTS:
                    out_sens_by_src[src].append(ev)

    # 規則 9A（神準穿透偵測！）：知名惡意情資 IP 已穿透 FortiWAN 放行規則，直接打進內網主機開放服務（如 SSH:22 / PPTP / Mail）！
    for (ext_ip, int_ip), grp in c2_inbound_reply_by_pair.items():
        for e in grp:
            if e.get("id") is not None:
                important_event_ids.add(int(e["id"]))
        feed_name = threat_intel.lookup(ext_ip) if threat_intel else "惡意情資庫"
        svc_ports = sorted({int(e["source_port"]) for e in grp if e.get("source_port")})
        protos = sorted({str(e.get("protocol") or "") for e in grp if e.get("protocol")})
        svc_desc = ", ".join(f"{p} ({SENSITIVE_PORTS.get(p, 'Service')})" for p in svc_ports) or "/".join(protos) or "對外服務"
        int_named = _fmt_ip(int_ip)
        ext_named = _fmt_ext_ip(ext_ip)
        findings.append(
            {
                "id": f"c2-penetrated-{ext_ip}-{int_ip}",
                "severity": "high",
                "threat_level": "high",
                "disposition": "unblocked",
                "disposition_label": "危險！已穿透 DNAT 正在爆破內網服務",
                "category": "已放行穿透風險",
                "rule_code": "INBOUND_ALLOWED_THREAT",
                "raw_source_ip": ext_ip,
                "title": f"🚨 惡意殭屍 IP 已穿透 FortiWAN 爆破內網服務：{ext_ip} → {int_named}（{svc_desc}）",
                "source_summary": ext_named,
                "target_summary": f"{int_named}（開放服務：{svc_desc}）",
                "event_count": len(grp),
                "first_seen": min(e["received_at"] for e in grp),
                "last_seen": max(e["received_at"] for e in grp),
                "reason": (
                    f"列管於【{feed_name}】的外部惡意 IP {ext_ip} 已透過 FortiWAN 對外開放規則直接連入內網主機 {int_named} 的【{svc_desc}】，"
                    f"並觸發 {len(grp)} 次雙向交握回應（例如 SSH 密碼暴力破解或 VPN/PPTP 探測）！"
                ),
                "recommendation": (
                    f"1. 立即將 {ext_ip} 加入 FortiWAN Inbound 黑名單封鎖；"
                    f"2. 強烈建議檢討是否關閉 {int_named} 對外開放的高危管理埠（如 TCP 22 SSH 改走 VPN 存取，或限縮白名單 IP）！"
                ),
                "evidence": _format_evidence(grp),
            }
        )

    # 規則 9（新！最高優先級）：內網主機主動外連已知 C2 / 殭屍網路 / 勒索軟體惡意 IP！
    for (src_ip, dst_ip), grp in c2_out_by_src.items():
        for e in grp:
            if e.get("id") is not None:
                important_event_ids.add(int(e["id"]))
        feed_name = threat_intel.lookup(dst_ip) if threat_intel else "惡意情資庫"
        ports = sorted({int(e["dest_port"]) for e in grp if e.get("dest_port")})
        src_named = _fmt_ip(src_ip)
        findings.append(
            {
                "id": f"c2-out-{src_ip}-{dst_ip}",
                "severity": "high",
                "threat_level": "high",
                "disposition": "unblocked",
                "disposition_label": "嚴重！內網主動外連惡意 IP",
                "category": "內網疑似中毒外連 C2",
                "rule_code": "INTERNAL_C2_OUTBOUND",
                "raw_source_ip": dst_ip,
                "title": f"☣️ 內網主機外連已知惡意 C2 位址：{src_named} → {dst_ip}",
                "source_summary": src_named,
                "target_summary": f"{_fmt_ext_ip(dst_ip)}（埠：{', '.join(str(p) for p in ports[:5]) or '-'}）",
                "event_count": len(grp),
                "first_seen": min(e["received_at"] for e in grp),
                "last_seen": max(e["received_at"] for e in grp),
                "reason": f"內網主機 {src_named} 主動對外連線至權威情資庫【{feed_name}】列管之惡意位址 {dst_ip}（共 {len(grp)} 次）！高度疑似遭受惡意程式、後門或殭屍網路感染。",
                "recommendation": f"1. 立即於 FortiWAN Firewall 封鎖目的 IP {dst_ip}；2. 立即隔離並登入內網主機 {src_named} 使用 netstat -ano / ss -tupn 查明發起連線的可疑行程！",
                "evidence": _format_evidence(grp),
            }
        )

    # 規則 4：內網對保留位址外連（169.254.0.0/16 常見於 Windows/SQL 雲端偵測與 NetBIOS，降為提醒 warning 不亮紅燈）
    for (src_ip, dst_ip), grp in bogon_by_src.items():
        for e in grp:
            if e.get("id") is not None:
                important_event_ids.add(int(e["id"]))
        _, bogon_label = _is_bogon_outbound(_parse_ip(dst_ip))
        ports = sorted({int(e["dest_port"]) for e in grp if e.get("dest_port")})
        port_txt = ", ".join(str(p) for p in ports[:5]) or "-"
        src_named = _fmt_ip(src_ip)
        is_link_local = dst_ip.startswith("169.254.")
        sev = "medium" if is_link_local else "high"
        disp_label = "提醒（保留位址外洩，非攻擊）" if is_link_local else "未阻擋（已由 WAN 送出）"
        findings.append(
            {
                "id": f"bogon-{src_ip}-{dst_ip}",
                "severity": sev,
                "threat_level": sev,
                "disposition": "unblocked",
                "disposition_label": disp_label,
                "category": "內網異常外連",
                "rule_code": "INTERNAL_BOGON_OUTBOUND",
                "title": f"內網主機外連保留位址：{src_named} → {dst_ip}",
                "source_summary": src_named,
                "target_summary": f"{dst_ip}（埠：{port_txt}｜{bogon_label}）",
                "event_count": len(grp),
                "first_seen": min(e["received_at"] for e in grp),
                "last_seen": max(e["received_at"] for e in grp),
                "reason": (
                    f"內網主機 {src_named} 嘗試連線至「{bogon_label}」並被路由送往 WAN 出口（共 {len(grp)} 次）。"
                    + (
                        "此類流量於地端機房多為 Windows/SQL 套件的雲端環境偵測或 NetBIOS 查詢，無雲端金鑰外洩風險，已降為黃燈提醒。"
                        if is_link_local
                        else "此類位址不應出現在外網路由，請檢查該主機設定或異常程式。"
                    )
                ),
                "recommendation": f"建議於 FortiWAN Outbound Firewall 阻擋對 169.254.0.0/16 的外送流量（可避免雜訊灌入日誌），或直接標記已知忽略。",
                "evidence": _format_evidence(grp),
            }
        )

    # 規則 5A：內網主機外連高危管理埠
    for src_ip, grp in out_sens_by_src.items():
        unique_ext = sorted({e.get("dest_ip", "") for e in grp if e.get("dest_ip")})
        if len(unique_ext) < 2 and len(grp) < 3:
            continue
        src_named = _fmt_ip(src_ip)
        abnormal_internal_hosts.add(src_named)
        for e in grp:
            if e.get("id") is not None:
                important_event_ids.add(int(e["id"]))
        hit_ports = sorted({int(e["dest_port"]) for e in grp if e.get("dest_port")})
        port_labels = [f"{p} ({OUTBOUND_SUSPICIOUS_PORTS[p]})" for p in hit_ports]
        sev = "high" if len(unique_ext) >= 3 or any(p in {23, 445, 1433, 4444} for p in hit_ports) else "medium"
        findings.append(
            {
                "id": f"int-sens-{src_ip}",
                "severity": sev,
                "threat_level": sev,
                "disposition": "unblocked",
                "disposition_label": "未阻擋（已由 WAN 送出）",
                "category": "內網異常外連",
                "rule_code": "INTERNAL_OUTBOUND_SENSITIVE_PORT",
                "title": f"內網主機外連敏感埠：{src_named} → {', '.join(port_labels[:3])}",
                "source_summary": src_named,
                "target_summary": f"{len(unique_ext)} 個外部 IP（{', '.join(_fmt_ext_ip(ip) for ip in unique_ext[:3])}）",
                "event_count": len(grp),
                "first_seen": min(e["received_at"] for e in grp),
                "last_seen": max(e["received_at"] for e in grp),
                "reason": f"內網主機 {src_named} 經由 FortiWAN 對 {len(unique_ext)} 個外部主機的高危連接埠（{', '.join(port_labels)}）發起 {len(grp)} 次連線。",
                "recommendation": f"確認 {src_named} 是否為網管跳板機或合法備份主機；若為一般業務伺服器或員工電腦，請立即排查是否遭到入侵並往外橫向掃描。",
                "evidence": _format_evidence(grp),
            }
        )

    # 規則 5B：單一內網主機外連異常多不重複公網 IP
    # 針對設定於 fanout_web_exclude_cidrs 的辦公網段，排除一般 Web/DNS 埠 (53/80/443) 以降低誤報，並保留異常埠掃描偵測
    _user_web_ports = {53, 80, 443}
    _exclude_nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for _cidr in (fanout_web_exclude_cidrs or []):
        try:
            _exclude_nets.append(ipaddress.ip_network(str(_cidr).strip(), strict=False))
        except ValueError:
            continue
    for src_ip, dst_set in out_dsts_by_src.items():
        _src_obj = _parse_ip(src_ip)
        if _src_obj is not None and any(_src_obj in _net for _net in _exclude_nets):
            grp = [e for e in out_events_by_src[src_ip] if int(e.get("dest_port") or 0) not in _user_web_ports]
            dst_scoped = {e["dest_ip"] for e in grp if e.get("dest_ip")}
        else:
            grp = out_events_by_src[src_ip]
            dst_scoped = dst_set
        if len(dst_scoped) >= outbound_unique_dst_threshold:
            src_named = _fmt_ip(src_ip)
            abnormal_internal_hosts.add(src_named)
            for e in grp:
                if e.get("id") is not None:
                    important_event_ids.add(int(e["id"]))
            findings.append(
                {
                    "id": f"int-fanout-{src_ip}",
                    "severity": "medium",
                    "threat_level": "medium",
                    "disposition": "unblocked",
                    "disposition_label": "未阻擋（已由 WAN 送出）",
                    "category": "內網異常外連",
                    "rule_code": "INTERNAL_HIGH_FANOUT",
                    "title": f"內網主機外連目標數異常偏高：{src_named}（{len(dst_scoped)} 個外部 IP）",
                    "source_summary": src_named,
                    "target_summary": f"{len(dst_scoped)} 個不重複公網 IP（總連線 {len(grp)} 次）",
                    "event_count": len(grp),
                    "first_seen": min(e["received_at"] for e in grp),
                    "last_seen": max(e["received_at"] for e in grp),
                    "reason": f"內網主機 {src_named} 在 {window_hours} 小時內對外連線至 {len(dst_scoped)} 個不同公網 IP，超過門檻 {outbound_unique_dst_threshold}。",
                    "recommendation": f"確認 {src_named} 是否為更新伺服器、DNS 或監控機；若為一般內部伺服器，建議檢查外連行程。",
                    "evidence": _format_evidence(grp),
                }
            )

    # ── 規則 7：ASA VPN 失敗情資匯入 FortiWAN 總出口聯防（三級分流：區分已攔截低頻探測 vs. 真實跨設備攻擊） ──
    if asa_map:
        all_fwn_srcs = set(deny_by_src.keys()) | set(accept_by_src.keys())
        for src_ip, asa_info in asa_map.items():
            deny_grp = deny_by_src.get(src_ip, [])
            accept_grp = accept_by_src.get(src_ip, [])
            fwn_grp = deny_grp + accept_grp
            asa_fails = int(asa_info.get("fail_count") or 0)
            total_cross = asa_fails + len(fwn_grp)
            if src_ip not in all_fwn_srcs and asa_fails < 10:
                continue
            if src_ip in all_fwn_srcs and total_cross < 5 and asa_fails < 10:
                continue
            for e in fwn_grp:
                if e.get("id") is not None:
                    important_event_ids.add(int(e["id"]))
            ti_hit = threat_intel.lookup(src_ip) if threat_intel else None
            deny_count = len(deny_grp)
            accept_count = len(accept_grp)
            is_high = (
                asa_fails >= 10
                or (asa_fails >= 5 and bool(fwn_grp))
                or (asa_fails >= 1 and accept_count > 0)
                or bool(ti_hit)
            )
            # 僅 ASA 失敗 1~2 次且 FortiWAN 全數已 DENY（無 ACCEPT、無惡意情資）→ 歸入已攔截情資，不製造假告警
            is_low_noise = (not is_high) and asa_fails <= 2 and accept_count == 0
            if is_high:
                sev = "high"
                threat_level = "high"
                disposition = "unblocked"
            elif is_low_noise:
                sev = "blocked"
                threat_level = "low"
                disposition = "blocked"
            else:
                sev = "medium"
                threat_level = "medium"
                disposition = "unblocked"
            users_txt = ", ".join(asa_info.get("users") or []) or "未知帳號"
            src_display = _fmt_ext_ip(src_ip)
            if fwn_grp:
                if is_high:
                    if asa_fails >= 5:
                        title = f"🔥 跨設備攻擊：ASA VPN 爆破與 FortiWAN 探測（{src_ip}）"
                    else:
                        title = f"🚨 跨設備威脅：ASA VPN 失敗且 FortiWAN 放行/命中惡意情資（{src_ip}）"
                    disp_label = "建議於 FortiWAN 總出口封鎖"
                elif is_low_noise:
                    title = f"跨設備低頻探測（已攔截）：ASA VPN 失敗與 FortiWAN DENY（{src_ip}）"
                    disp_label = "FortiWAN 已攔截（保留情資，不告警）"
                else:
                    title = f"跨設備探測：ASA VPN 重複失敗與 FortiWAN 已攔截（{src_ip}）"
                    disp_label = "跨設備重複探測（黃燈留意）"
                fwn_summary = f"FortiWAN DENY {deny_count} / ACCEPT {accept_count}"
                target_summary = f"ASA VPN 失敗 {asa_fails} 次（帳號：{users_txt}）｜{fwn_summary}"
                reason_tail = f"，並同時在 FortiWAN 產生 {len(fwn_grp)} 筆紀錄（DENY {deny_count} / ACCEPT {accept_count}）。"
            else:
                title = f"🔥 ASA VPN 遭持續暴力破解（建議由 FortiWAN 上游直接封鎖）：{src_ip}"
                target_summary = f"ASA VPN 失敗 {asa_fails} 次（帳號：{users_txt}）"
                disp_label = "建議於 FortiWAN 總出口封鎖"
                reason_tail = "。"
            action_word = "暴力測試" if asa_fails >= 5 else "登入失敗"
            findings.append(
                {
                    "id": f"cross-asa-fwn-{src_ip}",
                    "severity": sev,
                    "threat_level": threat_level,
                    "disposition": disposition,
                    "disposition_label": disp_label,
                    "category": "VPN 爆破與跨設備聯防",
                    "rule_code": "CROSS_DEVICE_ATTACK",
                    "raw_source_ip": src_ip,
                    "title": title,
                    "source_summary": src_display,
                    "target_summary": target_summary,
                    "event_count": total_cross,
                    "first_seen": min((e["received_at"] for e in fwn_grp), default=asa_info.get("last_seen", "")),
                    "last_seen": max(max((e["received_at"] for e in fwn_grp), default=""), asa_info.get("last_seen", "")),
                    "reason": (
                        f"外部來源 {src_display} 對內網 VPN (ASA) 發動 {asa_fails} 次帳密／IKE {action_word}（嘗試帳號：{users_txt}）"
                        + reason_tail
                        + (f"（該來源命中威脅情資：{ti_hit}）" if ti_hit else "")
                        + " 由於 ASA 僅負責 VPN，若持續探測可直接在總出口 FortiWAN 封鎖此 IP。"
                    ),
                    "recommendation": (
                        f"請將 {src_ip} 加入 FortiWAN Firewall Inbound 黑名單規則，直接於總出口阻斷其連往 VPN 與所有對外服務的流量。"
                        if is_high
                        else f"建議先確認 ASA VPN 無成功登入紀錄；若 {src_ip} 持續增加失敗次數，再加入 FortiWAN 黑名單封鎖。"
                    ),
                    "evidence": _format_evidence(fwn_grp),
                }
            )

    # ── 規則 10（新！）：本機 Nginx 正式官網 HTTPS 應用層漏洞掃描聯防（FortiWAN 看不見的加密內容） ──
    for wa in web_attacks:
        src_ip = wa["source_ip"]
        src_display = _fmt_ext_ip(src_ip)
        has_2xx = wa["accepted_2xx"] > 0
        sev = "high" if (has_2xx or wa["count"] >= 15) else "medium"
        findings.append(
            {
                "id": f"web-attack-{src_ip}",
                "severity": sev,
                "threat_level": sev,
                "disposition": "unblocked",
                "disposition_label": "已穿透 HTTPS 抵官網 (需封鎖)" if has_2xx else "官網 Nginx 已回 4xx 攔截",
                "category": "Web 應用層漏洞掃描",
                "rule_code": "NGINX_WEB_ATTACK",
                "raw_source_ip": src_ip,
                "title": f"🌐 官網 HTTPS 遭漏洞掃描：{src_ip}（{', '.join(wa['categories'][:2])}）",
                "source_summary": src_display,
                "target_summary": f"本機 Nginx 官網（抽樣路徑：{', '.join(wa['uris'][:3])}）",
                "event_count": wa["count"],
                "first_seen": wa["first_seen"],
                "last_seen": wa["last_seen"],
                "reason": (
                    f"外部來源 {src_display} 透過合法開放的 80/443 穿透 FortiWAN，針對官網發動 {wa['count']} 次敏感路徑／漏洞探測"
                    + (f"（其中 {wa['accepted_2xx']} 次回傳 HTTP 2xx，請特別留意！）" if has_2xx else "（Nginx 均回傳 403/404 未得逞）。")
                ),
                "recommendation": f"建議將 {src_ip} 加入 FortiWAN 總出口黑名單（或 Nginx deny 清單），避免持續消耗 Web 資源與嘗試新 CVE。",
                "evidence": wa["evidence"],
            }
        )

    # 套用使用者已標記的「已知忽略」狀態
    muted_list: list[dict[str, Any]] = []
    active_findings: list[dict[str, Any]] = []
    for f in findings:
        m = muted_map.get(f["id"])
        if m is not None:
            f["muted"] = True
            f["mute_note"] = m.get("note", "")
            f["muted_at"] = m.get("muted_at", "")
            muted_list.append(f)
        else:
            f["muted"] = False
            f["mute_note"] = ""
            active_findings.append(f)

    # 排序：未阻擋／需處理優先於已攔截，同類再依威脅等級與事件次數排序
    disp_rank = {"unblocked": 0, "blocked": 1}
    sev_rank = {"high": 0, "medium": 1, "blocked": 2, "low": 3}
    active_findings.sort(
        key=lambda f: (
            disp_rank.get(f.get("disposition", "blocked"), 9),
            sev_rank.get(f.get("threat_level", f["severity"]), 9),
            -int(f["event_count"]),
            f["last_seen"],
        )
    )

    action_required_count = sum(1 for f in active_findings if f.get("disposition") == "unblocked")
    blocked_count = sum(1 for f in active_findings if f.get("disposition") == "blocked")
    high_count = sum(1 for f in active_findings if f.get("disposition") == "unblocked" and f["severity"] == "high")
    medium_count = sum(1 for f in active_findings if f.get("disposition") == "unblocked" and f["severity"] == "medium")
    cross_device_count = sum(1 for f in active_findings if f.get("rule_code") == "CROSS_DEVICE_ATTACK")
    c2_hit_count = sum(1 for f in active_findings if f.get("rule_code") in {"INTERNAL_C2_OUTBOUND", "INBOUND_ALLOWED_THREAT"})

    # ── 產出專供 FortiWAN 總出口防火牆封鎖之外部惡意 IP 建議清單 ──
    blocklist_scores: dict[str, dict[str, Any]] = {}
    blockable_codes = {
        "INTERNAL_C2_OUTBOUND",
        "INBOUND_ALLOWED_THREAT",
        "CROSS_DEVICE_ATTACK",
        "NGINX_WEB_ATTACK",
        "SENSITIVE_PORT_ATTACK",
        "PORT_SCAN",
        "HIGH_FREQ_DENY",
    }
    for f in active_findings:
        if f.get("rule_code") not in blockable_codes:
            continue
        src = str(f.get("raw_source_ip") or f.get("source_summary", "").split()[0]).strip()
        src_obj = _parse_ip(src)
        if not src_obj or _is_rfc1918(src_obj) or src_obj.is_link_local or src_obj.is_loopback:
            continue
        orig = classify_ip_origin(src)
        ti = threat_intel.lookup(src) if threat_intel else None
        cur = blocklist_scores.setdefault(
            src,
            {
                "ip": src,
                "origin": orig["tag"],
                "threat_intel": ti or "",
                "hits": 0,
                "reasons": [],
                "urgent": False,
            },
        )
        cur["hits"] += int(f.get("event_count", 0))
        if f.get("category") not in cur["reasons"]:
            cur["reasons"].append(f.get("category"))
        if (f.get("disposition") == "unblocked" and f.get("severity") == "high") or bool(ti):
            cur["urgent"] = True

    recommended_blocklist = sorted(
        blocklist_scores.values(),
        key=lambda x: (0 if x["urgent"] else 1, -x["hits"], x["ip"]),
    )

    important_count = len(important_event_ids)
    noise_count = max(0, total_raw - important_count)
    noise_pct = round((noise_count / total_raw * 100.0), 1) if total_raw > 0 else 0.0

    by_category: dict[str, int] = defaultdict(int)
    for f in active_findings:
        by_category[f["category"]] += 1

    # ── 計算對外暴露面資產對照表 + 「殭屍 / 閒置 VIP 規則」自動健檢 ──
    dnat_hits_by_vip: dict[str, int] = defaultdict(int)
    deny_hits_by_ip: dict[str, int] = defaultdict(int)
    for ev in events:
        if ev.get("log_type") == "NAT" and ev.get("action") == "DNAT" and ev.get("dest_ip"):
            dnat_hits_by_vip[ev["dest_ip"]] += 1
        elif ev.get("log_type") == "FW" and ev.get("action") in {"DENY", "DROP", "BLOCK", "REJECT"} and ev.get("dest_ip"):
            deny_hits_by_ip[ev["dest_ip"]] += 1

    exposed_inventory: list[dict[str, Any]] = []
    zombie_vip_count = 0
    for a in assets_list:
        vip = a.get("vip", "")
        internal = a.get("internal_ip", "")
        hist = vip_history_map.get(vip, {})
        total_hist = int(hist.get("total_hits", 0))
        deny_cnt = deny_hits_by_ip.get(vip, 0) + (deny_hits_by_ip.get(internal, 0) if internal and internal != vip else 0)
        vm_info = guest_map.get(internal)
        vm_state = vm_info.get("power_state", "") if vm_info else ""
        label = a.get("label", "") or (f"{vm_info['name']} ({vm_info['host']})" if vm_info else "")

        # 自動診斷殭屍 / 高風險暴露規則
        zombie_status = "normal"
        auto_note = a.get("risk_note", "")
        if vm_info and vm_state and vm_state != "running":
            zombie_status = "zombie_vm_off"
            zombie_vip_count += 1
            auto_note = f"⚠️ 殭屍規則：內網目標 VM ({vm_info['name']}) 已關機，建議關閉此對外 VIP！"
        elif total_hist == 0 and deny_cnt >= 5:
            zombie_status = "unused_exposed"
            zombie_vip_count += 1
            auto_note = f"🧹 疑似閒置暴露：留存期間 0 次合法 DNAT 流量，卻遭外網掃描 {deny_cnt} 次（建議檢討收斂）"
        elif a.get("any_port") and not auto_note:
            auto_note = "⚠️ 全埠開放 (Any Port)，建議收斂至必要服務埠"

        exposed_inventory.append(
            {
                "vip": vip,
                "internal_ip": internal,
                "label": label,
                "vm_power_state": vm_state or "unknown",
                "services": a.get("services", ""),
                "any_port": bool(a.get("any_port", False)),
                "zombie_status": zombie_status,
                "risk_note": auto_note,
                "dnat_hits": dnat_hits_by_vip.get(vip, 0),
                "total_history_hits": total_hist,
                "last_hit_at": hist.get("last_seen", ""),
                "deny_hits": deny_cnt,
            }
        )

    return {
        "window_hours": window_hours,
        "asa_correlation_enabled": bool(asa_map),
        "guest_inventory_count": len(guest_map),
        "threat_intel_stats": {
            "enabled": bool(threat_intel and threat_intel.enabled),
            "ip_count": len(threat_intel.bad_ips) if threat_intel else 0,
            "cidr_count": len(threat_intel.bad_nets) if threat_intel else 0,
        },
        "summary": {
            "total_raw_logs": total_raw,
            "important_log_count": important_count,
            "noise_filtered_count": noise_count,
            "noise_reduction_pct": noise_pct,
            "total_findings": len(active_findings),
            "muted_count": len(muted_list),
            "action_required_count": action_required_count,
            "blocked_count": blocked_count,
            "cross_device_count": cross_device_count,
            "c2_hit_count": c2_hit_count,
            "zombie_vip_count": zombie_vip_count,
            "high_count": high_count,
            "medium_count": medium_count,
            "abnormal_internal_hosts_count": len(abnormal_internal_hosts),
            "abnormal_internal_hosts": sorted(abnormal_internal_hosts),
            "by_category": dict(by_category),
        },
        "recommended_blocklist": recommended_blocklist,
        "exposed_inventory": exposed_inventory,
        "findings": active_findings,
        "muted_findings": muted_list,
    }


def _format_evidence(group: list[dict[str, Any]], max_items: int = 10) -> list[dict[str, Any]]:
    ordered = sorted(group, key=lambda e: e.get("received_at", ""), reverse=True)[:max_items]
    return [
        {
            "received_at": e.get("received_at", ""),
            "log_type": e.get("log_type", ""),
            "action": e.get("action", ""),
            "protocol": e.get("protocol", ""),
            "source": f"{e.get('source_ip', '')}:{e['source_port']}" if e.get("source_port") else e.get("source_ip", ""),
            "dest": f"{e.get('dest_ip', '')}:{e['dest_port']}" if e.get("dest_port") else e.get("dest_ip", ""),
            "message": e.get("message", ""),
        }
        for e in ordered
    ]
