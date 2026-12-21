"""網路交換器健康評估、智慧告警規則與 CDP/LLDP 自動拓樸建置器。"""

from __future__ import annotations

from typing import Any

from app.config import AlertThresholds
from app.models import NetworkAlert, NetworkSnapshot, SwitchStatus


def evaluate_alerts_and_health(
    switches: list[SwitchStatus],
    thresholds: AlertThresholds,
    muted_keys: set[str] | None = None,
) -> list[NetworkAlert]:
    """評估全部交換器健康狀態並產生去重後的告警清單（自動排除空 PSU 槽與一般 Access 埠拔線雜訊）。"""
    muted = muted_keys or set()
    alerts: list[NetworkAlert] = []

    def add(key: str, sev: str, cat: str, target: str, title: str, msg: str, rec: str = "") -> None:
        alerts.append(
            NetworkAlert(
                alert_key=key,
                severity=sev,
                category=cat,
                target=target,
                title=title,
                message=msg,
                recommendation=rec,
                muted=key in muted,
            )
        )

    for sw in switches:
        sw_issues: list[str] = []
        sw_sev = "ok"

        def bump(sev: str, issue: str) -> None:
            nonlocal sw_sev
            sw_issues.append(issue)
            if sev == "critical":
                sw_sev = "critical"
            elif sev == "warning" and sw_sev == "ok":
                sw_sev = "warning"

        target_lbl = f"{sw.name} ({sw.ip})"

        # 1. 存活與 SNMP 可達性
        if not sw.reachable:
            msg = sw.error or "ICMP 與 SNMP 均無回應"
            bump("critical", "設備離線")
            add(
                f"net:down:{sw.ip}",
                "critical",
                "availability",
                target_lbl,
                f"交換器離線：{sw.name} ({sw.ip})",
                msg,
                "立即確認機櫃電源、上行線路與管理 VLAN 連通性！",
            )
            sw.overall_health = sw_sev
            sw.issues = sw_issues
            continue

        if sw.monitor_mode == "snmp" and not sw.snmp_ok:
            bump("warning", "SNMP 逾時（ICMP 可達）")
            add(
                f"net:snmp:{sw.ip}",
                "warning",
                "availability",
                target_lbl,
                f"SNMP 無回應：{sw.name} ({sw.ip})",
                sw.error or "ICMP Ping 正常但 SNMPv2c/v3 查詢逾時。",
                "檢查 snmp-server server 是否啟用、Community/ACL 是否放行監控主機。",
            )

        if sw.icmp_rtt_ms is not None and sw.icmp_rtt_ms >= thresholds.icmp_rtt_warn_ms:
            bump("warning", f"ICMP 延遲偏高 ({sw.icmp_rtt_ms} ms)")
            add(
                f"net:rtt:{sw.ip}",
                "warning",
                "availability",
                target_lbl,
                f"管理延遲偏高：{sw.name} ({sw.icmp_rtt_ms} ms)",
                f"ICMP RTT {sw.icmp_rtt_ms} ms ≥ 門檻 {thresholds.icmp_rtt_warn_ms} ms",
                "確認管理介面 CPU 負載或上行線路是否壅塞。",
            )

        # 2. CPU / 記憶體
        if sw.cpu_pct is not None:
            if sw.cpu_pct >= thresholds.cpu_crit_pct:
                bump("critical", f"CPU 過高 ({sw.cpu_pct:.0f}%)")
                add(
                    f"net:cpu:{sw.ip}",
                    "critical",
                    "hardware",
                    target_lbl,
                    f"交換器 CPU 飆高：{sw.name} ({sw.cpu_pct:.0f}%)",
                    f"5 分鐘平均 CPU 為 {sw.cpu_pct:.1f}%（門檻 {thresholds.cpu_crit_pct:.0f}%）",
                    "檢查是否有廣播風暴、STP 震盪或異常管理流量。",
                )
            elif sw.cpu_pct >= thresholds.cpu_warn_pct:
                bump("warning", f"CPU 偏高 ({sw.cpu_pct:.0f}%)")
                add(
                    f"net:cpu:{sw.ip}",
                    "warning",
                    "hardware",
                    target_lbl,
                    f"交換器 CPU 偏高：{sw.name} ({sw.cpu_pct:.0f}%)",
                    f"5 分鐘平均 CPU 為 {sw.cpu_pct:.1f}%（門檻 {thresholds.cpu_warn_pct:.0f}%）",
                    "建議登入執行 show processes cpu sorted 檢視。",
                )

        if sw.mem_pct is not None:
            if sw.mem_pct >= thresholds.mem_crit_pct:
                bump("critical", f"記憶體過高 ({sw.mem_pct:.1f}%)")
                add(
                    f"net:mem:{sw.ip}",
                    "critical",
                    "hardware",
                    target_lbl,
                    f"交換器記憶體不足：{sw.name} ({sw.mem_pct:.1f}%)",
                    f"已用 {sw.mem_used_mb} MB / 剩餘 {sw.mem_free_mb} MB",
                    "檢視 show memory statistics 並排查記憶體洩漏。",
                )
            elif sw.mem_pct >= thresholds.mem_warn_pct:
                bump("warning", f"記憶體偏高 ({sw.mem_pct:.1f}%)")
                add(
                    f"net:mem:{sw.ip}",
                    "warning",
                    "hardware",
                    target_lbl,
                    f"交換器記憶體偏高：{sw.name} ({sw.mem_pct:.1f}%)",
                    f"已用 {sw.mem_used_mb} MB / 剩餘 {sw.mem_free_mb} MB",
                    "建議持續觀察記憶體趨勢。",
                )

        # 3. 實體感測器：PSU / Fan / Temp / Stack（自動忽略 present=False 的空電源槽）
        for s in sw.sensors:
            if not s.present:
                continue
            if s.sensor_type in ("psu", "fan"):
                if s.state_code in (3, 4, 6):  # critical / shutdown / notFunctioning
                    bump("critical", f"{s.sensor_type.upper()} 異常 ({s.name})")
                    add(
                        f"net:{s.sensor_type}:{sw.ip}:{s.sensor_id}",
                        "critical",
                        "hardware",
                        f"{sw.name} / {s.name}",
                        f"硬體 {s.sensor_type.upper()} 故障：{sw.name} ({s.state_text})",
                        f"{s.name} 目前狀態為 {s.state_text}",
                        "請立即安排備料更換該電源或風扇模組。",
                    )
                elif s.state_code == 2:  # warning
                    bump("warning", f"{s.sensor_type.upper()} 警告 ({s.name})")
                    add(
                        f"net:{s.sensor_type}:{sw.ip}:{s.sensor_id}",
                        "warning",
                        "hardware",
                        f"{sw.name} / {s.name}",
                        f"硬體 {s.sensor_type.upper()} 警告：{sw.name}",
                        f"{s.name} 目前狀態為 {s.state_text}",
                        "建議檢視環境與模組狀態。",
                    )
            elif s.sensor_type == "temp" and s.value is not None:
                if s.value >= thresholds.temp_crit_c or s.state_code in (3, 4):
                    bump("critical", f"溫度過高 ({s.value:.0f}°C)")
                    add(
                        f"net:temp:{sw.ip}:{s.sensor_id}",
                        "critical",
                        "hardware",
                        f"{sw.name} / {s.name}",
                        f"交換器過溫：{sw.name} ({s.value:.0f}°C)",
                        f"{s.name} 溫度 {s.value:.0f}°C（門檻 {thresholds.temp_crit_c:.0f}°C）",
                        "立即檢查機房空調與機櫃風扇散熱。",
                    )
                elif s.value >= thresholds.temp_warn_c or s.state_code == 2:
                    bump("warning", f"溫度偏高 ({s.value:.0f}°C)")
                    add(
                        f"net:temp:{sw.ip}:{s.sensor_id}",
                        "warning",
                        "hardware",
                        f"{sw.name} / {s.name}",
                        f"交換器溫度偏高：{sw.name} ({s.value:.0f}°C)",
                        f"{s.name} 溫度 {s.value:.0f}°C（門檻 {thresholds.temp_warn_c:.0f}°C）",
                        "確認機房冷氣出風與濾網清潔。",
                    )
            elif s.sensor_type == "stack" and s.state_code not in (4,):  # 4 = ready
                bump("critical", f"Stack 異常 ({s.name}: {s.state_text})")
                add(
                    f"net:stack:{sw.ip}:{s.sensor_id}",
                    "critical",
                    "hardware",
                    f"{sw.name} / {s.name}",
                    f"堆疊成員異常：{sw.name} ({s.state_text})",
                    f"{s.name} 狀態為 {s.state_text}（預期 ready）",
                    "檢查堆疊線纜與成員開機狀態。",
                )

        # 4. Port-Channel 成員冗餘告警
        for pc in sw.port_channels:
            up_cnt = len(pc.up_members)
            if pc.oper_status != "up" or (pc.expected_members > 0 and up_cnt == 0):
                bump("critical", f"{pc.name} 全斷")
                add(
                    f"net:po:{sw.ip}:{pc.name}",
                    "critical",
                    "port-channel",
                    f"{sw.name} / {pc.name}",
                    f"Port-Channel 全斷：{sw.name} {pc.name}",
                    f"狀態 {pc.oper_status}，活躍成員 {up_cnt}/{pc.expected_members or len(pc.members)}",
                    "立即檢查聚合骨幹實體線纜與對端交換器狀態！",
                )
            elif pc.expected_members > 0 and up_cnt < pc.expected_members:
                missing = ", ".join(pc.down_members) if pc.down_members else "部分成員"
                bump("warning", f"{pc.name} 降級 ({up_cnt}/{pc.expected_members})")
                add(
                    f"net:po:{sw.ip}:{pc.name}",
                    "warning",
                    "port-channel",
                    f"{sw.name} / {pc.name}",
                    f"Port-Channel 降級：{sw.name} {pc.name} ({up_cnt}/{pc.expected_members})",
                    f"掉線成員：{missing}（其餘 {up_cnt} 條仍在運作中）",
                    "建議儘速排查掉線的網路線、光模組或對端埠。",
                )

        # 5. 關鍵埠 / Uplink 斷線、頻寬壅塞、錯誤增量與震盪
        for iface in sw.interfaces:
            if iface.port_role == "port-channel":
                continue
            label = f"{iface.name}" + (f" ({iface.neighbor_label})" if iface.neighbor_label else (f" ({iface.alias})" if iface.alias else ""))
            if iface.is_critical and iface.admin_status == "up" and iface.oper_status != "up":
                sev = "critical" if iface.is_uplink or iface.speed_mbps >= 10000 else "warning"
                bump(sev, f"關鍵埠斷線 ({iface.name})")
                add(
                    f"net:portdown:{sw.ip}:{iface.name}",
                    sev,
                    "port",
                    f"{sw.name} / {label}",
                    f"關鍵埠斷線：{sw.name} {iface.name}",
                    f"管理狀態 up、運作狀態 {iface.oper_status}（速率標稱 {iface.speed_mbps} Mbps）",
                    "檢查接線、光模組/SFP 或對端伺服器/交換器狀態。",
                )

            if iface.oper_status == "up":
                if iface.util_pct >= thresholds.bw_crit_pct:
                    bump("warning", f"{iface.name} 頻寬滿載 ({iface.util_pct:.0f}%)")
                    add(
                        f"net:bw:{sw.ip}:{iface.name}",
                        "critical",
                        "traffic",
                        f"{sw.name} / {label}",
                        f"介面頻寬逼近飽和：{sw.name} {iface.name} ({iface.util_pct:.1f}%)",
                        f"Rx {iface.in_mbps:.1f} / Tx {iface.out_mbps:.1f} Mbps（{iface.speed_mbps} Mbps）",
                        "確認是否為備份、vMotion 或異常流量，評估升級頻寬。",
                    )
                elif iface.util_pct >= thresholds.bw_warn_pct:
                    bump("warning", f"{iface.name} 頻寬偏高 ({iface.util_pct:.0f}%)")
                    add(
                        f"net:bw:{sw.ip}:{iface.name}",
                        "warning",
                        "traffic",
                        f"{sw.name} / {label}",
                        f"介面頻寬偏高：{sw.name} {iface.name} ({iface.util_pct:.1f}%)",
                        f"Rx {iface.in_mbps:.1f} / Tx {iface.out_mbps:.1f} Mbps（{iface.speed_mbps} Mbps）",
                        "持續觀察尖峰流量來源。",
                    )

                err_d = iface.in_error_delta + iface.out_error_delta
                disc_d = iface.in_discard_delta + iface.out_discard_delta
                if err_d >= thresholds.error_delta_warn:
                    bump("warning", f"{iface.name} 錯誤增量 (+{err_d})")
                    add(
                        f"net:err:{sw.ip}:{iface.name}",
                        "warning",
                        "error",
                        f"{sw.name} / {label}",
                        f"介面封包錯誤增加：{sw.name} {iface.name} (+{err_d})",
                        f"本輪新增 InErr +{iface.in_error_delta} / OutErr +{iface.out_error_delta}",
                        "檢查實體網路線接觸、雙工協商 (Duplex) 或光模組光衰。",
                    )
                elif disc_d >= thresholds.discard_delta_warn:
                    bump("warning", f"{iface.name} 丟包增量 (+{disc_d})")
                    add(
                        f"net:disc:{sw.ip}:{iface.name}",
                        "warning",
                        "error",
                        f"{sw.name} / {label}",
                        f"介面緩衝丟包增加：{sw.name} {iface.name} (+{disc_d})",
                        f"本輪新增 InDisc +{iface.in_discard_delta} / OutDisc +{iface.out_discard_delta}",
                        "確認是否出現微突發流量 (Microburst) 或 QoS 佇列壅塞。",
                    )

            if iface.is_critical and iface.flap_count >= thresholds.flap_window_alert:
                bump("warning", f"{iface.name} 狀態震盪 ({iface.flap_count} 次)")
                add(
                    f"net:flap:{sw.ip}:{iface.name}",
                    "warning",
                    "port",
                    f"{sw.name} / {label}",
                    f"關鍵埠震盪 (Flapping)：{sw.name} {iface.name}",
                    f"近期已切換 UP/DOWN {iface.flap_count} 次（最後變動 {iface.last_change_at}）",
                    "排查網路線水晶頭、SFP 接觸不良或對端網卡驅動。",
                )

        sw.overall_health = sw_sev
        sw.issues = sw_issues

    return alerts


def _norm_port(name: str) -> str:
    s = name.strip().lower()
    s = s.replace("tengigabitethernet", "te")
    s = s.replace("gigabitethernet", "gi")
    s = s.replace("fastethernet", "fa")
    s = s.replace("port-channel", "po")
    return s


def build_topology(
    switches: list[SwitchStatus],
    unmanaged_notes: list[dict[str, str]] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """依據已採集之交換器與 CDP/LLDP 鄰居自動產生互動式拓樸圖 Nodes & Edges（含雙向去重與聚合）。"""
    nodes_by_id: dict[str, dict[str, Any]] = {}
    ip_to_id: dict[str, str] = {}
    name_to_id: dict[str, str] = {}

    # 1. 先放所有已納管交換器
    for sw in switches:
        nid = sw.ip
        nodes_by_id[nid] = {
            "id": nid,
            "name": sw.name,
            "sys_name": sw.sys_name or sw.name,
            "ip": sw.ip,
            "model": sw.model or "Switch",
            "role": sw.role,
            "health": sw.overall_health,
            "managed": True,
            "monitor_mode": sw.monitor_mode,
            "up_ports": sw.up_ports,
            "total_ports": sw.total_ports,
            "cpu_pct": sw.cpu_pct,
        }
        ip_to_id[sw.ip] = nid
        if sw.name:
            name_to_id[sw.name.lower()] = nid
        if sw.sys_name:
            name_to_id[sw.sys_name.lower()] = nid

    # 2. 補入 CDP 發現但未直接納管的鄰居（如未開 SNMP 或待確認 IPv4 之裝置）
    def ensure_remote_node(rem_dev: str, rem_ip: str, rem_plat: str) -> str:
        if rem_ip and rem_ip in ip_to_id:
            return ip_to_id[rem_ip]
        if rem_dev and rem_dev.lower() in name_to_id:
            return name_to_id[rem_dev.lower()]
        # 避免把 IPv6 link-local 當作獨立重複節點
        clean_ip = rem_ip if (rem_ip and ":" not in rem_ip) else ""
        nid = clean_ip or f"disc:{rem_dev}"
        if nid not in nodes_by_id:
            nodes_by_id[nid] = {
                "id": nid,
                "name": rem_dev,
                "sys_name": rem_dev,
                "ip": clean_ip or "IPv6/待查 IP",
                "model": rem_plat.replace("cisco ", "").replace("Cisco ", "").split(" (")[0] if rem_plat else "Discovered",
                "role": "access",
                "health": "unknown",
                "managed": False,
                "monitor_mode": "cdp-only",
                "up_ports": 0,
                "total_ports": 0,
                "cpu_pct": None,
            }
            if clean_ip:
                ip_to_id[clean_ip] = nid
            name_to_id[rem_dev.lower()] = nid
        return nid

    # 3. 合併雙向與多條 Port-Channel 連線（含即時流量彙總與錯誤增量）
    edge_map: dict[tuple[str, str], dict[str, Any]] = {}
    for sw in switches:
        src = sw.ip
        if_map = {i.name: i for i in sw.interfaces}
        for nb in sw.neighbors:
            dst = ensure_remote_node(nb.remote_device, nb.remote_ip, nb.remote_platform)
            if src == dst:
                continue
            pair = (src, dst) if src < dst else (dst, src)
            e = edge_map.setdefault(
                pair,
                {
                    "source": pair[0],
                    "target": pair[1],
                    "links": [],
                    "speed_mbps": 0,
                    "status": "up",
                    "is_endpoint": False,
                },
            )
            li = if_map.get(nb.local_port)
            spd = li.speed_mbps if li else 0
            st = li.oper_status if li else "up"
            link_sig = tuple(sorted([f"{src}:{_norm_port(nb.local_port)}", f"{dst}:{_norm_port(nb.remote_port)}"]))
            existing = next((x for x in e["links"] if x["sig"] == link_sig), None)
            if not existing:
                e["links"].append(
                    {
                        "sig": link_sig,
                        "from": src,
                        "from_port": nb.local_port,
                        "to": dst,
                        "to_port": nb.remote_port,
                        "speed_mbps": spd,
                        "status": st,
                        "in_mbps": float(li.in_mbps) if li else 0.0,
                        "out_mbps": float(li.out_mbps) if li else 0.0,
                        "err_delta": (li.in_error_delta + li.out_error_delta) if li else 0,
                        "disc_delta": (li.in_discard_delta + li.out_discard_delta) if li else 0,
                    }
                )
            elif li and existing["in_mbps"] == 0.0 and existing["out_mbps"] == 0.0:
                existing["in_mbps"] = float(li.in_mbps)
                existing["out_mbps"] = float(li.out_mbps)
            if spd > e["speed_mbps"]:
                e["speed_mbps"] = spd
            if st != "up":
                e["status"] = "degraded"

        # 補入已標註關鍵端點（如 Proxmox / SA3400D / iDRAC）且無 CDP 之關鍵埠
        for iface in sw.interfaces:
            if not iface.is_critical or iface.is_uplink or iface.port_role == "port-channel":
                continue
            if iface.neighbor_label or not iface.alias:
                continue
            ep_id = f"ep:{sw.ip}:{iface.name}"
            if ep_id not in nodes_by_id:
                nodes_by_id[ep_id] = {
                    "id": ep_id,
                    "name": iface.alias,
                    "sys_name": iface.alias,
                    "ip": "",
                    "model": f"{iface.speed_mbps // 1000}G" if iface.speed_mbps >= 1000 else f"{iface.speed_mbps}M",
                    "role": "endpoint",
                    "health": "ok" if iface.oper_status == "up" else "critical",
                    "managed": False,
                    "monitor_mode": "port-label",
                    "up_ports": 1 if iface.oper_status == "up" else 0,
                    "total_ports": 1,
                    "cpu_pct": None,
                }
            pair = (sw.ip, ep_id)
            edge_map[pair] = {
                "source": sw.ip,
                "target": ep_id,
                "links": [
                    {
                        "sig": (sw.ip, iface.name, ep_id),
                        "from": sw.ip,
                        "from_port": iface.name,
                        "to": ep_id,
                        "to_port": "NIC",
                        "speed_mbps": iface.speed_mbps,
                        "status": iface.oper_status,
                        "in_mbps": float(iface.in_mbps),
                        "out_mbps": float(iface.out_mbps),
                        "err_delta": iface.in_error_delta + iface.out_error_delta,
                        "disc_delta": iface.in_discard_delta + iface.out_discard_delta,
                    }
                ],
                "speed_mbps": iface.speed_mbps,
                "status": "up" if iface.oper_status == "up" else "degraded",
                "is_endpoint": True,
            }

    edges: list[dict[str, Any]] = []
    for e in edge_map.values():
        cnt = len(e["links"])
        spd = e["speed_mbps"]
        spd_lbl = f"{spd // 1000}G" if spd >= 1000 else (f"{spd}M" if spd > 0 else "")
        lbl = f"Po ×{cnt} ({spd_lbl})" if cnt > 1 and spd_lbl else (f"×{cnt}" if cnt > 1 else spd_lbl)
        in_m = round(sum(float(l.get("in_mbps", 0.0)) for l in e["links"]), 2)
        out_m = round(sum(float(l.get("out_mbps", 0.0)) for l in e["links"]), 2)
        tot_cap = spd * cnt if spd > 0 else 0
        util_pct = round(min(100.0, max(in_m, out_m) / tot_cap * 100.0), 2) if tot_cap > 0 else 0.0
        err_d = sum(int(l.get("err_delta", 0)) for l in e["links"])
        disc_d = sum(int(l.get("disc_delta", 0)) for l in e["links"])
        edges.append(
            {
                "source": e["source"],
                "target": e["target"],
                "link_count": cnt,
                "speed_mbps": spd,
                "capacity_mbps": tot_cap,
                "label": lbl,
                "status": e["status"],
                "in_mbps": in_m,
                "out_mbps": out_m,
                "util_pct": util_pct,
                "err_delta": err_d,
                "disc_delta": disc_d,
                "is_endpoint": bool(e.get("is_endpoint", False)),
                "details": [f"{l['from_port']} ↔ {l['to_port']}" for l in e["links"]],
            }
        )

    # 補充手動註記之待確認設備（不重複）
    for note_item in unmanaged_notes or []:
        ip = str(note_item.get("ip") or "")
        name = str(note_item.get("name") or "")
        if ip and ip in nodes_by_id:
            continue
        if name and name.lower() in name_to_id:
            continue
        nid = ip or f"note:{name}"
        nodes_by_id[nid] = {
            "id": nid,
            "name": name or ip,
            "sys_name": name,
            "ip": ip or "待確認 IPv4",
            "model": str(note_item.get("model") or "Switch"),
            "role": "access",
            "health": "unknown",
            "managed": False,
            "monitor_mode": "unmanaged",
            "up_ports": 0,
            "total_ports": 0,
            "cpu_pct": None,
        }

    return list(nodes_by_id.values()), edges


def build_summary(snap: NetworkSnapshot) -> dict[str, Any]:
    managed = len(snap.switches)
    online = sum(1 for s in snap.switches if s.reachable)
    snmp_ok = sum(1 for s in snap.switches if s.snmp_ok)
    total_ports = sum(s.total_ports for s in snap.switches)
    up_ports = sum(s.up_ports for s in snap.switches)
    po_total = sum(len(s.port_channels) for s in snap.switches)
    po_ok = sum(
        1
        for s in snap.switches
        for p in s.port_channels
        if p.oper_status == "up" and (p.expected_members == 0 or len(p.up_members) >= p.expected_members)
    )
    total_in_mbps = round(sum(i.in_mbps for s in snap.switches for i in s.interfaces if i.is_uplink), 2)
    total_out_mbps = round(sum(i.out_mbps for s in snap.switches for i in s.interfaces if i.is_uplink), 2)
    active_alerts = [a for a in snap.alerts if not a.muted]
    crit_cnt = sum(1 for a in active_alerts if a.severity == "critical")
    warn_cnt = sum(1 for a in active_alerts if a.severity == "warning")

    return {
        "devices_total": managed,
        "devices_online": online,
        "devices_snmp_ok": snmp_ok,
        "total_ports": total_ports,
        "up_ports": up_ports,
        "port_channels_total": po_total,
        "port_channels_healthy": po_ok,
        "uplink_in_mbps": total_in_mbps,
        "uplink_out_mbps": total_out_mbps,
        "alerts_critical": crit_cnt,
        "alerts_warning": warn_cnt,
        "alerts_total": len(active_alerts),
        "topology_nodes": len(snap.topology_nodes),
        "topology_edges": len(snap.topology_edges),
    }
