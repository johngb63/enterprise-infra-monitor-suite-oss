"""Zabbix 整合匯出器（支援 LLD 自動探索與 HTTP Agent Dependent Items）。"""

from __future__ import annotations

from typing import Any

from app.models import PollSnapshot


def build_zabbix_lld(snapshot: PollSnapshot | None) -> dict[str, Any]:
    """產生 Zabbix Low-Level Discovery (LLD) JSON，探索 Site-to-Site L2L 通道與 VPN 類型。"""
    if snapshot is None:
        return {"data": []}

    l2l_peers: list[dict[str, str]] = []
    seen_peers: set[str] = set()
    for s in snapshot.sessions:
        if s.session_type == "l2l" and s.public_ip and s.public_ip not in seen_peers:
            seen_peers.add(s.public_ip)
            l2l_peers.append(
                {
                    "{#PEER_IP}": s.public_ip,
                    "{#TUNNEL_GROUP}": s.tunnel_group or s.public_ip,
                    "{#GROUP_POLICY}": s.group_policy or "default",
                }
            )
    return {"data": l2l_peers}


def build_zabbix_stats(
    snapshot: PollSnapshot | None,
    source_ip_intel: list[dict[str, Any]],
) -> dict[str, Any]:
    """產生單一 JSON 供 Zabbix HTTP Agent 主項目抓取，再由 Dependent Items 以 JSONPath 拆解。"""
    if snapshot is None:
        return {"status": "no_data", "total_sessions": 0}

    by_type = {
        "anyconnect": 0,
        "l2l": 0,
        "ra_ipsec": 0,
        "webvpn": 0,
    }
    l2l_map: dict[str, dict[str, Any]] = {}
    total_tx = 0
    total_rx = 0

    for s in snapshot.sessions:
        total_tx += s.bytes_tx
        total_rx += s.bytes_rx
        if s.session_type == "anyconnect":
            by_type["anyconnect"] += 1
        elif s.session_type == "l2l":
            by_type["l2l"] += 1
            l2l_map[s.public_ip] = {
                "up": 1,
                "bytes_tx": s.bytes_tx,
                "bytes_rx": s.bytes_rx,
                "duration": s.duration,
                "encryption": s.encryption,
                "group_policy": s.group_policy,
            }
        elif s.session_type in {"ra-ikev1-ipsec", "ra-ikev2-ipsec"}:
            by_type["ra_ipsec"] += 1
        elif s.session_type == "webvpn":
            by_type["webvpn"] += 1

    bruteforce_ips = [x["source_ip"] for x in source_ip_intel if x["suspected_bruteforce"]]
    total_fail_24h = sum(x["fail_24h"] for x in source_ip_intel)

    return {
        "device_name": snapshot.device_name,
        "device_host": snapshot.device_host,
        "collected_at": snapshot.collected_at,
        "collector_status": snapshot.collector_status,
        "collector_up": 1 if snapshot.collector_status in {"ok", "degraded"} else 0,
        "total_sessions": len(snapshot.sessions),
        "counts": by_type,
        "total_bytes_tx": total_tx,
        "total_bytes_rx": total_rx,
        "ipsec_sa_total_errors": sum(sa.send_errors + sa.recv_errors for sa in snapshot.ipsec_sas),
        "auth_failures_24h": total_fail_24h,
        "suspected_bruteforce_count": len(bruteforce_ips),
        "suspected_bruteforce_ips": bruteforce_ips,
        "l2l_peers": l2l_map,
    }
