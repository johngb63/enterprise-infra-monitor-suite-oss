"""Prometheus /metrics 指標產生器。"""

from __future__ import annotations

from typing import Any

from prometheus_client import CollectorRegistry, Gauge, generate_latest

from app.models import PollSnapshot


def render_prometheus_metrics(
    snapshot: PollSnapshot | None,
    source_ip_intel: list[dict[str, Any]],
) -> bytes:
    """根據最新快照與來源 IP 情報產生 Prometheus Exposition Format 位元組流。"""
    registry = CollectorRegistry()

    collector_up = Gauge(
        "asa_vpn_collector_up",
        "ASA VPN collector status (1=ok, 0.5=degraded, 0=error)",
        ["device", "host"],
        registry=registry,
    )
    active_by_type = Gauge(
        "asa_vpn_active_sessions",
        "Current active VPN sessions grouped by session_type",
        ["device", "session_type"],
        registry=registry,
    )
    sess_tx = Gauge(
        "asa_vpn_session_bytes_tx",
        "Transmitted bytes for an active VPN session",
        ["device", "session_type", "username", "public_ip", "assigned_ip", "tunnel_group"],
        registry=registry,
    )
    sess_rx = Gauge(
        "asa_vpn_session_bytes_rx",
        "Received bytes for an active VPN session",
        ["device", "session_type", "username", "public_ip", "assigned_ip", "tunnel_group"],
        registry=registry,
    )
    sa_encaps = Gauge(
        "asa_vpn_ipsec_sa_pkts_encaps",
        "IPsec SA encapsulated packets",
        ["device", "peer_ip", "local_ident", "remote_ident"],
        registry=registry,
    )
    sa_decaps = Gauge(
        "asa_vpn_ipsec_sa_pkts_decaps",
        "IPsec SA decapsulated packets",
        ["device", "peer_ip", "local_ident", "remote_ident"],
        registry=registry,
    )
    sa_errors = Gauge(
        "asa_vpn_ipsec_sa_errors",
        "IPsec SA send/recv error packets",
        ["device", "peer_ip", "direction"],
        registry=registry,
    )
    ip_fail_24h = Gauge(
        "asa_vpn_source_ip_auth_failures_24h",
        "Authentication/IKE failure count by source IP over the last 24h",
        ["device", "source_ip"],
        registry=registry,
    )
    ip_bruteforce = Gauge(
        "asa_vpn_source_ip_suspected_bruteforce",
        "1 if source IP exceeded failed login threshold",
        ["device", "source_ip"],
        registry=registry,
    )

    device = snapshot.device_name if snapshot else "unknown"
    host = snapshot.device_host if snapshot else "unknown"

    if snapshot is None:
        collector_up.labels(device=device, host=host).set(0)
        return generate_latest(registry)

    status_val = 1.0 if snapshot.collector_status == "ok" else (0.5 if snapshot.collector_status == "degraded" else 0.0)
    collector_up.labels(device=device, host=host).set(status_val)

    counts: dict[str, int] = {
        "anyconnect": 0,
        "l2l": 0,
        "ra-ikev1-ipsec": 0,
        "ra-ikev2-ipsec": 0,
        "webvpn": 0,
    }
    for s in snapshot.sessions:
        counts[s.session_type] = counts.get(s.session_type, 0) + 1
        labels = {
            "device": device,
            "session_type": s.session_type,
            "username": s.username or "unknown",
            "public_ip": s.public_ip or "unknown",
            "assigned_ip": s.assigned_ip or "",
            "tunnel_group": s.tunnel_group or "",
        }
        sess_tx.labels(**labels).set(s.bytes_tx)
        sess_rx.labels(**labels).set(s.bytes_rx)

    for stype, cnt in counts.items():
        active_by_type.labels(device=device, session_type=stype).set(cnt)

    for sa in snapshot.ipsec_sas:
        sa_encaps.labels(
            device=device,
            peer_ip=sa.peer_ip,
            local_ident=sa.local_ident,
            remote_ident=sa.remote_ident,
        ).set(sa.pkts_encaps)
        sa_decaps.labels(
            device=device,
            peer_ip=sa.peer_ip,
            local_ident=sa.local_ident,
            remote_ident=sa.remote_ident,
        ).set(sa.pkts_decaps)
        sa_errors.labels(device=device, peer_ip=sa.peer_ip, direction="send").set(sa.send_errors)
        sa_errors.labels(device=device, peer_ip=sa.peer_ip, direction="recv").set(sa.recv_errors)

    for item in source_ip_intel:
        if item["fail_24h"] > 0 or item["suspected_bruteforce"]:
            ip_fail_24h.labels(device=device, source_ip=item["source_ip"]).set(item["fail_24h"])
            ip_bruteforce.labels(device=device, source_ip=item["source_ip"]).set(
                1 if item["suspected_bruteforce"] else 0
            )

    return generate_latest(registry)
