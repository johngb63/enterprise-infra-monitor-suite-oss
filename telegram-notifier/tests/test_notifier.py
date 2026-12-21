"""it-telegram-notifier 自動化測試（全站 JSON 解析、HTML 安全跳脫、狀態機與白名單驗證）。"""

from __future__ import annotations

import asyncio
from dataclasses import replace
from pathlib import Path

from app.notifier import (
    MonitorCheckResult,
    MonitorTarget,
    NormalizedAlert,
    NotifierConfig,
    TelegramNotifierDaemon,
    format_alert_message,
    format_status_summary,
    parse_monitor_overview,
)


def test_parse_all_four_monitors() -> None:
    asa = parse_monitor_overview(
        MonitorTarget(id="asa", label="Cisco ASA VPN", url="http://127.0.0.1:8080", public_url="http://192.168.10.88:8080"),
        {
            "snapshot": {"collector_status": "ok", "summary": [{"active": 5}]},
            "alerts": {"bruteforce_count": 2, "auth_failures_24h": 21},
        },
    )
    assert asa.crit_count == 1
    assert "在線 VPN 5 條" in asa.summary_line

    fwn = parse_monitor_overview(
        MonitorTarget(id="fortiwan", label="FortiWAN", url="http://127.0.0.1:8081", public_url="http://192.168.10.88:8081"),
        {
            "snapshot": {
                "collector_status": "ok",
                "system": {"connections": 1700, "active_users": 48},
                "wan_links": [{"name": "WAN 1", "status": "down", "total_mbps": 0.0, "ipv4_address": "1.2.3.4"}],
            },
            "alerts_active": [
                {
                    "id": "cross-asa-fwn-165.154.243.124",
                    "level": "warning",
                    "target": "165.154.243.124",
                    "title": "跨設備探測",
                    "detail": "165.154.243.124 → ASA VPN 失敗 3 次（帳號：admin）｜FortiWAN DENY 5 / ACCEPT 0",
                    "recommendation": "建議先確認 ASA VPN 無成功登入紀錄",
                }
            ],
            "security_badge": {"action_required_count": 5},
        },
    )
    assert fwn.crit_count == 1
    assert fwn.warn_count == 1
    fwn_warn = next(a for a in fwn.alerts if a.severity == "warning")
    assert fwn_warn.alert_key == "fortiwan:active:cross-asa-fwn-165.154.243.124"
    assert fwn_warn.target == "165.154.243.124"
    assert "建議先確認" in fwn_warn.recommendation

    vs = parse_monitor_overview(
        MonitorTarget(id="vsphere", label="VMware vSphere 6.5", url="http://127.0.0.1:8083", public_url="http://192.168.10.88:8083"),
        {
            "snapshot": {
                "collector_status": "ok",
                "summary": {"hosts_connected": 8, "hosts_total": 8, "vms_powered_on": 14, "vms_total": 36, "used_cpu_pct": 5.0, "used_ram_pct": 25.0, "storage_usage_pct": 57.0},
                "alerts": [
                    {"alert_key": "vm:gdisk:1:C:\\", "severity": "critical", "target": "DemoAppBI&WEB (C:\\)", "title": "磁碟 95%", "message": "剩 14GB", "muted": False},
                    {"alert_key": "host:ntp:41", "severity": "warning", "target": "192.168.10.41", "title": "NTP", "message": "停用", "muted": True},
                ],
            }
        },
    )
    # 已靜音的告警不應進入推播清單
    assert len(vs.alerts) == 1
    assert vs.crit_count == 1
    # 含 & 的 VM 名稱應正確 HTML 跳脫
    msg = format_alert_message(vs.alerts[0], "firing")
    assert "DemoAppBI&amp;WEB" in msg


def test_state_machine_firing_cooldown_and_resolved(tmp_path: Path) -> None:
    cfg = NotifierConfig(
        bot_token="fake",
        chat_ids=["YOUR_TELEGRAM_CHAT_ID"],
        min_severity="critical",
        cooldown_minutes=60,
        notify_on_resolve=True,
        database_path=str(tmp_path / "tg.db"),
    )
    daemon = TelegramNotifierDaemon(cfg)
    sent_msgs: list[str] = []

    async def fake_send(cid: str, text: str) -> bool:
        sent_msgs.append(text)
        return True

    daemon.send_telegram = fake_send  # type: ignore[method-assign]

    alert = NormalizedAlert(
        alert_key="vsphere:disk1",
        system_id="vsphere",
        system_label="VMware vSphere 6.5",
        severity="critical",
        target="VM-1",
        title="磁碟爆滿",
        message="95%",
    )
    res_firing = [MonitorCheckResult(system_id="vsphere", label="VMware vSphere 6.5", public_url="", online=True, summary_line="ok", crit_count=1, alerts=[alert])]
    res_ok = [MonitorCheckResult(system_id="vsphere", label="VMware vSphere 6.5", public_url="", online=True, summary_line="ok", crit_count=0, alerts=[])]

    # 1. 初次觸發應發送 1 次
    r1 = asyncio.run(daemon.evaluate_and_notify(res_firing))
    assert r1 == {"sent": 1, "resolved": 0}
    # 2. 冷卻期內重複觸發不應重發
    r2 = asyncio.run(daemon.evaluate_and_notify(res_firing))
    assert r2 == {"sent": 0, "resolved": 0}

    # A missing result, an offline API and an incomplete snapshot all preserve the alert.
    for results in ([], [replace(res_ok[0], online=False)], [replace(res_ok[0], snapshot_ready=False)]):
        assert asyncio.run(daemon.evaluate_and_notify(results)) == {"sent": 0, "resolved": 0}
        assert daemon.store.get_all_states()[alert.alert_key]["state"] == "firing"

    # Lower severity is still an active condition even when below the notification threshold.
    downgraded = replace(res_firing[0], alerts=[replace(alert, severity="warning")])
    assert asyncio.run(daemon.evaluate_and_notify([downgraded]))["resolved"] == 0
    # 3. 恢復正常應發送 1 次綠色恢復通知
    r3 = asyncio.run(daemon.evaluate_and_notify(res_ok))
    assert r3 == {"sent": 0, "resolved": 1}
    assert "已恢復正常" in sent_msgs[-1]


def test_service_down_and_recovery_retry_when_all_deliveries_fail(tmp_path: Path) -> None:
    daemon = TelegramNotifierDaemon(NotifierConfig(chat_ids=["demo"], database_path=str(tmp_path / "retry.db")))
    alert = NormalizedAlert(
        alert_key="vsphere:service_down", system_id="vsphere", system_label="vSphere",
        severity="critical", target="vSphere", title="Service down", message="No response",
    )
    offline = MonitorCheckResult("vsphere", "vSphere", "", False, "", alerts=[alert])
    online = replace(offline, online=True, snapshot_ready=False, alerts=[])
    sent = iter([False, True, False, True])

    async def fake_send(cid: str, text: str) -> bool:
        return next(sent)

    daemon.send_telegram = fake_send  # type: ignore[method-assign]
    assert asyncio.run(daemon.evaluate_and_notify([offline])) == {"sent": 0, "resolved": 0}
    assert not daemon.store.get_all_states()
    assert asyncio.run(daemon.evaluate_and_notify([offline])) == {"sent": 1, "resolved": 0}
    firing_state = daemon.store.get_all_states()[alert.alert_key]
    assert asyncio.run(daemon.evaluate_and_notify([online])) == {"sent": 0, "resolved": 0}
    assert daemon.store.get_all_states()[alert.alert_key] == firing_state
    assert asyncio.run(daemon.evaluate_and_notify([online])) == {"sent": 0, "resolved": 1}
    assert daemon.store.get_all_states()[alert.alert_key]["state"] == "resolved"


def test_empty_and_failed_snapshots_are_not_ready() -> None:
    target = MonitorTarget(id="vsphere", label="vSphere", url="http://example.test", public_url="")
    assert not parse_monitor_overview(target, {"snapshot": None}).snapshot_ready
    for status in ("degraded", "error", "initializing"):
        assert not parse_monitor_overview(target, {"snapshot": {"collector_status": status}}).snapshot_ready
    assert parse_monitor_overview(target, {"snapshot": {"collector_status": "ok"}}).snapshot_ready


def test_whitelist_command_rejects_stranger(tmp_path: Path) -> None:
    cfg = NotifierConfig(bot_token="fake", chat_ids=["YOUR_TELEGRAM_CHAT_ID"], database_path=str(tmp_path / "wl.db"))
    daemon = TelegramNotifierDaemon(cfg)
    sent: list[tuple[str, str]] = []

    async def fake_send(cid: str, text: str) -> bool:
        sent.append((cid, text))
        return True

    daemon.send_telegram = fake_send  # type: ignore[method-assign]

    asyncio.run(daemon.handle_command("999999999", "/help"))
    assert len(sent) == 0

    asyncio.run(daemon.handle_command("YOUR_TELEGRAM_CHAT_ID", "/level warning"))
    assert len(sent) == 1
    assert daemon.get_min_severity() == "warning"

    summary = format_status_summary([], "warning")
    assert "warning" in summary


def test_block_command_validates_private_and_public_ip(tmp_path: Path) -> None:
    cfg = NotifierConfig(
        bot_token="fake",
        chat_ids=["YOUR_TELEGRAM_CHAT_ID"],
        block_helper_cmd=["fake-helper"],
        database_path=str(tmp_path / "blk.db"),
    )
    daemon = TelegramNotifierDaemon(cfg)
    sent: list[str] = []

    async def fake_send(cid: str, text: str) -> bool:
        sent.append(text)
        return True

    daemon.send_telegram = fake_send  # type: ignore[method-assign]
    asyncio.run(daemon.handle_command("YOUR_TELEGRAM_CHAT_ID", "/block 192.168.1.10"))
    assert "禁止封鎖" in sent[-1]
    asyncio.run(daemon.handle_command("YOUR_TELEGRAM_CHAT_ID", "/block not-an-ip"))
    assert "無效的 IPv4" in sent[-1]
