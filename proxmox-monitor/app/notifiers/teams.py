"""Microsoft Teams Webhook 告警推播引擎：
- 支援新版 Power Automate Workflows Adaptive Card（預設）
- 相容舊版 Office 365 Connector MessageCard
- 內建狀態機（firing / resolved 恢復通知）、冷卻時間防風暴、靜音過濾與一鍵測試推播
"""

from __future__ import annotations

import logging
import time
from typing import Any
from urllib.parse import urlparse

import httpx

from app.config import TeamsConfig
from app.models import AlertItem, PollSnapshot, utc_now_iso
from app.storage import Storage

logger = logging.getLogger(__name__)

# 防 SSRF 白名單：僅允許官方 Microsoft Teams / Power Automate Workflows Webhook 網域
_ALLOWED_TEAMS_HOST_SUFFIXES = (
    ".webhook.office.com",
    ".logic.azure.com",
    ".powerplatform.com",
    ".api.powerplatform.com",
)


def validate_teams_webhook_url(url: str) -> tuple[bool, str]:
    """檢核 Teams Webhook URL 必須為 HTTPS 且指向微軟官方 Teams/Workflow 網域，防範 SSRF。"""
    raw = (url or "").strip()
    if not raw:
        return False, "未設定 teams.webhook_url"
    parsed = urlparse(raw)
    if parsed.scheme.lower() != "https":
        return False, "基於資安合規，Teams Webhook 僅允許使用 https:// 加密連線"
    host = (parsed.hostname or "").lower()
    if not host or not any(host.endswith(suffix) for suffix in _ALLOWED_TEAMS_HOST_SUFFIXES):
        return False, (
            f"拒絕非官方 Teams Webhook 網域 ({host or '無效網址'})；"
            "僅允許 *.webhook.office.com、*.logic.azure.com、*.powerplatform.com"
        )
    return True, ""

_SEV_RANK = {"info": 0, "warning": 1, "critical": 2}
_SEV_LABEL = {"critical": "🔴 嚴重告警 (CRITICAL)", "warning": "🟡 警告 (WARNING)", "info": "🔵 資訊 (INFO)"}
_SEV_STYLE = {"critical": "attention", "warning": "warning", "info": "accent"}
_SEV_HEX = {"critical": "EF4444", "warning": "EAB308", "info": "38BDF8"}


def build_adaptive_card_payload(
    *,
    cluster_name: str,
    title: str,
    severity: str,
    event_type: str,
    target: str,
    category: str,
    message: str,
    recommendation: str,
    dashboard_url: str,
    occurred_at: str,
) -> dict[str, Any]:
    """組裝 Microsoft Teams Workflows (Power Automate) 標準 Adaptive Card 1.4 酬載。"""
    is_resolved = event_type == "resolved"
    header_text = f"🟢 已恢復正常｜{cluster_name}" if is_resolved else f"{_SEV_LABEL.get(severity, severity)}｜{cluster_name}"
    container_style = "good" if is_resolved else _SEV_STYLE.get(severity, "warning")

    facts = [
        {"title": "目標對象", "value": target or "-"},
        {"title": "告警分類", "value": category or "-"},
        {"title": "發生時間 (UTC)", "value": occurred_at},
    ]
    if recommendation and not is_resolved:
        facts.append({"title": "建議處置", "value": recommendation})

    body: list[dict[str, Any]] = [
        {
            "type": "Container",
            "style": container_style,
            "bleed": True,
            "items": [
                {
                    "type": "TextBlock",
                    "text": header_text,
                    "weight": "Bolder",
                    "size": "Medium",
                    "wrap": True,
                }
            ],
        },
        {
            "type": "TextBlock",
            "text": title,
            "weight": "Bolder",
            "size": "Medium",
            "spacing": "Medium",
            "wrap": True,
        },
        {
            "type": "TextBlock",
            "text": message,
            "wrap": True,
            "spacing": "Small",
        },
        {
            "type": "FactSet",
            "facts": facts,
            "spacing": "Medium",
        },
    ]

    actions: list[dict[str, Any]] = []
    if dashboard_url:
        actions.append(
            {
                "type": "Action.OpenUrl",
                "title": "開啟 Proxmox 監控戰情室",
                "url": dashboard_url,
            }
        )

    card: dict[str, Any] = {
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "type": "AdaptiveCard",
        "version": "1.4",
        "msteams": {"width": "Full"},
        "body": body,
    }
    if actions:
        card["actions"] = actions

    return {
        "type": "message",
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.adaptive",
                "contentUrl": None,
                "content": card,
            }
        ],
    }


def build_message_card_payload(
    *,
    cluster_name: str,
    title: str,
    severity: str,
    event_type: str,
    target: str,
    category: str,
    message: str,
    recommendation: str,
    dashboard_url: str,
    occurred_at: str,
) -> dict[str, Any]:
    """相容傳統 Office 365 Connector Incoming Webhook 的 MessageCard 格式。"""
    is_resolved = event_type == "resolved"
    theme_color = "22C55E" if is_resolved else _SEV_HEX.get(severity, "EAB308")
    prefix = "[已恢復]" if is_resolved else f"[{severity.upper()}]"
    facts = [
        {"name": "Cluster", "value": cluster_name},
        {"name": "目標對象", "value": target or "-"},
        {"name": "分類", "value": category or "-"},
        {"name": "時間 (UTC)", "value": occurred_at},
    ]
    if recommendation and not is_resolved:
        facts.append({"name": "建議處置", "value": recommendation})

    payload: dict[str, Any] = {
        "@type": "MessageCard",
        "@context": "http://schema.org/extensions",
        "themeColor": theme_color,
        "summary": f"{prefix} {title}",
        "title": f"{prefix} {cluster_name} - {title}",
        "sections": [{"text": message, "facts": facts, "markdown": True}],
    }
    if dashboard_url:
        payload["potentialAction"] = [
            {
                "@type": "OpenUri",
                "name": "開啟 Proxmox 監控戰情室",
                "targets": [{"os": "default", "uri": dashboard_url}],
            }
        ]
    return payload


class TeamsNotifier:
    """管理告警狀態轉換、冷卻時間與 Microsoft Teams Webhook 實際發送。"""

    def __init__(self, config: TeamsConfig, storage: Storage, cluster_name: str) -> None:
        self.config = config
        self.storage = storage
        self.cluster_name = cluster_name

    def _build_payload(self, **kwargs: Any) -> dict[str, Any]:
        if self.config.format == "message_card":
            return build_message_card_payload(**kwargs)
        return build_adaptive_card_payload(**kwargs)

    async def _post_webhook(self, payload: dict[str, Any]) -> tuple[bool, str]:
        if not self.config.webhook_url:
            return False, "未設定 teams.webhook_url（或 TEAMS_WEBHOOK_URL 環境變數）"
        ok_url, err_url = validate_teams_webhook_url(self.config.webhook_url)
        if not ok_url:
            return False, err_url
        try:
            async with httpx.AsyncClient(timeout=10, follow_redirects=False) as client:
                resp = await client.post(self.config.webhook_url, json=payload)
                if 200 <= resp.status_code < 300:
                    return True, ""
                return False, f"HTTP {resp.status_code}: {resp.text[:200]}"
        except Exception as exc:
            logger.warning("Teams Webhook 發送失敗: %s", exc)
            return False, str(exc)

    async def process_snapshot(self, snapshot: PollSnapshot, is_demo: bool = False) -> dict[str, int]:
        """比對最新告警與前次狀態，記錄告警歷史並在啟用 Teams 時推播。"""
        now_ts = int(time.time())
        now_iso = utc_now_iso()
        min_rank = _SEV_RANK.get(self.config.min_severity, 1)
        cooldown_sec = max(1, self.config.cooldown_minutes) * 60
        prev_states = self.storage.get_teams_notify_states()

        active_eligible: dict[str, AlertItem] = {}
        for a in snapshot.alerts:
            if a.muted:
                continue
            if _SEV_RANK.get(a.severity, 0) < min_rank:
                continue
            active_eligible[a.alert_key] = a

        sent_count = 0
        resolved_count = 0
        c_name = snapshot.cluster.cluster_name or self.cluster_name

        # 1. 處理觸發中 / 升級 / 冷卻期滿的告警
        for key, alert in active_eligible.items():
            prev = prev_states.get(key)
            should_notify = False
            event_type = "firing"

            if prev is None or prev["state"] != "firing":
                should_notify = True
            elif _SEV_RANK.get(alert.severity, 0) > _SEV_RANK.get(str(prev["severity"]), 0):
                should_notify = True
                event_type = "escalated"
            elif (now_ts - int(prev["last_notified_ts"])) >= cooldown_sec:
                should_notify = True
                event_type = "reminder"

            if not should_notify:
                continue

            teams_ok = False
            teams_err = ""
            if self.config.enabled and self.config.webhook_url and not is_demo:
                payload = self._build_payload(
                    cluster_name=c_name,
                    title=alert.title,
                    severity=alert.severity,
                    event_type=event_type,
                    target=alert.target,
                    category=alert.category,
                    message=alert.message,
                    recommendation=alert.recommendation,
                    dashboard_url=self.config.dashboard_url,
                    occurred_at=now_iso,
                )
                teams_ok, teams_err = await self._post_webhook(payload)
                if teams_ok:
                    sent_count += 1

            self.storage.upsert_teams_notify_state(
                alert_key=key,
                state="firing",
                severity=alert.severity,
                last_notified_ts=now_ts,
                last_title=alert.title,
                last_target=alert.target,
                last_category=alert.category,
            )
            self.storage.record_alert_event(
                alert_key=key,
                event_type=event_type,
                severity=alert.severity,
                category=alert.category,
                target=alert.target,
                title=alert.title,
                message=alert.message,
                teams_sent=teams_ok,
                teams_error=teams_err,
            )

        # 2. 處理已解除恢復的告警
        for key, prev in prev_states.items():
            if prev["state"] == "firing" and key not in active_eligible:
                teams_ok = False
                teams_err = ""
                if self.config.enabled and self.config.notify_on_resolve and self.config.webhook_url and not is_demo:
                    payload = self._build_payload(
                        cluster_name=c_name,
                        title=f"已恢復：{prev.get('last_title') or key}",
                        severity="info",
                        event_type="resolved",
                        target=str(prev.get("last_target") or "-"),
                        category=str(prev.get("last_category") or "cluster"),
                        message="該項異常指標已回到安全門檻範圍內。",
                        recommendation="",
                        dashboard_url=self.config.dashboard_url,
                        occurred_at=now_iso,
                    )
                    teams_ok, teams_err = await self._post_webhook(payload)
                    if teams_ok:
                        resolved_count += 1

                self.storage.upsert_teams_notify_state(
                    alert_key=key,
                    state="resolved",
                    severity=str(prev["severity"]),
                    last_notified_ts=now_ts,
                    last_title=str(prev.get("last_title") or ""),
                    last_target=str(prev.get("last_target") or ""),
                    last_category=str(prev.get("last_category") or ""),
                )
                self.storage.record_alert_event(
                    alert_key=key,
                    event_type="resolved",
                    severity="info",
                    category=str(prev.get("last_category") or "cluster"),
                    target=str(prev.get("last_target") or "-"),
                    title=f"已恢復：{prev.get('last_title') or key}",
                    message="指標已回復正常。",
                    teams_sent=teams_ok,
                    teams_error=teams_err,
                )

        return {"sent": sent_count, "resolved": resolved_count}

    async def send_test_message(self, custom_webhook_url: str | None = None) -> dict[str, Any]:
        """從 Web 介面一鍵測試 Microsoft Teams Webhook 連線。"""
        url = (custom_webhook_url or self.config.webhook_url).strip()
        payload = self._build_payload(
            cluster_name=self.cluster_name,
            title="Teams Webhook 測試通知成功",
            severity="info",
            event_type="firing",
            target=self.cluster_name,
            category="system",
            message="這是一則來自 Proxmox VE 全方位監控戰情室的測試訊息，代表你的 Teams Webhook 設定正確且網路連通。",
            recommendation="無須處置，可繼續於戰情室設定告警門檻與靜音規則。",
            dashboard_url=self.config.dashboard_url,
            occurred_at=utc_now_iso(),
        )
        if not url:
            return {
                "ok": False,
                "error": "尚未設定 teams.webhook_url（請先於 config.yaml 或環境變數 TEAMS_WEBHOOK_URL 填入）",
                "preview_payload": payload,
            }

        orig = self.config.webhook_url
        self.config.webhook_url = url
        try:
            ok, err = await self._post_webhook(payload)
        finally:
            self.config.webhook_url = orig

        return {"ok": ok, "error": err, "format": self.config.format, "preview_payload": payload}
