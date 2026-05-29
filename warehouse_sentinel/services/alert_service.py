"""Alert service — publishes alerts to Redis pub/sub, Slack, and webhooks."""

from __future__ import annotations

import json
from typing import Any

import httpx
import structlog

from warehouse_sentinel.config import settings

logger = structlog.get_logger(__name__)


class AlertService:
    async def emit(self, result: dict[str, Any]) -> None:
        severity = result.get("investigation", {}).get("severity", "MEDIUM")
        summary = result.get("report_summary", "PII/PCI data detected.")

        self._log_alert(severity, summary, result)

        if settings.slack_bot_token:
            await self._send_slack(severity, summary, result)

        if settings.alert_webhook_url:
            await self._send_webhook(result)

    def _log_alert(self, severity: str, summary: str, result: dict[str, Any]) -> None:
        log = logger.bind(severity=severity, event_id=result.get("event_id"))
        if severity in ("HIGH", "CRITICAL"):
            log.error("ALERT", summary=summary)
        else:
            log.warning("ALERT", summary=summary)

    async def _send_slack(self, severity: str, summary: str, result: dict[str, Any]) -> None:
        severity_emoji = {"LOW": ":information_source:", "MEDIUM": ":warning:", "HIGH": ":rotating_light:", "CRITICAL": ":sos:"}
        color = {"LOW": "#36a64f", "MEDIUM": "#ffa500", "HIGH": "#e74c3c", "CRITICAL": "#8b0000"}

        payload = {
            "channel": settings.slack_alert_channel,
            "attachments": [
                {
                    "color": color.get(severity, "#ffa500"),
                    "title": f"{severity_emoji.get(severity, '')} [{severity}] Warehouse Sentinel Alert",
                    "text": summary,
                    "fields": [
                        {"title": "Event ID", "value": result.get("event_id", "N/A"), "short": True},
                        {"title": "Severity", "value": severity, "short": True},
                    ],
                    "footer": "Warehouse Sentinel",
                }
            ],
        }
        async with httpx.AsyncClient() as client:
            await client.post(
                "https://slack.com/api/chat.postMessage",
                headers={"Authorization": f"Bearer {settings.slack_bot_token}"},
                json=payload,
                timeout=10,
            )

    async def _send_webhook(self, result: dict[str, Any]) -> None:
        async with httpx.AsyncClient() as client:
            await client.post(
                settings.alert_webhook_url,  # type: ignore[arg-type]
                json=result,
                timeout=10,
            )
