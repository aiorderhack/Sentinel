"""Audit service — persists all incident results to the audit database."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

import structlog

logger = structlog.get_logger(__name__)


class AuditService:
    """Thin wrapper — replace with SQLAlchemy async session in production."""

    async def save(self, result: dict[str, Any]) -> None:
        entry = {
            "event_id": result.get("event_id"),
            "has_sensitive_data": result.get("classification", {}).get("has_sensitive_data"),
            "severity": str(result.get("investigation", {}).get("severity", "N/A")),
            "summary": result.get("report_summary"),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "raw": json.dumps(result, default=str),
        }
        # TODO: persist to PostgreSQL audit table via SQLAlchemy async session
        logger.info("audit_saved", event_id=entry["event_id"], severity=entry["severity"])
