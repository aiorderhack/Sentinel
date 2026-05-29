"""Domain models for warehouse events and alerts."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class SeverityLevel(StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class EventType(StrEnum):
    QUERY_EXECUTION = "QUERY_EXECUTION"
    SCHEMA_CHANGE = "SCHEMA_CHANGE"
    DATA_EXPORT = "DATA_EXPORT"
    PERMISSION_CHANGE = "PERMISSION_CHANGE"
    BULK_ACCESS = "BULK_ACCESS"
    LOGIN_ANOMALY = "LOGIN_ANOMALY"
    ROW_LEVEL_CHANGE = "ROW_LEVEL_CHANGE"


class WarehouseEvent(BaseModel):
    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    event_type: EventType
    warehouse: str                         # e.g. "snowflake", "bigquery", "redshift"
    database: str
    schema_name: str | None = None
    table_name: str | None = None
    user_id: str
    user_role: str | None = None
    query_text: str | None = None
    data_sample: dict[str, Any] = Field(default_factory=dict)
    metadata: dict[str, Any] = Field(default_factory=dict)
    row_count: int | None = None
    source_ip: str | None = None
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class Alert(BaseModel):
    alert_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    event_id: str
    severity: SeverityLevel
    title: str
    description: str
    entities_found: list[dict[str, Any]] = Field(default_factory=list)
    remediation_actions: list[dict[str, Any]] = Field(default_factory=list)
    requires_human_approval: bool = False
    acknowledged: bool = False
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
