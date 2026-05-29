"""Snowflake connector — streams from SNOWFLAKE.ACCOUNT_USAGE audit views."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone, timedelta
from typing import Any, AsyncIterator

import structlog
import snowflake.connector

from warehouse_sentinel.config import settings
from warehouse_sentinel.connectors.base import BaseConnector
from warehouse_sentinel.models.events import EventType

logger = structlog.get_logger(__name__)


class SnowflakeConnector(BaseConnector):
    def __init__(self) -> None:
        self._conn: snowflake.connector.SnowflakeConnection | None = None
        self._log = logger.bind(connector="snowflake")

    async def connect(self) -> None:
        loop = asyncio.get_event_loop()
        self._conn = await loop.run_in_executor(
            None,
            lambda: snowflake.connector.connect(
                account=settings.snowflake_account,
                user=settings.snowflake_user,
                password=settings.snowflake_password,
                warehouse=settings.snowflake_warehouse,
                database=settings.snowflake_database,
            ),
        )
        self._log.info("snowflake_connected")

    async def disconnect(self) -> None:
        if self._conn:
            loop = asyncio.get_event_loop()
            await loop.run_in_executor(None, self._conn.close)
            self._log.info("snowflake_disconnected")

    async def stream_events(self) -> AsyncIterator[dict[str, Any]]:
        """Poll QUERY_HISTORY and ACCESS_HISTORY every scan_interval_seconds."""
        last_checked = datetime.now(timezone.utc) - timedelta(minutes=5)
        while True:
            now = datetime.now(timezone.utc)
            events = await self._fetch_query_history(last_checked, now)
            for event in events:
                yield event
            last_checked = now
            await asyncio.sleep(settings.scan_interval_seconds)

    async def _fetch_query_history(
        self, since: datetime, until: datetime
    ) -> list[dict[str, Any]]:
        if not self._conn:
            raise RuntimeError("Not connected")

        sql = """
            SELECT
                QUERY_ID, QUERY_TEXT, DATABASE_NAME, SCHEMA_NAME,
                USER_NAME, ROLE_NAME, ROWS_PRODUCED, START_TIME
            FROM SNOWFLAKE.ACCOUNT_USAGE.QUERY_HISTORY
            WHERE START_TIME BETWEEN %s AND %s
              AND EXECUTION_STATUS = 'SUCCESS'
            ORDER BY START_TIME ASC
            LIMIT 1000
        """
        loop = asyncio.get_event_loop()
        rows = await loop.run_in_executor(
            None,
            lambda: self._conn.cursor(snowflake.connector.DictCursor).execute(sql, (since, until)).fetchall(),  # type: ignore[union-attr]
        )

        events = []
        for row in rows:
            events.append(
                {
                    "event_type": EventType.QUERY_EXECUTION,
                    "warehouse": "snowflake",
                    "database": row.get("DATABASE_NAME", ""),
                    "schema_name": row.get("SCHEMA_NAME"),
                    "user_id": row.get("USER_NAME", ""),
                    "user_role": row.get("ROLE_NAME"),
                    "query_text": row.get("QUERY_TEXT"),
                    "row_count": row.get("ROWS_PRODUCED"),
                    "metadata": {"query_id": row.get("QUERY_ID")},
                    "data_sample": {},  # fetched on demand during investigation
                }
            )
        return events

    async def fetch_sample(
        self, database: str, schema: str, table: str, limit: int = 100
    ) -> dict[str, list[Any]]:
        if not self._conn:
            raise RuntimeError("Not connected")
        sql = f'SELECT * FROM "{database}"."{schema}"."{table}" LIMIT {limit}'
        loop = asyncio.get_event_loop()
        rows: list[dict[str, Any]] = await loop.run_in_executor(
            None,
            lambda: self._conn.cursor(snowflake.connector.DictCursor).execute(sql).fetchall(),  # type: ignore[union-attr]
        )
        if not rows:
            return {}
        columns = list(rows[0].keys())
        return {col: [r[col] for r in rows] for col in columns}

    async def apply_masking(self, database: str, schema: str, table: str, column: str) -> None:
        policy_name = f"SENTINEL_MASK_{table}_{column}".upper()
        sqls = [
            f"""CREATE OR REPLACE MASKING POLICY "{database}"."{schema}".{policy_name}
                AS (val STRING) RETURNS STRING ->
                CASE WHEN CURRENT_ROLE() IN ('SYSADMIN','SENTINEL_ADMIN')
                     THEN val ELSE '***REDACTED***' END""",
            f"""ALTER TABLE "{database}"."{schema}"."{table}"
                MODIFY COLUMN "{column}"
                SET MASKING POLICY "{database}"."{schema}".{policy_name}""",
        ]
        loop = asyncio.get_event_loop()
        for sql in sqls:
            await loop.run_in_executor(None, lambda s=sql: self._conn.cursor().execute(s))  # type: ignore[union-attr]
        self._log.info("masking_applied", table=table, column=column)

    async def revoke_access(self, user_or_role: str, resource: str) -> None:
        sql = f"REVOKE ALL PRIVILEGES ON TABLE {resource} FROM ROLE {user_or_role}"
        loop = asyncio.get_event_loop()
        await loop.run_in_executor(None, lambda: self._conn.cursor().execute(sql))  # type: ignore[union-attr]
        self._log.warning("access_revoked", target=user_or_role, resource=resource)
