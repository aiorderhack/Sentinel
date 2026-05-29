"""Real-time monitoring pipeline — ingests events and routes them to the Orchestrator."""

from __future__ import annotations

import asyncio
from typing import Any

import structlog

from warehouse_sentinel.agents.orchestrator import OrchestratorAgent
from warehouse_sentinel.connectors.base import BaseConnector
from warehouse_sentinel.services.alert_service import AlertService
from warehouse_sentinel.services.audit_service import AuditService

logger = structlog.get_logger(__name__)


class MonitoringPipeline:
    """Pulls events from one or more connectors and processes them concurrently."""

    def __init__(
        self,
        connectors: list[BaseConnector],
        orchestrator: OrchestratorAgent | None = None,
        concurrency: int = 10,
    ) -> None:
        self._connectors = connectors
        self._orchestrator = orchestrator or OrchestratorAgent()
        self._alert_service = AlertService()
        self._audit_service = AuditService()
        self._semaphore = asyncio.Semaphore(concurrency)
        self._log = logger.bind(component="pipeline")

    async def start(self) -> None:
        """Connect all warehouses and start streaming concurrently."""
        await asyncio.gather(*[c.connect() for c in self._connectors])
        self._log.info("pipeline_started", connectors=len(self._connectors))

        tasks = [asyncio.create_task(self._ingest(connector)) for connector in self._connectors]
        try:
            await asyncio.gather(*tasks)
        finally:
            await asyncio.gather(*[c.disconnect() for c in self._connectors])

    async def _ingest(self, connector: BaseConnector) -> None:
        async for raw_event in connector.stream_events():
            asyncio.create_task(self._process(raw_event))

    async def _process(self, raw_event: dict[str, Any]) -> None:
        async with self._semaphore:
            try:
                result = await self._orchestrator.run(raw_event)
                await self._audit_service.save(result)

                # Emit alert if sensitive data was found
                if result.get("classification", {}).get("has_sensitive_data"):
                    await self._alert_service.emit(result)
            except Exception:
                self._log.exception("pipeline_processing_error", event=raw_event.get("event_id"))
