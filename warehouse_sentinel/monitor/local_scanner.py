"""Local file scanner — runs a full scan of the synthetic_data directory and prints a report."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import structlog

from warehouse_sentinel.agents.orchestrator import OrchestratorAgent
from warehouse_sentinel.connectors.local_file_connector import LocalFileConnector
from warehouse_sentinel.services.alert_service import AlertService
from warehouse_sentinel.services.audit_service import AuditService

logger = structlog.get_logger(__name__)


class LocalScanner:
    """Scans all files in a local directory and produces a consolidated report."""

    def __init__(
        self,
        data_dir: str | Path = "synthetic_data",
        max_rows: int = 10_000,
        concurrency: int = 4,
    ) -> None:
        self._connector = LocalFileConnector(data_dir=data_dir, max_rows=max_rows)
        self._orchestrator = OrchestratorAgent()
        self._alert_service = AlertService()
        self._audit_service = AuditService()
        self._semaphore = asyncio.Semaphore(concurrency)
        self._results: list[dict[str, Any]] = []

    async def run(self) -> list[dict[str, Any]]:
        """Scan all files and return a list of per-file results."""
        await self._connector.connect()
        try:
            tasks = []
            async for raw_event in self._connector.stream_events():
                tasks.append(asyncio.create_task(self._process(raw_event)))
            if tasks:
                await asyncio.gather(*tasks)
        finally:
            await self._connector.disconnect()

        self._print_summary()
        return self._results

    async def _process(self, raw_event: dict[str, Any]) -> None:
        async with self._semaphore:
            file_name = raw_event.get("metadata", {}).get("file_path", "unknown")
            logger.info("processing_file", file=Path(file_name).name)

            result = await self._orchestrator.run(raw_event)
            self._results.append(result)

            await self._audit_service.save(result)

            if result.get("classification", {}).get("has_sensitive_data"):
                await self._alert_service.emit(result)

    def _print_summary(self) -> None:
        total = len(self._results)
        flagged = [r for r in self._results if r.get("classification", {}).get("has_sensitive_data")]
        severities: dict[str, int] = {}
        all_entities: list[str] = []

        for r in flagged:
            sev = str(r.get("investigation", {}).get("severity", "N/A"))
            severities[sev] = severities.get(sev, 0) + 1
            for entity in r.get("classification", {}).get("entities", []):
                all_entities.append(f"{entity.get('field')} ({entity.get('type')})")

        print("\n" + "=" * 60)
        print("  WAREHOUSE SENTINEL — LOCAL SCAN REPORT")
        print("=" * 60)
        print(f"  Files scanned  : {total}")
        print(f"  Files flagged  : {len(flagged)}")
        print(f"  Clean files    : {total - len(flagged)}")

        if severities:
            print("\n  Severity breakdown:")
            for sev, count in sorted(severities.items()):
                print(f"    {sev:<10} {count} file(s)")

        if all_entities:
            unique_entities = sorted(set(all_entities))
            print(f"\n  Sensitive fields detected ({len(unique_entities)} unique):")
            for e in unique_entities:
                print(f"    - {e}")

        print("\n  Per-file results:")
        for r in self._results:
            meta = {}
            # Retrieve table name from the original event stored inside result
            table = r.get("classification", {})
            has_sensitive = r.get("classification", {}).get("has_sensitive_data", False)
            sev = str(r.get("investigation", {}).get("severity", "—"))
            event_id = r.get("event_id", "")
            flag = "FLAGGED" if has_sensitive else "clean  "
            print(f"    [{flag}]  id={event_id[:8]}...  severity={sev}")

        print("=" * 60 + "\n")
