"""Local file connector — scans files in a directory as if they were warehouse tables.

Supported formats: CSV, JSON, JSONL, Parquet, Excel (.xlsx/.xls).
Each file becomes a WarehouseEvent of type BULK_ACCESS.
"""

from __future__ import annotations

import asyncio
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, AsyncIterator

import structlog

from warehouse_sentinel.connectors.base import BaseConnector
from warehouse_sentinel.models.events import EventType

logger = structlog.get_logger(__name__)

_SUPPORTED = {".csv", ".json", ".jsonl", ".parquet", ".xlsx", ".xls"}


def _read_file(path: Path, max_rows: int) -> dict[str, list[Any]]:
    """Read a file and return column → values dict. Runs in a thread executor."""
    suffix = path.suffix.lower()

    if suffix == ".csv":
        import csv
        rows: list[dict[str, Any]] = []
        with path.open(newline="", encoding="utf-8-sig") as f:
            reader = csv.DictReader(f)
            for i, row in enumerate(reader):
                if i >= max_rows:
                    break
                rows.append(dict(row))

    elif suffix in (".json", ".jsonl"):
        raw = path.read_text(encoding="utf-8")
        # Try JSON array first, then JSONL
        try:
            data = json.loads(raw)
            rows = data if isinstance(data, list) else [data]
        except json.JSONDecodeError:
            rows = [json.loads(line) for line in raw.splitlines() if line.strip()]
        rows = rows[:max_rows]

    elif suffix == ".parquet":
        import pandas as pd  # type: ignore[import-untyped]
        df = pd.read_parquet(path).head(max_rows)
        return {col: df[col].tolist() for col in df.columns}

    elif suffix in (".xlsx", ".xls"):
        import pandas as pd  # type: ignore[import-untyped]
        df = pd.read_excel(path).head(max_rows)
        return {col: df[col].tolist() for col in df.columns}

    else:
        return {}

    if not rows:
        return {}

    columns = list(rows[0].keys())
    return {col: [r.get(col) for r in rows] for col in columns}


def _write_masked(path: Path, masked_data: dict[str, list[Any]]) -> None:
    """Overwrite the file with masked values (CSV only for now)."""
    import csv

    suffix = path.suffix.lower()
    if suffix != ".csv":
        logger.warning("masking_not_supported_for_format", format=suffix)
        return

    columns = list(masked_data.keys())
    row_count = len(next(iter(masked_data.values()), []))
    masked_path = path.with_stem(path.stem + "_masked")

    with masked_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=columns)
        writer.writeheader()
        for i in range(row_count):
            writer.writerow({col: masked_data[col][i] for col in columns})

    logger.info("masked_file_written", path=str(masked_path))


class LocalFileConnector(BaseConnector):
    """Treats each file in `data_dir` as a warehouse table scan."""

    def __init__(
        self,
        data_dir: str | Path = "synthetic_data",
        max_rows: int = 10_000,
        user_id: str = "local_scan",
    ) -> None:
        self._data_dir = Path(data_dir).resolve()
        self._max_rows = max_rows
        self._user_id = user_id
        self._log = logger.bind(connector="local_file", data_dir=str(self._data_dir))

    async def connect(self) -> None:
        if not self._data_dir.exists():
            raise FileNotFoundError(f"Data directory not found: {self._data_dir}")
        files = self._list_files()
        self._log.info("local_connector_ready", file_count=len(files))

    async def disconnect(self) -> None:
        self._log.info("local_connector_closed")

    def _list_files(self) -> list[Path]:
        return sorted(
            p for p in self._data_dir.rglob("*")
            if p.is_file() and p.suffix.lower() in _SUPPORTED
            and "_masked" not in p.stem  # skip already-masked output files
        )

    async def stream_events(self) -> AsyncIterator[dict[str, Any]]:
        """Yield one event per file found in the data directory."""
        loop = asyncio.get_event_loop()
        files = self._list_files()
        self._log.info("starting_file_scan", total_files=len(files))

        for file_path in files:
            self._log.info("scanning_file", file=file_path.name)
            try:
                data_sample = await loop.run_in_executor(
                    None, _read_file, file_path, self._max_rows
                )
            except Exception:
                self._log.exception("file_read_error", file=str(file_path))
                continue

            relative = file_path.relative_to(self._data_dir)
            # Use folder as schema_name, filename stem as table_name
            parts = relative.parts
            schema_name = parts[-2] if len(parts) > 1 else "root"
            table_name = file_path.stem

            yield {
                "event_type": EventType.BULK_ACCESS,
                "warehouse": "local",
                "database": self._data_dir.name,
                "schema_name": schema_name,
                "table_name": table_name,
                "user_id": self._user_id,
                "data_sample": data_sample,
                "row_count": len(next(iter(data_sample.values()), [])),
                "metadata": {
                    "file_path": str(file_path),
                    "file_size_bytes": file_path.stat().st_size,
                    "format": file_path.suffix.lower().lstrip("."),
                    "scanned_at": datetime.now(timezone.utc).isoformat(),
                },
            }

    async def fetch_sample(
        self, database: str, schema: str, table: str, limit: int = 100
    ) -> dict[str, list[Any]]:
        """Find a file matching schema/table and return its contents."""
        loop = asyncio.get_event_loop()
        for suffix in _SUPPORTED:
            candidates = [
                self._data_dir / schema / f"{table}{suffix}",
                self._data_dir / f"{table}{suffix}",
            ]
            for candidate in candidates:
                if candidate.exists():
                    return await loop.run_in_executor(None, _read_file, candidate, limit)
        return {}

    async def apply_masking(
        self, database: str, schema: str, table: str, column: str
    ) -> None:
        """Overwrite sensitive column values with REDACTED in a new *_masked file."""
        sample = await self.fetch_sample(database, schema, table, self._max_rows)
        if not sample:
            self._log.warning("masking_target_not_found", table=table, column=column)
            return

        if column in sample:
            sample[column] = ["***REDACTED***"] * len(sample[column])

        # Locate the original file to write beside it
        loop = asyncio.get_event_loop()
        for suffix in _SUPPORTED:
            candidates = [
                self._data_dir / schema / f"{table}{suffix}",
                self._data_dir / f"{table}{suffix}",
            ]
            for candidate in candidates:
                if candidate.exists():
                    await loop.run_in_executor(None, _write_masked, candidate, sample)
                    return

    async def revoke_access(self, user_or_role: str, resource: str) -> None:
        """No-op for local files — log the recommendation instead."""
        self._log.warning(
            "revoke_access_not_applicable",
            note="Local files have no access control. Restrict OS-level permissions manually.",
            resource=resource,
            user=user_or_role,
        )
