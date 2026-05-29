"""Tests for the LocalFileConnector."""

from __future__ import annotations

import csv
import json
import pytest
from pathlib import Path

from warehouse_sentinel.connectors.local_file_connector import LocalFileConnector
from warehouse_sentinel.models.events import EventType


@pytest.fixture()
def data_dir(tmp_path: Path) -> Path:
    # CSV with PII
    customers = tmp_path / "customers.csv"
    with customers.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["id", "email", "ssn"])
        writer.writeheader()
        writer.writerows([
            {"id": 1, "email": "alice@example.com", "ssn": "123-45-6789"},
            {"id": 2, "email": "bob@example.com",   "ssn": "987-65-4321"},
        ])

    # JSON with mixed data
    employees = tmp_path / "employees.json"
    employees.write_text(json.dumps([
        {"name": "Alice", "salary": 90000},
        {"name": "Bob",   "salary": 85000},
    ]))

    # Non-supported file — should be ignored
    (tmp_path / "notes.txt").write_text("ignore me")

    return tmp_path


@pytest.mark.asyncio
async def test_connect_valid_dir(data_dir: Path) -> None:
    connector = LocalFileConnector(data_dir=data_dir)
    await connector.connect()  # should not raise
    await connector.disconnect()


@pytest.mark.asyncio
async def test_connect_missing_dir(tmp_path: Path) -> None:
    connector = LocalFileConnector(data_dir=tmp_path / "nonexistent")
    with pytest.raises(FileNotFoundError):
        await connector.connect()


@pytest.mark.asyncio
async def test_stream_events_yields_supported_files(data_dir: Path) -> None:
    connector = LocalFileConnector(data_dir=data_dir)
    await connector.connect()

    events = []
    async for event in connector.stream_events():
        events.append(event)

    await connector.disconnect()

    # txt is ignored — only csv and json
    assert len(events) == 2
    event_types = {e["event_type"] for e in events}
    assert event_types == {EventType.BULK_ACCESS}


@pytest.mark.asyncio
async def test_stream_events_data_sample_populated(data_dir: Path) -> None:
    connector = LocalFileConnector(data_dir=data_dir)
    await connector.connect()

    events = []
    async for event in connector.stream_events():
        events.append(event)

    csv_event = next(e for e in events if e["table_name"] == "customers")
    assert "email" in csv_event["data_sample"]
    assert "ssn" in csv_event["data_sample"]
    assert len(csv_event["data_sample"]["email"]) == 2


@pytest.mark.asyncio
async def test_masked_file_created(data_dir: Path) -> None:
    connector = LocalFileConnector(data_dir=data_dir)
    await connector.connect()
    await connector.apply_masking(
        database=data_dir.name, schema="root", table="customers", column="ssn"
    )

    masked_file = data_dir / "customers_masked.csv"
    assert masked_file.exists()

    import csv as csv_mod
    with masked_file.open() as f:
        rows = list(csv_mod.DictReader(f))
    assert all(row["ssn"] == "***REDACTED***" for row in rows)
    # email should be untouched
    assert rows[0]["email"] == "alice@example.com"


@pytest.mark.asyncio
async def test_max_rows_respected(data_dir: Path) -> None:
    connector = LocalFileConnector(data_dir=data_dir, max_rows=1)
    await connector.connect()

    async for event in connector.stream_events():
        if event["table_name"] == "customers":
            assert event["row_count"] == 1
            break
