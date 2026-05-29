"""FastAPI application — exposes REST endpoints for dashboard and manual scans."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator

import structlog
import uvicorn
from fastapi import FastAPI, HTTPException, BackgroundTasks, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from warehouse_sentinel.agents.orchestrator import OrchestratorAgent
from warehouse_sentinel.config import settings
from warehouse_sentinel.models.events import WarehouseEvent

logger = structlog.get_logger(__name__)
_orchestrator: OrchestratorAgent | None = None


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    global _orchestrator
    _orchestrator = OrchestratorAgent()
    logger.info("api_ready")
    yield
    logger.info("api_shutdown")


app = FastAPI(
    title="Warehouse Sentinel API",
    version="0.1.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


class ScanRequest(BaseModel):
    event: dict[str, Any]


class ScanResponse(BaseModel):
    event_id: str
    has_sensitive_data: bool
    severity: str | None
    summary: str | None
    full_result: dict[str, Any]


class LocalScanRequest(BaseModel):
    data_dir: str = "synthetic_data"
    max_rows: int = 10_000


class LocalScanSummary(BaseModel):
    total_files: int
    flagged_files: int
    clean_files: int
    results: list[dict[str, Any]]


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "version": "0.1.0"}


@app.post("/scan", response_model=ScanResponse)
async def scan(request: ScanRequest) -> ScanResponse:
    """Manually trigger a scan on a warehouse event payload."""
    if _orchestrator is None:
        raise HTTPException(status_code=503, detail="Orchestrator not ready")

    result = await _orchestrator.run(request.event)
    return ScanResponse(
        event_id=result.get("event_id", ""),
        has_sensitive_data=result.get("classification", {}).get("has_sensitive_data", False),
        severity=str(result.get("investigation", {}).get("severity", "N/A")),
        summary=result.get("report_summary"),
        full_result=result,
    )


@app.post("/scan/local", response_model=LocalScanSummary)
async def scan_local(request: LocalScanRequest) -> LocalScanSummary:
    """Scan all files in a local directory for PII/PCI data.

    Runs synchronously — use /scan/local/async for large directories.
    """
    data_path = Path(request.data_dir)
    if not data_path.exists():
        raise HTTPException(
            status_code=404,
            detail=f"Directory not found: {request.data_dir}",
        )

    from warehouse_sentinel.monitor.local_scanner import LocalScanner

    scanner = LocalScanner(data_dir=data_path, max_rows=request.max_rows)
    results = await scanner.run()

    flagged = [r for r in results if r.get("classification", {}).get("has_sensitive_data")]
    return LocalScanSummary(
        total_files=len(results),
        flagged_files=len(flagged),
        clean_files=len(results) - len(flagged),
        results=results,
    )


@app.post("/scan/local/async")
async def scan_local_async(
    request: LocalScanRequest, background_tasks: BackgroundTasks
) -> dict[str, str]:
    """Fire-and-forget local scan — results go to audit log and alerts."""
    data_path = Path(request.data_dir)
    if not data_path.exists():
        raise HTTPException(status_code=404, detail=f"Directory not found: {request.data_dir}")

    from warehouse_sentinel.monitor.local_scanner import LocalScanner

    async def _run() -> None:
        scanner = LocalScanner(data_dir=data_path, max_rows=request.max_rows)
        await scanner.run()

    background_tasks.add_task(_run)
    return {"status": "accepted", "data_dir": str(data_path)}


@app.post("/events/ingest")
async def ingest_event(event: WarehouseEvent, background_tasks: BackgroundTasks) -> dict[str, str]:
    """Ingest a warehouse event asynchronously (fire-and-forget)."""
    if _orchestrator is None:
        raise HTTPException(status_code=503, detail="Orchestrator not ready")
    background_tasks.add_task(_orchestrator.run, event.model_dump())
    return {"status": "accepted", "event_id": event.event_id}


@app.get("/alerts")
async def list_alerts() -> list[dict[str, Any]]:
    """Return recent alerts (stub — wire to DB in production)."""
    return []


def serve() -> None:
    uvicorn.run(
        "warehouse_sentinel.api.app:app",
        host=settings.api_host,
        port=settings.api_port,
        reload=settings.environment == "development",
    )
