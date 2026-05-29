"""Entry point: `python -m warehouse_sentinel <mode>`

Modes:
  api          Start the FastAPI REST server (default).
  monitor      Real-time streaming monitor against a live warehouse.
  scan-local   Scan all files inside a local directory (default: synthetic_data/).
"""

import asyncio
import sys
from pathlib import Path

import structlog

structlog.configure(
    processors=[
        structlog.processors.TimeStamper(fmt="iso"),
        structlog.processors.add_log_level,
        structlog.dev.ConsoleRenderer(),
    ]
)

logger = structlog.get_logger()


def main() -> None:
    mode = sys.argv[1] if len(sys.argv) > 1 else "api"

    if mode == "api":
        from warehouse_sentinel.api.app import serve
        serve()

    elif mode == "monitor":
        from warehouse_sentinel.connectors.snowflake_connector import SnowflakeConnector
        from warehouse_sentinel.monitor.pipeline import MonitoringPipeline

        async def run_monitor() -> None:
            connector = SnowflakeConnector()
            pipeline = MonitoringPipeline(connectors=[connector])
            await pipeline.start()

        asyncio.run(run_monitor())

    elif mode == "scan-local":
        # Optional positional arg: path to data directory
        data_dir = sys.argv[2] if len(sys.argv) > 2 else "synthetic_data"
        data_path = Path(data_dir)

        if not data_path.exists():
            print(f"Error: directory '{data_dir}' does not exist.")
            sys.exit(1)

        from warehouse_sentinel.monitor.local_scanner import LocalScanner

        async def run_scan() -> None:
            scanner = LocalScanner(data_dir=data_path)
            await scanner.run()

        asyncio.run(run_scan())

    else:
        print(f"Unknown mode: '{mode}'")
        print("Usage: python -m warehouse_sentinel [api|monitor|scan-local] [data_dir]")
        sys.exit(1)


if __name__ == "__main__":
    main()
