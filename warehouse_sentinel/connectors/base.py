"""Abstract base class for all warehouse connectors."""

from __future__ import annotations

import abc
from typing import Any, AsyncIterator


class BaseConnector(abc.ABC):
    """Each connector must yield WarehouseEvent-compatible dicts from the audit log."""

    @abc.abstractmethod
    async def connect(self) -> None:
        """Establish connection to the warehouse."""

    @abc.abstractmethod
    async def disconnect(self) -> None:
        """Close the connection gracefully."""

    @abc.abstractmethod
    async def stream_events(self) -> AsyncIterator[dict[str, Any]]:
        """Yield raw event dicts from the warehouse audit / query log."""

    @abc.abstractmethod
    async def fetch_sample(
        self, database: str, schema: str, table: str, limit: int = 100
    ) -> dict[str, list[Any]]:
        """Return a column→values dict of sample rows from a table."""

    @abc.abstractmethod
    async def apply_masking(self, database: str, schema: str, table: str, column: str) -> None:
        """Apply dynamic data masking to a column."""

    @abc.abstractmethod
    async def revoke_access(self, user_or_role: str, resource: str) -> None:
        """Revoke access rights from a user or role."""
