"""Base class shared by all Sentinel agents."""

from __future__ import annotations

import abc
import asyncio
import json
import os
import uuid
from typing import Any

import structlog

from warehouse_sentinel.config import settings

logger = structlog.get_logger(__name__)


class BaseAgent(abc.ABC):
    """Every agent holds its own Anthropic client and a shared conversation history."""

    def __init__(self, name: str, system_prompt: str, max_tokens: int = 4096) -> None:
        self.name = name
        self.agent_id = str(uuid.uuid4())
        self.system_prompt = system_prompt
        self.max_tokens = max_tokens
        self._log = logger.bind(agent=name, agent_id=self.agent_id)

    async def think(
        self,
        user_message: str,
        context: dict[str, Any] | None = None,
        tools: list[dict[str, Any]] | None = None,
    ) -> str:
        """Send a message to Claude and return the text response."""
        full_message = (
            f"<context>\n{context}\n</context>\n\n{user_message}" if context else user_message
        )
        prompt = f"{self.system_prompt}\n\n{full_message}"

        self._log.debug("sending_to_claude", message_preview=user_message[:120])
        text = await _claude_cli(prompt, max_tokens=self.max_tokens)
        self._log.debug("claude_response", preview=text[:120])
        return text

    @abc.abstractmethod
    async def run(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Execute the agent's main task and return a structured result."""


async def _claude_cli(prompt: str, max_tokens: int = 4096) -> str:
    """Call the `claude` CLI in a subprocess with CLAUDECODE unset to avoid nested-session block."""
    strip = {"CLAUDECODE", "CLAUDE_CODE_SESSION_ID", "CLAUDE_CODE_SDK_HAS_HOST_AUTH", "CLAUDE_CODE_SDK_HAS_OAUTH_REDIRECT"}
    env = {k: v for k, v in os.environ.items() if k not in strip}

    proc = await asyncio.create_subprocess_exec(
        "claude",
        "--print",
        "--model", settings.claude_model,
        "--output-format", "text",
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=env,
    )
    stdout, stderr = await proc.communicate(input=prompt.encode())

    if proc.returncode != 0:
        err = stderr.decode(errors="replace").strip()
        raise RuntimeError(f"claude CLI exited {proc.returncode}: {err}")

    return stdout.decode(errors="replace").strip()
