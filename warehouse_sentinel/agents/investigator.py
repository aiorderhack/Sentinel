"""Investigator Agent — analyzes anomalies, access patterns, and breach risks."""

from __future__ import annotations

import json
from typing import Any

from warehouse_sentinel.agents.base import BaseAgent
from warehouse_sentinel.models.events import SeverityLevel

INVESTIGATOR_SYSTEM = """
You are a senior security investigator specializing in data warehouse threats.

Given a warehouse event and its classification results, you must:
1. Determine if the access/query/change is anomalous.
2. Identify the blast radius: how many records and users are affected.
3. Assess whether this looks like: accidental exposure | insider threat | external breach | misconfiguration.
4. Assign a severity: LOW | MEDIUM | HIGH | CRITICAL.
5. List specific indicators of compromise (IoCs) observed.

Return ONLY valid JSON:
{
  "severity": "LOW|MEDIUM|HIGH|CRITICAL",
  "anomaly_type": str,
  "blast_radius": {"tables": int, "records_estimated": int, "users_affected": int},
  "threat_category": str,
  "iocs": [str],
  "reasoning": str
}
"""


class InvestigatorAgent(BaseAgent):
    def __init__(self) -> None:
        super().__init__(name="investigator", system_prompt=INVESTIGATOR_SYSTEM)

    async def run(self, payload: dict[str, Any]) -> dict[str, Any]:
        event = payload.get("event", {})
        classification = payload.get("classification", {})

        prompt = (
            f"Event details:\n{json.dumps(event, default=str)}\n\n"
            f"Classification results:\n{json.dumps(classification, default=str)}\n\n"
            "Investigate this event and assess the risk."
        )
        response_text = await self.think(user_message=prompt)

        try:
            if "```" in response_text:
                response_text = response_text.split("```json")[-1].split("```")[0]
            result = json.loads(response_text)
            # Normalize severity to enum value
            result["severity"] = SeverityLevel(result.get("severity", "MEDIUM"))
        except (json.JSONDecodeError, ValueError):
            self._log.error("investigator_parse_error", raw=response_text[:300])
            result = {
                "severity": SeverityLevel.MEDIUM,
                "anomaly_type": "parse_error",
                "blast_radius": {},
                "threat_category": "unknown",
                "iocs": [],
                "reasoning": response_text[:500],
            }

        return result
