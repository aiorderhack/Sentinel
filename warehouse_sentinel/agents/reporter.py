"""Reporter Agent — generates compliance-ready summaries and audit entries."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from warehouse_sentinel.agents.base import BaseAgent

REPORTER_SYSTEM = """
You are a compliance reporting specialist covering GDPR, CCPA, PCI-DSS, and HIPAA.

Given a complete incident result, generate:
1. A concise executive summary (2-3 sentences).
2. A technical summary for the security team.
3. Compliance impact assessment per regulation.
4. Required notification timeline (e.g., GDPR 72h breach notification).

Return ONLY valid JSON:
{
  "summary": str,
  "technical_summary": str,
  "compliance_impact": [
    {"regulation": str, "impact": str, "notification_required": bool, "deadline_hours": int | null}
  ],
  "audit_tags": [str]
}
"""


class ReporterAgent(BaseAgent):
    def __init__(self) -> None:
        super().__init__(name="reporter", system_prompt=REPORTER_SYSTEM)

    async def run(self, payload: dict[str, Any]) -> dict[str, Any]:
        result_data = payload.get("result", {})

        prompt = (
            f"Incident result:\n{json.dumps(result_data, default=str)}\n\n"
            f"Timestamp: {datetime.now(timezone.utc).isoformat()}\n\n"
            "Generate the compliance report entry."
        )
        response_text = await self.think(user_message=prompt)

        try:
            if "```" in response_text:
                response_text = response_text.split("```json")[-1].split("```")[0]
            return json.loads(response_text)
        except json.JSONDecodeError:
            self._log.error("reporter_parse_error", raw=response_text[:300])
            return {"summary": response_text[:500], "audit_tags": ["parse_error"]}
