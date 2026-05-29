"""Remediator Agent — proposes and optionally applies protective actions."""

from __future__ import annotations

import json
from typing import Any

from warehouse_sentinel.agents.base import BaseAgent

REMEDIATOR_SYSTEM = """
You are a remediation specialist for data warehouse security incidents.

Given an event and investigation results, propose concrete remediation steps. You can suggest:
- MASK: Apply dynamic data masking to sensitive columns.
- REVOKE: Revoke query/table permissions from a user or role.
- QUARANTINE: Move table/dataset to a restricted zone.
- ALERT: Send an immediate alert to the security team.
- AUDIT: Flag the event for mandatory security audit.
- ENCRYPT: Re-encrypt the dataset with a new key.
- DELETE: Permanently delete the sensitive data (with justification).

For each action specify: action_type, target, priority (1=highest), auto_apply (bool),
and rationale.

Return ONLY valid JSON:
{
  "actions": [
    {
      "action_type": str,
      "target": str,
      "priority": int,
      "auto_apply": bool,
      "rationale": str
    }
  ],
  "estimated_impact": str,
  "requires_human_approval": bool
}
"""


class RemediatorAgent(BaseAgent):
    def __init__(self) -> None:
        super().__init__(name="remediator", system_prompt=REMEDIATOR_SYSTEM)

    async def run(self, payload: dict[str, Any]) -> dict[str, Any]:
        event = payload.get("event", {})
        investigation = payload.get("investigation", {})

        prompt = (
            f"Event:\n{json.dumps(event, default=str)}\n\n"
            f"Investigation:\n{json.dumps(investigation, default=str)}\n\n"
            "Propose remediation actions. Prefer non-destructive actions unless severity is CRITICAL."
        )
        response_text = await self.think(user_message=prompt)

        try:
            if "```" in response_text:
                response_text = response_text.split("```json")[-1].split("```")[0]
            result = json.loads(response_text)
        except json.JSONDecodeError:
            self._log.error("remediator_parse_error", raw=response_text[:300])
            result = {
                "actions": [],
                "estimated_impact": "unknown",
                "requires_human_approval": True,
            }

        # Safety gate: never auto-apply DELETE without human approval
        for action in result.get("actions", []):
            if action.get("action_type") == "DELETE":
                action["auto_apply"] = False
                result["requires_human_approval"] = True

        return result
