"""Orchestrator Agent — coordinates all sub-agents in response to warehouse events."""

from __future__ import annotations

import json
from typing import Any

import structlog

from warehouse_sentinel.agents.base import BaseAgent
from warehouse_sentinel.agents.classifier import ClassifierAgent
from warehouse_sentinel.agents.investigator import InvestigatorAgent
from warehouse_sentinel.agents.remediator import RemediatorAgent
from warehouse_sentinel.agents.reporter import ReporterAgent
from warehouse_sentinel.models.events import WarehouseEvent, SeverityLevel

logger = structlog.get_logger(__name__)

ORCHESTRATOR_SYSTEM = """
You are the Orchestrator of a real-time PII/PCI data warehouse monitoring system.

Your responsibilities:
1. Receive raw warehouse events (schema changes, query executions, data access logs).
2. Decide which sub-agents to invoke and in which order.
3. Synthesize their findings into a final verdict with recommended actions.
4. Escalate critical findings immediately.

Sub-agents available:
- classifier  : detects and classifies PII/PCI entities in data samples.
- investigator: deep-dives into a specific anomaly or access pattern.
- remediator  : proposes or applies remediation steps (masking, revocation, quarantine).
- reporter    : generates a human-readable compliance report.

Always reason step-by-step. Return JSON with keys:
  agents_invoked, findings, severity, recommended_actions, escalate (bool).
"""


class OrchestratorAgent(BaseAgent):
    def __init__(self) -> None:
        super().__init__(name="orchestrator", system_prompt=ORCHESTRATOR_SYSTEM)
        self.classifier = ClassifierAgent()
        self.investigator = InvestigatorAgent()
        self.remediator = RemediatorAgent()
        self.reporter = ReporterAgent()

    async def run(self, payload: dict[str, Any]) -> dict[str, Any]:
        event = WarehouseEvent(**payload)
        log = self._log.bind(event_id=event.event_id, event_type=event.event_type)
        log.info("orchestrator_received_event")

        # Step 1: Ask Claude to plan the response
        plan_text = await self.think(
            user_message=f"New warehouse event received:\n{json.dumps(event.model_dump(), default=str)}",
        )

        # Step 2: Always classify first
        classification = await self.classifier.run(
            {"data_sample": event.data_sample, "metadata": event.metadata}
        )

        result: dict[str, Any] = {"event_id": event.event_id, "classification": classification}

        # Step 3: If PII/PCI detected, escalate to investigator + remediator
        if classification.get("has_sensitive_data"):
            log.warning("sensitive_data_detected", entities=classification.get("entities"))

            investigation = await self.investigator.run(
                {
                    "event": event.model_dump(),
                    "classification": classification,
                }
            )
            result["investigation"] = investigation

            if investigation.get("severity") in (SeverityLevel.HIGH, SeverityLevel.CRITICAL):
                remediation = await self.remediator.run(
                    {
                        "event": event.model_dump(),
                        "investigation": investigation,
                    }
                )
                result["remediation"] = remediation

        # Step 4: Generate a report entry
        report = await self.reporter.run({"result": result})
        result["report_summary"] = report.get("summary")

        log.info("orchestrator_done", severity=result.get("investigation", {}).get("severity"))
        return result
