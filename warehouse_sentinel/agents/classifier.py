"""Classifier Agent — identifies PII and PCI entities in data samples."""

from __future__ import annotations

import json
from typing import Any

from warehouse_sentinel.agents.base import BaseAgent
from warehouse_sentinel.detectors.pii import PIIDetector
from warehouse_sentinel.detectors.pci import PCIDetector

CLASSIFIER_SYSTEM = """
You are a data classification specialist focused on PII (Personally Identifiable Information)
and PCI-DSS (Payment Card Industry) compliance.

Given a data sample and its metadata, you must:
1. Identify ALL sensitive fields — names, emails, SSNs, phone numbers, DOBs, addresses,
   credit card numbers (PANs), CVVs, bank accounts, IBANs, health records, etc.
2. Assign a confidence score (0-1) per entity.
3. Categorize each entity: PII | PCI | PHI | BOTH.
4. Identify the regulation that applies: GDPR, CCPA, PCI-DSS, HIPAA.
5. Assess the overall risk level: LOW | MEDIUM | HIGH | CRITICAL.

Return ONLY valid JSON:
{
  "has_sensitive_data": bool,
  "entities": [
    {"field": str, "type": str, "category": str, "regulation": [str], "confidence": float}
  ],
  "risk_level": str,
  "reasoning": str
}
"""


class ClassifierAgent(BaseAgent):
    def __init__(self) -> None:
        super().__init__(name="classifier", system_prompt=CLASSIFIER_SYSTEM)
        self._pii_detector = PIIDetector()
        self._pci_detector = PCIDetector()

    async def run(self, payload: dict[str, Any]) -> dict[str, Any]:
        data_sample = payload.get("data_sample", {})
        metadata = payload.get("metadata", {})

        # Layer 1: fast rule-based pre-scan
        pii_hits = self._pii_detector.scan(data_sample)
        pci_hits = self._pci_detector.scan(data_sample)
        pre_scan = {"pii_hits": pii_hits, "pci_hits": pci_hits}

        # Layer 2: Claude deep classification
        prompt = (
            f"Data sample (truncated to first 50 rows):\n{json.dumps(data_sample, default=str)}\n\n"
            f"Column metadata: {json.dumps(metadata, default=str)}\n\n"
            f"Pre-scan hits: {json.dumps(pre_scan)}\n\n"
            "Classify all sensitive data in this sample."
        )
        response_text = await self.think(user_message=prompt)

        try:
            # Extract JSON block if Claude wrapped it in markdown
            if "```" in response_text:
                response_text = response_text.split("```json")[-1].split("```")[0]
            result = json.loads(response_text)
        except json.JSONDecodeError:
            self._log.error("classifier_json_parse_error", raw=response_text[:300])
            result = {
                "has_sensitive_data": bool(pii_hits or pci_hits),
                "entities": pii_hits + pci_hits,
                "risk_level": "UNKNOWN",
                "reasoning": "JSON parse error — pre-scan results used as fallback.",
            }

        return result
