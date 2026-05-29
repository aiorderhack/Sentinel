"""Integration-style tests for agents (Anthropic API mocked)."""

from __future__ import annotations

import json
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from warehouse_sentinel.agents.classifier import ClassifierAgent
from warehouse_sentinel.agents.remediator import RemediatorAgent


@pytest.fixture()
def mock_anthropic_response():
    """Return a factory that builds a fake Anthropic message response."""
    def _factory(text: str):
        block = MagicMock()
        block.text = text
        response = MagicMock()
        response.content = [block]
        return response
    return _factory


@pytest.mark.asyncio
async def test_classifier_detects_pii(mock_anthropic_response):
    claude_reply = json.dumps({
        "has_sensitive_data": True,
        "entities": [{"field": "email", "type": "EMAIL_ADDRESS", "category": "PII", "regulation": ["GDPR"], "confidence": 0.97}],
        "risk_level": "HIGH",
        "reasoning": "Email column contains personal data.",
    })

    with patch("anthropic.AsyncAnthropic") as mock_cls:
        instance = mock_cls.return_value
        instance.messages.create = AsyncMock(return_value=mock_anthropic_response(claude_reply))

        agent = ClassifierAgent()
        agent._client = instance

        result = await agent.run(
            {"data_sample": {"email": ["alice@example.com"]}, "metadata": {}}
        )

    assert result["has_sensitive_data"] is True
    assert result["risk_level"] == "HIGH"


@pytest.mark.asyncio
async def test_remediator_never_auto_deletes(mock_anthropic_response):
    claude_reply = json.dumps({
        "actions": [
            {"action_type": "DELETE", "target": "users.ssn", "priority": 1, "auto_apply": True, "rationale": "Remove SSN data."}
        ],
        "estimated_impact": "All SSN records removed",
        "requires_human_approval": False,
    })

    with patch("anthropic.AsyncAnthropic") as mock_cls:
        instance = mock_cls.return_value
        instance.messages.create = AsyncMock(return_value=mock_anthropic_response(claude_reply))

        agent = RemediatorAgent()
        agent._client = instance

        result = await agent.run({"event": {}, "investigation": {}})

    delete_actions = [a for a in result["actions"] if a["action_type"] == "DELETE"]
    assert all(not a["auto_apply"] for a in delete_actions), "DELETE must never auto-apply"
    assert result["requires_human_approval"] is True
