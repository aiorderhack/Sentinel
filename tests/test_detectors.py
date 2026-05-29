"""Unit tests for rule-based PII and PCI detectors."""

import pytest

from warehouse_sentinel.detectors.pci import PCIDetector
from warehouse_sentinel.detectors.pii import PIIDetector


class TestPIIDetector:
    def setup_method(self) -> None:
        self.detector = PIIDetector()

    def test_detects_email_by_column_name(self) -> None:
        sample = {"user_email": ["alice@example.com", "bob@example.com"]}
        hits = self.detector.scan(sample)
        assert any(h["type"] == "EMAIL_ADDRESS" for h in hits)

    def test_detects_ssn_by_column_name(self) -> None:
        sample = {"ssn": ["123-45-6789"]}
        hits = self.detector.scan(sample)
        assert any(h["type"] == "US_SSN" for h in hits)

    def test_empty_sample_returns_no_hits(self) -> None:
        assert self.detector.scan({}) == []


class TestPCIDetector:
    def setup_method(self) -> None:
        self.detector = PCIDetector()

    def test_detects_pan_by_luhn(self) -> None:
        # Visa test card — passes Luhn
        sample = {"payment_info": ["4532015112830366"]}
        hits = self.detector.scan(sample)
        assert any(h["type"] == "CREDIT_CARD" for h in hits)

    def test_detects_cvv_by_column_name(self) -> None:
        sample = {"cvv": ["123"]}
        hits = self.detector.scan(sample)
        assert any(h["type"] == "CVV" for h in hits)

    def test_invalid_luhn_not_flagged(self) -> None:
        sample = {"amount": ["1234567890123456"]}  # fails Luhn, non-PCI column
        hits = self.detector.scan(sample)
        credit_card_hits = [h for h in hits if h["type"] == "CREDIT_CARD"]
        assert len(credit_card_hits) == 0

    def test_empty_sample_returns_no_hits(self) -> None:
        assert self.detector.scan({}) == []
