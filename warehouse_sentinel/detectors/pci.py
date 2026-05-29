"""Fast rule-based PCI-DSS detector for payment card data."""

from __future__ import annotations

import re
from typing import Any

# Luhn algorithm for PAN validation
def _luhn_check(number: str) -> bool:
    digits = [int(d) for d in number if d.isdigit()]
    checksum = 0
    for i, digit in enumerate(reversed(digits)):
        if i % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


_PAN_REGEX = re.compile(r"\b(?:\d[ -]?){13,19}\b")
_CVV_REGEX = re.compile(r"\b\d{3,4}\b")
_TRACK_DATA_REGEX = re.compile(r"%B\d{13,19}\^.+\^.+\?")
_PAN_COLUMN_HINTS = {
    "card_number", "pan", "credit_card", "debit_card", "card_num",
    "cc_number", "cardnumber", "tarjeta",
}
_CVV_COLUMN_HINTS = {"cvv", "cvc", "csc", "cvv2", "security_code", "card_code"}
_EXPIRY_COLUMN_HINTS = {"expiry", "expiration", "exp_date", "card_exp", "valid_thru"}


class PCIDetector:
    def scan(self, data_sample: dict[str, Any]) -> list[dict[str, Any]]:
        hits: list[dict[str, Any]] = []

        for column, values in data_sample.items():
            col_lower = column.lower().replace(" ", "_")

            # Column name checks
            if any(hint in col_lower for hint in _PAN_COLUMN_HINTS):
                hits.append({"field": column, "type": "CREDIT_CARD", "category": "PCI", "confidence": 0.9, "source": "column_name"})
            elif any(hint in col_lower for hint in _CVV_COLUMN_HINTS):
                hits.append({"field": column, "type": "CVV", "category": "PCI", "confidence": 0.95, "source": "column_name"})
            elif any(hint in col_lower for hint in _EXPIRY_COLUMN_HINTS):
                hits.append({"field": column, "type": "CARD_EXPIRY", "category": "PCI", "confidence": 0.85, "source": "column_name"})

            # Value-level checks
            sample_values = [str(v) for v in (values if isinstance(values, list) else [values]) if v][:20]
            for value in sample_values:
                # Track data (highest severity — raw magnetic stripe)
                if _TRACK_DATA_REGEX.search(value):
                    hits.append({"field": column, "type": "TRACK_DATA", "category": "PCI", "confidence": 0.99, "source": "regex"})
                    break

                # PAN with Luhn validation
                for match in _PAN_REGEX.finditer(value):
                    digits_only = re.sub(r"[ -]", "", match.group())
                    if _luhn_check(digits_only):
                        hits.append({"field": column, "type": "CREDIT_CARD", "category": "PCI", "confidence": 0.95, "source": "luhn"})
                        break

        # Deduplicate
        seen: set[tuple[str, str]] = set()
        unique = []
        for h in hits:
            key = (h["field"], h["type"])
            if key not in seen:
                seen.add(key)
                unique.append(h)

        return unique
