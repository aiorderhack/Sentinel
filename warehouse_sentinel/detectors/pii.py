"""Fast rule-based PII detector using regex + Microsoft Presidio."""

from __future__ import annotations

import re
from typing import Any

from presidio_analyzer import AnalyzerEngine, RecognizerResult

_COLUMN_NAME_HINTS: dict[str, str] = {
    "ssn": "US_SSN",
    "social_security": "US_SSN",
    "email": "EMAIL_ADDRESS",
    "mail": "EMAIL_ADDRESS",
    "phone": "PHONE_NUMBER",
    "mobile": "PHONE_NUMBER",
    "dob": "DATE_TIME",
    "birth_date": "DATE_TIME",
    "birthdate": "DATE_TIME",
    "address": "LOCATION",
    "zip": "LOCATION",
    "postal": "LOCATION",
    "first_name": "PERSON",
    "last_name": "PERSON",
    "full_name": "PERSON",
    "nombre": "PERSON",
    "apellido": "PERSON",
    "passport": "PASSPORT",
    "driver_license": "US_DRIVER_LICENSE",
    "npi": "US_NPI",
    "ip": "IP_ADDRESS",
    "ip_address": "IP_ADDRESS",
}


class PIIDetector:
    def __init__(self) -> None:
        self._analyzer = AnalyzerEngine()

    def scan(self, data_sample: dict[str, Any]) -> list[dict[str, Any]]:
        """Return a list of PII hits from column names and cell values."""
        hits: list[dict[str, Any]] = []

        for column, values in data_sample.items():
            col_lower = column.lower()

            # Column-name heuristic
            for hint, entity_type in _COLUMN_NAME_HINTS.items():
                if hint in col_lower:
                    hits.append(
                        {
                            "field": column,
                            "type": entity_type,
                            "category": "PII",
                            "confidence": 0.75,
                            "source": "column_name_hint",
                        }
                    )
                    break

            # Value-level presidio scan (sample first 20 non-null values)
            sample_values = [str(v) for v in (values if isinstance(values, list) else [values]) if v][:20]
            for value in sample_values:
                results: list[RecognizerResult] = self._analyzer.analyze(
                    text=value, language="en"
                )
                for r in results:
                    if r.score >= 0.6:
                        hits.append(
                            {
                                "field": column,
                                "type": r.entity_type,
                                "category": "PII",
                                "confidence": round(r.score, 3),
                                "source": "presidio",
                            }
                        )

        # Deduplicate by (field, type)
        seen: set[tuple[str, str]] = set()
        unique: list[dict[str, Any]] = []
        for h in hits:
            key = (h["field"], h["type"])
            if key not in seen:
                seen.add(key)
                unique.append(h)

        return unique
