"""Subdomain enumeration record model."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping, Optional

from .enriched_indicator import EnrichedIndicator
from .indicator import Indicator, IndicatorType


@dataclass(frozen=True)
class SubdomainRecord:
    """One subdomain (``value``) observed under the queried domain (``key``)."""

    key: Indicator
    value: Indicator
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False)

    type = "SUBDOMAIN"
    first_seen = None
    last_seen = None

    @classmethod
    def from_api(cls, payload: Mapping[str, Any], *, domain: Indicator) -> "SubdomainRecord":
        value: Indicator = Indicator(str(payload["value"]), IndicatorType.DOMAIN)
        intel = payload.get("value_intel")
        if isinstance(intel, Mapping) and intel:
            value = EnrichedIndicator.from_intel(value, intel)
        return cls(key=domain, value=value, raw=dict(payload))

    @property
    def result_key(self) -> Indicator:
        return self.key

    def dedupe_key(self) -> tuple:
        return (self.key.value, self.value.value)

    def to_dict(self) -> dict:
        data = {
            "key": self.key.value,
            "key_type": self.key.type.value,
            "type": self.type,
            "value": self.value.value,
            "value_type": self.value.type.value,
            "first_seen": None,
            "last_seen": None,
        }
        intel: Optional[dict] = self.value.intel_dict() if isinstance(self.value, EnrichedIndicator) else None
        if intel:
            data["value_intel"] = intel
        return data
