"""DNS history record model."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping, Optional

from .indicator import Indicator, IndicatorType
from .enriched_indicator import EnrichedIndicator, intel_fields


def _parse_timestamp(value: Any) -> Optional[datetime]:
    if value in (None, ""):
        return None

    if isinstance(value, datetime):
        return value

    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, tz=timezone.utc)

    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return None
        if stripped.endswith("Z"):
            stripped = stripped[:-1] + "+00:00"
        try:
            return datetime.fromisoformat(stripped)
        except ValueError:
            try:
                return datetime.fromtimestamp(float(stripped), tz=timezone.utc)
            except ValueError:
                return None

    return None


@dataclass(frozen=True)
class DNSRecord:
    """Normalized DNS history row."""

    key: Optional[Indicator]
    type: str
    value: Optional[Indicator]
    value_type: Optional[str]
    first_seen: Optional[datetime]
    last_seen: Optional[datetime]
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_api(
        cls,
        record_type: str,
        payload: Mapping[str, Any],
        *,
        query_indicator_type: IndicatorType,
    ) -> "DNSRecord":
        key_value = payload.get("key")
        value_value = payload.get("value")
        value_type = payload.get("value_type")

        key = None
        if key_value not in (None, ""):
            key = Indicator.for_query_key(str(key_value), query_indicator_type)

        value = None
        if value_value not in (None, ""):
            value = Indicator.from_api(str(value_value), value_type)

        key_intel = payload.get("key_intel")
        if key is not None and isinstance(key_intel, Mapping) and key_intel:
            key = EnrichedIndicator.from_intel(key, key_intel)

        value_intel = payload.get("value_intel")
        if value is not None and isinstance(value_intel, Mapping) and value_intel:
            value = EnrichedIndicator.from_intel(value, value_intel)

        return cls(
            key=key,
            type=str(record_type),
            value=value,
            value_type=str(value_type) if value_type is not None else None,
            first_seen=_parse_timestamp(payload.get("first_seen")),
            last_seen=_parse_timestamp(payload.get("last_seen")),
            raw=dict(payload),
        )

    @property
    def result_key(self) -> Optional[Indicator]:
        if self.value is not None:
            return self.value
        if self.key is not None:
            return self.key
        return None

    def dedupe_key(self) -> tuple:
        return (
            self.key.value if self.key else None,
            self.key.type.value if self.key else None,
            self.type,
            self.value.value if self.value else None,
            self.value.type.value if self.value else None,
            self.value_type,
            self.first_seen.isoformat() if self.first_seen else None,
            self.last_seen.isoformat() if self.last_seen else None,
        )

    def to_dict(self) -> dict:
        return {
            "key": self.key.value if self.key else None,
            "key_type": self.key.type.value if self.key else None,
            "type": self.type,
            "value": self.value.value if self.value else None,
            # Same vocabulary as key_type (domain/ip/cidr/...), not the API's dom/ip4.
            "value_type": self.value.type.value if self.value else self.value_type,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            **intel_fields(key=self.key, value=self.value),
        }
