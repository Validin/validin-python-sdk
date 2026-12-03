"""Host-response pivot record model."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Mapping, Optional, Tuple

from .dns_record import _parse_timestamp
from .enriched_indicator import EnrichedIndicator, intel_fields
from .indicator import Indicator, IndicatorType


def split_pivot_type(record_type: str) -> Tuple[str, str]:
    """``(category, relation)`` for a pivot record type.

    The API names records two ways:

    - ``<CATEGORY>-IP`` / ``<CATEGORY>-HOST`` (every lookup type): ``value`` is an
      IP or host whose responses contained the queried value in that category,
      i.e. where the value was seen on other hosts, e.g. ``ANCHORS_LINKS-HOST``
      -> ``("ANCHORS_LINKS", "host")``, ``LOCATION_IP4-IP`` -> ``("LOCATION_IP4", "ip")``.
    - ``HOST-<CATEGORY>`` (IP and CIDR lookups only): ``value`` is something the
      queried IP's own responses contained, e.g. ``HOST-SERVER`` -> ``("SERVER", "observed_on")``.
    """
    text = str(record_type or "").upper()
    if text.startswith("HOST-"):
        return text[5:], "observed_on"
    if text.endswith("-IP"):
        return text[:-3], "ip"
    if text.endswith("-HOST"):
        return text[:-5], "host"
    return text, "unknown"


@dataclass(frozen=True)
class PivotRecord:
    """One pivot: a host or IP where the queried value was seen (``relation`` ip/host),
    or, for IP lookups, something the IP itself served (``relation`` observed_on)."""

    key: Optional[Indicator]
    type: str
    category: str
    relation: str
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
    ) -> "PivotRecord":
        key_value = payload.get("key")
        value_value = payload.get("value")
        value_type = payload.get("value_type")

        key = None
        if key_value not in (None, ""):
            key = Indicator.for_query_key(str(key_value), query_indicator_type)

        value = None
        if value_value not in (None, ""):
            try:
                value = Indicator.from_api(str(value_value), value_type)
            except ValueError:
                # e.g. an "ip4" value that doesn't parse: keep it as plain text
                value = Indicator(str(value_value), IndicatorType.STRING)

        key_intel = payload.get("key_intel")
        if key is not None and isinstance(key_intel, Mapping) and key_intel:
            key = EnrichedIndicator.from_intel(key, key_intel)
        value_intel = payload.get("value_intel")
        if value is not None and isinstance(value_intel, Mapping) and value_intel:
            value = EnrichedIndicator.from_intel(value, value_intel)

        category, relation = split_pivot_type(record_type)
        return cls(
            key=key,
            type=str(record_type),
            category=category,
            relation=relation,
            value=value,
            value_type=str(value_type) if value_type is not None else None,
            first_seen=_parse_timestamp(payload.get("first_seen")),
            last_seen=_parse_timestamp(payload.get("last_seen")),
            raw=dict(payload),
        )

    @property
    def result_key(self) -> Optional[Indicator]:
        return self.value if self.value is not None else self.key

    def dedupe_key(self) -> tuple:
        return (
            self.key.value if self.key else None,
            self.type,
            self.value.value if self.value else None,
            self.value.type.value if self.value else None,
            self.first_seen.isoformat() if self.first_seen else None,
            self.last_seen.isoformat() if self.last_seen else None,
        )

    def to_dict(self) -> dict:
        return {
            "key": self.key.value if self.key else None,
            "key_type": self.key.type.value if self.key else None,
            "type": self.type,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "category": self.category,
            "relation": self.relation,
            "value": self.value.value if self.value else None,
            # Same vocabulary as key_type (domain/ip/hash/string), not the API's dom/ip4/raw.
            "value_type": self.value.type.value if self.value else self.value_type,
            **intel_fields(key=self.key, value=self.value),
        }
