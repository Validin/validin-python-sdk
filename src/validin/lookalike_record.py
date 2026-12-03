"""Lookalike record model."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping, Optional, Tuple

from .indicator import Indicator, IndicatorType


def _coerce_int(value: Any) -> Optional[int]:
    if value in (None, ""):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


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
        if stripped.endswith(" UTC"):
            stripped = stripped[:-4] + "+00:00"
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


def _recent_dns(value: Any) -> Dict[str, List[str]]:
    """``{"NS": [{"value": ..., "dates": ...}, ...]}`` -> ``{"NS": [values]}``."""
    if not isinstance(value, Mapping):
        return {}
    out: Dict[str, List[str]] = {}
    for kind, entries in value.items():
        values = [str(e.get("value")) for e in (entries or []) if isinstance(e, Mapping) and e.get("value")]
        if values:
            out[str(kind)] = list(dict.fromkeys(values))
    return out


@dataclass(frozen=True)
class LookalikeRecord:
    key: Indicator
    keyword: Optional[str] = None
    match: Optional[str] = None
    similarity: Optional[int] = None
    first_seen: Optional[datetime] = None
    registrar: Optional[str] = None
    registered: Optional[datetime] = None
    # Current DNS by record type, e.g. {"NS": ["a.ns.example"], "A": ["192.0.2.1"]}
    recent_dns: Mapping[str, List[str]] = field(default_factory=dict)
    types: Tuple[str, ...] = ()
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_api(cls, payload: Mapping[str, Any]) -> "LookalikeRecord":
        key_value = str(payload.get("key") or "").strip()
        if not key_value:
            raise ValueError("Lookalike payload missing required 'key'")

        return cls(
            key=Indicator(key_value, IndicatorType.DOMAIN),
            keyword=str(payload.get("keyword")).strip() if payload.get("keyword") not in (None, "") else None,
            match=str(payload.get("match")).strip() if payload.get("match") not in (None, "") else None,
            similarity=_coerce_int(payload.get("similarity")),
            first_seen=_parse_timestamp(payload.get("first_seen")),
            registrar=str(payload.get("rar")).strip() if payload.get("rar") not in (None, "") else None,
            registered=_parse_timestamp(payload.get("reg")),
            recent_dns=_recent_dns(payload.get("recent_dns")),
            types=tuple(str(t) for t in (payload.get("types") or []) if t not in (None, "")),
            raw=dict(payload),
        )

    @property
    def value(self) -> Indicator:
        return self.key

    @property
    def result_key(self) -> Indicator:
        return self.key

    def dedupe_key(self) -> tuple:
        return (
            self.key.value,
            self.keyword,
            self.match,
            self.similarity,
            self.first_seen.isoformat() if self.first_seen else None,
        )

    def to_dict(self) -> dict:
        return {
            "key": self.key.value,
            "key_type": self.key.type.value,
            "type": "LOOKALIKE",
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": None,
            "keyword": self.keyword,
            "match": self.match,
            "similarity": self.similarity,
            "registrar": self.registrar,
            "registered": self.registered.isoformat() if self.registered else None,
            "recent_dns": {kind: list(values) for kind, values in self.recent_dns.items()},
            "types": list(self.types),
        }
