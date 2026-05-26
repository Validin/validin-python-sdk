"""Lookalike record model."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping, Optional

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


@dataclass(frozen=True)
class LookalikeRecord:
    key: Indicator
    keyword: Optional[str] = None
    match: Optional[str] = None
    similarity: Optional[int] = None
    first_seen: Optional[datetime] = None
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
            "keyword": self.keyword,
            "match": self.match,
            "similarity": self.similarity,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
        }
