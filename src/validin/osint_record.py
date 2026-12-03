"""OSINT history record model."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Mapping, Optional, Tuple

from .dns_record import _parse_timestamp
from .indicator import Indicator, IndicatorType


def _tag_values(tags: Tuple[str, ...], prefix: str) -> Tuple[str, ...]:
    return tuple(tag[len(prefix):] for tag in tags if tag.startswith(prefix))


@dataclass(frozen=True)
class OsintRecord:
    """An open-source list or feed (``source``) that included the indicator.

    ``tags`` are the source's labels, e.g. ``category/informational`` and
    ``type/popular``; ``categories`` and ``types`` are the same labels without
    their prefix.
    """

    key: Optional[Indicator]
    source: Optional[str]
    url: Optional[str]
    tags: Tuple[str, ...]
    first_seen: Optional[datetime]
    last_seen: Optional[datetime]
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False)

    type = "OSINT"

    @classmethod
    def from_api(cls, payload: Mapping[str, Any], *, query_indicator_type: IndicatorType) -> "OsintRecord":
        key_value = payload.get("key")
        key = Indicator.for_query_key(str(key_value), query_indicator_type) if key_value not in (None, "") else None
        tags = tuple(str(tag) for tag in (payload.get("tags") or []) if tag not in (None, ""))
        source = payload.get("value")
        url = payload.get("url")
        return cls(
            key=key,
            source=str(source) if source not in (None, "") else None,
            url=str(url) if url not in (None, "") else None,
            tags=tags,
            first_seen=_parse_timestamp(payload.get("first_seen")),
            last_seen=_parse_timestamp(payload.get("last_seen")),
            raw=dict(payload),
        )

    @property
    def categories(self) -> Tuple[str, ...]:
        return _tag_values(self.tags, "category/")

    @property
    def types(self) -> Tuple[str, ...]:
        return _tag_values(self.tags, "type/")

    @property
    def value(self) -> Optional[str]:
        return self.source

    @property
    def result_key(self) -> Optional[Indicator]:
        return self.key

    def dedupe_key(self) -> tuple:
        return (
            self.key.value if self.key else None,
            self.source,
            self.url,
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
            "source": self.source,
            "url": self.url,
            "tags": list(self.tags),
            "categories": list(self.categories),
            "types": list(self.types),
        }
