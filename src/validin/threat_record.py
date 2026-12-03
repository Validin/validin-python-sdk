"""Named threat group, threat indicator and threat report models."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, Mapping, Optional, Tuple

from ._dates import parse_timestamp as _parse_timestamp
from ._record import core_fields, iso
from .indicator import Indicator, IndicatorType


def _int(value: Any) -> Optional[int]:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _strs(values: Any) -> Tuple[str, ...]:
    return tuple(str(v) for v in (values or []) if v not in (None, "")) if isinstance(values, list) else ()


@dataclass(frozen=True)
class ThreatGroup:
    """A named threat: an actor, group or malware family Validin tracks.

    From :meth:`Client.threat_names` only the list fields are set; from
    :meth:`Client.threat_group` the summary fields (``name``,
    ``description_references``, ``mitre_ttps``, ``activity``) are too.
    ``activity`` maps the start of each period (``activity_period``, e.g.
    ``"day"``) to how many indicators were reported in it.
    """

    threat_key: str
    category: Optional[str] = None
    name: Optional[str] = None
    aliases: Tuple[str, ...] = ()
    indicator_counts: Mapping[str, int] = field(default_factory=dict)
    total_indicators: Optional[int] = None
    references_count: Optional[int] = None
    description_references: Tuple[str, ...] = ()
    mitre_ttps: Tuple[Any, ...] = ()
    activity: Mapping[datetime, int] = field(default_factory=dict)
    activity_period: Optional[str] = None
    last_updated: Optional[datetime] = None
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False, compare=False)

    type = "THREAT_GROUP"
    first_seen = None

    @classmethod
    def from_api(cls, payload: Mapping[str, Any], threat_key: Optional[str] = None) -> "ThreatGroup":
        """Build from a ``/threat/names`` entry or a ``/threat/group/<key>/summary`` response."""
        counts = payload.get("indicators")
        # /threat/names calls the reference count "references"; the summary "references_count".
        references = payload.get("references_count", payload.get("references"))
        activity_payload = payload.get("past_activity") or {}
        activity: Dict[datetime, int] = {}
        if isinstance(activity_payload, Mapping):
            for ts, count in (activity_payload.get("activity") or {}).items():
                when = _parse_timestamp(int(ts)) if str(ts).isdigit() else _parse_timestamp(ts)
                if when is not None and isinstance(count, int):
                    activity[when] = count
        return cls(
            threat_key=str(payload.get("threat_key") or payload.get("canonical_name") or threat_key or ""),
            category=payload.get("category"),
            name=payload.get("name"),
            aliases=_strs(payload.get("aliases")),
            indicator_counts={str(k): v for k, v in counts.items() if isinstance(v, int)}
            if isinstance(counts, Mapping) else {},
            total_indicators=_int(payload.get("total_indicators")),
            references_count=_int(references),
            description_references=_strs(payload.get("description_references")),
            mitre_ttps=tuple(payload.get("mitre_ttps") or ()),
            activity=dict(sorted(activity.items())),
            activity_period=activity_payload.get("period") if isinstance(activity_payload, Mapping) else None,
            last_updated=_parse_timestamp(payload.get("last_updated") or None),
            raw=dict(payload),
        )

    @property
    def key(self) -> str:
        return self.threat_key

    @property
    def last_seen(self) -> Optional[datetime]:
        return self.last_updated

    def dedupe_key(self) -> str:
        return self.threat_key

    def to_dict(self) -> dict:
        return {
            **core_fields(self.threat_key, "threat_key", self.type, None, self.last_updated),
            "threat_key": self.threat_key,
            "name": self.name,
            "category": self.category,
            "aliases": list(self.aliases),
            "indicator_counts": dict(self.indicator_counts),
            "total_indicators": self.total_indicators,
            "references_count": self.references_count,
            "description_references": list(self.description_references),
            "mitre_ttps": list(self.mitre_ttps),
            "activity_period": self.activity_period,
            "activity": {iso(when): count for when, count in self.activity.items()},
            "last_updated": iso(self.last_updated),
        }


@dataclass(frozen=True)
class ThreatIndicator:
    """An indicator publicly reported for a threat group."""

    key: Indicator
    threat_key: str
    date_added: Optional[datetime] = None
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False, compare=False)

    type = "THREAT_INDICATOR"

    @classmethod
    def from_api(cls, payload: Mapping[str, Any], threat_key: str) -> "ThreatIndicator":
        value = str(payload.get("key") or "")
        try:
            key = Indicator.from_api(value, payload.get("key_type"))
        except ValueError:
            key = Indicator(value, IndicatorType.STRING)
        return cls(key=key, threat_key=threat_key, date_added=_parse_timestamp(payload.get("date_added")),
                   raw=dict(payload))

    @property
    def value(self) -> Indicator:
        return self.key

    @property
    def result_key(self) -> Indicator:
        return self.key

    @property
    def first_seen(self) -> Optional[datetime]:
        return self.date_added

    @property
    def last_seen(self) -> Optional[datetime]:
        return self.date_added

    def dedupe_key(self) -> tuple:
        return (self.threat_key, self.key.type.value, self.key.value)

    def to_dict(self) -> dict:
        return {
            **core_fields(self.key, None, self.type, self.date_added, self.date_added),
            "threat_key": self.threat_key,
            "date_added": iso(self.date_added),
        }


@dataclass(frozen=True)
class ThreatReport:
    """A public report (blog post, feed entry, sample page) about a threat group."""

    url: str
    threat_key: str
    date: Optional[datetime] = None
    source: Optional[str] = None
    display_key: Optional[str] = None
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False, compare=False)

    type = "THREAT_REPORT"

    @classmethod
    def from_api(cls, payload: Mapping[str, Any], threat_key: str) -> "ThreatReport":
        return cls(url=str(payload.get("ref") or payload.get("link") or ""), threat_key=threat_key,
                   date=_parse_timestamp(payload.get("date")), source=payload.get("source"),
                   display_key=payload.get("display_key"), raw=dict(payload))

    @property
    def key(self) -> str:
        return self.url

    @property
    def value(self) -> str:
        return self.url

    @property
    def first_seen(self) -> Optional[datetime]:
        return self.date

    @property
    def last_seen(self) -> Optional[datetime]:
        return self.date

    def dedupe_key(self) -> tuple:
        return (self.threat_key, self.url)

    def to_dict(self) -> dict:
        return {
            **core_fields(self.url, "url", self.type, self.date, self.date),
            "threat_key": self.threat_key,
            "url": self.url,
            "date": iso(self.date),
            "source": self.source,
            "display_key": self.display_key,
        }
