"""Named threat groups, mixed into :class:`validin.Client`.

These endpoints need the bulk or projects role on the account.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any, Iterable, List, Mapping, Optional, Union
from urllib.parse import quote

from .result_set import ResultSet
from .threat_record import ThreatGroup, ThreatIndicator, ThreatReport

THREAT_CATEGORIES = ("malicious", "malware", "suspicious")


def normalize_threat_key(value: Any) -> str:
    """Threat keys are matched lower-case, as the portal stores them."""
    text = str(value if value is not None else "").strip().lower()
    if not text:
        raise ValueError("threat_key must not be empty")
    return text


class ThreatsMixin:
    """Threat actors, groups and malware families, with their reported indicators and reports."""

    def threat_names(self, *, category: Optional[Union[str, Iterable[str]]] = None) -> ResultSet:
        """Every named threat Validin tracks (several thousand), as :class:`ThreatGroup` objects
        with category, aliases and indicator counts. ``category`` keeps only
        ``malicious``, ``malware`` or ``suspicious`` groups (one or several)."""
        wanted = None
        if category is not None:
            wanted = {c.strip().lower() for c in ([category] if isinstance(category, str) else category)}
            unknown = sorted(wanted - set(THREAT_CATEGORIES))
            if unknown:
                raise ValueError(f"category must be drawn from {', '.join(THREAT_CATEGORIES)}; "
                                 f"got {', '.join(unknown)}")
        payload = self._get("api/threat/names")
        groups = [ThreatGroup.from_api(item) for item in (payload.get("named") or []) if isinstance(item, Mapping)]
        if wanted is not None:
            groups = [g for g in groups if (g.category or "").lower() in wanted]
        return ResultSet(records=groups, metadata={
            "query_key": None,
            "records_returned": len(groups),
            "count": payload.get("count"),
        })

    def threat_group(self, threat_key: str) -> ThreatGroup:
        """Summary of one threat group: name, aliases, indicator counts, reference
        count, MITRE techniques and reporting activity over time."""
        key = normalize_threat_key(threat_key)
        payload = self._get(f"api/threat/group/{quote(key, safe='')}/summary")
        return ThreatGroup.from_api(payload, threat_key=key)

    def threat_group_indicators(self, threat_key: Union[str, Sequence[str]]) -> ResultSet:
        """Indicators publicly reported for a threat group, as :class:`ThreatIndicator`
        objects whose ``key`` is a typed :class:`Indicator`. Pass a list of keys
        for several groups."""
        return self._threat_lookup(threat_key, "indicators", "indicators", ThreatIndicator)

    def threat_group_reports(self, threat_key: Union[str, Sequence[str]]) -> ResultSet:
        """Links to public reports about a threat group, newest first, as
        :class:`ThreatReport` objects. Pass a list of keys for several groups."""
        return self._threat_lookup(threat_key, "reports", "reports", ThreatReport)

    def _threat_lookup(self, threat_key: Union[str, Sequence[str]], route: str, field: str, model: Any) -> ResultSet:
        def run(key: str) -> ResultSet:
            payload = self._get(f"api/threat/group/{quote(key, safe='')}/{route}")
            records: List[Any] = [model.from_api(item, key) for item in (payload.get(field) or [])
                                  if isinstance(item, Mapping)]
            return ResultSet(records=records, metadata={
                "query_key": key,
                "records_returned": len(records),
                "count": payload.get("count"),
                "raw": dict(payload),
            })

        if isinstance(threat_key, Sequence) and not isinstance(threat_key, (str, bytes)):
            return self._run_bulk_query(threat_key, run, coerce=normalize_threat_key)
        return run(normalize_threat_key(threat_key))
