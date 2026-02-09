from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple, TYPE_CHECKING, Union

if TYPE_CHECKING:
    from .client import ValidinClient
    from .domain import Domain
    from .indicator import Indicator
    from .ip import IP


@dataclass
class ProjectIndicators:
    """
    Container for a project's typed indicator lists.

    Each list contains fully-typed SDK objects rather than raw dicts:
      - ``domains`` — ``Domain`` instances (API type ``dom``)
      - ``ips``     — ``IP`` instances (API type ``ip``)
      - ``hashes``  — ``Indicator`` instances with ``type=HASH`` (API type ``hash``)
      - ``strings`` — ``Indicator`` instances with ``type=STRING`` (API type ``raw``)
    """

    domains: Tuple["Domain", ...] = ()
    ips: Tuple["IP", ...] = ()
    hashes: Tuple["Indicator", ...] = ()
    strings: Tuple["Indicator", ...] = ()
    raw: Optional[Mapping[str, Any]] = field(default=None, repr=False)

    def all(self) -> List[Union["Domain", "IP", "Indicator"]]:
        """Return a flat list of every indicator regardless of type."""
        return [*self.domains, *self.ips, *self.hashes, *self.strings]

    def to_dict(self) -> dict:
        return {
            "dom": [d.to_dict() for d in self.domains],
            "ip": [ip.to_dict() for ip in self.ips],
            "hash": [h.to_dict() for h in self.hashes],
            "raw": [s.to_dict() for s in self.strings],
        }


@dataclass
class Project:
    """
    Represents a Validin project.

    Provides convenience methods for interacting with the project's
    indicators, scans, alerts, and YARA rules via the attached client.
    """

    project_id: str
    raw: Optional[Mapping[str, Any]] = field(default=None, repr=False)
    client: Optional["ValidinClient"] = field(default=None, repr=False)

    def _require_client(self) -> "ValidinClient":
        if self.client is None:
            raise RuntimeError(
                "This Project instance is not associated with a ValidinClient; "
                "attach a client first."
            )
        return self.client

    # ── Read ────────────────────────────────────────────────────────────

    def details(self) -> "Project":
        """Fetch full project details."""
        client = self._require_client()
        return client.get_project(self.project_id)

    def indicators(self) -> ProjectIndicators:
        """List all indicators in this project, returned as typed objects."""
        client = self._require_client()
        return client.get_project_indicators(self.project_id)

    def scans(self) -> Dict[str, Any]:
        """List all scans for this project."""
        client = self._require_client()
        return client.get_project_scans(self.project_id)

    def alert_dates(self) -> Dict[str, Any]:
        """Find all dates this project had alerts."""
        client = self._require_client()
        return client.get_project_alert_dates(self.project_id)

    def alerts_latest(self) -> Dict[str, Any]:
        """Get the most recent alert for this project."""
        client = self._require_client()
        return client.get_project_alerts_latest(self.project_id)

    def alerts(self, date: str) -> Dict[str, Any]:
        """Get alerts from this project for a specific date (YYYY-MM-DD)."""
        client = self._require_client()
        return client.get_project_alerts(self.project_id, date)

    def yara_rules(self) -> Dict[str, Any]:
        """Get all YARA rules in this project."""
        client = self._require_client()
        return client.get_project_yara_rules(self.project_id)

    def yara_rule_matches(
        self,
        rule_id: str,
        *,
        include_html: bool = False,
    ) -> Dict[str, Any]:
        """Get a YARA rule's matches in this project."""
        client = self._require_client()
        return client.get_project_yara_rule_matches(
            self.project_id, rule_id, include_html=include_html
        )

    # ── Indicator mutations ─────────────────────────────────────────────

    def add_indicators(
        self,
        *,
        types: Optional[Dict[str, List[str]]] = None,
        note: str = "",
        tags: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """
        Add indicators to this project.

        Args:
            types: Mapping of indicator type to list of values,
                   e.g. ``{"dom": ["example.com"], "ip": ["1.2.3.4"]}``.
            note:  Optional note to attach to the indicators.
            tags:  Optional list of tags to apply.
        """
        client = self._require_client()
        return client.add_project_indicators(
            self.project_id, types=types, note=note, tags=tags
        )

    def delete_indicators(
        self,
        *,
        types: Optional[Dict[str, List[str]]] = None,
    ) -> Dict[str, Any]:
        """
        Delete indicators from this project.

        Args:
            types: Mapping of indicator type to list of values,
                   e.g. ``{"dom": ["example.com"]}``.
        """
        client = self._require_client()
        return client.delete_project_indicators(self.project_id, types=types)

    def add_indicator_tags(
        self,
        *,
        key: str,
        indicator_type: str,
        tags: List[str],
    ) -> Dict[str, Any]:
        """Add tags to a specific indicator in this project."""
        client = self._require_client()
        return client.add_project_indicator_tags(
            self.project_id, key=key, indicator_type=indicator_type, tags=tags
        )

    def delete_indicator_tags(
        self,
        *,
        key: str,
        indicator_type: str,
        tags: List[str],
    ) -> Dict[str, Any]:
        """Delete tags from a specific indicator in this project."""
        client = self._require_client()
        return client.delete_project_indicator_tags(
            self.project_id, key=key, indicator_type=indicator_type, tags=tags
        )

    def add_indicator_note(
        self,
        *,
        key: str,
        indicator_type: str,
        note: str,
    ) -> Dict[str, Any]:
        """Add or update a note on a specific indicator in this project."""
        client = self._require_client()
        return client.add_project_indicator_note(
            self.project_id, key=key, indicator_type=indicator_type, note=note
        )

    # ── Serialization ───────────────────────────────────────────────────

    def to_dict(self) -> dict:
        return {
            "project_id": self.project_id,
            **(self.raw or {}),
        }

    def __str__(self) -> str:
        return f"Project({self.project_id})"

    __repr__ = __str__
