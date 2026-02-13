from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, Iterable, List, Mapping, Optional, TYPE_CHECKING

from .indicator import Indicator

if TYPE_CHECKING:
    from .client import ValidinClient
    from .scan import Scan


@dataclass
class Tag:
    """
    A project indicator tag with display metadata.
    """

    name: str
    color: Optional[str] = None
    text_color: Optional[str] = None
    description: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "color": self.color,
            "text_color": self.text_color,
            "description": self.description,
        }

    @classmethod
    def from_payload(cls, data: Mapping[str, Any]) -> "Tag":
        return cls(
            name=str(data.get("name", "")),
            color=data.get("color"),
            text_color=data.get("text_color"),
            description=data.get("description"),
        )

    def __str__(self) -> str:
        return self.name


@dataclass
class ProjectIndicatorRecord:
    """
    Represents a single indicator within a Validin project.

    Mutation methods (``add_note``, ``add_tags``, ``delete_tags``) operate
    directly on this indicator within the project.
    """

    key: "Indicator"
    added_by: str
    project_id: Optional[str] = field(default=None, repr=False)
    time: Optional[datetime] = None
    alert: bool = False
    note: Optional[str] = None
    tags: List[Tag] = field(default_factory=list)
    ref_id: Optional[str] = None

    # ── Helpers ─────────────────────────────────────────────────────────

    def _require_project_id(self) -> str:
        if not self.project_id:
            raise RuntimeError(
                "This ProjectIndicatorRecord is not associated with a project."
            )
        return self.project_id

    # ── Mutations ───────────────────────────────────────────────────────

    def add_note(self, note: str) -> Dict[str, Any]:
        """Add or update this indicator's note."""
        client = self.key._require_client()
        result = client.add_project_indicator_note(
            self._require_project_id(),
            key=self.key.value,
            indicator_type=self.key.type.api_type,
            note=note,
        )
        self.note = note
        return result

    def add_tags(self, tags: List[str]) -> Dict[str, Any]:
        """Add tags to this indicator."""
        client = self.key._require_client()
        return client.add_project_indicator_tags(
            self._require_project_id(),
            key=self.key.value,
            indicator_type=self.key.type.api_type,
            tags=tags,
        )

    def delete_tags(self, tags: List[str]) -> Dict[str, Any]:
        """Remove tags from this indicator."""
        client = self.key._require_client()
        return client.delete_project_indicator_tags(
            self._require_project_id(),
            key=self.key.value,
            indicator_type=self.key.type.api_type,
            tags=tags,
        )

    # ── Serialization ───────────────────────────────────────────────────

    def to_dict(self) -> dict:
        return {
            "key": self.key.to_dict() if self.key else None,
            "added_by": self.added_by,
            "time": self.time.isoformat() if self.time else None,
            "alert": self.alert,
            "note": self.note,
            "tags": [t.to_dict() for t in self.tags],
            "ref_id": self.ref_id,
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

    def indicators(self):
        """
        List all indicators in this project.

        Returns a ``ValidinResponse`` whose records contain
        ``ProjectIndicatorRecord`` instances with fully-typed ``key``
        indicators.
        """
        client = self._require_client()
        return client.get_project_indicators(self.project_id)

    def scans(self) -> List["Scan"]:
        """List all scans for this project as ``Scan`` objects."""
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
        indicators: Iterable[Indicator],
        *,
        note: str = "",
        tags: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """
        Add indicators to this project.

        Args:
            indicators: Iterable of Indicator objects to add.
            note:  Optional note to attach to the indicators.
            tags:  Optional list of tags to apply.
        """
        if indicators is None:
            raise TypeError("indicators must be an iterable of Indicator objects")

        types: Dict[str, List[str]] = {"dom": [], "ip": [], "hash": [], "raw": []}
        for indicator in indicators:
            if not isinstance(indicator, Indicator):
                raise TypeError("indicators must contain Indicator objects")
            types[indicator.type.api_type].append(indicator.value)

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

    # ── Serialization ───────────────────────────────────────────────────

    def to_dict(self) -> dict:
        return {
            "project_id": self.project_id,
            **(self.raw or {}),
        }

    def __str__(self) -> str:
        return f"Project({self.project_id})"

    __repr__ = __str__
