"""Project, project indicator, and YARA rule models."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, List, Mapping, Optional

from ._record import core_fields
from .indicator import Indicator, IndicatorType

# Tags a project indicator may carry. The API rejects any other value.
PROJECT_TAGS = (
    "ground truth",
    "confirmed",
    "unconfirmed",
    "rejected",
    "suspected",
    "compromised",
)

TLP_LEVELS = ("CLEAR", "GREEN", "AMBER", "RED")

# Project indicator key types, as stored by the API.
_KEY_TYPE_TO_INDICATOR_TYPE = {
    "dom": IndicatorType.DOMAIN,
    "ip4": IndicatorType.IP,
    "ip6": IndicatorType.IP,
    "ip": IndicatorType.IP,
    "hash": IndicatorType.HASH,
    "raw": IndicatorType.STRING,
}


def _epoch(value: Any) -> Optional[datetime]:
    if value in (None, ""):
        return None
    try:
        return datetime.fromtimestamp(float(value), tz=timezone.utc)
    except (TypeError, ValueError, OverflowError):
        return None


def _opt_int(value: Any) -> Optional[int]:
    try:
        return None if value in (None, "") else int(value)
    except (TypeError, ValueError):
        return None


def _tag_names(tags: Any) -> List[str]:
    names = []
    for tag in tags or []:
        name = tag.get("name") if isinstance(tag, Mapping) else tag
        if name:
            names.append(str(name))
    return names


@dataclass(frozen=True)
class Project:
    """A Validin project. Every API field remains available in ``raw``."""

    id: str
    name: Optional[str] = None
    description: Optional[str] = None
    author: Optional[str] = None
    created: Optional[datetime] = None
    last_modified: Optional[datetime] = None
    visibility: Optional[str] = None
    tlp: Optional[str] = None
    auto_alerts: Optional[bool] = None
    indicators_count: Optional[int] = None
    yara_rules_count: Optional[int] = None
    tags: List[str] = field(default_factory=list)
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def from_api(cls, payload: Mapping[str, Any], project_id: Optional[str] = None) -> "Project":
        # /project/list nests fields under "details" and "permissions";
        # /project/:id and the create/edit responses return a flat object.
        flat: dict = {}
        for nested in ("details", "permissions"):
            if isinstance(payload.get(nested), Mapping):
                flat.update(payload[nested])
        flat.update({k: v for k, v in payload.items() if k not in ("details", "permissions")})

        auto_alerts = flat.get("auto_alerts")
        if isinstance(auto_alerts, str):
            auto_alerts = auto_alerts.lower() == "true"

        return cls(
            id=str(flat.get("id") or project_id or ""),
            name=flat.get("name"),
            description=flat.get("description"),
            author=flat.get("author"),
            created=_epoch(flat.get("create_time")),
            last_modified=_epoch(flat.get("project_last_modified") or flat.get("last_modified")),
            visibility=flat.get("visibility"),
            tlp=flat.get("tlp"),
            auto_alerts=None if auto_alerts is None else bool(auto_alerts),
            indicators_count=_opt_int(flat.get("indicators_count")),
            yara_rules_count=_opt_int(flat.get("yara_rules_count")),
            tags=_tag_names(flat.get("tags")),
            raw=dict(payload),
        )

    def to_dict(self) -> dict:
        return {
            **core_fields(self.id, "project_id", "PROJECT"),
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "author": self.author,
            "created": self.created.isoformat() if self.created else None,
            "last_modified": self.last_modified.isoformat() if self.last_modified else None,
            "visibility": self.visibility,
            "tlp": self.tlp,
            "auto_alerts": self.auto_alerts,
            "indicators_count": self.indicators_count,
            "yara_rules_count": self.yara_rules_count,
            "tags": list(self.tags),
        }


@dataclass(frozen=True)
class ProjectIndicator:
    """An indicator saved in a project, with its tags, note, and alert state."""

    key: Indicator
    key_type: str
    added_by: Optional[str] = None
    added: Optional[datetime] = None
    alert: bool = False
    note: Optional[str] = None
    tags: List[str] = field(default_factory=list)
    ref_id: Optional[str] = None
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def from_api(cls, payload: Mapping[str, Any]) -> "ProjectIndicator":
        key_type = str(payload.get("key_type") or "raw").lower()
        indicator_type = _KEY_TYPE_TO_INDICATOR_TYPE.get(key_type, IndicatorType.STRING)
        value = str(payload.get("key") or "")
        try:
            key = Indicator(value, indicator_type)
        except ValueError:
            key = Indicator(value, IndicatorType.STRING)
        return cls(
            key=key,
            key_type=key_type,
            added_by=payload.get("added_by"),
            added=_epoch(payload.get("time")),
            alert=bool(payload.get("alert")),
            note=payload.get("note") or None,
            tags=_tag_names(payload.get("tags")),
            ref_id=payload.get("ref_id"),
            raw=dict(payload),
        )

    def dedupe_key(self) -> tuple:
        return (self.key_type, self.key.value)

    def to_dict(self) -> dict:
        # key_type uses the SDK vocabulary (domain/ip/hash/string), like every
        # other record; the API's dom/ip4/raw stays on the object as .key_type.
        return {
            **core_fields(self.key, None, "PROJECT_INDICATOR"),
            "added_by": self.added_by,
            "added": self.added.isoformat() if self.added else None,
            "alert": self.alert,
            "note": self.note,
            "tags": list(self.tags),
        }


@dataclass(frozen=True)
class YaraRule:
    """A YARA rule in a project. ``versions`` holds the API's version entries."""

    rule_id: str
    project_id: Optional[str] = None
    name: Optional[str] = None
    added_by: Optional[str] = None
    created_at: Optional[str] = None
    tracked: Optional[bool] = None
    versions: List[Mapping[str, Any]] = field(default_factory=list)
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @property
    def latest_version(self) -> Optional[int]:
        numbers = [_opt_int(v.get("version")) for v in self.versions if isinstance(v, Mapping)]
        numbers = [n for n in numbers if n is not None]
        return max(numbers) if numbers else None

    @classmethod
    def from_api(cls, payload: Mapping[str, Any], rule_id: Optional[str] = None) -> "YaraRule":
        versions = [v for v in (payload.get("versions") or []) if isinstance(v, Mapping)]
        # The single-rule endpoint returns rule_name/project_id at the top level
        # and keeps the newest version first; the list endpoint returns name.
        newest = versions[0] if versions else {}
        tracked = payload.get("tracked_rule")
        return cls(
            rule_id=str(payload.get("rule_id") or rule_id or ""),
            project_id=payload.get("project_id") or newest.get("project_id"),
            name=payload.get("name") or payload.get("rule_name") or newest.get("name"),
            added_by=payload.get("added_by") or newest.get("added_by"),
            created_at=payload.get("created_at"),
            tracked=None if tracked is None else bool(tracked),
            versions=versions,
            raw=dict(payload),
        )

    @property
    def source(self) -> Optional[str]:
        """YARA source of the newest version, when the API returned it."""
        newest = max(self.versions, key=lambda v: _opt_int(v.get("version")) or 0, default=None)
        return newest.get("source_text") if newest else None

    def to_dict(self) -> dict:
        return {
            **core_fields(self.rule_id, "yara_rule_id", "YARA_RULE"),
            "rule_id": self.rule_id,
            "project_id": self.project_id,
            "name": self.name,
            "added_by": self.added_by,
            "created_at": self.created_at,
            "tracked": self.tracked,
            "latest_version": self.latest_version,
            "versions": [_opt_int(v.get("version")) for v in self.versions],
            "source": self.source,
        }
