from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Optional, TYPE_CHECKING

if TYPE_CHECKING:
    from .indicator import Indicator


def _coerce_text(value: Optional[str]) -> str:
    if value is None:
        return ""
    return str(value)


def _maybe_serialize(obj: Any) -> Any:
    if hasattr(obj, "to_dict"):
        return obj.to_dict()  # type: ignore[no-any-return]
    return obj


def _coerce_number(value: Any) -> Optional[float]:
    if value in (None, ""):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


_VALUE_IGNORE_FIELDS = {
    "category",
    "risk_category",
    "risk_cat",
    "title",
    "description",
    "help_text",
    "type",
    "score",
    "weight",
    "key",
    "key_type",
    "value_type",
    "url",
    "link",
    "custom",
}


def _extract_value(payload: Mapping[str, Any]) -> Any:
    value = payload.get("value")
    if value not in (None, ""):
        return value

    threat = payload.get("threat")
    if threat not in (None, ""):
        return threat

    extras = {
        key: val
        for key, val in payload.items()
        if key not in _VALUE_IGNORE_FIELDS and val not in (None, "")
    }
    return extras or None


@dataclass
class Annotation:
    """
    Lightweight data model describing annotations returned alongside indicators.
    """

    key: Optional["Indicator"] = None
    category: str = ""
    risk_category: str = ""
    value: Any = None
    title: str = ""
    description: str = ""
    annotation_type: str = ""
    link: str = ""
    weight: Optional[float] = None
    score: Optional[float] = None
    custom: Optional[Mapping[str, Any]] = None

    def __post_init__(self) -> None:
        self.category = _coerce_text(self.category)
        self.risk_category = _coerce_text(self.risk_category)
        self.title = _coerce_text(self.title)
        self.description = _coerce_text(self.description)
        self.annotation_type = _coerce_text(self.annotation_type)
        self.link = _coerce_text(self.link)

    @classmethod
    def from_payload(
        cls,
        payload: Mapping[str, Any],
        *,
        indicator: Optional["Indicator"] = None,
    ) -> "Annotation":
        if not isinstance(payload, Mapping):
            raise TypeError("payload must be a mapping.")

        description = payload.get("description") or payload.get("help_text") or ""
        link_value = payload.get("url") or payload.get("link") or ""

        custom_payload = payload.get("custom")
        custom_value = dict(custom_payload) if isinstance(custom_payload, Mapping) else None

        return cls(
            key=indicator,
            category=_coerce_text(payload.get("category") or payload.get("type")),
            risk_category=_coerce_text(
                payload.get("risk_category") or payload.get("risk_cat")
            ),
            value=_extract_value(payload),
            title=_coerce_text(payload.get("title") or payload.get("name")),
            description=_coerce_text(description),
            annotation_type=_coerce_text(payload.get("type")),
            link=_coerce_text(link_value),
            weight=_coerce_number(payload.get("weight")),
            score=_coerce_number(payload.get("score")),
            custom=custom_value,
        )

    def to_dict(self) -> dict:
        return {
            "key": _maybe_serialize(self.key),
            "category": self.category,
            "risk_category": self.risk_category,
            "value": _maybe_serialize(self.value),
            "title": self.title,
            "description": self.description,
            "type": self.annotation_type,
            "link": self.link,
            "weight": self.weight,
            "score": self.score,
            "custom": self.custom,
        }
