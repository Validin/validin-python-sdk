"""Quick reputation annotation record model."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping, Optional

from .indicator import Indicator, IndicatorType


@dataclass(frozen=True)
class AnnotationRecord:
    """Flattened annotation row returned by quick reputation endpoints."""

    description: Optional[str]
    key: Optional[Indicator]
    value: Any
    value_type: Optional[str]
    category: Optional[str]
    risk_cat: Optional[str]
    title: Optional[str]
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False)
    # Sent by the bulk context endpoint (absent from quick reputation):
    # an explanation of the annotation and how much it weighs in a verdict.
    help_text: Optional[str] = None
    score: Optional[float] = None
    weight: Optional[float] = None

    @classmethod
    def from_api(
        cls,
        payload: Mapping[str, Any],
        *,
        query_indicator_type: IndicatorType,
    ) -> "AnnotationRecord":
        key_value = payload.get("key")
        key = None
        if key_value not in (None, ""):
            key = Indicator(str(key_value), query_indicator_type)

        value = payload.get("value")
        if value is None and "values" in payload:
            values = payload.get("values")
            value = list(values) if isinstance(values, list) else values

        value_type = payload.get("value_type")
        if value_type in (None, "") and isinstance(value, list):
            value_type = "list"

        return cls(
            description=str(payload.get("description")) if payload.get("description") is not None else None,
            key=key,
            value=value,
            value_type=str(value_type) if value_type is not None else None,
            category=str(payload.get("category")) if payload.get("category") is not None else None,
            risk_cat=str(payload.get("risk_cat")) if payload.get("risk_cat") is not None else None,
            title=str(payload.get("title")) if payload.get("title") is not None else None,
            raw=dict(payload),
            help_text=str(payload["help_text"]) if payload.get("help_text") is not None else None,
            score=payload.get("score") if isinstance(payload.get("score"), (int, float)) else None,
            weight=payload.get("weight") if isinstance(payload.get("weight"), (int, float)) else None,
        )

    @property
    def result_key(self) -> Optional[Indicator]:
        return self.key

    def dedupe_key(self) -> tuple:
        return (
            self.description,
            self.key.value if self.key else None,
            self.key.type.value if self.key else None,
            self._make_hashable(self.value),
            self.value_type,
            self.category,
            self.risk_cat,
            self.title,
        )

    def to_dict(self) -> dict:
        extra = {name: getattr(self, name) for name in ("help_text", "score", "weight")
                 if getattr(self, name) is not None}
        return {
            "description": self.description,
            "key": self.key.value if self.key else None,
            "key_type": self.key.type.value if self.key else None,
            "value": self.value,
            "value_type": self.value_type,
            "category": self.category,
            "risk_cat": self.risk_cat,
            "title": self.title,
            **extra,
        }

    @staticmethod
    def _make_hashable(value: Any) -> Any:
        if isinstance(value, list):
            return tuple(AnnotationRecord._make_hashable(item) for item in value)
        if isinstance(value, dict):
            return tuple(
                sorted((key, AnnotationRecord._make_hashable(item)) for key, item in value.items())
            )
        return value
