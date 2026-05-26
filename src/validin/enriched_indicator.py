"""Enriched indicator with reputation/intel annotations."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, List, Mapping, Optional

from .annotation_record import AnnotationRecord
from .indicator import Indicator, IndicatorType


@dataclass(frozen=True)
class EnrichedIndicator(Indicator):
    """Indicator enriched with reputation score, verdict, and annotations."""

    score: Optional[int] = None
    verdict: Optional[str] = None
    annotations: tuple[AnnotationRecord, ...] = ()
    informational: Mapping[str, Any] = field(default_factory=dict)
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_reputation_api(
        cls,
        payload: Mapping[str, Any],
        indicator: Indicator,
    ) -> "EnrichedIndicator":
        """Build from a reputation API response payload."""
        annotations_data = payload.get("annotations", []) or []
        annotations = tuple(
            AnnotationRecord.from_api(item, query_indicator_type=indicator.type)
            for item in annotations_data
            if isinstance(item, Mapping)
        )

        return cls(
            value=indicator.value,
            type=indicator.type,
            score=payload.get("score"),
            verdict=payload.get("verdict"),
            annotations=annotations,
            informational=dict(payload.get("informational", {}) or {}),
            raw=dict(payload),
        )

    @classmethod
    def from_intel(
        cls,
        indicator: Indicator,
        intel: Mapping[str, Any],
    ) -> "EnrichedIndicator":
        """Build from a key_intel or value_intel block on history records."""
        annotations_data = intel.get("annotations", []) or []
        annotations = tuple(
            AnnotationRecord.from_api(item, query_indicator_type=indicator.type)
            for item in annotations_data
            if isinstance(item, Mapping)
        )

        return cls(
            value=indicator.value,
            type=indicator.type,
            annotations=annotations,
            informational=dict(intel.get("informational", {}) or {}),
            raw=dict(intel),
        )

    @property
    def result_key(self) -> "EnrichedIndicator":
        return self

    def dedupe_key(self) -> tuple:
        return (self.value, self.type.value)

    def to_rows(self) -> List[dict]:
        """Flatten annotations into a list of dicts."""
        return [ann.to_dict() for ann in self.annotations]
