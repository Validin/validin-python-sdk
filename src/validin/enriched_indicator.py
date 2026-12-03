"""Enriched indicator with reputation/intel annotations."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, List, Mapping, Optional

from .annotation_record import AnnotationRecord
from .indicator import Indicator, IndicatorType

# Annotations that describe how popular/shared an indicator is rather than
# evidence about it (ranks, pivot counts). Everything else is a "reason".
_CONTEXT_RISK_CATS = frozenset({"popularity", "val_popularity"})


@dataclass(frozen=True)
class EnrichedIndicator(Indicator):
    """Indicator enriched with reputation score, verdict, and annotations."""

    score: Optional[int] = None
    verdict: Optional[str] = None
    annotations: tuple[AnnotationRecord, ...] = ()
    informational: Mapping[str, Any] = field(default_factory=dict)
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False)
    # The row type in to_dict(): REPUTATION, or OSINT_CONTEXT from Client.osint_context.
    record_type: str = field(default="REPUTATION", repr=False, compare=False)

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

    @property
    def reasons(self) -> List[str]:
        """Titles of the evidence behind the verdict: threat feeds, block and
        ad-block list hits. Popularity ranks and pivot counts are left out."""
        return list(dict.fromkeys(
            ann.title for ann in self.annotations
            if ann.title and (ann.risk_cat or "") not in _CONTEXT_RISK_CATS
        ))

    def to_rows(self) -> List[dict]:
        """Flatten annotations into a list of dicts."""
        return [ann.to_dict() for ann in self.annotations]

    def intel_dict(self) -> dict:
        """The enrichment alone: score, verdict, informational and annotations."""
        return {
            "score": self.score,
            "verdict": self.verdict,
            "reasons": self.reasons,
            "informational": dict(self.informational),
            "annotations": [ann.to_dict() for ann in self.annotations],
        }

    def to_dict(self) -> dict:
        """A reputation record in the shared record shape (key, key_type, type, ...)."""
        return {
            "key": self.value,
            "key_type": self.type.value,
            "type": self.record_type,
            "first_seen": None,
            "last_seen": None,
            **self.intel_dict(),
        }


def intel_fields(**indicators: Any) -> dict:
    """``{"<name>_intel": {...}}`` for each enriched indicator given by name.

    Records use this so ``--annotate`` output carries the enrichment beside
    the plain values, e.g. ``intel_fields(key=self.key, value=self.value)``.
    """
    return {
        f"{name}_intel": indicator.intel_dict()
        for name, indicator in indicators.items()
        if isinstance(indicator, EnrichedIndicator)
    }
