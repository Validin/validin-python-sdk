from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional, TYPE_CHECKING

if TYPE_CHECKING:
    from .client import ValidinClient


class IndicatorType(str, Enum):
    DOMAIN = "domain"
    IP     = "ip"
    HASH   = "hash"
    STRING = "string"


@dataclass
class Indicator:
    """
    Base type for indicators returned by Validin APIs.

    All indicators share a canonical value (domain/IP/URI), a type discriminator,
    and associated annotations.
    """

    value: str
    type: IndicatorType
    annotations: List["Annotation"] = field(default_factory=list)
    client: Optional["ValidinClient"] = None

    def __post_init__(self) -> None:
        """
        Ensure the indicator contains a non-empty value and normalize the type.
        """

        if not self.value or not self.value.strip():
            raise ValueError("Indicator value must be a non-empty string")

        if isinstance(self.type, str):
            normalized = self.type.lower()
            try:
                self.type = IndicatorType(normalized)
            except ValueError as exc:
                raise ValueError(f"Unsupported indicator type '{self.type}'") from exc

    def __str__(self) -> str:
        return self.value

    def to_dict(self) -> dict:
        """
        Serialize the indicator payload, deferring to child objects if they expose
        a to_dict method so callers receive primitive-friendly structures.
        """

        return {
            "value": self.value,
            "type": self.type.value,
            "annotations": [
                self._serialize_helper(item) for item in self.annotations
            ],
        }

    @staticmethod
    def _serialize_helper(item):
        return item.to_dict() if hasattr(item, "to_dict") else item


class Annotation:
    """
    Placeholder class to be replaced with the full Annotation model implementation.
    """

    # TODO: flesh out the Annotation data model
    pass
