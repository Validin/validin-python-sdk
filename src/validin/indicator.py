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

    @property
    def api_type(self) -> str:
        """Return the short API-level type token (``dom``, ``ip``, ``hash``, ``raw``)."""
        if self is IndicatorType.DOMAIN:
            return "dom"
        if self is IndicatorType.IP:
            return "ip"
        if self is IndicatorType.HASH:
            return "hash"
        return "raw"

    @classmethod
    def from_api_type(cls, token: str) -> "IndicatorType":
        """Resolve an API-level type token (``dom``, ``raw``, …) to an ``IndicatorType``."""
        normalized = token.strip().lower()
        if normalized == "dom":
            return cls.DOMAIN
        if normalized == "ip":
            return cls.IP
        if normalized == "hash":
            return cls.HASH
        if normalized == "raw":
            return cls.STRING
        raise ValueError(f"Unknown API type token '{token}'")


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

    def _require_client(self) -> "ValidinClient":
        if self.client is None:
            raise RuntimeError(
                "This indicator is not associated with a ValidinClient; attach a client first."
            )
        return self.client

    def extra(self):
        """
        Retrieve extra DNS history for string indicators via the attached client.
        """

        if self.type != IndicatorType.STRING:
            raise TypeError("extra() is only available for string indicators")
        client = self._require_client()
        return client.get_extra_history(indicator=self)

    def registration(self, **kwargs: Any):
        """
        Retrieve registration history for this indicator when supported.
        """

        if self.type not in {IndicatorType.STRING, IndicatorType.DOMAIN}:
            raise TypeError("registration() is only available for string or domain indicators")
        if "indicator" in kwargs:
            raise TypeError("indicator is managed by Indicator.registration")
        client = self._require_client()
        return client.get_registration_history(indicator=self, **kwargs)
