"""Indicator primitives and type inference."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from ipaddress import ip_address
from typing import Optional


class IndicatorType(str, Enum):
    DOMAIN = "domain"
    IP = "ip"
    HASH = "hash"
    STRING = "string"

    @classmethod
    def from_api_type(cls, value: Optional[str]) -> "IndicatorType":
        normalized = (value or "").strip().lower()
        if normalized in {"dom", "domain"}:
            return cls.DOMAIN
        if normalized in {"ip", "ip4", "ip6", "ipv4", "ipv6"}:
            return cls.IP
        if normalized == "hash":
            return cls.HASH
        return cls.STRING


def _is_fqdn(value: str) -> bool:
    if "." not in value:
        return False

    try:
        ascii_value = value.encode("idna").decode("ascii")
    except UnicodeError:
        return False

    if len(ascii_value) > 253:
        return False

    labels = ascii_value.rstrip(".").split(".")
    if len(labels) < 2:
        return False

    for label in labels:
        if not label or len(label) > 63:
            return False
        if label.startswith("-") or label.endswith("-"):
            return False
        if not all(char.isalnum() or char == "-" for char in label):
            return False

    return not labels[-1].isdigit()


def infer_indicator_type(value: str) -> IndicatorType:
    stripped = value.strip()
    if not stripped:
        raise ValueError("Indicator value must not be empty")

    if value != stripped:
        return IndicatorType.STRING

    try:
        ip_address(value)
        return IndicatorType.IP
    except ValueError:
        pass

    if _is_fqdn(value):
        return IndicatorType.DOMAIN

    return IndicatorType.STRING


@dataclass(frozen=True)
class Indicator:
    """Typed wrapper around a pivotable Validin indicator."""

    value: str
    type: IndicatorType

    def __post_init__(self) -> None:
        stripped = self.value.strip()
        if not stripped:
            raise ValueError("Indicator value must not be empty")

        indicator_type = self.type
        if isinstance(indicator_type, str):
            indicator_type = IndicatorType(indicator_type.lower())

        normalized = self.value
        if indicator_type == IndicatorType.IP:
            normalized = str(ip_address(stripped))
        elif indicator_type == IndicatorType.DOMAIN:
            normalized = stripped.rstrip(".").lower()
        elif indicator_type == IndicatorType.HASH:
            normalized = stripped

        object.__setattr__(self, "value", normalized)
        object.__setattr__(self, "type", indicator_type)

    def __str__(self) -> str:
        return self.value

    @classmethod
    def from_str(cls, value: str) -> "Indicator":
        return cls(value=value, type=infer_indicator_type(value))

    @classmethod
    def from_api(cls, value: str, type_hint: Optional[str]) -> "Indicator":
        return cls(value=value, type=IndicatorType.from_api_type(type_hint))

    def to_dict(self) -> dict:
        return {"value": self.value, "type": self.type.value}
