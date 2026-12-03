"""Indicator primitives and type inference."""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
from ipaddress import ip_address, ip_network
from typing import Optional


class IndicatorType(str, Enum):
    DOMAIN = "domain"
    IP = "ip"
    CIDR = "cidr"
    HASH = "hash"
    STRING = "string"

    @classmethod
    def from_api_type(cls, value: Optional[str]) -> "IndicatorType":
        normalized = (value or "").strip().lower()
        if normalized in {"dom", "domain"}:
            return cls.DOMAIN
        if normalized in {"ip", "ip4", "ip6", "ipv4", "ipv6"}:
            return cls.IP
        if normalized in {"cidr", "cidr4", "cidr6"}:
            return cls.CIDR
        if normalized == "hash":
            return cls.HASH
        return cls.STRING


# Validin indexes domain names using these 39 characters. A value is only
# typed as a domain when it can reasonably name one: the portal's
# SerJudy::Util.valid_domain? rules, plus at least two labels so single words
# (a registrar such as "MarkMonitor", a TXT token) stay strings.
_DOMAIN_CHARS = re.compile(r"[a-z0-9._-]+")
_DIGIT = re.compile(r"[0-9]")


def _is_domain_value(value: str) -> bool:
    lowered = value.lower()
    # A fully qualified name may end with the root dot.
    if lowered.endswith(".") and not lowered.endswith(".."):
        lowered = lowered[:-1]
    if not lowered.isascii():
        # Internationalized names are indexed in their punycode (xn--) form.
        try:
            lowered = lowered.encode("idna").decode("ascii")
        except UnicodeError:
            return False
    if len(lowered) > 255 or not _DOMAIN_CHARS.fullmatch(lowered):
        return False
    labels = lowered.split(".")
    if len(labels) < 2:
        return False
    for index, label in enumerate(labels):
        if not label or len(label) > 63 or label.startswith("-") or label.endswith("-"):
            return False
        # Underscores are allowed below the registered name (_dmarc, _domainkey).
        if index >= len(labels) - 2 and "_" in label:
            return False
    tld = labels[-1]
    if len(tld) < 2 or tld[0].isdigit():
        return False
    return tld.startswith("xn--") or not _DIGIT.search(tld)


def _is_cidr(value: str) -> bool:
    if "/" not in value:
        return False
    try:
        ip_network(value, strict=False)
    except ValueError:
        return False
    return True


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

    if _is_cidr(value):
        return IndicatorType.CIDR

    if _is_domain_value(value):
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
        elif indicator_type == IndicatorType.CIDR:
            # Host bits are masked off: 203.0.113.7/24 -> 203.0.113.0/24
            normalized = str(ip_network(stripped, strict=False))
        elif indicator_type == IndicatorType.DOMAIN:
            normalized = stripped.rstrip(".").lower()
            if not normalized.isascii():
                # Validin indexes internationalized names as punycode.
                try:
                    normalized = normalized.encode("idna").decode("ascii")
                except UnicodeError:
                    pass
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
    def for_query_key(cls, value: str, query_type: IndicatorType) -> "Indicator":
        """Type a result's key from the type of the query that produced it.

        CIDR queries return records keyed by the individual IPs inside the
        range, so those keys are typed as IPs rather than /32 networks.
        """
        if query_type == IndicatorType.CIDR and infer_indicator_type(value) == IndicatorType.IP:
            return cls(value=value, type=IndicatorType.IP)
        return cls(value=value, type=query_type)

    @classmethod
    def from_api(cls, value: str, type_hint: Optional[str]) -> "Indicator":
        if not type_hint:
            return cls.from_str(value)
        return cls(value=value, type=IndicatorType.from_api_type(type_hint))

    def to_dict(self) -> dict:
        return {"value": self.value, "type": self.type.value}
