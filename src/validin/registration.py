"""Registration history value model."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping, Optional

from .indicator import Indicator, IndicatorType


def _coerce_str(value: Any) -> Optional[str]:
    if value in (None, ""):
        return None
    return str(value)


def _parse_timestamp(value: Any) -> Optional[datetime]:
    if value in (None, ""):
        return None

    if isinstance(value, datetime):
        return value

    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, tz=timezone.utc)

    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return None
        if stripped.endswith("Z"):
            stripped = stripped[:-1] + "+00:00"
        try:
            return datetime.fromisoformat(stripped)
        except ValueError:
            try:
                return datetime.fromtimestamp(float(stripped), tz=timezone.utc)
            except ValueError:
                return None

    return None


def _coerce_domain_indicator(value: Any) -> Optional[Indicator]:
    text = _coerce_str(value)
    if text is None:
        return None
    try:
        indicator = Indicator.from_str(text)
    except ValueError:
        return None
    return indicator if indicator.type == IndicatorType.DOMAIN else None


def _coerce_string_indicator(value: Any) -> Optional[Indicator]:
    text = _coerce_str(value)
    if text is None:
        return None
    return Indicator(text, IndicatorType.STRING)


def _coerce_domain_list(value: Any) -> tuple[Indicator, ...]:
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes, bytearray)):
        return ()

    domains = []
    for item in value:
        indicator = _coerce_domain_indicator(item)
        if indicator is not None:
            domains.append(indicator)
    return tuple(domains)


def _coerce_datetime_list(value: Any) -> tuple[datetime, ...]:
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes, bytearray)):
        return ()

    values = []
    for item in value:
        parsed = _parse_timestamp(item)
        if parsed is not None:
            values.append(parsed)
    return tuple(values)


def _coerce_string_tuple(value: Any) -> tuple[str, ...]:
    if isinstance(value, bool):
        return ("true",) if value else ("false",)
    if isinstance(value, str):
        stripped = value.strip()
        return (stripped,) if stripped else ()
    if not isinstance(value, Sequence) or isinstance(value, (bytes, bytearray)):
        return ()

    values = []
    for item in value:
        stripped = _coerce_str(item)
        if stripped is not None:
            values.append(stripped)
    return tuple(values)


@dataclass(frozen=True)
class Registration:
    domain: Optional[Indicator] = None
    registrar: Optional[Indicator] = None
    nameservers: tuple[Indicator, ...] = field(default_factory=tuple)
    status: tuple[str, ...] = field(default_factory=tuple)
    registered: tuple[datetime, ...] = field(default_factory=tuple)
    expires: tuple[datetime, ...] = field(default_factory=tuple)
    updated: tuple[datetime, ...] = field(default_factory=tuple)
    changed: tuple[datetime, ...] = field(default_factory=tuple)
    deleted: tuple[datetime, ...] = field(default_factory=tuple)
    transfer: tuple[datetime, ...] = field(default_factory=tuple)
    snapshot_date: Optional[datetime] = None
    protocol: Optional[str] = None
    source: Optional[str] = None
    found: bool = False
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_payload(cls, payload: Mapping[str, Any]) -> "Registration":
        registrar = None
        registrar_values = payload.get("registrar") or []
        if isinstance(registrar_values, str):
            registrar_values = [registrar_values]
        for item in registrar_values:
            registrar = _coerce_string_indicator(item)
            if registrar is not None:
                break

        protocol = _coerce_str(payload.get("protocol"))
        if protocol is not None:
            protocol = protocol.upper()
        elif isinstance(payload.get("source"), str):
            source_lower = payload["source"].lower()
            if "whois" in source_lower:
                protocol = "WHOIS"
            elif "rdap" in source_lower:
                protocol = "RDAP"

        return cls(
            domain=_coerce_domain_indicator(payload.get("domain") or payload.get("key")),
            registrar=registrar,
            nameservers=_coerce_domain_list(payload.get("nameservers")),
            status=_coerce_string_tuple(payload.get("status")),
            registered=_coerce_datetime_list(payload.get("registered")),
            expires=_coerce_datetime_list(payload.get("expires")),
            updated=_coerce_datetime_list(payload.get("updated")),
            changed=_coerce_datetime_list(payload.get("changed")),
            deleted=_coerce_datetime_list(payload.get("deleted") or payload.get("deletion_time")),
            transfer=_coerce_datetime_list(payload.get("transfer") or payload.get("transfer_time")),
            snapshot_date=_parse_timestamp(payload.get("date")),
            protocol=protocol,
            source=_coerce_str(payload.get("source")),
            found=bool(payload.get("found")),
            raw=dict(payload),
        )

    def to_dict(self) -> dict:
        def _serialize(values: tuple[datetime, ...]) -> list[str]:
            return [value.isoformat() for value in values]

        return {
            "domain": self.domain.to_dict() if self.domain else None,
            "registrar": self.registrar.to_dict() if self.registrar else None,
            "nameservers": [value.to_dict() for value in self.nameservers],
            "status": list(self.status),
            "registered": _serialize(self.registered),
            "expires": _serialize(self.expires),
            "updated": _serialize(self.updated),
            "changed": _serialize(self.changed),
            "deleted": _serialize(self.deleted),
            "transfer": _serialize(self.transfer),
            "snapshot_date": self.snapshot_date.isoformat() if self.snapshot_date else None,
            "protocol": self.protocol,
            "source": self.source,
            "found": self.found,
        }
