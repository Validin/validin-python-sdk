from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, DefaultDict, Dict, Iterable, List, Mapping, Optional, Tuple, TYPE_CHECKING

from .domain import Domain
from .indicator import Indicator, IndicatorType

if TYPE_CHECKING:
    from .client import ValidinClient


def _parse_datetime(value: Any) -> Optional[datetime]:
    if value in (None, "",):
        return None
    if isinstance(value, datetime):
        return value
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(value)
        except (OverflowError, OSError, ValueError):
            return None
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            return datetime.fromisoformat(text)
        except ValueError:
            return None
    return None


def _parse_datetime_list(values: Any) -> Tuple[datetime, ...]:
    parsed: List[datetime] = []
    for value in values or []:
        dt = _parse_datetime(value)
        if dt:
            parsed.append(dt)
    return tuple(parsed)


def _string_indicator(value: Any, client: Optional["ValidinClient"]) -> Optional[Indicator]:
    if value in (None, "",):
        return None
    text = str(value).strip()
    if not text:
        return None
    return Indicator(value=text, type=IndicatorType.STRING, client=client)


def _normalize_indicator_name(*parts: str) -> str:
    filtered = [part for part in parts if part]
    return "_".join(filtered).upper()


def _coerce_domain(value: Any, client: Optional["ValidinClient"]) -> Optional[Domain]:
    if isinstance(value, Domain):
        if client and value.client is None:
            value.client = client
        return value
    if isinstance(value, str):
        stripped = value.strip()
        if stripped:
            return Domain(value=stripped, client=client)
    return None


def _determine_protocol(payload: Mapping[str, Any]) -> Optional[str]:
    protocol_value = payload.get("protocol")
    if isinstance(protocol_value, str) and protocol_value.strip():
        return protocol_value.strip().upper()
    source = payload.get("source")
    if isinstance(source, str):
        lowered = source.lower()
        if "whois" in lowered:
            return "WHOIS"
        if "rdap" in lowered:
            return "RDAP"
    return None


def _collect_role_indicators(
    roles: Mapping[str, Any],
    *,
    client: Optional["ValidinClient"],
) -> Dict[str, Tuple[Indicator, ...]]:
    indicator_map: DefaultDict[str, list[Indicator]] = defaultdict(list)
    for role, details in (roles or {}).items():
        if not isinstance(details, Mapping):
            continue
        for attribute, values in details.items():
            indicator_name = _normalize_indicator_name(role, attribute)
            iterable: Iterable[Any]
            if isinstance(values, (list, tuple, set)):
                iterable = values
            else:
                iterable = (values,)
            for value in iterable:
                indicator = _string_indicator(value, client)
                if indicator is None:
                    continue
                indicator_map[indicator_name].append(indicator)
    return {name: tuple(items) for name, items in indicator_map.items()}


@dataclass
class Registration:
    domain: Optional[Domain] = None
    protocol: Optional[str] = None
    snapshot_date: Optional[datetime] = None
    found: bool = False
    status: Tuple[str, ...] = field(default_factory=tuple)
    nameservers: Tuple[Domain, ...] = field(default_factory=tuple)
    related: Tuple[str, ...] = field(default_factory=tuple)
    sdns: Tuple[str, ...] = field(default_factory=tuple)
    changed: Tuple[datetime, ...] = field(default_factory=tuple)
    registered: Tuple[datetime, ...] = field(default_factory=tuple)
    expires: Tuple[datetime, ...] = field(default_factory=tuple)
    updated: Tuple[datetime, ...] = field(default_factory=tuple)
    deleted: Tuple[datetime, ...] = field(default_factory=tuple)
    transfer: Tuple[datetime, ...] = field(default_factory=tuple)
    registrar: Optional[Indicator] = None
    indicators: Mapping[str, Tuple[Indicator, ...]] = field(default_factory=dict)
    source: Optional[str] = None

    @classmethod
    def from_payload(
        cls,
        payload: Mapping[str, Any],
        *,
        client: Optional["ValidinClient"] = None,
    ) -> "Registration":
        if not isinstance(payload, Mapping):
            raise TypeError("Registration payload must be a mapping")

        indicator_values: DefaultDict[str, list[Indicator]] = defaultdict(list)

        domain_value = payload.get("domain") or payload.get("key")
        domain = _coerce_domain(domain_value, client)

        nameservers = tuple(
            ns for ns in (_coerce_domain(item, client) for item in payload.get("nameservers") or [])
            if ns is not None
        )

        related = tuple(
            str(item).strip()
            for item in payload.get("related") or []
            if isinstance(item, str) and item.strip()
        )

        sdns_field = payload.get("sDNS")
        if isinstance(sdns_field, bool):
            sdns_values = ("true",) if sdns_field else ("false",)
        elif isinstance(sdns_field, str):
            sdns_values = (sdns_field.strip(),) if sdns_field.strip() else tuple()
        else:
            sdns_values = tuple(
                str(item).strip()
                for item in (sdns_field or [])
                if isinstance(item, str) and item.strip()
            )

        status_values = tuple(
            str(item).strip()
            for item in payload.get("status") or []
            if isinstance(item, str) and item.strip()
        )

        registrar_indicator = None
        for registrar_value in payload.get("registrar") or []:
            indicator = _string_indicator(registrar_value, client)
            if indicator is None:
                continue
            indicator_values["REGISTRAR"].append(indicator)
            if registrar_indicator is None:
                registrar_indicator = indicator

        def _add_timestamp_indicators(name: str, timestamps: Tuple[datetime, ...]):
            for timestamp in timestamps:
                indicator_values[name].append(
                    Indicator(
                        value=timestamp.isoformat(),
                        type=IndicatorType.STRING,
                        client=client,
                    )
                )

        changed = _parse_datetime_list(payload.get("changed"))
        registered_values = _parse_datetime_list(payload.get("registered"))
        expires = _parse_datetime_list(payload.get("expires"))
        updated = _parse_datetime_list(payload.get("updated"))
        deleted = _parse_datetime_list(payload.get("deleted") or payload.get("deletion_time"))
        transfer = _parse_datetime_list(payload.get("transfer") or payload.get("transfer_time"))

        _add_timestamp_indicators("CHANGE_TIME", changed)
        _add_timestamp_indicators("REGISTER_TIME", registered_values)
        _add_timestamp_indicators("EXPIRE_TIME", expires)
        _add_timestamp_indicators("UPDATE_TIME", updated)
        _add_timestamp_indicators("DELETION_TIME", deleted)
        _add_timestamp_indicators("TRANSFER_TIME", transfer)

        # Role-based indicators (ABUSE_EMAIL, REGISTRANT_ADDRESS, etc.)
        roles = payload.get("roles")
        if isinstance(roles, Mapping):
            role_map = _collect_role_indicators(roles, client=client)
            for name, indicators in role_map.items():
                indicator_values[name].extend(indicators)

        snapshot_date = _parse_datetime(payload.get("date"))

        indicator_mapping = {name: tuple(items) for name, items in indicator_values.items()}

        source_value = payload.get("source")
        if isinstance(source_value, str):
            source_value = source_value.strip() or None
        else:
            source_value = None

        return cls(
            domain=domain,
            protocol=_determine_protocol(payload),
            snapshot_date=snapshot_date,
            found=bool(payload.get("found")),
            status=status_values,
            nameservers=nameservers,
            related=related,
            sdns=sdns_values,
            changed=changed,
            registered=registered_values,
            expires=expires,
            updated=updated,
            deleted=deleted,
            transfer=transfer,
            registrar=registrar_indicator,
            indicators=indicator_mapping,
            source=source_value,
        )

    def to_dict(self) -> dict:
        def _serialize_datetimes(values: Tuple[datetime, ...]) -> list[str]:
            return [value.isoformat() for value in values]

        return {
            "domain": self.domain.to_dict() if self.domain else None,
            "protocol": self.protocol,
            "snapshot_date": self.snapshot_date.isoformat() if self.snapshot_date else None,
            "found": self.found,
            "status": list(self.status),
            "nameservers": [domain.to_dict() for domain in self.nameservers],
            "related": list(self.related),
            "sdns": list(self.sdns),
            "changed": _serialize_datetimes(self.changed),
            "registered": _serialize_datetimes(self.registered),
            "expires": _serialize_datetimes(self.expires),
            "updated": _serialize_datetimes(self.updated),
            "deleted": _serialize_datetimes(self.deleted),
            "transfer": _serialize_datetimes(self.transfer),
            "registrar": self.registrar.to_dict() if self.registrar else None,
            "indicators": {
                name: [indicator.to_dict() for indicator in indicators]
                for name, indicators in self.indicators.items()
            },
            "source": self.source,
        }
