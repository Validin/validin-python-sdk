"""Registration history value model."""

from __future__ import annotations

import re
import warnings
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping, Optional
from urllib.parse import urlparse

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
            parsed = datetime.fromisoformat(stripped)
            # Snapshot dates ("2026-11-28") carry no zone; Validin dates are UTC.
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
        try:
            return datetime.fromtimestamp(float(stripped), tz=timezone.utc)
        except ValueError:
            pass
        # Live lookups stamp results in compact UTC form: 20260101T000000+00:00
        try:
            return datetime.strptime(stripped, "%Y%m%dT%H%M%S%z")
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
        # Registries sometimes repeat an event (e.g. two identical expiration dates).
        if parsed is not None and parsed not in values:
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


def _network_org(roles: Any) -> Optional[str]:
    """Best-effort holder of an IP network from RDAP contact roles. Registries
    differ: ARIN names it in "contact", RIPE often gives an ORG- handle."""
    if not isinstance(roles, Mapping):
        return None
    for role, key in (("registrant", "org"), ("administrative", "org"), ("contact", "fn"), ("registrant", "fn")):
        entry = roles.get(role)
        if not isinstance(entry, Mapping):
            continue
        value = entry.get(key)
        values = [value] if isinstance(value, str) else list(value or [])
        for item in values:
            text = _coerce_str(item)
            if text:
                return text.strip()
    return None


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
    # IP and CIDR registrations (live RDAP from a regional registry).
    network: tuple[str, ...] = field(default_factory=tuple)
    start_ip: Optional[str] = None
    end_ip: Optional[str] = None
    netname: Optional[str] = None
    handle: Optional[str] = None
    country: Optional[str] = None
    org: Optional[str] = None
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False)

    @property
    def server(self) -> Optional[str]:
        """Host that answered (``rdap.verisign.com``, ``rdap.arin.net``): the
        registry or the registrar, when a lookup returns both."""
        if not self.source:
            return None
        host = urlparse(self.source).hostname
        return host or self.source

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
            deleted=_coerce_datetime_list(
                payload.get("deleted") or payload.get("deletion") or payload.get("deletion_time")
            ),
            transfer=_coerce_datetime_list(payload.get("transfer") or payload.get("transfer_time")),
            snapshot_date=_parse_timestamp(payload.get("date")),
            protocol=protocol,
            source=_coerce_str(payload.get("source")),
            network=_coerce_string_tuple(payload.get("cidr")),
            start_ip=_coerce_str(payload.get("start_ip")),
            end_ip=_coerce_str(payload.get("end_ip")),
            netname=_coerce_str(payload.get("netname")),
            handle=_coerce_str(payload.get("handle")),
            country=_coerce_str(payload.get("country")),
            org=_network_org(payload.get("roles")),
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
            "server": self.server,
            "network": list(self.network),
            "start_ip": self.start_ip,
            "end_ip": self.end_ip,
            "netname": self.netname,
            "handle": self.handle,
            "country": self.country,
            "org": self.org,
        }

# Registration fields a string can be searched in (the portal's documented list
# for /api/axon/string/registration/history2/<FIELD>). The API answers a field
# it doesn't know with no records, not an error, so unknown names only warn.
REGISTRATION_FIELDS = (
    "ABUSE_EMAIL", "ABUSE_PHONE", "ADMIN_ADDRESS", "ADMIN_CITY", "ADMIN_CONTACT", "ADMIN_COUNTRY",
    "ADMIN_EMAIL", "ADMIN_FAXEXT", "ADMIN_FAX", "ADMIN_NAME", "ADMIN_ORG", "ADMIN_PHONEEXT",
    "ADMIN_PHONE", "ADMIN_POSTALCODE", "ADMIN_STATE", "ADMIN_STREET", "ADMIN_TAX-ID", "ADMIN_TEL",
    "ADMIN_TYPE", "ADMIN_ZIP", "BILLING_ADDRESS", "BILLING_CITY", "BILLING_CONTACT", "BILLING_COUNTRY",
    "BILLING_EMAIL", "BILLING_FAXEXT", "BILLING_FAX", "BILLING_NAME", "BILLING_ORG",
    "BILLING_PHONEEXT", "BILLING_PHONE", "BILLING_POSTALCODE", "BILLING_STATE", "BILLING_STREET",
    "BILLING_TYPE", "BILLING_ZIP", "CHANGE_TIME", "DELETION_TIME", "EXPIRE_TIME", "REGISTER_TIME",
    "REGISTRANT_ADDRESS", "REGISTRANT_CITY", "REGISTRANT_CONTACT", "REGISTRANT_COUNTRY",
    "REGISTRANT_EMAIL", "REGISTRANT_FAXEXT", "REGISTRANT_FAX", "REGISTRANT_NAME", "REGISTRANT_ORG",
    "REGISTRANT_PHONEEXT", "REGISTRANT_PHONE", "REGISTRANT_POSTALCODE", "REGISTRANT_STATE",
    "REGISTRANT_STREET", "REGISTRANT_TAX-ID", "REGISTRANT_TEL", "REGISTRANT_TYPE", "REGISTRAR",
    "REGISTRAR_ADDRESS", "REGISTRAR_COUNTRY", "REGISTRAR_EMAIL", "REGISTRAR_NAME", "SECURITY_CITY",
    "SECURITY_COUNTRY", "SECURITY_EMAIL", "SECURITY_NAME", "SECURITY_ORG", "SECURITY_PHONE",
    "SECURITY_POSTALCODE", "SECURITY_STATE", "SECURITY_STREET", "TECH_ADDRESS", "TECH_CITY",
    "TECH_CONTACT", "TECH_COUNTRY", "TECH_EMAIL", "TECH_FAXEXT", "TECH_FAX", "TECH_LANGUAGE",
    "TECH_NAME", "TECH_ORG", "TECH_PHONEEXT", "TECH_PHONE", "TECH_POSTALCODE", "TECH_STATE",
    "TECH_TAX-ID", "TECH_TYPE", "TECH_ZIP", "TRANSFER_TIME",
)

_FIELD_NAME = re.compile(r"\A[A-Z0-9_-]+\Z")


def normalize_registration_field(field_name: str) -> str:
    """Upper-case a registration field name (``registrant_email`` -> ``REGISTRANT_EMAIL``).

    Warns (``UserWarning``) for a name outside :data:`REGISTRATION_FIELDS`.
    """
    text = str(field_name or "").strip().upper()
    if not _FIELD_NAME.match(text):
        raise ValueError(f"Invalid registration field {field_name!r}, e.g. REGISTRANT_EMAIL")
    if text not in REGISTRATION_FIELDS:
        warnings.warn(f"{text} is not a known registration field; the API returns no records for "
                      "unknown fields", stacklevel=3)
    return text
