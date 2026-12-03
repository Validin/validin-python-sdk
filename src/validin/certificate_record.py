"""Certificate transparency record models."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Mapping, Optional

from ._dates import parse_timestamp as _parse_timestamp
from ._inputs import optional_str as _coerce_str
from ._record import core_fields
from .indicator import Indicator, IndicatorType


@dataclass(frozen=True)
class CertificateObservation:
    """Normalized certificate transparency observation."""

    timestamp: Optional[datetime] = None
    update_type: Optional[str] = None
    common_name: Optional[str] = None
    cert_issuer: Optional[str] = None
    issuer: Mapping[str, Any] = field(default_factory=dict)
    not_before: Optional[datetime] = None
    not_after: Optional[datetime] = None
    fingerprint: Optional[str] = None
    fingerprint_sha256: Optional[str] = None
    domains: tuple[str, ...] = field(default_factory=tuple)
    links: tuple[str, ...] = field(default_factory=tuple)
    type: Optional[str] = None
    time: Optional[datetime] = None
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_payload(cls, payload: Mapping[str, Any]) -> "CertificateObservation":
        if not isinstance(payload, Mapping):
            raise TypeError("payload must be a mapping")

        details = payload.get("details")
        if isinstance(details, Mapping):
            details_payload = details
        else:
            details_payload = {}

        issuer = payload.get("issuer")
        if isinstance(issuer, Mapping):
            issuer_payload = dict(issuer)
        else:
            issuer_payload = {}

        domains = tuple(
            str(item).strip()
            for item in (details_payload.get("domains") or [])
            if str(item).strip()
        )
        links = tuple(
            str(item).strip()
            for item in (payload.get("links") or [])
            if str(item).strip()
        )

        return cls(
            timestamp=_parse_timestamp(payload.get("timestamp")),
            update_type=_coerce_str(payload.get("update_type")),
            common_name=_coerce_str(payload.get("common_name")),
            cert_issuer=_coerce_str(payload.get("cert_issuer")),
            issuer=issuer_payload,
            not_before=_parse_timestamp(payload.get("not_before")),
            not_after=_parse_timestamp(payload.get("not_after")),
            fingerprint=_coerce_str(details_payload.get("fingerprint")),
            fingerprint_sha256=_coerce_str(details_payload.get("fingerprint_sha256")),
            domains=domains,
            links=links,
            type=_coerce_str(payload.get("type")),
            time=_parse_timestamp(payload.get("time")),
            raw=dict(payload),
        )

    def to_dict(self) -> dict:
        return {
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "update_type": self.update_type,
            "common_name": self.common_name,
            "cert_issuer": self.cert_issuer,
            "issuer": dict(self.issuer),
            "not_before": self.not_before.isoformat() if self.not_before else None,
            "not_after": self.not_after.isoformat() if self.not_after else None,
            "fingerprint": self.fingerprint,
            "fingerprint_sha256": self.fingerprint_sha256,
            "domains": list(self.domains),
            "links": list(self.links),
        }


@dataclass(frozen=True)
class CertificateRecord:
    """Normalized certificate history row."""

    key: Optional[Indicator]
    type: str
    value: Optional[CertificateObservation]
    value_type: Optional[str]
    first_seen: Optional[datetime]
    last_seen: Optional[datetime]
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_api(
        cls,
        record_type: str,
        payload: Mapping[str, Any],
        *,
        query_indicator_type: IndicatorType,
    ) -> "CertificateRecord":
        key = None
        key_value = payload.get("key")
        if key_value not in (None, ""):
            key = Indicator.from_api(
                str(key_value),
                str(payload.get("key_type") or query_indicator_type.value),
            )

        value = None
        value_payload = payload.get("value")
        if isinstance(value_payload, Mapping):
            value = CertificateObservation.from_payload(value_payload)

        return cls(
            key=key,
            type=str(record_type),
            value=value,
            value_type=_coerce_str(payload.get("value_type")),
            first_seen=_parse_timestamp(payload.get("first_seen")),
            last_seen=_parse_timestamp(payload.get("last_seen")),
            raw=dict(payload),
        )

    @property
    def result_key(self) -> Optional[Indicator]:
        return self.key

    @property
    def common_name(self) -> Optional[str]:
        return self.value.common_name if self.value else None

    @property
    def fingerprint(self) -> Optional[str]:
        return self.value.fingerprint if self.value else None

    @property
    def fingerprint_sha256(self) -> Optional[str]:
        return self.value.fingerprint_sha256 if self.value else None

    @property
    def domains(self) -> tuple[str, ...]:
        return self.value.domains if self.value else ()

    @property
    def timestamp(self) -> Optional[datetime]:
        return self.value.timestamp if self.value else None

    def dedupe_key(self) -> tuple:
        return (
            self.key.value if self.key else None,
            self.key.type.value if self.key else None,
            self.type,
            self.value_type,
            self.common_name,
            self.fingerprint,
            self.fingerprint_sha256,
            self.domains,
            self.first_seen.isoformat() if self.first_seen else None,
            self.last_seen.isoformat() if self.last_seen else None,
        )

    def to_dict(self) -> dict:
        return {
            **core_fields(self.key, None, self.type, self.first_seen, self.last_seen),
            "value_type": self.value_type,
            "certificate": self.value.to_dict() if self.value else None,
        }
