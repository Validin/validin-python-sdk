"""Live scan record models."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Mapping, Optional

from ._dates import parse_timestamp as _parse_timestamp
from ._inputs import optional_int as _coerce_int, optional_str as _coerce_str
from .host_response_record import (
    HostResponse,
    HostResponseRecord,
    _coerce_ip_indicator,
)


def _coerce_mapping(value: Any) -> Optional[Mapping[str, Any]]:
    if not isinstance(value, Mapping):
        return None
    return dict(value)


def _coerce_str_tuple(values: Any) -> tuple[str, ...]:
    if not isinstance(values, (list, tuple)):
        return ()
    return tuple(str(value).strip() for value in values if str(value).strip())


@dataclass(frozen=True)
class ScanResponse(HostResponse):
    path: Optional[str] = None
    request_headers: Optional[Mapping[str, Any]] = None
    body: Optional[str] = None
    classes: tuple[str, ...] = field(default_factory=tuple)
    cert_issuer: Optional[Mapping[str, Any]] = None
    cert_domains: tuple[str, ...] = field(default_factory=tuple)
    location: Optional[str] = None
    cert_fingerprint: Optional[str] = None
    cert_fingerprint_sha256: Optional[str] = None
    cert_chain_fingerprints: tuple[str, ...] = field(default_factory=tuple)
    cert_chain_serials: tuple[str, ...] = field(default_factory=tuple)
    cert_not_before: Optional[datetime] = None
    cert_not_after: Optional[datetime] = None
    cert_verification_status: Optional[int] = None
    ja4x_fingerprint: Optional[str] = None
    ja4x_chain_fingerprints: tuple[str, ...] = field(default_factory=tuple)
    jarm: Optional[str] = None
    country: Optional[str] = None

    @classmethod
    def from_payload(cls, payload: Mapping[str, Any]) -> "ScanResponse":
        base = HostResponse.from_payload(payload)

        return cls(
            host=base.host,
            ip=base.ip or _coerce_ip_indicator(payload.get("ip")),
            scheme=base.scheme,
            port=base.port,
            type=base.type,
            time=base.time,
            banner=base.banner,
            banner_b64=base.banner_b64,
            title=base.title,
            meta=base.meta,
            length=base.length,
            ext_links=base.ext_links,
            body_hash=base.body_hash,
            favicon_hash=base.favicon_hash,
            class_0_hash=base.class_0_hash,
            class_1_hash=base.class_1_hash,
            banner_0_hash=base.banner_0_hash,
            header_hash=base.header_hash,
            date_info=base.date_info,
            start_line=base.start_line,
            response_line=base.response_line,
            banner_full=base.banner_full,
            raw=dict(payload),
            path=_coerce_str(payload.get("path")),
            request_headers=_coerce_mapping(payload.get("request_headers")),
            body=_coerce_str(payload.get("body")),
            classes=_coerce_str_tuple(payload.get("classes")),
            cert_issuer=_coerce_mapping(payload.get("cert_issuer")),
            cert_domains=_coerce_str_tuple(payload.get("cert_domains")),
            location=_coerce_str(payload.get("location")),
            cert_fingerprint=_coerce_str(payload.get("cert_fingerprint")),
            cert_fingerprint_sha256=_coerce_str(payload.get("cert_fingerprint_sha256")),
            cert_chain_fingerprints=_coerce_str_tuple(payload.get("cert_chain_fingerprints")),
            cert_chain_serials=_coerce_str_tuple(payload.get("cert_chain_serials")),
            cert_not_before=_parse_timestamp(payload.get("cert_not_before")),
            cert_not_after=_parse_timestamp(payload.get("cert_not_after")),
            cert_verification_status=_coerce_int(payload.get("cert_verification_status")),
            ja4x_fingerprint=_coerce_str(payload.get("ja4x_fingerprint")),
            ja4x_chain_fingerprints=_coerce_str_tuple(payload.get("ja4x_chain_fingerprints")),
            jarm=_coerce_str(payload.get("jarm")),
            country=_coerce_str(payload.get("country")),
        )

    def to_dict(self) -> dict:
        data = super().to_dict()
        data.update(
            {
                "path": self.path,
                "request_headers": dict(self.request_headers) if self.request_headers else None,
                "body": self.body,
                "classes": list(self.classes),
                "cert_issuer": dict(self.cert_issuer) if self.cert_issuer else None,
                "cert_domains": list(self.cert_domains),
                "location": self.location,
                "cert_fingerprint": self.cert_fingerprint,
                "cert_fingerprint_sha256": self.cert_fingerprint_sha256,
                "cert_chain_fingerprints": list(self.cert_chain_fingerprints),
                "cert_chain_serials": list(self.cert_chain_serials),
                "cert_not_before": self.cert_not_before.isoformat() if self.cert_not_before else None,
                "cert_not_after": self.cert_not_after.isoformat() if self.cert_not_after else None,
                "cert_verification_status": self.cert_verification_status,
                "ja4x_fingerprint": self.ja4x_fingerprint,
                "ja4x_chain_fingerprints": list(self.ja4x_chain_fingerprints),
                "jarm": self.jarm,
                "country": self.country,
            }
        )
        return data


@dataclass(frozen=True)
class ScanRecord(HostResponseRecord):
    scan_id: Optional[str] = None

    @classmethod
    def from_payload(
        cls,
        payload: Mapping[str, Any],
        *,
        scan_id: Optional[str] = None,
    ) -> "ScanRecord":
        value = ScanResponse.from_payload(payload)
        key = value.host or value.ip
        return cls(
            key=key,
            type="SCAN_RESULT",
            value=value,
            first_seen=value.time,
            last_seen=value.time,
            raw=dict(payload),
            scan_id=scan_id,
        )

    @property
    def response(self) -> Optional[ScanResponse]:
        if isinstance(self.value, ScanResponse):
            return self.value
        return None

    def to_dict(self) -> dict:
        data = super().to_dict()
        data["scan_id"] = self.scan_id
        return data
