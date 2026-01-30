from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Mapping, Optional, Tuple

from .domain import Domain


def _parse_datetime(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None

    value = value.strip()
    if not value:
        return None

    if value.endswith("Z"):
        value = value[:-1] + "+00:00"

    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None

class _CertificateIssuer(str):
    """String-like proxy exposing issuer attributes."""

    _ALIASES = {
        "country": "C",
        "org": "O",
        "organization": "O",
        "org_unit": "OU",
        "organizational_unit": "OU",
        "common_name": "CN",
        "cn": "CN",
    }

    def __new__(cls, issuer: Optional[str], details: Optional[Mapping[str, str]] = None):
        value = issuer or ""
        obj = str.__new__(cls, value)
        obj._details = dict(details or {})
        return obj

    def __getattr__(self, item):
        key = self._ALIASES.get(item, item)
        if key in self._details:
            return self._details[key]
        raise AttributeError(f"Issuer attribute '{item}' not available")

    def to_dict(self):
        return {**self._details, "string": str(self)}


@dataclass
class Certificate:
    issuer_country: Optional[str] = None
    issuer_org: Optional[str] = None
    issuer_org_unit: Optional[str] = None
    issuer_common_name: Optional[str] = None
    chain_fingerprints: Tuple[str, ...] = field(default_factory=tuple)
    not_before: Optional[datetime] = None
    not_after: Optional[datetime] = None
    verification_status: Optional[int] = None
    issuer: Optional[_CertificateIssuer] = None
    verification_reason: Optional[str] = None
    jarm: Optional[str] = None
    fingerprint: Optional[str] = None
    domains: Tuple[Domain, ...] = field(default_factory=tuple)
    fingerprint_sha256: Optional[str] = None
    chain_serials: Tuple[str, ...] = field(default_factory=tuple)

    @classmethod
    def from_payload(
        cls,
        payload: dict,
        *,
        client=None,
    ) -> "Certificate":
        cert = payload.get("cert", {}) or {}
        cert_details = payload.get("cert_details", {}) or {}

        issuer_details = cert.get("cert_issuer", {}) or {}

        domain_values = cert_details.get("domains", []) or []
        domains = tuple(
            Domain(value=domain, client=client)
            for domain in domain_values
            if isinstance(domain, str) and domain.strip()
        )

        issuer_value = cert.get("issuer")
        issuer_proxy = None
        if issuer_value or issuer_details:
            issuer_proxy = _CertificateIssuer(issuer_value, issuer_details)

        return cls(
            issuer_country=issuer_details.get("C"),
            issuer_org=issuer_details.get("O"),
            issuer_org_unit=issuer_details.get("OU"),
            issuer_common_name=issuer_details.get("CN"),
            chain_fingerprints=tuple(cert.get("chain_fingerprints", []) or []),
            not_before=_parse_datetime(cert.get("not_before")),
            not_after=_parse_datetime(cert.get("not_after")),
            verification_status=cert.get("verification_status"),
            issuer=issuer_proxy,
            verification_reason=cert.get("verification_reason"),
            jarm=cert_details.get("jarm"),
            fingerprint=cert_details.get("fingerprint"),
            domains=domains,
            fingerprint_sha256=payload.get("cert_fingerprint_sha256"),
            chain_serials=tuple(payload.get("cert_chain_serials", []) or []),
        )

    def to_dict(self) -> dict:
        issuer_details = None
        if self.issuer:
            issuer_details = getattr(self.issuer, "_details", None) or None

        return {
            "cert_issuer": issuer_details,
            "issuer": str(self.issuer) if self.issuer else None,
            "chain_fingerprints": list(self.chain_fingerprints),
            "not_before": self.not_before.isoformat() if self.not_before else None,
            "not_after": self.not_after.isoformat() if self.not_after else None,
            "verification_status": self.verification_status,
            "verification_reason": self.verification_reason,
            "jarm": self.jarm,
            "fingerprint": self.fingerprint,
            "domains": [domain.to_dict() for domain in self.domains],
            "fingerprint_sha256": self.fingerprint_sha256,
            "chain_serials": list(self.chain_serials),
        }
