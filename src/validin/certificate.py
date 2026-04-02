from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Mapping, Optional, Tuple, TYPE_CHECKING

from .domain import Domain
from .indicator import Indicator, IndicatorType

if TYPE_CHECKING:
    from .client import ValidinClient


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


def _mapping_or_empty(value: Any) -> Mapping[str, Any]:
    if isinstance(value, Mapping):
        return value
    return {}


def _hash_indicator(value: Any, *, client: Optional["ValidinClient"] = None) -> Optional[Indicator]:
    if isinstance(value, Indicator):
        indicator = value
        if indicator.type != IndicatorType.HASH:
            indicator = Indicator(value=indicator.value, type=IndicatorType.HASH, client=client)
        elif client and indicator.client is None:
            indicator.client = client
        return indicator

    text_value = str(value).strip() if value not in (None, "",) else ""
    if not text_value:
        return None
    return Indicator(value=text_value, type=IndicatorType.HASH, client=client)


def _indicator_to_dict(value: Optional[Indicator]):
    if isinstance(value, Indicator):
        return value.to_dict()
    return value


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
    issuer_country: Optional[Union(Indicator,str)] = None
    issuer_org: Optional[Union(Indicator,str)] = None
    issuer_org_unit: Optional[Union(Indicator,str)] = None
    issuer_common_name: Optional[Union(Indicator,str)] = None
    chain_fingerprints: Tuple[Indicator, ...] = field(default_factory=tuple)
    not_before: Optional[datetime] = None
    not_after: Optional[datetime] = None
    verification_status: Optional[int] = None
    issuer: Optional[_CertificateIssuer] = None
    verification_reason: Optional[str] = None
    fingerprint: Optional[Union(Indicator,str)] = None
    domains: Tuple[Union(Domain,str), ...] = field(default_factory=tuple)
    fingerprint_sha256: Optional[Union(Indicator,str)] = None
    client: Optional["ValidinClient"] = None

    @classmethod
    def from_payload(
        cls,
        payload: dict,
        *,
        client=None,
    ) -> "Certificate":
        if not isinstance(payload, Mapping):
            raise TypeError("Certificate payload must be a mapping")

        cert_details = _mapping_or_empty(payload.get("details"))

        issuer_details = _mapping_or_empty(payload.get("issuer"))

        domain_values = cert_details.get("domains", []) or []
        domains = tuple(
            Domain(value=domain, client=client)
            for domain in domain_values
            if isinstance(domain, str) and domain.strip()
        )

        issuer_value = payload.get("cert_issuer")
        if isinstance(issuer_value, str):
            issuer_value = issuer_value.strip()
        else:
            issuer_value = None

        issuer_proxy = None
        if issuer_value or issuer_details:
            issuer_proxy = _CertificateIssuer(issuer_value, issuer_details)

        raw_chain_fingerprints = payload.get("chain_fingerprints") or []
        chain_fingerprints = []
        for fingerprint in raw_chain_fingerprints:
            indicator = _hash_indicator(fingerprint, client=client)
            if indicator is not None:
                chain_fingerprints.append(indicator)
        fingerprint_sha256 = _hash_indicator(
            cert_details.get("fingerprint_sha256"),
            client=client,
        )

        fingerprint = _hash_indicator(
            cert_details.get("fingerprint"),
            client=client,
        )

        return cls(
            issuer_country=issuer_details.get("C"),
            issuer_org=issuer_details.get("O"),
            issuer_org_unit=issuer_details.get("OU"),
            issuer_common_name=issuer_details.get("CN"),
            chain_fingerprints=tuple(chain_fingerprints),
            not_before=_parse_datetime(payload.get("not_before")),
            not_after=_parse_datetime(payload.get("not_after")),
            verification_status=payload.get("verification_status") or 0,
            issuer=issuer_proxy,
            verification_reason=payload.get("verification_reason") or "OK",
            fingerprint=fingerprint,
            domains=domains,
            fingerprint_sha256=fingerprint_sha256,
            client=client,
        )

    @classmethod
    def from_host_response_payload(
        cls,
        payload: Mapping[str, Any],
        *,
        client: Optional["ValidinClient"] = None,
    ) -> "Certificate":
        if not isinstance(payload, Mapping):
            raise TypeError("Certificate payload must be a mapping")

        cert_payload = _mapping_or_empty(payload.get("cert"))
        cert_details = _mapping_or_empty(payload.get("cert_details"))
        issuer_details = _mapping_or_empty(cert_payload.get("cert_issuer"))

        domain_values = cert_details.get("domains", []) or []
        domains = tuple(
            Domain(value=domain, client=client)
            for domain in domain_values
            if isinstance(domain, str) and domain.strip()
        )

        issuer_value = cert_payload.get("issuer")
        if isinstance(issuer_value, str):
            issuer_value = issuer_value.strip()
        else:
            issuer_value = None

        issuer_proxy = None
        if issuer_value or issuer_details:
            issuer_proxy = _CertificateIssuer(issuer_value, issuer_details)

        raw_chain_fingerprints = cert_payload.get("chain_fingerprints") or []
        chain_fingerprints = []
        for fingerprint in raw_chain_fingerprints:
            indicator = _hash_indicator(fingerprint, client=client)
            if indicator is not None:
                chain_fingerprints.append(indicator)

        fingerprint_sha256_value = cert_details.get("fingerprint_sha256") or payload.get("cert_fingerprint_sha256")
        fingerprint_sha256 = _hash_indicator(
            fingerprint_sha256_value,
            client=client,
        )

        fingerprint = _hash_indicator(
            cert_details.get("fingerprint"),
            client=client,
        )

        return cls(
            issuer_country=issuer_details.get("C"),
            issuer_org=issuer_details.get("O"),
            issuer_org_unit=issuer_details.get("OU"),
            issuer_common_name=issuer_details.get("CN"),
            chain_fingerprints=tuple(chain_fingerprints),
            not_before=_parse_datetime(cert_payload.get("not_before")),
            not_after=_parse_datetime(cert_payload.get("not_after")),
            verification_status=cert_payload.get("verification_status"),
            issuer=issuer_proxy,
            verification_reason=cert_payload.get("verification_reason"),
            fingerprint=fingerprint,
            domains=domains,
            fingerprint_sha256=fingerprint_sha256,
            client=client,
        )

    def to_dict(self) -> dict:
        issuer_details = None
        if self.issuer:
            issuer_details = getattr(self.issuer, "_details", None) or None

        return {
            "cert_issuer": issuer_details,
            "issuer": str(self.issuer) if self.issuer else None,
            "chain_fingerprints": [_indicator_to_dict(indicator) for indicator in self.chain_fingerprints],
            "not_before": self.not_before.isoformat() if self.not_before else None,
            "not_after": self.not_after.isoformat() if self.not_after else None,
            "verification_status": self.verification_status,
            "verification_reason": self.verification_reason,
            "fingerprint": _indicator_to_dict(self.fingerprint),
            "domains": [domain.to_dict() for domain in self.domains],
            "fingerprint_sha256": _indicator_to_dict(self.fingerprint_sha256)
        }

    def full(self) -> Optional[Any]:
        """
        Retrieve the full certificate content as an X509 object.
        """

        if not self.fingerprint:
            raise ValueError("Certificate fingerprint is required to fetch full content")
        if not self.client:
            raise ValueError("Certificate is not associated with a ValidinClient instance")

        payload = self.client.get_full_content(self.fingerprint, type="certificate")
        pem_data = payload.get("pem") if isinstance(payload, Mapping) else None
        if not pem_data:
            return None

        if isinstance(pem_data, str):
            pem_bytes = pem_data.encode("utf-8")
        elif isinstance(pem_data, (bytes, bytearray)):
            pem_bytes = bytes(pem_data)
        else:
            return None

        try:
            from cryptography import x509
            from cryptography.hazmat.backends import default_backend
        except ImportError as exc:
            raise RuntimeError("cryptography package is required for Certificate.full()") from exc

        try:
            return x509.load_pem_x509_certificate(pem_bytes, default_backend())
        except Exception:
            return None
