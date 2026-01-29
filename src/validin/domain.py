from __future__ import annotations

from typing import Iterable, Optional, TYPE_CHECKING

from .indicator import Annotation, Indicator, IndicatorType

if TYPE_CHECKING:
    from .client import ValidinClient


class Domain(Indicator):
    """
    Domain indicator containing effective TLD metadata.
    """

    def __init__(
        self,
        value: str,
        *,
        etld: Optional[str] = None,
        e2ld: Optional[str] = None,
        annotations: Optional[Iterable[Annotation]] = None,
        **kwargs,
    ) -> None:
        super().__init__(
            value=value,
            type=IndicatorType.DOMAIN,
            annotations=list(annotations) if annotations else [],
            **kwargs,
        )
        self.etld = etld
        self.e2ld = e2ld
        self.tld = value.split(".")[-1]
        self.wildcarded = value.startswith("*.")
        self.dns = _DomainDNSHelper(self)

    def to_dict(self) -> dict:
        payload = super().to_dict()
        payload.update({"etld": self.etld, "e2ld": self.e2ld})
        return payload


class _DomainDNSHelper:
    def __init__(self, domain: Domain) -> None:
        self._domain = domain

    def _require_client(self):
        if self._domain.client is None:
            raise RuntimeError(
                "This Domain instance is not associated with a ValidinClient; "
                "call get_dns_history via a client first or attach a client."
            )
        return self._domain.client

    def query(self, categories: Iterable[str]):
        client = self._require_client()
        return client.get_dns_history(
            indicator=self._domain,
            categories_include=list(categories),
        )

    @property
    def A(self):
        return self.query(["A"])

    @property
    def AAAA(self):
        return self.query(["AAAA"])
