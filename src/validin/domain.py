from __future__ import annotations

from typing import Any, Iterable, Optional, TYPE_CHECKING, Union

from .annotation import Annotation
from .indicator import Indicator, IndicatorType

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
        self.subdomains = _DomainSubdomainHelper(self)

    def to_dict(self) -> dict:
        payload = super().to_dict()
        payload.update({"etld": self.etld, "e2ld": self.e2ld})
        return payload

    def _require_client(self) -> "ValidinClient":
        if self.client is None:
            raise RuntimeError(
                "This Domain instance is not associated with a ValidinClient; "
                "call get_dns_history via a client first or attach a client."
            )
        return self.client

    def dns(self, **kwargs: Any):
        """
        Query DNS history for this domain via the attached client.
        """

        if "indicator" in kwargs:
            raise TypeError("indicator is managed by Domain.dns")

        client = self._require_client()
        return client.get_dns_history(indicator=self, **kwargs)

    def _category_query(self, *categories: str, **kwargs: Any):
        if not categories:
            raise ValueError("At least one DNS category is required")
        if "categories_include" in kwargs:
            raise TypeError("categories_include is managed by Domain helpers")
        return self.dns(categories_include=list(categories), **kwargs)

    def A(self, **kwargs: Any):
        return self._category_query("A", **kwargs)

    def AAAA(self, **kwargs: Any):
        return self._category_query("AAAA", **kwargs)

    def NS(self, **kwargs: Any):
        return self._category_query("NS", **kwargs)

    def NS_FOR(self, **kwargs: Any):
        return self._category_query("NS_FOR", **kwargs)

    def update(self) -> "Domain":
        """
        Refresh this domain's metadata via the reputation API.
        """

        client = self._require_client()
        refreshed = client.get_reputation(self)

        self.etld = getattr(refreshed, "etld", self.etld)
        self.e2ld = getattr(refreshed, "e2ld", self.e2ld)
        self.annotations = list(refreshed.annotations)
        # Inherit any other attributes that may be added in the future.
        for attr in ("tld", "wildcarded"):
            if hasattr(refreshed, attr):
                setattr(self, attr, getattr(refreshed, attr))
        return self


class _DomainSubdomainHelper:
    def __init__(self, domain: Domain) -> None:
        self._domain = domain

    def _require_client(self) -> "ValidinClient":
        if self._domain.client is None:
            raise RuntimeError(
                "This Domain instance is not associated with a ValidinClient; "
                "call a client method first or attach a client."
            )
        return self._domain.client

    def __call__(
        self,
        *,
        limit: Optional[int] = None,
        annotate: Optional[Union[bool, str, Iterable[str]]] = None,
    ):
        client = self._require_client()
        return client.get_subdomains(
            self._domain,
            limit=limit,
            annotate=annotate,
        )

    def __getattr__(self, item):
        response = self()
        return getattr(response, item)
