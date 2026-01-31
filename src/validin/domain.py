from __future__ import annotations

from typing import Any, Iterable, Mapping, Optional, TYPE_CHECKING, Union

from .annotation import Annotation
from .indicator import Indicator, IndicatorType
from .response import ValidinResponse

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
        etld: Optional[Union[str, "Domain", Mapping[str, Any]]] = None,
        e2ld: Optional[Union[str, "Domain", Mapping[str, Any]]] = None,
        annotations: Optional[Iterable[Annotation]] = None,
        **kwargs,
    ) -> None:
        super().__init__(
            value=value,
            type=IndicatorType.DOMAIN,
            annotations=list(annotations) if annotations else [],
            **kwargs,
        )
        self.etld = self._coerce_domain(etld, self.client)
        self.e2ld = self._coerce_domain(e2ld, self.client)
        self.tld = value.split(".")[-1]
        self.wildcarded = value.startswith("*.")
        self.subdomains = _DomainSubdomainHelper(self)

    def to_dict(self) -> dict:
        payload = super().to_dict()
        payload.update(
            {
                "etld": self.etld.to_dict() if self.etld else None,
                "e2ld": self.e2ld.to_dict() if self.e2ld else None,
            }
        )
        return payload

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

    def extra(self):
        client = self._require_client()
        return client.get_extra_history(indicator=self)

    def lookalikes(
        self,
        *,
        excludes: Optional[Union[str, Iterable[str]]] = None,
        limit: Optional[int] = None,
        lookback: Optional[int] = None,
        depth: Optional[str] = None,
        similarity: Optional[int] = None,
    ) -> ValidinResponse:
        """
        Retrieve lookalike domains for this domain via the attached client.
        """

        client = self._require_client()
        return client.get_lookalikes(
            self,
            excludes=excludes,
            limit=limit,
            lookback=lookback,
            depth=depth,
            similarity=similarity,
        )

    def enrich(self) -> "Domain":
        """
        Refresh this domain's metadata via the reputation API.
        """

        client = self._require_client()
        refreshed = client.get_reputation(self)

        new_etld = self._coerce_domain(getattr(refreshed, "etld", None), client)
        if new_etld is not None:
            self.etld = new_etld
        new_e2ld = self._coerce_domain(getattr(refreshed, "e2ld", None), client)
        if new_e2ld is not None:
            self.e2ld = new_e2ld
        self.annotations = list(refreshed.annotations)
        # Inherit any other attributes that may be added in the future.
        for attr in ("tld", "wildcarded"):
            if hasattr(refreshed, attr):
                setattr(self, attr, getattr(refreshed, attr))
        return self

    @staticmethod
    def _coerce_domain(
        value: Optional[Union["Domain", str, Mapping[str, Any]]],
        client: Optional["ValidinClient"],
    ) -> Optional["Domain"]:
        if value in (None, "",):
            return None
        if isinstance(value, Domain):
            if client and value.client is None:
                value.client = client
            return value
        if isinstance(value, str):
            stripped = value.strip()
            if not stripped:
                return None
            return Domain(value=stripped, client=client)
        if isinstance(value, Mapping):
            mapping = dict(value)
            val = mapping.get("value") or mapping.get("domain")
            if val is None:
                raise ValueError("Domain mapping requires a 'value' field")
            mapping.setdefault("value", val)
            return Domain(client=client, **mapping)
        raise TypeError("Domain references must be Domain instances, strings, or mappings")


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
