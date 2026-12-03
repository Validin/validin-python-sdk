"""Host-response pivots, mixed into :class:`validin.Client`."""

from __future__ import annotations

import re
from collections.abc import Sequence
from datetime import date, datetime
from typing import Any, Dict, List, Mapping, Optional, Union

from .indicator import Indicator, IndicatorType
from .pivot_record import PivotRecord
from .result_set import ResultSet

DateLike = Union[str, int, float, datetime, date]

# Categories the portal documents for each per-category route. The API also
# returns categories that aren't listed here (SSDEEP, CERT_OU, ...), so these
# drive help text and completion; names outside them are still sent.
PIVOT_CATEGORIES: Dict[str, tuple] = {
    "domain": ("ANCHORS_LINKS", "CERT_DOMAIN", "IFRAMES_LINKS", "JS_LINKS", "LINKS_LINKS",
               "LOCATION_DOMAIN", "META_LINKS"),
    "ip": ("LOCATION_IP4",),
    "hash": ("BANNER_0_HASH", "BODY_SHA1", "CERT_FINGERPRINT", "CERT_FINGERPRINT_SHA256", "CLASS_0_HASH",
             "CLASS_1_HASH", "FAVICON_HASH", "HEADER_HASH"),
    "string": ("BANNER", "CERT_CN", "CERT_DC", "CERT_DNQUALIFIER", "CERT_EMAILADDRESS", "CERT_INITIALS",
               "CERT_ISSUER", "CERT_L", "CERT_NAME", "CERT_NOT_AFTER", "CERT_NOT_BEFORE", "CERT_O",
               "CERT_ORGANIZATIONIDENTIFIER", "CERT_OU", "CERT_POSTALCODE", "CERT_SERIALNUMBER", "CERT_SN",
               "CERT_ST", "CERT_STREET", "CERT_SUBJECTALTNAME", "ETAG", "GTAG_ID", "HTTP_DATE", "JARM",
               "LAST_MODIFIED", "LOCATION", "META", "ONION_LOCATION", "PATH", "SERVER", "TITLE",
               "WAYWARD_CERT_DOMAIN"),
}

_CATEGORY = re.compile(r"\A[A-Z0-9_]+\Z")
_HEX_HASH = re.compile(r"\A(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\Z")


def normalize_pivot_category(category: str) -> str:
    """``"server"``, ``"HOST-SERVER"`` and ``"SERVER-IP"`` all become ``"SERVER"``.

    Only the form is checked: the API accepts categories beyond the documented
    lists, and answers an unknown one with no records rather than an error.
    """
    text = str(category or "").strip().upper()
    if text.startswith("HOST-"):
        text = text[5:]
    for suffix in ("-IP", "-HOST", "_DOC_ID"):
        if text.endswith(suffix):
            text = text[: -len(suffix)]
    if not _CATEGORY.match(text):
        raise ValueError(f"Invalid pivot category {category!r}: use letters, digits and underscores, "
                         "e.g. TITLE or BODY_SHA1")
    return text


def is_known_pivot_category(category: str, indicator_type: Union[IndicatorType, str, None] = None) -> bool:
    """Whether a category is in the documented list (for ``indicator_type``, or any type)."""
    name = normalize_pivot_category(category)
    if indicator_type is None:
        return any(name in names for names in PIVOT_CATEGORIES.values())
    kind = indicator_type.value if isinstance(indicator_type, IndicatorType) else str(indicator_type)
    return name in PIVOT_CATEGORIES.get("ip" if kind == "cidr" else kind, ())


class PivotsMixin:
    """Pivots: where a value was seen in other hosts' crawled responses."""

    def pivots(
        self,
        indicator: Union[Indicator, str, Sequence[Union[Indicator, str]]],
        *,
        category: Optional[str] = None,
        limit: Optional[int] = None,
        first_seen: Optional[DateLike] = None,
        last_seen: Optional[DateLike] = None,
        lookback: Optional[int] = None,
        annotate: Optional[bool] = None,
        wildcard: Optional[bool] = None,
    ) -> ResultSet:
        """Where a value was seen on other hosts: the IPs and hosts whose crawled
        responses contained it, as records typed ``<CATEGORY>-IP`` /
        ``<CATEGORY>-HOST``. The category says where it was seen:

        - **Domain:** pages linking to it (``ANCHORS_LINKS``, ``JS_LINKS``...),
          certificates naming it (``CERT_DOMAIN``), redirects to it (``LOCATION_DOMAIN``).
        - **IP or CIDR:** redirects to it (``LOCATION_IP4``, from the ``Location:``
          header). IPs also get ``HOST-<CATEGORY>`` records: what the IP's own
          responses contained (server, title, body and header hashes...), to pivot on next.
        - **Hash:** hosts that served it (``BODY_SHA1``, ``HEADER_HASH``...).
        - **String:** hosts whose server banner, title, certificate fields... contain it.

        ``category`` (e.g. ``"TITLE"``, ``"BODY_SHA1"``) limits the lookup to one
        category; an IP takes only ``LOCATION_IP4``, and a CIDR takes none. A value of 32, 40 or 64 hex
        characters is looked up as a hash; pass ``Indicator(value,
        IndicatorType.HASH)`` for other hashes (header or banner hashes).
        Returns :class:`PivotRecord` objects.
        """
        category_name = normalize_pivot_category(category) if category is not None else None

        def run(indicator_obj: Indicator) -> ResultSet:
            path, params = self._pivots_request(indicator_obj, category_name)
            params.update(self._pivot_params(limit, first_seen, last_seen, lookback, annotate, wildcard))
            payload = self._get(path, params=params or None)
            return self._build_pivot_result_set(payload, indicator_obj)

        if isinstance(indicator, Sequence) and not isinstance(indicator, (str, bytes, Indicator)):
            return self._run_bulk_query(indicator, run, coerce=self._coerce_pivot_indicator)
        return run(self._coerce_pivot_indicator(indicator))

    # -- helpers ----------------------------------------------------------

    def _coerce_pivot_indicator(self, value: Union[Indicator, str]) -> Indicator:
        if isinstance(value, Indicator):
            return value
        text = str(value)
        if _HEX_HASH.match(text):
            return Indicator(text, IndicatorType.HASH)
        return Indicator.from_str(text)

    @staticmethod
    def _pivots_request(indicator: Indicator, category: Optional[str]) -> tuple:
        value = indicator.value  # domains, IPs and hex hashes are path-safe
        suffix = f"/{category}" if category else ""
        if indicator.type == IndicatorType.DOMAIN:
            return f"api/axon/domain/pivots/{value}{suffix}", {}
        if indicator.type == IndicatorType.IP:
            if category:
                return f"api/axon/ip/pivots2/{value}/{category}", {}
            return f"api/axon/ip/pivots/{value}", {}
        if indicator.type == IndicatorType.CIDR:
            if category:
                raise ValueError("pivot categories aren't available for CIDR lookups; query the IPs, "
                                 "or drop the category")
            # 203.0.113.0/24 fills the /:ip/:cidr form of the route
            return f"api/axon/ip/pivots/{value}", {}
        if indicator.type == IndicatorType.HASH:
            return f"api/axon/hash/pivots/{value}{suffix}", {}
        return f"api/axon/string/pivots2{suffix}", {"string": indicator.value}

    def _pivot_params(
        self,
        limit: Optional[int],
        first_seen: Optional[DateLike],
        last_seen: Optional[DateLike],
        lookback: Optional[int],
        annotate: Optional[bool],
        wildcard: Optional[bool],
    ) -> Dict[str, Any]:
        from .client import _normalize_timestamp  # client imports this module

        params: Dict[str, Any] = {}
        if limit is not None:
            params["limit"] = int(limit)
        if lookback is not None:
            params["lookback"] = int(lookback)
        else:
            for name, value in (("first_seen", first_seen), ("last_seen", last_seen)):
                normalized = _normalize_timestamp(value)
                if normalized is not None:
                    params[name] = normalized
        if annotate is not None:
            params["annotate"] = "intel" if annotate else annotate
        if wildcard is not None:
            params["wildcard"] = wildcard
        return params

    @staticmethod
    def _build_pivot_result_set(payload: Mapping[str, Any], indicator: Indicator) -> ResultSet:
        records_data = payload.get("records") or {}
        records: List[PivotRecord] = []
        if isinstance(records_data, Mapping):
            for record_type, items in records_data.items():
                for item in items or []:
                    if isinstance(item, Mapping):
                        records.append(PivotRecord.from_api(record_type, item,
                                                            query_indicator_type=indicator.type))
        records_returned = payload.get("records_returned")
        return ResultSet(
            records=records,
            metadata={
                "query_key": payload.get("query_key", indicator.value),
                "query_opts": payload.get("query_opts", {}),
                "status": payload.get("status"),
                "records_returned": int(records_returned if records_returned is not None else len(records)),
                "limited": bool(payload.get("limited", False)),
                "raw": dict(payload),
            },
        )
