"""OSINT history and bulk OSINT context, mixed into :class:`validin.Client`."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import date, datetime
from ipaddress import ip_address
from typing import Any, Dict, List, Mapping, Optional, Union

from .annotation_record import AnnotationRecord
from .enriched_indicator import EnrichedIndicator
from .indicator import Indicator, IndicatorType
from .osint_record import OsintRecord
from .result_set import ResultSet

DateLike = Union[str, int, float, datetime, date]

# Indicators sent per bulk context request. The portal documents no cap; this
# keeps request bodies and response times modest.
OSINT_CONTEXT_BATCH_SIZE = 1000

# Request body field and response group for each indicator kind.
_CONTEXT_GROUPS = {"domain": "domains", "ip4": "ipv4_addresses", "ip6": "ipv6_addresses"}


class OsintMixin:
    """Open-source intelligence: the lists and feeds an indicator appeared on."""

    def osint_history(
        self,
        indicator: Union[Indicator, str, Sequence[Union[Indicator, str]]],
        *,
        limit: Optional[int] = None,
        first_seen: Optional[DateLike] = None,
        last_seen: Optional[DateLike] = None,
        lookback: Optional[int] = None,
        wildcard: Optional[bool] = None,
    ) -> ResultSet:
        """Open-source lists and feeds (block lists, popularity lists, cloud IP
        ranges...) that included a domain, IP or CIDR, with when it was seen there.

        ``wildcard`` (domains) includes subdomains. Public suffixes such as
        ``co.uk`` are refused by the API. Returns :class:`OsintRecord` objects.
        """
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
        if wildcard is not None:
            params["wildcard"] = wildcard

        def run(indicator_obj: Indicator) -> ResultSet:
            if indicator_obj.type == IndicatorType.DOMAIN:
                path = f"api/axon/domain/osint/history/{indicator_obj.value}"
            elif indicator_obj.type in (IndicatorType.IP, IndicatorType.CIDR):
                path = f"api/axon/ip/osint/history/{indicator_obj.value}"
            else:
                raise ValueError("osint_history supports domain, ip, or cidr indicators")
            payload = self._get(path, params=params or None)
            items = (payload.get("records") or {}).get("osint") or []
            records = [OsintRecord.from_api(item, query_indicator_type=indicator_obj.type)
                       for item in items if isinstance(item, Mapping)]
            return ResultSet(records=records, metadata={
                "query_key": payload.get("query_key", indicator_obj.value),
                "query_opts": payload.get("query_opts", {}),
                "status": payload.get("status"),
                "records_returned": len(records),
                "limited": bool(payload.get("limited", False)),
                "raw": dict(payload),
            })

        if isinstance(indicator, Sequence) and not isinstance(indicator, (str, bytes, Indicator)):
            return self._run_bulk_query(indicator, run)
        return run(self._coerce_indicator(indicator))

    def osint_context(
        self,
        indicators: Union[Indicator, str, Sequence[Union[Indicator, str]]],
    ) -> ResultSet:
        """Reputation annotations for many domains and IPs in a few requests.

        Returns one :class:`EnrichedIndicator` per distinct indicator, in input
        order, with ``annotations`` and ``reasons`` filled in. Unlike
        :meth:`enrich`, there is no overall ``score`` or ``verdict`` (both are
        ``None``). Indicators are sent {batch} per request; other indicator
        types are reported in ``errors`` rather than sent. Needs the bulk role.
        """
        items = [indicators] if isinstance(indicators, (str, Indicator)) else list(indicators)

        ordered: List[tuple] = []  # (group, Indicator)
        seen = set()
        errors: List[dict] = []
        for item in items:
            try:
                indicator_obj = self._coerce_indicator(item)
            except ValueError as exc:
                errors.append({"indicator": str(item), "code": "invalid_indicator",
                               "status": None, "message": str(exc)})
                continue
            if indicator_obj.type == IndicatorType.DOMAIN:
                group = "domains"
            elif indicator_obj.type == IndicatorType.IP:
                group = "ipv6_addresses" if ip_address(indicator_obj.value).version == 6 else "ipv4_addresses"
            else:
                errors.append({"indicator": indicator_obj.value, "code": "unsupported_indicator", "status": None,
                               "message": f"{indicator_obj.type.value} indicators are not supported here "
                                          "(accepted: domain, ip)"})
                continue
            marker = (group, indicator_obj.value)
            if marker not in seen:
                seen.add(marker)
                ordered.append((group, indicator_obj))

        annotations: Dict[tuple, list] = {}
        batches = 0
        last_started: Optional[float] = None
        for start in range(0, len(ordered), OSINT_CONTEXT_BATCH_SIZE):
            batch = ordered[start:start + OSINT_CONTEXT_BATCH_SIZE]
            body: Dict[str, List[str]] = {group: [] for group in _CONTEXT_GROUPS.values()}
            for group, indicator_obj in batch:
                body[group].append(indicator_obj.value)
            payload, last_started = self._run_bulk_attempts(
                lambda: self._post("api/axon/bulk/osint/context", data=body), last_started)
            batches += 1
            for group, by_key in ((payload.get("records") or {}).items()):
                if not isinstance(by_key, Mapping):
                    continue
                for key, rows in by_key.items():
                    annotations[(group, str(key))] = [row for row in (rows or []) if isinstance(row, Mapping)]

        records = []
        for group, indicator_obj in ordered:
            rows = annotations.get((group, indicator_obj.value), [])
            records.append(EnrichedIndicator(
                value=indicator_obj.value,
                type=indicator_obj.type,
                annotations=tuple(AnnotationRecord.from_api(row, query_indicator_type=indicator_obj.type)
                                  for row in rows),
                raw={"annotations": rows},
                record_type="OSINT_CONTEXT",
            ))
        return ResultSet(records=records, metadata={
            "query_key": None,
            "requested": [indicator_obj.value for _, indicator_obj in ordered],
            "requests": batches,
            "records_returned": len(records),
            "errors": errors,
        })

    osint_context.__doc__ = osint_context.__doc__.replace("{batch}", str(OSINT_CONTEXT_BATCH_SIZE))
