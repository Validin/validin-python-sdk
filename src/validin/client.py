"""Minimal Validin API client for history, certificates, and enrichment."""

from __future__ import annotations

import os
import re
from collections.abc import Callable, Sequence
from datetime import date, datetime, time, timezone
from typing import Any, Dict, Iterable, List, Mapping, Optional, Pattern, Union
from urllib.parse import urljoin

import requests

from . import _clock as time_module
from .annotation_record import AnnotationRecord
from .certificate_record import CertificateRecord
from .content import CONTENT_KINDS, Content
from .enriched_indicator import EnrichedIndicator
from .dns_record import DNSRecord
from .errors import ApiError, AuthError, api_error
from .host_response_record import HostResponse, HostResponseRecord
from .indicator import Indicator, IndicatorType
from .lookalike_record import LookalikeRecord
from .open_directories_api import OpenDirectoriesMixin
from .bulk_api import BulkMixin
from .osint_api import OsintMixin
from .pivots_api import PivotsMixin
from .projects_api import ProjectsMixin
from .registration import normalize_registration_field
from .threats_api import ThreatsMixin
from .registration_record import RegistrationRecord
from .result_set import ResultSet
from .scan import ScanJob
from .scan_record import ScanRecord
from .subdomain_record import SubdomainRecord
from .yara_match_record import YaraMatchRecord

DEFAULT_BASE_URL = "https://app.validin.com"
MAX_BULK_QUERIES_PER_SECOND = 5
_BULK_QUERY_INTERVAL_SECONDS = 1.0 / MAX_BULK_QUERIES_PER_SECOND
DEFAULT_BULK_MAX_RETRIES = 2
DEFAULT_BULK_RETRY_BACKOFF_SECONDS = 0.5
DEFAULT_BULK_RETRY_STATUS_CODES = frozenset({408, 425, 429, 500, 502, 503, 504})
DEFAULT_YARA_MATCHES_PAGE_SIZE = 1000
# Domains accepted per submission request (the portal uses only the first 10,000).
MAX_SUBMITTED_DOMAINS = 10_000
# Failures that would hit every query in a batch, so a bulk run stops on them.
_BULK_FATAL_STATUS_CODES = frozenset({401, 429})


def _normalize_timestamp(value: Optional[Union[str, int, float, datetime, date]]) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, date):
        return datetime.combine(value, time.min).isoformat()
    if isinstance(value, (int, float)):
        return str(int(value))
    return str(value)


def _normalize_date_filter(value: Optional[Union[str, int, float, datetime, date]]) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.date().isoformat()
    if isinstance(value, date):
        return value.isoformat()
    text = str(value).strip()
    return text or None


def _is_bulk(value: Any) -> bool:
    return isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray, Indicator))


def _ensure_scheme(url: str) -> str:
    if not url.startswith(("http://", "https://")):
        return f"https://{url}"
    return url


def _normalize_string_wildcard(
    indicator: Indicator,
    wildcard: Optional[bool],
) -> tuple[Indicator, Optional[bool]]:
    if indicator.type != IndicatorType.STRING or not indicator.value.endswith("*"):
        return indicator, wildcard

    normalized_value = indicator.value[:-1]
    if not normalized_value:
        raise ValueError("String wildcard queries must include a non-empty prefix before '*'")

    return Indicator(normalized_value, IndicatorType.STRING), True


class Client(ProjectsMixin, OpenDirectoriesMixin, BulkMixin, PivotsMixin, OsintMixin, ThreatsMixin):
    """Small Validin client focused on core query and enrichment workflows."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        *,
        base_url: Optional[str] = None,
        session: Optional[requests.Session] = None,
        timeout: float = 60.0,
        bulk_max_retries: int = DEFAULT_BULK_MAX_RETRIES,
        bulk_retry_backoff_seconds: float = DEFAULT_BULK_RETRY_BACKOFF_SECONDS,
        bulk_retry_status_codes: Optional[Iterable[int]] = None,
    ) -> None:
        resolved_key = api_key or os.getenv("VALIDIN_API_KEY")
        if not resolved_key:
            raise ValueError("api_key is required")
        if bulk_max_retries < 0:
            raise ValueError("bulk_max_retries must be >= 0")
        if bulk_retry_backoff_seconds < 0:
            raise ValueError("bulk_retry_backoff_seconds must be >= 0")

        resolved_base = base_url or os.getenv("VALIDIN_BASE_URL") or DEFAULT_BASE_URL
        self.base_url = _ensure_scheme(resolved_base).rstrip("/") + "/"
        self.timeout = timeout
        self.bulk_max_retries = int(bulk_max_retries)
        self.bulk_retry_backoff_seconds = float(bulk_retry_backoff_seconds)
        self.bulk_retry_status_codes = frozenset(
            int(code)
            for code in (bulk_retry_status_codes or DEFAULT_BULK_RETRY_STATUS_CODES)
        )
        self.session = session or requests.Session()
        self.session.headers.update(
            {
                "Accept": "application/json",
                "Authorization": f"Bearer {resolved_key}",
            }
        )

    def dns_history(
        self,
        indicator: Union[Indicator, str, Sequence[Union[Indicator, str]]],
        *,
        limit: Optional[int] = None,
        first_seen: Optional[Union[str, int, float, datetime, date]] = None,
        last_seen: Optional[Union[str, int, float, datetime, date]] = None,
        lookback: Optional[int] = None,
        annotate: Optional[bool] = None,
        wildcard: Optional[bool] = None,
        categories_include: Optional[Iterable[str]] = None,
        exclude_nx: Optional[bool] = None,
    ) -> ResultSet:
        if _is_bulk(indicator):
            return self._run_bulk_query(
                indicator,
                lambda item: self._dns_history_single(
                    item,
                    limit=limit,
                    first_seen=first_seen,
                    last_seen=last_seen,
                    lookback=lookback,
                    annotate=annotate,
                    wildcard=wildcard,
                    categories_include=categories_include,
                    exclude_nx=exclude_nx,
                ),
            )

        return self._dns_history_single(
            indicator,
            limit=limit,
            first_seen=first_seen,
            last_seen=last_seen,
            lookback=lookback,
            annotate=annotate,
            wildcard=wildcard,
            categories_include=categories_include,
            exclude_nx=exclude_nx,
        )

    def _dns_history_single(
        self,
        indicator: Union[Indicator, str],
        *,
        limit: Optional[int] = None,
        first_seen: Optional[Union[str, int, float, datetime, date]] = None,
        last_seen: Optional[Union[str, int, float, datetime, date]] = None,
        lookback: Optional[int] = None,
        annotate: Optional[bool] = None,
        wildcard: Optional[bool] = None,
        categories_include: Optional[Iterable[str]] = None,
        exclude_nx: Optional[bool] = None,
    ) -> ResultSet:
        indicator_obj, wildcard = self._coerce_dns_like_indicator(indicator, wildcard=wildcard)
        params = self._build_dns_history_params(
            limit=limit,
            first_seen=first_seen,
            last_seen=last_seen,
            lookback=lookback,
            annotate=annotate,
            wildcard=wildcard,
            categories_include=categories_include,
            exclude_nx=exclude_nx,
            indicator=indicator_obj,
        )
        path = self._dns_history_path(indicator_obj)
        payload = self._get(path, params=params or None)
        return self._build_dns_result_set(payload, indicator_obj)

    def extra_history(
        self,
        indicator: Union[Indicator, str, Sequence[Union[Indicator, str]]],
        *,
        limit: Optional[int] = None,
        first_seen: Optional[Union[str, int, float, datetime, date]] = None,
        last_seen: Optional[Union[str, int, float, datetime, date]] = None,
        lookback: Optional[int] = None,
        annotate: Optional[bool] = None,
        wildcard: Optional[bool] = None,
        categories_include: Optional[Iterable[str]] = None,
        exclude_nx: Optional[bool] = None,
    ) -> ResultSet:
        if _is_bulk(indicator):
            return self._run_bulk_query(
                indicator,
                lambda item: self._extra_history_single(
                    item,
                    limit=limit,
                    first_seen=first_seen,
                    last_seen=last_seen,
                    lookback=lookback,
                    annotate=annotate,
                    wildcard=wildcard,
                    categories_include=categories_include,
                    exclude_nx=exclude_nx,
                ),
            )

        return self._extra_history_single(
            indicator,
            limit=limit,
            first_seen=first_seen,
            last_seen=last_seen,
            lookback=lookback,
            annotate=annotate,
            wildcard=wildcard,
            categories_include=categories_include,
            exclude_nx=exclude_nx,
        )

    def _extra_history_single(
        self,
        indicator: Union[Indicator, str],
        *,
        limit: Optional[int] = None,
        first_seen: Optional[Union[str, int, float, datetime, date]] = None,
        last_seen: Optional[Union[str, int, float, datetime, date]] = None,
        lookback: Optional[int] = None,
        annotate: Optional[bool] = None,
        wildcard: Optional[bool] = None,
        categories_include: Optional[Iterable[str]] = None,
        exclude_nx: Optional[bool] = None,
    ) -> ResultSet:
        indicator_obj, wildcard = self._coerce_dns_like_indicator(indicator, wildcard=wildcard)
        params = self._build_dns_history_params(
            limit=limit,
            first_seen=first_seen,
            last_seen=last_seen,
            lookback=lookback,
            annotate=annotate,
            wildcard=wildcard,
            categories_include=categories_include,
            exclude_nx=exclude_nx,
            indicator=indicator_obj,
        )
        path = self._extra_history_path(indicator_obj)
        payload = self._get(path, params=params or None)
        return self._build_dns_result_set(payload, indicator_obj)

    def host_responses(
        self,
        indicator: Union[Indicator, str, Sequence[Union[Indicator, str]]],
        *,
        limit: Optional[int] = None,
        lookback: Optional[int] = None,
        first_seen: Optional[Union[str, int, float, datetime, date]] = None,
        last_seen: Optional[Union[str, int, float, datetime, date]] = None,
        annotate: Optional[bool] = None,
    ) -> ResultSet:
        """HTTP(S) responses crawled for a domain, IP, CIDR, or content hash.

        The portal searches the last 90 days unless ``lookback`` or
        ``first_seen`` is given. Rows aren't returned in date order, so
        ``limit`` keeps an arbitrary subset of the matches.
        """
        window = dict(limit=limit, lookback=lookback, first_seen=first_seen,
                      last_seen=last_seen, annotate=annotate)
        if _is_bulk(indicator):
            return self._run_bulk_query(
                indicator,
                lambda item: self._host_responses_single(item, **window),
            )

        return self._host_responses_single(self._coerce_indicator(indicator), **window)

    def _host_responses_single(
        self,
        indicator_obj: Indicator,
        *,
        limit: Optional[int] = None,
        lookback: Optional[int] = None,
        first_seen: Optional[Union[str, int, float, datetime, date]] = None,
        last_seen: Optional[Union[str, int, float, datetime, date]] = None,
        annotate: Optional[bool] = None,
    ) -> ResultSet:
        params = self._build_host_responses_params(
            limit=limit,
            lookback=lookback,
            first_seen=first_seen,
            last_seen=last_seen,
            annotate=annotate,
            indicator=indicator_obj,
        )
        path = self._host_responses_path(indicator_obj)
        payload = self._get(path, params=params or None)
        return self._build_host_response_result_set(payload, indicator_obj)

    def enrich(
        self,
        indicator: Union[Indicator, str, Sequence[Union[Indicator, str]]],
    ) -> ResultSet:
        return self._reputation(indicator, "enrich")

    def reputation(
        self,
        indicator: Union[Indicator, str, Sequence[Union[Indicator, str]]],
    ) -> ResultSet:
        return self._reputation(indicator, "reputation")

    def _reputation(self, indicator, method: str) -> ResultSet:
        """enrich() and reputation() are one endpoint; ``method`` names the one called in errors."""
        if _is_bulk(indicator):
            return self._run_bulk_query(
                indicator,
                lambda item: self._reputation_single(item, method),
            )
        return self._reputation_single(self._coerce_indicator(indicator), method)

    def _reputation_single(self, indicator_obj: Indicator, method: str = "reputation") -> ResultSet:
        path = self._reputation_path(indicator_obj, method)
        payload = self._get(path)
        return self._build_reputation_result_set(payload, indicator_obj)

    def lookalikes(
        self,
        target: Union[str, Indicator, Pattern[str]],
        *,
        exclude: Optional[Union[str, Iterable[str]]] = None,
        limit: Optional[int] = None,
        lookback: Optional[int] = None,
        depth: Optional[str] = None,
        similarity: Optional[int] = None,
    ) -> ResultSet:
        params: Dict[str, Any] = {}

        exclude_value = self._normalize_csv_arg(exclude)
        if exclude_value:
            params["exclude"] = exclude_value

        if depth is not None:
            depth_value = str(depth).strip().lower()
            if depth_value not in {"labels", "subdomains", "fqdns"}:
                raise ValueError("depth must be one of 'labels', 'subdomains', or 'fqdns'")
            params["depth"] = depth_value

        if limit is not None:
            params["limit"] = self._bounded_int(limit, 1, 250, "limit")
        if lookback is not None:
            params["lookback"] = self._bounded_int(lookback, 1, 90, "lookback")

        regex_value, domain_value = self._parse_lookalike_target(target)
        if regex_value is not None:
            if similarity is not None:
                raise ValueError("similarity is not supported for regex lookups")
            params["regex"] = regex_value
            path = "api/lookalike/regex"
            query_key = regex_value
        else:
            if similarity is not None:
                params["similarity"] = self._bounded_int(similarity, 0, 4, "similarity")
            path = f"api/lookalike/domain/{domain_value}"
            query_key = domain_value

        payload = self._get(path, params=params or None)
        return self._build_lookalike_result_set(payload, query_key=query_key)

    def certificates(
        self,
        indicator: Union[Indicator, str],
        *,
        wildcard: Optional[bool] = None,
        limit: Optional[int] = None,
        first_seen: Optional[Union[str, int, float, datetime, date]] = None,
        last_seen: Optional[Union[str, int, float, datetime, date]] = None,
        lookback: Optional[int] = None,
        time_format: Optional[str] = None,
    ) -> ResultSet:
        if _is_bulk(indicator):
            return self._run_bulk_query(
                indicator,
                lambda item: self._certificates_single(
                    item, wildcard=wildcard, limit=limit, first_seen=first_seen,
                    last_seen=last_seen, lookback=lookback, time_format=time_format,
                ),
            )

        return self._certificates_single(
            indicator,
            wildcard=wildcard,
            limit=limit,
            first_seen=first_seen,
            last_seen=last_seen,
            lookback=lookback,
            time_format=time_format,
        )

    def _certificates_single(
        self,
        indicator: Union[Indicator, str],
        *,
        wildcard: Optional[bool] = None,
        limit: Optional[int] = None,
        first_seen: Optional[Union[str, int, float, datetime, date]] = None,
        last_seen: Optional[Union[str, int, float, datetime, date]] = None,
        lookback: Optional[int] = None,
        time_format: Optional[str] = None,
    ) -> ResultSet:
        indicator_obj = self._coerce_indicator(indicator)
        if indicator_obj.type != IndicatorType.DOMAIN:
            raise ValueError("certificates only supports domain indicators")

        params = self._build_certificates_params(
            wildcard=wildcard,
            limit=limit,
            first_seen=first_seen,
            last_seen=last_seen,
            lookback=lookback,
            time_format=time_format,
        )
        payload = self._get(self._certificates_path(indicator_obj), params=params or None)
        return self._build_certificate_result_set(payload, indicator_obj)

    def ptr_history(
        self,
        indicator: Union[Indicator, str, Sequence[Union[Indicator, str]]],
        *,
        limit: Optional[int] = None,
        first_seen: Optional[Union[str, int, float, datetime, date]] = None,
        last_seen: Optional[Union[str, int, float, datetime, date]] = None,
        lookback: Optional[int] = None,
        annotate: Optional[bool] = None,
        wildcard: Optional[bool] = None,
        time_format: Optional[str] = None,
    ) -> ResultSet:
        if _is_bulk(indicator):
            return self._run_bulk_query(
                indicator,
                lambda item: self._ptr_history_single(
                    item,
                    limit=limit,
                    first_seen=first_seen,
                    last_seen=last_seen,
                    lookback=lookback,
                    annotate=annotate,
                    wildcard=wildcard,
                    time_format=time_format,
                ),
            )

        return self._ptr_history_single(
            indicator,
            limit=limit,
            first_seen=first_seen,
            last_seen=last_seen,
            lookback=lookback,
            annotate=annotate,
            wildcard=wildcard,
            time_format=time_format,
        )

    def _ptr_history_single(
        self,
        indicator: Union[Indicator, str],
        *,
        limit: Optional[int] = None,
        first_seen: Optional[Union[str, int, float, datetime, date]] = None,
        last_seen: Optional[Union[str, int, float, datetime, date]] = None,
        lookback: Optional[int] = None,
        annotate: Optional[bool] = None,
        wildcard: Optional[bool] = None,
        time_format: Optional[str] = None,
    ) -> ResultSet:
        indicator_obj = self._coerce_indicator(indicator)
        if indicator_obj.type not in {IndicatorType.DOMAIN, IndicatorType.IP, IndicatorType.CIDR}:
            raise ValueError("ptr_history only supports domain, ip, or cidr indicators")

        params = self._build_ptr_history_params(
            limit=limit,
            first_seen=first_seen,
            last_seen=last_seen,
            lookback=lookback,
            annotate=annotate,
            wildcard=wildcard,
            time_format=time_format,
            indicator=indicator_obj,
        )
        path = self._ptr_history_path(indicator_obj)
        payload = self._get(path, params=params or None)
        return self._build_dns_result_set(payload, indicator_obj)

    def start_scan(
        self,
        find: str,
        *,
        countries: Optional[Iterable[str]] = None,
        refer: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> ScanJob:
        target = str(find).strip()
        if not target:
            raise ValueError("find must not be empty")

        data: Dict[str, Any] = {"find": target}
        if countries is not None:
            normalized_countries = [str(country).strip() for country in countries if str(country).strip()]
            if normalized_countries:
                data["countries"] = normalized_countries
        if refer is not None:
            data["refer"] = str(refer)
        if user_agent is not None:
            data["user-agent"] = str(user_agent)

        payload = self._post("api/axon/live/scan/start", data=data)
        return ScanJob.from_payload(self, payload)

    def get_scan(self, scan_id: str) -> ScanJob:
        normalized_scan_id = str(scan_id).strip()
        if not normalized_scan_id:
            raise ValueError("scan_id must not be empty")

        payload = self._get(self._scan_results_path(normalized_scan_id))
        return ScanJob.from_payload(self, payload, fallback_scan_id=normalized_scan_id)

    def get_scan_crawl_results(self, scan_id: str) -> ResultSet:
        normalized_scan_id = str(scan_id).strip()
        if not normalized_scan_id:
            raise ValueError("scan_id must not be empty")

        payload = self._get(self._scan_crawl_results_path(normalized_scan_id))
        return self._build_scan_result_set(payload, scan_id=normalized_scan_id)

    def scan(
        self,
        find: str,
        *,
        countries: Optional[Iterable[str]] = None,
        refer: Optional[str] = None,
        user_agent: Optional[str] = None,
        wait: bool = True,
        poll_interval: float = 2.0,
        timeout: float = 120.0,
    ) -> Union[ScanJob, ResultSet]:
        job = self.start_scan(
            find,
            countries=countries,
            refer=refer,
            user_agent=user_agent,
        )
        if not wait:
            return job
        return job.wait(poll_interval=poll_interval, timeout=timeout).crawl_results()

    def get_lookalikes(
        self,
        target: Union[str, Indicator, Pattern[str]],
        *,
        exclude: Optional[Union[str, Iterable[str]]] = None,
        limit: Optional[int] = None,
        lookback: Optional[int] = None,
        depth: Optional[str] = None,
        similarity: Optional[int] = None,
    ) -> ResultSet:
        return self.lookalikes(
            target,
            exclude=exclude,
            limit=limit,
            lookback=lookback,
            depth=depth,
            similarity=similarity,
        )

    # -- submissions -------------------------------------------------------

    def submit_domains(self, domains: Union[str, Iterable[str]]) -> Dict[str, Any]:
        """Submit domains to join Validin's regular scanning. This can't be undone.

        Duplicates are dropped and values that aren't domain names are reported
        in ``invalid`` without being sent; the rest go up to
        10,000 per request. Returns ``{"requested", "valid", "accepted",
        "requests", "invalid"}``: ``accepted`` is what the API took (it
        skips names it can't scan, such as unknown TLDs), and ``requested``
        counts distinct inputs. Needs full API access.
        """
        values = [domains] if isinstance(domains, str) else list(domains)
        distinct = list(dict.fromkeys(str(v).strip().lower().rstrip(".") for v in values if str(v).strip()))
        valid: List[str] = []
        invalid: List[str] = []
        for value in distinct:
            try:
                indicator = Indicator.from_str(value)
            except ValueError:
                indicator = None
            if indicator is not None and indicator.type == IndicatorType.DOMAIN:
                valid.append(indicator.value)
            else:
                invalid.append(value)

        accepted = 0
        requests_made = 0
        for start in range(0, len(valid), MAX_SUBMITTED_DOMAINS):
            batch = valid[start:start + MAX_SUBMITTED_DOMAINS]
            requests_made += 1
            try:
                payload = self._post("api/axon/submissions/domains", data={"domains": batch})
            except ApiError as exc:
                # 403 "No Domains Submitted": the API found nothing it could scan in the batch.
                if exc.status_code == 403 and exc.message.lower().startswith("no domains submitted"):
                    continue
                raise
            count = payload.get("count")
            accepted += count if isinstance(count, int) else 0
        return {"requested": len(distinct), "valid": len(valid), "accepted": accepted,
                "requests": requests_made, "invalid": invalid}

    # -- utilities ---------------------------------------------------------

    def ping(self) -> Mapping[str, Any]:
        """Check that the endpoint is reachable and the API key is accepted."""
        return dict(self._get("api/ping"))

    def usage(self) -> Mapping[str, Any]:
        """Current API usage and remaining quota.

        Returns ``{"usage": {path: {"daily", "monthly"}}, "remaining":
        {"daily", "monthly", "next_daily_reset", "next_monthly_reset"}}``.
        """
        payload = dict(self._get("api/profile/usage"))
        payload.pop("query_opts", None)
        return payload

    def quota(self) -> Mapping[str, Any]:
        """API quota: what counted against it, the limit, and what is left.

        Returns ``{"daily": {"used", "limit", "remaining"}, "monthly": {...},
        "other_metered": {"daily", "monthly"}, "next_daily_reset",
        "next_monthly_reset"}`` (resets as aware UTC datetimes).

        ``used`` is ``limit - remaining``, so it matches whatever rule the
        portal applies (per-user overrides included). ``other_metered`` is
        metered usage that didn't count against this quota: YARA live
        tracking, project alerts, bulk searches. Note the portal caps daily
        ``remaining`` at the monthly remaining, so near the monthly limit
        daily ``used`` reads high.
        """
        payload = self._get("api/profile/usage/daily")
        limits = payload.get("quota") or {}
        remaining = payload.get("remaining") or {}
        totals = payload.get("total_usage") or {}
        result: Dict[str, Any] = {}
        other: Dict[str, Optional[int]] = {}
        for period in ("daily", "monthly"):
            limit, left = limits.get(period), remaining.get(period)
            used = limit - left if isinstance(limit, int) and isinstance(left, int) else None
            result[period] = {"used": used, "limit": limit, "remaining": left}
            total = totals.get(period)
            other[period] = max(total - used, 0) if isinstance(total, int) and used is not None else None
        result["other_metered"] = other
        for key in ("next_daily_reset", "next_monthly_reset"):
            value = remaining.get(key)
            result[key] = (datetime.fromtimestamp(value, tz=timezone.utc)
                           if isinstance(value, (int, float)) else None)
        return result

    # -- subdomains & advanced query ---------------------------------------

    def subdomains(
        self,
        domain: Union[Indicator, str, Sequence[Union[Indicator, str]]],
        *,
        limit: Optional[int] = None,
        annotate: Optional[bool] = None,
    ) -> ResultSet:
        """Known subdomains of a registered domain (``*.`` prefixes are dropped)."""
        def strip_wildcard(value):
            return value[2:] if isinstance(value, str) and value.startswith("*.") else value

        if _is_bulk(domain):
            return self._run_bulk_query(
                [strip_wildcard(item) for item in domain],
                lambda item: self._subdomains_single(item, limit=limit, annotate=annotate),
            )
        return self._subdomains_single(strip_wildcard(domain), limit=limit, annotate=annotate)

    def _subdomains_single(
        self,
        indicator: Union[Indicator, str],
        *,
        limit: Optional[int] = None,
        annotate: Optional[bool] = None,
    ) -> ResultSet:
        if isinstance(indicator, str):
            indicator = Indicator.from_str(indicator[2:] if indicator.startswith("*.") else indicator)
        if indicator.type != IndicatorType.DOMAIN:
            raise ValueError("subdomains requires a domain")
        params: Dict[str, Any] = {}
        if limit is not None:
            params["limit"] = int(limit)
        if annotate:
            params["annotate"] = "intel"
        payload = self._get(f"api/axon/domain/subdomains/{indicator.value}", params=params or None)

        records_payload = payload.get("records")
        records_data = (records_payload.get("subdomains") if isinstance(records_payload, Mapping) else None) or []
        records = [
            SubdomainRecord.from_api(item, domain=indicator)
            for item in records_data
            if isinstance(item, Mapping) and item.get("value")
        ]
        return ResultSet(records=records, metadata=self._result_metadata(payload, indicator.value, records))

    @staticmethod
    def _result_metadata(payload: Mapping[str, Any], query_key: str, records: Sequence[Any]) -> dict:
        return {
            "query_key": payload.get("query_key", query_key),
            "query_opts": payload.get("query_opts", {}),
            "status": payload.get("status"),
            "records_returned": len(records),
            "limited": bool(payload.get("limited", False)),
            "raw": dict(payload),
        }

    def registration_history(
        self,
        indicator: Union[Indicator, str, Sequence[Union[Indicator, str]]],
        *,
        limit: Optional[int] = None,
        first_seen: Optional[Union[str, int, float, datetime, date]] = None,
        last_seen: Optional[Union[str, int, float, datetime, date]] = None,
        lookback: Optional[int] = None,
        annotate: Optional[bool] = None,
        wildcard: Optional[bool] = None,
        include_fields: Optional[Iterable[str]] = None,
        field: Optional[str] = None,
    ) -> ResultSet:
        """WHOIS/RDAP registration history.

        A domain returns its registration snapshots. A string searches
        registration records for it: across all fields, or with ``field`` (e.g.
        ``"REGISTRANT_EMAIL"``, ``"REGISTRAR"``; see
        :data:`validin.REGISTRATION_FIELDS`) in that field only. With ``field``
        every value is searched as text, including ones that look like domains.
        """
        if _is_bulk(indicator):
            return self._run_bulk_query(
                indicator,
                lambda item: self._registration_history_single(
                    item,
                    limit=limit,
                    first_seen=first_seen,
                    last_seen=last_seen,
                    lookback=lookback,
                    annotate=annotate,
                    wildcard=wildcard,
                    include_fields=include_fields,
                    field=field,
                ),
            )

        return self._registration_history_single(
            indicator,
            limit=limit,
            first_seen=first_seen,
            last_seen=last_seen,
            lookback=lookback,
            annotate=annotate,
            wildcard=wildcard,
            include_fields=include_fields,
            field=field,
        )

    def get_registration_history(
        self,
        indicator: Union[Indicator, str, Sequence[Union[Indicator, str]]],
        *,
        limit: Optional[int] = None,
        first_seen: Optional[Union[str, int, float, datetime, date]] = None,
        last_seen: Optional[Union[str, int, float, datetime, date]] = None,
        lookback: Optional[int] = None,
        annotate: Optional[bool] = None,
        wildcard: Optional[bool] = None,
        include_fields: Optional[Iterable[str]] = None,
        field: Optional[str] = None,
    ) -> ResultSet:
        return self.registration_history(
            indicator,
            limit=limit,
            first_seen=first_seen,
            last_seen=last_seen,
            lookback=lookback,
            annotate=annotate,
            wildcard=wildcard,
            include_fields=include_fields,
            field=field,
        )

    def live_registration(
        self,
        indicator: Union[Indicator, str, Sequence[Union[Indicator, str]]],
        *,
        mode: str = "rdap",
        normalize: bool = True,
    ) -> ResultSet:
        """Run a live RDAP or WHOIS lookup for a domain, IP, or CIDR.

        Returns :class:`RegistrationRecord` objects like
        :meth:`registration_history`. With ``normalize=False`` the parsed
        fields are sparse and the registry's response is kept in each record's
        ``raw["rdap"]`` (JSON) or ``raw["whois"]`` (text).

        Domains are looked up at their registered domain (``a.b.example.com``
        queries ``example.com``). The API waits up to 30 seconds for the
        registry and caches results for 24 hours. Requires live-registration
        access; failures (including registry timeouts) raise :class:`ApiError`.
        """
        mode = str(mode).strip().lower()
        if mode not in {"rdap", "whois"}:
            raise ValueError("mode must be 'rdap' or 'whois'")

        def run(item: Union[Indicator, str]) -> ResultSet:
            indicator_obj = self._coerce_indicator(item)
            if indicator_obj.type == IndicatorType.DOMAIN:
                path = f"api/axon/domain/registration/live/{indicator_obj.value}"
            elif indicator_obj.type in self._IP_LIKE:
                path = f"api/axon/ip/registration/live/{indicator_obj.value}"
            else:
                raise ValueError("live_registration supports domain, ip, or cidr indicators")
            params = {"mode": mode, "normalize": "true" if normalize else "false"}
            payload = self._get(path, params=params)
            records = [
                RegistrationRecord.from_live(item, indicator=indicator_obj, mode=mode)
                for item in (payload.get("records") or [])
                if isinstance(item, Mapping)
            ]
            return ResultSet(
                records=records,
                metadata={
                    "query_key": payload.get("query_key", indicator_obj.value),
                    "query_opts": {"mode": mode, "normalize": normalize},
                    "status": payload.get("status"),
                    "records_returned": len(records),
                    "limited": False,
                    "raw": dict(payload),
                },
            )

        if _is_bulk(indicator):
            return self._run_bulk_query(indicator, run)
        return run(indicator)

    def fetch_content(
        self,
        indicator: Union[
            Indicator,
            str,
            HostResponse,
            Sequence[Union[Indicator, str, HostResponse]],
        ],
        *,
        kind: str = "html",
        date: Optional[Union[str, datetime, date]] = None,
        include_parsed: bool = True,
    ) -> Union[Content, ResultSet]:
        """Content behind a hash: a page body (``kind="html"``, SHA-1 body hash),
        a certificate (``"cert"``, SHA-1 fingerprint) or a favicon
        (``"favicon"``, MD5). ``date`` is a day the hash was observed. HTML
        comes with its plain ``text``, loaded ``resources`` and the hosts and
        IPs it references (``indicators``) unless ``include_parsed=False``.
        """
        kind = str(kind).strip().lower()
        if kind not in CONTENT_KINDS:
            raise ValueError(f"kind must be one of {', '.join(CONTENT_KINDS)}")
        day = _normalize_date_filter(date)

        def run(item):
            return self._fetch_content_single(item, kind=kind, date=day, include_parsed=include_parsed)

        if _is_bulk(indicator):
            return self._run_bulk_query(indicator, run, coerce=lambda item: self._coerce_content_hash(item, kind))
        return run(indicator)

    def _registration_history_single(
        self,
        indicator: Union[Indicator, str],
        *,
        limit: Optional[int] = None,
        first_seen: Optional[Union[str, int, float, datetime, date]] = None,
        last_seen: Optional[Union[str, int, float, datetime, date]] = None,
        lookback: Optional[int] = None,
        annotate: Optional[bool] = None,
        wildcard: Optional[bool] = None,
        include_fields: Optional[Iterable[str]] = None,
        field: Optional[str] = None,
    ) -> ResultSet:
        field_name = None
        if field is not None:
            field_name = normalize_registration_field(field)
            if isinstance(indicator, Indicator) and indicator.type not in {IndicatorType.DOMAIN, IndicatorType.STRING}:
                raise ValueError("registration_history with field searches text, "
                                 f"not {indicator.type.value} indicators")
            # A field search is always a text search, even for a value that looks
            # like a domain (a name server, an email domain).
            text = indicator.value if isinstance(indicator, Indicator) else str(indicator)
            indicator = Indicator(text, IndicatorType.STRING)
        indicator_obj, wildcard = self._coerce_dns_like_indicator(indicator, wildcard=wildcard)
        if indicator_obj.type not in {IndicatorType.DOMAIN, IndicatorType.STRING}:
            raise ValueError("registration_history only supports domain or string indicators")

        params = self._build_registration_history_params(
            limit=limit,
            first_seen=first_seen,
            last_seen=last_seen,
            lookback=lookback,
            annotate=annotate,
            wildcard=wildcard,
            include_fields=include_fields,
            indicator=indicator_obj,
        )
        if field_name:
            path = f"api/axon/string/registration/history2/{field_name}"
        else:
            path = self._registration_history_path(indicator_obj)
        payload = self._get(path, params=params or None)
        # A field search returns the domains whose registration matched, so
        # their keys are domains whatever the searched text looked like.
        return self._build_registration_result_set(
            payload, indicator_obj, key_type=IndicatorType.DOMAIN if field_name else None)

    def yara_matches(
        self,
        project_id: str,
        rule_id: str,
        *,
        page: Optional[int] = None,
        page_size: Optional[int] = None,
        include_html: bool = False,
        first_seen: Optional[Union[str, int, float, datetime, date]] = None,
        last_seen: Optional[Union[str, int, float, datetime, date]] = None,
        sort_by: Optional[str] = None,
        sort_order: Optional[str] = None,
    ) -> ResultSet:
        """Fetch matches for a project YARA rule.

        With no page/page_size, every page is fetched. Auto-paging defaults to
        match_time ascending so matches arriving mid-export don't shift pages.
        """
        project_id = str(project_id).strip()
        if not project_id:
            raise ValueError("project_id must not be empty")

        rule_id = str(rule_id).strip()
        if not rule_id:
            raise ValueError("rule_id must not be empty")

        if page is None and page_size is None:
            return self._yara_matches_all_pages(
                project_id,
                rule_id,
                include_html=include_html,
                first_seen=first_seen,
                last_seen=last_seen,
                sort_by=sort_by or "match_time",
                sort_order=sort_order or "asc",
            )

        if page is None or page_size is None:
            raise ValueError("page and page_size must be provided together or both omitted")

        page = int(page)
        if page < 0:
            raise ValueError("page must be >= 0")

        page_size = self._bounded_int(page_size, 1, DEFAULT_YARA_MATCHES_PAGE_SIZE, "page_size")

        payload = self._get(
            self._yara_matches_path(project_id, rule_id),
            params=self._build_yara_matches_params(
                page=page,
                page_size=page_size,
                include_html=include_html,
                first_seen=first_seen,
                last_seen=last_seen,
                sort_by=sort_by,
                sort_order=sort_order,
            ),
        )
        return self._build_yara_match_result_set(
            payload,
            project_id=project_id,
            rule_id=rule_id,
            auto_paginated=False,
            pages_fetched=1,
        )

    def get_project_yara_rule_matches(
        self,
        project_id: str,
        rule_id: str,
        *,
        page: Optional[int] = None,
        page_size: Optional[int] = None,
        include_html: bool = False,
        first_seen: Optional[Union[str, int, float, datetime, date]] = None,
        last_seen: Optional[Union[str, int, float, datetime, date]] = None,
        sort_by: Optional[str] = None,
        sort_order: Optional[str] = None,
    ) -> ResultSet:
        return self.yara_matches(
            project_id,
            rule_id,
            page=page,
            page_size=page_size,
            include_html=include_html,
            first_seen=first_seen,
            last_seen=last_seen,
            sort_by=sort_by,
            sort_order=sort_order,
        )

    def _run_bulk_query(
        self,
        indicators: Sequence[Union[Indicator, str]],
        executor: Callable[[Any], Any],
        *,
        coerce: Optional[Callable[[Any], Any]] = None,
    ) -> ResultSet:
        """Run ``executor`` per indicator, collecting per-indicator failures.

        Failures that only concern one indicator (not found, rejected, bad
        input) land in ``metadata["errors"]`` and the batch continues.
        Authentication and rate-limit failures still raise: every remaining
        query would fail the same way.
        """
        child_sets = []
        requested = []
        errors: List[dict] = []
        last_query_started_at: Optional[float] = None

        for item in indicators:
            try:
                indicator_obj = (coerce or self._coerce_indicator)(item)
            except ValueError as exc:
                errors.append({"indicator": str(item), "code": "invalid_indicator",
                               "status": None, "message": str(exc)})
                continue

            try:
                child_set, last_query_started_at = self._run_bulk_attempts(
                    lambda: executor(indicator_obj),
                    last_query_started_at,
                )
            except ApiError as exc:
                if isinstance(exc, AuthError) or exc.status_code in _BULK_FATAL_STATUS_CODES:
                    raise
                exc.indicator = str(indicator_obj)
                errors.append(exc.to_dict())
                continue
            child_sets.append(child_set)
            requested.append(str(indicator_obj))

        return ResultSet(
            records=child_sets,
            metadata={
                "bulk": True,
                "requested": requested,
                "errors": errors,
                "max_queries_per_second": MAX_BULK_QUERIES_PER_SECOND,
                "bulk_max_retries": self.bulk_max_retries,
                "bulk_retry_backoff_seconds": self.bulk_retry_backoff_seconds,
            },
        )

    def _fetch_content_single(
        self,
        indicator: Union[Indicator, str, HostResponse],
        *,
        kind: str = "html",
        date: Optional[str] = None,
        include_parsed: bool = True,
    ) -> Content:
        content_hash = self._coerce_content_hash(indicator, kind)
        path = f"api/axon/hash/content/{kind if kind != 'cert' else 'certificate'}/{CONTENT_KINDS[kind]}/{content_hash}"
        params: Dict[str, Any] = {}
        if date:
            params["date"] = date
        if kind == "html" and include_parsed:
            params["include_parsed"] = "true"
        payload = self._get(path, params=params or None)
        return Content.from_payload(payload, kind=kind)

    def _run_bulk_attempts(
        self,
        executor: Callable[[], Any],
        last_query_started_at: Optional[float],
    ) -> tuple[Any, float]:
        """Run ``executor`` at most 5/s, retrying transient failures with backoff."""
        attempts = 0

        while True:
            if last_query_started_at is not None:
                remaining = (last_query_started_at + _BULK_QUERY_INTERVAL_SECONDS) - time_module.monotonic()
                if remaining > 0:
                    time_module.sleep(remaining)
            last_query_started_at = time_module.monotonic()
            try:
                return executor(), last_query_started_at
            except (ApiError, requests.RequestException) as exc:
                attempts += 1
                if not self._should_retry_bulk_exception(exc, attempts):
                    raise
                backoff_seconds = self.bulk_retry_backoff_seconds * (2 ** (attempts - 1))
                if backoff_seconds > 0:
                    time_module.sleep(backoff_seconds)

    def _should_retry_bulk_exception(self, exc: Exception, attempts: int) -> bool:
        if attempts > self.bulk_max_retries:
            return False
        if isinstance(exc, ApiError):
            return exc.status_code in self.bulk_retry_status_codes
        return isinstance(exc, requests.RequestException)

    def _coerce_indicator(self, value: Union[Indicator, str]) -> Indicator:
        if isinstance(value, Indicator):
            return value
        return Indicator.from_str(str(value))

    def _coerce_dns_like_indicator(
        self,
        value: Union[Indicator, str],
        *,
        wildcard: Optional[bool],
    ) -> tuple[Indicator, Optional[bool]]:
        indicator = self._coerce_indicator(value)
        return _normalize_string_wildcard(indicator, wildcard)

    def _coerce_content_hash(self, value: Union[Indicator, str, HostResponse], kind: str = "html") -> str:
        if isinstance(value, HostResponse):
            text = value.favicon_hash if kind == "favicon" else value.body_hash
            if not text:
                field_name = "favicon_hash" if kind == "favicon" else "body_hash"
                raise ValueError(f"HostResponse must include {field_name} to fetch {kind} content")
        elif isinstance(value, Indicator):
            if value.type not in (IndicatorType.HASH, IndicatorType.STRING):
                raise ValueError("fetch_content requires a hash indicator")
            text = value.value
        else:
            text = str(value).strip()
        if not text:
            raise ValueError("Content hash must not be empty")
        length = 32 if CONTENT_KINDS.get(kind) == "md5" else 40
        if not re.fullmatch(rf"[0-9a-fA-F]{{{length}}}", text):
            algorithm = CONTENT_KINDS.get(kind, "sha1").upper().replace("SHA1", "SHA-1")
            raise ValueError(f"{kind} content is looked up by {algorithm} ({length} hex characters); got {text!r}")
        return text.lower()

    def _parse_lookalike_target(
        self,
        target: Union[str, Indicator, Pattern[str]],
    ) -> tuple[Optional[str], str]:
        if isinstance(target, re.Pattern):
            pattern = target.pattern.strip()
            if not pattern:
                raise ValueError("Regex pattern must not be empty")
            return pattern, ""

        if isinstance(target, Indicator):
            if target.type != IndicatorType.DOMAIN:
                raise ValueError("lookalikes only supports domain indicators or regex targets")
            return None, target.value

        text = str(target).strip()
        if not text:
            raise ValueError("target must not be empty")

        if len(text) >= 2 and text.startswith("/") and text.endswith("/"):
            pattern = text[1:-1]
            if not pattern:
                raise ValueError("Regex pattern must not be empty")
            return pattern, ""

        indicator = Indicator.from_str(text)
        if indicator.type != IndicatorType.DOMAIN:
            raise ValueError("lookalikes string targets must be a domain or slash-delimited regex")
        return None, indicator.value

    # IP and CIDR indicators share a route family: a CIDR value such as
    # 203.0.113.0/24 fills the /:ip/:cidr form of the same path.
    _IP_LIKE = (IndicatorType.IP, IndicatorType.CIDR)

    def _dns_history_path(self, indicator: Indicator) -> str:
        if indicator.type == IndicatorType.DOMAIN:
            return f"api/axon/domain/dns/history/{indicator.value}"
        if indicator.type in self._IP_LIKE:
            return f"api/axon/ip/dns/history/{indicator.value}"
        return "api/axon/string/dns/history"

    def _host_responses_path(self, indicator: Indicator) -> str:
        if indicator.type == IndicatorType.DOMAIN:
            return f"api/axon/domain/crawl/history/{indicator.value}"
        if indicator.type in self._IP_LIKE:
            return f"api/axon/ip/crawl/history/{indicator.value}"
        if indicator.type == IndicatorType.HASH:
            return f"api/axon/hash/crawl/history/{indicator.value}"
        raise ValueError(
            "host_responses supports domain, ip, cidr, or hash indicators"
        )

    def _reputation_path(self, indicator: Indicator, method: str = "reputation") -> str:
        if indicator.type == IndicatorType.DOMAIN:
            return f"api/axon/domain/reputation/quick/{indicator.value}"
        if indicator.type == IndicatorType.IP:
            return f"api/axon/ip/reputation/quick/{indicator.value}"
        raise ValueError(f"{method} only supports domain or ip indicators")

    def _extra_history_path(self, indicator: Indicator) -> str:
        if indicator.type == IndicatorType.DOMAIN:
            return f"api/axon/domain/dns/extra/{indicator.value}"
        if indicator.type in self._IP_LIKE:
            return f"api/axon/ip/dns/extra/{indicator.value}"
        return "api/axon/string/dns/extra2"

    def _registration_history_path(self, indicator: Indicator) -> str:
        if indicator.type == IndicatorType.DOMAIN:
            return f"api/axon/domain/registration/history/{indicator.value}"
        return "api/axon/string/registration/history2"

    @staticmethod
    def _certificates_path(indicator: Indicator) -> str:
        return f"api/axon/domain/certificates/{indicator.value}"

    @classmethod
    def _ptr_history_path(cls, indicator: Indicator) -> str:
        if indicator.type == IndicatorType.DOMAIN:
            return f"api/axon/domain/dns/hostname/{indicator.value}"
        if indicator.type in cls._IP_LIKE:
            return f"api/axon/ip/dns/hostname/{indicator.value}"
        raise ValueError("ptr_history only supports domain, ip, or cidr indicators")

    @staticmethod
    def _scan_results_path(scan_id: str) -> str:
        return f"api/axon/live/scan/results/{scan_id}"

    @staticmethod
    def _scan_crawl_results_path(scan_id: str) -> str:
        return f"api/axon/live/scan/results/{scan_id}/crawl"

    @staticmethod
    def _yara_matches_path(project_id: str, rule_id: str) -> str:
        return f"api/project/{project_id}/yara/rules/{rule_id}/matches"

    def _build_dns_history_params(
        self,
        *,
        limit: Optional[int],
        first_seen: Optional[Union[str, int, float, datetime, date]],
        last_seen: Optional[Union[str, int, float, datetime, date]],
        lookback: Optional[int],
        annotate: Optional[bool],
        wildcard: Optional[bool],
        categories_include: Optional[Iterable[str]],
        exclude_nx: Optional[bool],
        indicator: Indicator,
    ) -> Dict[str, Any]:
        params: Dict[str, Any] = {}
        if limit is not None:
            params["limit"] = int(limit)
        if lookback is not None:
            params["lookback"] = int(lookback)
        else:
            normalized_first_seen = _normalize_timestamp(first_seen)
            normalized_last_seen = _normalize_timestamp(last_seen)
            if normalized_first_seen is not None:
                params["first_seen"] = normalized_first_seen
            if normalized_last_seen is not None:
                params["last_seen"] = normalized_last_seen

        if annotate is not None:
            params["annotate"] = "intel" if annotate else annotate
        if wildcard is not None:
            params["wildcard"] = wildcard
        if exclude_nx is not None:
            params["exclude_nx"] = exclude_nx
        if categories_include:
            if isinstance(categories_include, str):
                categories_include = categories_include.split(",")
            # Record type names are upper case; accept any case.
            values = [str(item).strip().upper() for item in categories_include if str(item).strip()]
            if values:
                params["categories_include"] = ",".join(dict.fromkeys(values))
        if indicator.type == IndicatorType.STRING:
            params["string"] = indicator.value
        return params

    def _build_host_responses_params(
        self,
        *,
        limit: Optional[int],
        lookback: Optional[int],
        annotate: Optional[bool],
        indicator: Indicator,
        first_seen: Optional[Union[str, int, float, datetime, date]] = None,
        last_seen: Optional[Union[str, int, float, datetime, date]] = None,
    ) -> Dict[str, Any]:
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
        if indicator.type == IndicatorType.STRING:
            params["string"] = indicator.value
        return params

    def _build_registration_history_params(
        self,
        *,
        limit: Optional[int],
        first_seen: Optional[Union[str, int, float, datetime, date]],
        last_seen: Optional[Union[str, int, float, datetime, date]],
        lookback: Optional[int],
        annotate: Optional[bool],
        wildcard: Optional[bool],
        include_fields: Optional[Iterable[str]],
        indicator: Indicator,
    ) -> Dict[str, Any]:
        params: Dict[str, Any] = {}
        if limit is not None:
            params["limit"] = int(limit)
        if lookback is not None:
            params["lookback"] = int(lookback)
        else:
            normalized_first_seen = _normalize_timestamp(first_seen)
            normalized_last_seen = _normalize_timestamp(last_seen)
            if normalized_first_seen is not None:
                params["first_seen"] = normalized_first_seen
            if normalized_last_seen is not None:
                params["last_seen"] = normalized_last_seen

        if annotate is not None:
            params["annotate"] = "intel" if annotate else annotate
        if wildcard is not None:
            params["wildcard"] = wildcard
        if include_fields:
            values = [item.strip() for item in include_fields if str(item).strip()]
            if values:
                params["include_fields"] = ",".join(values)
        if indicator.type == IndicatorType.STRING:
            params["string"] = indicator.value
        return params

    def _build_certificates_params(
        self,
        *,
        wildcard: Optional[bool],
        limit: Optional[int],
        first_seen: Optional[Union[str, int, float, datetime, date]],
        last_seen: Optional[Union[str, int, float, datetime, date]],
        lookback: Optional[int],
        time_format: Optional[str],
    ) -> Dict[str, Any]:
        params: Dict[str, Any] = {}
        if wildcard is not None:
            params["wildcard"] = wildcard
        if limit is not None:
            params["limit"] = self._bounded_int(limit, 1, 20000, "limit")
        if lookback is not None:
            params["lookback"] = int(lookback)
            if params["lookback"] < 1:
                raise ValueError("lookback must be >= 1")
        else:
            normalized_first_seen = _normalize_date_filter(first_seen)
            normalized_last_seen = _normalize_date_filter(last_seen)
            if normalized_first_seen is not None:
                params["first_seen"] = normalized_first_seen
            if normalized_last_seen is not None:
                params["last_seen"] = normalized_last_seen

        if time_format is not None:
            normalized_time_format = str(time_format).strip().lower()
            if normalized_time_format not in {"unix", "iso"}:
                raise ValueError("time_format must be 'unix' or 'iso'")
            params["time_format"] = normalized_time_format

        return params

    def _build_ptr_history_params(
        self,
        *,
        limit: Optional[int],
        first_seen: Optional[Union[str, int, float, datetime, date]],
        last_seen: Optional[Union[str, int, float, datetime, date]],
        lookback: Optional[int],
        annotate: Optional[bool],
        wildcard: Optional[bool],
        time_format: Optional[str],
        indicator: Indicator,
    ) -> Dict[str, Any]:
        params: Dict[str, Any] = {}
        if limit is not None:
            params["limit"] = self._bounded_int(limit, 1, 20000, "limit")
        if lookback is not None:
            params["lookback"] = int(lookback)
            if params["lookback"] < 1:
                raise ValueError("lookback must be >= 1")
        else:
            normalized_first_seen = _normalize_date_filter(first_seen)
            normalized_last_seen = _normalize_date_filter(last_seen)
            if normalized_first_seen is not None:
                params["first_seen"] = normalized_first_seen
            if normalized_last_seen is not None:
                params["last_seen"] = normalized_last_seen

        if annotate is not None:
            params["annotate"] = "intel" if annotate else annotate
        if wildcard is not None:
            if indicator.type != IndicatorType.DOMAIN:
                raise ValueError("wildcard is only supported for domain ptr_history")
            params["wildcard"] = wildcard
        if time_format is not None:
            normalized_time_format = str(time_format).strip().lower()
            if normalized_time_format not in {"unix", "iso"}:
                raise ValueError("time_format must be 'unix' or 'iso'")
            params["time_format"] = normalized_time_format
        return params

    def _build_yara_matches_params(
        self,
        *,
        page: int,
        page_size: int,
        include_html: bool,
        first_seen: Optional[Union[str, int, float, datetime, date]],
        last_seen: Optional[Union[str, int, float, datetime, date]],
        sort_by: Optional[str] = None,
        sort_order: Optional[str] = None,
    ) -> Dict[str, Any]:
        # The API reads "pagesize" (no underscore) and silently ignores "page_size".
        params: Dict[str, Any] = {
            "page": int(page),
            "pagesize": int(page_size),
        }
        if include_html:
            params["include_html"] = True
        if sort_by is not None:
            if sort_by not in {"match_time", "response_date"}:
                raise ValueError("sort_by must be 'match_time' or 'response_date'")
            params["sort_by"] = sort_by
        if sort_order is not None:
            if sort_order not in {"asc", "desc"}:
                raise ValueError("sort_order must be 'asc' or 'desc'")
            params["sort_order"] = sort_order

        # These filter on the response date and are documented as YYYY-MM-DD.
        normalized_first_seen = _normalize_date_filter(first_seen)
        normalized_last_seen = _normalize_date_filter(last_seen)
        if normalized_first_seen is not None:
            params["first_seen"] = normalized_first_seen
        if normalized_last_seen is not None:
            params["last_seen"] = normalized_last_seen
        return params

    def _get(self, path: str, *, params: Optional[Mapping[str, Any]] = None) -> Mapping[str, Any]:
        url = urljoin(self.base_url, path)
        response = self.session.get(url, params=params, timeout=self.timeout)

        if hasattr(response, "ok") and not response.ok:
            raise api_error(
                getattr(response, "status_code", 500),
                getattr(response, "text", ""),
                url,
            )

        try:
            response.raise_for_status()
        except requests.HTTPError as exc:
            raise api_error(response.status_code, response.text, url) from exc

        return response.json()

    def _post(self, path: str, *, data: Optional[Mapping[str, Any]] = None) -> Mapping[str, Any]:
        url = urljoin(self.base_url, path)
        response = self.session.post(url, json=data, timeout=self.timeout)

        if hasattr(response, "ok") and not response.ok:
            raise api_error(
                getattr(response, "status_code", 500),
                getattr(response, "text", ""),
                url,
            )

        try:
            response.raise_for_status()
        except requests.HTTPError as exc:
            raise api_error(response.status_code, response.text, url) from exc

        return response.json()

    def _build_dns_result_set(self, payload: Mapping[str, Any], indicator: Indicator) -> ResultSet:
        records_data = payload.get("records", {}) or {}
        records = []
        for record_type, items in records_data.items():
            for item in items or []:
                if not isinstance(item, Mapping):
                    continue
                records.append(
                    DNSRecord.from_api(
                        record_type,
                        item,
                        query_indicator_type=indicator.type,
                    )
                )

        records_returned = payload.get("records_returned")
        if records_returned is None:
            records_returned = sum(len(items or []) for items in records_data.values())

        metadata = {
            "query_key": payload.get("query_key", indicator.value),
            "query_opts": payload.get("query_opts", {}),
            "status": payload.get("status"),
            "records_returned": int(records_returned),
            "limited": bool(payload.get("limited", False)),
            "raw": dict(payload),
        }
        return ResultSet(records=records, metadata=metadata)

    def _build_host_response_result_set(
        self,
        payload: Mapping[str, Any],
        indicator: Indicator,
    ) -> ResultSet:
        records_data = payload.get("records", {}) or {}
        records = []
        for record_type, items in records_data.items():
            for item in items or []:
                if not isinstance(item, Mapping):
                    continue
                records.append(
                    HostResponseRecord.from_api(
                        record_type,
                        item,
                        query_indicator_type=indicator.type,
                    )
                )

        records_returned = payload.get("records_returned")
        if records_returned is None:
            records_returned = sum(len(items or []) for items in records_data.values())

        metadata = {
            "query_key": payload.get("query_key", indicator.value),
            "query_opts": payload.get("query_opts", {}),
            "status": payload.get("status"),
            "records_returned": int(records_returned),
            "limited": bool(payload.get("limited", False)),
            "raw": dict(payload),
        }
        return ResultSet(records=records, metadata=metadata)

    def _build_content(self, payload: Mapping[str, Any]) -> Content:
        return Content.from_payload(payload)

    def _build_registration_result_set(
        self,
        payload: Mapping[str, Any],
        indicator: Indicator,
        key_type: Optional[IndicatorType] = None,
    ) -> ResultSet:
        records_data = payload.get("records", {}) or {}
        records = []
        for record_type, items in records_data.items():
            for item in items or []:
                if not isinstance(item, Mapping):
                    continue
                records.append(
                    RegistrationRecord.from_api(
                        record_type,
                        item,
                        query_indicator_type=key_type or indicator.type,
                    )
                )

        records_returned = payload.get("records_returned")
        if records_returned is None:
            records_returned = sum(len(items or []) for items in records_data.values())

        metadata = {
            "query_key": payload.get("query_key", indicator.value),
            "query_opts": payload.get("query_opts", {}),
            "status": payload.get("status"),
            "records_returned": int(records_returned),
            "limited": bool(payload.get("limited", False)),
            "raw": dict(payload),
        }
        return ResultSet(records=records, metadata=metadata)

    def _build_certificate_result_set(
        self,
        payload: Mapping[str, Any],
        indicator: Indicator,
    ) -> ResultSet:
        records_data = payload.get("records", {}) or {}
        records = []
        for record_type, items in records_data.items():
            for item in items or []:
                if not isinstance(item, Mapping):
                    continue
                records.append(
                    CertificateRecord.from_api(
                        record_type,
                        item,
                        query_indicator_type=indicator.type,
                    )
                )

        records_returned = payload.get("records_returned")
        if records_returned is None:
            records_returned = sum(len(items or []) for items in records_data.values())

        metadata = {
            "query_key": payload.get("query_key", indicator.value),
            "query_opts": payload.get("query_opts", {}),
            "status": payload.get("status"),
            "records_returned": int(records_returned),
            "limited": bool(payload.get("limited", False)),
            "raw": dict(payload),
        }
        return ResultSet(records=records, metadata=metadata)

    def _build_scan_result_set(
        self,
        payload: Mapping[str, Any],
        *,
        scan_id: str,
    ) -> ResultSet:
        raw_records = payload.get("crawl_results")
        if not isinstance(raw_records, list):
            raw_records = payload.get("records")
        if not isinstance(raw_records, list):
            raw_records = []

        records = [
            ScanRecord.from_payload(item, scan_id=scan_id)
            for item in raw_records
            if isinstance(item, Mapping)
        ]

        metadata = {
            "query_key": scan_id,
            "query_opts": payload.get("query_opts", {}),
            "status": payload.get("status"),
            "records_returned": len(records),
            "limited": bool(payload.get("limited", False)),
            "scan_id": scan_id,
            "raw": dict(payload),
        }
        return ResultSet(records=records, metadata=metadata)

    def _yara_matches_all_pages(
        self,
        project_id: str,
        rule_id: str,
        *,
        include_html: bool,
        first_seen: Optional[Union[str, int, float, datetime, date]],
        last_seen: Optional[Union[str, int, float, datetime, date]],
        sort_by: Optional[str] = None,
        sort_order: Optional[str] = None,
    ) -> ResultSet:
        page = 0
        payloads = []
        last_query_started_at: Optional[float] = None

        while True:
            params = self._build_yara_matches_params(
                page=page,
                page_size=DEFAULT_YARA_MATCHES_PAGE_SIZE,
                include_html=include_html,
                first_seen=first_seen,
                last_seen=last_seen,
                sort_by=sort_by,
                sort_order=sort_order,
            )
            payload, last_query_started_at = self._run_bulk_attempts(
                lambda: self._get(self._yara_matches_path(project_id, rule_id), params=params),
                last_query_started_at,
            )
            payloads.append(payload)

            # Prefer the API's has_more flag: requesting a page past the end is
            # a 400, so a rule with exactly N*1000 matches can't rely on a short
            # final page. Fall back to the short-page check for older servers.
            if "has_more" in payload:
                if not payload.get("has_more"):
                    break
            elif len(payload.get("data", []) or []) < DEFAULT_YARA_MATCHES_PAGE_SIZE:
                break
            page += 1

        combined_payload: Dict[str, Any] = {
            "status": payloads[-1].get("status") if payloads else None,
            "query_opts": dict(payloads[0].get("query_opts", {}) or {}) if payloads else {},
            "data": [
                item
                for payload in payloads
                for item in (payload.get("data", []) or [])
                if isinstance(item, Mapping)
            ],
            "pages": payloads,
        }
        return self._build_yara_match_result_set(
            combined_payload,
            project_id=project_id,
            rule_id=rule_id,
            auto_paginated=True,
            pages_fetched=len(payloads),
        )

    def _build_reputation_result_set(
        self,
        payload: Mapping[str, Any],
        indicator: Indicator,
    ) -> ResultSet:
        enriched = EnrichedIndicator.from_reputation_api(payload, indicator)

        metadata = {
            "query_key": indicator.value,
            "query_opts": payload.get("query_opts", {}),
            "informational": payload.get("informational", {}),
            "score": payload.get("score"),
            "verdict": payload.get("verdict"),
            "records_returned": len(enriched.annotations),
            "limited": bool(payload.get("limited", False)),
            "raw": dict(payload),
        }
        return ResultSet(records=[enriched], metadata=metadata)

    def _build_lookalike_result_set(
        self,
        payload: Mapping[str, Any],
        *,
        query_key: str,
    ) -> ResultSet:
        records = [
            LookalikeRecord.from_api(item)
            for item in (payload.get("records") or [])
            if isinstance(item, Mapping)
        ]

        metadata = {
            "query_key": query_key,
            "query_opts": payload.get("query_opts", {}),
            "status": payload.get("status"),
            "records_returned": len(records),
            "limited": bool(payload.get("limited", False)),
            "raw": dict(payload),
        }
        return ResultSet(records=records, metadata=metadata)

    def _build_yara_match_result_set(
        self,
        payload: Mapping[str, Any],
        *,
        project_id: str,
        rule_id: str,
        auto_paginated: bool,
        pages_fetched: int,
    ) -> ResultSet:
        records = [
            YaraMatchRecord.from_api(item)
            for item in (payload.get("data", []) or [])
            if isinstance(item, Mapping)
        ]

        query_opts = dict(payload.get("query_opts", {}) or {})
        query_opts["auto_paginated"] = auto_paginated
        query_opts["pages_fetched"] = pages_fetched

        metadata = {
            "query_key": rule_id,
            "query_opts": query_opts,
            "status": payload.get("status"),
            "records_returned": len(records),
            "limited": bool(payload.get("limited", False)),
            "project_id": project_id,
            "rule_id": rule_id,
            "raw": dict(payload),
        }
        return ResultSet(records=records, metadata=metadata)

    @staticmethod
    def _normalize_csv_arg(value: Optional[Union[str, Iterable[str]]]) -> Optional[str]:
        if value in (None, ""):
            return None
        if isinstance(value, str):
            items = value.split(",")
        else:
            items = list(value)
        normalized = [
            str(item).strip()
            for item in items
            if item not in (None, "") and str(item).strip()
        ]
        return ",".join(normalized) if normalized else None

    @staticmethod
    def _bounded_int(value: Union[int, str], minimum: int, maximum: int, field: str) -> int:
        try:
            int_value = int(value)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"{field} must be an integer") from exc
        if not (minimum <= int_value <= maximum):
            raise ValueError(f"{field} must be between {minimum} and {maximum}")
        return int_value


ValidinClient = Client
