"""Minimal Validin API client for history, certificates, and enrichment."""

from __future__ import annotations

import os
import re
import time as time_module
from collections.abc import Callable, Sequence
from datetime import date, datetime, time
from typing import Any, Dict, Iterable, Mapping, Optional, Pattern, Union
from urllib.parse import urljoin

import requests

from ._version import __version__
from .annotation_record import AnnotationRecord
from .certificate_record import CertificateRecord
from .content import Content
from .enriched_indicator import EnrichedIndicator
from .dns_record import DNSRecord
from .errors import ApiError
from .host_response_record import HostResponse, HostResponseRecord
from .indicator import Indicator, IndicatorType
from .lookalike_record import LookalikeRecord
from .registration_record import RegistrationRecord
from .result_set import ResultSet
from .scan import ScanJob
from .scan_record import ScanRecord
from .yara_match_record import YaraMatchRecord

DEFAULT_BASE_URL = "https://app.validin.com"
MAX_BULK_QUERIES_PER_SECOND = 5
_BULK_QUERY_INTERVAL_SECONDS = 1.0 / MAX_BULK_QUERIES_PER_SECOND
DEFAULT_BULK_MAX_RETRIES = 2
DEFAULT_BULK_RETRY_BACKOFF_SECONDS = 0.5
DEFAULT_BULK_RETRY_STATUS_CODES = frozenset({408, 425, 429, 500, 502, 503, 504})
DEFAULT_YARA_MATCHES_PAGE_SIZE = 1000
_SKIP_BULK_RESULT = object()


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


class Client:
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
                "User-Agent": f"validin-python/{__version__}",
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
        annotate: Optional[bool] = None,
    ) -> ResultSet:
        if _is_bulk(indicator):
            return self._run_bulk_query(
                indicator,
                lambda item: self._host_responses_single(
                    item,
                    limit=limit,
                    lookback=lookback,
                    annotate=annotate,
                ),
            )

        return self._host_responses_single(
            self._coerce_indicator(indicator),
            limit=limit,
            lookback=lookback,
            annotate=annotate,
        )

    def _host_responses_single(
        self,
        indicator_obj: Indicator,
        *,
        limit: Optional[int] = None,
        lookback: Optional[int] = None,
        annotate: Optional[bool] = None,
    ) -> ResultSet:
        params = self._build_host_responses_params(
            limit=limit,
            lookback=lookback,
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
        if _is_bulk(indicator):
            return self._run_bulk_query(
                indicator,
                lambda item: self._reputation_single(item),
            )

        return self._reputation_single(self._coerce_indicator(indicator))

    def reputation(
        self,
        indicator: Union[Indicator, str, Sequence[Union[Indicator, str]]],
    ) -> ResultSet:
        return self.enrich(indicator)

    def _reputation_single(self, indicator_obj: Indicator) -> ResultSet:
        path = self._reputation_path(indicator_obj)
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
            raise ValueError("certificates does not support bulk queries")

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
        if indicator_obj.type not in {IndicatorType.DOMAIN, IndicatorType.IP}:
            raise ValueError("ptr_history only supports domain or ip indicators")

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
    ) -> ResultSet:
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
        )

    def fetch_content(
        self,
        indicator: Union[
            Indicator,
            str,
            HostResponse,
            Sequence[Union[Indicator, str, HostResponse]],
        ],
    ) -> Union[Content, ResultSet]:
        if _is_bulk(indicator):
            return self._run_bulk_content_query(indicator)

        return self._fetch_content_single(indicator)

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
    ) -> ResultSet:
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
        path = self._registration_history_path(indicator_obj)
        payload = self._get(path, params=params or None)
        return self._build_registration_result_set(payload, indicator_obj)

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
    ) -> ResultSet:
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
            )

        if page is None or page_size is None:
            raise ValueError("page and page_size must be provided together or both omitted")

        page = int(page)
        if page < 0:
            raise ValueError("page must be >= 0")

        page_size = int(page_size)
        if page_size <= 0:
            raise ValueError("page_size must be > 0")

        payload = self._get(
            self._yara_matches_path(project_id, rule_id),
            params=self._build_yara_matches_params(
                page=page,
                page_size=page_size,
                include_html=include_html,
                first_seen=first_seen,
                last_seen=last_seen,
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
    ) -> ResultSet:
        return self.yara_matches(
            project_id,
            rule_id,
            page=page,
            page_size=page_size,
            include_html=include_html,
            first_seen=first_seen,
            last_seen=last_seen,
        )

    def add_project_indicators(
        self,
        project_id: str,
        *,
        types: Optional[Dict[str, Any]] = None,
        note: str = "",
        tags: Optional[Iterable[str]] = None,
    ) -> Mapping[str, Any]:
        self._validate_project_id(project_id)
        data: Dict[str, Any] = {
            "types": types or {"dom": [], "ip": [], "hash": [], "raw": []},
            "note": note or "",
            "tags": list(tags) if tags else [],
        }
        return self._post(f"api/project/{project_id}/indicators/add", data=data)

    def add_to_project(
        self,
        project_id: str,
        indicators: Union[Indicator, str, Sequence[Union[Indicator, str]]],
        *,
        note: str = "",
        tags: Optional[Iterable[str]] = None,
    ) -> Mapping[str, Any]:
        items = indicators if _is_bulk(indicators) else [indicators]
        types: Dict[str, list[str]] = {
            "dom": [],
            "ip": [],
            "hash": [],
            "raw": [],
        }

        for item in items:
            indicator_obj = self._coerce_indicator(item)
            if indicator_obj.type == IndicatorType.DOMAIN:
                bucket = "dom"
            elif indicator_obj.type == IndicatorType.IP:
                bucket = "ip"
            elif indicator_obj.type == IndicatorType.HASH:
                bucket = "hash"
            else:
                bucket = "raw"
            types[bucket].append(indicator_obj.value)

        for bucket, values in types.items():
            seen = set()
            deduped = []
            for value in values:
                if value in seen:
                    continue
                seen.add(value)
                deduped.append(value)
            types[bucket] = deduped

        return self.add_project_indicators(project_id, types=types, note=note, tags=tags)

    def _run_bulk_query(
        self,
        indicators: Sequence[Union[Indicator, str]],
        executor: Callable[[Indicator], ResultSet],
    ) -> ResultSet:
        child_sets = []
        requested = []
        last_query_started_at: Optional[float] = None

        for item in indicators:
            indicator_obj = self._coerce_indicator(item)

            child_set, last_query_started_at = self._run_bulk_attempts(
                lambda: executor(indicator_obj),
                last_query_started_at,
            )
            if child_set is _SKIP_BULK_RESULT:
                continue
            child_sets.append(child_set)
            requested.append(str(indicator_obj))

        return ResultSet(
            records=child_sets,
            metadata={
                "bulk": True,
                "requested": requested,
                "max_queries_per_second": MAX_BULK_QUERIES_PER_SECOND,
                "bulk_max_retries": self.bulk_max_retries,
                "bulk_retry_backoff_seconds": self.bulk_retry_backoff_seconds,
            },
        )

    def _fetch_content_single(self, indicator: Union[Indicator, str, HostResponse]) -> Content:
        content_hash = self._coerce_content_hash(indicator)
        path = f"api/axon/hash/content/html/sha1/{content_hash}"
        payload = self._get(path)
        return self._build_content(payload)

    def _run_bulk_content_query(
        self,
        indicators: Sequence[Union[Indicator, str, HostResponse]],
    ) -> ResultSet:
        records = []
        requested = []
        last_query_started_at: Optional[float] = None

        for item in indicators:
            content_hash = self._coerce_content_hash(item)

            record, last_query_started_at = self._run_bulk_attempts(
                lambda: self._fetch_content_single(item),
                last_query_started_at,
            )
            if record is _SKIP_BULK_RESULT:
                continue
            records.append(record)
            requested.append(content_hash)

        return ResultSet(
            records=records,
            metadata={
                "bulk": True,
                "requested": requested,
                "max_queries_per_second": MAX_BULK_QUERIES_PER_SECOND,
                "bulk_max_retries": self.bulk_max_retries,
                "bulk_retry_backoff_seconds": self.bulk_retry_backoff_seconds,
            },
        )

    def _run_bulk_attempts(
        self,
        executor: Callable[[], Any],
        last_query_started_at: Optional[float],
        *,
        skip_not_found: bool = True,
    ) -> tuple[Any, float]:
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
                if skip_not_found and self._should_skip_bulk_exception(exc):
                    return _SKIP_BULK_RESULT, last_query_started_at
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

    @staticmethod
    def _should_skip_bulk_exception(exc: Exception) -> bool:
        return isinstance(exc, ApiError) and exc.status_code == 404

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

    def _coerce_content_hash(self, value: Union[Indicator, str, HostResponse]) -> str:
        if isinstance(value, HostResponse):
            if not value.body_hash:
                raise ValueError("HostResponse must include body_hash to fetch content")
            return value.body_hash

        if isinstance(value, Indicator):
            if value.type != IndicatorType.HASH:
                raise ValueError("fetch_content requires a hash indicator")
            return value.value

        text = str(value).strip()
        if not text:
            raise ValueError("Content hash must not be empty")
        return text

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

    def _dns_history_path(self, indicator: Indicator) -> str:
        if indicator.type == IndicatorType.DOMAIN:
            return f"api/axon/domain/dns/history/{indicator.value}"
        if indicator.type == IndicatorType.IP:
            return f"api/axon/ip/dns/history/{indicator.value}"
        return "api/axon/string/dns/history"

    def _host_responses_path(self, indicator: Indicator) -> str:
        if indicator.type == IndicatorType.DOMAIN:
            return f"api/axon/domain/crawl/history/{indicator.value}"
        if indicator.type == IndicatorType.IP:
            return f"api/axon/ip/crawl/history/{indicator.value}"
        if indicator.type == IndicatorType.HASH:
            return f"api/axon/hash/crawl/history/{indicator.value}"
        return "api/axon/string/crawl/history"

    def _reputation_path(self, indicator: Indicator) -> str:
        if indicator.type == IndicatorType.DOMAIN:
            return f"api/axon/domain/reputation/quick/{indicator.value}"
        if indicator.type == IndicatorType.IP:
            return f"api/axon/ip/reputation/quick/{indicator.value}"
        raise ValueError("reputation only supports domain or ip indicators")

    def _extra_history_path(self, indicator: Indicator) -> str:
        if indicator.type == IndicatorType.DOMAIN:
            return f"api/axon/domain/dns/extra/{indicator.value}"
        if indicator.type == IndicatorType.IP:
            return f"api/axon/ip/dns/extra/{indicator.value}"
        return "api/axon/string/dns/extra2"

    def _registration_history_path(self, indicator: Indicator) -> str:
        if indicator.type == IndicatorType.DOMAIN:
            return f"api/axon/domain/registration/history/{indicator.value}"
        return "api/axon/string/registration/history2"

    @staticmethod
    def _certificates_path(indicator: Indicator) -> str:
        return f"api/axon/domain/certificates/{indicator.value}"

    @staticmethod
    def _ptr_history_path(indicator: Indicator) -> str:
        if indicator.type == IndicatorType.DOMAIN:
            return f"api/axon/domain/dns/hostname/{indicator.value}"
        if indicator.type == IndicatorType.IP:
            return f"api/axon/ip/dns/hostname/{indicator.value}"
        raise ValueError("ptr_history only supports domain or ip indicators")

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
            values = [item.strip() for item in categories_include if str(item).strip()]
            if values:
                params["categories_include"] = ",".join(values)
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
    ) -> Dict[str, Any]:
        params: Dict[str, Any] = {}
        if limit is not None:
            params["limit"] = int(limit)
        if lookback is not None:
            params["lookback"] = int(lookback)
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
    ) -> Dict[str, Any]:
        params: Dict[str, Any] = {
            "page": int(page),
            "page_size": int(page_size),
        }
        if include_html:
            params["include_html"] = True

        normalized_first_seen = _normalize_timestamp(first_seen)
        normalized_last_seen = _normalize_timestamp(last_seen)
        if normalized_first_seen is not None:
            params["first_seen"] = normalized_first_seen
        if normalized_last_seen is not None:
            params["last_seen"] = normalized_last_seen
        return params

    def _get(self, path: str, *, params: Optional[Mapping[str, Any]] = None) -> Mapping[str, Any]:
        url = urljoin(self.base_url, path)
        response = self.session.get(url, params=params, timeout=self.timeout)

        if hasattr(response, "ok") and not response.ok:
            raise ApiError(
                getattr(response, "status_code", 500),
                getattr(response, "text", ""),
                url,
            )

        try:
            response.raise_for_status()
        except requests.HTTPError as exc:
            raise ApiError(response.status_code, response.text, url) from exc

        return response.json()

    def _post(self, path: str, *, data: Optional[Mapping[str, Any]] = None) -> Mapping[str, Any]:
        url = urljoin(self.base_url, path)
        response = self.session.post(url, json=data, timeout=self.timeout)

        if hasattr(response, "ok") and not response.ok:
            raise ApiError(
                getattr(response, "status_code", 500),
                getattr(response, "text", ""),
                url,
            )

        try:
            response.raise_for_status()
        except requests.HTTPError as exc:
            raise ApiError(response.status_code, response.text, url) from exc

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
            )
            payload, last_query_started_at = self._run_bulk_attempts(
                lambda: self._get(self._yara_matches_path(project_id, rule_id), params=params),
                last_query_started_at,
                skip_not_found=False,
            )
            payloads.append(payload)

            page_data = payload.get("data", []) or []
            if len(page_data) < DEFAULT_YARA_MATCHES_PAGE_SIZE:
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
    def _validate_project_id(project_id: str) -> None:
        if not project_id or not str(project_id).strip():
            raise ValueError("project_id must be a non-empty UUID string")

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
