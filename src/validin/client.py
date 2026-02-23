import base64
import binascii
from datetime import date, datetime
import re
from typing import Any, Dict, Iterable, Mapping, Optional, Pattern, Union

import requests

from .certificate_record import CertificateRecord
from .crawl_record import CrawlRecord
from .domain import Domain
from .indicator import Indicator, IndicatorType
from .ip import IP
from .lookalike import LookalikeRecord
from .registration_record import RegistrationRecord
from .pivot_record import PivotsRecord
from .response import ValidinResponse
from .utils import (
    detect_indicator_type,
    normalize_indicator_type,
    normalize_timestamp,
)

_DEFAULT_LIVE_SCAN_COUNTRIES = (
    "US",
    "GB",
    "CA",
    "IN",
    "AU",
    "SG",
    "DE",
    "NL",
)
_DEFAULT_LIVE_SCAN_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/137.0.0.0 Safari/537.36"
)

class ValidinClient:
    LIVE_SCAN_DEFAULT_COUNTRIES = _DEFAULT_LIVE_SCAN_COUNTRIES
    LIVE_SCAN_DEFAULT_USER_AGENT = _DEFAULT_LIVE_SCAN_USER_AGENT

    def __init__(self, endpoint: str, api_key: str):
        self.endpoint = endpoint.rstrip('/')
        self.api_key = api_key
        # Use a Session for better performance (connection pooling)
        self.session = requests.Session()
        self.session.headers.update({
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json"
        })

    def _get(self, path: str, params=None):
        """Private GET method"""
        url = f"{self.endpoint}/{path.lstrip('/')}"
        response = self.session.get(url, params=params)
        response.raise_for_status()  # Raises an error for 4xx/5xx responses
        return response.json()

    def _post(self, path: str, data=None):
        """Private POST method"""
        url = f"{self.endpoint}/{path.lstrip('/')}"
        response = self.session.post(url, json=data)
        response.raise_for_status()
        return response.json()

    @staticmethod
    def _apply_enrich(params: Dict[str, Any], enrich: bool):
        if enrich:
            params["annotate"] = "intel"

    def ping(self):
        """Ping the Validin API and return the raw response payload."""
        return self._get("api/ping")

    def profile_usage(self):
        """Retrieve the caller's daily usage profile."""
        return self._get("api/profile/usage/daily")

    def get_full_content(
        self,
        hash_value: Union[str, Indicator],
        *,
        type: str,
    ):
        """Retrieve stored content associated with a hash."""

        if isinstance(hash_value, Indicator):
            if hash_value.type != IndicatorType.HASH:
                raise TypeError("hash_value indicator must be of type HASH")
            hash_str = hash_value.value
        else:
            hash_str = str(hash_value).strip()

        if not hash_str:
            raise ValueError("hash_value must not be empty")

        normalized_type = (type or "").lower()
        mapping = {
            "html": ("sha1", "html"),
            "favicon": ("md5", "favicon"),
            "certificate": ("sha1", "certificate"),
        }
        if normalized_type not in mapping:
            raise ValueError("type must be one of 'html', 'favicon', or 'certificate'")

        algo, content_path = mapping[normalized_type]
        path = f"api/axon/hash/content/{content_path}/{algo}/{hash_str}"
        payload = self._get(path)
        if normalized_type in {"html", "favicon"}:
            result_value = payload.get("result") if isinstance(payload, dict) else None
            if isinstance(result_value, str):
                try:
                    payload["result"] = base64.b64decode(result_value)
                except (ValueError, binascii.Error):
                    pass
        return payload

    def submit_domains(self, domains: Iterable[Union[str, Domain]]):
        """Submit a batch of domains for processing."""

        domain_values = []
        for domain in domains:
            if isinstance(domain, Domain):
                value = domain.value
            elif isinstance(domain, str):
                value = domain.strip()
            else:
                raise TypeError(
                    "submit_domains expects strings or Domain instances"
                )

            if not value:
                continue
            domain_values.append(value)

        if not domain_values:
            raise ValueError("submit_domains requires at least one domain value")

        payload = {"domains": domain_values}
        return self._post("api/axon/submissions/domains", data=payload)

    def get_reputation(
        self,
        indicator: Union[str, Indicator],
        *,
        indicator_type: Optional[Union[str, IndicatorType]] = None,
    ) -> Union[Domain, IP]:
        """
        Retrieve enriched metadata for a domain or IP from Validin's reputation APIs.
        """

        indicator_obj = indicator if isinstance(indicator, Indicator) else None
        indicator_value = (
            indicator_obj.value if indicator_obj else str(indicator).strip()
        )
        if not indicator_value:
            raise ValueError("indicator value must not be empty")

        normalized_type: Optional[str]
        if indicator_type is not None:
            normalized_type = normalize_indicator_type(indicator_type)
        elif indicator_obj is not None:
            normalized_type = indicator_obj.type.value
        else:
            normalized_type = detect_indicator_type(indicator_value)

        if normalized_type is None:
            raise ValueError("Unable to determine indicator type for reputation lookup")

        try:
            indicator_enum = IndicatorType(normalized_type)
        except ValueError as exc:
            raise ValueError(f"Unsupported indicator type '{normalized_type}'") from exc

        if indicator_enum not in {IndicatorType.DOMAIN, IndicatorType.IP}:
            raise ValueError("get_reputation only supports domain or IP indicators")

        path = (
            f"api/axon/domain/reputation/quick/{indicator_value}"
            if indicator_enum == IndicatorType.DOMAIN
            else f"api/axon/ip/reputation/quick/{indicator_value}"
        )
        payload = self._get(path)

        result = ValidinResponse._indicator_from_type(
            indicator_value,
            indicator_enum,
            intel=payload,
            client=self,
        )
        if not isinstance(result, (Domain, IP)):
            raise TypeError(
                "Reputation endpoint returned an unexpected indicator structure"
            )
        return result

    def get_subdomains(
        self,
        domain: Union[str, Domain],
        *,
        limit: Optional[int] = None,
        enrich: bool = False,
    ):
        """Retrieve tracked subdomains for the supplied domain indicator."""

        if isinstance(domain, Domain):
            indicator = domain
        elif isinstance(domain, str):
            indicator = Domain(value=domain.strip(), client=self)
        else:
            raise TypeError("domain must be a Domain instance or string")

        if indicator.client is None:
            indicator.client = self

        params: Dict[str, Any] = {}
        if limit is not None:
            params["limit"] = int(limit)

        self._apply_enrich(params, enrich)

        path = f"api/axon/domain/subdomains/{indicator.value}"
        payload = self._get(path, params=params or None)
        return ValidinResponse.from_payload(payload, client=self)

    def get_dns_history(
        self,
        indicator: Optional[Union[Indicator, str]] = None,
        *,
        key: Optional[str] = None,
        indicator_type: Optional[Union[str, IndicatorType]] = None,
        first_seen: Optional[Union[str, int, float, datetime, date]] = None,
        last_seen: Optional[Union[str, int, float, datetime, date]] = None,
        limit: Optional[int] = None,
        lookback: Optional[int] = None,
        enrich: bool = False,
        categories_include: Optional[Iterable[str]] = None,
        exclude_nx: bool = False,
    ):
        """
        Retrieve DNS history for a given indicator or key.

        Args:
            indicator: Indicator instance or raw value to query.
            key: Indicator value to query when no Indicator object is supplied.
            indicator_type: Optional override for the indicator type (string or enum).
            first_seen: Start timestamp (string, int/epoch, date/datetime).
            last_seen: End timestamp (string, int/epoch, date/datetime).
            limit: Maximum number of records to return.
            lookback: Number of days to look back; overrides first/last filters.
            enrich: When True, request Validin intel annotations.
            categories_include: Iterable of record categories to include (comma-delimited in query).
            exclude_nx: Whether to exclude NXDOMAIN results.
        """

        if indicator is not None and key is not None:
            raise ValueError("Provide indicator or key, but not both.")

        if indicator is None and key is None:
            raise ValueError("An indicator or key is required.")

        params: Dict[str, Any] = {}

        key_value = None
        derived_type = None
        if indicator is not None:
            if isinstance(indicator, Indicator):
                key_value = indicator.value
                derived_type = indicator.type.value
            else:
                key_value = str(indicator)
        else:
            key_value = str(key)

        normalized_type = normalize_indicator_type(indicator_type)
        type_value = normalized_type or derived_type
        if type_value is None and key_value is not None:
            type_value = detect_indicator_type(key_value)

        if type_value is None:
            raise ValueError("indicator_type is required when key is provided as a string.")

        self._apply_enrich(params, enrich)
        if categories_include:
            include_list = [
                category.strip()
                for category in categories_include
                if isinstance(category, str) and category.strip()
            ]
            if include_list:
                params["categories_include"] = ",".join(sorted(include_list))

        if limit is not None:
            params["limit"] = int(limit)

        if lookback is not None:
            params["lookback"] = int(lookback)
        else:
            fs = normalize_timestamp(first_seen)
            ls = normalize_timestamp(last_seen)
            if fs:
                params["first_seen"] = fs
            if ls:
                params["last_seen"] = ls

        params["exclude_nx"] = bool(exclude_nx)

        # Remove None values to avoid sending empty query parameters.
        params = {k: v for k, v in params.items() if v is not None}

        path = "dns/history"
        if type_value == IndicatorType.DOMAIN.value:
            path = f"api/axon/domain/dns/history/{key_value}"
            params["key"] = None
        elif type_value == IndicatorType.IP.value:
            path = f"api/axon/ip/dns/history/{key_value}"
            params["key"] = None
        elif type_value == IndicatorType.STRING.value:
            path = "api/axon/string/dns/history"
            params["string"] = key_value
            params["key"] = None
        else:
            params["key"] = key_value
            params["type"] = type_value if type_value else None

        params = {k: v for k, v in params.items() if v is not None}

        payload = self._get(path, params=params)
        return ValidinResponse.from_payload(payload, client=self)

    def get_host_responses(
        self,
        indicator: Optional[Union[Indicator, str]] = None,
        *,
        key: Optional[str] = None,
        indicator_type: Optional[Union[str, IndicatorType]] = None,
        limit: Optional[int] = None,
        lookback: Optional[int] = None,
        enrich: bool = False,
    ):
        """
        Retrieve historic crawl responses for a domain, IP, hash, or arbitrary string.
        """

        if indicator is not None and key is not None:
            raise ValueError("Provide indicator or key, but not both.")
        if indicator is None and key is None:
            raise ValueError("An indicator or key is required.")

        key_value: Optional[str] = None
        derived_type: Optional[str] = None
        if indicator is not None:
            if isinstance(indicator, Indicator):
                key_value = indicator.value
                derived_type = indicator.type.value
                if indicator.client is None:
                    indicator.client = self
            else:
                key_value = str(indicator).strip()
        else:
            key_value = str(key).strip() if key is not None else None

        if not key_value:
            raise ValueError("Indicator value must not be empty")

        normalized_type = normalize_indicator_type(indicator_type)
        type_value = normalized_type or derived_type
        if type_value is None:
            type_value = detect_indicator_type(key_value)

        params: Dict[str, Any] = {}
        if limit is not None:
            params["limit"] = int(limit)
        if lookback is not None:
            params["lookback"] = int(lookback)

        self._apply_enrich(params, enrich)
        params = {k: v for k, v in params.items() if v is not None}

        if type_value == IndicatorType.DOMAIN.value:
            path = f"api/axon/domain/crawl/history/{key_value}"
        elif type_value == IndicatorType.IP.value:
            path = f"api/axon/ip/crawl/history/{key_value}"
        elif type_value == IndicatorType.HASH.value:
            path = f"api/axon/hash/crawl/history/{key_value}"
        elif type_value == IndicatorType.STRING.value:
            path = "api/axon/string/crawl/history"
            params["string"] = key_value
        else:
            raise ValueError("Host responses are supported only for domain, IP, hash, or string indicators")

        payload = self._get(path, params=params or None)
        return ValidinResponse.from_payload(
            payload,
            record_class=CrawlRecord,
            client=self,
        )

    def get_pivots_history(
        self,
        indicator: Optional[Union[Indicator, str]] = None,
        *,
        key: Optional[str] = None,
        indicator_type: Optional[Union[str, IndicatorType]] = None,
        limit: Optional[int] = None,
        lookback: Optional[int] = None,
        enrich: bool = False,
    ):
        """
        Retrieve pivot relationships derived from host responses.

        Args:
            indicator: Indicator instance or raw value describing the pivot key.
            key: Alternate way to pass the lookup value when no Indicator object is provided.
            indicator_type: Optional override for the indicator type (domain/ip/hash/string).
            limit: Maximum number of pivot records to return.
            lookback: Restrict results to the past N days when supported.
            enrich: When True, request Validin intel annotations.
        """

        if indicator is not None and key is not None:
            raise ValueError("Provide indicator or key, but not both.")
        if indicator is None and key is None:
            raise ValueError("An indicator or key is required.")

        key_value: Optional[str] = None
        derived_type: Optional[str] = None
        if indicator is not None:
            if isinstance(indicator, Indicator):
                key_value = indicator.value
                derived_type = indicator.type.value
                if indicator.client is None:
                    indicator.client = self
            else:
                key_value = str(indicator).strip()
        else:
            key_value = str(key).strip() if key is not None else None

        if not key_value:
            raise ValueError("Indicator value must not be empty")

        normalized_type = normalize_indicator_type(indicator_type)
        type_value = normalized_type or derived_type
        if type_value is None:
            type_value = detect_indicator_type(key_value)

        params: Dict[str, Any] = {}
        if limit is not None:
            params["limit"] = int(limit)
        if lookback is not None:
            params["lookback"] = int(lookback)

        self._apply_enrich(params, enrich)

        if type_value == IndicatorType.DOMAIN.value:
            path = f"api/axon/domain/pivots/{key_value}"
        elif type_value == IndicatorType.IP.value:
            path = f"api/axon/ip/pivots/{key_value}"
        elif type_value == IndicatorType.HASH.value:
            path = f"api/axon/hash/pivots/{key_value}"
        elif type_value == IndicatorType.STRING.value:
            path = "api/axon/string/pivots2"
            params["string"] = key_value
        else:
            raise ValueError("Pivots are supported only for domain, IP, hash, or string indicators")

        params = {k: v for k, v in params.items() if v is not None}
        payload = self._get(path, params=params or None)
        return ValidinResponse.from_payload(
            payload,
            record_class=PivotsRecord,
            client=self,
        )

    def get_ptr_history(
        self,
        indicator: Optional[Union[Indicator, str]] = None,
        *,
        key: Optional[str] = None,
        limit: Optional[int] = None,
        enrich: bool = False,
    ):
        if indicator is not None and key is not None:
            raise ValueError("Provide indicator or key, but not both.")

        if indicator is None and key is None:
            raise ValueError("An indicator or key is required.")

        indicator_value = None
        type_value = None
        if indicator is not None:
            if isinstance(indicator, Indicator):
                indicator_value = indicator.value
                type_value = indicator.type.value
            else:
                indicator_value = str(indicator)
        else:
            indicator_value = str(key)

        if not type_value:
            type_value = detect_indicator_type(indicator_value)

        params: Dict[str, Any] = {}
        self._apply_enrich(params, enrich)
        if limit is not None:
            params["limit"] = int(limit)

        path = None
        if type_value == IndicatorType.DOMAIN.value:
            path = f"api/axon/domain/dns/hostname/{indicator_value}"
        elif type_value == IndicatorType.IP.value:
            path = f"api/axon/ip/dns/hostname/{indicator_value}"
        else:
            raise ValueError("PTR history supported only for domain or IP inputs")

        payload = self._get(path, params=params or None)
        return ValidinResponse.from_payload(payload, client=self)

    def advanced_query(
        self,
        query_string: str,
        *,
        include_fields: Optional[Union[str, Iterable[str]]] = None,
        enrich: bool = False,
    ):
        """
        Run an advanced indicator query via the Validin API.

        Args:
            query_string: URL-encoded query to execute (required).
            include_fields: Additional value fields to include in the response.
            enrich: When True, request Validin intel annotations.
        """

        query_value = str(query_string).strip() if query_string is not None else ""
        if not query_value:
            raise ValueError("query_string must be a non-empty string")

        params: Dict[str, Any] = {"query_string": query_value}

        if include_fields:
            if isinstance(include_fields, str):
                fields = include_fields.split(",")
            else:
                fields = list(include_fields)
            normalized = [
                str(field).strip()
                for field in fields
                if field not in (None, "",) and str(field).strip()
            ]
            if normalized:
                params["include_fields"] = ",".join(normalized)

        self._apply_enrich(params, enrich)
        payload = self._get("api/axon/advanced/query", params=params)
        return ValidinResponse.from_payload(payload, client=self)

    def get_certificates(
        self,
        domain: Union[str, Domain],
        *,
        wildcard: bool = False,
        first_seen: Optional[Union[str, int, float, datetime, date]] = None,
        last_seen: Optional[Union[str, int, float, datetime, date]] = None,
        limit: Optional[int] = None,
    ):
        """Retrieve historic CT certificates that include the specified domain."""

        if isinstance(domain, Domain):
            indicator = domain
        elif isinstance(domain, str):
            indicator = Domain(value=domain.strip(), client=self)
        else:
            raise TypeError("domain must be a Domain instance or string")

        if not indicator.value:
            raise ValueError("domain value must not be empty")
        if indicator.client is None:
            indicator.client = self

        params: Dict[str, Any] = {}
        if wildcard is not None:
            params["wildcard"] = bool(wildcard)

        first_value = normalize_timestamp(first_seen)
        if first_value:
            params["first_seen"] = first_value

        last_value = normalize_timestamp(last_seen)
        if last_value:
            params["last_seen"] = last_value

        if limit is not None:
            params["limit"] = int(limit)

        params = {k: v for k, v in params.items() if v is not None}
        path = f"api/axon/domain/certificates/{indicator.value}"
        payload = self._get(path, params=params or None)
        return ValidinResponse.from_payload(payload, record_class=CertificateRecord, client=self)

    def get_extra_history(
        self,
        indicator: Optional[Union[Indicator, str]] = None,
        *,
        key: Optional[str] = None,
        indicator_type: Optional[Union[str, IndicatorType]] = None,
        first_seen: Optional[Union[str, int, float, datetime, date]] = None,
        last_seen: Optional[Union[str, int, float, datetime, date]] = None,
        limit: Optional[int] = None,
        lookback: Optional[int] = None,
        enrich: bool = False,
        categories_include: Optional[Iterable[str]] = None,
        exclude_nx: bool = False,
    ):
        """
        Retrieve extended DNS history for a domain, IP, or string indicator.
        """

        if indicator is not None and key is not None:
            raise ValueError("Provide indicator or key, but not both.")
        if indicator is None and key is None:
            raise ValueError("An indicator or key is required.")

        key_value: Optional[str] = None
        derived_type: Optional[str] = None
        if indicator is not None:
            if isinstance(indicator, Indicator):
                key_value = indicator.value
                derived_type = indicator.type.value
            else:
                key_value = str(indicator).strip()
        else:
            key_value = str(key).strip() if key is not None else None

        if not key_value:
            raise ValueError("indicator/key must not be empty.")

        normalized_type = normalize_indicator_type(indicator_type)
        type_value = normalized_type or derived_type
        if type_value is None:
            type_value = detect_indicator_type(key_value)

        params: Dict[str, Any] = {}
        self._apply_enrich(params, enrich)
        if categories_include:
            include_list = [
                category.strip()
                for category in categories_include
                if isinstance(category, str) and category.strip()
            ]
            if include_list:
                params["categories_include"] = ",".join(sorted(include_list))

        if limit is not None:
            params["limit"] = int(limit)

        if lookback is not None:
            params["lookback"] = int(lookback)
        else:
            first_value = normalize_timestamp(first_seen)
            last_value = normalize_timestamp(last_seen)
            if first_value:
                params["first_seen"] = first_value
            if last_value:
                params["last_seen"] = last_value

        params["exclude_nx"] = bool(exclude_nx)

        if type_value == IndicatorType.DOMAIN.value:
            path = f"api/axon/domain/dns/extra/{key_value}"
        elif type_value == IndicatorType.IP.value:
            path = f"api/axon/ip/dns/extra/{key_value}"
        elif type_value == IndicatorType.STRING.value:
            path = "api/axon/string/dns/extra2"
            params["string"] = key_value
        else:
            raise ValueError(
                "get_extra_history supports only domain, ip, or string indicators"
            )

        params = {k: v for k, v in params.items() if v is not None}
        payload = self._get(path, params=params or None)
        return ValidinResponse.from_payload(payload, client=self)

    def get_registration_history(
        self,
        indicator: Optional[Union[Indicator, str]] = None,
        *,
        key: Optional[str] = None,
        indicator_type: Optional[Union[str, IndicatorType]] = None,
        limit: Optional[int] = None,
        wildcard: Optional[bool] = None,
        categories_include: Optional[Iterable[str]] = None,
        enrich: bool = False,
    ):
        """
        Retrieve historic WHOIS/RDAP registration snapshots for a domain or string indicator.
        """

        if indicator is not None and key is not None:
            raise ValueError("Provide indicator or key, but not both.")
        if indicator is None and key is None:
            raise ValueError("An indicator or key is required.")

        key_value: Optional[str] = None
        derived_type: Optional[str] = None
        if indicator is not None:
            if isinstance(indicator, Indicator):
                key_value = indicator.value
                derived_type = indicator.type.value
            else:
                key_value = str(indicator).strip()
        else:
            key_value = str(key).strip() if key is not None else None

        if not key_value:
            raise ValueError("indicator/key must not be empty.")

        type_value = normalize_indicator_type(indicator_type) if indicator_type else None
        if type_value is None and derived_type:
            type_value = derived_type
        if type_value is None:
            type_value = detect_indicator_type(key_value)

        params: Dict[str, Any] = {}
        self._apply_enrich(params, enrich)
        if limit is not None:
            params["limit"] = int(limit)
        if wildcard is not None:
            params["wildcard"] = bool(wildcard)
        if categories_include:
            include_list = [
                str(category).strip()
                for category in categories_include
                if isinstance(category, str) and category.strip()
            ]
            if include_list:
                params["categories_include"] = ",".join(sorted(include_list))

        path: Optional[str] = None
        normalized = type_value.lower() if isinstance(type_value, str) else None
        if normalized in {IndicatorType.DOMAIN.value, "dom"}:
            path = f"api/axon/domain/registration/history/{key_value}"
        elif normalized == IndicatorType.STRING.value:
            path = "api/axon/string/registration/history2"
            params["string"] = key_value
        else:
            raise ValueError("get_registration_history supports only domain or string indicators")

        params = {k: v for k, v in params.items() if v is not None}
        payload = self._get(path, params=params or None)
        return ValidinResponse.from_payload(
            payload,
            record_class=RegistrationRecord,
            client=self,
        )

    def get_lookalikes(
        self,
        target: Union[str, Domain, Pattern[str]],
        *,
        excludes: Optional[Union[str, Iterable[str]]] = None,
        limit: Optional[int] = None,
        lookback: Optional[int] = None,
        depth: Optional[str] = None,
        similarity: Optional[int] = None,
    ):
        """
        Retrieve lookalike domains via the Validin lookalike APIs.
        """

        params: dict[str, Any] = {}
        exclude_value = self._normalize_excludes(excludes)
        if exclude_value:
            params["exclude"] = exclude_value

        depth_value = None
        if depth is not None:
            depth_lower = depth.lower()
            allowed_depths = {"labels", "subdomains", "fqdns"}
            if depth_lower not in allowed_depths:
                raise ValueError(
                    "depth must be one of 'labels', 'subdomains', or 'fqdns'"
                )
            depth_value = depth_lower
            params["depth"] = depth_value

        if limit is not None:
            params["limit"] = self._bounded_int(limit, 1, 250, "limit")
        if lookback is not None:
            params["lookback"] = self._bounded_int(lookback, 1, 90, "lookback")

        domain_value: Optional[str] = None
        regex_value: Optional[str] = None

        if isinstance(target, Domain):
            domain_value = target.value
        elif isinstance(target, re.Pattern):
            regex_value = target.pattern
        elif isinstance(target, str):
            domain_value = target.strip()
        else:
            raise TypeError("target must be a Domain, string, or regex pattern")

        if isinstance(target, re.Pattern):
            if similarity is not None:
                raise TypeError("similarity is not supported for regex lookups")
            params["regex"] = regex_value
            path = "api/lookalike/regex"
        else:
            if not domain_value:
                raise ValueError("Domain value cannot be empty for lookalike lookup")
            if similarity is not None:
                params["similarity"] = self._bounded_int(similarity, 1, 4, "similarity")
            path = f"api/lookalike/domain/{domain_value}"

        payload = self._get(path, params=params or None)
        records = [
            record
            for record in (
                self._build_lookalike_record(entry)
                for entry in (payload.get("records") or [])
            )
            if record is not None
        ]

        query_key = domain_value or regex_value or ""
        return ValidinResponse(
            query_key=query_key,
            query_opts=payload.get("query_opts", {}) or {},
            status=payload.get("status", "ok"),
            records={"lookalikes": tuple(records)},
            records_returned=len(records),
            limited=bool(payload.get("limited", False)),
            raw=payload,
        )

    def start_live_scan(
        self,
        *,
        find: str,
        refer: str = "",
        user_agent: Optional[str] = None,
        countries: Optional[Iterable[str]] = None,
    ) -> Mapping[str, Any]:
        """
        Start a live scan for a URL and return the API response payload.
        """

        find_value = str(find).strip() if find is not None else ""
        if not find_value:
            raise ValueError("find must be a non-empty URL or indicator value")

        if countries is None:
            country_list = list(self.LIVE_SCAN_DEFAULT_COUNTRIES)
        else:
            country_list = [
                str(code).strip().upper()
                for code in countries
                if code not in (None, "",) and str(code).strip()
            ]
            if not country_list:
                country_list = list(self.LIVE_SCAN_DEFAULT_COUNTRIES)

        payload = {
            "find": find_value,
            "refer": str(refer or ""),
            "user-agent": str(user_agent or self.LIVE_SCAN_DEFAULT_USER_AGENT),
            "countries": country_list,
        }
        return self._post("api/axon/live/scan/start", data=payload)

    def get_live_scan_results(self, scan_id: str) -> Mapping[str, Any]:
        """
        Retrieve the current results payload for a previously started live scan.
        """

        scan_value = str(scan_id).strip() if scan_id is not None else ""
        if not scan_value:
            raise ValueError("scan_id must be provided")
        path = f"api/axon/live/scan/results/{scan_value}"
        return self._get(path)

    def get_live_scan_crawl(self, scan_id: str) -> Mapping[str, Any]:
        """
        Retrieve crawl artifacts for a previously started live scan.
        """

        scan_value = str(scan_id).strip() if scan_id is not None else ""
        if not scan_value:
            raise ValueError("scan_id must be provided")
        path = f"api/axon/live/scan/results/{scan_value}/crawl"
        return self._get(path)

    @staticmethod
    def _normalize_excludes(value: Optional[Union[str, Iterable[str]]]) -> Optional[str]:
        if value in (None, "",):
            return None
        if isinstance(value, str):
            items = value.split(",")
        else:
            items = list(value)
        normalized = [
            str(item).strip()
            for item in items
            if item not in (None, "",) and str(item).strip()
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

    def _build_lookalike_record(self, entry: Mapping[str, Any]) -> Optional[LookalikeRecord]:
        if not isinstance(entry, Mapping):
            return None
        key_value = entry.get("key")
        if not key_value:
            return None
        domain = Domain(value=str(key_value), client=self)
        timestamp = entry.get("first_seen")
        first_seen = self._parse_lookalike_timestamp(timestamp)
        return LookalikeRecord(
            key=domain,
            keyword=str(entry.get("keyword", "")),
            match=str(entry.get("match", "")),
            similarity=entry.get("similarity"),
            first_seen=first_seen,
        )

    @staticmethod
    def _parse_lookalike_timestamp(value: Optional[str]) -> Optional[datetime]:
        if not value:
            return None
        value = value.strip()
        if not value:
            return None
        replacements = {
            " UTC": "+00:00",
        }
        for old, new in replacements.items():
            if value.endswith(old):
                value = value[: -len(old)] + new
                break
        try:
            return datetime.fromisoformat(value)
        except ValueError:
            try:
                return datetime.strptime(value, "%Y-%m-%d %H:%M:%S %Z")
            except ValueError:
                return None
