import base64
import binascii
from datetime import date, datetime
from typing import Any, Iterable, Mapping, Optional, Union

import requests

from .domain import Domain
from .indicator import Indicator, IndicatorType
from .ip import IP
from .response import ValidinResponse
from .utils import (
    detect_indicator_type,
    normalize_annotate,
    normalize_indicator_type,
    normalize_timestamp,
)

class ValidinClient:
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
        annotate: Optional[Union[bool, str, Iterable[str]]] = None,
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

        params = {}
        if limit is not None:
            params["limit"] = int(limit)

        annotate_value = normalize_annotate(annotate)
        if annotate_value is not None:
            params["annotate"] = annotate_value

        path = f"api/axon/domain/subdomains/{indicator.value}"
        payload = self._get(path, params=params or None)
        return ValidinResponse.from_payload(payload, record_class=Domain, client=self)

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
        annotate: Optional[Union[bool, str, Iterable[str]]] = None,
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
            annotate: Enable annotations ("tags", "popularity", "intel") or True/False.
            categories_include: Iterable of record categories to include (comma-delimited in query).
            exclude_nx: Whether to exclude NXDOMAIN results.
        """

        if indicator is not None and key is not None:
            raise ValueError("Provide indicator or key, but not both.")

        if indicator is None and key is None:
            raise ValueError("An indicator or key is required.")

        params = {}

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

        annotate_value = normalize_annotate(annotate)
        if annotate_value:
            params["annotate"] = annotate_value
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

    def get_ptr_history(
        self,
        indicator: Optional[Union[Indicator, str]] = None,
        *,
        key: Optional[str] = None,
        limit: Optional[int] = None,
        annotate: Optional[Union[bool, str, Iterable[str]]] = None,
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

        params = {}
        annotate_value = normalize_annotate(annotate)
        if annotate_value:
            params["annotate"] = annotate_value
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
