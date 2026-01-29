from datetime import date, datetime
from typing import Iterable, Optional, Union

import requests

from .indicator import Indicator, IndicatorType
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
