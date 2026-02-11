from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Mapping, Optional, Tuple, TYPE_CHECKING, Union

if TYPE_CHECKING:
    from .client import ValidinClient
    from .crawl import Crawl


@dataclass
class Scan:
    """
    Represents a scan object returned by Validin APIs.

    A ``Scan`` instance is client-attached, so result lookups can be made
    directly from the object.
    """

    scan_id: str
    project_id: Optional[str] = None
    raw: Optional[Mapping[str, Any]] = field(default=None, repr=False)
    client: Optional["ValidinClient"] = field(default=None, repr=False)
    crawl_raw: Optional[Mapping[str, Any]] = field(default=None, repr=False)
    _crawl_records: Tuple["Crawl", ...] = field(default_factory=tuple, repr=False)

    def __post_init__(self) -> None:
        if not self.scan_id or not str(self.scan_id).strip():
            raise ValueError("scan_id must be a non-empty string")
        self.scan_id = str(self.scan_id).strip()

    def _require_client(self) -> "ValidinClient":
        if self.client is None:
            raise RuntimeError(
                "This Scan instance is not associated with a ValidinClient; "
                "attach a client first."
            )
        return self.client

    def results(self) -> "Scan":
        """
        Retrieve this scan's results status payload and refresh local metadata.

        Returns:
            The hydrated ``Scan`` instance.
        """
        client = self._require_client()
        payload = client.get_live_scan_results(self.scan_id)
        validated = self._validate_results_payload(payload)
        self.raw = validated
        self.scan_id = str(validated["scan_id"]).strip()

        project_value = validated.get("project_id")
        self.project_id = (
            str(project_value).strip()
            if project_value not in (None, "")
            else None
        )
        return self

    def crawl_results(self, *, as_objects: bool = True) -> Union[Tuple["Crawl", ...], Dict[str, Any]]:
        """
        Retrieve this scan's crawl results payload.

        Args:
            as_objects: When ``True`` (default), return parsed ``Crawl`` objects.
                        When ``False``, return the raw payload mapping.
        """
        client = self._require_client()
        payload = client.get_live_scan_crawl_results(self.scan_id)
        validated = self._validate_crawl_payload(payload)
        self.crawl_raw = validated
        self._crawl_records = self._parse_crawl_records(validated, client)

        if as_objects:
            return self._crawl_records
        return dict(validated)

    def to_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "scan_id": self.scan_id,
            "crate_id": self.scan_id,
            "project_id": self.project_id,
        }
        if isinstance(self.raw, Mapping):
            payload.update(dict(self.raw))
        payload["scan_id"] = self.scan_id
        payload["crate_id"] = self.scan_id
        if self.project_id is not None:
            payload["project_id"] = self.project_id
        return payload

    @property
    def status(self) -> Optional[str]:
        return self._raw_str("status")

    @property
    def host(self) -> Optional[str]:
        return self._raw_str("host")

    @property
    def path(self) -> Optional[str]:
        return self._raw_str("path")

    @property
    def user(self) -> Optional[str]:
        return self._raw_str("user")

    @property
    def port(self) -> Optional[int]:
        value = self._raw_value("port")
        if value in (None, ""):
            return None
        try:
            return int(value)
        except (TypeError, ValueError):
            return None

    @property
    def time(self) -> Optional[datetime]:
        value = self._raw_value("time")
        if value in (None, ""):
            return None

        if isinstance(value, datetime):
            return value

        if isinstance(value, (int, float)):
            try:
                return datetime.fromtimestamp(float(value), tz=timezone.utc)
            except (OverflowError, OSError, ValueError):
                return None

        if isinstance(value, str):
            text = value.strip()
            if not text:
                return None

            if text.isdigit():
                try:
                    return datetime.fromtimestamp(float(text), tz=timezone.utc)
                except (OverflowError, OSError, ValueError):
                    return None

            if text.endswith("Z"):
                text = text[:-1] + "+00:00"
            try:
                return datetime.fromisoformat(text)
            except ValueError:
                return None

        return None

    @property
    def countries(self) -> Tuple[str, ...]:
        value = self._raw_value("countries")
        if isinstance(value, Mapping):
            return tuple(
                str(country).strip()
                for country, enabled in value.items()
                if str(country).strip() and bool(enabled)
            )
        if isinstance(value, (list, tuple)):
            return tuple(
                str(country).strip()
                for country in value
                if country not in (None, "") and str(country).strip()
            )
        return tuple()

    @property
    def query_opts(self) -> Mapping[str, Any]:
        value = self._raw_value("query_opts")
        return value if isinstance(value, Mapping) else {}

    @property
    def crawl_query_opts(self) -> Mapping[str, Any]:
        if not isinstance(self.crawl_raw, Mapping):
            return {}
        value = self.crawl_raw.get("query_opts")
        return value if isinstance(value, Mapping) else {}

    @property
    def crawl_records(self) -> Tuple["Crawl", ...]:
        """
        Parsed crawl entries from the last ``crawl_results()`` call.
        """
        return self._crawl_records

    @property
    def crate_id(self) -> str:
        """
        Alias for scan_id used by project scan payloads.
        """
        return self.scan_id

    def _raw_value(self, key: str) -> Any:
        if not isinstance(self.raw, Mapping):
            return None
        return self.raw.get(key)

    def _raw_str(self, key: str) -> Optional[str]:
        value = self._raw_value(key)
        if value in (None, ""):
            return None
        text = str(value).strip()
        return text or None

    @staticmethod
    def _parse_crawl_records(
        payload: Mapping[str, Any],
        client: Optional["ValidinClient"],
    ) -> Tuple["Crawl", ...]:
        from .crawl import Crawl

        items = payload.get("crawl_results")
        if not isinstance(items, list):
            raise TypeError("crawl_results must be a list")

        crawls = []
        for index, item in enumerate(items):
            if not isinstance(item, Mapping):
                raise TypeError(f"crawl_results[{index}] must be an object")
            try:
                crawls.append(Crawl.from_payload(item, client=client))
            except Exception as exc:
                raise ValueError(f"Invalid crawl_results[{index}] payload") from exc
        return tuple(crawls)

    @staticmethod
    def _validate_results_payload(payload: Any) -> Mapping[str, Any]:
        if not isinstance(payload, Mapping):
            raise TypeError("live scan results payload must be an object")

        required_keys = (
            "query_opts",
            "scan_id",
            "user",
            "time",
            "host",
            "status",
            "project_id",
            "countries",
        )
        missing = [key for key in required_keys if key not in payload]
        if missing:
            raise ValueError(
                f"live scan results payload missing required fields: {', '.join(missing)}"
            )

        if not isinstance(payload.get("query_opts"), Mapping):
            raise TypeError("results.query_opts must be an object")
        if not str(payload.get("scan_id") or "").strip():
            raise ValueError("results.scan_id must be a non-empty string")
        if not str(payload.get("user") or "").strip():
            raise ValueError("results.user must be a non-empty string")
        if not str(payload.get("host") or "").strip():
            raise ValueError("results.host must be a non-empty string")
        if not str(payload.get("status") or "").strip():
            raise ValueError("results.status must be a non-empty string")

        time_value = payload.get("time")
        if not isinstance(time_value, (int, float)):
            raise TypeError("results.time must be an epoch timestamp number")

        project_value = payload.get("project_id")
        if project_value is not None and not str(project_value).strip():
            raise ValueError("results.project_id must be null or a non-empty string")

        countries_value = payload.get("countries")
        if not isinstance(countries_value, Mapping):
            raise TypeError("results.countries must be an object")

        return payload

    @staticmethod
    def _validate_crawl_payload(payload: Any) -> Mapping[str, Any]:
        if not isinstance(payload, Mapping):
            raise TypeError("live scan crawl payload must be an object")

        required_keys = ("query_opts", "crawl_results")
        missing = [key for key in required_keys if key not in payload]
        if missing:
            raise ValueError(
                f"live scan crawl payload missing required fields: {', '.join(missing)}"
            )

        if not isinstance(payload.get("query_opts"), Mapping):
            raise TypeError("crawl.query_opts must be an object")
        if not isinstance(payload.get("crawl_results"), list):
            raise TypeError("crawl.crawl_results must be a list")

        return payload

    def __str__(self) -> str:
        return f"Scan({self.scan_id})"

    __repr__ = __str__
