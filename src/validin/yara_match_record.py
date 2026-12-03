"""YARA match record model."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping, Optional

from ._record import core_fields


def _coerce_str(value: Any) -> Optional[str]:
    if value in (None, ""):
        return None
    return str(value)


def _coerce_int(value: Any) -> Optional[int]:
    if value in (None, ""):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _parse_timestamp(value: Any) -> Optional[datetime]:
    if value in (None, ""):
        return None

    if isinstance(value, datetime):
        return value

    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, tz=timezone.utc)

    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return None
        if stripped.endswith("Z"):
            stripped = stripped[:-1] + "+00:00"
        try:
            return datetime.fromisoformat(stripped)
        except ValueError:
            try:
                return datetime.fromtimestamp(float(stripped), tz=timezone.utc)
            except ValueError:
                return None

    return None


def _extract_key_value(value: Any) -> Any:
    if isinstance(value, Mapping) and "key" in value:
        return value.get("key")
    return value


def _extract_entries(value: Any) -> tuple[Mapping[str, Any], ...]:
    if isinstance(value, Mapping):
        return (value,)
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        return tuple(item for item in value if isinstance(item, Mapping))
    return ()


def _extract_first_string(
    entries: tuple[Mapping[str, Any], ...],
    *key_types: str,
    allow_fallback: bool = True,
) -> Optional[str]:
    normalized_types = {value.lower() for value in key_types}
    fallback = None

    for entry in entries:
        key = _coerce_str(entry.get("key"))
        if key is None:
            continue

        key_type = str(entry.get("key_type") or "").strip().lower()
        if key_type in normalized_types:
            return key
        if fallback is None:
            fallback = key

    return fallback if allow_fallback else None


def _extract_path_string(entries: tuple[Mapping[str, Any], ...]) -> Optional[str]:
    for entry in entries:
        key = _coerce_str(entry.get("key"))
        if key and key.startswith("/"):
            return key
    return None


def _extract_scalar_string(value: Any) -> Optional[str]:
    extracted = _extract_key_value(value)
    if isinstance(extracted, Sequence) and not isinstance(extracted, (str, bytes, bytearray)):
        entries = _extract_entries(extracted)
        return _extract_first_string(entries)
    return _coerce_str(extracted)


def _row_ids(value: Any) -> tuple:
    """``indexes`` arrives as a list of ints (or a ``;``/``,``-joined string)."""
    if value in (None, ""):
        return ()
    items = value if isinstance(value, Sequence) and not isinstance(value, str) else str(value).replace(",", ";").split(";")
    return tuple(n for n in (_coerce_int(i) for i in items) if n is not None)


@dataclass(frozen=True)
class YaraMatchRecord:
    host: Optional[str]
    ip: Optional[str]
    response: Optional[str]
    path: Optional[str]
    title: Optional[str]
    hash: Optional[str]
    bytes_received: Optional[int]
    response_date: Optional[datetime]
    match_time: Optional[datetime]
    html: Optional[str] = None
    # Match row IDs ("indexes"), for Client.delete_yara_matches.
    row_ids: tuple = ()
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_api(cls, payload: Mapping[str, Any]) -> "YaraMatchRecord":
        host_ip_entries = _extract_entries(payload.get("Host/IP"))
        response_path_entries = _extract_entries(payload.get("Response/Path"))

        title_value = _extract_scalar_string(payload.get("Title"))
        hash_value = _extract_scalar_string(payload.get("Hash"))
        html_value = _coerce_str(
            payload.get("html")
            if payload.get("html") not in (None, "")
            else _extract_key_value(payload.get("HTML"))
        )

        response = None
        if response_path_entries:
            response = _coerce_str(response_path_entries[0].get("key"))

        return cls(
            host=_extract_first_string(host_ip_entries, "dom", "domain", allow_fallback=False),
            ip=_extract_first_string(
                host_ip_entries,
                "ip",
                "ip4",
                "ip6",
                "ipv4",
                "ipv6",
                allow_fallback=False,
            ),
            response=response,
            path=_extract_path_string(response_path_entries),
            title=title_value,
            hash=hash_value,
            bytes_received=_coerce_int(_extract_key_value(payload.get("Bytes Received"))),
            response_date=_parse_timestamp(_extract_key_value(payload.get("Response Date"))),
            match_time=_parse_timestamp(_extract_key_value(payload.get("Match Time"))),
            html=html_value,
            row_ids=_row_ids(payload.get("indexes")),
            raw=dict(payload),
        )

    @property
    def result_key(self) -> Optional[str]:
        return self.hash or self.host or self.ip

    def dedupe_key(self) -> tuple:
        return (
            self.host,
            self.ip,
            self.response,
            self.path,
            self.title,
            self.hash,
            self.bytes_received,
            self.response_date.isoformat() if self.response_date else None,
            self.match_time.isoformat() if self.match_time else None,
        )

    def to_dict(self) -> dict:
        key = self.host or self.ip
        data = {
            **core_fields(key, "domain" if self.host else "ip", "YARA_MATCH", self.match_time, self.match_time),
            "host": self.host,
            "ip": self.ip,
            "response": self.response,
            "path": self.path,
            "title": self.title,
            "hash": self.hash,
            "bytes_received": self.bytes_received,
            "response_date": self.response_date.isoformat() if self.response_date else None,
            "match_time": self.match_time.isoformat() if self.match_time else None,
            "row_ids": list(self.row_ids),
        }
        if self.html is not None:
            data["html"] = self.html
        return data
