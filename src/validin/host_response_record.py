"""Host response record model."""

from __future__ import annotations

from collections.abc import Sequence
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping, Optional
from urllib.parse import urlsplit

from .enriched_indicator import EnrichedIndicator, intel_fields
from .indicator import Indicator, IndicatorType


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


def _extract_host_candidate(value: Any) -> str:
    if value in (None, ""):
        return ""

    text = str(value).strip()
    if not text:
        return ""

    candidate = text
    if "://" not in candidate and not candidate.startswith("//"):
        candidate = f"//{candidate}"

    parsed = urlsplit(candidate)
    host = parsed.netloc or parsed.path or ""

    if "/" in host:
        host = host.split("/", 1)[0]
    if "@" in host:
        host = host.split("@", 1)[1]
    if ":" in host:
        host = host.split(":", 1)[0]

    return host.strip()


def _coerce_host_indicator(value: Any) -> Optional[Indicator]:
    candidate = _extract_host_candidate(value)
    if not candidate:
        return None
    return Indicator.from_str(candidate)


def _coerce_ip_indicator(value: Any) -> Optional[Indicator]:
    text = _coerce_str(value)
    if text is None:
        return None

    try:
        return Indicator(text, IndicatorType.IP)
    except ValueError:
        return Indicator(text, IndicatorType.STRING)


def _coerce_indicator_list(values: Any) -> tuple[Indicator, ...]:
    if not isinstance(values, Sequence) or isinstance(values, (str, bytes, bytearray)):
        return ()

    indicators = []
    for value in values:
        indicator = _coerce_host_indicator(value)
        if indicator is not None:
            indicators.append(indicator)
    return tuple(indicators)


@dataclass(frozen=True)
class MetaTag:
    name: Optional[str] = None
    property: Optional[str] = None
    content: Optional[str] = None
    charset: Optional[str] = None
    http_equiv: Optional[str] = None
    extras: Mapping[str, Any] = field(default_factory=dict)

    @classmethod
    def from_payload(cls, payload: Any) -> Optional["MetaTag"]:
        if not isinstance(payload, Mapping):
            return None

        known_keys = {"name", "property", "content", "charset", "http-equiv"}
        extras = {
            key: value
            for key, value in payload.items()
            if key not in known_keys and value not in (None, "")
        }

        return cls(
            name=_coerce_str(payload.get("name")),
            property=_coerce_str(payload.get("property")),
            content=_coerce_str(payload.get("content")),
            charset=_coerce_str(payload.get("charset")),
            http_equiv=_coerce_str(payload.get("http-equiv")),
            extras=extras,
        )

    def to_dict(self) -> dict:
        data = {
            "name": self.name,
            "property": self.property,
            "content": self.content,
            "charset": self.charset,
            "http_equiv": self.http_equiv,
        }
        data.update(self.extras)
        return {key: value for key, value in data.items() if value not in (None, "")}


@dataclass(frozen=True)
class ExternalLinks:
    meta: tuple[Indicator, ...] = field(default_factory=tuple)
    links: tuple[Indicator, ...] = field(default_factory=tuple)
    js: tuple[Indicator, ...] = field(default_factory=tuple)
    anchors: tuple[Indicator, ...] = field(default_factory=tuple)

    @classmethod
    def from_payload(cls, payload: Any) -> Optional["ExternalLinks"]:
        if not isinstance(payload, Mapping):
            return None

        links = cls(
            meta=_coerce_indicator_list(payload.get("meta")),
            links=_coerce_indicator_list(payload.get("links")),
            js=_coerce_indicator_list(payload.get("js")),
            anchors=_coerce_indicator_list(payload.get("anchors")),
        )
        return links if links else None

    def to_dict(self) -> dict:
        return {
            "meta": [entry.to_dict() for entry in self.meta],
            "links": [entry.to_dict() for entry in self.links],
            "js": [entry.to_dict() for entry in self.js],
            "anchors": [entry.to_dict() for entry in self.anchors],
        }

    def __bool__(self) -> bool:
        return any((self.meta, self.links, self.js, self.anchors))


@dataclass(frozen=True)
class HostResponse:
    host: Optional[Indicator] = None
    ip: Optional[Indicator] = None
    scheme: Optional[str] = None
    port: Optional[int] = None
    type: Optional[int] = None
    time: Optional[datetime] = None
    banner: Optional[str] = None
    banner_b64: Optional[str] = None
    title: Optional[str] = None
    meta: tuple[MetaTag, ...] = field(default_factory=tuple)
    length: Optional[int] = None
    ext_links: Optional[ExternalLinks] = None
    body_hash: Optional[str] = None
    favicon_hash: Optional[str] = None
    class_0_hash: Optional[str] = None
    class_1_hash: Optional[str] = None
    banner_0_hash: Optional[str] = None
    header_hash: Optional[str] = None
    date_info: Optional[Mapping[str, Any]] = None
    start_line: Optional[str] = None
    response_line: Optional[str] = None
    banner_full: tuple[str, ...] = field(default_factory=tuple)
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_payload(cls, payload: Mapping[str, Any]) -> "HostResponse":
        if not isinstance(payload, Mapping):
            raise TypeError("payload must be a mapping")

        meta = tuple(
            entry
            for entry in (MetaTag.from_payload(item) for item in payload.get("meta", []) or [])
            if entry is not None
        )

        banner_full = tuple(
            line
            for line in (_coerce_str(item) for item in payload.get("banner_full", []) or [])
            if line is not None
        )

        date_info = payload.get("date_info")
        if isinstance(date_info, Mapping):
            date_info = dict(date_info)
        else:
            date_info = None

        return cls(
            host=_coerce_host_indicator(payload.get("host")),
            ip=_coerce_ip_indicator(payload.get("ip")),
            scheme=_coerce_str(payload.get("scheme")),
            port=_coerce_int(payload.get("port")),
            type=_coerce_int(payload.get("type")),
            time=_parse_timestamp(payload.get("time")),
            banner=_coerce_str(payload.get("banner")),
            banner_b64=_coerce_str(payload.get("banner-b64")),
            title=_coerce_str(payload.get("title")),
            meta=meta,
            length=_coerce_int(payload.get("length")),
            ext_links=ExternalLinks.from_payload(payload.get("ext_links")),
            body_hash=_coerce_str(payload.get("body_hash")),
            favicon_hash=_coerce_str(payload.get("favicon_hash")),
            class_0_hash=_coerce_str(payload.get("class_0_hash")),
            class_1_hash=_coerce_str(payload.get("class_1_hash")),
            banner_0_hash=_coerce_str(payload.get("banner_0_hash")),
            header_hash=_coerce_str(payload.get("header_hash")),
            date_info=date_info,
            start_line=_coerce_str(payload.get("start_line")),
            response_line=_coerce_str(payload.get("response_line")),
            banner_full=banner_full,
            raw=dict(payload),
        )

    def to_dict(self) -> dict:
        return {
            "host": self.host.to_dict() if self.host else None,
            "ip": self.ip.to_dict() if self.ip else None,
            "scheme": self.scheme,
            "port": self.port,
            "time": self.time.isoformat() if self.time else None,
            "banner": self.banner,
            "banner_b64": self.banner_b64,
            "title": self.title,
            "meta": [entry.to_dict() for entry in self.meta],
            "length": self.length,
            "ext_links": self.ext_links.to_dict() if self.ext_links else None,
            "body_hash": self.body_hash,
            "favicon_hash": self.favicon_hash,
            "class_0_hash": self.class_0_hash,
            "class_1_hash": self.class_1_hash,
            "banner_0_hash": self.banner_0_hash,
            "header_hash": self.header_hash,
            "date_info": dict(self.date_info) if self.date_info else None,
            "start_line": self.start_line,
            "response_line": self.response_line,
            "banner_full": list(self.banner_full),
        }


@dataclass(frozen=True)
class HostResponseRecord:
    key: Optional[Indicator]
    type: str
    value: Optional[HostResponse]
    first_seen: Optional[datetime]
    last_seen: Optional[datetime]
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_api(
        cls,
        record_type: str,
        payload: Mapping[str, Any],
        *,
        query_indicator_type: IndicatorType,
    ) -> "HostResponseRecord":
        key_value = payload.get("key")
        value_payload = payload.get("value")

        key = None
        if key_value not in (None, ""):
            key = Indicator.for_query_key(str(key_value), query_indicator_type)

        key_intel = payload.get("key_intel")
        if key is not None and isinstance(key_intel, Mapping) and key_intel:
            key = EnrichedIndicator.from_intel(key, key_intel)

        value = None
        if isinstance(value_payload, Mapping):
            value = HostResponse.from_payload(value_payload)

        return cls(
            key=key,
            # Hash pivots group rows by the matched index (BODY_SHA1_DOC_ID, ...);
            # the _DOC_ID suffix is internal.
            type=str(record_type).removesuffix("_DOC_ID"),
            value=value,
            first_seen=_parse_timestamp(payload.get("first_seen")),
            last_seen=_parse_timestamp(payload.get("last_seen")),
            raw=dict(payload),
        )

    def dedupe_key(self) -> tuple:
        return (
            self.key.value if self.key else None,
            self.key.type.value if self.key else None,
            self.type,
            json.dumps(self.raw, sort_keys=True, default=str),
            self.first_seen.isoformat() if self.first_seen else None,
            self.last_seen.isoformat() if self.last_seen else None,
        )

    def to_dict(self) -> dict:
        return {
            "key": self.key.value if self.key else None,
            "key_type": self.key.type.value if self.key else None,
            "type": self.type,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "response": self.value.to_dict() if self.value else None,
            **intel_fields(key=self.key),
        }
