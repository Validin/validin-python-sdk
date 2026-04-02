from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Iterable, Mapping, Optional, Tuple, TYPE_CHECKING, Union
from urllib.parse import urlsplit

from .certificate import Certificate
from .domain import Domain
from .indicator import Indicator, IndicatorType
from .ip import IP
from .utils import detect_indicator_type

if TYPE_CHECKING:
    from .client import ValidinClient


def _coerce_str(value: Any) -> Optional[str]:
    if value in (None, "",):
        return None
    return str(value)


def _coerce_int(value: Any) -> Optional[int]:
    if value in (None, "",):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _parse_timestamp(value: Any) -> Optional[datetime]:
    if value in (None, "",):
        return None
    if isinstance(value, datetime):
        return value
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(value)
        except (OverflowError, OSError, ValueError):
            return None
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return None
        if stripped.endswith("Z"):
            stripped = stripped[:-1] + "+00:00"
        try:
            return datetime.fromisoformat(stripped)
        except ValueError:
            return None
    return None


def _extract_host_candidate(value: Any) -> str:
    if value in (None, "",):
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
        host = host.split("@")[-1]
    if ":" in host:
        host = host.split(":", 1)[0]

    return host.strip()


def _decode_banner_value(payload: Mapping[str, Any]) -> Optional[Union[str, bytes]]:
    banner_value = _coerce_str(payload.get("banner"))
    if banner_value:
        return banner_value

    encoded_value = payload.get("banner-b64")
    if encoded_value in (None, "",):
        return None

    if isinstance(encoded_value, str):
        try:
            raw_bytes = encoded_value.encode("ascii")
        except UnicodeEncodeError:
            return None
    elif isinstance(encoded_value, (bytes, bytearray)):
        raw_bytes = bytes(encoded_value)
    else:
        return None

    try:
        decoded = base64.b64decode(raw_bytes, validate=True)
    except (ValueError, binascii.Error):
        return None

    return decoded


def _coerce_indicator(
    value: Any,
    indicator_type: IndicatorType,
    *,
    client: Optional["ValidinClient"] = None,
) -> Optional[Indicator]:
    text_value = _coerce_str(value)
    if not text_value:
        return None

    if indicator_type == IndicatorType.DOMAIN:
        try:
            return Domain(value=text_value, client=client)
        except Exception:
            return Indicator(value=text_value, type=IndicatorType.STRING, client=client)

    if indicator_type == IndicatorType.IP:
        try:
            return IP(value=text_value, client=client)
        except Exception:
            return Indicator(value=text_value, type=IndicatorType.STRING, client=client)

    return Indicator(value=text_value, type=indicator_type, client=client)


def _host_like_indicator(
    value: Any,
    *,
    client: Optional["ValidinClient"] = None,
) -> Optional[Indicator]:
    candidate = _extract_host_candidate(value)
    if not candidate:
        return None

    try:
        detected = IndicatorType(detect_indicator_type(candidate))
    except ValueError:
        detected = IndicatorType.STRING

    if detected == IndicatorType.DOMAIN:
        return _coerce_indicator(candidate, IndicatorType.DOMAIN, client=client)
    if detected == IndicatorType.IP:
        return _coerce_indicator(candidate, IndicatorType.IP, client=client)
    return Indicator(value=candidate, type=IndicatorType.STRING, client=client)


def _hash_indicator(value: Any, *, client: Optional["ValidinClient"] = None):
    return _coerce_indicator(value, IndicatorType.HASH, client=client)


def _has_certificate_info(payload: Mapping[str, Any]) -> bool:
    if not isinstance(payload, Mapping):
        return False
    if payload.get("cert") or payload.get("cert_details"):
        return True
    if payload.get("cert_fingerprint_sha256"):
        return True
    serials = payload.get("cert_chain_serials")
    if isinstance(serials, Iterable):
        return any(str(item).strip() for item in serials if item not in (None, ""))
    return False


def _indicator_to_dict(indicator: Optional[Indicator]):
    return indicator.to_dict() if indicator else None


@dataclass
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
            "http-equiv": self.http_equiv,
        }
        data.update(self.extras)
        return {key: value for key, value in data.items() if value not in (None, "")}


@dataclass
class ExternalLinks:
    meta: Tuple[Indicator, ...] = field(default_factory=tuple)
    links: Tuple[Indicator, ...] = field(default_factory=tuple)
    js: Tuple[Indicator, ...] = field(default_factory=tuple)
    anchors: Tuple[Indicator, ...] = field(default_factory=tuple)

    @classmethod
    def from_payload(
        cls,
        payload: Any,
        *,
        client: Optional["ValidinClient"] = None,
    ) -> "ExternalLinks":
        if not isinstance(payload, Mapping):
            return cls()

        return cls(
            meta=cls._build_entries(payload.get("meta"), client=client),
            links=cls._build_entries(payload.get("links"), client=client),
            js=cls._build_entries(payload.get("js"), client=client),
            anchors=cls._build_entries(payload.get("anchors"), client=client),
        )

    @staticmethod
    def _build_entries(values: Any, *, client: Optional["ValidinClient"]) -> Tuple[Indicator, ...]:
        indicators = []
        for value in values or []:
            indicator = _host_like_indicator(value, client=client)
            if indicator is None:
                continue
            indicators.append(indicator)
        return tuple(indicators)

    def to_dict(self) -> dict:
        return {
            "meta": [_indicator_to_dict(item) for item in self.meta],
            "links": [_indicator_to_dict(item) for item in self.links],
            "js": [_indicator_to_dict(item) for item in self.js],
            "anchors": [_indicator_to_dict(item) for item in self.anchors],
        }

    def __bool__(self) -> bool:
        return any((self.meta, self.links, self.js, self.anchors))


@dataclass
class Crawl:
    host: Optional[Indicator] = None
    ip: Optional[Indicator] = None
    scheme: Optional[str] = None
    port: Optional[int] = None
    type: Optional[int] = None
    time: Optional[datetime] = None
    banner: Optional[Union[str, bytes]] = None
    title: Optional[str] = None
    meta: Tuple[MetaTag, ...] = field(default_factory=tuple)
    length: Optional[int] = None
    ext_links: Optional[ExternalLinks] = None
    body_hash: Optional[Indicator] = None
    favicon_hash: Optional[Indicator] = None
    class_0_hash: Optional[Indicator] = None
    class_1_hash: Optional[Indicator] = None
    banner_0_hash: Optional[Indicator] = None
    header_hash: Optional[Indicator] = None
    date_info: Optional[Mapping[str, Any]] = None
    start_line: Optional[str] = None
    response_line: Optional[str] = None
    banner_full: Tuple[str, ...] = field(default_factory=tuple)
    certificate: Optional[Certificate] = None
    client: Optional["ValidinClient"] = None

    @classmethod
    def from_payload(
        cls,
        payload: Mapping[str, Any],
        *,
        client: Optional["ValidinClient"] = None,
    ) -> "Crawl":
        if not isinstance(payload, Mapping):
            raise TypeError("payload must be a mapping")

        host_indicator = _host_like_indicator(payload.get("host"), client=client)
        ip_indicator = _coerce_indicator(payload.get("ip"), IndicatorType.IP, client=client)

        meta_entries = tuple(
            entry for entry in (MetaTag.from_payload(item) for item in payload.get("meta", []) or [])
            if entry is not None
        )

        ext_links_payload = payload.get("ext_links")
        external_links = ExternalLinks.from_payload(ext_links_payload, client=client)
        if not external_links:
            external_links = None

        certificate = None
        if _has_certificate_info(payload):
            certificate = Certificate.from_host_response_payload(payload, client=client)

        return cls(
            host=host_indicator,
            ip=ip_indicator,
            scheme=_coerce_str(payload.get("scheme")),
            port=_coerce_int(payload.get("port")),
            type=_coerce_int(payload.get("type")),
            time=_parse_timestamp(payload.get("time")),
            banner=_decode_banner_value(payload),
            title=_coerce_str(payload.get("title")),
            meta=meta_entries,
            length=_coerce_int(payload.get("length")),
            ext_links=external_links,
            body_hash=_hash_indicator(payload.get("body_hash"), client=client),
            favicon_hash=_hash_indicator(payload.get("favicon_hash"), client=client),
            class_0_hash=_hash_indicator(payload.get("class_0_hash"), client=client),
            class_1_hash=_hash_indicator(payload.get("class_1_hash"), client=client),
            banner_0_hash=_hash_indicator(payload.get("banner_0_hash"), client=client),
            header_hash=_hash_indicator(payload.get("header_hash"), client=client),
            date_info=dict(payload.get("date_info", {}) or {}) or None,
            start_line=_coerce_str(payload.get("start_line")),
            response_line=_coerce_str(payload.get("response_line")),
            banner_full=tuple(_coerce_str(line) for line in (payload.get("banner_full") or []) if _coerce_str(line)),
            certificate=certificate,
            client=client,
        )

    def to_dict(self) -> dict:
        return {
            "host": _indicator_to_dict(self.host),
            "ip": _indicator_to_dict(self.ip),
            "scheme": self.scheme,
            "port": self.port,
            "type": self.type,
            "time": self.time.isoformat() if self.time else None,
            "banner": self.banner,
            "title": self.title,
            "meta": [entry.to_dict() for entry in self.meta],
            "length": self.length,
            "ext_links": self.ext_links.to_dict() if self.ext_links else None,
            "body_hash": _indicator_to_dict(self.body_hash),
            "favicon_hash": _indicator_to_dict(self.favicon_hash),
            "class_0_hash": _indicator_to_dict(self.class_0_hash),
            "class_1_hash": _indicator_to_dict(self.class_1_hash),
            "banner_0_hash": _indicator_to_dict(self.banner_0_hash),
            "header_hash": _indicator_to_dict(self.header_hash),
            "date_info": dict(self.date_info) if self.date_info else None,
            "start_line": self.start_line,
            "response_line": self.response_line,
            "banner_full": list(self.banner_full),
            "certificate": self.certificate.to_dict() if self.certificate else None,
        }

    def _fetch_content(
        self,
        indicator: Optional[Indicator],
        *,
        content_type: str,
    ) -> Optional[bytes]:
        if indicator is None:
            raise ValueError(f"{content_type} hash is required to fetch {content_type} content")
        if self.client is None:
            raise ValueError("Crawl is not associated with a ValidinClient instance")

        payload = self.client.get_full_content(indicator, type=content_type)
        if not isinstance(payload, Mapping):
            return None
        result = payload.get("result")
        if result is None:
            return None
        if isinstance(result, (bytes, bytearray)):
            return bytes(result)
        if isinstance(result, str):
            try:
                return base64.b64decode(result)
            except (ValueError, binascii.Error):
                raise ValueError(f"Received invalid base64 response for {content_type} content")
        raise TypeError(f"Unexpected payload format for {content_type} content")

    def favicon(self) -> Optional[bytes]:
        """
        Retrieve the favicon bytes associated with this crawl.
        """

        return self._fetch_content(self.favicon_hash, content_type="favicon")

    def html(self) -> Optional[bytes]:
        """
        Retrieve the HTML body associated with this crawl.
        """

        return self._fetch_content(self.body_hash, content_type="html")
