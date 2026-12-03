"""Content models for decoded HTML fetches."""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field
from typing import Any, Mapping, Optional

from .indicator import Indicator, IndicatorType


def _coerce_str(value: Any) -> Optional[str]:
    if value in (None, ""):
        return None
    return str(value)


def _coerce_bool(value: Any) -> Optional[bool]:
    if value is None:
        return None
    return bool(value)


@dataclass(frozen=True)
class ContentResource:
    type: Optional[str] = None
    url: Optional[str] = None
    domain: Optional[str] = None

    @classmethod
    def from_payload(cls, payload: Any) -> Optional["ContentResource"]:
        if not isinstance(payload, Mapping):
            return None

        return cls(
            type=_coerce_str(payload.get("type")),
            url=_coerce_str(payload.get("url")),
            domain=_coerce_str(payload.get("domain")),
        )

    def to_dict(self) -> dict:
        return {
            "type": self.type,
            "url": self.url,
            "domain": self.domain,
        }


@dataclass(frozen=True)
class ContentIndicator:
    host: Optional[str] = None
    is_ip: Optional[bool] = None
    source: Optional[str] = None

    @classmethod
    def from_payload(cls, payload: Any) -> Optional["ContentIndicator"]:
        if not isinstance(payload, Mapping):
            return None

        return cls(
            host=_coerce_str(payload.get("host")),
            is_ip=_coerce_bool(payload.get("is_ip")),
            source=_coerce_str(payload.get("source")),
        )

    def to_dict(self) -> dict:
        return {
            "host": self.host,
            "is_ip": self.is_ip,
            "source": self.source,
        }


# What a content hash can point at, and the hash each kind is keyed by.
CONTENT_KINDS = {"html": "sha1", "cert": "sha1", "favicon": "md5"}
_CERT_LINE = re.compile(r"^\s*(Subject|Issuer|Not Before|Not After)\s*:\s*(.+?)\s*$", re.MULTILINE)


@dataclass(frozen=True)
class Content:
    """A page body (``kind="html"``), certificate (``"cert"``) or favicon
    (``"favicon"``) fetched by its hash."""

    result: Optional[str] = None
    hash: Optional[str] = None
    text: Optional[str] = None
    resources: tuple[ContentResource, ...] = field(default_factory=tuple)
    indicators: tuple[ContentIndicator, ...] = field(default_factory=tuple)
    kind: str = "html"
    pem: Optional[str] = None
    human_readable: Optional[str] = None
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_payload(cls, payload: Mapping[str, Any], kind: str = "html") -> "Content":
        if not isinstance(payload, Mapping):
            raise TypeError("payload must be a mapping")

        resources = tuple(
            entry
            for entry in (ContentResource.from_payload(item) for item in payload.get("resources", []) or [])
            if entry is not None
        )
        indicators = tuple(
            entry
            for entry in (ContentIndicator.from_payload(item) for item in payload.get("indicators", []) or [])
            if entry is not None
        )

        return cls(
            result=_coerce_str(payload.get("result")),
            hash=_coerce_str(payload.get("hash")),
            text=_coerce_str(payload.get("text")),
            resources=resources,
            indicators=indicators,
            kind=kind,
            pem=_coerce_str(payload.get("pem")),
            human_readable=_coerce_str(payload.get("human_readable")),
            raw=dict(payload),
        )

    def html(self) -> Optional[str]:
        if self.result is None or self.kind != "html":
            return None
        try:
            decoded = base64.b64decode(self.result)
        except (ValueError, TypeError):
            return None
        return decoded.decode("utf-8", errors="replace")

    def data(self) -> Optional[bytes]:
        """The favicon image bytes (``kind="favicon"``)."""
        if self.result is None or self.kind != "favicon":
            return None
        try:
            return base64.b64decode(self.result)
        except (ValueError, TypeError):
            return None

    def certificate_fields(self) -> dict:
        """Subject, issuer and validity read from the certificate dump (``kind="cert"``)."""
        names = {"Subject": "subject", "Issuer": "issuer", "Not Before": "not_before", "Not After": "not_after"}
        found: dict = {}
        for label, value in _CERT_LINE.findall(self.human_readable or ""):
            found.setdefault(names[label], value)
        return found

    @property
    def value(self) -> Optional[str]:
        return self.html()

    @property
    def result_key(self) -> Optional[Indicator]:
        if self.hash is None:
            return None
        return Indicator(self.hash, IndicatorType.HASH)

    def dedupe_key(self) -> tuple:
        return (
            self.kind,
            self.hash,
            self.result,
            self.text,
            self.pem,
            tuple(tuple(entry.to_dict().items()) for entry in self.resources),
            tuple(tuple(entry.to_dict().items()) for entry in self.indicators),
        )

    def to_dict(self) -> dict:
        """Kind-specific fields: decoded ``html`` (the base64 ``result`` stays on
        the object), certificate ``pem`` and fields, or favicon ``data_b64``."""
        row = {
            "key": self.hash,
            "key_type": "hash" if self.hash else None,
            "type": "CONTENT",
            "first_seen": None,
            "last_seen": None,
            "kind": self.kind,
            "hash": self.hash,
        }
        if self.kind == "cert":
            row.update(self.certificate_fields())
            row.update({"pem": self.pem, "human_readable": self.human_readable})
        elif self.kind == "favicon":
            data = self.data()
            row.update({"data_b64": self.result, "size": len(data) if data is not None else None})
        else:
            row.update({
                "html": self.html(),
                "text": self.text,
                "resources": [entry.to_dict() for entry in self.resources],
                "indicators": [entry.to_dict() for entry in self.indicators],
                "resource_count": len(self.resources),
                "indicator_count": len(self.indicators),
            })
        return row
