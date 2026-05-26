"""Content models for decoded HTML fetches."""

from __future__ import annotations

import base64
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


@dataclass(frozen=True)
class Content:
    result: Optional[str] = None
    hash: Optional[str] = None
    text: Optional[str] = None
    resources: tuple[ContentResource, ...] = field(default_factory=tuple)
    indicators: tuple[ContentIndicator, ...] = field(default_factory=tuple)
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_payload(cls, payload: Mapping[str, Any]) -> "Content":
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
            raw=dict(payload),
        )

    def html(self) -> Optional[str]:
        if self.result is None:
            return None
        decoded = base64.b64decode(self.result)
        return decoded.decode("utf-8", errors="replace")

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
            self.hash,
            self.result,
            self.text,
            tuple(tuple(entry.to_dict().items()) for entry in self.resources),
            tuple(tuple(entry.to_dict().items()) for entry in self.indicators),
        )

    def to_dict(self) -> dict:
        return {
            "result": self.result,
            "hash": self.hash,
            "text": self.text,
            "resources": [entry.to_dict() for entry in self.resources],
            "indicators": [entry.to_dict() for entry in self.indicators],
        }
