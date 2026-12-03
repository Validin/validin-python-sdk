"""Open-directory crawl, directory, file, entry, capture, and content models.

IDs: a crawl has a 14-hex id; directories and files inside it have 18-hex ids
whose first 14 characters are the crawl id.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, List, Mapping, Optional, Union

from ._record import core_fields as _core
from .indicator import Indicator, IndicatorType


def _ts(value: Any) -> Optional[datetime]:
    if value in (None, ""):
        return None
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, tz=timezone.utc)
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        return None


def _int(value: Any) -> Optional[int]:
    try:
        return None if value in (None, "") else int(value)
    except (TypeError, ValueError):
        return None


def _iso(value: Optional[datetime]) -> Optional[str]:
    return value.isoformat() if value else None


def _host_indicator(host: Optional[str], ip: Optional[str]) -> Optional[Indicator]:
    for value in (host, ip):
        if value:
            try:
                return Indicator.from_str(str(value))
            except ValueError:
                continue
    return None


@dataclass(frozen=True)
class OpenDirFile:
    """A file captured from an open directory.

    ``size`` is what the server reported; ``captured_bytes`` is what was stored.
    Hash lookups also fill in ``scheme``, ``host``, ``ip``, and ``port``.
    """

    file_id: str
    crawl_id: Optional[str] = None
    parent_id: Optional[str] = None
    path: Optional[str] = None
    filename: Optional[str] = None
    url: Optional[str] = None
    size: Optional[int] = None
    captured_bytes: Optional[int] = None
    mime_type: Optional[str] = None
    server_content_type: Optional[str] = None
    md5: Optional[str] = None
    sha1: Optional[str] = None
    sha256: Optional[str] = None
    last_modified: Optional[str] = None
    fetched_at: Optional[datetime] = None
    error: Optional[str] = None
    scheme: Optional[str] = None
    host: Optional[str] = None
    ip: Optional[str] = None
    port: Optional[int] = None
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def from_api(cls, payload: Mapping[str, Any]) -> "OpenDirFile":
        return cls(
            file_id=str(payload.get("file_id") or payload.get("id") or ""),
            crawl_id=payload.get("crawl_id"),
            parent_id=payload.get("parent_id"),
            path=payload.get("path"),
            filename=payload.get("filename"),
            url=payload.get("url"),
            size=_int(payload.get("size")),
            captured_bytes=_int(payload.get("captured_bytes")),
            mime_type=payload.get("mime_type"),
            server_content_type=payload.get("server_content_type"),
            md5=payload.get("md5"),
            sha1=payload.get("sha1"),
            sha256=payload.get("sha256"),
            # Listing timestamps come from the remote server and are free text.
            last_modified=payload.get("last_modified"),
            fetched_at=_ts(payload.get("fetched_at")),
            error=payload.get("error"),
            scheme=payload.get("scheme"),
            host=payload.get("host"),
            ip=payload.get("ip"),
            port=_int(payload.get("port")),
            raw=dict(payload),
        )

    @property
    def key(self) -> Optional[Indicator]:
        return Indicator(self.sha256, IndicatorType.HASH) if self.sha256 else None

    @property
    def value(self) -> Optional[str]:
        return self.url

    def dedupe_key(self) -> str:
        return self.file_id

    def to_dict(self) -> dict:
        return {
            **_core(self.key, None, "OPENDIR_FILE", self.fetched_at, self.fetched_at),
            "file_id": self.file_id,
            "crawl_id": self.crawl_id,
            "parent_id": self.parent_id,
            "path": self.path,
            "filename": self.filename,
            "url": self.url,
            "size": self.size,
            "captured_bytes": self.captured_bytes,
            "mime_type": self.mime_type,
            "server_content_type": self.server_content_type,
            "md5": self.md5,
            "sha1": self.sha1,
            "sha256": self.sha256,
            "last_modified": self.last_modified,
            "fetched_at": _iso(self.fetched_at),
            "error": self.error,
            "scheme": self.scheme,
            "host": self.host,
            "ip": self.ip,
            "port": self.port,
        }


@dataclass(frozen=True)
class OpenDirCrawl:
    """One crawl of an open directory, rooted at ``url``.

    ``url`` and ``path`` are None when the starting directory is unknown.
    ``matched_files`` is filled by ``query_open_directories(include_files=True)``
    and ``host_intel``/``ip_intel`` by ``annotate=True``.
    """

    crawl_id: str
    url: Optional[str] = None
    origin: Optional[str] = None
    path: Optional[str] = None
    scheme: Optional[str] = None
    host: Optional[str] = None
    ip: Optional[str] = None
    port: Optional[int] = None
    server: Optional[str] = None
    num_dirs: Optional[int] = None
    num_files: Optional[int] = None
    total_bytes: Optional[int] = None
    error: Optional[str] = None
    started_at: Optional[datetime] = None
    ended_at: Optional[datetime] = None
    root_id: Optional[str] = None
    host_intel: Optional[Mapping[str, Any]] = None
    ip_intel: Optional[Mapping[str, Any]] = None
    matched_files: List[OpenDirFile] = field(default_factory=list)
    matched_files_total: Optional[int] = None
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def from_api(cls, payload: Mapping[str, Any]) -> "OpenDirCrawl":
        return cls(
            crawl_id=str(payload.get("crawl_id") or ""),
            url=payload.get("url"),
            origin=payload.get("origin"),
            path=payload.get("path"),
            scheme=payload.get("scheme"),
            host=payload.get("host"),
            ip=payload.get("ip"),
            port=_int(payload.get("port")),
            server=payload.get("server"),
            num_dirs=_int(payload.get("num_dirs")),
            num_files=_int(payload.get("num_files")),
            total_bytes=_int(payload.get("total_bytes")),
            error=payload.get("error"),
            started_at=_ts(payload.get("started_at")),
            ended_at=_ts(payload.get("ended_at")),
            root_id=payload.get("root_id"),
            host_intel=payload.get("host_intel"),
            ip_intel=payload.get("ip_intel"),
            matched_files=[
                OpenDirFile.from_api(item)
                for item in (payload.get("matched_files") or [])
                if isinstance(item, Mapping)
            ],
            matched_files_total=_int(payload.get("matched_files_total")),
            raw=dict(payload),
        )

    @property
    def key(self) -> Optional[Indicator]:
        """The crawled host (domain, or IP when the crawl had no hostname)."""
        return _host_indicator(self.host, self.ip)

    @property
    def value(self) -> Optional[str]:
        return self.url

    def dedupe_key(self) -> str:
        return self.crawl_id

    def to_dict(self) -> dict:
        row = {
            **_core(self.key, None, "OPENDIR_CRAWL", self.started_at, self.ended_at or self.started_at),
            "crawl_id": self.crawl_id,
            "url": self.url,
            "origin": self.origin,
            "path": self.path,
            "scheme": self.scheme,
            "host": self.host,
            "ip": self.ip,
            "port": self.port,
            "server": self.server,
            "num_dirs": self.num_dirs,
            "num_files": self.num_files,
            "total_bytes": self.total_bytes,
            "error": self.error,
            "started_at": _iso(self.started_at),
            "ended_at": _iso(self.ended_at),
        }
        if self.matched_files_total is not None:
            row["matched_files_total"] = self.matched_files_total
        return row


@dataclass(frozen=True)
class OpenDirDirectory:
    """A directory inside a crawl."""

    id: str
    crawl_id: Optional[str] = None
    parent_id: Optional[str] = None
    path: Optional[str] = None
    url: Optional[str] = None
    title: Optional[str] = None
    num_dirs: Optional[int] = None
    num_files: Optional[int] = None
    fetched_bytes: Optional[int] = None
    fetched_at: Optional[datetime] = None
    error: Optional[str] = None
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def from_api(cls, payload: Mapping[str, Any]) -> "OpenDirDirectory":
        return cls(
            id=str(payload.get("id") or ""),
            crawl_id=payload.get("crawl_id"),
            parent_id=payload.get("parent_id"),
            path=payload.get("path"),
            url=payload.get("url"),
            title=payload.get("title"),
            num_dirs=_int(payload.get("num_dirs")),
            num_files=_int(payload.get("num_files")),
            fetched_bytes=_int(payload.get("fetched_bytes")),
            fetched_at=_ts(payload.get("fetched_at")),
            error=payload.get("error"),
            raw=dict(payload),
        )

    def to_dict(self) -> dict:
        return {
            **_core(self.id, "opendir_id", "OPENDIR_DIR", self.fetched_at, self.fetched_at),
            "id": self.id,
            "crawl_id": self.crawl_id,
            "parent_id": self.parent_id,
            "path": self.path,
            "url": self.url,
            "title": self.title,
            "num_dirs": self.num_dirs,
            "num_files": self.num_files,
            "fetched_bytes": self.fetched_bytes,
            "fetched_at": _iso(self.fetched_at),
            "error": self.error,
        }


@dataclass(frozen=True)
class OpenDirEntry:
    """One child in a directory listing.

    ``type`` is "file" or "dir". Entries the crawler listed but didn't fetch
    have ``fetched=False`` and no ``id``; their size is what the listing said.
    """

    type: str
    name: Optional[str] = None
    id: Optional[str] = None
    path: Optional[str] = None
    url: Optional[str] = None
    fetched: bool = False
    size: Optional[int] = None
    item_count: Optional[int] = None
    fetched_bytes: Optional[int] = None
    mime_type: Optional[str] = None
    md5: Optional[str] = None
    sha1: Optional[str] = None
    sha256: Optional[str] = None
    last_modified: Optional[str] = None
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @property
    def is_dir(self) -> bool:
        return self.type == "dir"

    @classmethod
    def from_api(cls, payload: Mapping[str, Any]) -> "OpenDirEntry":
        return cls(
            type=str(payload.get("type") or ""),
            name=payload.get("name"),
            id=payload.get("id"),
            path=payload.get("path"),
            url=payload.get("url"),
            fetched=bool(payload.get("fetched")),
            size=_int(payload.get("size")),
            item_count=_int(payload.get("item_count")),
            fetched_bytes=_int(payload.get("fetched_bytes")),
            mime_type=payload.get("mime_type"),
            md5=payload.get("md5"),
            sha1=payload.get("sha1"),
            sha256=payload.get("sha256"),
            last_modified=payload.get("last_modified"),
            raw=dict(payload),
        )

    @property
    def key(self) -> Optional[str]:
        return self.path

    @property
    def value(self) -> Optional[str]:
        return self.url

    def dedupe_key(self) -> tuple:
        return (self.type, self.id or self.path)

    def to_dict(self) -> dict:
        return {
            **_core(self.path, "path", self.type),
            "name": self.name,
            "id": self.id,
            "path": self.path,
            "url": self.url,
            "fetched": self.fetched,
            "size": self.size,
            "item_count": self.item_count,
            "fetched_bytes": self.fetched_bytes,
            "mime_type": self.mime_type,
            "md5": self.md5,
            "sha1": self.sha1,
            "sha256": self.sha256,
            "last_modified": self.last_modified,
        }


@dataclass(frozen=True)
class OpenDirCapture:
    """One capture of an exact URL: a crawl (its starting URL), a dir, or a file."""

    id: str
    kind: str
    crawl_id: Optional[str] = None
    fetched_at: Optional[datetime] = None
    size: Optional[int] = None
    sha256: Optional[str] = None
    error: Optional[str] = None
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def from_api(cls, payload: Mapping[str, Any]) -> "OpenDirCapture":
        return cls(
            id=str(payload.get("id") or ""),
            kind=str(payload.get("kind") or ""),
            crawl_id=payload.get("crawl_id"),
            fetched_at=_ts(payload.get("fetched_at")),
            size=_int(payload.get("size")),
            sha256=payload.get("sha256"),
            error=payload.get("error"),
            raw=dict(payload),
        )

    @property
    def key(self) -> str:
        return self.id

    def dedupe_key(self) -> str:
        return self.id

    def to_dict(self) -> dict:
        return {
            **_core(self.id, "opendir_id", "OPENDIR_CAPTURE", self.fetched_at, self.fetched_at),
            "id": self.id,
            "kind": self.kind,
            "crawl_id": self.crawl_id,
            "fetched_at": _iso(self.fetched_at),
            "size": self.size,
            "sha256": self.sha256,
            "error": self.error,
        }


@dataclass(frozen=True)
class OpenDirFileContent:
    """The captured bytes of an open-directory file.

    Treat ``data`` as untrusted: open directories commonly host malware.
    ``truncated`` means the file exceeded the crawler's 1 GB download cap.
    """

    file_id: Optional[str]
    sha256: Optional[str]
    filename: Optional[str]
    truncated: bool
    data: bytes = field(repr=False)

    @classmethod
    def from_api(cls, payload: Mapping[str, Any]) -> "OpenDirFileContent":
        encoded = payload.get("result") or ""
        return cls(
            file_id=payload.get("id"),
            sha256=payload.get("hash"),
            filename=payload.get("filename"),
            truncated=bool(payload.get("truncated")),
            data=base64.b64decode(encoded) if encoded else b"",
        )

    @property
    def size(self) -> int:
        return len(self.data)

    def to_dict(self) -> dict:
        """Metadata only; the bytes never go into JSON. Use ``save()``."""
        return {
            **_core(self.sha256 or self.file_id, "hash" if self.sha256 else "opendir_id", "OPENDIR_CONTENT"),
            "file_id": self.file_id,
            "sha256": self.sha256,
            "filename": self.filename,
            "size": self.size,
            "truncated": self.truncated,
        }

    def save(self, path: Union[str, Path]) -> Path:
        """Write the bytes to ``path`` (never executed or opened) and return it."""
        target = Path(path)
        target.write_bytes(self.data)
        return target


OpenDirDocument = Union[OpenDirCrawl, OpenDirDirectory, OpenDirFile]
