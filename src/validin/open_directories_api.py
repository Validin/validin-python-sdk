"""Open-directory endpoints, mixed into :class:`validin.Client`.

These endpoints are in beta and need the open-directories role on the account.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Any, Dict, Iterable, List, Mapping, Optional, Union

from ._dates import DateLike, date_window
from ._inputs import is_many
from .indicator import Indicator, IndicatorType
from .open_directory import (
    OpenDirCapture,
    OpenDirCrawl,
    OpenDirDirectory,
    OpenDirDocument,
    OpenDirEntry,
    OpenDirFile,
    OpenDirFileContent,
)
from ._pacing import _BulkPacer
from .errors import UnsupportedIndicatorError
from .result_set import ResultSet

OPEN_DIR_QUERY_MAX_LIMIT = 20_000
OPEN_DIR_URL_MAX_LIMIT = 5_000
OPEN_DIR_ENTRIES_MAX_PAGE_SIZE = 1_000
OPEN_DIR_ENTRY_SORTS = ("name", "size", "last_modified")

_DOC_ID = re.compile(r"\A[0-9a-f]{14}(?:[0-9a-f]{4})?\Z")  # crawl (14) or dir/file (18)
_FILE_ID = re.compile(r"\A[0-9a-f]{18}\Z")
_HASH = re.compile(r"\A(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})\Z")


def _doc_id(value: Any, pattern: re.Pattern, what: str) -> str:
    # Files carry file_id; directories and entries carry id (plus their parent
    # crawl_id, which must not win); crawls carry only crawl_id.
    for attr in ("file_id", "id", "crawl_id"):
        found = getattr(value, attr, None)
        if found:
            value = found
            break
    text = str(value)
    text = text.strip().lower()
    if not pattern.match(text):
        raise ValueError(f"Invalid {what}: {text!r}")
    return text


class OpenDirectoriesMixin:
    """Search and browse Validin's index of crawled open directories."""

    # -- lookups ----------------------------------------------------------

    def open_directories(
        self,
        indicator: Union[Indicator, str, Sequence[Union[Indicator, str]]],
        *,
        wildcard: Optional[bool] = None,
        limit: Optional[int] = None,
        first_seen: Optional[DateLike] = None,
        last_seen: Optional[DateLike] = None,
        lookback: Optional[int] = None,
        annotate: Optional[bool] = None,
    ) -> ResultSet:
        """Open-directory crawls observed on a domain, IP, or CIDR, newest first.

        ``wildcard`` (domains only) includes subdomains. ``annotate`` adds
        ``host_intel`` and ``ip_intel`` to each crawl.
        """

        def run(item: Union[Indicator, str]) -> ResultSet:
            indicator_obj = self._coerce_indicator(item)
            if indicator_obj.type == IndicatorType.DOMAIN:
                path = f"api/axon/domain/opendirs/{indicator_obj.value}"
            elif indicator_obj.type in (IndicatorType.IP, IndicatorType.CIDR):
                if wildcard is not None:
                    raise ValueError("wildcard only applies to domain lookups")
                path = f"api/axon/ip/opendirs/{indicator_obj.value}"
            else:
                raise UnsupportedIndicatorError("open_directories supports domain, ip, or cidr indicators")
            params = self._open_dir_window(limit, first_seen, last_seen, lookback, OPEN_DIR_QUERY_MAX_LIMIT)
            if wildcard is not None:
                params["wildcard"] = bool(wildcard)
            if annotate:
                params["annotate"] = "intel"
            payload = self._get(path, params=params or None)
            return self._open_dir_result_set(payload, "opendirs", OpenDirCrawl, indicator_obj.value)

        if is_many(indicator, (str, Indicator)):
            return self._run_bulk_query(indicator, run)
        return run(indicator)

    def open_directories_by_url(self, url: str, *, limit: Optional[int] = None) -> ResultSet:
        """Every capture of one exact http(s) URL, newest first.

        This is an index lookup; Validin does not fetch the URL. Trailing
        slashes matter: ``/files`` and ``/files/`` are different URLs.
        """
        url = str(url).strip()
        if not url.lower().startswith(("http://", "https://")):
            raise ValueError("url must be an absolute http:// or https:// URL")
        params: Dict[str, Any] = {"url": url}
        if limit is not None:
            params["limit"] = self._bounded_int(limit, 1, OPEN_DIR_URL_MAX_LIMIT, "limit")
        payload = self._get("api/axon/opendirs/url", params=params)
        return self._open_dir_result_set(payload, "captures", OpenDirCapture, url)

    def query_open_directories(
        self,
        query: str,
        *,
        limit: Optional[int] = None,
        first_seen: Optional[DateLike] = None,
        last_seen: Optional[DateLike] = None,
        lookback: Optional[int] = None,
        include_files: bool = False,
        include_fields: Optional[Iterable[str]] = None,
        annotate: Optional[bool] = None,
    ) -> ResultSet:
        """Run an ``open_dir.*`` query, e.g. ``open_dir.file.ext = "exe"``.

        The server waits up to 60 seconds. A timed-out search sets
        ``metadata["timed_out"]`` and adds a ``timed_out`` entry to ``errors``;
        ``truncated`` reports the result limit. ``include_files`` adds up to 50
        matching files per crawl and needs an ``open_dir.file.*`` clause.
        """
        query = str(query or "").strip()
        if not query:
            raise ValueError("query must not be empty")
        params = self._open_dir_window(limit, first_seen, last_seen, lookback, OPEN_DIR_QUERY_MAX_LIMIT)
        params["query_string"] = query
        if include_files:
            params["include_files"] = True
        if include_fields:
            params["include_fields"] = ",".join(str(f).strip() for f in include_fields if str(f).strip())
        if annotate:
            params["annotate"] = "intel"
        payload = self._get("api/axon/opendirs/query", params=params)
        return self._open_dir_result_set(payload, "opendirs", OpenDirCrawl, query)

    def open_directory_files_by_hash(
        self,
        file_hash: Union[str, Indicator, Sequence[Union[str, Indicator]]],
        *,
        limit: Optional[int] = None,
        first_seen: Optional[DateLike] = None,
        last_seen: Optional[DateLike] = None,
        lookback: Optional[int] = None,
    ) -> ResultSet:
        """Captured files matching an MD5, SHA-1, or SHA-256, newest first.

        ``limit`` caps how many crawls are searched, not how many files return.
        Pass a list of hashes for a bulk lookup.
        """
        params = self._open_dir_window(limit, first_seen, last_seen, lookback, OPEN_DIR_QUERY_MAX_LIMIT)

        def coerce(value: Any) -> str:
            return _doc_id(str(value), _HASH, "hash (expected MD5, SHA-1, or SHA-256)")

        def run(hash_value: str) -> ResultSet:
            payload = self._get(f"api/axon/opendirs/file/hash/{hash_value}", params=params or None)
            return self._open_dir_result_set(payload, "files", OpenDirFile, hash_value)

        if is_many(file_hash, (str, Indicator)):
            return self._run_bulk_query(file_hash, run, coerce=coerce)
        return run(coerce(file_hash))

    # -- browsing ---------------------------------------------------------

    def get_open_directory(self, doc_id: Union[str, OpenDirCrawl, OpenDirEntry, OpenDirFile]) -> OpenDirDocument:
        """Metadata for a crawl (14-hex id), or a directory or file (18-hex id)."""
        doc_id = _doc_id(doc_id, _DOC_ID, "open-directory id (expected 14 or 18 hex characters)")
        payload = self._get(f"api/axon/opendirs/{doc_id}")
        record = payload.get("record") or {}
        kind = payload.get("object_type")
        if kind == "crawl":
            return OpenDirCrawl.from_api(record)
        if kind == "dir":
            return OpenDirDirectory.from_api(record)
        return OpenDirFile.from_api(record)

    def open_directory_entries(
        self,
        doc_id: Union[str, OpenDirCrawl, OpenDirDirectory, OpenDirEntry],
        *,
        recursive: bool = False,
        entry_type: Optional[str] = None,
        sort: str = "name",
        order: str = "asc",
        page: Optional[int] = None,
        page_size: Optional[int] = None,
    ) -> ResultSet:
        """List a directory's children. A crawl id lists its starting directory.

        ``recursive`` flattens everything beneath the directory (the API caps
        this at 10,000 entries and sets ``limited``). ``entry_type`` is "file"
        or "dir". With no ``page``, every page is fetched.
        """
        doc_id = _doc_id(doc_id, _DOC_ID, "open-directory id (expected 14 or 18 hex characters)")
        if sort not in OPEN_DIR_ENTRY_SORTS:
            raise ValueError(f"sort must be one of {', '.join(OPEN_DIR_ENTRY_SORTS)}")
        if order not in ("asc", "desc"):
            raise ValueError("order must be 'asc' or 'desc'")
        if entry_type not in (None, "file", "dir"):
            raise ValueError("entry_type must be 'file', 'dir', or None")

        params: Dict[str, Any] = {"sort": sort, "order": order}
        if recursive:
            params["recursive"] = True
        if entry_type:
            params["type"] = entry_type
        path = f"api/axon/opendirs/{doc_id}/entries"

        if page is not None:
            params["page"] = self._bounded_int(page, 0, 10**9, "page")
            params["pagesize"] = self._bounded_int(page_size or 100, 1, OPEN_DIR_ENTRIES_MAX_PAGE_SIZE, "page_size")
            payload = self._get(path, params=params)
            return self._entries_result_set([payload], doc_id)

        params["pagesize"] = self._bounded_int(
            page_size or OPEN_DIR_ENTRIES_MAX_PAGE_SIZE, 1, OPEN_DIR_ENTRIES_MAX_PAGE_SIZE, "page_size"
        )
        payloads: List[Mapping[str, Any]] = []
        pacer = _BulkPacer()
        current = 0
        while True:
            page_params = {**params, "page": current}
            payload = self._run_bulk_attempts(
                lambda: self._get(path, params=page_params), pacer
            )
            payloads.append(payload)
            total = int(payload.get("total") or 0)
            if (current + 1) * params["pagesize"] >= total:
                break
            current += 1
        return self._entries_result_set(payloads, doc_id)

    def open_directory_file_content(
        self,
        file: Union[str, OpenDirFile, OpenDirEntry],
    ) -> OpenDirFileContent:
        """Download a captured file by 18-hex file id, or by MD5/SHA-1/SHA-256.

        A hash lookup returns the newest capture whose body is still available.
        The bytes are returned in memory; treat them as potentially malicious.
        """
        if isinstance(file, (OpenDirFile, OpenDirEntry)):
            file_id = file.file_id if isinstance(file, OpenDirFile) else file.id
            if not file_id:
                raise ValueError("This entry was not fetched by the crawler, so it has no content")
            path = f"api/axon/opendirs/file/{_doc_id(file_id, _FILE_ID, 'file id')}/content"
        else:
            text = str(file).strip().lower()
            if _FILE_ID.match(text):
                path = f"api/axon/opendirs/file/{text}/content"
            elif _HASH.match(text):
                path = f"api/axon/opendirs/file/hash/{text}/content"
            else:
                raise ValueError("Expected an 18-hex file id or an MD5, SHA-1, or SHA-256 hash")
        return OpenDirFileContent.from_api(self._get(path))

    # -- helpers ----------------------------------------------------------

    def _open_dir_window(
        self,
        limit: Optional[int],
        first_seen: Optional[DateLike],
        last_seen: Optional[DateLike],
        lookback: Optional[int],
        max_limit: int,
    ) -> Dict[str, Any]:
        params: Dict[str, Any] = {}
        if limit is not None:
            params["limit"] = self._bounded_int(limit, 1, max_limit, "limit")
        if lookback is not None:
            lookback = self._bounded_int(lookback, 1, 10**6, "lookback")
        params.update(date_window(first_seen, last_seen, lookback, date_only=True))
        return params

    @staticmethod
    def _open_dir_result_set(payload: Mapping[str, Any], records_key: str, model: Any, query_key: str) -> ResultSet:
        items = (payload.get("records") or {}).get(records_key) or []
        records = [model.from_api(item) for item in items if isinstance(item, Mapping)]
        timed_out = bool(payload.get("timed_out", False))
        # A timed-out search is partial: report it as an error so an empty
        # result can't pass for a complete negative.
        errors = [{
            "indicator": None,
            "code": "timed_out",
            "status": None,
            "message": "The search hit the server's time limit; results are incomplete. "
                       "Narrow the query or the date window.",
        }] if timed_out else []
        return ResultSet(
            records=records,
            metadata={
                "query_key": payload.get("query_key", query_key),
                "query_opts": payload.get("query_opts", {}),
                "status": payload.get("status"),
                "records_returned": len(records),
                "limited": bool(payload.get("limited", False)),
                "timed_out": timed_out,
                "errors": errors,
                "raw": dict(payload),
            },
        )

    @staticmethod
    def _entries_result_set(payloads: List[Mapping[str, Any]], doc_id: str) -> ResultSet:
        records = [
            OpenDirEntry.from_api(item)
            for payload in payloads
            for item in ((payload.get("records") or {}).get("entries") or [])
            if isinstance(item, Mapping)
        ]
        last = payloads[-1] if payloads else {}
        return ResultSet(
            records=records,
            metadata={
                "query_key": doc_id,
                "path": last.get("path"),
                "total": last.get("total"),
                "records_returned": len(records),
                "limited": any(bool(p.get("limited")) for p in payloads),
                "pages_fetched": len(payloads),
                "raw": dict(last),
            },
        )
