"""Generic result set abstraction."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Iterator, List, Mapping, Optional, Sequence, Union

from .indicator import Indicator


LeafRecord = Any


@dataclass
class ResultSet(Sequence[LeafRecord]):
    """Container with iteration and aggregation helpers."""

    records: List[Union[LeafRecord, "ResultSet"]] = field(default_factory=list)
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def __iter__(self) -> Iterator[Union[LeafRecord, "ResultSet"]]:
        return iter(self.records)

    def __len__(self) -> int:
        return len(self.records)

    def __getitem__(self, index: int) -> Union[LeafRecord, "ResultSet"]:
        return self.records[index]

    @property
    def keys(self) -> List[Any]:
        seen = set()
        keys: List[Any] = []
        for record in self._iter_leaf_records():
            value = self._extract_result_key(record)
            if value is None:
                continue
            marker = self._extract_result_marker(value)
            if marker in seen:
                continue
            seen.add(marker)
            keys.append(value)
        return keys

    @property
    def values(self) -> List[Any]:
        seen = set()
        values: List[Any] = []
        for record in self._iter_leaf_records():
            value = self._extract_result_value(record)
            if value is None:
                continue
            marker = self._extract_result_marker(value)
            if marker in seen:
                continue
            seen.add(marker)
            values.append(value)
        return values

    def to_rows(self) -> List[dict]:
        rows = []
        for record in self._iter_leaf_records():
            if hasattr(record, "to_dict"):
                rows.append(record.to_dict())
            elif isinstance(record, Mapping):
                rows.append(dict(record))
            else:
                rows.append({"value": record})
        return rows

    @property
    def errors(self) -> List[dict]:
        """Per-indicator failures from a bulk call (``indicator``, ``code``, ``status``, ``message``)."""
        errors = list(self.metadata.get("errors") or [])
        for record in self.records:
            if isinstance(record, ResultSet):
                errors.extend(record.errors)
        return errors

    @property
    def truncated(self) -> bool:
        """True when the API capped any part of this result (raise the limit to see more)."""
        if self.limited:
            return True
        return any(record.truncated for record in self.records if isinstance(record, ResultSet))

    def to_envelope(
        self,
        *,
        command: Optional[str] = None,
        query: Optional[Mapping[str, Any]] = None,
    ) -> dict:
        """The JSON shape every CLI command emits.

        ``{"command", "query", "count", "truncated", "results", "errors"}``;
        ``results`` holds one flat dict per record (see each model's ``to_dict``).
        """
        rows = self.to_rows()
        return {
            "command": command,
            "query": dict(query or {}),
            "count": len(rows),
            "truncated": self.truncated,
            "results": rows,
            "errors": self.errors,
        }

    @property
    def keys_str(self) -> List[str]:
        values = []
        for key in self.keys:
            if isinstance(key, Indicator):
                values.append(key.value)
            elif key not in (None, ""):
                values.append(str(key))
        return values

    def aggregate(self) -> "ResultSet":
        flattened: List[LeafRecord] = []
        seen = set()

        for record in self._iter_leaf_records():
            dedupe_key = self._extract_dedupe_key(record)
            if dedupe_key in seen:
                continue
            seen.add(dedupe_key)
            flattened.append(record)

        child_metadata = [
            record.metadata
            for record in self.records
            if isinstance(record, ResultSet)
        ]
        metadata = dict(self.metadata)
        if child_metadata:
            metadata["children"] = child_metadata
            metadata["bulk"] = True
        # The children are flattened away, so carry their status up: truncated
        # and errors would otherwise forget a capped child or a nested failure.
        metadata["limited"] = self.truncated
        metadata["errors"] = self.errors
        metadata["aggregated"] = True

        return ResultSet(records=flattened, metadata=metadata)

    @property
    def query_key(self) -> Optional[str]:
        return self.metadata.get("query_key")

    @property
    def query_opts(self) -> Mapping[str, Any]:
        return self.metadata.get("query_opts", {})

    @property
    def status(self) -> Optional[str]:
        return self.metadata.get("status")

    @property
    def records_returned(self) -> Optional[int]:
        return self.metadata.get("records_returned")

    @property
    def limited(self) -> bool:
        return bool(self.metadata.get("limited", False))

    def _iter_leaf_records(self) -> Iterator[LeafRecord]:
        for record in self.records:
            if isinstance(record, ResultSet):
                yield from record._iter_leaf_records()
            else:
                yield record

    @staticmethod
    def _extract_result_key(record: Any) -> Optional[Any]:
        value = getattr(record, "result_key", None)
        if value is None and hasattr(record, "key"):
            value = getattr(record, "key")
        if value in (None, ""):
            return None
        return value

    @staticmethod
    def _extract_result_value(record: Any) -> Optional[Any]:
        value = getattr(record, "value", record)
        if value in (None, ""):
            return None
        return value

    @classmethod
    def _extract_result_marker(cls, value: Any) -> Any:
        if isinstance(value, Indicator):
            return (value.type.value, value.value)
        return cls._make_hashable(value)

    @staticmethod
    def _extract_dedupe_key(record: Any) -> Any:
        if hasattr(record, "dedupe_key"):
            candidate = record.dedupe_key
            return candidate() if callable(candidate) else candidate
        if hasattr(record, "to_dict"):
            return ResultSet._make_hashable(record.to_dict())
        return record

    @staticmethod
    def _make_hashable(value: Any) -> Any:
        if isinstance(value, Indicator):
            return (value.type.value, value.value)
        if isinstance(value, Mapping):
            return tuple(
                sorted((key, ResultSet._make_hashable(item)) for key, item in value.items())
            )
        if isinstance(value, (list, tuple)):
            return tuple(ResultSet._make_hashable(item) for item in value)
        if isinstance(value, set):
            return tuple(sorted(ResultSet._make_hashable(item) for item in value))
        if hasattr(value, "to_dict"):
            return ResultSet._make_hashable(value.to_dict())

        try:
            hash(value)
        except TypeError:
            return repr(value)

        return value
