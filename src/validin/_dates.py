"""Timestamp parsing and date windows shared by API endpoints and records.

Parsing options preserve endpoint-specific formats and timezone conventions.
Query dates remain separate from response parsing: strings are sent as supplied.
"""

from __future__ import annotations

from datetime import date, datetime, time, timezone
from typing import Any, Optional, Union

DateLike = Union[str, int, float, datetime, date]


def parse_timestamp(value: Any, *, assume_utc: bool = False,
                    utc_suffix: bool = False, compact: bool = False,
                    numeric_strings: bool = True) -> Optional[datetime]:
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
        if utc_suffix and stripped.endswith(" UTC"):
            stripped = stripped[:-4] + "+00:00"
        if stripped.endswith("Z"):
            stripped = stripped[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(stripped)
            return parsed.replace(tzinfo=timezone.utc) if assume_utc and parsed.tzinfo is None else parsed
        except ValueError:
            pass
        if numeric_strings:
            try:
                return datetime.fromtimestamp(float(stripped), tz=timezone.utc)
            except ValueError:
                pass
        if compact:
            try:
                return datetime.strptime(stripped, "%Y%m%dT%H%M%S%z")
            except ValueError:
                pass

    return None


def normalize_timestamp(value: Optional[DateLike]) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, date):
        return datetime.combine(value, time.min).isoformat()
    if isinstance(value, (int, float)):
        return str(int(value))
    return str(value)


def normalize_date(value: Optional[DateLike]) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.date().isoformat()
    if isinstance(value, date):
        return value.isoformat()
    text = str(value).strip()
    return text or None


def date_window(first_seen: Optional[DateLike] = None,
                last_seen: Optional[DateLike] = None,
                lookback: Optional[int] = None, *, date_only: bool = False) -> dict:
    """Build a query window; lookback takes precedence over explicit dates.

    Endpoint-specific range validation belongs to the caller.
    """
    if lookback is not None:
        return {"lookback": int(lookback)}
    normalize = normalize_date if date_only else normalize_timestamp
    return {name: normalized for name, value in
            (("first_seen", first_seen), ("last_seen", last_seen))
            if (normalized := normalize(value)) is not None}
