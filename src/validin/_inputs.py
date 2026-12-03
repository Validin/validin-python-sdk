"""Small input conversions shared by models and API mixins."""

from collections.abc import Sequence
from typing import Any, Optional
from urllib.parse import quote

from .indicator import Indicator


def optional_str(value: Any) -> Optional[str]:
    return None if value in (None, "") else str(value)


def optional_int(value: Any) -> Optional[int]:
    if value in (None, ""):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def is_many(value: Any, scalar_types: tuple = (str, bytes, bytearray, Indicator)) -> bool:
    """Detect sequences while retaining each endpoint's scalar input policy."""
    return isinstance(value, Sequence) and not isinstance(value, scalar_types)


def url_segment(value: Any, field: str) -> str:
    text = str(value if value is not None else "").strip()
    if not text:
        raise ValueError(f"{field} must not be empty")
    return quote(text, safe="")
