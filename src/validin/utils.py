from __future__ import annotations

from datetime import date, datetime, time
from ipaddress import ip_address
from typing import Iterable, Optional, Union

from .indicator import IndicatorType

ANNOTATE_OPTIONS = {"tags", "popularity", "intel"}
DOMAIN_ALLOWED = set("abcdefghijklmnopqrstuvwxyz0123456789.-_")


def normalize_indicator_type(indicator_type) -> Optional[str]:
    """
    Convert indicator type inputs (enum/string) into a canonical string usable in requests.
    """

    if indicator_type is None:
        return None

    if isinstance(indicator_type, IndicatorType):
        return indicator_type.value

    if isinstance(indicator_type, str):
        normalized = indicator_type.lower()
        indicator_values = {item.value for item in IndicatorType}
        if normalized in indicator_values:
            return normalized
        raise ValueError(f"Unsupported indicator type '{indicator_type}'")

    raise TypeError("indicator_type must be an IndicatorType or string")


def detect_indicator_type(value: str) -> str:
    """
    Best-effort detection of indicator type based on value.
    """

    if not value:
        raise ValueError("Value cannot be empty when detecting indicator type.")

    try:
        ip_address(value)
        return IndicatorType.IP.value
    except ValueError:
        pass

    lowered = value.lower()
    if all(char in DOMAIN_ALLOWED for char in lowered):
        return IndicatorType.DOMAIN.value

    return IndicatorType.STRING.value


def normalize_timestamp(
    value: Optional[Union[str, int, float, datetime, date]]
) -> Optional[str]:
    """
    Convert various timestamp inputs into ISO8601 strings (or str(int) for integers).
    """

    if value is None:
        return None

    if isinstance(value, datetime):
        return value.isoformat()

    if isinstance(value, date):
        return datetime.combine(value, time.min).isoformat()

    if isinstance(value, (int, float)):
        return str(int(value))

    if isinstance(value, str):
        return value

    raise TypeError("Timestamps must be str, int, float, date, or datetime")


def normalize_annotate(value) -> Optional[str]:
    """
    Normalize annotate flag input into a comma-delimited string for the request.
    """

    if value in (None, False):
        return None

    if value is True:
        return ",".join(sorted(ANNOTATE_OPTIONS))

    if isinstance(value, str):
        value_set = {value.lower()}
    else:
        try:
            value_set = {item.lower() for item in value}  # type: ignore
        except TypeError as exc:  # Not iterable
            raise TypeError(
                "annotate must be a bool, one of 'tags','popularity','intel', or an iterable of those strings"
            ) from exc

    invalid = value_set - ANNOTATE_OPTIONS
    if invalid:
        raise ValueError(f"Unsupported annotate options: {', '.join(sorted(invalid))}")

    return ",".join(sorted(value_set))
