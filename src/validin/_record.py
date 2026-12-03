"""The fields every record's ``to_dict()`` starts with.

``key`` is what the record is about, ``key_type`` what kind of thing that is
(an indicator type such as ``domain``, or an id kind such as ``project_id``),
``type`` the record kind, and ``first_seen`` / ``last_seen`` when it was
observed (``None`` for records that aren't observations, like projects).
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Optional

from .indicator import Indicator


def iso(value: Optional[datetime]) -> Optional[str]:
    return value.isoformat() if value else None


def core_fields(
    key: Any,
    key_type: Optional[str],
    record_type: str,
    first_seen: Optional[datetime] = None,
    last_seen: Optional[datetime] = None,
) -> dict:
    if isinstance(key, Indicator):
        key, key_type = key.value, key.type.value
    if key in (None, ""):
        key, key_type = None, None
    return {"key": key, "key_type": key_type, "type": record_type,
            "first_seen": iso(first_seen), "last_seen": iso(last_seen)}
