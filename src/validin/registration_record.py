"""Registration history record model."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping, Optional

from .enriched_indicator import EnrichedIndicator
from .indicator import Indicator, IndicatorType
from .registration import Registration


def _parse_timestamp(value: Any) -> Optional[datetime]:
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
        if stripped.endswith("Z"):
            stripped = stripped[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(stripped)
            # Snapshot dates ("2026-11-28") carry no zone; Validin dates are UTC.
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
        except ValueError:
            try:
                return datetime.fromtimestamp(float(stripped), tz=timezone.utc)
            except ValueError:
                return None

    return None


@dataclass(frozen=True)
class RegistrationRecord:
    key: Optional[Indicator]
    type: str
    value: Optional[Registration]
    first_seen: Optional[datetime]
    last_seen: Optional[datetime]
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_api(
        cls,
        record_type: str,
        payload: Mapping[str, Any],
        *,
        query_indicator_type: IndicatorType,
    ) -> "RegistrationRecord":
        key = None
        key_value = payload.get("key")
        if key_value not in (None, ""):
            key = Indicator(str(key_value), query_indicator_type)

        key_intel = payload.get("key_intel")
        if key is not None and isinstance(key_intel, Mapping) and key_intel:
            key = EnrichedIndicator.from_intel(key, key_intel)

        # History items are flat snapshots ({"registrar": [...], "date": ..., ...});
        # accept a nested {"value": {...}} too, like the other history endpoints.
        value_payload = payload.get("value")
        if not isinstance(value_payload, Mapping):
            value_payload = payload
        value = Registration.from_payload(value_payload)

        # Snapshots carry a single observation "date" instead of first/last seen.
        first_seen = _parse_timestamp(payload.get("first_seen")) or value.snapshot_date
        last_seen = _parse_timestamp(payload.get("last_seen")) or value.snapshot_date

        return cls(
            key=key,
            type=str(record_type),
            value=value,
            first_seen=first_seen,
            last_seen=last_seen,
            raw=dict(payload),
        )

    @classmethod
    def from_live(
        cls,
        payload: Mapping[str, Any],
        *,
        indicator: Indicator,
        mode: str,
    ) -> "RegistrationRecord":
        """Build a record from a live RDAP/WHOIS lookup result.

        ``type`` is ``LIVE_RDAP`` or ``LIVE_WHOIS``. ``first_seen`` and
        ``last_seen`` are the time of the live fetch when the API reports it.
        Raw (un-normalized) results keep the RDAP JSON or WHOIS text in ``raw``
        under ``"rdap"`` / ``"whois"``.
        """
        value_payload = dict(payload)
        value_payload.setdefault("protocol", mode)
        value = Registration.from_payload(value_payload)
        fetched = value.snapshot_date
        return cls(
            key=indicator,
            type=f"LIVE_{mode.upper()}",
            value=value,
            first_seen=fetched,
            last_seen=fetched,
            raw=dict(payload),
        )

    @property
    def domain(self) -> Optional[Indicator]:
        if self.value is not None and self.value.domain is not None:
            return self.value.domain
        return self.key

    @property
    def registrar(self) -> Optional[str]:
        if self.value is None or self.value.registrar is None:
            return None
        return self.value.registrar.value

    @property
    def result_key(self) -> Optional[Indicator]:
        return self.domain

    def dedupe_key(self) -> tuple:
        return (
            self.key.value if self.key else None,
            self.key.type.value if self.key else None,
            self.type,
            self.domain.value if self.domain else None,
            self.registrar,
            self.first_seen.isoformat() if self.first_seen else None,
            self.last_seen.isoformat() if self.last_seen else None,
        )

    def to_dict(self) -> dict:
        return {
            "key": self.key.value if self.key else None,
            "key_type": self.key.type.value if self.key else None,
            "type": self.type,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "registration": self.value.to_dict() if self.value else None,
        }
