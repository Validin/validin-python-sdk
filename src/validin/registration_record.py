from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Optional

from .indicator import Indicator
from .registration import Registration


@dataclass
class RegistrationRecord:
    """Represents registration observations where the value is a Registration object."""

    category: str
    key: Optional[Indicator] = None
    value: Optional[Registration] = None
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None

    def to_dict(self) -> dict:
        return {
            "category": self.category,
            "key": self.key.to_dict() if self.key else None,
            "value": self.value.to_dict() if self.value else None,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
        }
