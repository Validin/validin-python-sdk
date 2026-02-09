from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Optional

from .certificate import Certificate
from .indicator import Indicator


@dataclass
class CertificateRecord:
    """Represents certificate observations where the value is a Certificate object."""

    category: str
    key: Optional[Indicator] = None
    value: Optional[Certificate] = None
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None

    def to_dict(self) -> dict:
        """Serialize the record into primitives for JSON rendering."""

        return {
            "key": self.key.to_dict() if self.key else None,
            "value": self.value.to_dict() if self.value else None,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "category": self.category,
        }
