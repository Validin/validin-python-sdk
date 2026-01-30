from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Optional

from .indicator import Indicator


@dataclass
class OSINTRecord:
    """Represents an OSINT observation for an indicator."""

    key: Optional[Indicator] = None
    source: str = ""
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    link: Optional[str] = None

    def to_dict(self) -> dict:
        """Serialize the OSINT record into primitives."""

        return {
            "key": self.key.to_dict() if self.key else None,
            "source": self.source,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "link": self.link,
        }
