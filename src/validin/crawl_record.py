from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Optional

from .crawl import Crawl
from .indicator import Indicator


@dataclass
class CrawlRecord:
    """Represents a Validin crawl event where the value payload contains crawl details."""

    category: str
    key: Optional[Indicator] = None
    value: Optional[Crawl] = None
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None

    def to_dict(self) -> dict:
        """Serialize the record to primitives for JSON responses."""

        return {
            "key": self.key.to_dict() if self.key else None,
            "value": self.value.to_dict() if self.value else None,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "category": self.category,
        }
