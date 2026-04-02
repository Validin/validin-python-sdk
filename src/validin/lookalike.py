from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Optional, TYPE_CHECKING

if TYPE_CHECKING:
    from .domain import Domain


@dataclass
class LookalikeRecord:
    key: "Domain"
    keyword: str
    match: str
    similarity: Optional[int] = None
    first_seen: Optional[datetime] = None

    def to_dict(self) -> dict:
        return {
            "key": self.key.to_dict(),
            "keyword": self.keyword,
            "match": self.match,
            "similarity": self.similarity,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
        }
