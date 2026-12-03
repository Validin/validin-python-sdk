"""Request pacing for bulk calls: at most ``MAX_BULK_QUERIES_PER_SECOND`` starts."""

from __future__ import annotations

from typing import Optional

from . import _clock as time_module

MAX_BULK_QUERIES_PER_SECOND = 5
_BULK_QUERY_INTERVAL_SECONDS = 1.0 / MAX_BULK_QUERIES_PER_SECOND


class _BulkPacer:
    """Spaces request starts at least ``_BULK_QUERY_INTERVAL_SECONDS`` apart.

    One pacer is shared by every request of a batch, retries and failures
    included, so a run of errors can't burst past the limit.
    """

    def __init__(self) -> None:
        self.last_started: Optional[float] = None

    def wait(self) -> None:
        if self.last_started is not None:
            remaining = (self.last_started + _BULK_QUERY_INTERVAL_SECONDS) - time_module.monotonic()
            if remaining > 0:
                time_module.sleep(remaining)
        self.last_started = time_module.monotonic()
