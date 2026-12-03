"""Live scan job model."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Mapping, Optional

from . import _clock as time_module
from ._record import core_fields
from .result_set import ResultSet

if TYPE_CHECKING:
    from .client import Client


def _extract_scan_id(payload: Mapping[str, Any], fallback: Optional[str] = None) -> Optional[str]:
    for key in ("scan_id", "id", "uuid", "guid"):
        value = payload.get(key)
        if value not in (None, ""):
            return str(value)

    for key, value in payload.items():
        normalized_key = str(key).strip().lower()
        if "scan" in normalized_key and "id" in normalized_key and value not in (None, ""):
            return str(value)

    return fallback


def _extract_status(payload: Mapping[str, Any]) -> Optional[str]:
    for key in ("status", "state", "scan_status"):
        value = payload.get(key)
        if value not in (None, ""):
            return str(value)
    return None


@dataclass
class ScanJob:
    client: "Client"
    scan_id: str
    status: Optional[str] = None
    raw_status: Mapping[str, Any] = field(default_factory=dict)

    @classmethod
    def from_payload(
        cls,
        client: "Client",
        payload: Mapping[str, Any],
        *,
        fallback_scan_id: Optional[str] = None,
    ) -> "ScanJob":
        scan_id = _extract_scan_id(payload, fallback=fallback_scan_id)
        if not scan_id:
            raise ValueError("Scan response did not include a scan_id")

        return cls(
            client=client,
            scan_id=scan_id,
            status=_extract_status(payload),
            raw_status=dict(payload),
        )

    @property
    def done(self) -> bool:
        if self.status is None:
            return False
        return self.status.strip().lower() in {
            "done",
            "finished",
            "complete",
            "completed",
            "success",
            "succeeded",
            "error",
            "failed",
            "cancelled",
            "canceled",
        }

    @property
    def succeeded(self) -> bool:
        if self.status is None:
            return False
        return self.status.strip().lower() in {
            "done",
            "finished",
            "complete",
            "completed",
            "success",
            "succeeded",
        }

    @property
    def failed(self) -> bool:
        if self.status is None:
            return False
        return self.status.strip().lower() in {"error", "failed", "cancelled", "canceled"}

    def refresh(self) -> "ScanJob":
        latest = self.client.get_scan(self.scan_id)
        self.status = latest.status
        self.raw_status = latest.raw_status
        return self

    def wait(self, *, poll_interval: float = 2.0, timeout: float = 120.0) -> "ScanJob":
        if poll_interval <= 0:
            raise ValueError("poll_interval must be > 0")
        if timeout <= 0:
            raise ValueError("timeout must be > 0")

        started_at = time_module.monotonic()
        while True:
            self.refresh()
            if self.done:
                return self
            if time_module.monotonic() - started_at >= timeout:
                raise TimeoutError(f"Timed out waiting for scan {self.scan_id}")
            time_module.sleep(poll_interval)

    def crawl_results(self) -> ResultSet:
        return self.client.get_scan_crawl_results(self.scan_id)

    def to_dict(self) -> dict:
        return {
            **core_fields(self.scan_id, "scan_id", "SCAN"),
            "scan_id": self.scan_id,
            "status": self.status,
            "done": self.done,
            "succeeded": self.succeeded,
        }
