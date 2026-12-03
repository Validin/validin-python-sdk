"""Bulk search job management, mixed into :class:`validin.Client`."""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional
from urllib.parse import quote

_UNSET: Any = object()


def _job_path(job_id: str, action: str) -> str:
    text = str(job_id or "").strip()
    if not text:
        raise ValueError("job_id must not be empty")
    return f"api/axon/bulk/jobs/{quote(text, safe='')}/{action}"


class BulkMixin:
    """List, rename and stop your bulk searches."""

    def bulk_jobs(self) -> List[Mapping[str, Any]]:
        """Your bulk searches, newest first:
        ``{job_id, name, description, status, create_time, total_indicators}``."""
        payload = self._get("api/axon/bulk/jobs")
        return [job for job in (payload.get("jobs") or []) if isinstance(job, Mapping)]

    def bulk_job_status(self, job_id: str) -> Mapping[str, Any]:
        """Status, progress and per-source result counts for one bulk search."""
        text = str(job_id or "").strip()
        if not text:
            raise ValueError("job_id must not be empty")
        return self._get(f"api/axon/bulk/status/{quote(text, safe='')}")

    def edit_bulk_job(
        self,
        job_id: str,
        *,
        name: Optional[str] = _UNSET,
        description: Optional[str] = _UNSET,
    ) -> Mapping[str, Any]:
        """Rename a bulk search or change its description. An empty name resets it to "Bulk Search"."""
        data: Dict[str, str] = {}
        if name is not _UNSET:
            data["name"] = str(name or "")
            if len(data["name"]) > 128:
                raise ValueError("name must be at most 128 characters")
        if description is not _UNSET:
            data["description"] = str(description or "")
            if len(data["description"]) > 1024:
                raise ValueError("description must be at most 1024 characters")
        if not data:
            raise ValueError("Pass at least one of name, description")
        return self._post(_job_path(job_id, "edit"), data=data)

    def kill_bulk_job(self, job_id: str) -> Mapping[str, Any]:
        """Stop a queued or running bulk search; results so far are kept.

        Returns ``{job_id, killed, status}``; ``killed`` is False if it had already ended.
        """
        return self._post(_job_path(job_id, "kill"), data={})
