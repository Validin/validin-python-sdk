"""SDK-specific exceptions."""

from __future__ import annotations

import json
from typing import Any, Optional

# Stable, machine-readable error codes. The CLI exposes these verbatim, so
# agents can branch on them without parsing messages.
_STATUS_CODES = {
    400: "bad_request",
    401: "auth_failed",
    403: "forbidden",
    404: "not_found",
    408: "timeout",
    422: "bad_request",
    429: "rate_limited",
}


def error_code_for_status(status_code: int) -> str:
    if status_code in _STATUS_CODES:
        return _STATUS_CODES[status_code]
    if status_code >= 500:
        return "server_error"
    return "api_error"


def _extract_message(body: Any) -> str:
    """Pull the human-readable message out of a portal error body.

    The portal answers failures with JSON such as ``{"error": "..."}``; the
    raw body is kept only when it isn't JSON.
    """
    if isinstance(body, (bytes, bytearray)):
        body = body.decode("utf-8", "replace")
    if not isinstance(body, str):
        return str(body)
    text = body.strip()
    try:
        parsed = json.loads(text)
    except ValueError:
        return text
    if isinstance(parsed, dict):
        for key in ("error", "message", "detail"):
            value = parsed.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
    return text


class ValidinError(Exception):
    """Base exception for SDK errors."""


class UnsupportedIndicatorError(ValidinError, ValueError):
    """An indicator of a type the method can't look up (e.g. an IP passed to ``certificates``).

    A ``ValueError`` for compatibility. In a bulk call it is collected in
    ``ResultSet.errors`` (code ``unsupported_indicator``) and the batch continues.
    """


class ApiError(ValidinError):
    """Raised when the Validin API returns a non-success response."""

    def __init__(self, status_code: int, message: Any, url: str, *, indicator: Optional[str] = None,
                 code: Optional[str] = None):
        self.status_code = int(status_code)
        self.message = _extract_message(message)
        self.url = url
        self.indicator = indicator
        self._code = code
        super().__init__(f"Validin API request failed: HTTP {status_code} {url}: {self.message}")

    @property
    def code(self) -> str:
        return self._code or error_code_for_status(self.status_code)

    def to_dict(self) -> dict:
        data = {"code": self.code, "status": self.status_code, "message": self.message}
        if self.indicator is not None:
            data = {"indicator": self.indicator, **data}
        return data


class AuthError(ApiError):
    """The API key is missing or was rejected.

    The portal answers a bad key with 403 "Unauthorized user" (sometimes 401),
    and also uses 403 for "you can't do that to this project", so the status
    alone can't tell them apart; :func:`api_error` checks the message too.
    """

    @property
    def code(self) -> str:
        return "auth_failed"


# Messages the portal's authenticate! halts with (run_portal.rb). Every one of
# them means the key itself is bad, unlike a project "Not authorized".
_REJECTED_KEY_PREFIXES = ("unauthorized user", "the token ", "a token must be passed")

# 403s that aren't about permissions: the portal answers these lookups with 403
# too, so they get the code that says what actually went wrong.
_FORBIDDEN_MESSAGE_CODES = (
    ("threat key not found", "not_found"),      # /api/threat/group/<key>/...
    ("cannot enumerate etld", "bad_request"),   # OSINT history of a public suffix
)


def api_error(status_code: int, body: Any, url: str) -> ApiError:
    """Build the right ApiError subclass for a failed response."""
    message = _extract_message(body).strip().lower()
    status = int(status_code)
    if status == 401 or (status == 403 and message.startswith(_REJECTED_KEY_PREFIXES)):
        return AuthError(status, body, url)
    if status == 403:
        for prefix, code in _FORBIDDEN_MESSAGE_CODES:
            if message.startswith(prefix):
                return ApiError(status, body, url, code=code)
    return ApiError(status, body, url)
