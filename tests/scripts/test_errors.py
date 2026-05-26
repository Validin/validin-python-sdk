#!/usr/bin/env python3
"""Tests for ApiError, bulk 404 skip, and retry logic."""
from __future__ import annotations
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).parent.parent.parent / "src"))
sys.path.insert(0, str(Path(__file__).parent.parent))

from helpers import check, make_mock_response, DNS_PAYLOAD
from validin import Client
from validin.errors import ApiError, ValidinError


def bare_session():
    return MagicMock()


def error_client(status_code: int) -> Client:
    s = bare_session()
    s.get.return_value = make_mock_response({}, status_code)
    return Client(api_key="k", session=s)


# ---------------------------------------------------------------------------
# ApiError attributes
# ---------------------------------------------------------------------------

check("ApiError subclass of ValidinError", issubclass(ApiError, ValidinError))
check("ApiError subclass of Exception", issubclass(ApiError, Exception))

err = ApiError(404, "Not Found", "https://example.com/api")
check("ApiError status_code", err.status_code == 404)
check("ApiError message", err.message == "Not Found")
check("ApiError url", err.url == "https://example.com/api")
check("ApiError str contains status code", "404" in str(err))
check("ApiError str contains url host", "example.com" in str(err))

err2 = ApiError("500", "Error", "https://x.com")  # type: ignore[arg-type]
check("ApiError status_code coerced to int", err2.status_code == 500 and isinstance(err2.status_code, int))

# ---------------------------------------------------------------------------
# _get raises ApiError on HTTP errors
# ---------------------------------------------------------------------------

for code in (401, 403, 500):
    try:
        error_client(code).dns_history("example.com")
        check("HTTP {} raises ApiError".format(code), False)
    except ApiError as e:
        check("HTTP {} raises ApiError".format(code), e.status_code == code)

try:
    error_client(404).dns_history("example.com")
    check("ApiError url contains indicator", False)
except ApiError as e:
    check("ApiError url contains indicator", "example.com" in e.url)

try:
    error_client(500).dns_history("example.com")
    check("ApiError is ValidinError", False)
except ValidinError:
    check("ApiError is ValidinError", True)

# ---------------------------------------------------------------------------
# Bulk 404 skip
# ---------------------------------------------------------------------------

s = bare_session()
s.get.side_effect = [
    make_mock_response(DNS_PAYLOAD, 200),
    make_mock_response({}, 404),
]
with patch("time.sleep"):
    c = Client(api_key="k", session=s, bulk_retry_backoff_seconds=0)
    rs = c.dns_history(["example.com", "notfound.example"])
check("bulk 404 silently skipped", len(rs) == 1)

# Non-404 propagates even with retries exhausted
s2 = bare_session()
s2.get.return_value = make_mock_response({}, 500)
c2 = Client(api_key="k", session=s2, bulk_max_retries=0, bulk_retry_backoff_seconds=0)
try:
    with patch("time.sleep"):
        c2.dns_history(["example.com"])
    check("non-404 error propagates in bulk", False)
except ApiError as e:
    check("non-404 error propagates in bulk", e.status_code == 500)

# ---------------------------------------------------------------------------
# Retry logic
# ---------------------------------------------------------------------------

# 500 then success -> one retry used
s3 = bare_session()
s3.get.side_effect = [make_mock_response({}, 500), make_mock_response(DNS_PAYLOAD, 200)]
with patch("time.sleep"):
    c3 = Client(api_key="k", session=s3, bulk_max_retries=2, bulk_retry_backoff_seconds=0)
    rs3 = c3.dns_history(["example.com"])
check("retry on 500 then success", len(rs3) == 1)

# max_retries=0 -> no retry, single call
s4 = bare_session()
s4.get.return_value = make_mock_response({}, 503)
c4 = Client(api_key="k", session=s4, bulk_max_retries=0, bulk_retry_backoff_seconds=0)
try:
    with patch("time.sleep"):
        c4.dns_history(["example.com"])
except ApiError:
    pass
check("max_retries=0 makes exactly 1 call", s4.get.call_count == 1)

# max_retries=2 -> 3 calls total (1 initial + 2 retries)
s5 = bare_session()
s5.get.return_value = make_mock_response({}, 500)
c5 = Client(api_key="k", session=s5, bulk_max_retries=2, bulk_retry_backoff_seconds=0)
try:
    with patch("time.sleep"):
        c5.dns_history(["example.com"])
except ApiError:
    pass
check("max_retries=2 makes 3 calls total", s5.get.call_count == 3)

# All default retryable status codes get retried
for code in (408, 425, 429, 500, 502, 503, 504):
    sx = bare_session()
    sx.get.return_value = make_mock_response({}, code)
    cx = Client(api_key="k", session=sx, bulk_max_retries=1, bulk_retry_backoff_seconds=0)
    try:
        with patch("time.sleep"):
            cx.dns_history(["example.com"])
    except ApiError:
        pass
    check("status {} is retried (2 calls)".format(code), sx.get.call_count == 2)

# 403 is not retryable — only 1 call
s6 = bare_session()
s6.get.return_value = make_mock_response({}, 403)
c6 = Client(api_key="k", session=s6, bulk_max_retries=3, bulk_retry_backoff_seconds=0)
try:
    with patch("time.sleep"):
        c6.dns_history(["example.com"])
except ApiError:
    pass
check("status 403 not retried (1 call)", s6.get.call_count == 1)
