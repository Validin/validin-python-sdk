#!/usr/bin/env python3
"""Tests for Client construction, configuration, and header setup."""
from __future__ import annotations
import os
import sys
from pathlib import Path
from unittest.mock import MagicMock

sys.path.insert(0, str(Path(__file__).parent.parent.parent / "src"))
sys.path.insert(0, str(Path(__file__).parent.parent))

from helpers import check, check_raises
from validin import Client, ValidinClient
from validin.client import DEFAULT_BASE_URL


def bare_session() -> MagicMock:
    return MagicMock()


def recorded_headers(session: MagicMock) -> dict:
    """Collect all headers passed to session.headers.update()."""
    merged: dict = {}
    for call in session.headers.update.call_args_list:
        merged.update(call.args[0] if call.args else {})
    return merged


# Missing api_key
os.environ.pop("VALIDIN_API_KEY", None)
try:
    Client()
    check("missing api_key raises ValueError", False)
except ValueError:
    check("missing api_key raises ValueError", True)

# api_key from environment variable
os.environ["VALIDIN_API_KEY"] = "env-key"
s = bare_session()
Client(session=s)
h = recorded_headers(s)
check("api_key from VALIDIN_API_KEY env var", h.get("Authorization") == "Bearer env-key")
del os.environ["VALIDIN_API_KEY"]

# Explicit api_key -> Authorization header
s2 = bare_session()
Client(api_key="my-key", session=s2)
h2 = recorded_headers(s2)
check("explicit api_key in Authorization header", h2.get("Authorization") == "Bearer my-key")

# Accept header
check("Accept header set to application/json", h2.get("Accept") == "application/json")

# User-Agent header
from validin import __version__
check("User-Agent header set", h2.get("User-Agent") == "validin-python/" + __version__)
check("User-Agent contains version number", __version__ in h2.get("User-Agent", ""))

# Default base_url
s3 = bare_session()
c3 = Client(api_key="k", session=s3)
check("default base_url ends with /", c3.base_url == DEFAULT_BASE_URL.rstrip("/") + "/")

# Custom base_url
s4 = bare_session()
c4 = Client(api_key="k", base_url="https://custom.host.com", session=s4)
check("custom base_url stored", c4.base_url == "https://custom.host.com/")

# base_url from environment variable
os.environ["VALIDIN_BASE_URL"] = "https://env-host.example.com"
s5 = bare_session()
c5 = Client(api_key="k", session=s5)
check("base_url from VALIDIN_BASE_URL env var", c5.base_url == "https://env-host.example.com/")
del os.environ["VALIDIN_BASE_URL"]

# Scheme prepended when missing
s6 = bare_session()
c6 = Client(api_key="k", base_url="custom.host.com", session=s6)
check("base_url scheme prepended when missing", c6.base_url.startswith("https://"))

# Trailing slash normalised
s7 = bare_session()
c7 = Client(api_key="k", base_url="https://custom.host.com/", session=s7)
check("base_url trailing slash normalised", c7.base_url == "https://custom.host.com/")

# Custom timeout
s8 = bare_session()
c8 = Client(api_key="k", timeout=30.0, session=s8)
check("custom timeout stored", c8.timeout == 30.0)

# bulk_max_retries validation
check_raises(
    "bulk_max_retries < 0 raises ValueError",
    ValueError,
    lambda: Client(api_key="k", bulk_max_retries=-1, session=bare_session()),
)

# bulk_retry_backoff_seconds validation
check_raises(
    "bulk_retry_backoff_seconds < 0 raises ValueError",
    ValueError,
    lambda: Client(api_key="k", bulk_retry_backoff_seconds=-0.1, session=bare_session()),
)

# Default session created when none provided
import requests
os.environ["VALIDIN_API_KEY"] = "k"
c_default = Client()
os.environ.pop("VALIDIN_API_KEY", None)
check("default session is requests.Session", isinstance(c_default.session, requests.Session))

# ValidinClient alias
check("ValidinClient is Client", ValidinClient is Client)
