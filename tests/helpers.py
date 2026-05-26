"""Shared mock utilities and fixture payloads for baseline tests."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from unittest.mock import MagicMock

# Set test-mode version before any validin imports so _version.py picks it up.
os.environ.setdefault("VALIDIN_SDK_VERSION", "0.1.0")

# Make the project's src/ importable whether or not the package is installed.
_src = Path(__file__).parent.parent / "src"
if _src.exists() and str(_src) not in sys.path:
    sys.path.insert(0, str(_src))

import requests


# ---------------------------------------------------------------------------
# Assertion helpers
# ---------------------------------------------------------------------------

def check(label: str, condition: bool) -> None:
    """Print 'ok  <label>' if condition is True, else 'FAIL  <label>'."""
    print(("ok" if condition else "FAIL") + "  " + label)


def check_raises(label: str, exc_type: type, fn) -> None:
    """Print 'ok  <label>' if fn() raises exc_type, else print failure."""
    try:
        fn()
        print("FAIL  " + label + " (no " + exc_type.__name__ + " raised)")
    except exc_type:
        print("ok  " + label)
    except Exception as exc:
        print("FAIL  " + label + " (got " + type(exc).__name__ + ": " + str(exc) + ")")


# ---------------------------------------------------------------------------
# Mock HTTP session factory
# ---------------------------------------------------------------------------

def make_mock_response(response_json: dict, status_code: int = 200) -> MagicMock:
    resp = MagicMock()
    resp.ok = status_code < 400
    resp.status_code = status_code
    resp.text = json.dumps(response_json)
    resp.json.return_value = response_json
    if resp.ok:
        resp.raise_for_status.return_value = None
    else:
        resp.raise_for_status.side_effect = requests.HTTPError(
            "HTTP " + str(status_code), response=resp
        )
    return resp


def make_mock_session(response_json: dict, status_code: int = 200) -> MagicMock:
    session = MagicMock()
    resp = make_mock_response(response_json, status_code)
    session.get.return_value = resp
    session.post.return_value = resp
    return session


def make_client(response_json: dict, status_code: int = 200,
                api_key: str = "test-key", **kwargs):
    """Return (client, session) with a mocked HTTP session."""
    from validin import Client
    session = make_mock_session(response_json, status_code)
    client = Client(api_key=api_key, session=session, **kwargs)
    return client, session


def get_url_and_params(session: MagicMock):
    """Return (url, params) from the most recent session.get() call."""
    call = session.get.call_args
    url = call.args[0] if call.args else call.kwargs.get("url", "")
    params = call.kwargs.get("params") or {}
    return url, params


# ---------------------------------------------------------------------------
# Fixture payloads
# ---------------------------------------------------------------------------

DNS_PAYLOAD = {
    "query_key": "example.com",
    "status": "success",
    "records_returned": 2,
    "limited": False,
    "query_opts": {},
    "records": {
        "A": [
            {
                "key": "example.com",
                "value": "1.2.3.4",
                "value_type": "ip",
                "first_seen": "2023-01-01T00:00:00",
                "last_seen": "2024-01-01T00:00:00",
            },
            {
                "key": "example.com",
                "value": "5.6.7.8",
                "value_type": "ip",
                "first_seen": "2022-01-01T00:00:00",
                "last_seen": "2023-01-01T00:00:00",
            },
        ]
    },
}

# For IP-indicator queries the record key must be a valid IP address.
DNS_IP_PAYLOAD = {
    "query_key": "1.2.3.4",
    "status": "success",
    "records_returned": 1,
    "limited": False,
    "query_opts": {},
    "records": {
        "A": [
            {
                "key": "1.2.3.4",
                "value": "example.com",
                "value_type": "dom",
                "first_seen": "2023-01-01T00:00:00",
                "last_seen": "2024-01-01T00:00:00",
            }
        ]
    },
}

EMPTY_DNS_PAYLOAD = {
    "query_key": "notfound.example",
    "status": "success",
    "records_returned": 0,
    "limited": False,
    "query_opts": {},
    "records": {},
}

HOST_RESPONSE_PAYLOAD = {
    "query_key": "example.com",
    "status": "success",
    "records_returned": 1,
    "limited": False,
    "query_opts": {},
    "records": {
        "http": [
            {
                "key": "example.com",
                "first_seen": "2023-06-01T00:00:00",
                "last_seen": "2024-01-01T00:00:00",
                "value": {
                    "host": "example.com",
                    "ip": "1.2.3.4",
                    "scheme": "http",
                    "port": 80,
                    "title": "Example Domain",
                    "body_hash": "abc123",
                },
            }
        ]
    },
}

HOST_RESPONSE_IP_PAYLOAD = {
    "query_key": "1.2.3.4",
    "status": "success",
    "records_returned": 1,
    "limited": False,
    "query_opts": {},
    "records": {
        "http": [
            {
                "key": "1.2.3.4",
                "first_seen": "2023-06-01T00:00:00",
                "last_seen": "2024-01-01T00:00:00",
                "value": {
                    "host": "1.2.3.4",
                    "ip": "1.2.3.4",
                    "scheme": "http",
                    "port": 80,
                    "title": "IP Host",
                    "body_hash": "def456",
                },
            }
        ]
    },
}

REPUTATION_PAYLOAD = {
    "score": 75,
    "verdict": "malicious",
    "informational": {"categories": ["phishing"]},
    "annotations": [
        {
            "description": "Known phishing domain",
            "key": "example.com",
            "value": "phishing",
            "category": "threat",
            "risk_cat": "high",
            "title": "Phishing",
        }
    ],
    "query_opts": {},
    "limited": False,
}

REPUTATION_IP_PAYLOAD = {
    "score": 80,
    "verdict": "suspicious",
    "informational": {},
    "annotations": [
        {
            "description": "Known bad IP",
            "key": "1.2.3.4",
            "value": "malware-c2",
            "category": "threat",
            "risk_cat": "high",
            "title": "C2",
        }
    ],
    "query_opts": {},
    "limited": False,
}

LOOKALIKE_PAYLOAD = {
    "query_key": "example.com",
    "status": "success",
    "query_opts": {},
    "limited": False,
    "records": [
        {
            "key": "examp1e.com",
            "keyword": "example",
            "match": "examp1e",
            "similarity": 2,
            "first_seen": "2024-01-01T00:00:00",
        }
    ],
}
