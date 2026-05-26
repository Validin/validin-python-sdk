#!/usr/bin/env python3
"""Tests for host_responses method — URL routing, params, and parsing."""
from __future__ import annotations
import sys
from pathlib import Path
from datetime import datetime

sys.path.insert(0, str(Path(__file__).parent.parent.parent / "src"))
sys.path.insert(0, str(Path(__file__).parent.parent))

from helpers import check, make_client, get_url_and_params
from helpers import HOST_RESPONSE_PAYLOAD, HOST_RESPONSE_IP_PAYLOAD
from validin.indicator import Indicator, IndicatorType
from validin.host_response_record import HostResponse, HostResponseRecord
from validin.result_set import ResultSet

# ---------------------------------------------------------------------------
# URL routing
# ---------------------------------------------------------------------------

c, s = make_client(HOST_RESPONSE_PAYLOAD)
c.host_responses("example.com")
url, _ = get_url_and_params(s)
check("host_responses domain url", "api/axon/domain/crawl/history/example.com" in url)

c, s = make_client(HOST_RESPONSE_IP_PAYLOAD)
c.host_responses("1.2.3.4")
url, _ = get_url_and_params(s)
check("host_responses IP url", "api/axon/ip/crawl/history/1.2.3.4" in url)

hash_val = "a" * 64
c, s = make_client(HOST_RESPONSE_PAYLOAD)
c.host_responses(Indicator(hash_val, IndicatorType.HASH))
url, _ = get_url_and_params(s)
check("host_responses hash url", "api/axon/hash/crawl/history/" + hash_val in url)

c, s = make_client(HOST_RESPONSE_PAYLOAD)
c.host_responses("some-pattern-value")
url, params = get_url_and_params(s)
check("host_responses string url", "api/axon/string/crawl/history" in url)
check("host_responses string param", params.get("string") == "some-pattern-value")

# ---------------------------------------------------------------------------
# Parameters
# ---------------------------------------------------------------------------

c, s = make_client(HOST_RESPONSE_PAYLOAD)
c.host_responses("example.com", limit=50)
_, params = get_url_and_params(s)
check("param limit", params.get("limit") == 50)

c, s = make_client(HOST_RESPONSE_PAYLOAD)
c.host_responses("example.com", lookback=30)
_, params = get_url_and_params(s)
check("param lookback", params.get("lookback") == 30)

c, s = make_client(HOST_RESPONSE_PAYLOAD)
c.host_responses("example.com", annotate=True)
_, params = get_url_and_params(s)
check("param annotate=True -> 'intel'", params.get("annotate") == "intel")

c, s = make_client(HOST_RESPONSE_PAYLOAD)
c.host_responses("example.com", annotate=False)
_, params = get_url_and_params(s)
check("param annotate=False -> False", params.get("annotate") is False)

# ---------------------------------------------------------------------------
# Response parsing
# ---------------------------------------------------------------------------

c, _ = make_client(HOST_RESPONSE_PAYLOAD)
rs = c.host_responses("example.com")
check("returns ResultSet", isinstance(rs, ResultSet))
check("record count", len(rs) == 1)
check("record is HostResponseRecord", isinstance(rs[0], HostResponseRecord))

rec = rs[0]
check("record key value", rec.key is not None and rec.key.value == "example.com")
check("record type field", rec.type == "http")
check("record has HostResponse", isinstance(rec.value, HostResponse))

hr = rec.value
check("HostResponse scheme", hr.scheme == "http")
check("HostResponse port", hr.port == 80)
check("HostResponse title", hr.title == "Example Domain")
check("HostResponse body_hash", hr.body_hash == "abc123")
check("HostResponse host is DOMAIN", hr.host is not None and hr.host.type == IndicatorType.DOMAIN)
check("HostResponse host value", hr.host.value == "example.com")
check("HostResponse ip is IP", hr.ip is not None and hr.ip.type == IndicatorType.IP)
check("HostResponse ip value", hr.ip.value == "1.2.3.4")

check("first_seen parsed", isinstance(rec.first_seen, datetime) and rec.first_seen.year == 2023)
check("last_seen parsed", isinstance(rec.last_seen, datetime) and rec.last_seen.year == 2024)

check("metadata query_key", rs.query_key == "example.com")
check("metadata status", rs.status == "success")
check("metadata records_returned", rs.records_returned == 1)

rows = rs.to_rows()
check("to_rows length", len(rows) == 1)
check("to_rows type field", rows[0]["type"] == "http")
