#!/usr/bin/env python3
"""Tests for dns_history, extra_history, and ptr_history."""
from __future__ import annotations
import sys
from pathlib import Path
from datetime import datetime

sys.path.insert(0, str(Path(__file__).parent.parent.parent / "src"))
sys.path.insert(0, str(Path(__file__).parent.parent))

from helpers import check, check_raises, make_client, get_url_and_params
from helpers import DNS_PAYLOAD, DNS_IP_PAYLOAD, EMPTY_DNS_PAYLOAD
from validin.indicator import Indicator, IndicatorType
from validin.dns_record import DNSRecord
from validin.result_set import ResultSet

# ---------------------------------------------------------------------------
# dns_history — URL routing
# ---------------------------------------------------------------------------

c, s = make_client(DNS_PAYLOAD)
c.dns_history("example.com")
url, _ = get_url_and_params(s)
check("dns_history domain url", "api/axon/domain/dns/history/example.com" in url)

c, s = make_client(DNS_IP_PAYLOAD)
c.dns_history("1.2.3.4")
url, _ = get_url_and_params(s)
check("dns_history IP url", "api/axon/ip/dns/history/1.2.3.4" in url)

c, s = make_client(DNS_PAYLOAD)
c.dns_history("some-string-pattern")
url, params = get_url_and_params(s)
check("dns_history string url", "api/axon/string/dns/history" in url)
check("dns_history string param", params.get("string") == "some-string-pattern")

c, s = make_client(DNS_PAYLOAD)
c.dns_history(Indicator("example.com", IndicatorType.DOMAIN))
url, _ = get_url_and_params(s)
check("dns_history accepts Indicator object", "example.com" in url)

# ---------------------------------------------------------------------------
# dns_history — parameters
# ---------------------------------------------------------------------------

c, s = make_client(DNS_PAYLOAD)
c.dns_history("example.com", limit=100)
_, params = get_url_and_params(s)
check("param limit", params.get("limit") == 100)

c, s = make_client(DNS_PAYLOAD)
c.dns_history("example.com", lookback=7)
_, params = get_url_and_params(s)
check("param lookback", params.get("lookback") == 7)

c, s = make_client(DNS_PAYLOAD)
c.dns_history("example.com", annotate=True)
_, params = get_url_and_params(s)
check("param annotate=True -> 'intel'", params.get("annotate") == "intel")

c, s = make_client(DNS_PAYLOAD)
c.dns_history("example.com", annotate=False)
_, params = get_url_and_params(s)
check("param annotate=False -> False", params.get("annotate") is False)

c, s = make_client(DNS_PAYLOAD)
c.dns_history("example.com", wildcard=True)
_, params = get_url_and_params(s)
check("param wildcard", params.get("wildcard") is True)

c, s = make_client(DNS_PAYLOAD)
c.dns_history("example.com", categories_include=["A", "AAAA"])
_, params = get_url_and_params(s)
check("param categories_include list", params.get("categories_include") == "A,AAAA")

c, s = make_client(DNS_PAYLOAD)
c.dns_history("example.com", categories_include=("MX", "TXT"))
_, params = get_url_and_params(s)
check("param categories_include tuple", params.get("categories_include") == "MX,TXT")

c, s = make_client(DNS_PAYLOAD)
c.dns_history("example.com", exclude_nx=True)
_, params = get_url_and_params(s)
check("param exclude_nx", params.get("exclude_nx") is True)

c, s = make_client(DNS_PAYLOAD)
c.dns_history("example.com", first_seen=datetime(2024, 1, 1, 0, 0, 0))
_, params = get_url_and_params(s)
check("param first_seen datetime -> ISO", params.get("first_seen") == "2024-01-01T00:00:00")

c, s = make_client(DNS_PAYLOAD)
c.dns_history("example.com", first_seen=1704067200)
_, params = get_url_and_params(s)
check("param first_seen unix int -> str", params.get("first_seen") == "1704067200")

c, s = make_client(DNS_PAYLOAD)
c.dns_history("example.com", last_seen=datetime(2024, 6, 1))
_, params = get_url_and_params(s)
check("param last_seen datetime -> ISO", params.get("last_seen") == "2024-06-01T00:00:00")

c, s = make_client(DNS_PAYLOAD)
c.dns_history("example.com")
_, params = get_url_and_params(s)
check("no spurious params when none given", "limit" not in params and "lookback" not in params)

c, s = make_client(DNS_PAYLOAD)
c.dns_history("example.com", lookback=30, first_seen=datetime(2024, 1, 1))
_, params = get_url_and_params(s)
check("lookback takes precedence over first_seen", "lookback" in params and "first_seen" not in params)

# ---------------------------------------------------------------------------
# dns_history — response parsing
# ---------------------------------------------------------------------------

c, _ = make_client(DNS_PAYLOAD)
rs = c.dns_history("example.com")
check("returns ResultSet", isinstance(rs, ResultSet))
check("record count matches payload", len(rs) == 2)
check("records are DNSRecord", all(isinstance(r, DNSRecord) for r in rs))

rec = rs[0]
check("DNSRecord key.value", rec.key is not None and rec.key.value == "example.com")
check("DNSRecord type is A", rec.type == "A")
check("DNSRecord value is IP", rec.value is not None and rec.value.value == "1.2.3.4")
check("DNSRecord value type IP", rec.value.type == IndicatorType.IP)
check("DNSRecord first_seen parsed", isinstance(rec.first_seen, datetime) and rec.first_seen.year == 2023)
check("DNSRecord last_seen parsed", isinstance(rec.last_seen, datetime) and rec.last_seen.year == 2024)

check("metadata query_key", rs.query_key == "example.com")
check("metadata status", rs.status == "success")
check("metadata records_returned", rs.records_returned == 2)
check("metadata limited", rs.limited is False)

c, _ = make_client(EMPTY_DNS_PAYLOAD)
rs_empty = c.dns_history("notfound.example")
check("empty response len == 0", len(rs_empty) == 0)
check("empty records_returned == 0", rs_empty.records_returned == 0)

rows = rs.to_rows()
check("to_rows length", len(rows) == 2)
check("to_rows first value", rows[0]["value"] == "1.2.3.4")

# ---------------------------------------------------------------------------
# Timestamp edge cases
# ---------------------------------------------------------------------------

ts_z_payload = {
    "query_key": "example.com", "status": "success",
    "records_returned": 1, "limited": False, "query_opts": {},
    "records": {"A": [{"key": "example.com", "value": "1.2.3.4", "value_type": "ip",
                        "first_seen": "2023-01-01T00:00:00Z", "last_seen": None}]},
}
c, _ = make_client(ts_z_payload)
rec_z = c.dns_history("example.com")[0]
check("Z-suffix ISO timestamp parsed", rec_z.first_seen is not None and rec_z.first_seen.year == 2023)
check("None last_seen -> None", rec_z.last_seen is None)

ts_unix_payload = {
    "query_key": "example.com", "status": "success",
    "records_returned": 1, "limited": False, "query_opts": {},
    "records": {"A": [{"key": "example.com", "value": "1.2.3.4", "value_type": "ip",
                        "first_seen": 1672531200, "last_seen": None}]},
}
c, _ = make_client(ts_unix_payload)
rec_unix = c.dns_history("example.com")[0]
check("unix int timestamp parsed", rec_unix.first_seen is not None and rec_unix.first_seen.year == 2023)

# ---------------------------------------------------------------------------
# String wildcard auto-detection
# ---------------------------------------------------------------------------

c, s = make_client(DNS_PAYLOAD)
c.dns_history("prefix*")
_, params = get_url_and_params(s)
check("string wildcard suffix sets wildcard=True", params.get("wildcard") is True)
check("string wildcard strips the asterisk", params.get("string") == "prefix")

check_raises(
    "bare asterisk raises ValueError",
    ValueError,
    lambda: make_client(DNS_PAYLOAD)[0].dns_history("*"),
)

# ---------------------------------------------------------------------------
# extra_history — URL routing
# ---------------------------------------------------------------------------

c, s = make_client(DNS_PAYLOAD)
c.extra_history("example.com")
url, _ = get_url_and_params(s)
check("extra_history domain url", "api/axon/domain/dns/extra/example.com" in url)

c, s = make_client(DNS_IP_PAYLOAD)
c.extra_history("1.2.3.4")
url, _ = get_url_and_params(s)
check("extra_history IP url", "api/axon/ip/dns/extra/1.2.3.4" in url)

c, s = make_client(DNS_PAYLOAD)
c.extra_history("some-pattern")
url, _ = get_url_and_params(s)
check("extra_history string url", "api/axon/string/dns/extra2" in url)

# ---------------------------------------------------------------------------
# ptr_history — URL routing and wildcard validation
# ---------------------------------------------------------------------------

c, s = make_client(DNS_PAYLOAD)
c.ptr_history("example.com")
url, _ = get_url_and_params(s)
check("ptr_history domain url", "api/axon/domain/dns/hostname/example.com" in url)

c, s = make_client(DNS_IP_PAYLOAD)
c.ptr_history("1.2.3.4")
url, _ = get_url_and_params(s)
check("ptr_history IP url", "api/axon/ip/dns/hostname/1.2.3.4" in url)

check_raises(
    "ptr_history wildcard on IP raises ValueError",
    ValueError,
    lambda: make_client(DNS_IP_PAYLOAD)[0].ptr_history("1.2.3.4", wildcard=True),
)

c, s = make_client(DNS_PAYLOAD)
c.ptr_history("example.com", wildcard=True)
_, params = get_url_and_params(s)
check("ptr_history wildcard on domain ok", params.get("wildcard") is True)
