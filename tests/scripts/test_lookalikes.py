#!/usr/bin/env python3
"""Tests for lookalikes — URL routing, parameters, and response parsing."""
from __future__ import annotations
import re
import sys
from pathlib import Path
from datetime import datetime

sys.path.insert(0, str(Path(__file__).parent.parent.parent / "src"))
sys.path.insert(0, str(Path(__file__).parent.parent))

from helpers import check, check_raises, make_client, get_url_and_params
from helpers import LOOKALIKE_PAYLOAD
from validin.indicator import Indicator, IndicatorType
from validin.lookalike_record import LookalikeRecord
from validin.result_set import ResultSet

# ---------------------------------------------------------------------------
# URL routing
# ---------------------------------------------------------------------------

c, s = make_client(LOOKALIKE_PAYLOAD)
c.lookalikes("example.com")
url, _ = get_url_and_params(s)
check("lookalikes domain url", "api/lookalike/domain/example.com" in url)

c, s = make_client(LOOKALIKE_PAYLOAD)
c.lookalikes(Indicator("example.com", IndicatorType.DOMAIN))
url, _ = get_url_and_params(s)
check("lookalikes domain Indicator url", "api/lookalike/domain/example.com" in url)

c, s = make_client(LOOKALIKE_PAYLOAD)
c.lookalikes("/example/")
url, params = get_url_and_params(s)
check("lookalikes regex string url", "api/lookalike/regex" in url)
check("lookalikes regex string param", params.get("regex") == "example")

c, s = make_client(LOOKALIKE_PAYLOAD)
c.lookalikes(re.compile("mypattern"))
url, params = get_url_and_params(s)
check("lookalikes compiled re url", "api/lookalike/regex" in url)
check("lookalikes compiled re param", params.get("regex") == "mypattern")

check_raises(
    "IP string target raises ValueError",
    ValueError,
    lambda: make_client(LOOKALIKE_PAYLOAD)[0].lookalikes("1.2.3.4"),
)

check_raises(
    "empty string target raises ValueError",
    ValueError,
    lambda: make_client(LOOKALIKE_PAYLOAD)[0].lookalikes(""),
)

check_raises(
    "empty slash-delimited regex raises ValueError",
    ValueError,
    lambda: make_client(LOOKALIKE_PAYLOAD)[0].lookalikes("//"),
)

check_raises(
    "empty compiled pattern raises ValueError",
    ValueError,
    lambda: make_client(LOOKALIKE_PAYLOAD)[0].lookalikes(re.compile("")),
)

# ---------------------------------------------------------------------------
# Parameters
# ---------------------------------------------------------------------------

c, s = make_client(LOOKALIKE_PAYLOAD)
c.lookalikes("example.com", limit=50)
_, params = get_url_and_params(s)
check("param limit", params.get("limit") == 50)

check_raises(
    "limit > 250 raises ValueError",
    ValueError,
    lambda: make_client(LOOKALIKE_PAYLOAD)[0].lookalikes("example.com", limit=300),
)

c, s = make_client(LOOKALIKE_PAYLOAD)
c.lookalikes("example.com", lookback=14)
_, params = get_url_and_params(s)
check("param lookback", params.get("lookback") == 14)

check_raises(
    "lookback > 90 raises ValueError",
    ValueError,
    lambda: make_client(LOOKALIKE_PAYLOAD)[0].lookalikes("example.com", lookback=91),
)

for depth_val in ("labels", "subdomains", "fqdns"):
    c, s = make_client(LOOKALIKE_PAYLOAD)
    c.lookalikes("example.com", depth=depth_val)
    _, params = get_url_and_params(s)
    check("param depth=" + depth_val, params.get("depth") == depth_val)

check_raises(
    "invalid depth raises ValueError",
    ValueError,
    lambda: make_client(LOOKALIKE_PAYLOAD)[0].lookalikes("example.com", depth="invalid"),
)

c, s = make_client(LOOKALIKE_PAYLOAD)
c.lookalikes("example.com", similarity=2)
_, params = get_url_and_params(s)
check("param similarity", params.get("similarity") == 2)

check_raises(
    "similarity with regex raises ValueError",
    ValueError,
    lambda: make_client(LOOKALIKE_PAYLOAD)[0].lookalikes("/pattern/", similarity=2),
)

c, s = make_client(LOOKALIKE_PAYLOAD)
c.lookalikes("example.com", exclude="example.com")
_, params = get_url_and_params(s)
check("param exclude single string", params.get("exclude") == "example.com")

c, s = make_client(LOOKALIKE_PAYLOAD)
c.lookalikes("example.com", exclude=["a.com", "b.com"])
_, params = get_url_and_params(s)
check("param exclude list", params.get("exclude") == "a.com,b.com")

# ---------------------------------------------------------------------------
# Response parsing
# ---------------------------------------------------------------------------

c, _ = make_client(LOOKALIKE_PAYLOAD)
rs = c.lookalikes("example.com")
check("returns ResultSet", isinstance(rs, ResultSet))
check("record count", len(rs) == 1)
check("record is LookalikeRecord", isinstance(rs[0], LookalikeRecord))

rec = rs[0]
check("record key value", rec.key.value == "examp1e.com")
check("record key type", rec.key.type == IndicatorType.DOMAIN)
check("record keyword", rec.keyword == "example")
check("record match", rec.match == "examp1e")
check("record similarity", rec.similarity == 2)
check("record first_seen parsed", isinstance(rec.first_seen, datetime) and rec.first_seen.year == 2024)

check("metadata query_key", rs.query_key == "example.com")
check("metadata status", rs.status == "success")

d = rec.to_dict()
check("to_dict key", d["key"] == "examp1e.com")
check("to_dict keyword", d["keyword"] == "example")
check("to_dict similarity", d["similarity"] == 2)
