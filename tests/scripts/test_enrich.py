#!/usr/bin/env python3
"""Tests for enrich / reputation — URL routing and response parsing."""
from __future__ import annotations
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent.parent / "src"))
sys.path.insert(0, str(Path(__file__).parent.parent))

from helpers import check, check_raises, make_client, get_url_and_params
from helpers import REPUTATION_PAYLOAD, REPUTATION_IP_PAYLOAD
from validin.indicator import Indicator, IndicatorType
from validin.enriched_indicator import EnrichedIndicator
from validin.annotation_record import AnnotationRecord
from validin.result_set import ResultSet

# ---------------------------------------------------------------------------
# URL routing
# ---------------------------------------------------------------------------

c, s = make_client(REPUTATION_PAYLOAD)
c.enrich("example.com")
url, _ = get_url_and_params(s)
check("enrich domain url", "api/axon/domain/reputation/quick/example.com" in url)

c, s = make_client(REPUTATION_IP_PAYLOAD)
c.enrich("1.2.3.4")
url, _ = get_url_and_params(s)
check("enrich IP url", "api/axon/ip/reputation/quick/1.2.3.4" in url)

check_raises(
    "enrich non-domain/IP raises ValueError",
    ValueError,
    lambda: make_client(REPUTATION_PAYLOAD)[0].enrich("some-string-not-a-domain"),
)

# reputation() is an alias: same URL as enrich()
c_e, s_e = make_client(REPUTATION_PAYLOAD)
c_r, s_r = make_client(REPUTATION_PAYLOAD)
c_e.enrich("example.com")
c_r.reputation("example.com")
url_e, _ = get_url_and_params(s_e)
url_r, _ = get_url_and_params(s_r)
check("reputation() hits same url as enrich()", url_e == url_r)

# ---------------------------------------------------------------------------
# Response parsing
# ---------------------------------------------------------------------------

c, _ = make_client(REPUTATION_PAYLOAD)
rs = c.enrich("example.com")
check("returns ResultSet", isinstance(rs, ResultSet))
check("single record in ResultSet", len(rs) == 1)
check("record is EnrichedIndicator", isinstance(rs[0], EnrichedIndicator))

enriched = rs[0]
check("score", enriched.score == 75)
check("verdict", enriched.verdict == "malicious")
check("indicator value", enriched.value == "example.com")
check("indicator type", enriched.type == IndicatorType.DOMAIN)
check("annotations length", len(enriched.annotations) == 1)
check("annotation is AnnotationRecord", isinstance(enriched.annotations[0], AnnotationRecord))
check("annotation description", enriched.annotations[0].description == "Known phishing domain")
check("informational categories", enriched.informational.get("categories") == ["phishing"])

check("metadata score", rs.metadata.get("score") == 75)
check("metadata verdict", rs.metadata.get("verdict") == "malicious")
check("metadata records_returned == annotation count", rs.records_returned == 1)

# Empty annotations
c, _ = make_client({**REPUTATION_PAYLOAD, "annotations": []})
rs_empty = c.enrich("example.com")
check("empty annotations -> ()", rs_empty[0].annotations == ())

# No score / no verdict
c, _ = make_client({**REPUTATION_PAYLOAD, "score": None, "verdict": None})
rs_none = c.enrich("example.com")
check("None score stored as None", rs_none[0].score is None)
check("None verdict stored as None", rs_none[0].verdict is None)

# EnrichedIndicator is a subclass of Indicator
check("EnrichedIndicator subclass of Indicator", issubclass(EnrichedIndicator, Indicator))
ind = Indicator("example.com", IndicatorType.DOMAIN)
enriched2 = EnrichedIndicator.from_reputation_api(REPUTATION_PAYLOAD, ind)
check("EnrichedIndicator isinstance Indicator", isinstance(enriched2, Indicator))

# from_intel class method
intel = {
    "annotations": [
        {"description": "Test", "key": "example.com", "value": "test",
         "category": "info", "risk_cat": "low", "title": "Test"}
    ],
    "informational": {},
}
enriched3 = EnrichedIndicator.from_intel(ind, intel)
check("from_intel value preserved", enriched3.value == "example.com")
check("from_intel annotation count", len(enriched3.annotations) == 1)
