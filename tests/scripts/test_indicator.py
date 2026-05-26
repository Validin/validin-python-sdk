#!/usr/bin/env python3
"""Tests for Indicator type inference and normalization."""
from __future__ import annotations
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent.parent / "src"))
sys.path.insert(0, str(Path(__file__).parent.parent))

from helpers import check, check_raises
from validin.indicator import Indicator, IndicatorType, infer_indicator_type, _is_fqdn

# -- infer_indicator_type --
check("infer_type IPv4", infer_indicator_type("1.2.3.4") == IndicatorType.IP)
check("infer_type IPv4 loopback", infer_indicator_type("127.0.0.1") == IndicatorType.IP)
check("infer_type IPv6 full", infer_indicator_type("2001:0db8:85a3:0000:0000:8a2e:0370:7334") == IndicatorType.IP)
check("infer_type IPv6 compressed", infer_indicator_type("::1") == IndicatorType.IP)
check("infer_type domain simple", infer_indicator_type("example.com") == IndicatorType.DOMAIN)
check("infer_type domain subdomain", infer_indicator_type("sub.example.com") == IndicatorType.DOMAIN)
check("infer_type string whitespace prefix", infer_indicator_type(" example.com") == IndicatorType.STRING)
check("infer_type string whitespace suffix", infer_indicator_type("example.com ") == IndicatorType.STRING)
check("infer_type string hash-like", infer_indicator_type("abc123def456") == IndicatorType.STRING)
check("infer_type string plain word", infer_indicator_type("foobar") == IndicatorType.STRING)
check("infer_type all-digit TLD is STRING", infer_indicator_type("example.123") == IndicatorType.STRING)
check_raises("infer_type empty raises ValueError", ValueError, lambda: infer_indicator_type(""))
check_raises("infer_type whitespace-only raises ValueError", ValueError, lambda: infer_indicator_type("   "))

# -- _is_fqdn --
check("_is_fqdn valid domain", _is_fqdn("example.com") is True)
check("_is_fqdn valid subdomain", _is_fqdn("sub.example.co.uk") is True)
check("_is_fqdn no dot", _is_fqdn("localhost") is False)
check("_is_fqdn too-long label", _is_fqdn("a" * 64 + ".com") is False)
check("_is_fqdn hyphen start", _is_fqdn("-invalid.com") is False)
check("_is_fqdn hyphen end", _is_fqdn("invalid-.com") is False)
check("_is_fqdn all-digit TLD", _is_fqdn("example.123") is False)
check("_is_fqdn single label", _is_fqdn("com") is False)

# -- Indicator construction and normalization --
ind = Indicator.from_str("EXAMPLE.COM")
check("Indicator.from_str domain lowercased", ind.type == IndicatorType.DOMAIN and ind.value == "example.com")

ind2 = Indicator("example.com.", IndicatorType.DOMAIN)
check("Indicator DOMAIN trailing dot stripped", ind2.value == "example.com")

ind3 = Indicator.from_str("1.2.3.4")
check("Indicator.from_str IP", ind3.type == IndicatorType.IP and ind3.value == "1.2.3.4")

ind4 = Indicator("::0001", IndicatorType.IP)
check("Indicator IP canonical IPv6", ind4.value == "::1")

ind5 = Indicator.from_str("foo bar")
check("Indicator.from_str string type", ind5.type == IndicatorType.STRING)

check_raises("Indicator empty value raises", ValueError, lambda: Indicator("", IndicatorType.DOMAIN))
check_raises("Indicator whitespace-only raises", ValueError, lambda: Indicator("   ", IndicatorType.STRING))

try:
    ind_frozen = Indicator.from_str("example.com")
    ind_frozen.value = "other.com"  # type: ignore[misc]
    check("Indicator frozen immutable", False)
except (AttributeError, TypeError):
    check("Indicator frozen immutable", True)

check("Indicator str()", str(Indicator.from_str("example.com")) == "example.com")
check("Indicator to_dict", Indicator.from_str("1.2.3.4").to_dict() == {"value": "1.2.3.4", "type": "ip"})

# -- Indicator.from_api --
check("Indicator.from_api dom", Indicator.from_api("example.com", "dom").type == IndicatorType.DOMAIN)
check("Indicator.from_api ip4", Indicator.from_api("1.2.3.4", "ip4").type == IndicatorType.IP)
check("Indicator.from_api None becomes STRING", Indicator.from_api("someval", None).type == IndicatorType.STRING)
check("Indicator type string accepted as enum", Indicator("example.com", "domain").type == IndicatorType.DOMAIN)

# -- IndicatorType.from_api_type --
for raw, expected in [
    ("dom",     IndicatorType.DOMAIN),
    ("domain",  IndicatorType.DOMAIN),
    ("ip",      IndicatorType.IP),
    ("ip4",     IndicatorType.IP),
    ("ip6",     IndicatorType.IP),
    ("ipv4",    IndicatorType.IP),
    ("ipv6",    IndicatorType.IP),
    ("hash",    IndicatorType.HASH),
    ("unknown", IndicatorType.STRING),
    (None,      IndicatorType.STRING),
    ("",        IndicatorType.STRING),
    ("  DOM  ", IndicatorType.DOMAIN),
]:
    check(
        "from_api_type({!r}) -> {}".format(raw, expected.value),
        IndicatorType.from_api_type(raw) == expected,
    )
