#!/usr/bin/env python3
"""Indicator type inference and normalization (no network).

Dotted hostnames can end in a single character or a numeric label.
"""

from harness import attempt
from validin import Indicator, IndicatorType
from validin.cli.runner import parse_indicators
from validin.indicator import infer_indicator_type

print("# inferred type of each value")
for value in [
    "example.com", "EXAMPLE.COM", "example.com.", "_dmarc.example.com", "s1._domainkey.example.com",
    "_sip._tcp.example.com", "foo_bar.example.com", "co.uk", "пример.рф", "xn--e1afmkfd.xn--p1ai",
    "1.2.3.4", "2001:db8::1", "10.0.0.0/8", "v=spf1 -all", "user@example.com", "notadomain_!!",
    "exa mple.com", "1.2.3.4/33", "...", "MarkMonitor", "example", "_k2n1y4vw3qtb4skdx9e7dxt97qrmmq9",
    "foo_bar.example.co_m", "foo.bar_baz.com", "example.c", "example.1com", "a.b.c0m", "node.123", "-a.com",
    "a" * 16, "f" * 17, "0123456789aBcDeF01", "9" * 18, "a" * 19, "a" * 17 + "g", "FF" * 64,
    "a..com", "-", "/regex/", "a/b", "10/8", "example.com/path",
]:
    print(f"{value!r:40} {infer_indicator_type(value).value}")

print()
print("# normalized value")
for text in ["203.0.113.0/24", "203.0.113.77/24", "2001:db8::1/32"]:
    indicator = Indicator.from_str(text)
    print(f"{text!r:40} {indicator.type.value} {indicator.value}")
for value in ["_DMARC.Example.COM.", "пример.рф"]:
    print(f"{value!r:40} domain {Indicator(value, IndicatorType.DOMAIN).value}")

print()
print("# CLI parsing: inferred hashes require a command that accepts hashes. --as string overrides inference")
md5 = "d41d8cd98f00b204e9800998ecf8427e"
D, S, IP, H = IndicatorType.DOMAIN, IndicatorType.STRING, IndicatorType.IP, IndicatorType.HASH
attempt("md5, hash accepted", lambda: parse_indicators([md5], (D, H, S), None)[0][0].type)
attempt("md5, hash not accepted, string accepted", lambda: parse_indicators([md5], (D, IP, S), None)[0][0].type)
attempt("md5, neither hash nor string accepted", lambda: parse_indicators([md5], (D, IP), None)[1][0]["code"])
attempt("md5 --as hash, hash not accepted", lambda: parse_indicators([md5], (D, IP, S), "hash")[1][0]["code"])
attempt("md5 --as string", lambda: parse_indicators([md5], (D, S), "string")[0][0].type)
attempt("_dmarc.example.com --as string",
        lambda: parse_indicators(["_dmarc.example.com"], (D, S), "string")[0][0].type)
