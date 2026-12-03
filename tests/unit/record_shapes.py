#!/usr/bin/env python3
"""Error codes and record shapes the CLI contract rests on (no network).

Every record's to_dict() starts with the core fields key, key_type, type, first_seen, last_seen.
"""

from harness import show
from validin import (ApiError, Client, EnrichedIndicator, Indicator, IndicatorType, OpenDirCapture,
                     OpenDirCrawl, OpenDirDirectory, OpenDirEntry, OpenDirFile, OpenDirFileContent,
                     Project, ProjectIndicator, YaraMatchRecord, YaraRule)
from validin.errors import error_code_for_status
from validin.lookalike_record import LookalikeRecord
from validin.scan import ScanJob

print("# HTTP status -> error code")
for status in (400, 401, 403, 404, 429, 502, 418):
    print(f"{status} {error_code_for_status(status)}")

print()
print("# an ApiError keeps a non-JSON body as its message")
show("message", ApiError(502, "<html>Bad Gateway</html>", "u").message)

print()
print("# open-directory records: first five keys are the core fields; a crawl with no end time")
print("# uses its start as last_seen")
for record in [
    OpenDirCrawl.from_api({"crawl_id": "0" * 14, "host": "evil.example", "started_at": "2026-11-01T00:00:00Z"}),
    OpenDirFile.from_api({"file_id": "0" * 18, "sha256": "a" * 64, "fetched_at": "2026-11-01T00:00:00Z"}),
    OpenDirDirectory.from_api({"id": "0" * 18}),
    OpenDirEntry.from_api({"type": "dir", "path": "/tools"}),
    OpenDirCapture.from_api({"id": "0" * 18, "kind": "file"}),
]:
    row = record.to_dict()
    show(type(record).__name__, {"first five keys": list(row)[:5], "row": row})

print()
print("# file content: the dict reports the decoded size, never the bytes (TVo= is b'MZ')")
row = OpenDirFileContent.from_api({"result": "TVo=", "hash": "a" * 64, "id": "0" * 18}).to_dict()
show("row", row)
show("bytes in row", b"MZ" in str(row).encode())

print()
print("# project, YARA and scan records: core fields first, snake_case keys, normalized key_type")
client = Client("test-key")
for label, row in [
    ("Project", Project.from_api({"id": "p1", "name": "X"}).to_dict()),
    ("ProjectIndicator", ProjectIndicator.from_api({"key": "evil.example", "key_type": "dom"}).to_dict()),
    ("YaraRule", YaraRule.from_api({"rule_id": "r1", "versions": [{"version": 1, "source_text": "rule a {}"},
                                                                  {"version": 0}]}).to_dict()),
    ("YaraMatchRecord", YaraMatchRecord.from_api({"Host/IP": [{"key": "203.0.113.7", "key_type": "ip4"}],
                                                  "Bytes Received": 10}).to_dict()),
    ("ScanJob", ScanJob(client=client, scan_id="s1", status="finished").to_dict()),
]:
    show(label, {"first five keys": list(row)[:5], "row": row})

print()
print("# reputation reasons: popularity context is skipped, duplicate and empty titles dropped")
payload = {"score": 1.1, "verdict": "low_risk", "annotations": [
    {"risk_cat": "popularity", "title": "Tranco Stable Rank: 1"},
    {"risk_cat": "val_popularity", "title": "IP: Estimated Pivot Count: 5.0M"},
    {"risk_cat": "malicious", "title": "Observed on Block Lists (2)"},
    {"risk_cat": "suspicious", "title": "Observed on Ad Block Lists (8)"},
    {"risk_cat": "malware", "title": "Observed on Block Lists (2)"},
    {"risk_cat": "malware", "title": None},
]}
record = EnrichedIndicator.from_reputation_api(payload, Indicator("google.com", IndicatorType.DOMAIN))
show("reasons", record.reasons)
show("to_dict reasons match", record.to_dict()["reasons"] == record.reasons)

print()
print("# lookalike record: registrar/registered renamed, recent_dns reduced to unique values,")
print("# empty record types dropped; null registration fields stay null")
row = LookalikeRecord.from_api({
    "key": "payao.io", "key_type": "dom", "similarity": 2, "keyword": "paypal", "match": "payao",
    "types": [], "first_seen": "2026-11-30 15:25:00 UTC", "rar": "Cloudflare, Inc",
    "reg": "2026-11-30T13:31:12Z",
    "recent_dns": {"NS": [{"value": "zainab.ns.cloudflare.com", "dates": [["a", "b"]]},
                          {"value": "salvador.ns.cloudflare.com"},
                          {"value": "zainab.ns.cloudflare.com"}],
                   "A": []},
}).to_dict()
show("row", row)
show("empty", LookalikeRecord.from_api({"key": "x.com", "rar": None, "reg": None, "recent_dns": None}).to_dict())

print()
print("# pivot, OSINT and threat records: core fields first; the pivot type splits into")
print("# category and relation; the threat key's key_type is threat_key, a report's is url")
from validin import OsintRecord, PivotRecord, ThreatGroup, ThreatIndicator, ThreatReport
from validin.pivot_record import split_pivot_type

for label, row in [
    ("PivotRecord", PivotRecord.from_api("HOST-BODY_SHA1", {"key": "203.0.113.7", "value": "a" * 40,
                                                            "value_type": "hash", "first_seen": 1796083200},
                                         query_indicator_type=IndicatorType.IP).to_dict()),
    ("OsintRecord", OsintRecord.from_api({"key": "evil.example", "value": "Block List", "tags": ["category/malicious"],
                                          "first_seen": 1796083200, "last_seen": 1796169600},
                                         query_indicator_type=IndicatorType.DOMAIN).to_dict()),
    ("ThreatGroup", ThreatGroup.from_api({"threat_key": "example_rat", "category": "malware", "references": 3,
                                          "last_updated": 1796083200}).to_dict()),
    ("ThreatIndicator", ThreatIndicator.from_api({"key": "evil.example", "key_type": "dom",
                                                  "date_added": 1796083200}, "example_rat").to_dict()),
    ("ThreatReport", ThreatReport.from_api({"ref": "https://blog.example.org/a", "date": 1796083200},
                                           "example_rat").to_dict()),
]:
    show(label, {"first five keys": list(row)[:5], "row": row})
show("pivot types", [split_pivot_type(t) for t in ("HOST-SERVER", "BODY_SHA1-IP", "CERT_DOMAIN-HOST", "ODD")])

print()
print("# OSINT context rows are typed OSINT_CONTEXT; reputation rows stay REPUTATION")
show("types", [EnrichedIndicator(value="x.com", type=IndicatorType.DOMAIN).to_dict()["type"],
               EnrichedIndicator(value="x.com", type=IndicatorType.DOMAIN, record_type="OSINT_CONTEXT").to_dict()["type"]])
