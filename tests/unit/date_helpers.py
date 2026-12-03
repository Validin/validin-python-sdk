#!/usr/bin/env python3
"""Regression checks for endpoint-specific dates after sharing the parsers."""

from datetime import date, datetime, timedelta, timezone

from validin._dates import date_window, parse_timestamp
from validin.certificate_record import CertificateObservation
from validin.registration import Registration
from validin.open_directory import OpenDirCapture


# ISO offsets must survive parsing; epoch values are UTC, and invalid values
# remain absent rather than becoming a fabricated timestamp.
assert parse_timestamp("2026-11-28T01:02:03+05:30").utcoffset() == timedelta(hours=5, minutes=30)
assert parse_timestamp("2026-11-28T01:02:03Z").tzinfo == timezone.utc
assert parse_timestamp("1700000000") == parse_timestamp(1700000000)
for value in (None, "", "  ", "not a date"):
    assert parse_timestamp(value) is None
print("ISO offsets, epochs, and absent timestamps preserved")

# Registration snapshots assume UTC, whereas certificate date strings retain
# their original lack of timezone. Compact live-registration dates work on 3.9+.
assert Registration.from_payload({"date": "2026-11-28"}).snapshot_date == datetime(2026, 11, 28, tzinfo=timezone.utc)
assert parse_timestamp("20260101T000000+00:00", compact=True) == datetime(2026, 1, 1, tzinfo=timezone.utc)
assert CertificateObservation.from_payload({"timestamp": "2026-11-28"}).timestamp == datetime(2026, 11, 28)
assert parse_timestamp("2026-11-28 01:02:03 UTC", utc_suffix=True).tzinfo == timezone.utc
assert parse_timestamp("2026-11-28 01:02:03 UTC") is None
assert OpenDirCapture.from_api({"fetched_at": date(2026, 11, 28)}).fetched_at == datetime(2026, 11, 28)
assert OpenDirCapture.from_api({"fetched_at": "1700000000"}).fetched_at is None
print("Registration, certificate, lookalike, and open-directory policies preserved")

# A lookback suppresses dates, even malformed dates. Date-only endpoints strip
# time from date objects; timestamp endpoints retain it. Strings pass through.
day = date(2026, 11, 28)
assert date_window(day, "ignored", 7) == {"lookback": 7}
assert date_window(day, date_only=True) == {"first_seen": "2026-11-28"}
assert date_window(day) == {"first_seen": "2026-11-28T00:00:00"}
assert date_window(last_seen="2026-11-28T12:00:00Z") == {"last_seen": "2026-11-28T12:00:00Z"}
assert date_window(last_seen="  ", date_only=True) == {}
assert date_window() == {}
print("Query date formats and lookback precedence preserved")
