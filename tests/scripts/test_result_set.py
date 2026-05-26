#!/usr/bin/env python3
"""Tests for ResultSet iteration, aggregation, and helpers."""
from __future__ import annotations
import sys
from pathlib import Path
from dataclasses import dataclass

sys.path.insert(0, str(Path(__file__).parent.parent.parent / "src"))
sys.path.insert(0, str(Path(__file__).parent.parent))

from helpers import check
from validin.indicator import Indicator, IndicatorType
from validin.result_set import ResultSet


@dataclass(frozen=True)
class FakeRecord:
    key: str
    value: str

    def dedupe_key(self) -> tuple:
        return (self.key, self.value)

    def to_dict(self) -> dict:
        return {"key": self.key, "value": self.value}


# -- Basic sequence behaviour --
empty = ResultSet()
check("empty len == 0", len(empty) == 0)
check("empty list == []", list(empty) == [])

rs2 = ResultSet(records=[FakeRecord("a", "1"), FakeRecord("b", "2")])
check("len with records", len(rs2) == 2)
check("iter order preserved", [r.key for r in rs2] == ["a", "b"])
check("getitem [0]", rs2[0] == FakeRecord("a", "1"))
check("getitem [1]", rs2[1] == FakeRecord("b", "2"))

# -- Metadata properties --
def meta(**kw):
    return ResultSet(records=[], metadata=kw)

check("query_key present", meta(query_key="example.com").query_key == "example.com")
check("query_key missing -> None", meta().query_key is None)
check("status", meta(status="success").status == "success")
check("records_returned", meta(records_returned=5).records_returned == 5)
check("limited True", meta(limited=True).limited is True)
check("limited False", meta(limited=False).limited is False)
check("limited default -> False", meta().limited is False)
check("query_opts present", meta(query_opts={"limit": 10}).query_opts == {"limit": 10})
check("query_opts default -> {}", meta().query_opts == {})

# -- to_rows --
rs_rows = ResultSet(records=[FakeRecord("a", "1"), FakeRecord("b", "2")])
check("to_rows with to_dict", rs_rows.to_rows() == [{"key": "a", "value": "1"}, {"key": "b", "value": "2"}])
check("to_rows no to_dict", ResultSet(records=["raw"]).to_rows() == [{"value": "raw"}])
check("to_rows empty", ResultSet().to_rows() == [])

# -- Nested ResultSet leaf iteration --
inner1 = ResultSet(records=[FakeRecord("a", "1")])
inner2 = ResultSet(records=[FakeRecord("b", "2")])
outer = ResultSet(records=[inner1, inner2])
check("nested leaf iteration", list(outer._iter_leaf_records()) == [FakeRecord("a", "1"), FakeRecord("b", "2")])
check("len counts direct children not leaves", len(outer) == 2)

# -- aggregate: deduplication --
r = FakeRecord("a", "1")
rs_dup = ResultSet(records=[r, r, FakeRecord("b", "2")])
agg = rs_dup.aggregate()
check("aggregate deduplicates", len(agg) == 2)
check("aggregate sets aggregated=True", agg.metadata.get("aggregated") is True)

inner_a = ResultSet(records=[FakeRecord("a", "1"), FakeRecord("b", "2")])
inner_b = ResultSet(records=[FakeRecord("b", "2"), FakeRecord("c", "3")])
nested = ResultSet(records=[inner_a, inner_b])
agg2 = nested.aggregate()
check("aggregate nested flattens and dedupes", len(agg2) == 3)
check("aggregate nested sets bulk=True", agg2.metadata.get("bulk") is True)

rs_meta = ResultSet(records=[], metadata={"query_key": "example.com"})
check("aggregate preserves metadata", rs_meta.aggregate().metadata.get("query_key") == "example.com")

# -- keys and keys_str --
ind = Indicator("example.com", IndicatorType.DOMAIN)

@dataclass(frozen=True)
class IndRecord:
    _ind: Indicator

    @property
    def result_key(self):
        return self._ind

    def dedupe_key(self):
        return (self._ind.value, self._ind.type.value)

rs_keys = ResultSet(records=[IndRecord(_ind=ind), IndRecord(_ind=ind)])
check("keys are unique", len(rs_keys.keys) == 1)
check("keys_str returns value strings", rs_keys.keys_str == ["example.com"])

# -- _make_hashable --
h_dict = ResultSet._make_hashable({"b": 2, "a": 1})
check("_make_hashable dict -> tuple", isinstance(h_dict, tuple))

h_list = ResultSet._make_hashable([1, 2, 3])
check("_make_hashable list -> tuple", h_list == (1, 2, 3))

h_set = ResultSet._make_hashable({1, 2})
check("_make_hashable set -> sorted tuple", sorted(h_set) == [1, 2])

h_ind = ResultSet._make_hashable(Indicator("1.2.3.4", IndicatorType.IP))
check("_make_hashable Indicator -> (type, value)", h_ind == ("ip", "1.2.3.4"))

check("_make_hashable int passthrough", ResultSet._make_hashable(42) == 42)
check("_make_hashable str passthrough", ResultSet._make_hashable("hello") == "hello")
