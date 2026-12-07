import json

import dns.rdata
import dns.rdataclass
import dns.rdatatype
import pytest

from surfacemap.resolver import (FORMAT, Answer, CachingResolver, ReplayResolver,
                                 capture_key, rdata_text)
from tests.conftest import FakeResolver


def _rdata(rtype, text):
    return dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.from_text(rtype), text)


@pytest.mark.parametrize("rtype,text,expected", [
    ("A", "198.51.100.1", "198.51.100.1"),
    ("AAAA", "2001:db8::1", "2001:db8::1"),
    ("CNAME", "Target.Example.", "target.example"),
    ("NS", "ns1.example.", "ns1.example"),
    ("MX", "10 mx.example.", "mx.example"),
    ("TXT", '"64500 | 198.51.100.0/24 " "| US"', "64500 | 198.51.100.0/24 | US"),
])
def test_rdata_text(rtype, text, expected):
    assert rdata_text(_rdata(rtype, text), rtype) == expected


def test_capture_key_normalizes():
    assert capture_key("WWW.Acme.Example.", "a") == "www.acme.example A"


def test_caching_asks_once_and_round_trips_through_replay(tmp_path):
    inner = FakeResolver({("a.example", "A"): Answer("NOERROR", ("192.0.2.1",))})
    caching = CachingResolver(inner)
    for _ in range(3):
        assert caching.lookup("a.example", "A").records == ("192.0.2.1",)
    caching.lookup("b.example", "A")
    assert inner.asked == [("a.example", "A"), ("b.example", "A")]

    path = tmp_path / "dns.json"
    caching.save(path)
    replay = ReplayResolver.from_file(path)
    assert replay.lookup("a.example", "A") == Answer("NOERROR", ("192.0.2.1",))
    assert replay.lookup("b.example", "A") == Answer("NODATA")


def test_strict_replay_reports_missing_questions():
    replay = ReplayResolver({"format": FORMAT, "answers": {}})
    assert replay.lookup("x.example", "A") == Answer("ERROR")
    assert replay.missing == {"x.example A"}


def test_replay_with_default_is_not_strict():
    replay = ReplayResolver({"format": FORMAT, "default_status": "NODATA", "answers": {}})
    assert replay.lookup("x.example", "A") == Answer("NODATA")
    assert replay.missing == set()


@pytest.mark.parametrize("capture", [
    {"format": "other", "answers": {}},
    {"format": FORMAT, "answers": {"a A": {"status": "WEIRD"}}},
    {"format": FORMAT, "default_status": "MAYBE", "answers": {}},
])
def test_replay_rejects_bad_captures(capture):
    with pytest.raises(ValueError):
        ReplayResolver(capture)
