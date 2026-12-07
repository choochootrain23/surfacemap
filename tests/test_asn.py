import pytest

from surfacemap.asn import is_internal, lookup_ip, origin_query, parse_as_name, parse_origin
from surfacemap.resolver import Answer
from tests.conftest import FakeResolver


def test_origin_query_ipv4_is_reversed():
    assert origin_query("198.51.100.10") == "10.100.51.198.origin.asn.cymru.com"


def test_origin_query_ipv6_uses_nibbles():
    q = origin_query("2001:db8::10")
    assert q.endswith(".8.b.d.0.1.0.0.2.origin6.asn.cymru.com")
    assert q.startswith("0.1.0.0.0.0.0.0.")
    assert len(q.split(".")) == 32 + 4


@pytest.mark.parametrize("ip,internal", [
    ("10.1.2.3", True), ("172.16.0.1", True), ("172.32.0.1", False), ("192.168.1.1", True),
    ("127.0.0.1", True), ("100.64.0.1", True), ("fd00::1", True), ("fe80::1", True),
    ("192.0.2.1", False),  # documentation range: Python's is_private says True; we don't
    ("8.8.8.8", False), ("2001:db8::1", False),
])
def test_is_internal(ip, internal):
    assert is_internal(ip) is internal


def test_parse_origin():
    assert parse_origin("64500 64501 | 198.51.100.0/24 | US | arin | 2010-01-01") == (64500, "198.51.100.0/24", "US")
    assert parse_origin("garbage") is None
    assert parse_origin("x | 198.51.100.0/24 | US") is None
    assert parse_as_name("64500 | US | arin | 2010 | ACME, US") == "ACME, US"
    assert parse_as_name("too | short") is None


def test_lookup_ip_picks_most_specific_prefix():
    r = FakeResolver({
        ("50.2.0.192.origin.asn.cymru.com", "TXT"): Answer("NOERROR", (
            "64503 | 192.0.0.0/16 | US | arin | 2000", "64502 | 192.0.2.0/24 | US | arin | 2015")),
        ("AS64502.asn.cymru.com", "TXT"): Answer("NOERROR", ("64502 | US | arin | 2015 | CLOUD, US",)),
    })
    assert lookup_ip(r, "192.0.2.50") == {"asn": 64502, "prefix": "192.0.2.0/24", "country": "US", "as_name": "CLOUD, US"}


def test_internal_addresses_are_never_sent():
    r = FakeResolver({})
    assert lookup_ip(r, "10.20.0.5") == {"internal": True}
    assert r.asked == []


def test_unknown_address():
    assert lookup_ip(FakeResolver({}), "198.51.100.99") == {}
