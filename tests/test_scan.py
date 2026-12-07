from surfacemap.resolver import Answer
from surfacemap.scan import MAX_CNAME_HOPS, resolve_host
from surfacemap.scan import scan
from tests.conftest import NOW, FakeResolver, scan_fixture

OK = lambda *r: Answer("NOERROR", r)  # noqa: E731
NX = Answer("NXDOMAIN")


def test_plain_a_record():
    r = FakeResolver({("h.example", "A"): OK("192.0.2.1")})
    assert resolve_host(r, "h.example") == {"status": "NOERROR", "cname": [], "a": ["192.0.2.1"], "aaaa": []}


def test_cname_chain_is_kept_hop_by_hop():
    r = FakeResolver({
        ("h.example", "CNAME"): OK("a.cdn.example"),
        ("a.cdn.example", "CNAME"): OK("b.cdn.example"),
        ("b.cdn.example", "AAAA"): OK("2001:db8::1"),
    })
    result = resolve_host(r, "h.example")
    assert result["cname"] == ["a.cdn.example", "b.cdn.example"]
    assert result["aaaa"] == ["2001:db8::1"] and result["status"] == "NOERROR"


def test_cname_to_missing_name_is_nxdomain_with_chain():
    r = FakeResolver({("h.example", "CNAME"): OK("gone.example"), ("gone.example", "CNAME"): NX})
    assert resolve_host(r, "h.example") == {"status": "NXDOMAIN", "cname": ["gone.example"], "a": [], "aaaa": []}


def test_cname_loop_stops():
    r = FakeResolver({("a.example", "CNAME"): OK("b.example"), ("b.example", "CNAME"): OK("a.example")})
    result = resolve_host(r, "a.example")
    assert result["status"] == "ERROR" and result["error"] == "CNAME loop"


def test_very_long_chain_stops():
    answers = {(f"n{i}.example", "CNAME"): OK(f"n{i + 1}.example") for i in range(50)}
    result = resolve_host(FakeResolver(answers), "n0.example")
    assert result["status"] == "ERROR" and len(result["cname"]) == MAX_CNAME_HOPS


def test_name_with_no_addresses_is_nodata():
    assert resolve_host(FakeResolver({}), "h.example")["status"] == "NODATA"


def test_errors_are_reported_as_error():
    r = FakeResolver({("h.example", "A"): Answer("ERROR"), ("h.example", "AAAA"): Answer("ERROR")})
    assert resolve_host(r, "h.example")["status"] == "ERROR"


def test_snapshot_shape(snap):
    assert snap["domain"] == "acme.example" and snap["schema"] == 1
    assert snap["generated_at"] == "2026-12-07T12:00:00Z"
    assert len(snap["hosts"]) == 13 and not snap["truncated"]
    assert snap["apex"] == {"ns": ["ns1.dnshost.example", "ns2.dnshost.example"], "mx": ["mx1.mailhost.example"]}
    assert snap["hosts"]["www.acme.example"]["dns"]["cname"] == ["acme.edgecdn.example"]
    assert snap["hosts"]["staging.acme.example"]["dns"]["status"] == "NXDOMAIN"


def test_ips_get_networks(snap):
    assert snap["ips"]["10.20.0.5"] == {"internal": True}
    assert snap["ips"]["2001:db8::10"]["asn"] == 64501
    assert snap["ips"]["192.0.2.50"]["as_name"] == "CLOUDSTORE-EXAMPLE, US"
    assert list(snap["ips"])[:2] == ["10.20.0.5", "192.0.2.50"]  # sorted numerically, IPv4 first
    assert list(snap["ips"])[-1] == "2001:db8::10"


def test_no_asn_option():
    s = scan_fixture(lookup_asn=False)
    assert all(info == {} for info in s["ips"].values())


def test_max_hosts_truncates():
    s = scan_fixture(max_hosts=3)
    assert len(s["hosts"]) == 3 and s["truncated"]


def test_apex_is_always_scanned():
    s = scan("acme.example", resolver=FakeResolver({}), ct_entries=[], now=NOW)
    assert list(s["hosts"]) == ["acme.example"]


def test_null_mx_means_no_mail_servers():
    r = FakeResolver({("acme.example", "MX"): Answer("NOERROR", ("",))})
    assert scan("acme.example", resolver=r, ct_entries=[], now=NOW)["apex"]["mx"] == []
