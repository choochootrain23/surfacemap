import copy

import pytest

from surfacemap.checks import CHECKS_DOC, effective_expiry, run_checks
from surfacemap.fingerprints import match_service

EXPECTED = [
    ("SM-001", "high", "legacy.acme.example"),
    ("SM-002", "medium", "promo2019.acme.example"),
    ("SM-006", "medium", "shop.eu.acme.example"),
    ("SM-004", "low", "dev.acme.example"),
    ("SM-004", "low", "jenkins.acme.example"),
    ("SM-004", "low", "vpn-internal.acme.example"),
    ("SM-005", "low", "vpn-internal.acme.example"),
    ("SM-003", "info", "assets.acme.example"),
    ("SM-007", "info", "portal.eu.acme.example"),
]


def test_fixture_findings_exactly(snap):
    """Exactly these: a missing finding or an extra one both fail."""
    assert [(f["id"], f["severity"], f["host"]) for f in snap["findings"]] == EXPECTED


def test_every_check_is_exercised_by_the_fixture(snap):
    assert {f["id"] for f in snap["findings"]} == set(CHECKS_DOC)


def test_severity_matches_the_documented_table(snap):
    for f in snap["findings"]:
        assert f["severity"] == CHECKS_DOC[f["id"]][0]


def test_dead_hosts_raise_no_name_or_certificate_findings(snap):
    hosts = {f["host"] for f in snap["findings"]}
    assert "staging.acme.example" not in hosts  # "staging" is sensitive, but the name is gone


def test_wildcard_covers_one_level_only(snap):
    hosts = snap["hosts"]
    # api's own certificate expired in 2025; *.acme.example still covers it
    assert effective_expiry("api.acme.example", hosts).year == 2027
    # shop.eu is two labels down: only its own certificate counts
    assert effective_expiry("shop.eu.acme.example", hosts).day == 12
    # dev.acme.example only appears through *.dev.acme.example, which covers
    # its children, not dev itself; *.acme.example covers dev
    assert effective_expiry("dev.acme.example", hosts).year == 2027


def test_expiry_day_count_in_title(snap):
    title = next(f["title"] for f in snap["findings"] if f["id"] == "SM-006")
    assert title == "Certificate expires in 5 days"


def _rescan(snap, **changes):
    s = copy.deepcopy(snap)
    for host, dns in changes.items():
        s["hosts"][host]["dns"].update(dns)
    return {(f["id"], f["host"]) for f in run_checks(s)}


def test_takeover_needs_nxdomain(snap):
    # If the Azure name exists again (someone owns it), SM-001 goes away.
    found = _rescan(snap, **{"legacy.acme.example": {"status": "NOERROR", "a": ["198.51.100.70"]}})
    assert ("SM-001", "legacy.acme.example") not in found


def test_private_ipv6_is_flagged(snap):
    found = _rescan(snap, **{"api.acme.example": {"aaaa": ["fd12::1"]}})
    assert ("SM-005", "api.acme.example") in found


@pytest.mark.parametrize("chain,service", [
    (["x.azurewebsites.net"], "Microsoft Azure"),
    (["cdn.example", "x.cloudapp.azure.com"], "Microsoft Azure"),
    (["app.us-east-1.elasticbeanstalk.com"], "AWS Elastic Beanstalk"),
    (["b.s3.amazonaws.com"], "AWS S3"),
    (["b.s3.eu-west-1.amazonaws.com"], "AWS S3"),
    (["b.s3-website-us-east-1.amazonaws.com"], "AWS S3"),
    (["user.github.io"], "GitHub Pages"),
])
def test_service_matching(chain, service):
    assert match_service(chain)[0].name == service


@pytest.mark.parametrize("chain", [
    ["evilazurewebsites.net"],          # suffix without a dot boundary
    ["azurewebsites.net.attacker.example"],
    ["ec2.amazonaws.com"],
    ["cdn.example"],
])
def test_service_non_matches(chain):
    assert match_service(chain) is None
