import io
import json
import urllib.error

import pytest

from surfacemap.ct import CTError, crtsh_url, fetch_crtsh, names_from_ct
from tests.conftest import FIXTURES


@pytest.fixture(scope="module")
def names():
    entries = json.loads((FIXTURES / "acme" / "ct.json").read_text(encoding="utf-8"))
    return names_from_ct(entries, "acme.example")


def test_extracts_in_scope_names_only(names):
    assert set(names) == {
        "acme.example", "www.acme.example", "api.acme.example", "shop.eu.acme.example",
        "portal.eu.acme.example", "legacy.acme.example", "promo2019.acme.example",
        "assets.acme.example", "staging.acme.example", "jenkins.acme.example",
        "vpn-internal.acme.example", "mail.acme.example", "dev.acme.example",
    }


def test_wildcard_is_stripped_and_tracked_separately(names):
    dev = names["dev.acme.example"]
    assert dev["last_expiry"] is None  # only "*.dev.acme.example" was seen
    assert dev["wildcard_expiry"] == "2026-12-30T00:00:00Z"
    assert names["acme.example"]["wildcard_expiry"] == "2027-05-01T23:59:59Z"


def test_duplicate_log_entries_count_once(names):
    # 1001 and 1002 are the same certificate (same serial); 1003 is another.
    assert names["acme.example"]["certs"] == 2


def test_latest_expiry_and_first_seen(names):
    www = names["www.acme.example"]
    assert www["last_expiry"] == "2027-02-13T23:59:59Z"  # from the messy upper-case entry
    assert www["first_seen"] == "2026-11-03T00:00:00Z"


def test_bad_entries_are_skipped():
    entries = [None, "x", {"name_value": "a.acme.example", "not_after": "garbage"}]
    assert names_from_ct(entries, "acme.example") == {
        "a.acme.example": {"certs": 1, "first_seen": None, "last_expiry": None, "wildcard_expiry": None}}


def test_url_encodes_wildcard():
    assert crtsh_url("acme.example") == "https://crt.sh/?q=%25.acme.example&output=json"


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_fetch_retries_then_succeeds():
    calls, sleeps = [], []

    def opener(request, timeout):
        calls.append(request.full_url)
        if len(calls) < 3:
            raise urllib.error.URLError("busy")
        return FakeResponse(b'[{"name_value": "a.acme.example"}]')

    data = fetch_crtsh("acme.example", opener=opener, sleep=sleeps.append)
    assert data == [{"name_value": "a.acme.example"}]
    assert len(calls) == 3 and sleeps == [2, 4]


def test_fetch_html_error_page_fails_after_retries():
    def opener(request, timeout):
        return FakeResponse(b"<html>502 Bad Gateway</html>")

    with pytest.raises(CTError, match="after 2 attempts"):
        fetch_crtsh("acme.example", opener=opener, sleep=lambda s: None, retries=2)


def test_fetch_empty_body_is_no_certificates():
    assert fetch_crtsh("acme.example", opener=lambda r, timeout: FakeResponse(b""), sleep=None) == []
