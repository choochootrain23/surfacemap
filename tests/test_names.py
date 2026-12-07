import pytest

from surfacemap.names import (domain_from_input, in_scope, is_hostname, nearest_parent, normalize,
                              relative_labels, sort_key, validate_domain)


def test_normalize():
    assert normalize("  WWW.Example.COM. ") == "www.example.com"


@pytest.mark.parametrize("name", ["a.example", "xn--bcher-kva.example", "_dmarc.example", "a-b.c"])
def test_valid_hostnames(name):
    assert is_hostname(name)


@pytest.mark.parametrize("name", ["", "bad name.example", "-a.example", "a-.example",
                                  "a..example", "user@example.com", "a" * 64 + ".example"])
def test_invalid_hostnames(name):
    assert not is_hostname(name)


def test_in_scope_requires_label_boundary():
    assert in_scope("acme.example", "acme.example")
    assert in_scope("a.b.acme.example", "acme.example")
    assert not in_scope("notacme.example", "acme.example")
    assert not in_scope("acme.example.attacker.example", "acme.example")


@pytest.mark.parametrize("bad", ["", "com", "a b.com", "../etc/passwd", "x.com/path", "%.x.com", "192.0.2.1"])
def test_validate_domain_rejects(bad):
    with pytest.raises(ValueError):
        validate_domain(bad)


def test_validate_domain_normalizes():
    assert validate_domain("Acme.Example.") == "acme.example"


def test_sort_key_groups_by_parent():
    names = ["b.acme.example", "x.eu.acme.example", "acme.example", "a.acme.example"]
    assert sorted(names, key=sort_key) == ["acme.example", "a.acme.example", "b.acme.example", "x.eu.acme.example"]


def test_relative_labels_and_parent():
    assert relative_labels("shop.eu.acme.example", "acme.example") == ["shop", "eu"]
    assert relative_labels("acme.example", "acme.example") == []
    assert nearest_parent("shop.eu.acme.example", "acme.example", {"eu.acme.example"}) == "eu.acme.example"
    assert nearest_parent("shop.eu.acme.example", "acme.example", set()) == "acme.example"


@pytest.mark.parametrize("text,domain", [
    ("example.com", "example.com"),
    ("https://www.Example.com/path?q=1#top", "example.com"),
    ("http://user:pw@shop.example.com:8080/", "shop.example.com"),
    ("www.example.com.", "example.com"),
])
def test_domain_from_input(text, domain):
    assert domain_from_input(text) == domain


@pytest.mark.parametrize("bad", ["https://", "http://192.0.2.1/", "not a site"])
def test_domain_from_input_rejects(bad):
    with pytest.raises(ValueError):
        domain_from_input(bad)
