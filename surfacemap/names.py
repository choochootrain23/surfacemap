"""Hostname helpers: normalising, validating and scoping names."""

from __future__ import annotations

import re

# One DNS label: letters, digits, hyphen and underscore, 1-63 characters,
# not starting or ending with a hyphen.
_LABEL = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")


def normalize(name: str) -> str:
    """Lower-case and drop surrounding spaces and the trailing root dot."""
    return name.strip().lower().rstrip(".")


def is_hostname(name: str) -> bool:
    if not name or len(name) > 253:
        return False
    return all(_LABEL.match(label) for label in name.split("."))


def in_scope(name: str, domain: str) -> bool:
    """True for the domain itself and its subdomains.

    "notacme.example" ends with "acme.example" but is not in scope, which is
    why the check is on "." + domain.
    """
    return name == domain or name.endswith("." + domain)


def validate_domain(domain: str) -> str:
    d = normalize(domain)
    # A top-level domain is never all digits, which also rejects IP addresses.
    if not is_hostname(d) or "." not in d or d.rsplit(".", 1)[1].isdigit():
        raise ValueError(f"not a valid domain name: {domain!r}")
    return d


def domain_from_input(text: str) -> str:
    """Accept a domain or a website address.

    "https://www.example.com/page?x=1" -> "example.com". The leading "www."
    is dropped because the scan covers all subdomains of the rest anyway.
    """
    text = text.strip()
    if "://" in text:
        text = text.split("://", 1)[1]
    for sep in "/?#":
        text = text.split(sep, 1)[0]
    text = text.rsplit("@", 1)[-1]   # user:password@host
    text = text.split(":", 1)[0]     # host:port
    host = normalize(text)
    if host.startswith("www."):
        host = host[4:]
    return validate_domain(host)


def sort_key(name: str) -> tuple[str, ...]:
    """Sort by labels from the right, so subdomains group under their parent."""
    return tuple(reversed(name.split(".")))


def relative_labels(name: str, domain: str) -> list[str]:
    """Labels left of the domain: ("shop.eu.acme.example", "acme.example") -> ["shop", "eu"]."""
    if name == domain:
        return []
    return name[: -len(domain) - 1].split(".")


def nearest_parent(name: str, domain: str, known) -> str:
    """The closest ancestor of name that is in known, else the domain."""
    labels = name.split(".")
    for i in range(1, len(labels)):
        candidate = ".".join(labels[i:])
        if candidate == domain or candidate in known:
            return candidate
    return domain
