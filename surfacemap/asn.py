"""Which network (Autonomous System) an IP address belongs to.

Uses Team Cymru's IP-to-ASN service over DNS, so no extra API or key:

  10.100.51.198.origin.asn.cymru.com  TXT  "64500 | 198.51.100.0/24 | US | arin | 2010-01-01"
  AS64500.asn.cymru.com               TXT  "64500 | US | arin | 2010-01-01 | ACME-HOSTING, US"

The address is written backwards (like reverse DNS), and IPv6 uses one label
per hex digit under origin6.asn.cymru.com. Internal addresses are never sent.
"""

from __future__ import annotations

from ipaddress import ip_address, ip_network

_INTERNAL = tuple(ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",  # RFC 1918 private
    "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10", "0.0.0.0/8",
    "::1/128", "fc00::/7", "fe80::/10",
))


def is_internal(ip: str) -> bool:
    """Private, loopback, link-local or carrier-grade NAT.

    Not Python's `is_private`, which also counts the documentation ranges
    (192.0.2.0/24 and others) and would mislabel them.
    """
    addr = ip_address(ip)
    return any(addr.version == net.version and addr in net for net in _INTERNAL)


def origin_query(ip: str) -> str:
    addr = ip_address(ip)
    if addr.version == 4:
        return addr.reverse_pointer.removesuffix(".in-addr.arpa") + ".origin.asn.cymru.com"
    return addr.reverse_pointer.removesuffix(".ip6.arpa") + ".origin6.asn.cymru.com"


def parse_origin(txt: str) -> tuple[int, str, str] | None:
    """'64500 64501 | 198.51.100.0/24 | US | arin | date' -> (64500, '198.51.100.0/24', 'US')"""
    parts = [p.strip() for p in txt.split("|")]
    if len(parts) < 3:
        return None
    try:
        asn = int(parts[0].split()[0])
        net = ip_network(parts[1], strict=False)
    except (ValueError, IndexError):
        return None
    return asn, str(net), parts[2]


def parse_as_name(txt: str) -> str | None:
    parts = txt.split("|")
    return parts[-1].strip() if len(parts) >= 5 else None


def lookup_ip(resolver, ip: str) -> dict:
    """{"asn", "prefix", "country", "as_name"}, {"internal": True}, or {} if unknown."""
    if is_internal(ip):
        return {"internal": True}
    answer = resolver.lookup(origin_query(ip), "TXT")
    origins = [o for o in map(parse_origin, answer.records) if o] if answer.status == "NOERROR" else []
    if not origins:
        return {}
    # Several announcements can cover one address; the most specific prefix wins,
    # as it does in internet routing.
    asn, prefix, country = max(origins, key=lambda o: ip_network(o[1]).prefixlen)
    info = {"asn": asn, "prefix": prefix, "country": country}
    name_answer = resolver.lookup(f"AS{asn}.asn.cymru.com", "TXT")
    if name_answer.status == "NOERROR":
        for record in name_answer.records:
            name = parse_as_name(record)
            if name:
                info["as_name"] = name
                break
    return info
