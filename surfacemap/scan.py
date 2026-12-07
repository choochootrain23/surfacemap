"""Build a snapshot: names from CT, then DNS for each name, then ASN per address."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from ipaddress import ip_address

from . import __version__
from .asn import lookup_ip
from .checks import run_checks
from .ct import names_from_ct
from .names import normalize, sort_key, validate_domain
from .timeutil import fmt_time

SCHEMA = 1
MAX_CNAME_HOPS = 8


def resolve_host(resolver, name: str) -> dict:
    """Follow the CNAME chain by hand, then look up addresses at its end.

    A normal A lookup follows CNAMEs silently. Doing it one hop at a time
    keeps every name in the chain, and the takeover check needs to know
    *which* name in the chain does not exist.
    """
    chain: list[str] = []
    seen = {name}
    current = name
    for _ in range(MAX_CNAME_HOPS):
        answer = resolver.lookup(current, "CNAME")
        if answer.status == "NOERROR" and answer.records:
            target = normalize(answer.records[0])
            if target in seen:
                return {"status": "ERROR", "error": "CNAME loop", "cname": chain, "a": [], "aaaa": []}
            chain.append(target)
            seen.add(target)
            current = target
            continue
        if answer.status == "NXDOMAIN":
            return {"status": "NXDOMAIN", "cname": chain, "a": [], "aaaa": []}
        break  # NODATA (no CNAME here) or ERROR: go on to the address lookups
    else:
        return {"status": "ERROR", "error": f"more than {MAX_CNAME_HOPS} CNAMEs",
                "cname": chain, "a": [], "aaaa": []}

    a = resolver.lookup(current, "A")
    aaaa = resolver.lookup(current, "AAAA")
    v4 = list(a.records) if a.status == "NOERROR" else []
    v6 = list(aaaa.records) if aaaa.status == "NOERROR" else []
    if v4 or v6:
        status = "NOERROR"
    elif "NXDOMAIN" in (a.status, aaaa.status):
        status = "NXDOMAIN"
    elif a.status == "ERROR" and aaaa.status == "ERROR":
        status = "ERROR"
    else:
        status = "NODATA"
    return {"status": status, "cname": chain, "a": v4, "aaaa": v6}


def _ip_sort_key(ip: str):
    addr = ip_address(ip)
    return addr.version, int(addr)


def scan(domain: str, *, resolver, ct_entries: list | None, now: datetime,
         lookup_asn: bool = True, workers: int = 16, max_hosts: int = 1000) -> dict:
    domain = validate_domain(domain)
    ct = names_from_ct(ct_entries or [], domain)
    names = sorted(set(ct) | {domain}, key=sort_key)
    truncated = len(names) > max_hosts
    names = names[:max_hosts]

    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        dns_results = dict(zip(names, pool.map(lambda n: resolve_host(resolver, n), names)))

        ns = resolver.lookup(domain, "NS")
        mx = resolver.lookup(domain, "MX")
        # A "null MX" (RFC 7505: "0 .") means the domain accepts no mail. Its
        # exchange is the root name, which normalises to "", so drop empties.
        apex = {
            "ns": [r for r in ns.records if r] if ns.status == "NOERROR" else [],
            "mx": [r for r in mx.records if r] if mx.status == "NOERROR" else [],
        }

        all_ips = sorted({ip for d in dns_results.values() for ip in d["a"] + d["aaaa"]},
                         key=_ip_sort_key)
        if lookup_asn:
            ips = dict(zip(all_ips, pool.map(lambda ip: lookup_ip(resolver, ip), all_ips)))
        else:
            ips = {ip: {} for ip in all_ips}

    snapshot = {
        "schema": SCHEMA,
        "tool": "surfacemap",
        "version": __version__,
        "domain": domain,
        "generated_at": fmt_time(now),
        "truncated": truncated,
        "hosts": {n: {"ct": ct.get(n), "dns": dns_results[n]} for n in names},
        "apex": apex,
        "ips": ips,
    }
    snapshot["findings"] = run_checks(snapshot)
    return snapshot
