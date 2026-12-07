"""Write the offline fixtures for the fictional domain acme.example.

  acme/        the first scan (2026-12-07)
  acme-week2/  the same domain one week later, for the diff tests

ct.json is in crt.sh's JSON format. dns.json is in the format that
`surfacemap scan --save-raw` writes, so a real capture can sit next to these
unchanged. Only reserved names (.example), documentation IP ranges
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32) and
documentation AS numbers (64496-64511) are used, so no real organisation
appears.

Run from the repo root:  python tests/fixtures/build_acme.py
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from surfacemap.asn import origin_query  # noqa: E402

HERE = Path(__file__).resolve().parent


def cert(cert_id, names, not_before, not_after, serial=None):
    return {
        "issuer_ca_id": 1,
        "issuer_name": "C=US, O=Example CA, CN=Example Issuing CA 1",
        "common_name": names[0],
        "name_value": "\n".join(names),
        "id": cert_id,
        "entry_timestamp": not_before + ".000",
        "not_before": not_before,
        "not_after": not_after,
        "serial_number": serial or f"{cert_id:08x}",
        "result_count": len(names),
    }


CT = [
    # The same certificate logged twice (precertificate and final): counts once.
    cert(1001, ["acme.example", "www.acme.example"], "2026-11-03T00:00:00", "2027-02-01T23:59:59", "0a01"),
    cert(1002, ["acme.example", "www.acme.example"], "2026-11-03T00:00:00", "2027-02-01T23:59:59", "0a01"),
    # Wildcard: covers api, mail, jenkins, dev... but not shop.eu (two labels down).
    cert(1003, ["*.acme.example", "acme.example"], "2026-08-01T00:00:00", "2027-05-01T23:59:59"),
    cert(1004, ["api.acme.example"], "2024-01-01T00:00:00", "2025-01-01T00:00:00"),
    cert(1005, ["shop.eu.acme.example"], "2026-09-13T12:00:00", "2026-12-12T12:00:00"),
    cert(1006, ["portal.eu.acme.example"], "2025-03-03T00:00:00", "2025-06-01T00:00:00"),
    cert(1007, ["legacy.acme.example"], "2023-01-01T00:00:00", "2024-01-01T00:00:00"),
    cert(1008, ["promo2019.acme.example"], "2019-03-01T00:00:00", "2019-05-30T00:00:00"),
    cert(1009, ["assets.acme.example", "staging.acme.example"], "2025-10-01T00:00:00", "2025-12-30T00:00:00"),
    cert(1010, ["jenkins.acme.example", "vpn-internal.acme.example", "mail.acme.example"],
         "2026-06-01T00:00:00", "2026-08-30T00:00:00"),
    cert(1011, ["*.dev.acme.example"], "2026-10-01T00:00:00", "2026-12-30T00:00:00"),
    # Messy input: upper case, trailing dot, an e-mail address.
    cert(1012, ["WWW.Acme.Example.", "security@acme.example"], "2026-11-15T00:00:00", "2027-02-13T23:59:59"),
    # Out of scope (look-alikes) and invalid names: must be ignored.
    cert(1013, ["notacme.example", "acme.example.attacker.example"], "2026-01-01T00:00:00", "2026-04-01T00:00:00"),
    cert(1014, ["bad name.acme.example", "-bad.acme.example"], "2026-01-01T00:00:00", "2026-04-01T00:00:00"),
]


def ok(*records):
    return {"status": "NOERROR", "records": list(records)}


NX = {"status": "NXDOMAIN", "records": []}

DNS = {
    "acme.example A": ok("198.51.100.10"),
    "acme.example NS": ok("ns1.dnshost.example", "ns2.dnshost.example"),
    "acme.example MX": ok("mx1.mailhost.example"),
    "www.acme.example CNAME": ok("acme.edgecdn.example"),
    "acme.edgecdn.example A": ok("203.0.113.10", "203.0.113.11"),
    "acme.edgecdn.example AAAA": ok("2001:db8::10"),
    "api.acme.example A": ok("198.51.100.20"),
    "mail.acme.example A": ok("198.51.100.10"),
    "shop.eu.acme.example A": ok("198.51.100.30"),
    "portal.eu.acme.example A": ok("198.51.100.31"),
    # Deleted Azure app still referenced by DNS: takeover candidate.
    "legacy.acme.example CNAME": ok("acme-legacy.azurewebsites.net"),
    "acme-legacy.azurewebsites.net CNAME": NX,
    # Old campaign site whose agency domain is gone.
    "promo2019.acme.example CNAME": ok("promo.agency-partner.example"),
    "promo.agency-partner.example CNAME": NX,
    # S3 through a two-step chain.
    "assets.acme.example CNAME": ok("acme-assets.s3.amazonaws.com"),
    "acme-assets.s3.amazonaws.com CNAME": ok("s3-1-w.amazonaws.com"),
    "s3-1-w.amazonaws.com A": ok("192.0.2.50"),
    "jenkins.acme.example A": ok("198.51.100.40"),
    "vpn-internal.acme.example A": ok("10.20.0.5"),
    "dev.acme.example A": ok("198.51.100.50"),
    "staging.acme.example CNAME": NX,
}

NETWORKS = {
    "198.51.100.": ["64500 | 198.51.100.0/24 | US | arin | 2010-01-01"],
    "203.0.113.": ["64501 | 203.0.113.0/24 | NL | ripencc | 2012-01-01"],
    "2001:db8:": ["64501 | 2001:db8::/32 | NL | ripencc | 2012-01-01"],
    # Two announcements: the more specific /24 must win over the /16.
    "192.0.2.": ["64503 | 192.0.0.0/16 | US | arin | 2000-01-01",
                 "64502 | 192.0.2.0/24 | US | arin | 2015-01-01"],
}
AS_NAMES = {
    64500: "ACME-HOSTING-EXAMPLE, US",
    64501: "EDGECDN-EXAMPLE, NL",
    64502: "CLOUDSTORE-EXAMPLE, US",
    64503: "BIGTRANSIT-EXAMPLE, US",
}


def add_asn_answers(dns: dict) -> None:
    ips = {r for k, v in dns.items() if k.endswith((" A", " AAAA")) for r in v["records"]}
    for ip in sorted(ips):
        for prefix, records in NETWORKS.items():
            if ip.startswith(prefix):
                dns[f"{origin_query(ip)} TXT"] = ok(*records)
    for asn, name in AS_NAMES.items():
        dns[f"as{asn}.asn.cymru.com TXT"] = ok(f"{asn} | US | arin | 2010-01-01 | {name}")


def week2(ct: list, dns: dict) -> tuple[list, dict]:
    """One week later:
    - beta.acme.example appeared in CT and DNS (new host)
    - the legacy CNAME was deleted (takeover finding fixed)
    - www moved to a different CDN (new network)
    - shop.eu's certificate was not renewed and expired (SM-006 becomes SM-007)
    """
    ct = copy.deepcopy(ct) + [
        cert(1015, ["beta.acme.example"], "2026-12-10T00:00:00", "2027-03-10T23:59:59"),
    ]
    dns = copy.deepcopy(dns)
    dns["beta.acme.example A"] = ok("198.51.100.60")
    del dns["legacy.acme.example CNAME"]
    del dns["acme-legacy.azurewebsites.net CNAME"]
    dns["legacy.acme.example CNAME"] = NX
    dns["www.acme.example CNAME"] = ok("acme.othercdn.example")
    dns["acme.othercdn.example A"] = ok("192.0.2.80")
    return ct, dns


def write(folder: Path, ct: list, dns: dict) -> None:
    folder.mkdir(exist_ok=True)
    add_asn_answers(dns)
    capture = {"format": "surfacemap-dns/1", "default_status": "NODATA",
               "answers": dict(sorted(dns.items()))}
    for name, data in (("ct.json", ct), ("dns.json", capture)):
        with open(folder / name, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(data, fh, indent=1)
            fh.write("\n")


if __name__ == "__main__":
    write(HERE / "acme", copy.deepcopy(CT), copy.deepcopy(DNS))
    write(HERE / "acme-week2", *week2(CT, DNS))
    print("wrote", HERE / "acme", "and", HERE / "acme-week2")
