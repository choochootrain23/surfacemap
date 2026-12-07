"""Certificate Transparency: fetch certificates from crt.sh and pull out hostnames.

Every publicly trusted TLS certificate is logged in public CT logs. crt.sh
indexes those logs, so asking it for "%.example.com" lists every certificate
that named a subdomain of example.com. That is why CT is the main source here:
it finds names without sending a single packet to the target.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request

from .names import in_scope, is_hostname, normalize, sort_key
from .timeutil import fmt_time, parse_time

CRTSH_URL = "https://crt.sh/?q={query}&output=json"
MAX_BYTES = 64 * 1024 * 1024
USER_AGENT = "surfacemap/0.1"


class CTError(Exception):
    """crt.sh could not be reached or returned something unusable."""


def crtsh_url(domain: str) -> str:
    # "%" is crt.sh's wildcard, URL-encoded as %25.
    return CRTSH_URL.format(query=urllib.parse.quote(f"%.{domain}", safe=""))


def fetch_crtsh(domain: str, *, timeout: float = 60.0, retries: int = 3,
                opener=urllib.request.urlopen, sleep=time.sleep) -> list[dict]:
    """Return crt.sh's JSON list for the domain.

    crt.sh is free and often overloaded, so failures are retried with a
    growing pause (2 s, then 4 s). The response size is capped so a huge
    domain can't exhaust memory.
    """
    request = urllib.request.Request(
        crtsh_url(domain),
        headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
    )
    last_error: Exception | None = None
    for attempt in range(1, retries + 1):
        try:
            with opener(request, timeout=timeout) as response:
                body = response.read(MAX_BYTES + 1)
            if len(body) > MAX_BYTES:
                raise CTError("crt.sh response is larger than 64 MiB; try a narrower domain")
            data = json.loads(body.decode("utf-8") or "[]")
            if not isinstance(data, list):
                raise ValueError("expected a JSON list")
            return data
        except CTError:
            raise
        except (OSError, ValueError) as exc:  # URLError, timeouts, bad JSON (often an HTML error page)
            last_error = exc
            if attempt < retries:
                sleep(2 ** attempt)
    raise CTError(f"crt.sh failed after {retries} attempts: {last_error}")


def names_from_ct(entries: list, domain: str) -> dict[str, dict]:
    """Collect in-scope hostnames from crt.sh entries.

    For each name returns:
      certs            number of distinct certificates naming it
      first_seen       earliest not_before: roughly when the name first appeared
      last_expiry      latest not_after of certificates for the exact name
      wildcard_expiry  latest not_after of "*.name" certificates, which cover
                       the name's direct children (used by the expiry check)

    crt.sh logs a certificate twice (the precertificate and the final one), so
    certificates are counted by serial number, not by entry id.
    """
    acc: dict[str, dict] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        not_before = parse_time(entry.get("not_before"))
        not_after = parse_time(entry.get("not_after"))
        cert_key = str(entry.get("serial_number") or entry.get("id"))
        raw = set(str(entry.get("name_value") or "").splitlines())
        raw.add(str(entry.get("common_name") or ""))
        for item in raw:
            name = normalize(item)
            wildcard = name.startswith("*.")
            if wildcard:
                name = name[2:]
            # Skips e-mail addresses, junk and names outside the domain.
            if not is_hostname(name) or not in_scope(name, domain):
                continue
            rec = acc.setdefault(name, {"certs": set(), "first_seen": None,
                                        "last_expiry": None, "wildcard_expiry": None})
            rec["certs"].add(cert_key)
            if not_before and (rec["first_seen"] is None or not_before < rec["first_seen"]):
                rec["first_seen"] = not_before
            field = "wildcard_expiry" if wildcard else "last_expiry"
            if not_after and (rec[field] is None or not_after > rec[field]):
                rec[field] = not_after
    return {
        name: {
            "certs": len(rec["certs"]),
            "first_seen": fmt_time(rec["first_seen"]),
            "last_expiry": fmt_time(rec["last_expiry"]),
            "wildcard_expiry": fmt_time(rec["wildcard_expiry"]),
        }
        for name, rec in sorted(acc.items(), key=lambda kv: sort_key(kv[0]))
    }
