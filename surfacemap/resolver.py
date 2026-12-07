"""DNS lookups behind one small interface, with record and replay.

Everything else in the tool calls `resolver.lookup(name, rtype)` and gets an
Answer back. That makes three resolvers interchangeable:

  DnsPythonResolver  real queries through your system's DNS resolver
  CachingResolver    wraps another resolver, answers repeats from memory, and
                     can save every answer to a JSON "capture" file
  ReplayResolver     answers from a capture file, with no network at all

Tests use ReplayResolver, so they're fast, offline and repeatable, and a real
capture from `scan --save-raw` can become a test fixture unchanged.
"""

from __future__ import annotations

import json
import threading
from dataclasses import dataclass
from pathlib import Path

from .names import normalize

FORMAT = "surfacemap-dns/1"

# NOERROR: the name exists and has records of this type
# NXDOMAIN: the name does not exist at all
# NODATA: the name exists but has no records of this type
# ERROR: timeout, server failure, or not in a replay capture
STATUSES = ("NOERROR", "NXDOMAIN", "NODATA", "ERROR")


@dataclass(frozen=True)
class Answer:
    status: str
    records: tuple[str, ...] = ()


def capture_key(name: str, rtype: str) -> str:
    return f"{normalize(name)} {rtype.upper()}"


def rdata_text(rdata, rtype: str) -> str:
    """One DNS record as plain text."""
    if rtype in ("A", "AAAA"):
        return rdata.address
    if rtype in ("CNAME", "NS"):
        return normalize(rdata.target.to_text())
    if rtype == "MX":
        return normalize(rdata.exchange.to_text())
    if rtype == "TXT":
        return "".join(part.decode("utf-8", "replace") for part in rdata.strings)
    return rdata.to_text()


class DnsPythonResolver:
    """Real lookups with dnspython."""

    def __init__(self, nameservers: list[str] | None = None, lifetime: float = 5.0):
        import dns.resolver

        self._resolver = dns.resolver.Resolver()
        if nameservers:
            self._resolver.nameservers = nameservers
        self._resolver.lifetime = lifetime

    def lookup(self, name: str, rtype: str) -> Answer:
        import dns.exception
        import dns.resolver

        try:
            # The trailing dot makes the name absolute, so no search domain is appended.
            answer = self._resolver.resolve(normalize(name) + ".", rtype, raise_on_no_answer=False)
        except dns.resolver.NXDOMAIN:
            return Answer("NXDOMAIN")
        except dns.exception.DNSException:  # timeouts, SERVFAIL, refused
            return Answer("ERROR")
        if answer.rrset is None:
            return Answer("NODATA")
        return Answer("NOERROR", tuple(sorted(rdata_text(r, rtype) for r in answer.rrset)))


class CachingResolver:
    """Answers repeated questions from memory and can save a capture.

    Many hosts often CNAME to the same CDN name, and many addresses share an
    AS, so caching saves a lot of queries. Lookups run in threads, hence the lock.
    """

    def __init__(self, inner):
        self._inner = inner
        self._cache: dict[str, Answer] = {}
        self._lock = threading.Lock()

    def lookup(self, name: str, rtype: str) -> Answer:
        key = capture_key(name, rtype)
        with self._lock:
            hit = self._cache.get(key)
        if hit is not None:
            return hit
        answer = self._inner.lookup(name, rtype)
        with self._lock:
            self._cache[key] = answer
        return answer

    def to_capture(self) -> dict:
        with self._lock:
            items = sorted(self._cache.items())
        return {
            "format": FORMAT,
            "answers": {k: {"status": a.status, "records": list(a.records)} for k, a in items},
        }

    def save(self, path: Path) -> None:
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(self.to_capture(), fh, indent=1)
            fh.write("\n")


class ReplayResolver:
    """Answers from a capture file, with no network.

    A question that isn't in the capture gets the capture's default_status.
    Real captures have no default (every question asked was recorded), so a
    missing answer means the code asked something new: it gets ERROR and is
    listed in `missing`. Hand-written fixtures set default_status to NODATA
    so they only need to list the records that exist."""

    def __init__(self, capture: dict):
        if capture.get("format") != FORMAT:
            raise ValueError(f"not a {FORMAT} capture")
        self._answers: dict[str, Answer] = {}
        for key, value in capture.get("answers", {}).items():
            status = value.get("status")
            if status not in STATUSES:
                raise ValueError(f"bad status {status!r} for {key!r}")
            self._answers[key] = Answer(status, tuple(value.get("records", ())))
        self._strict = "default_status" not in capture
        self._default = capture.get("default_status", "ERROR")
        if self._default not in STATUSES:
            raise ValueError(f"bad default_status {self._default!r}")
        self.missing: set[str] = set()

    @classmethod
    def from_file(cls, path) -> "ReplayResolver":
        with open(path, encoding="utf-8") as fh:
            return cls(json.load(fh))

    def lookup(self, name: str, rtype: str) -> Answer:
        key = capture_key(name, rtype)
        answer = self._answers.get(key)
        if answer is None:
            if self._strict:
                self.missing.add(key)
            return Answer(self._default)
        return answer
