import json
from pathlib import Path

import pytest

from surfacemap.resolver import ReplayResolver
from surfacemap.scan import scan
from surfacemap.timeutil import parse_time

FIXTURES = Path(__file__).parent / "fixtures"
NOW = parse_time("2026-12-07T12:00:00Z")
WEEK2 = parse_time("2026-12-14T12:00:00Z")


def scan_fixture(name="acme", now=NOW, **kwargs):
    folder = FIXTURES / name
    ct = json.loads((folder / "ct.json").read_text(encoding="utf-8"))
    resolver = ReplayResolver.from_file(folder / "dns.json")
    return scan("acme.example", resolver=resolver, ct_entries=ct, now=now, **kwargs)


@pytest.fixture(scope="session")
def snap():
    return scan_fixture()


@pytest.fixture(scope="session")
def snap_week2():
    return scan_fixture("acme-week2", now=WEEK2)


class FakeResolver:
    """Answers from a plain dict {(name, rtype): Answer}; anything else is NODATA."""

    def __init__(self, answers):
        from surfacemap.resolver import Answer
        self.answers = answers
        self.default = Answer("NODATA")
        self.asked = []

    def lookup(self, name, rtype):
        self.asked.append((name, rtype))
        return self.answers.get((name, rtype), self.default)
