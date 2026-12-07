"""The web scanner (site/scanner.js) must give exactly the same snapshot and
graph as the Python package for the same input. This keeps the two copies of
the logic from drifting apart. Needs Node.js; skipped without it."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from surfacemap.graph import build_graph
from tests.conftest import NOW, WEEK2, scan_fixture

ROOT = Path(__file__).resolve().parents[1]
NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js is not installed")


def run_web(fixture: str, now: str) -> dict:
    out = subprocess.run(
        [NODE, "tests/web/replay.mjs", f"tests/fixtures/{fixture}", now],
        cwd=ROOT, capture_output=True, text=True, encoding="utf-8", check=True, timeout=60)
    return json.loads(out.stdout)


@pytest.mark.parametrize("fixture,now,now_dt", [
    ("acme", "2026-12-07T12:00:00Z", NOW),
    ("acme-week2", "2026-12-14T12:00:00Z", WEEK2),
])
def test_web_scanner_matches_python(fixture, now, now_dt):
    web = run_web(fixture, now)
    py = scan_fixture(fixture, now=now_dt)
    for key in ("domain", "generated_at", "truncated", "hosts", "apex", "ips", "findings", "schema", "tool"):
        assert web["snapshot"][key] == py[key], key
    assert web["graph"] == build_graph(py)


def test_node_unit_tests_pass():
    result = subprocess.run([NODE, "--test", "tests/web/scanner.test.mjs"], cwd=ROOT, capture_output=True,
                            text=True, encoding="utf-8", timeout=120)
    assert result.returncode == 0, result.stdout + result.stderr
