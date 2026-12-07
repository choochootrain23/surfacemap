"""Build the GitHub Pages site into a folder.

    python site/build.py public

The site has the web scanner (index.html), the graph viewer it shares with
the command-line tool, and example pages made from the test fixtures.
"""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from surfacemap.diff import diff_snapshots, render_diff  # noqa: E402
from surfacemap.graph import build_graph, to_html  # noqa: E402
from surfacemap.report import render_report  # noqa: E402
from surfacemap.resolver import ReplayResolver  # noqa: E402
from surfacemap.scan import scan  # noqa: E402
from surfacemap.timeutil import parse_time  # noqa: E402

SITE = ROOT / "site"
STATIC = ROOT / "surfacemap" / "static"
FIXTURES = ROOT / "tests" / "fixtures"


def fixture_scan(name: str, now: str) -> dict:
    folder = FIXTURES / name
    ct = json.loads((folder / "ct.json").read_text(encoding="utf-8"))
    return scan("acme.example", resolver=ReplayResolver.from_file(folder / "dns.json"),
                ct_entries=ct, now=parse_time(now))


def write(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8", newline="\n")


def build(out: Path) -> None:
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    for name in ("index.html", "examples.html", "app.js", "app.css", "scanner.js"):
        shutil.copy(SITE / name, out / name)
    for name in ("graph-view.js", "graph-view.css"):
        shutil.copy(STATIC / name, out / name)

    week1 = fixture_scan("acme", "2026-12-07T12:00:00Z")
    week2 = fixture_scan("acme-week2", "2026-12-14T12:00:00Z")
    write(out / "demo.json", json.dumps(week1, indent=1) + "\n")
    write(out / "acme.html", to_html(build_graph(week1), week1))
    write(out / "acme-week2.html", to_html(build_graph(week2), week2))
    write(out / "acme-report.txt", render_report(week1) + "\n")
    write(out / "diff.txt", render_diff(diff_snapshots(week1, week2)) + "\n")
    print(f"site built in {out}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python site/build.py OUTPUT_FOLDER")
    build(Path(sys.argv[1]))
