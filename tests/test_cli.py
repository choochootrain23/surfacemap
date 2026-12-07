import json

import pytest

from surfacemap.cli import main
from tests.conftest import FIXTURES


def _scan(tmp_path, name="acme", now="2026-12-07T12:00:00Z"):
    out = tmp_path / f"{name}.json"
    code = main(["scan", "acme.example", "--replay", str(FIXTURES / name), "--now", now, "-o", str(out)])
    assert code == 0
    return out


def test_scan_writes_snapshot_and_prints_report(tmp_path, capsys):
    out = _scan(tmp_path)
    text = capsys.readouterr().out
    assert "FINDINGS (1 high, 2 medium, 4 low, 2 info)" in text
    assert json.loads(out.read_text(encoding="utf-8"))["domain"] == "acme.example"


def test_report_json(tmp_path, capsys):
    out = _scan(tmp_path)
    capsys.readouterr()
    assert main(["report", str(out), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)[0]["id"] == "SM-001"


@pytest.mark.parametrize("filename,start", [("g.html", "<!DOCTYPE html>"), ("g.dot", "digraph")])
def test_graph_formats(tmp_path, filename, start):
    out = _scan(tmp_path)
    target = tmp_path / filename
    assert main(["graph", str(out), "-o", str(target)]) == 0
    assert target.read_text(encoding="utf-8").startswith(start)


def test_diff_exit_codes(tmp_path, capsys):
    old = _scan(tmp_path)
    new = _scan(tmp_path, "acme-week2", "2026-12-14T12:00:00Z")
    assert main(["diff", str(old), str(old)]) == 0
    assert main(["diff", str(old), str(new)]) == 1
    assert "beta.acme.example" in capsys.readouterr().out


def test_bad_domain_is_rejected_before_any_network(capsys):
    assert main(["scan", "not a domain"]) == 2
    assert "not a valid domain" in capsys.readouterr().err


def test_bad_now(capsys):
    assert main(["scan", "acme.example", "--replay", str(FIXTURES / "acme"), "--now", "yesterday"]) == 2


def test_not_a_snapshot(tmp_path, capsys):
    bogus = tmp_path / "x.json"
    bogus.write_text("{}", encoding="utf-8")
    assert main(["report", str(bogus)]) == 2
    assert main(["report", str(tmp_path / "missing.json")]) == 2
