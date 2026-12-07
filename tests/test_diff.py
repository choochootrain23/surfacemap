from surfacemap.diff import diff_snapshots, has_changes, render_diff


def test_identical_snapshots_have_no_changes(snap):
    d = diff_snapshots(snap, snap)
    assert not has_changes(d)
    assert "No changes." in render_diff(d)


def test_week2_changes(snap, snap_week2):
    d = diff_snapshots(snap, snap_week2)
    assert d["added"] == ["beta.acme.example"]
    assert d["removed"] == []
    changed = {c["host"]: c for c in d["changed"]}
    assert set(changed) == {"legacy.acme.example", "www.acme.example"}
    www = changed["www.acme.example"]
    assert www["before"]["networks"] == ["AS64501 EDGECDN-EXAMPLE, NL"]
    assert www["after"]["networks"] == ["AS64502 CLOUDSTORE-EXAMPLE, US"]
    assert [(f["id"], f["host"]) for f in d["new_findings"]] == [("SM-007", "shop.eu.acme.example")]
    assert sorted((f["id"], f["host"]) for f in d["resolved_findings"]) == [
        ("SM-001", "legacy.acme.example"), ("SM-006", "shop.eu.acme.example")]


def test_render_diff(snap, snap_week2):
    text = render_diff(diff_snapshots(snap, snap_week2))
    assert "+ new host        beta.acme.example" in text
    assert "! new finding     [INFO] SM-007 shop.eu.acme.example" in text
    assert "fixed           [HIGH] SM-001 legacy.acme.example" in text


def test_finding_identity_ignores_title(snap):
    """SM-006's title has a day count; a new day must not look like a new finding."""
    import copy
    later = copy.deepcopy(snap)
    for f in later["findings"]:
        if f["id"] == "SM-006":
            f["title"] = "Certificate expires in 4 days"
    assert not has_changes(diff_snapshots(snap, later))


def test_different_domains_rejected(snap):
    import copy

    import pytest
    other = copy.deepcopy(snap)
    other["domain"] = "other.example"
    with pytest.raises(ValueError):
        diff_snapshots(snap, other)
