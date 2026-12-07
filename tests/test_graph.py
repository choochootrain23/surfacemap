import base64
import copy
import hashlib
import json
import re

from surfacemap.graph import build_graph, to_dot, to_html


def _ids(graph):
    return {n["id"]: n for n in graph["nodes"]}


def test_graph_nodes_and_edges(snap):
    g = build_graph(snap)
    nodes = _ids(g)
    edges = {(e["source"], e["target"], e["kind"]) for e in g["edges"]}
    assert nodes["dns:acme.example"]["kind"] == "apex"
    assert nodes["dns:staging.acme.example"]["kind"] == "dead"
    assert nodes["dns:acme-legacy.azurewebsites.net"]["kind"] == "dead"
    assert nodes["ip:10.20.0.5"]["kind"] == "internal-ip"
    assert ("dns:acme.example", "dns:shop.eu.acme.example", "sub") in edges  # eu.acme.example isn't a host
    assert ("dns:www.acme.example", "dns:acme.edgecdn.example", "cname") in edges
    assert ("dns:acme.edgecdn.example", "ip:2001:db8::10", "aaaa") in edges
    assert ("ip:203.0.113.10", "as:64501", "asn") in edges
    assert ("dns:acme.example", "dns:mx1.mailhost.example", "mx") in edges
    # apex and mail share one address node
    assert ("dns:mail.acme.example", "ip:198.51.100.10", "a") in edges
    assert ("dns:acme.example", "ip:198.51.100.10", "a") in edges


def test_findings_attached_to_hosts(snap):
    nodes = _ids(build_graph(snap))
    assert [f["id"] for f in nodes["dns:vpn-internal.acme.example"]["findings"]] == ["SM-004", "SM-005"]


def test_every_edge_points_at_real_nodes(snap):
    g = build_graph(snap)
    ids = set(_ids(g))
    assert all(e["source"] in ids and e["target"] in ids for e in g["edges"])


def _hostile(snap):
    """A snapshot where outside data tries to break out of the page."""
    s = copy.deepcopy(snap)
    evil = '</script><script>alert(1)</script>'
    s["ips"]["203.0.113.10"]["as_name"] = evil
    s["hosts"]["www.acme.example"]["dns"]["cname"] = ['x"><img src=x onerror=alert(1)>.example']
    return s, evil


def test_html_escapes_untrusted_data(snap):
    s, evil = _hostile(snap)
    page = to_html(build_graph(s), s)
    assert evil not in page
    assert "<img" not in page
    assert page.count("<script") == 2 and page.count("</script>") == 2
    data = re.search(r'<script id="graph-data" type="application/json">(.*?)</script>', page, re.S).group(1)
    assert any(n["label"].endswith(evil) for n in json.loads(data)["nodes"])  # still readable as data


def test_csp_hashes_match_inline_code(snap):
    page = to_html(build_graph(snap), snap)
    csp = re.search(r'Content-Security-Policy" content="([^"]+)"', page).group(1)
    script = re.search(r"<script>(.*?)</script>", page, re.S).group(1)
    style = re.search(r"<style>(.*?)</style>", page, re.S).group(1)

    def h(text):
        return "sha256-" + base64.b64encode(hashlib.sha256(text.encode()).digest()).decode()

    assert f"script-src '{h(script)}'" in csp
    assert f"style-src '{h(style)}'" in csp
    assert "default-src 'none'" in csp
    assert "http://" not in page.replace("http://www.w3.org/2000/svg", "")
    assert "https://" not in page


def test_dot_quotes_labels(snap):
    s, _ = _hostile(snap)
    dot = to_dot(build_graph(s))
    assert dot.startswith("digraph surfacemap {")
    assert '\\"' in dot  # the quote in the hostile CNAME is escaped
    assert "<img" in dot  # DOT is plain text: quoting, not HTML escaping, is what matters
