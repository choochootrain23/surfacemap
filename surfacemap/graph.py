"""Turn a snapshot into a graph, then into Graphviz DOT or a standalone HTML page.

Nodes                              Edges
  apex      the domain itself        sub    parent name -> subdomain
  host      a name that resolves     cname  name -> CNAME target
  dead      a name that doesn't      a/aaaa name -> IP address
  external  a name outside the scan  asn    IP address -> network
  ip, internal-ip, asn               ns/mx  domain -> name/mail server
"""

from __future__ import annotations

import base64
import hashlib
import html
import json
from pathlib import Path

from .asn import is_internal
from .checks import count_by_severity
from .names import nearest_parent, sort_key
from .report import network_label

KIND_COLORS = {
    "apex": "#1d4ed8", "host": "#3b82f6", "dead": "#9ca3af", "external": "#8b5cf6",
    "ip": "#10b981", "internal-ip": "#f59e0b", "asn": "#475569",
}


def build_graph(snapshot: dict) -> dict:
    domain = snapshot["domain"]
    hosts = snapshot["hosts"]
    ips = snapshot.get("ips", {})
    nodes: dict[str, dict] = {}
    edges: list[dict] = []
    seen_edges: set[tuple] = set()

    def node(node_id, label, kind, info=None):
        if node_id not in nodes:
            nodes[node_id] = {"id": node_id, "label": label, "kind": kind,
                              "info": info or [], "findings": []}
        return nodes[node_id]

    def edge(source, target, kind):
        key = (source, target, kind)
        if key not in seen_edges:
            seen_edges.add(key)
            edges.append({"source": source, "target": target, "kind": kind})

    findings_by_host: dict[str, list] = {}
    for f in snapshot.get("findings", []):
        findings_by_host.setdefault(f["host"], []).append(
            {"id": f["id"], "severity": f["severity"], "title": f["title"], "detail": f["detail"]})

    # Pass 1: every scanned name, so a CNAME to another scanned name links
    # to that host's node rather than creating a duplicate.
    ordered = sorted(hosts, key=sort_key)
    for host in ordered:
        dns = hosts[host]["dns"]
        ct = hosts[host].get("ct") or {}
        kind = "apex" if host == domain else ("host" if dns["status"] == "NOERROR" else "dead")
        info = [f"DNS: {dns['status']}"]
        if ct:
            info.append(f"Certificates in CT logs: {ct['certs']}")
            if ct.get("first_seen"):
                info.append(f"First certificate: {ct['first_seen']}")
        n = node("dns:" + host, host, kind, info)
        n["findings"] = findings_by_host.get(host, [])

    # Pass 2: edges.
    for host in ordered:
        dns = hosts[host]["dns"]
        if host != domain:
            edge("dns:" + nearest_parent(host, domain, hosts), "dns:" + host, "sub")
        prev = "dns:" + host
        for target in dns.get("cname", []):
            node("dns:" + target, target, "external", ["CNAME target"])
            edge(prev, "dns:" + target, "cname")
            prev = "dns:" + target
        if dns["status"] == "NXDOMAIN" and dns.get("cname"):
            end = nodes[prev]
            end["kind"] = "dead"
            end["info"] = ["CNAME target that does not exist"]
        for rtype in ("a", "aaaa"):
            for ip in dns.get(rtype, []):
                info = ips.get(ip, {})
                kind = "internal-ip" if is_internal(ip) else "ip"
                node("ip:" + ip, ip, kind, [f"Network: {network_label(info)}"]
                     + ([f"Prefix: {info['prefix']}"] if info.get("prefix") else []))
                edge(prev, "ip:" + ip, rtype)

    for ip, info in ips.items():
        if "asn" in info:
            as_id = f"as:{info['asn']}"
            node(as_id, network_label(info), "asn",
                 [f"Country: {info.get('country', '?')}"])
            edge("ip:" + ip, as_id, "asn")

    apex = snapshot.get("apex", {})
    for rtype, label in (("ns", "Name server"), ("mx", "Mail server")):
        for name in apex.get(rtype, []):
            node("dns:" + name, name, "external", [f"{label} for {domain}"])
            edge("dns:" + domain, "dns:" + name, rtype)

    return {"nodes": list(nodes.values()), "edges": edges}


# ---------- Graphviz DOT ----------

def _dot_quote(text: str) -> str:
    text = text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ").replace("\r", " ")
    return f'"{text}"'


def to_dot(graph: dict) -> str:
    lines = [
        "digraph surfacemap {",
        "  rankdir=LR;",
        '  node [shape=box, style="rounded,filled", fontname="Helvetica", fontsize=10, fontcolor="white"];',
        '  edge [fontname="Helvetica", fontsize=8, color="#94a3b8"];',
    ]
    for n in graph["nodes"]:
        extra = ', color="#dc2626", penwidth=3' if n["findings"] else ""
        lines.append(f"  {_dot_quote(n['id'])} [label={_dot_quote(n['label'])}, "
                     f"fillcolor={_dot_quote(KIND_COLORS.get(n['kind'], '#999999'))}{extra}];")
    for e in graph["edges"]:
        style = ", style=dashed" if e["kind"] == "cname" else ""
        label = "" if e["kind"] == "sub" else f" [label={_dot_quote(e['kind'])}{style}]"
        lines.append(f"  {_dot_quote(e['source'])} -> {_dot_quote(e['target'])}{label};")
    lines.append("}")
    return "\n".join(lines) + "\n"


# ---------- Standalone HTML ----------
#
# One file, no CDN and no network requests: the page works offline and has no
# third-party script to trust. The data (hostnames, AS names) comes from the
# internet, so it is treated as untrusted:
#   - embedded as JSON in a non-executing <script type="application/json">,
#     with < > & escaped so a name like "</script>" can't end the element
#   - inserted with textContent / setAttribute, never innerHTML
#   - a Content-Security-Policy allows only this page's own script and style,
#     pinned by their SHA-256 hashes

_STATIC = Path(__file__).parent / "static"
_CSS = (_STATIC / "graph-view.css").read_text(encoding="utf-8")
_VIEW_JS = (_STATIC / "graph-view.js").read_text(encoding="utf-8")
_JS = _VIEW_JS + 'surfacemapRender(JSON.parse(document.getElementById("graph-data").textContent));\n'



def _json_for_html(obj) -> str:
    text = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    return text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def _sha256(text: str) -> str:
    return "sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode()


def to_html(graph: dict, snapshot: dict) -> str:
    findings = snapshot.get("findings", [])
    counts = count_by_severity(findings)
    summary = (f"{len(snapshot['hosts'])} names, {len(snapshot.get('ips', {}))} addresses, "
               f"findings: " + (", ".join(f"{n} {s}" for s, n in counts.items() if n) or "none")
               + f". Scanned {snapshot['generated_at']}.")
    payload = {
        "nodes": graph["nodes"],
        "edges": graph["edges"],
        "colors": KIND_COLORS,
        "findings": [{"id": f["id"], "severity": f["severity"], "host": f["host"],
                      "title": f["title"]} for f in findings],
    }
    csp = (f"default-src 'none'; script-src '{_sha256(_JS)}'; style-src '{_sha256(_CSS)}'; "
           "base-uri 'none'; form-action 'none'")
    domain = html.escape(snapshot["domain"])
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        f'<meta http-equiv="Content-Security-Policy" content="{csp}">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"<title>surfacemap: {domain}</title>\n"
        f"<style>{_CSS}</style>\n</head>\n<body>\n"
        f"<header><h1>{domain}</h1><p>{html.escape(summary)}</p></header>\n"
        '<main>\n<svg id="graph" role="img" aria-label="Graph of hosts, addresses and networks"></svg>\n'
        '<aside>\n<ul id="legend"></ul>\n<h2>Selected</h2>\n<div id="details"></div>\n'
        '<h2>Findings</h2>\n<ol id="findings"></ol>\n</aside>\n</main>\n'
        f'<script id="graph-data" type="application/json">{_json_for_html(payload)}</script>\n'
        f"<script>{_JS}</script>\n"
        "</body>\n</html>\n"
    )
