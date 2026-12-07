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
            {"id": f["id"], "severity": f["severity"], "title": f["title"]})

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

_CSS = """*{box-sizing:border-box}
body{margin:0;font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif;color:#111827;background:#f8fafc;display:flex;flex-direction:column;height:100vh}
header{padding:10px 16px;border-bottom:1px solid #e5e7eb;background:#fff}
header h1{margin:0;font-size:18px}
header p{margin:2px 0 0;color:#4b5563}
main{flex:1;display:flex;min-height:0}
#graph{flex:1;background:#fff;cursor:grab;touch-action:none;user-select:none}
aside{width:360px;overflow:auto;border-left:1px solid #e5e7eb;padding:12px 16px}
aside h2{font-size:13px;text-transform:uppercase;letter-spacing:.04em;color:#6b7280;margin:16px 0 6px}
#details h3{margin:0 0 4px;font-size:15px;word-break:break-all}
#details ul,#findings{margin:0;padding-left:18px}
#legend{display:flex;flex-wrap:wrap;gap:4px 12px;margin:0;padding:0;list-style:none;font-size:12px}
#legend svg{vertical-align:middle;margin-right:4px}
#findings li{cursor:pointer;margin-bottom:6px}
#findings li:hover{text-decoration:underline}
.muted{color:#6b7280}
.sev{display:inline-block;padding:0 6px;border-radius:3px;color:#fff;font-size:11px;font-weight:600;text-transform:uppercase;margin-right:4px}
.sev.high{background:#dc2626}.sev.medium{background:#ea580c}.sev.low{background:#ca8a04}.sev.info{background:#6b7280}
.edge{stroke:#cbd5e1;stroke-width:1.2}
.edge.cname{stroke:#8b5cf6;stroke-dasharray:4 3}
.edge.asn{stroke:#94a3b8}
.edge.ns,.edge.mx{stroke:#c4b5fd}
.node{cursor:pointer}
.node text{font-size:11px;fill:#1f2937;pointer-events:none;paint-order:stroke;stroke:#fff;stroke-width:3px}
.node.ip text,.node.internal-ip text{font-size:9px;fill:#4b5563}
.dim{opacity:.12}"""

_JS = """"use strict";
(function () {
  const data = JSON.parse(document.getElementById("graph-data").textContent);
  const NS = "http://www.w3.org/2000/svg";
  const svg = document.getElementById("graph");
  const W = 1200, H = 800;
  const COLORS = data.colors;
  const RADIUS = {apex: 12, host: 7, dead: 6, external: 6, ip: 5, "internal-ip": 6, asn: 10};
  const SEV = ["high", "medium", "low", "info"];
  const SEV_COLOR = {high: "#dc2626", medium: "#ea580c", low: "#ca8a04", info: "#6b7280"};

  // Start the nodes on a circle; the simulation pulls them into shape.
  const nodes = data.nodes.map(function (n, i) {
    const a = 2 * Math.PI * i / Math.max(1, data.nodes.length);
    return Object.assign({}, n, {x: W / 2 + 320 * Math.cos(a), y: H / 2 + 260 * Math.sin(a), vx: 0, vy: 0, pinned: false});
  });
  const byId = new Map(nodes.map(function (n) { return [n.id, n]; }));
  const edges = data.edges.map(function (e) {
    return {kind: e.kind, s: byId.get(e.source), t: byId.get(e.target)};
  }).filter(function (e) { return e.s && e.t; });
  const neighbours = new Map(nodes.map(function (n) { return [n.id, new Set([n.id])]; }));
  edges.forEach(function (e) { neighbours.get(e.s.id).add(e.t.id); neighbours.get(e.t.id).add(e.s.id); });

  function worst(n) {
    for (const s of SEV) if (n.findings.some(function (f) { return f.severity === s; })) return s;
    return null;
  }

  // Force layout: every pair of nodes pushes apart, every edge pulls its two
  // ends together like a spring, and a weak pull keeps everything centred.
  function tick(alpha) {
    for (let i = 0; i < nodes.length; i++) {
      const a = nodes[i];
      for (let j = i + 1; j < nodes.length; j++) {
        const b = nodes[j];
        let dx = b.x - a.x, dy = b.y - a.y, d2 = dx * dx + dy * dy;
        if (d2 < 1) { dx = Math.random() - 0.5; dy = Math.random() - 0.5; d2 = 1; }
        const d = Math.sqrt(d2), f = 5000 * alpha / d2;
        a.vx -= dx / d * f; a.vy -= dy / d * f; b.vx += dx / d * f; b.vy += dy / d * f;
      }
    }
    for (const e of edges) {
      const dx = e.t.x - e.s.x, dy = e.t.y - e.s.y, d = Math.sqrt(dx * dx + dy * dy) || 1;
      const f = (d - (e.kind === "sub" ? 120 : 80)) * 0.04 * alpha;
      e.s.vx += dx / d * f; e.s.vy += dy / d * f; e.t.vx -= dx / d * f; e.t.vy -= dy / d * f;
    }
    for (const n of nodes) {
      n.vx += (W / 2 - n.x) * 0.002 * alpha; n.vy += (H / 2 - n.y) * 0.002 * alpha;
      if (!n.pinned) {
        n.x += Math.max(-30, Math.min(30, n.vx));
        n.y += Math.max(-30, Math.min(30, n.vy));
      }
      n.vx *= 0.55; n.vy *= 0.55;
    }
  }
  const steps = nodes.length > 400 ? 120 : 350;
  for (let k = 0; k < steps; k++) tick(1 - 0.9 * k / steps);

  function el(tag, attrs, parent) {
    const e = document.createElementNS(NS, tag);
    for (const k in attrs) e.setAttribute(k, attrs[k]);
    if (parent) parent.appendChild(e);
    return e;
  }
  const edgeLayer = el("g", {}, svg), nodeLayer = el("g", {}, svg);
  for (const e of edges) e.el = el("line", {class: "edge " + e.kind}, edgeLayer);
  for (const n of nodes) {
    const g = el("g", {class: "node " + n.kind}, nodeLayer);
    const r = RADIUS[n.kind] || 6, sev = worst(n);
    el("circle", {r: r, fill: COLORS[n.kind] || "#999", stroke: sev ? SEV_COLOR[sev] : "#fff", "stroke-width": sev ? 3 : 1.5}, g);
    el("title", {}, g).textContent = n.label;
    const t = el("text", {x: r + 4, y: 4}, g);
    t.textContent = n.label;
    n.el = g;
    g.addEventListener("pointerdown", function (ev) { startDrag(ev, n); });
  }
  function draw() {
    for (const e of edges) {
      e.el.setAttribute("x1", e.s.x); e.el.setAttribute("y1", e.s.y);
      e.el.setAttribute("x2", e.t.x); e.el.setAttribute("y2", e.t.y);
    }
    for (const n of nodes) n.el.setAttribute("transform", "translate(" + n.x + "," + n.y + ")");
  }
  draw();

  // View box: fit everything, then pan with drag and zoom with the wheel.
  let vb;
  function fit() {
    let x0 = Infinity, y0 = Infinity, x1 = -Infinity, y1 = -Infinity;
    for (const n of nodes) { x0 = Math.min(x0, n.x); y0 = Math.min(y0, n.y); x1 = Math.max(x1, n.x); y1 = Math.max(y1, n.y); }
    if (!nodes.length) { x0 = 0; y0 = 0; x1 = W; y1 = H; }
    vb = {x: x0 - 60, y: y0 - 40, w: x1 - x0 + 220, h: y1 - y0 + 80};
    setViewBox();
  }
  function setViewBox() { svg.setAttribute("viewBox", vb.x + " " + vb.y + " " + vb.w + " " + vb.h); }
  function toGraph(ev) {
    const p = svg.createSVGPoint(); p.x = ev.clientX; p.y = ev.clientY;
    return p.matrixTransform(svg.getScreenCTM().inverse());
  }
  fit();
  svg.addEventListener("wheel", function (ev) {
    ev.preventDefault();
    const p = toGraph(ev), k = ev.deltaY > 0 ? 1.15 : 1 / 1.15;
    vb = {x: p.x - (p.x - vb.x) * k, y: p.y - (p.y - vb.y) * k, w: vb.w * k, h: vb.h * k};
    setViewBox();
  }, {passive: false});

  let drag = null;
  function startDrag(ev, n) {
    ev.stopPropagation();
    drag = {node: n, cx: ev.clientX, cy: ev.clientY, moved: false};
    svg.setPointerCapture(ev.pointerId);
  }
  svg.addEventListener("pointerdown", function (ev) {
    drag = {pan: toGraph(ev), cx: ev.clientX, cy: ev.clientY, moved: false};
    svg.setPointerCapture(ev.pointerId);
  });
  svg.addEventListener("pointermove", function (ev) {
    if (!drag) return;
    if (Math.abs(ev.clientX - drag.cx) + Math.abs(ev.clientY - drag.cy) > 3) drag.moved = true;
    if (!drag.moved) return;
    const p = toGraph(ev);
    if (drag.node) { drag.node.x = p.x; drag.node.y = p.y; drag.node.pinned = true; draw(); }
    else { vb.x -= p.x - drag.pan.x; vb.y -= p.y - drag.pan.y; setViewBox(); }
  });
  svg.addEventListener("pointerup", function () {
    if (drag && !drag.moved) select(drag.node || null);
    drag = null;
  });

  // Selecting a node dims everything not directly connected to it.
  function select(n) {
    const keep = n ? neighbours.get(n.id) : null;
    for (const m of nodes) m.el.classList.toggle("dim", !!keep && !keep.has(m.id));
    for (const e of edges) e.el.classList.toggle("dim", !!keep && e.s !== n && e.t !== n);
    showDetails(n);
  }
  function add(parent, tag, text, cls) {
    const e = document.createElement(tag);
    if (text !== undefined) e.textContent = text;
    if (cls) e.className = cls;
    parent.appendChild(e);
    return e;
  }
  function showDetails(n) {
    const box = document.getElementById("details");
    box.replaceChildren();
    if (!n) { add(box, "p", "Click a node for details. Drag to move a node or the view; scroll to zoom.", "muted"); return; }
    add(box, "h3", n.label);
    add(box, "p", n.kind, "muted");
    const ul = add(box, "ul");
    for (const line of n.info) add(ul, "li", line);
    for (const f of n.findings) {
      const p = add(box, "p");
      add(p, "span", f.severity, "sev " + f.severity);
      add(p, "span", f.id + " " + f.title);
    }
  }
  showDetails(null);

  const legend = document.getElementById("legend");
  for (const kind in COLORS) {
    const li = add(legend, "li");
    const s = el("svg", {width: 12, height: 12}, li);
    el("circle", {cx: 6, cy: 6, r: 5, fill: COLORS[kind]}, s);
    li.appendChild(document.createTextNode(kind));
  }

  const list = document.getElementById("findings");
  if (!data.findings.length) add(list, "li", "None", "muted");
  for (const f of data.findings) {
    const li = add(list, "li");
    add(li, "span", f.severity, "sev " + f.severity);
    add(li, "span", f.id + " " + f.host + ": " + f.title);
    li.addEventListener("click", function () {
      const n = byId.get("dns:" + f.host);
      if (!n) return;
      vb.x = n.x - vb.w / 2; vb.y = n.y - vb.h / 2; setViewBox();
      select(n);
    });
  }
})();"""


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
