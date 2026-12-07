"use strict";
// surfacemap graph viewer. Shared by the HTML report that `surfacemap graph`
// writes and by the web scanner page.
//
// surfacemapRender(data) draws data = {nodes, edges, colors, findings} into
// the elements #graph (an <svg>), #legend, #details and #findings.
// Untrusted text (hostnames, network names) only ever goes in through
// textContent or setAttribute, never innerHTML.

function surfacemapRender(data) {
  const NS = "http://www.w3.org/2000/svg";
  // Swap in a fresh <svg> so a second render starts clean, without the
  // previous drawing or its event listeners.
  const oldSvg = document.getElementById("graph");
  const svg = oldSvg.cloneNode(false);
  oldSvg.replaceWith(svg);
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
      if (f.detail) add(box, "p", f.detail, "detail");
    }
  }
  showDetails(null);

  const legend = document.getElementById("legend");
  legend.replaceChildren();
  for (const kind in COLORS) {
    const li = add(legend, "li");
    const s = el("svg", {width: 12, height: 12}, li);
    el("circle", {cx: 6, cy: 6, r: 5, fill: COLORS[kind]}, s);
    li.appendChild(document.createTextNode(kind));
  }

  const list = document.getElementById("findings");
  list.replaceChildren();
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
}
