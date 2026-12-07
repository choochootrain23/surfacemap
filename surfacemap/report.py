"""Plain-text report of a snapshot."""

from __future__ import annotations

import textwrap

from .checks import addresses, count_by_severity
from .names import sort_key


def network_label(info: dict) -> str:
    if info.get("internal"):
        return "internal"
    if "asn" not in info:
        return "unknown network"
    name = info.get("as_name")
    return f"AS{info['asn']} {name}" if name else f"AS{info['asn']}"


def describe_dns(dns: dict, ips: dict) -> str:
    """'-> cdn.example -> 203.0.113.10, 203.0.113.11 [AS64501 EDGECDN]'"""
    parts = [f"-> {name}" for name in dns.get("cname", [])]
    addrs = addresses(dns)
    if addrs:
        nets = []
        for ip in addrs:
            label = network_label(ips.get(ip, {}))
            if label not in nets:
                nets.append(label)
        parts.append(", ".join(addrs) + "  [" + "; ".join(nets) + "]")
    else:
        parts.append(dns["status"] + (f" ({dns['error']})" if dns.get("error") else ""))
    return " ".join(parts)


def render_report(snapshot: dict) -> str:
    hosts = snapshot["hosts"]
    ips = snapshot.get("ips", {})
    findings = snapshot.get("findings", [])
    live = sum(1 for h in hosts.values() if h["dns"]["status"] == "NOERROR")
    networks = {network_label(i) for i in ips.values()}
    lines = [
        f"{snapshot['domain']}: {len(hosts)} names, {live} resolve, "
        f"{len(ips)} addresses, {len(networks)} networks",
        f"scanned {snapshot['generated_at']}",
    ]
    if snapshot.get("truncated"):
        lines.append("WARNING: more names than --max-hosts; the rest were skipped")
    lines += ["", "HOSTS"]
    width = min(36, max(len(h) for h in hosts) + 2)
    for host in sorted(hosts, key=sort_key):
        lines.append(f"  {host:<{width}}{describe_dns(hosts[host]['dns'], ips)}")
    apex = snapshot.get("apex", {})
    if apex.get("ns"):
        lines.append(f"  {'(name servers)':<{width}}{', '.join(apex['ns'])}")
    if apex.get("mx"):
        lines.append(f"  {'(mail servers)':<{width}}{', '.join(apex['mx'])}")

    counts = count_by_severity(findings)
    summary = ", ".join(f"{n} {sev}" for sev, n in counts.items() if n) or "none"
    lines += ["", f"FINDINGS ({summary})"]
    for f in findings:
        lines.append(f"[{f['severity'].upper():<6}] {f['id']} {f['host']}")
        lines.append(f"         {f['title']}")
        lines.extend(textwrap.wrap(f["detail"], width=78, initial_indent=" " * 9,
                                   subsequent_indent=" " * 9))
    return "\n".join(lines)
