"""Compare two snapshots of the same domain: what changed between scans.

Run a scan on a schedule and diff it against the last one. A new host, a
host that moved to a different provider, or a new finding is what a
defender wants to hear about, rather than re-reading the full report.
"""

from __future__ import annotations

from .checks import addresses
from .names import sort_key
from .report import network_label


def _view(host_entry: dict, ips: dict) -> dict:
    dns = host_entry["dns"]
    addrs = sorted(addresses(dns))
    return {
        "status": dns["status"],
        "cname": list(dns.get("cname", [])),
        "addresses": addrs,
        "networks": sorted({network_label(ips.get(ip, {})) for ip in addrs}),
    }


def diff_snapshots(old: dict, new: dict) -> dict:
    if old["domain"] != new["domain"]:
        raise ValueError(f"different domains: {old['domain']} and {new['domain']}")
    old_hosts, new_hosts = old["hosts"], new["hosts"]
    changed = []
    for host in sorted(set(old_hosts) & set(new_hosts), key=sort_key):
        before = _view(old_hosts[host], old.get("ips", {}))
        after = _view(new_hosts[host], new.get("ips", {}))
        if before != after:
            changed.append({"host": host, "before": before, "after": after})

    # A finding is identified by (check, host), not its title: SM-006's title
    # holds a day count that changes every day.
    def keys(snapshot):
        return {(f["id"], f["host"]) for f in snapshot.get("findings", [])}

    old_keys, new_keys = keys(old), keys(new)
    return {
        "domain": new["domain"],
        "old_time": old["generated_at"],
        "new_time": new["generated_at"],
        "added": sorted(set(new_hosts) - set(old_hosts), key=sort_key),
        "removed": sorted(set(old_hosts) - set(new_hosts), key=sort_key),
        "changed": changed,
        "new_findings": [f for f in new.get("findings", []) if (f["id"], f["host"]) not in old_keys],
        "resolved_findings": [f for f in old.get("findings", []) if (f["id"], f["host"]) not in new_keys],
    }


def has_changes(diff: dict) -> bool:
    return any(diff[k] for k in ("added", "removed", "changed", "new_findings", "resolved_findings"))


def _one_line(view: dict) -> str:
    chain = "".join(f"-> {c} " for c in view["cname"])
    target = ", ".join(view["addresses"]) if view["addresses"] else view["status"]
    nets = f"  [{'; '.join(view['networks'])}]" if view["networks"] else ""
    return f"{chain}{target}{nets}"


def render_diff(diff: dict) -> str:
    lines = [f"{diff['domain']}: {diff['old_time']} -> {diff['new_time']}"]
    if not has_changes(diff):
        lines.append("No changes.")
        return "\n".join(lines)
    for host in diff["added"]:
        lines.append(f"+ new host        {host}")
    for host in diff["removed"]:
        lines.append(f"- gone            {host}")
    for c in diff["changed"]:
        lines.append(f"~ changed         {c['host']}")
        lines.append(f"      before: {_one_line(c['before'])}")
        lines.append(f"      after:  {_one_line(c['after'])}")
    for f in diff["new_findings"]:
        lines.append(f"! new finding     [{f['severity'].upper()}] {f['id']} {f['host']}: {f['title']}")
    for f in diff["resolved_findings"]:
        lines.append(f"  fixed           [{f['severity'].upper()}] {f['id']} {f['host']}: {f['title']}")
    return "\n".join(lines)
