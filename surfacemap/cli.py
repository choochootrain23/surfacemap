"""Command line: scan | report | graph | diff."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

from .ct import CTError, fetch_crtsh
from .diff import diff_snapshots, has_changes, render_diff
from .graph import build_graph, to_dot, to_html
from .names import domain_from_input
from .report import render_report
from .resolver import CachingResolver, DnsPythonResolver, ReplayResolver
from .scan import scan
from .snapshot import load_snapshot, write_snapshot
from .timeutil import UTC, parse_time


def _error(message: str) -> int:
    print(f"error: {message}", file=sys.stderr)
    return 2


def cmd_scan(args) -> int:
    try:
        domain = domain_from_input(args.domain)
    except ValueError as exc:
        return _error(str(exc))
    if args.now:
        now = parse_time(args.now)
        if now is None:
            return _error(f"--now is not an ISO 8601 time: {args.now!r}")
    else:
        now = datetime.now(UTC)

    if args.replay:
        source = Path(args.replay)
        with open(source / "ct.json", encoding="utf-8") as fh:
            ct_entries = json.load(fh)
        resolver = ReplayResolver.from_file(source / "dns.json")
    else:
        sends = "the domain to crt.sh, DNS queries to your resolver"
        if not args.no_asn:
            sends += ", public IP addresses to Team Cymru (ASN lookup; --no-asn to skip)"
        print(f"Passive scan of {domain}. Sends {sends}.", file=sys.stderr)
        try:
            ct_entries = fetch_crtsh(domain)
        except CTError as exc:
            return _error(f"{exc}. crt.sh is often busy; try again in a minute.")
        resolver = CachingResolver(DnsPythonResolver(nameservers=args.nameserver))

    snapshot = scan(domain, resolver=resolver, ct_entries=ct_entries, now=now,
                    lookup_asn=not args.no_asn, workers=args.workers, max_hosts=args.max_hosts)

    if args.save_raw:
        raw = Path(args.save_raw)
        raw.mkdir(parents=True, exist_ok=True)
        with open(raw / "ct.json", "w", encoding="utf-8", newline="\n") as fh:
            json.dump(ct_entries, fh, indent=1)
            fh.write("\n")
        resolver.save(raw / "dns.json")
        print(f"Raw responses saved to {raw} (replay with --replay {raw})", file=sys.stderr)
    if isinstance(resolver, ReplayResolver) and resolver.missing:
        print(f"warning: {len(resolver.missing)} lookups were not in the capture", file=sys.stderr)

    output = Path(args.output or f"{domain}_{now.strftime('%Y%m%dT%H%M%SZ')}.json")
    write_snapshot(output, snapshot)
    print(render_report(snapshot))
    print(f"\nSnapshot written to {output}", file=sys.stderr)
    return 0


def cmd_report(args) -> int:
    snapshot = load_snapshot(args.snapshot)
    if args.json:
        print(json.dumps(snapshot["findings"], indent=1))
    else:
        print(render_report(snapshot))
    return 0


def cmd_graph(args) -> int:
    snapshot = load_snapshot(args.snapshot)
    fmt = args.format or ("dot" if args.output.endswith(".dot") else "html")
    graph = build_graph(snapshot)
    text = to_dot(graph) if fmt == "dot" else to_html(graph, snapshot)
    with open(args.output, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    print(f"{len(graph['nodes'])} nodes, {len(graph['edges'])} edges written to {args.output}")
    return 0


def cmd_diff(args) -> int:
    result = diff_snapshots(load_snapshot(args.old), load_snapshot(args.new))
    if args.json:
        print(json.dumps(result, indent=1))
    else:
        print(render_diff(result))
    return 1 if has_changes(result) else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="surfacemap",
        description="Passive attack-surface mapping: find a domain's hosts in Certificate "
                    "Transparency logs and DNS, graph them, flag risks and diff over time.")
    sub = parser.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="find and resolve a domain's hosts, then write a snapshot")
    s.add_argument("domain", help="a domain or website address, e.g. example.com or https://www.example.com")
    s.add_argument("-o", "--output", help="snapshot file (default: DOMAIN_TIME.json)")
    source = s.add_mutually_exclusive_group()
    source.add_argument("--save-raw", metavar="DIR", help="also save the raw crt.sh and DNS answers")
    source.add_argument("--replay", metavar="DIR", help="use answers saved with --save-raw; no network")
    s.add_argument("--no-asn", action="store_true", help="skip network (ASN) lookups")
    s.add_argument("--nameserver", action="append", metavar="IP", help="DNS server to use (repeatable)")
    s.add_argument("--workers", type=int, default=16, help="parallel DNS lookups (default 16)")
    s.add_argument("--max-hosts", type=int, default=1000, help="stop after this many names (default 1000)")
    s.add_argument("--now", metavar="TIME", help="treat this UTC time as the scan time, for repeatable replays")
    s.set_defaults(func=cmd_scan)

    r = sub.add_parser("report", help="print a snapshot's hosts and findings")
    r.add_argument("snapshot")
    r.add_argument("--json", action="store_true", help="findings as JSON")
    r.set_defaults(func=cmd_report)

    g = sub.add_parser("graph", help="draw a snapshot as an HTML page or Graphviz DOT")
    g.add_argument("snapshot")
    g.add_argument("-o", "--output", required=True, help="output file (.html or .dot)")
    g.add_argument("--format", choices=["html", "dot"], help="default: from the file extension")
    g.set_defaults(func=cmd_graph)

    d = sub.add_parser("diff", help="compare two snapshots; exit code 1 if anything changed")
    d.add_argument("old")
    d.add_argument("new")
    d.add_argument("--json", action="store_true")
    d.set_defaults(func=cmd_diff)
    return parser


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (OSError, ValueError) as exc:  # missing files, bad JSON, wrong snapshot
        return _error(str(exc))
