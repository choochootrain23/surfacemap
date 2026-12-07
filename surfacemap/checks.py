"""Risk checks over a snapshot. Each check looks at one host at a time.

  SM-001 high    Possible subdomain takeover (CNAME to a deleted cloud resource)
  SM-002 medium  Dangling CNAME (target does not exist, service unknown)
  SM-003 info    CNAME to a service where takeover only shows over HTTP
  SM-004 low     Sensitive-looking name (dev, admin, jenkins...) resolves publicly
  SM-005 low     Internal IP address published in public DNS
  SM-006 medium  Newest certificate expires within 14 days
  SM-007 info    Host resolves but every certificate seen in CT has expired
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime

from .asn import is_internal
from .fingerprints import match_service
from .names import relative_labels, sort_key
from .timeutil import fmt_time, parse_time

CHECKS_DOC = {
    "SM-001": ("high", "Possible subdomain takeover"),
    "SM-002": ("medium", "Dangling CNAME"),
    "SM-003": ("info", "CNAME to a service that needs a manual takeover check"),
    "SM-004": ("low", "Sensitive-looking host is public"),
    "SM-005": ("low", "Internal address in public DNS"),
    "SM-006": ("medium", "Certificate expires soon"),
    "SM-007": ("info", "No current certificate in CT logs"),
}
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
EXPIRY_WARNING_DAYS = 14

SENSITIVE_TOKENS = frozenset({
    "dev", "develop", "staging", "stage", "test", "testing", "uat", "qa", "sandbox",
    "old", "legacy", "backup", "bak", "tmp", "temp", "debug",
    "admin", "internal", "intranet", "corp", "vpn", "remote",
    "jenkins", "gitlab", "git", "jira", "grafana", "kibana", "prometheus",
    "phpmyadmin", "db", "database", "mysql", "redis",
})


@dataclass(frozen=True)
class Context:
    domain: str
    hosts: dict
    now: datetime


def _finding(check_id: str, host: str, title: str, detail: str) -> dict:
    return {"id": check_id, "severity": CHECKS_DOC[check_id][0], "host": host,
            "title": title, "detail": detail}


def addresses(dns: dict) -> list[str]:
    return list(dns.get("a", [])) + list(dns.get("aaaa", []))


def effective_expiry(host: str, hosts: dict) -> datetime | None:
    """Latest expiry of any certificate in CT that covers host: its own, or a
    wildcard for its parent. "*.acme.example" covers "api.acme.example" but
    not "shop.eu.acme.example" (a wildcard covers exactly one label)."""
    candidates = []
    own = (hosts.get(host) or {}).get("ct") or {}
    if own.get("last_expiry"):
        candidates.append(parse_time(own["last_expiry"]))
    if "." in host:
        parent = host.split(".", 1)[1]
        parent_ct = (hosts.get(parent) or {}).get("ct") or {}
        if parent_ct.get("wildcard_expiry"):
            candidates.append(parse_time(parent_ct["wildcard_expiry"]))
    candidates = [c for c in candidates if c is not None]
    return max(candidates) if candidates else None


def check_cname(host: str, entry: dict, ctx: Context):
    dns = entry["dns"]
    chain = dns.get("cname") or []
    if not chain:
        return
    match = match_service(chain)
    end = chain[-1]
    if dns["status"] == "NXDOMAIN":
        if match and match[0].signal == "nxdomain":
            service = match[0].name
            yield _finding(
                "SM-001", host, f"Possible subdomain takeover ({service})",
                f"{host} is a CNAME to {end}, which does not exist. Anyone who creates "
                f"that {service} resource could serve content on {host}. Confirm, then "
                f"delete the DNS record or reclaim the resource.")
        else:
            service = f" ({match[0].name})" if match else ""
            yield _finding(
                "SM-002", host, "Dangling CNAME",
                f"{host} is a CNAME to {end}{service}, which does not exist. If that name "
                f"can be registered or claimed, {host} can be taken over. Delete the "
                f"record if it is unused.")
    elif match and match[0].signal == "http" and dns["status"] == "NOERROR":
        service, name = match
        yield _finding(
            "SM-003", host, f"CNAME to {service.name}",
            f"{host} points at {name}. For {service.name}, an unclaimed resource only "
            f"shows in the HTTP response, which this tool does not request. Check that "
            f"the resource still belongs to you.")


def check_name(host: str, entry: dict, ctx: Context):
    if entry["dns"]["status"] != "NOERROR":
        return  # a dead name exposes nothing
    tokens = set()
    for label in relative_labels(host, ctx.domain):
        for token in re.split(r"[-_]", label):
            tokens.add(token.rstrip("0123456789"))  # "dev2" -> "dev"
    hits = sorted(tokens & SENSITIVE_TOKENS)
    if hits:
        yield _finding(
            "SM-004", host, "Sensitive-looking host is public",
            f"The name contains {', '.join(hits)} and resolves in public DNS. Check it "
            f"is meant to be reachable and is not a forgotten test or admin system.")


def check_internal_ip(host: str, entry: dict, ctx: Context):
    internal = [ip for ip in addresses(entry["dns"]) if is_internal(ip)]
    if internal:
        yield _finding(
            "SM-005", host, "Internal address in public DNS",
            f"{host} resolves to {', '.join(internal)}. This reveals internal network "
            f"layout to anyone; internal names belong in internal (split-horizon) DNS.")


def check_certificate(host: str, entry: dict, ctx: Context):
    if entry["dns"]["status"] != "NOERROR":
        return
    expiry = effective_expiry(host, ctx.hosts)
    if expiry is None:
        return
    days = (expiry - ctx.now).total_seconds() / 86400
    if days < 0:
        yield _finding(
            "SM-007", host, "No current certificate in CT logs",
            f"The newest certificate covering {host} expired on {fmt_time(expiry)}. The "
            f"host may be abandoned, serving an expired certificate, or not using HTTPS.")
    elif days <= EXPIRY_WARNING_DAYS:
        whole = int(days)
        yield _finding(
            "SM-006", host, f"Certificate expires in {whole} day{'s' if whole != 1 else ''}",
            f"The newest certificate covering {host} expires on {fmt_time(expiry)}. "
            f"Automated renewal usually replaces certificates about 30 days ahead, so "
            f"renewal may be failing.")


CHECKS = (check_cname, check_name, check_internal_ip, check_certificate)


def run_checks(snapshot: dict) -> list[dict]:
    ctx = Context(snapshot["domain"], snapshot["hosts"], parse_time(snapshot["generated_at"]))
    findings = []
    for host in sorted(ctx.hosts, key=sort_key):
        for check in CHECKS:
            findings.extend(check(host, ctx.hosts[host], ctx))
    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["id"], sort_key(f["host"])))
    return findings


def count_by_severity(findings: list[dict]) -> dict[str, int]:
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f["severity"]] += 1
    return counts
