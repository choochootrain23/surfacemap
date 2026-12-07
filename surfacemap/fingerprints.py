"""Cloud services a dangling CNAME can point at.

A subdomain takeover works like this: shop.example.com is a CNAME to
example-shop.azurewebsites.net. The company deletes the Azure app but forgets
the DNS record. Anyone can now create an Azure app with that name, and their
content is served on shop.example.com.

signal="nxdomain": takeover shows in DNS. The service name stops resolving
  when the resource is deleted, so NXDOMAIN at the end of the chain is the sign.
signal="http": the name keeps resolving and only the HTTP response shows an
  unclaimed resource (for example S3's "NoSuchBucket"). This tool sends no
  HTTP requests, so it can only say "check this one by hand".

Based on the public "can-i-take-over-xyz" project. Providers change their
rules, so check that list before reporting a finding to anyone.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Service:
    name: str
    pattern: re.Pattern
    signal: str  # "nxdomain" or "http"


def _suffixes(*suffixes: str) -> re.Pattern:
    # (^|\.) stops "evilazurewebsites.net" from matching "azurewebsites.net".
    body = "|".join(re.escape(s) for s in suffixes)
    return re.compile(rf"(^|\.)({body})$")


SERVICES: tuple[Service, ...] = (
    Service("Microsoft Azure", _suffixes(
        "azurewebsites.net", "cloudapp.net", "cloudapp.azure.com", "trafficmanager.net",
        "blob.core.windows.net", "azure-api.net"), "nxdomain"),
    Service("AWS Elastic Beanstalk", _suffixes("elasticbeanstalk.com"), "nxdomain"),
    Service("AWS S3", re.compile(r"(^|\.)s3([.-][a-z0-9-]+)*\.amazonaws\.com$"), "http"),
    Service("GitHub Pages", _suffixes("github.io"), "http"),
    Service("Heroku", _suffixes("herokuapp.com", "herokudns.com"), "http"),
    Service("Shopify", _suffixes("myshopify.com"), "http"),
    Service("Fastly", _suffixes("fastly.net"), "http"),
    Service("Netlify", _suffixes("netlify.app", "netlify.com"), "http"),
    Service("Zendesk", _suffixes("zendesk.com"), "http"),
    Service("Ghost", _suffixes("ghost.io"), "http"),
    Service("Pantheon", _suffixes("pantheonsite.io"), "http"),
    Service("Surge", _suffixes("surge.sh"), "http"),
)


def match_service(chain: list[str]) -> tuple[Service, str] | None:
    """The service closest to the end of a CNAME chain, and the name that matched."""
    for name in reversed(chain):
        for service in SERVICES:
            if service.pattern.search(name):
                return service, name
    return None
