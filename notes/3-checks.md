# 3 · The checks

## Subdomain takeover, the main one

**The story.** Marketing runs `promo.company.com` on an Azure web app, so DNS
says `promo.company.com CNAME company-promo.azurewebsites.net`. The campaign
ends and the app is deleted, **but nobody removes the DNS record**. Azure
names are first come, first served. An attacker creates an app called
`company-promo` and now serves anything they like on `promo.company.com`:
phishing pages, or session cookies scoped to `.company.com`. Browsers trust
it, because it *is* the company's domain.

**How we detect it from DNS alone:** follow the chain. If it ends in
**NXDOMAIN** and the chain contains a service whose deleted resources stop
resolving (Azure, Elastic Beanstalk), that's SM-001.

**Why some services need HTTP:** an S3 bucket name keeps resolving even
when the bucket is deleted. Only the web response (`NoSuchBucket`) shows it.
We send no HTTP, so S3, GitHub Pages and Heroku get SM-003 ("check by hand").
That's an honest limit, not a gap you hid.

**Fingerprint matching** (`fingerprints.py`): the regex starts with `(^|\.)`,
so `evilazurewebsites.net` does not match `azurewebsites.net`. Removing that
boundary makes `test_service_non_matches` fail; try it.

## Every check

| ID | Signal | False positives | Misses |
|---|---|---|---|
| SM-001 takeover | Chain ends NXDOMAIN at a known "nxdomain" service | DNS flakiness (that's why ERROR ≠ NXDOMAIN); provider changed its rules | Services needing HTTP; services not in the list |
| SM-002 dangling | Chain ends NXDOMAIN, service unknown | Records kept on purpose for a future launch | Whether the target *domain* can be registered (would need WHOIS) |
| SM-003 HTTP service | CNAME to S3/GitHub Pages/Heroku... that resolves | Most of these are fine | The actual takeover, which needs HTTP |
| SM-004 name | Label tokens like dev, admin, jenkins, vpn | `dev.company.com` that is meant to be public (a developer portal) | Sensitive hosts with boring names |
| SM-005 internal IP | A/AAAA in private, loopback or link-local ranges | Deliberate split-horizon leftovers | Nothing; this one is exact |
| SM-006 expiring | Newest covering cert expires ≤ 14 days | Cert renewed through a CA whose logs crt.sh lags on | Certs actually served (we read CT, not the server) |
| SM-007 no current cert | Resolves, all covering certs expired | Host is HTTP-only on purpose | Same as above |

## Details worth explaining

**Tokenising names (SM-004).** `vpn-internal` is split on `-` and `_`, and
trailing digits are dropped (`dev2` → `dev`), so `promo2019` doesn't become a
token "2019". Only labels *left of the domain* count. Otherwise a company
called `devco.com` would flag every host.

**Dead names stay quiet.** `staging.acme.example` contains "staging" but
doesn't resolve, so there's nothing exposed and no finding.
`test_dead_hosts_raise_no_name_or_certificate_findings` pins this down.

**Wildcard coverage (SM-006/007).** A host's effective expiry is the later of
its own newest cert and its parent's wildcard. `api` (own cert expired 2025,
covered by `*.acme.example`) is fine. `shop.eu` is two labels down, so only
its own cert counts and it alerts. Drop the wildcard logic and 4 tests fail.

**Why 14 days?** ACME clients like certbot renew around 30 days before
expiry. Still expiring within 14 days usually means renewal is broken. That's
a judgement call; say it is one.

**Severity is a judgement too.** SM-001 is high because exploitation is easy
and the impact is serving content as the company. SM-005 is low because it
only leaks information.

## Check yourself
1. Tell the takeover story in 30 seconds, then say how SM-001 detects it.
2. Why does S3 get SM-003 and not SM-001?
3. Why must the fingerprint regex start with `(^|\.)`?
4. Why does `staging.acme.example` produce no finding?
5. Which certificate covers `api.acme.example`, and why not `shop.eu.acme.example`?

## Do it yourself
Add **SM-008: CNAME into the domain's own name that doesn't resolve**, or
something you think is more useful. Add the case to `build_acme.py`,
regenerate, update `EXPECTED` and `CHECKS_DOC`, and get the tests green.
`test_every_check_is_exercised_by_the_fixture` will remind you if you forget.
