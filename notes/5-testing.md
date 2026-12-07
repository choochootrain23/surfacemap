# 5 · Testing

## The fixtures
`tests/fixtures/build_acme.py` writes two scans of the fictional
`acme.example`:
- `acme/`: week 1, with one example of every check and every edge case:
  duplicate log entries, wildcard coverage, an e-mail address in a cert, a
  look-alike domain, an S3 chain of two CNAMEs, overlapping network prefixes,
  IPv6, an internal IP, and a dead "staging" host
- `acme-week2/`: a week later: a new host, a takeover fixed, a CDN move and a
  certificate that wasn't renewed

They use **reserved names and documentation ranges** only (`.example`,
192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32, AS 64496–64511),
so no real company is ever named in the repo.

`ct.json` is exactly crt.sh's format and `dns.json` is exactly what
`--save-raw` writes. **A real capture drops in unchanged.** That's the
record/replay pattern, and the main answer to "your fixtures are synthetic".

## What the tests prove (123 Python tests + 11 Node tests, about 1 s, no network)

| File | Proves |
|---|---|
| test_names | Validation, scope boundary (`notacme.example`), sorting |
| test_ct | Name extraction, precert dedup, wildcard tracking, retries with backoff, HTML error pages |
| test_resolver | dnspython record conversion, caching, record → replay round trip, strict mode |
| test_asn | Reverse names (v4 and v6), most-specific prefix, internal IPs never sent |
| test_scan | CNAME chains, loops, long chains, NXDOMAIN/NODATA/ERROR, null MX, truncation |
| test_checks | **Exactly** the expected findings; every check exercised; fingerprint boundaries |
| test_diff | Week 1 vs 2, finding identity, wrong domain |
| test_graph | Edges, XSS payloads, CSP hashes, DOT quoting |
| test_cli | Every command and exit code |

## The web version's tests
- `tests/web/scanner.test.mjs` (Node): DNS-over-HTTPS parsing, retries, IP
  sorting, time zones, and the "Illegal invocation" fetch bug (see 7-web.md)
- `tests/test_web_parity.py`: the browser scanner and the Python package must
  produce identical snapshots and graphs for both fixtures

## Did the tests test anything? (mutation checks)
Break the code on purpose and watch tests fail:
- remove `(^|\.)` from `_suffixes` in `fingerprints.py` → **1 test fails**
  (`evilazurewebsites.net` matches)
- disable the wildcard branch in `effective_expiry` → **4 tests fail**

## Live verification
One live scan of `example.com` exercised crt.sh, real DNS and Team Cymru, and
found a real bug (the null MX), now covered by `test_null_mx_means_no_mail_servers`.
The capture replays with zero missing answers.

## CI (`.github/workflows/ci.yml`)
Python 3.10/3.12/3.13 → install → pytest → replay scan → graph → regenerate
fixtures and `git diff --exit-code`, which fails if someone edited a fixture
by hand. CI never touches the network, so it can't flake when crt.sh is down.

## Check yourself
1. What is record/replay, and why does it matter for honesty about fixtures?
2. Why use only documentation IP ranges and reserved names?
3. Which two mutations did you try, and what caught them?
4. Why must CI not call crt.sh?

## Do it yourself
Record a real capture: `surfacemap scan example.com --save-raw tests/fixtures/real-example`.
Write a test that replays it and asserts the hosts and findings you see.
Then predict what changes if you re-record next month.
