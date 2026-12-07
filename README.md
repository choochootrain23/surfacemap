# surfacemap

I built surfacemap to see what anyone on the internet can learn about a
domain's servers without touching them.

It finds subdomains in Certificate Transparency logs through crt.sh. Every
public HTTPS certificate gets logged there, so the hostnames on it are public.
It then looks up each name in DNS and records which network owns each IP
address. After that it checks for a few common problems and can draw
everything as a graph.

**Try it in your browser:** https://choochootrain23.github.io/surfacemap/

Type a domain or a website address and it maps it right in the page. There's
also a command-line tool with the same checks, plus snapshots and diffs.

It only reads public records. It doesn't scan ports, request web pages or
guess names.

## Example

The repo includes test data for a made-up domain, `acme.example`:

```
$ surfacemap scan acme.example --replay tests/fixtures/acme --now 2026-12-07T12:00:00Z
acme.example: 13 names, 10 resolve, 11 addresses, 4 networks

HOSTS
  acme.example               198.51.100.10  [AS64500 ACME-HOSTING-EXAMPLE, US]
  legacy.acme.example        -> acme-legacy.azurewebsites.net NXDOMAIN
  vpn-internal.acme.example  10.20.0.5  [internal]
  www.acme.example           -> acme.edgecdn.example 203.0.113.10, 203.0.113.11, 2001:db8::10  [AS64501 EDGECDN-EXAMPLE, NL]
  ...

FINDINGS (1 high, 2 medium, 4 low, 2 info)
[HIGH  ] SM-001 legacy.acme.example
         Possible subdomain takeover (Microsoft Azure)
         ...
```

`legacy.acme.example` points to an Azure app that no longer exists. Anyone
could create an app with that name and their content would show up on
`legacy.acme.example`. This is called a subdomain takeover, and it's the main
problem the tool looks for.

You can also compare two scans to see what changed:

```
$ surfacemap diff week1.json week2.json
+ new host        beta.acme.example
~ changed         www.acme.example
      before: -> acme.edgecdn.example 2001:db8::10, 203.0.113.10, 203.0.113.11  [AS64501 EDGECDN-EXAMPLE, NL]
      after:  -> acme.othercdn.example 192.0.2.80  [AS64502 CLOUDSTORE-EXAMPLE, US]
  fixed           [HIGH] SM-001 legacy.acme.example: Possible subdomain takeover (Microsoft Azure)
```

`diff` exits with code 1 when something changed, so you can run it from a
cron job and get alerted.

## Checks

| ID | What it flags |
|---|---|
| SM-001 | CNAME to a deleted Azure or Elastic Beanstalk resource (possible takeover) |
| SM-002 | CNAME to a name that doesn't exist |
| SM-003 | CNAME to S3, GitHub Pages, Heroku and similar. These need a manual check because takeover only shows in the web page. |
| SM-004 | Hosts named dev, staging, admin, jenkins, vpn and so on that resolve publicly |
| SM-005 | Private IP addresses in public DNS |
| SM-006 | Certificate expiring within 14 days |
| SM-007 | Host still resolves but all its certificates have expired |

## Running it

```bash
python -m venv .venv
.venv\Scripts\activate          # on Linux/macOS: . .venv/bin/activate
pip install -e ".[dev]"
pytest -q

surfacemap scan acme.example --replay tests/fixtures/acme --now 2026-12-07T12:00:00Z -o acme.json
surfacemap graph acme.json -o acme.html
```

`--replay` reads saved answers, so it works offline. Without it, the tool
does a live scan, which sends the domain to crt.sh, DNS queries to your
resolver and public IPs to Team Cymru's IP-to-ASN service. Use `--no-asn` to
skip that last part. Add `--save-raw DIR` to keep the raw answers so you can
replay the scan later.

The graph is one HTML file. It makes no network requests, and its
Content-Security-Policy only allows its own script to run.

## The web version

The page in `site/` runs the same scan in the browser. `site/scanner.js` is a
JavaScript copy of the Python code. A browser can't send DNS queries itself,
so it uses Google Public DNS over HTTPS (`dns.google/resolve`) instead. Both
crt.sh and dns.google allow requests from other websites, so nothing needs a
server of its own and GitHub Pages can host it.

Having two copies of the logic could let them drift apart, so a test runs both
on the same test data and fails unless the results are identical
(`tests/test_web_parity.py`, needs Node.js).

A scan of python.org (74 names) takes about 45 seconds in the browser. Big
domains are cut at 300 names. You can download a scan as a snapshot and use it
with `surfacemap report`, `graph` or `diff`.

To run the site locally:

```bash
python site/build.py out/public
python -m http.server 8000 --directory out/public
```

## Please be careful

Reading public records is fine for any domain. Anything more, like probing
servers, needs the owner's permission. If you find a possible takeover,
report it to the owner. Don't claim the resource to prove it.

## Limitations

- It can't find names that never had a public certificate.
- It sends no HTTP requests, so takeovers on S3 or GitHub Pages need a manual
  check.
- Cloud providers change their rules. Check the list on can-i-take-over-xyz
  before reporting anything.
- crt.sh is free and often busy. Scans sometimes fail and need a retry.
- crt.sh can lag a little behind new certificates, so SM-006 and SM-007 can
  fire on a host that was renewed in the last day or two.
- All test data uses reserved names and documentation IP ranges. I've checked
  live scans against `example.com` (command line and browser) and `python.org`
  (browser).

## Next

- Add a real recorded scan as a test fixture.
- Set up a scheduled GitHub Action that scans my own domain and opens an
  issue when the diff isn't empty.
