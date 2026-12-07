# 1 · Where the data comes from

## Certificate Transparency (CT)

**Problem it solved:** in 2011 a certificate authority (DigiNotar) was
hacked and issued fake certificates for google.com. Nobody noticed for
weeks. CT's answer was that every publicly trusted certificate must be
written to public, append-only logs. Browsers refuse certificates that
aren't logged, so domain owners (and anyone else) can watch for certificates
they didn't ask for.

**Side effect we use:** every hostname that ever had a public certificate is
now public. `crt.sh` indexes the logs. Ask it for `%.example.com` (the `%` is
its wildcard) and you get every certificate naming a subdomain.

Things to know about the data (`surfacemap/ct.py`):
- **Precertificates.** A certificate is logged twice: a "precertificate"
  before issue and the final one after. So we count certificates by
  **serial number**, not by crt.sh's entry id (fixture: ids 1001 and 1002).
- **Wildcards.** `*.acme.example` reveals no host names, but it does cover
  every *direct* child: `api.acme.example` yes, `shop.eu.acme.example` no.
  We keep wildcard expiry separate from exact-name expiry.
- **Junk.** `name_value` can contain e-mail addresses, upper case, trailing
  dots and look-alike domains. Normalise, validate, and check the scope with
  `"." + domain`, because `notacme.example` ends with `acme.example`.
- **History, not now.** CT shows a name *once had* a certificate. Whether it
  still exists is the DNS step's job.
- **Blind spots.** Names only behind a wildcard cert, names with only private
  CA certs, and plain-HTTP or internal hosts never appear.

## DNS

Records we query:

| Type | Meaning | Used for |
|---|---|---|
| A / AAAA | Name → IPv4 / IPv6 address | Where the host lives |
| CNAME | Name → another name ("alias") | Following chains to cloud services |
| NS | Who answers DNS for the domain | Graph, provider view |
| MX | Where mail for the domain goes | Graph |
| TXT | Free text | Team Cymru ASN answers |

**Response statuses** (`resolver.py`). The difference between them matters:
- `NOERROR` + records: the name exists and has this type
- `NXDOMAIN`: **the name does not exist at all**. That's the takeover signal.
- `NODATA`: the name exists but has no records of this type
- `ERROR`: timeout or server failure. **Never treat this as NXDOMAIN**,
  or a flaky network would produce false takeover alerts.

**Null MX:** `example.com` publishes `MX 0 .`, which is the standard way
(RFC 7505) to say "we accept no mail". The live test found that this showed as
an empty mail server, so `scan.py` now drops it. That's a real-data bug that
synthetic fixtures had missed.

## ASN (Autonomous System Number)

The internet is made of networks that each announce their address ranges:
Cloudflare is AS13335, for example. Knowing an IP's AS tells you **who hosts
it**. That's how "www moved from one CDN to another" shows up in a diff.

We ask **Team Cymru** over DNS (`asn.py`): reverse the IP, add
`.origin.asn.cymru.com`, and read the TXT record. If two announcements cover an
address, the **most specific prefix wins** (/24 beats /16), as in real routing.

## What leaves your machine (OPSEC)

| Lookup | Who learns what |
|---|---|
| crt.sh | That someone at your IP is interested in this domain |
| DNS | Your resolver (ISP or 8.8.8.8, for example) sees every name; the domain's own name servers may too |
| Team Cymru | Every public IP you look up |

Internal IPs are never sent (`is_internal`). We don't use Python's
`is_private`, because it also counts documentation ranges like 192.0.2.0/24
and would have broken the fixtures. Read your library's definitions.

## Check yourself
1. Why does CT exist, and why does it leak hostnames?
2. Why count certificates by serial number?
3. Which hosts can CT never find?
4. What's the difference between NXDOMAIN and NODATA? Why must ERROR never count as NXDOMAIN?
5. What does an ASN tell you? Why does the most specific prefix win?
6. What does a live scan reveal about *you*, and to whom?

## Do it yourself
Run a live scan of a domain you're allowed to look at (try `example.com`).
Open `out/.../ct.json` and find one precertificate/certificate pair by hand.
