# 4 · Graph and diff

## The graph model (`graph.py: build_graph`)
Nodes: the domain, its hosts, CNAME targets, IPs and networks (ASNs), plus
name and mail servers. Edges: `sub` (parent → subdomain), `cname`, `a`/`aaaa`,
`asn`, `ns`, `mx`.

Two passes. First every scanned host becomes a node, then the edges are
added. Otherwise `www → acme.example` (a CNAME to another scanned host)
could create the target as "external" before its real host entry.

**Why a graph?** Shared infrastructure jumps out. Several hosts on one IP or
one AS means one compromise affects them all. A cluster of dead (grey) nodes
shows forgotten things.

## The force layout (JavaScript in `graph.py`)
A small physics simulation, about 30 lines:
1. every pair of nodes **repels** (strength 1/distance²)
2. every edge is a **spring** pulling its ends towards a rest length
3. a weak pull towards the centre keeps the picture together
4. velocity is damped each step, and "alpha" cools from 1 to 0.1, so it settles

The repulsion is O(n²), which is fine for hundreds of nodes. For thousands
you'd use a Barnes–Hut quadtree (what d3-force does). Writing it yourself
instead of loading d3 from a CDN is a security choice too (next section).

## Making HTML from untrusted data safely
Hostnames, CNAME targets and AS names come **from the internet**, and an AS
name is free text that someone else chose. Three layers stop it running as
script in your browser:
1. **Data as JSON, not HTML.** It sits in `<script type="application/json">`,
   which browsers don't execute, and `<` `>` `&` are escaped as `<` etc.,
   so a name containing `</script>` can't close the element.
2. **textContent, never innerHTML.** The page inserts labels as text.
3. **Content-Security-Policy with hashes.** `default-src 'none'` blocks all
   network requests. `script-src 'sha256-…'` allows only the exact script
   the tool wrote. Even if (1) and (2) failed, injected script wouldn't run.

`test_html_escapes_untrusted_data` feeds `</script><script>alert(1)</script>`
and an `<img onerror>` payload through the pipeline.
`test_csp_hashes_match_inline_code` makes sure an edit to the JS can't
silently break the page by changing its hash.

**No CDN:** the page makes zero network requests, works offline, and has no
third-party script that could be compromised (a supply-chain risk).

## Diff and monitoring (`diff.py`)
Compares two snapshots: hosts added or removed, hosts whose status, chain,
addresses or **network** changed, and new or fixed findings. Exit code 1 on
any change.

- A finding's identity is **(check id, host)**, not its title. SM-006's title
  has a day count, so comparing titles would report a "new" finding every day
  (`test_finding_identity_ignores_title`).
- Removed hosts are rare, because CT never forgets. A host only disappears
  through `--max-hosts` truncation. Changes in DNS status matter more.

**How a defender uses it:** run `scan` nightly (cron, or a GitHub Actions
`schedule:`), `diff` against yesterday, and alert when the exit code is 1. A
new host appearing in CT can be the first sign of shadow IT, or of a
certificate issued for you by someone else.

## Check yourself
1. Why build host nodes before edges?
2. Explain the force layout in four sentences.
3. Three layers keep a malicious AS name from running script. Name them.
4. Why identify findings by (id, host)?
5. Why do hosts almost never show as "removed"?

## Do it yourself
Add a `--only-findings` flag to `graph` that keeps only hosts with findings
plus their CNAME/IP/ASN neighbours. Add a test.
