# 7 · The web version

## What it is
`site/index.html` lets anyone type a domain and get the map in their
browser. It's hosted on GitHub Pages, which only serves static files and
can't run Python. So the scan runs **in the visitor's browser**, from
`site/scanner.js`.

| Python (command line) | Browser |
|---|---|
| crt.sh with urllib | crt.sh with fetch |
| DNS with dnspython over UDP | DNS over HTTPS: `https://dns.google/resolve?name=...&type=A` returns JSON |
| threads (`ThreadPoolExecutor`) | `mapLimit`: at most 8 requests at once |
| `scan()` → snapshot | `scan()` → the **same** snapshot format |
| `graph.py` writes an HTML file | the same viewer (`graph-view.js`) draws it in the page |

## Why this works at all: CORS
A web page may only *read* responses from another website if that site says
so with the header `Access-Control-Allow-Origin`. Before building anything, I
checked with curl that both services send `Access-Control-Allow-Origin: *`:
```
curl -s -D - -o /dev/null -H "Origin: https://choochootrain23.github.io" "https://dns.google/resolve?name=example.com&type=A"
```
If they didn't, the page would have needed a server in between (a proxy),
and GitHub Pages can't run one.

**A consequence:** when crt.sh is overloaded, its error pages *don't* carry
that header, so the browser hides the error and only says "Failed to fetch".
The page retries and then tells the user to try again.

## Two copies of the logic, kept identical
The danger of porting is drift: a fix lands in Python but not JavaScript,
and the website quietly gives different answers. `tests/test_web_parity.py`
runs `site/scanner.js` with Node on both fixtures and requires the snapshot
**and** the graph to equal Python's, field by field. So any check change
must go into both, or the build fails.

Porting details that matter:
- **Times without a zone.** Python treats `2026-11-03T00:00:00` as UTC, but
  JavaScript's `Date.parse` treats it as *local* time. `parseTime` appends `Z`.
  A unit test pins this. In Hong Kong it would otherwise be 8 hours off.
- **IP sorting.** Python compares addresses as numbers. JavaScript has no IPv6
  type, so `parseIp` turns addresses into byte arrays and compares those.
- **`max()` on ties.** Python's `max` keeps the first maximum; the
  `reduce` in `lookupIp` does the same.

## A bug only the browser found (good interview story)
All the Node tests passed, but in the browser every DNS lookup failed. The
cause: the resolver stored `fetch` on itself and called
`this.fetchImpl(url)`. In a browser, `fetch` must be called with the window
as `this`, or it throws "Illegal invocation". Node's `fetch` doesn't care,
so the tests couldn't see it. Fix: call it through a plain function
(`defaultFetch`). There's now a test that installs a fake fetch that rejects
the wrong `this`, so it can't come back. **Lesson:** tests run in an
environment, and the real environment can differ. Always check the real
thing once.

## Security of the page
- CSP: `script-src 'self'` (only the site's own files), and
  `connect-src` allows only `crt.sh` and `dns.google`. Even injected script
  couldn't send data anywhere else.
- All untrusted text (hostnames, AS names) goes in with `textContent`.
- **Privacy is the visitor's trade-off.** Their browser tells crt.sh and
  Google what they're looking at. The page says so up front. Nothing goes to
  the site itself, because GitHub Pages has no code of ours on the server.

## What a real scan showed
python.org gave 74 names, 54 resolving. Many SM-003s (Fastly, GitHub Pages)
are normal for a big open-source project. 13 SM-007s: hosts like
`www.es.python.org` whose newest certificate in crt.sh expired in 2022 but
still resolve. Those are leads (maybe abandoned community sites), which is why
SM-007 is "info", not "high".

## Check yourself
1. Why does the scan run in the browser and not on GitHub?
2. What is CORS, and what would you have needed if crt.sh didn't allow it?
3. How do you stop the Python and JavaScript versions drifting apart?
4. Explain the "Illegal invocation" bug and why tests missed it.
5. What does a visitor reveal, and to whom, when they scan a domain?

## Do it yourself
Add a "Copy link" button that copies `?d=<domain>` for the current scan.
Then add a check to both versions (say SM-008) and watch the parity test
force you to keep them in step.
