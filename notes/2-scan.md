# 2 · From a domain name to a snapshot

## The pipeline (`surfacemap/scan.py: scan`)
```
validate_domain ─▶ names_from_ct ─▶ resolve_host (×N, threads) ─▶ NS/MX ─▶ lookup_ip (×IPs) ─▶ run_checks
```
The output is a **snapshot**: one JSON file holding everything, including
the findings. `report`, `graph` and `diff` only read snapshots. They never
touch the network, so you can scan once and look at the result many ways.

## Input validation first (`names.py`)
`validate_domain` runs before any network call. The domain goes into a URL
(crt.sh), so `../`, spaces or `%` are rejected, and the URL part is also
`urllib.parse.quote`d. That's two layers. Test: `test_validate_domain_rejects`.

## The resolver interface (`resolver.py`)
Everything calls `resolver.lookup(name, rtype) -> Answer(status, records)`.
Three implementations:
- `DnsPythonResolver`: real DNS. The trailing dot makes the name absolute, so
  the OS search domain is never appended (`api` → `api.mycompany.local`).
- `CachingResolver`: wraps another. Many hosts share CDN names and many IPs
  share an AS, so repeated questions are answered from memory. It also
  **records** every answer, which `--save-raw` writes out.
- `ReplayResolver`: answers from a recording, with **no network**. Tests use it.

This is **dependency injection**: the scan doesn't know or care where answers
come from. It's the single most useful design choice in the project, because
it makes the tests offline, fast and repeatable.

**Strict vs default replay:** a real recording has an answer for every
question the code asked. If the code later asks something new, replay returns
ERROR and lists it in `missing` (the CLI warns). Hand-written fixtures set
`default_status: NODATA` so they only list records that exist.

## Following CNAMEs by hand (`resolve_host`)
A normal A lookup follows CNAMEs silently and only tells you the end result.
We ask for the CNAME one hop at a time, because the takeover check needs to
know **which** name in the chain doesn't exist and **which service** it
belongs to.

Guards:
- `seen` set → a **CNAME loop** (a → b → a) stops with ERROR
- `MAX_CNAME_HOPS = 8` → very long chains stop too
- Bad data from the internet must never make the tool hang.

## Concurrency
DNS lookups mostly wait on the network, so threads help even with Python's
GIL (the GIL is released while waiting on I/O). `ThreadPoolExecutor.map`
keeps results in input order, so output stays deterministic. The cache uses a
lock because several threads write to it. Two threads may ask the same
question at once, which costs one extra query and is harmless.

## Limits
- `--max-hosts` (default 1000) stops huge domains from running for hours.
  The snapshot records `truncated: true` so it isn't silently partial.
- crt.sh responses are capped at 64 MiB, and requests are retried with
  growing pauses (2 s, 4 s), because crt.sh is free and often overloaded.

## Check yourself
1. Why do `report`, `graph` and `diff` read a snapshot instead of scanning?
2. What is dependency injection here, and what did it buy you?
3. Why follow CNAMEs one hop at a time?
4. Two ways bad DNS data could hang a naive tool, and how you prevent both.
5. Why do threads speed this up despite the GIL?

## Do it yourself
Add `--nameserver 1.1.1.1` to a live scan and compare it with your default
resolver. Then add a `--timeout` option that sets `DnsPythonResolver`'s
`lifetime`.
