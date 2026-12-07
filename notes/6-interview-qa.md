# 6 · Interview questions on surfacemap

Cover the answer, say yours out loud, then compare.

**Q: Walk me through it in 30 seconds.**
> It maps a domain's external attack surface passively. It finds hostnames in
> Certificate Transparency logs, resolves them hop by hop and maps each IP to
> its network. It flags takeovers, dangling records, internal IPs in public
> DNS and expiring certificates. It draws a graph and diffs scans over time
> for monitoring.

**Q: Why CT instead of brute-forcing subdomains?**
> It's passive: I send nothing to the target, so it's fine on any domain and
> invisible to them. It also finds real names, not guesses. The trade-off is
> that names that never had a public certificate are missed. Brute force
> would find some of those, but it's active and noisy.

**Q: Explain subdomain takeover.**
> A DNS record points at a cloud resource that was deleted. The cloud name is
> first come, first served, so an attacker re-creates it and serves content on
> the victim's domain. That enables phishing and cookie theft for the parent
> domain. I detect the DNS-visible kind: the chain ends NXDOMAIN at a service
> like Azure. For services like S3 the sign is only in HTTP, so I flag those
> for manual checking instead of guessing.

**Q: How do you avoid false positives on takeover?**
> Three ways. Only NXDOMAIN counts, never a timeout or SERVFAIL. Fingerprints
> match on a label boundary. And I say "possible" and tell people to confirm,
> because provider rules change.

**Q: Hardest bug or design decision?**
> Good candidates: making the resolver injectable so tests run offline from
> recordings; the wildcard-covers-one-level rule; or the null MX that only real
> data showed me.

**Q: How is the HTML report safe?**
> The data is attacker-influenced. AS names are free text. It's embedded as
> escaped JSON in a non-executing script tag and inserted with textContent,
> and a CSP pins the page's own script and style by hash with
> `default-src 'none'`. I have tests that push XSS payloads through it.

**Q: Scale it to 10,000 domains.**
> crt.sh would be the bottleneck and isn't meant for bulk use. I'd consume CT
> logs directly (certstream-style) or use a CT dataset. I'd also run my own
> recursive resolver with rate limits, store snapshots in a database keyed
> by domain and date, and diff incrementally. The O(n²) graph layout would
> need Barnes–Hut, or only drawing one domain at a time.

**Q: What does a scan reveal about you?**
> crt.sh learns my interest in the domain, my resolver sees every name, and
> Team Cymru sees the public IPs. I never send internal IPs, and there's
> `--no-asn`. For sensitive work I'd use a separate resolver and network.

**Q: How would Jane Street use this defensively?**
> Run it nightly on its own domains and alert on the diff: new hosts nobody
> registered with security, hosts moving to unknown providers, and any new
> takeover finding. CT monitoring also catches certificates issued for your
> domain that you didn't request.

**Q: Ethics?**
> Passive is fine on anything. Active only with permission. Never claim a
> resource to prove a takeover; report it through the owner's security
> contact.

**Q: Another month?**
> Optional HTTP fingerprints for my own domains only, a real-capture
> fixture, a scheduled GitHub Actions monitor that opens an issue on change,
> and WHOIS checks so SM-002 can tell whether a dangling target's domain can
> be registered.

**Q: How does the website version work without a server?**
> GitHub Pages only serves files, so the scan runs in the visitor's browser.
> DNS goes over HTTPS to Google's JSON API, because a page can't send DNS
> packets. That only works because crt.sh and dns.google send CORS headers;
> I checked that before writing any code. The logic is a JavaScript port, and a
> parity test runs both versions on the same data and requires identical output.

**Q: Tell me about a bug your tests missed.**
> The browser version passed every Node test but failed every DNS lookup in a
> real browser. I'd stored fetch on an object and called it as a method;
> browsers throw "Illegal invocation" for that and Node doesn't. I fixed it and
> added a test with a fake fetch that behaves like the browser's.

## Questions to ask them
- How do you track your external attack surface today, and who owns a new subdomain?
- How fast does a CT alert for one of your domains reach someone?
