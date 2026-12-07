# Study notes for surfacemap

These notes are for **you**, so you can explain every line of this project
in an interview. Read them in order, and run the commands as you go.

| # | File | You'll be able to explain |
|---|---|---|
| 1 | [1-sources.md](1-sources.md) | Certificate Transparency, DNS records and statuses, ASNs, and what each lookup reveals about you |
| 2 | [2-scan.md](2-scan.md) | The code path from a domain name to a snapshot: resolver interface, CNAME chains, threads |
| 3 | [3-checks.md](3-checks.md) | Subdomain takeover, and each check's signal, false positives and blind spots |
| 4 | [4-graph-and-diff.md](4-graph-and-diff.md) | The graph model, the force layout, safe HTML from untrusted data, monitoring with diff |
| 5 | [5-testing.md](5-testing.md) | Record/replay fixtures, exact-match tests, mutation checks, CI |
| 6 | [6-interview-qa.md](6-interview-qa.md) | Questions and model answers |
| 7 | [7-web.md](7-web.md) | The browser version: DNS over HTTPS, CORS, keeping two copies identical, a browser-only bug |

## How to study
1. Read a note, then the code it points at.
2. Answer the "Check yourself" questions **out loud, without looking**.
3. Do the "Do it yourself" task. Changing the code is how it becomes yours.

## Commands

```powershell
cd D:\cybersecurity-projects\06-surface-map
.venv\Scripts\activate
pytest -q
surfacemap scan acme.example --replay tests/fixtures/acme --now 2026-12-07T12:00:00Z -o out/acme.json
surfacemap scan acme.example --replay tests/fixtures/acme-week2 --now 2026-12-14T12:00:00Z -o out/acme2.json
surfacemap diff out/acme.json out/acme2.json
surfacemap graph out/acme.json -o out/acme.html
```

## The 20-second pitch
> "surfacemap shows what an attacker sees of a domain from the outside,
> without touching it. It finds hostnames in Certificate Transparency logs,
> resolves them hop by hop, and maps them to networks. It flags things like
> CNAMEs to deleted cloud resources, which are subdomain takeovers, and
> internal IPs in public DNS. It draws the result as a graph and diffs scans
> over time, so a defender hears when something new appears."

## Rules you follow (say these in interviews)
- Passive only. Active probing only on domains you own or may test.
- Never claim a resource to "prove" a takeover. Report it.
