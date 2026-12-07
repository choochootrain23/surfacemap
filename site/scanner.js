// surfacemap scanner for the browser: a port of the Python package
// (surfacemap/*.py) so the web page can scan a domain on its own.
//
// It does the same steps as `surfacemap scan`:
//   crt.sh (Certificate Transparency) -> DNS for each name -> network (ASN)
//   for each address -> checks -> snapshot -> graph
//
// DNS goes through Google Public DNS over HTTPS (dns.google/resolve), because
// a web page cannot send DNS packets itself. crt.sh and dns.google both allow
// requests from other websites (they send Access-Control-Allow-Origin: *).
//
// No DOM code in this file, so Node can import it for tests. The tests run
// this code and the Python code on the same fixtures and require identical
// snapshots (tests/test_web_parity.py).

export const VERSION = "0.1.0";
export const SCHEMA = 1;
export const MAX_CNAME_HOPS = 8;

// ---------- names (names.py) ----------

const LABEL = /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/;

export function normalize(name) {
  return String(name).trim().toLowerCase().replace(/\.+$/, "");
}

export function isHostname(name) {
  if (!name || name.length > 253) return false;
  return name.split(".").every((label) => LABEL.test(label));
}

export function inScope(name, domain) {
  return name === domain || name.endsWith("." + domain);
}

export function validateDomain(domain) {
  const d = normalize(domain);
  const labels = d.split(".");
  if (!isHostname(d) || labels.length < 2 || /^[0-9]+$/.test(labels[labels.length - 1])) {
    throw new Error(`not a valid domain name: ${JSON.stringify(domain)}`);
  }
  return d;
}

// Accepts "example.com", "https://www.example.com/path?q=1" or "user@host:8080".
export function domainFromInput(text) {
  let t = String(text).trim();
  const scheme = t.indexOf("://");
  if (scheme !== -1) t = t.slice(scheme + 3);
  t = t.split(/[/?#]/, 1)[0];
  t = t.slice(t.lastIndexOf("@") + 1);
  t = t.split(":", 1)[0];
  let host = normalize(t);
  if (host.startsWith("www.")) host = host.slice(4);
  return validateDomain(host);
}

export function sortKey(name) {
  return name.split(".").reverse();
}

export function compareNames(a, b) {
  const ka = sortKey(a), kb = sortKey(b);
  for (let i = 0; i < Math.min(ka.length, kb.length); i++) {
    if (ka[i] !== kb[i]) return ka[i] < kb[i] ? -1 : 1;
  }
  return ka.length - kb.length;
}

export function relativeLabels(name, domain) {
  if (name === domain) return [];
  return name.slice(0, -domain.length - 1).split(".");
}

export function nearestParent(name, domain, known) {
  const labels = name.split(".");
  for (let i = 1; i < labels.length; i++) {
    const candidate = labels.slice(i).join(".");
    if (candidate === domain || known.has(candidate)) return candidate;
  }
  return domain;
}

// ---------- time (timeutil.py) ----------

export function parseTime(text) {
  if (!text) return null;
  let t = String(text).trim().replace(" ", "T");
  // Text without a zone is UTC. JavaScript would read it as local time.
  if (!/(Z|[+-]\d\d:?\d\d)$/i.test(t) && t.includes("T")) t += "Z";
  const ms = Date.parse(t);
  return Number.isNaN(ms) ? null : new Date(ms);
}

export function fmtTime(date) {
  return date ? date.toISOString().replace(/\.\d{3}Z$/, "Z") : null;
}

// ---------- IP addresses (asn.py) ----------

function parseIPv4(ip) {
  const parts = ip.split(".");
  if (parts.length !== 4 || !parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255)) return null;
  return parts.map(Number);
}

function parseIPv6(ip) {
  // Returns 8 numbers (16-bit groups), or null.
  if (!/^[0-9a-f:.]+$/i.test(ip)) return null;
  let head = ip, tail = "";
  const dbl = ip.indexOf("::");
  if (dbl !== -1) {
    if (ip.indexOf("::", dbl + 1) !== -1) return null;
    head = ip.slice(0, dbl);
    tail = ip.slice(dbl + 2);
  }
  const toGroups = (part) => {
    if (part === "") return [];
    const out = [];
    for (const g of part.split(":")) {
      if (g.includes(".")) {
        const v4 = parseIPv4(g);
        if (!v4) return null;
        out.push((v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]);
      } else {
        if (!/^[0-9a-f]{1,4}$/i.test(g)) return null;
        out.push(parseInt(g, 16));
      }
    }
    return out;
  };
  const h = toGroups(head), t = toGroups(tail);
  if (!h || !t) return null;
  if (dbl === -1) return h.length === 8 ? h : null;
  const fill = 8 - h.length - t.length;
  if (fill < 1) return null;
  return [...h, ...new Array(fill).fill(0), ...t];
}

// {version, bits: array of bytes}
export function parseIp(ip) {
  const v4 = parseIPv4(ip);
  if (v4) return {version: 4, bytes: v4};
  const v6 = parseIPv6(ip);
  if (v6) return {version: 6, bytes: v6.flatMap((g) => [g >> 8, g & 255])};
  throw new Error(`not an IP address: ${ip}`);
}

function inNetwork(bytes, netBytes, prefix) {
  for (let i = 0; i < netBytes.length; i++) {
    const bits = Math.max(0, Math.min(8, prefix - i * 8));
    if (bits === 0) return true;
    const mask = (0xff << (8 - bits)) & 0xff;
    if ((bytes[i] & mask) !== (netBytes[i] & mask)) return false;
  }
  return true;
}

const INTERNAL = [
  "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
  "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10", "0.0.0.0/8",
  "::1/128", "fc00::/7", "fe80::/10",
].map((n) => {
  const [addr, prefix] = n.split("/");
  return {...parseIp(addr), prefix: Number(prefix)};
});

export function isInternal(ip) {
  const a = parseIp(ip);
  return INTERNAL.some((n) => n.version === a.version && inNetwork(a.bytes, n.bytes, n.prefix));
}

export function compareIps(x, y) {
  const a = parseIp(x), b = parseIp(y);
  if (a.version !== b.version) return a.version - b.version;
  for (let i = 0; i < a.bytes.length; i++) {
    if (a.bytes[i] !== b.bytes[i]) return a.bytes[i] - b.bytes[i];
  }
  return 0;
}

export function originQuery(ip) {
  const a = parseIp(ip);
  if (a.version === 4) return [...a.bytes].reverse().join(".") + ".origin.asn.cymru.com";
  const nibbles = a.bytes.flatMap((b) => [(b >> 4).toString(16), (b & 15).toString(16)]);
  return nibbles.reverse().join(".") + ".origin6.asn.cymru.com";
}

export function parseOrigin(txt) {
  const parts = txt.split("|").map((p) => p.trim());
  if (parts.length < 3) return null;
  const first = parts[0].split(/\s+/)[0];
  if (!/^\d+$/.test(first)) return null;
  const m = /^([0-9a-f:.]+)\/(\d{1,3})$/i.exec(parts[1]);
  if (!m) return null;
  try {
    const net = parseIp(m[1]);
    const prefixlen = Number(m[2]);
    if (prefixlen > net.bytes.length * 8) return null;
    return {asn: Number(first), prefix: parts[1], prefixlen, country: parts[2]};
  } catch {
    return null;
  }
}

export function parseAsName(txt) {
  const parts = txt.split("|");
  return parts.length >= 5 ? parts[parts.length - 1].trim() : null;
}

export async function lookupIp(resolver, ip) {
  if (isInternal(ip)) return {internal: true};
  const answer = await resolver.lookup(originQuery(ip), "TXT");
  const origins = answer.status === "NOERROR" ? answer.records.map(parseOrigin).filter(Boolean) : [];
  if (!origins.length) return {};
  // The most specific prefix wins; on a tie the first one, like Python's max().
  const best = origins.reduce((a, b) => (b.prefixlen > a.prefixlen ? b : a));
  const info = {asn: best.asn, prefix: best.prefix, country: best.country};
  const names = await resolver.lookup(`AS${best.asn}.asn.cymru.com`, "TXT");
  if (names.status === "NOERROR") {
    for (const record of names.records) {
      const name = parseAsName(record);
      if (name) { info.as_name = name; break; }
    }
  }
  return info;
}

// ---------- DNS (resolver.py) ----------

export const STATUSES = ["NOERROR", "NXDOMAIN", "NODATA", "ERROR"];

// Browsers throw "Illegal invocation" when fetch is called as a method of
// another object (resolver.fetchImpl(...)), so always call it through this.
const defaultFetch = (...args) => globalThis.fetch(...args);
const RTYPE_NUMBERS = {A: 1, NS: 2, CNAME: 5, MX: 15, TXT: 16, AAAA: 28};

export function captureKey(name, rtype) {
  return `${normalize(name)} ${rtype.toUpperCase()}`;
}

function txtData(data) {
  // TXT data may come as one or more quoted strings: "abc" "def" -> abcdef
  const quoted = data.match(/"((?:[^"\\]|\\.)*)"/g);
  if (!data.trim().startsWith('"') || !quoted) return data;
  return quoted.map((q) => q.slice(1, -1).replace(/\\(.)/g, "$1")).join("");
}

export function recordText(rtype, data) {
  if (rtype === "CNAME" || rtype === "NS") return normalize(data);
  if (rtype === "MX") return normalize(data.trim().split(/\s+/).pop() || "");
  if (rtype === "TXT") return txtData(data);
  return data;
}

// Google Public DNS over HTTPS, JSON flavour:
// https://dns.google/resolve?name=example.com&type=A
// Status 0 = NOERROR, 3 = NXDOMAIN, anything else (2 = SERVFAIL...) = ERROR.
export class DohResolver {
  constructor({endpoint = "https://dns.google/resolve", fetchImpl = defaultFetch, timeoutMs = 8000} = {}) {
    this.endpoint = endpoint;
    this.fetchImpl = fetchImpl;
    this.timeoutMs = timeoutMs;
  }

  async lookup(name, rtype) {
    const url = `${this.endpoint}?name=${encodeURIComponent(normalize(name) + ".")}&type=${rtype}`;
    const fetchImpl = this.fetchImpl; // called on its own: fetch() fails if `this` is not the window
    let body;
    try {
      const response = await fetchImpl(url, {signal: AbortSignal.timeout(this.timeoutMs)});
      if (!response.ok) return {status: "ERROR", records: []};
      body = await response.json();
    } catch {
      return {status: "ERROR", records: []};
    }
    if (body.Status === 3) return {status: "NXDOMAIN", records: []};
    if (body.Status !== 0) return {status: "ERROR", records: []};
    const wanted = RTYPE_NUMBERS[rtype];
    // An A answer for a CNAME'd name also lists the CNAMEs; keep only the type asked for.
    const records = (body.Answer || []).filter((a) => a.type === wanted).map((a) => recordText(rtype, String(a.data)));
    if (!records.length) return {status: "NODATA", records: []};
    return {status: "NOERROR", records: records.sort()};
  }
}

export class CachingResolver {
  constructor(inner) {
    this.inner = inner;
    this.cache = new Map(); // key -> Promise<Answer>, so parallel identical questions share one request
  }

  lookup(name, rtype) {
    const key = captureKey(name, rtype);
    if (!this.cache.has(key)) this.cache.set(key, this.inner.lookup(name, rtype));
    return this.cache.get(key);
  }

  get size() {
    return this.cache.size;
  }
}

export class ReplayResolver {
  constructor(capture) {
    if (capture.format !== "surfacemap-dns/1") throw new Error("not a surfacemap-dns/1 capture");
    this.answers = new Map(Object.entries(capture.answers || {}));
    this.strict = !("default_status" in capture);
    this.defaultStatus = capture.default_status || "ERROR";
    this.missing = new Set();
  }

  async lookup(name, rtype) {
    const key = captureKey(name, rtype);
    const a = this.answers.get(key);
    if (!a) {
      if (this.strict) this.missing.add(key);
      return {status: this.defaultStatus, records: []};
    }
    return {status: a.status, records: [...(a.records || [])]};
  }
}

// ---------- Certificate Transparency (ct.py) ----------

export function crtshUrl(domain) {
  return `https://crt.sh/?q=${encodeURIComponent("%." + domain)}&output=json`;
}

export async function fetchCrtsh(domain, {fetchImpl = defaultFetch, retries = 3, timeoutMs = 90000,
                                          sleep = (ms) => new Promise((r) => setTimeout(r, ms))} = {}) {
  let lastError = null;
  for (let attempt = 1; attempt <= retries; attempt++) {
    try {
      const response = await fetchImpl(crtshUrl(domain), {
        headers: {Accept: "application/json"},
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const text = await response.text();
      const data = JSON.parse(text.trim() || "[]");
      if (!Array.isArray(data)) throw new Error("expected a JSON list");
      return data;
    } catch (err) {
      lastError = err;
      if (attempt < retries) await sleep(2000 * 2 ** (attempt - 1));
    }
  }
  throw new Error(`crt.sh failed after ${retries} attempts: ${lastError && lastError.message}`);
}

export function namesFromCt(entries, domain) {
  const acc = new Map();
  for (const entry of entries) {
    if (typeof entry !== "object" || entry === null || Array.isArray(entry)) continue;
    const notBefore = parseTime(entry.not_before);
    const notAfter = parseTime(entry.not_after);
    const certKey = String(entry.serial_number || entry.id);
    const raw = new Set(String(entry.name_value || "").split(/\r\n|\n|\r/));
    raw.add(String(entry.common_name || ""));
    for (const item of raw) {
      let name = normalize(item);
      const wildcard = name.startsWith("*.");
      if (wildcard) name = name.slice(2);
      if (!isHostname(name) || !inScope(name, domain)) continue;
      if (!acc.has(name)) acc.set(name, {certs: new Set(), first_seen: null, last_expiry: null, wildcard_expiry: null});
      const rec = acc.get(name);
      rec.certs.add(certKey);
      if (notBefore && (rec.first_seen === null || notBefore < rec.first_seen)) rec.first_seen = notBefore;
      const field = wildcard ? "wildcard_expiry" : "last_expiry";
      if (notAfter && (rec[field] === null || notAfter > rec[field])) rec[field] = notAfter;
    }
  }
  const out = {};
  for (const name of [...acc.keys()].sort(compareNames)) {
    const r = acc.get(name);
    out[name] = {certs: r.certs.size, first_seen: fmtTime(r.first_seen),
                 last_expiry: fmtTime(r.last_expiry), wildcard_expiry: fmtTime(r.wildcard_expiry)};
  }
  return out;
}

// ---------- cloud service fingerprints (fingerprints.py) ----------

const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const suffixes = (...list) => new RegExp(`(^|\\.)(${list.map(escapeRe).join("|")})$`);

export const SERVICES = [
  {name: "Microsoft Azure", signal: "nxdomain", pattern: suffixes(
    "azurewebsites.net", "cloudapp.net", "cloudapp.azure.com", "trafficmanager.net",
    "blob.core.windows.net", "azure-api.net")},
  {name: "AWS Elastic Beanstalk", signal: "nxdomain", pattern: suffixes("elasticbeanstalk.com")},
  {name: "AWS S3", signal: "http", pattern: /(^|\.)s3([.-][a-z0-9-]+)*\.amazonaws\.com$/},
  {name: "GitHub Pages", signal: "http", pattern: suffixes("github.io")},
  {name: "Heroku", signal: "http", pattern: suffixes("herokuapp.com", "herokudns.com")},
  {name: "Shopify", signal: "http", pattern: suffixes("myshopify.com")},
  {name: "Fastly", signal: "http", pattern: suffixes("fastly.net")},
  {name: "Netlify", signal: "http", pattern: suffixes("netlify.app", "netlify.com")},
  {name: "Zendesk", signal: "http", pattern: suffixes("zendesk.com")},
  {name: "Ghost", signal: "http", pattern: suffixes("ghost.io")},
  {name: "Pantheon", signal: "http", pattern: suffixes("pantheonsite.io")},
  {name: "Surge", signal: "http", pattern: suffixes("surge.sh")},
];

export function matchService(chain) {
  for (const name of [...chain].reverse()) {
    for (const service of SERVICES) {
      if (service.pattern.test(name)) return {service, name};
    }
  }
  return null;
}

// ---------- checks (checks.py) ----------

export const CHECKS_DOC = {
  "SM-001": ["high", "Possible subdomain takeover"],
  "SM-002": ["medium", "Dangling CNAME"],
  "SM-003": ["info", "CNAME to a service that needs a manual takeover check"],
  "SM-004": ["low", "Sensitive-looking host is public"],
  "SM-005": ["low", "Internal address in public DNS"],
  "SM-006": ["medium", "Certificate expires soon"],
  "SM-007": ["info", "No current certificate in CT logs"],
};
export const SEVERITY_ORDER = {high: 0, medium: 1, low: 2, info: 3};
const EXPIRY_WARNING_DAYS = 14;
const SENSITIVE_TOKENS = new Set([
  "dev", "develop", "staging", "stage", "test", "testing", "uat", "qa", "sandbox",
  "old", "legacy", "backup", "bak", "tmp", "temp", "debug",
  "admin", "internal", "intranet", "corp", "vpn", "remote",
  "jenkins", "gitlab", "git", "jira", "grafana", "kibana", "prometheus",
  "phpmyadmin", "db", "database", "mysql", "redis",
]);

const finding = (id, host, title, detail) => ({id, severity: CHECKS_DOC[id][0], host, title, detail});
export const addresses = (dns) => [...(dns.a || []), ...(dns.aaaa || [])];

export function effectiveExpiry(host, hosts) {
  const candidates = [];
  const own = (hosts[host] || {}).ct || {};
  if (own.last_expiry) candidates.push(parseTime(own.last_expiry));
  const dot = host.indexOf(".");
  if (dot !== -1) {
    const parentCt = (hosts[host.slice(dot + 1)] || {}).ct || {};
    if (parentCt.wildcard_expiry) candidates.push(parseTime(parentCt.wildcard_expiry));
  }
  const valid = candidates.filter(Boolean);
  return valid.length ? new Date(Math.max(...valid.map((d) => d.getTime()))) : null;
}

function* checkCname(host, entry) {
  const dns = entry.dns;
  const chain = dns.cname || [];
  if (!chain.length) return;
  const match = matchService(chain);
  const end = chain[chain.length - 1];
  if (dns.status === "NXDOMAIN") {
    if (match && match.service.signal === "nxdomain") {
      const service = match.service.name;
      yield finding("SM-001", host, `Possible subdomain takeover (${service})`,
        `${host} is a CNAME to ${end}, which does not exist. Anyone who creates ` +
        `that ${service} resource could serve content on ${host}. Confirm, then ` +
        `delete the DNS record or reclaim the resource.`);
    } else {
      const service = match ? ` (${match.service.name})` : "";
      yield finding("SM-002", host, "Dangling CNAME",
        `${host} is a CNAME to ${end}${service}, which does not exist. If that name ` +
        `can be registered or claimed, ${host} can be taken over. Delete the ` +
        `record if it is unused.`);
    }
  } else if (match && match.service.signal === "http" && dns.status === "NOERROR") {
    const s = match.service.name;
    yield finding("SM-003", host, `CNAME to ${s}`,
      `${host} points at ${match.name}. For ${s}, an unclaimed resource only ` +
      `shows in the HTTP response, which this tool does not request. Check that ` +
      `the resource still belongs to you.`);
  }
}

function* checkName(host, entry, ctx) {
  if (entry.dns.status !== "NOERROR") return;
  const tokens = new Set();
  for (const label of relativeLabels(host, ctx.domain)) {
    for (const token of label.split(/[-_]/)) tokens.add(token.replace(/[0-9]+$/, ""));
  }
  const hits = [...tokens].filter((t) => SENSITIVE_TOKENS.has(t)).sort();
  if (hits.length) {
    yield finding("SM-004", host, "Sensitive-looking host is public",
      `The name contains ${hits.join(", ")} and resolves in public DNS. Check it ` +
      `is meant to be reachable and is not a forgotten test or admin system.`);
  }
}

function* checkInternalIp(host, entry) {
  const internal = addresses(entry.dns).filter(isInternal);
  if (internal.length) {
    yield finding("SM-005", host, "Internal address in public DNS",
      `${host} resolves to ${internal.join(", ")}. This reveals internal network ` +
      `layout to anyone; internal names belong in internal (split-horizon) DNS.`);
  }
}

function* checkCertificate(host, entry, ctx) {
  if (entry.dns.status !== "NOERROR") return;
  const expiry = effectiveExpiry(host, ctx.hosts);
  if (!expiry) return;
  const days = (expiry - ctx.now) / 86400000;
  if (days < 0) {
    yield finding("SM-007", host, "No current certificate in CT logs",
      `The newest certificate covering ${host} expired on ${fmtTime(expiry)}. The ` +
      `host may be abandoned, serving an expired certificate, or not using HTTPS.`);
  } else if (days <= EXPIRY_WARNING_DAYS) {
    const whole = Math.trunc(days);
    yield finding("SM-006", host, `Certificate expires in ${whole} day${whole !== 1 ? "s" : ""}`,
      `The newest certificate covering ${host} expires on ${fmtTime(expiry)}. ` +
      `Automated renewal usually replaces certificates about 30 days ahead, so ` +
      `renewal may be failing.`);
  }
}

const CHECKS = [checkCname, checkName, checkInternalIp, checkCertificate];

export function runChecks(snapshot) {
  const ctx = {domain: snapshot.domain, hosts: snapshot.hosts, now: parseTime(snapshot.generated_at)};
  const findings = [];
  for (const host of Object.keys(ctx.hosts).sort(compareNames)) {
    for (const check of CHECKS) findings.push(...check(host, ctx.hosts[host], ctx));
  }
  findings.sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]
    || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0) || compareNames(a.host, b.host));
  return findings;
}

export function countBySeverity(findings) {
  const counts = {high: 0, medium: 0, low: 0, info: 0};
  for (const f of findings) counts[f.severity] += 1;
  return counts;
}

// ---------- scan (scan.py) ----------

export async function resolveHost(resolver, name) {
  const chain = [];
  const seen = new Set([name]);
  let current = name;
  let hops = 0;
  for (; hops < MAX_CNAME_HOPS; hops++) {
    const answer = await resolver.lookup(current, "CNAME");
    if (answer.status === "NOERROR" && answer.records.length) {
      const target = normalize(answer.records[0]);
      if (seen.has(target)) return {status: "ERROR", error: "CNAME loop", cname: chain, a: [], aaaa: []};
      chain.push(target);
      seen.add(target);
      current = target;
      continue;
    }
    if (answer.status === "NXDOMAIN") return {status: "NXDOMAIN", cname: chain, a: [], aaaa: []};
    break;
  }
  if (hops === MAX_CNAME_HOPS) {
    return {status: "ERROR", error: `more than ${MAX_CNAME_HOPS} CNAMEs`, cname: chain, a: [], aaaa: []};
  }
  const [a, aaaa] = await Promise.all([resolver.lookup(current, "A"), resolver.lookup(current, "AAAA")]);
  const v4 = a.status === "NOERROR" ? [...a.records] : [];
  const v6 = aaaa.status === "NOERROR" ? [...aaaa.records] : [];
  let status;
  if (v4.length || v6.length) status = "NOERROR";
  else if (a.status === "NXDOMAIN" || aaaa.status === "NXDOMAIN") status = "NXDOMAIN";
  else if (a.status === "ERROR" && aaaa.status === "ERROR") status = "ERROR";
  else status = "NODATA";
  return {status, cname: chain, a: v4, aaaa: v6};
}

// Like Promise.all over items.map(fn), but at most `limit` at a time. Keeps order.
export async function mapLimit(items, limit, fn) {
  const results = new Array(items.length);
  let next = 0;
  async function worker() {
    while (next < items.length) {
      const i = next++;
      results[i] = await fn(items[i], i);
    }
  }
  await Promise.all(Array.from({length: Math.max(1, Math.min(limit, items.length))}, worker));
  return results;
}

export async function scan(domain, {resolver, ctEntries, now, lookupAsn = true, workers = 8,
                                    maxHosts = 1000, onProgress = () => {}, version = VERSION}) {
  domain = validateDomain(domain);
  const ct = namesFromCt(ctEntries || [], domain);
  let names = [...new Set([...Object.keys(ct), domain])].sort(compareNames);
  const truncated = names.length > maxHosts;
  names = names.slice(0, maxHosts);

  let done = 0;
  const dnsResults = await mapLimit(names, workers, async (n) => {
    const r = await resolveHost(resolver, n);
    onProgress({stage: "dns", done: ++done, total: names.length});
    return r;
  });
  const [ns, mx] = await Promise.all([resolver.lookup(domain, "NS"), resolver.lookup(domain, "MX")]);
  const apex = {
    ns: ns.status === "NOERROR" ? ns.records.filter(Boolean) : [],
    mx: mx.status === "NOERROR" ? mx.records.filter(Boolean) : [],
  };

  const allIps = [...new Set(dnsResults.flatMap((d) => [...d.a, ...d.aaaa]))].sort(compareIps);
  const ips = {};
  if (lookupAsn) {
    let asnDone = 0;
    const infos = await mapLimit(allIps, workers, async (ip) => {
      const info = await lookupIp(resolver, ip);
      onProgress({stage: "asn", done: ++asnDone, total: allIps.length});
      return info;
    });
    allIps.forEach((ip, i) => { ips[ip] = infos[i]; });
  } else {
    for (const ip of allIps) ips[ip] = {};
  }

  const hosts = {};
  names.forEach((n, i) => { hosts[n] = {ct: ct[n] || null, dns: dnsResults[i]}; });
  const snapshot = {
    schema: SCHEMA, tool: "surfacemap", version, domain,
    generated_at: fmtTime(now), truncated, hosts, apex, ips,
  };
  snapshot.findings = runChecks(snapshot);
  return snapshot;
}

// ---------- graph (graph.py) ----------

export const KIND_COLORS = {
  apex: "#1d4ed8", host: "#3b82f6", dead: "#9ca3af", external: "#8b5cf6",
  ip: "#10b981", "internal-ip": "#f59e0b", asn: "#475569",
};

export function networkLabel(info) {
  if (info.internal) return "internal";
  if (!("asn" in info)) return "unknown network";
  return info.as_name ? `AS${info.asn} ${info.as_name}` : `AS${info.asn}`;
}

export function buildGraph(snapshot) {
  const domain = snapshot.domain;
  const hosts = snapshot.hosts;
  const ips = snapshot.ips || {};
  const nodes = new Map();
  const edges = [];
  const seenEdges = new Set();
  const node = (id, label, kind, info) => {
    if (!nodes.has(id)) nodes.set(id, {id, label, kind, info: info || [], findings: []});
    return nodes.get(id);
  };
  const edge = (source, target, kind) => {
    const key = JSON.stringify([source, target, kind]);
    if (!seenEdges.has(key)) { seenEdges.add(key); edges.push({source, target, kind}); }
  };
  const findingsByHost = {};
  for (const f of snapshot.findings || []) {
    (findingsByHost[f.host] = findingsByHost[f.host] || []).push(
      {id: f.id, severity: f.severity, title: f.title, detail: f.detail});
  }

  const ordered = Object.keys(hosts).sort(compareNames);
  const known = new Set(ordered);
  for (const host of ordered) {
    const dns = hosts[host].dns;
    const ct = hosts[host].ct || null;
    const kind = host === domain ? "apex" : dns.status === "NOERROR" ? "host" : "dead";
    const info = [`DNS: ${dns.status}`];
    if (ct) {
      info.push(`Certificates in CT logs: ${ct.certs}`);
      if (ct.first_seen) info.push(`First certificate: ${ct.first_seen}`);
    }
    node("dns:" + host, host, kind, info).findings = findingsByHost[host] || [];
  }
  for (const host of ordered) {
    const dns = hosts[host].dns;
    if (host !== domain) edge("dns:" + nearestParent(host, domain, known), "dns:" + host, "sub");
    let prev = "dns:" + host;
    for (const target of dns.cname || []) {
      node("dns:" + target, target, "external", ["CNAME target"]);
      edge(prev, "dns:" + target, "cname");
      prev = "dns:" + target;
    }
    if (dns.status === "NXDOMAIN" && (dns.cname || []).length) {
      const end = nodes.get(prev);
      end.kind = "dead";
      end.info = ["CNAME target that does not exist"];
    }
    for (const rtype of ["a", "aaaa"]) {
      for (const ip of dns[rtype] || []) {
        const info = ips[ip] || {};
        node("ip:" + ip, ip, isInternal(ip) ? "internal-ip" : "ip",
          [`Network: ${networkLabel(info)}`, ...(info.prefix ? [`Prefix: ${info.prefix}`] : [])]);
        edge(prev, "ip:" + ip, rtype);
      }
    }
  }
  for (const [ip, info] of Object.entries(ips)) {
    if ("asn" in info) {
      const asId = `as:${info.asn}`;
      node(asId, networkLabel(info), "asn", [`Country: ${info.country || "?"}`]);
      edge("ip:" + ip, asId, "asn");
    }
  }
  const apex = snapshot.apex || {};
  for (const [rtype, label] of [["ns", "Name server"], ["mx", "Mail server"]]) {
    for (const name of apex[rtype] || []) {
      node("dns:" + name, name, "external", [`${label} for ${domain}`]);
      edge("dns:" + domain, "dns:" + name, rtype);
    }
  }
  return {nodes: [...nodes.values()], edges};
}

// The object surfacemapRender() in graph-view.js expects.
export function viewData(snapshot) {
  const graph = buildGraph(snapshot);
  return {
    nodes: graph.nodes, edges: graph.edges, colors: KIND_COLORS,
    findings: (snapshot.findings || []).map((f) => ({id: f.id, severity: f.severity, host: f.host, title: f.title})),
  };
}
