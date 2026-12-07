// Unit tests for the browser scanner. Run with: node --test tests/web/scanner.test.mjs
import assert from "node:assert/strict";
import {test} from "node:test";
import {
  compareIps, domainFromInput, DohResolver, fetchCrtsh, isInternal, mapLimit,
  matchService, originQuery, parseTime, recordText, CachingResolver,
} from "../../site/scanner.js";

test("website addresses become domains", () => {
  assert.equal(domainFromInput("https://www.Example.com/path?q=1#top"), "example.com");
  assert.equal(domainFromInput("http://user:pw@shop.example.com:8080/"), "shop.example.com");
  for (const bad of ["https://", "http://192.0.2.1/", "not a site", "%.x.com"]) {
    assert.throws(() => domainFromInput(bad));
  }
});

test("times without a zone are UTC, not local time", () => {
  assert.equal(parseTime("2026-11-03T00:00:00").toISOString(), "2026-11-03T00:00:00.000Z");
  assert.equal(parseTime("garbage"), null);
});

test("internal addresses and IP ordering", () => {
  assert.equal(isInternal("10.1.2.3"), true);
  assert.equal(isInternal("172.32.0.1"), false);
  assert.equal(isInternal("fd00::1"), true);
  assert.equal(isInternal("192.0.2.1"), false);
  const ips = ["2001:db8::10", "198.51.100.10", "10.20.0.5", "192.0.2.50", "::ffff:192.0.2.1"];
  assert.deepEqual(ips.sort(compareIps), ["10.20.0.5", "192.0.2.50", "198.51.100.10", "::ffff:192.0.2.1", "2001:db8::10"]);
});

test("Team Cymru query names", () => {
  assert.equal(originQuery("198.51.100.10"), "10.100.51.198.origin.asn.cymru.com");
  const v6 = originQuery("2001:db8::10");
  assert.ok(v6.startsWith("0.1.0.0.0.0.0.0."));
  assert.ok(v6.endsWith(".8.b.d.0.1.0.0.2.origin6.asn.cymru.com"));
});

test("service matching needs a label boundary", () => {
  assert.equal(matchService(["x.azurewebsites.net"]).service.name, "Microsoft Azure");
  assert.equal(matchService(["evilazurewebsites.net"]), null);
});

test("DNS record text", () => {
  assert.equal(recordText("MX", "10 Mx.Example."), "mx.example");
  assert.equal(recordText("MX", "0 ."), "");
  assert.equal(recordText("TXT", '"64500 | 198.51.100.0/24 " "| US"'), "64500 | 198.51.100.0/24 | US");
  assert.equal(recordText("TXT", "13335 | 104.20.16.0/20 | US"), "13335 | 104.20.16.0/20 | US");
});

const jsonResponse = (body) => ({ok: true, json: async () => body, text: async () => JSON.stringify(body)});

test("DNS over HTTPS answers map to statuses", async () => {
  const replies = {
    "www.example.com.|A": {Status: 0, Answer: [
      {type: 5, data: "cdn.example."}, {type: 1, data: "192.0.2.2"}, {type: 1, data: "192.0.2.1"}]},
    "gone.example.|A": {Status: 3},
    "mail.example.|AAAA": {Status: 0},
    "broken.example.|A": {Status: 2},
  };
  const fetchImpl = async (url) => {
    const u = new URL(url);
    return jsonResponse(replies[`${u.searchParams.get("name")}|${u.searchParams.get("type")}`] || {Status: 0});
  };
  const r = new DohResolver({fetchImpl});
  assert.deepEqual(await r.lookup("WWW.example.com", "A"), {status: "NOERROR", records: ["192.0.2.1", "192.0.2.2"]});
  assert.equal((await r.lookup("gone.example", "A")).status, "NXDOMAIN");
  assert.equal((await r.lookup("mail.example", "AAAA")).status, "NODATA");
  assert.equal((await r.lookup("broken.example", "A")).status, "ERROR");
  const failing = new DohResolver({fetchImpl: async () => { throw new Error("offline"); }});
  assert.equal((await failing.lookup("x.example", "A")).status, "ERROR");
});

test("the cache asks once, even for parallel questions", async () => {
  let calls = 0;
  const cache = new CachingResolver({lookup: async () => { calls++; return {status: "NODATA", records: []}; }});
  await Promise.all([cache.lookup("a.example", "A"), cache.lookup("A.example.", "a"), cache.lookup("a.example", "A")]);
  assert.equal(calls, 1);
});

test("crt.sh is retried, then gives up", async () => {
  let calls = 0;
  const sleeps = [];
  const data = await fetchCrtsh("acme.example", {
    sleep: async (ms) => sleeps.push(ms),
    fetchImpl: async () => (++calls < 3 ? {ok: false, status: 502} : jsonResponse([{id: 1}])),
  });
  assert.deepEqual(data, [{id: 1}]);
  assert.deepEqual(sleeps, [2000, 4000]);
  await assert.rejects(fetchCrtsh("acme.example", {
    retries: 2, sleep: async () => {}, fetchImpl: async () => ({ok: true, text: async () => "<html>busy</html>"}),
  }), /after 2 attempts/);
});

test("mapLimit keeps order and the limit", async () => {
  let running = 0, peak = 0;
  const out = await mapLimit([5, 1, 3, 2], 2, async (x) => {
    running++; peak = Math.max(peak, running);
    await new Promise((r) => setTimeout(r, x));
    running--;
    return x * 10;
  });
  assert.deepEqual(out, [50, 10, 30, 20]);
  assert.equal(peak, 2);
});

test("fetch is never called as a method (browsers reject that)", async () => {
  // Like a browser's fetch: fails unless `this` is undefined or the global object.
  const realFetch = globalThis.fetch;
  globalThis.fetch = function (url) {
    if (this !== undefined && this !== globalThis) throw new TypeError("Illegal invocation");
    return Promise.resolve(jsonResponse(String(url).includes("crt.sh") ? [] : {Status: 0}));
  };
  try {
    assert.equal((await new DohResolver().lookup("a.example", "A")).status, "NODATA");
    assert.deepEqual(await fetchCrtsh("a.example", {sleep: async () => {}}), []);
  } finally {
    globalThis.fetch = realFetch;
  }
});
