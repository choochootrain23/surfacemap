// Runs the browser scanner (site/scanner.js) on a fixture folder and prints
// {"snapshot": ..., "graph": ...} as JSON. tests/test_web_parity.py compares
// that with what the Python package produces for the same fixture.
//
//   node tests/web/replay.mjs tests/fixtures/acme 2026-12-07T12:00:00Z
import {readFileSync} from "node:fs";
import {join} from "node:path";
import {buildGraph, ReplayResolver, scan, parseTime} from "../../site/scanner.js";

const [dir, now] = process.argv.slice(2);
const ctEntries = JSON.parse(readFileSync(join(dir, "ct.json"), "utf8"));
const resolver = new ReplayResolver(JSON.parse(readFileSync(join(dir, "dns.json"), "utf8")));
const snapshot = await scan("acme.example", {resolver, ctEntries, now: parseTime(now)});
process.stdout.write(JSON.stringify({snapshot, graph: buildGraph(snapshot)}));
