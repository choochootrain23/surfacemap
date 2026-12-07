// The scanner page: reads the form, runs the scan in the browser with
// scanner.js, and draws the result with graph-view.js (surfacemapRender).
import {
  CachingResolver, countBySeverity, DohResolver, domainFromInput, fetchCrtsh, fmtTime, scan, viewData,
} from "./scanner.js";

const MAX_HOSTS = 300;
const $ = (id) => document.getElementById(id);
const form = $("scan-form"), input = $("domain"), status = $("status");
const buttons = [$("scan-button"), $("demo-button")];
let current = null;

function setStatus(text, isError = false) {
  status.textContent = text;
  status.classList.toggle("error", isError);
}

function setBusy(busy) {
  for (const b of buttons) b.disabled = busy;
}

function show(snapshot) {
  current = snapshot;
  $("intro").hidden = true;
  $("results").hidden = false;
  $("download-button").hidden = false;
  const counts = countBySeverity(snapshot.findings);
  const hosts = Object.values(snapshot.hosts);
  const live = hosts.filter((h) => h.dns.status === "NOERROR").length;
  const found = Object.entries(counts).filter(([, n]) => n).map(([s, n]) => `${n} ${s}`).join(", ") || "none";
  $("summary").textContent =
    `${snapshot.domain}: ${hosts.length} names, ${live} resolve, ${Object.keys(snapshot.ips).length} addresses. ` +
    `Findings: ${found}. Scanned ${snapshot.generated_at}.` +
    (snapshot.truncated ? ` Only the first ${MAX_HOSTS} names were scanned.` : "");
  document.title = `surfacemap: ${snapshot.domain}`;
  surfacemapRender(viewData(snapshot)); // eslint-disable-line no-undef -- defined by graph-view.js
}

async function runScan(text) {
  let domain;
  try {
    domain = domainFromInput(text);
  } catch {
    setStatus("That doesn't look like a domain. Try something like example.com.", true);
    return;
  }
  input.value = domain;
  history.replaceState(null, "", `?d=${encodeURIComponent(domain)}`);
  setBusy(true);
  const started = Date.now();
  try {
    setStatus(`Asking crt.sh for ${domain}'s certificates. This can take up to a minute...`);
    const ctEntries = await fetchCrtsh(domain);
    setStatus(`Found ${ctEntries.length} certificate log entries. Looking up names in DNS...`);
    const snapshot = await scan(domain, {
      resolver: new CachingResolver(new DohResolver()),
      ctEntries, now: new Date(), maxHosts: MAX_HOSTS, workers: 8,
      onProgress: ({stage, done, total}) => setStatus(stage === "dns"
        ? `Looking up names in DNS: ${done} of ${total}...`
        : `Finding which network owns each address: ${done} of ${total}...`),
    });
    show(snapshot);
    setStatus(`Done in ${Math.round((Date.now() - started) / 1000)} s. Click a node or a finding for details.`);
  } catch (err) {
    setStatus(`Scan failed: ${err.message}. crt.sh is often busy, so try again in a minute, or look at the demo data.`, true);
  } finally {
    setBusy(false);
  }
}

async function showDemo() {
  setBusy(true);
  try {
    const response = await fetch("demo.json");
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    show(await response.json());
    setStatus("Demo data for the made-up domain acme.example. Every kind of finding appears once.");
  } catch (err) {
    setStatus(`Couldn't load the demo: ${err.message}`, true);
  } finally {
    setBusy(false);
  }
}

function download() {
  if (!current) return;
  const blob = new Blob([JSON.stringify(current, null, 1) + "\n"], {type: "application/json"});
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `${current.domain}_${fmtTime(new Date()).replace(/[-:]/g, "")}.json`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  setStatus("Snapshot saved. The command-line tool can read it: surfacemap report / graph / diff.");
}

form.addEventListener("submit", (ev) => { ev.preventDefault(); runScan(input.value); });
$("demo-button").addEventListener("click", showDemo);
$("download-button").addEventListener("click", download);

// A link like ?d=example.com starts a scan straight away.
const fromUrl = new URLSearchParams(location.search).get("d");
if (fromUrl) {
  input.value = fromUrl;
  runScan(fromUrl);
}
