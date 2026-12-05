// Which network layers stood in front of Chrome while a page was measured: this Mac's DNS filter, the system proxy and
// the VPN with its own blockers. A number measured with one set of layers does not carry to another, so every load of
// the real-sites study records them. Only on/off states are kept: no addresses, relays or accounts.
import dns from "node:dns/promises";
import {execFile} from "node:child_process";

const NOWHERE = /^(?:127\.\d+\.\d+\.\d+|0\.0\.0\.0|::1?)$/;
// A name every blocklist carries, and one none does.
const CANARY = "doubleclick.net", CONTROL = "example.com";
const FRESH_MS = 30000;

const run = (file, args) => new Promise((resolve) => execFile(file, args, {timeout: 5000}, (error, out) => resolve(error ? null : String(out))));

async function resolved(host, lookup) {
  try { const found = await lookup(host, {all: true}); return found.length && !found.every((a) => NOWHERE.test(a.address)) ? "address" : "nowhere"; }
  catch (error) { return /ENOTFOUND|ENODATA/.test(error.code || "") ? "nowhere" : "failed"; }
}

/** {dnsFilter, systemProxy, vpn, vpnBlockers}: "on", "off" or "unknown" each. */
export async function readLayers({lookup = dns.lookup, exec = run} = {}) {
  const [control, canary, proxy, vpn, blockers] = await Promise.all([resolved(CONTROL, lookup), resolved(CANARY, lookup),
    exec("/usr/sbin/scutil", ["--proxy"]), exec("mullvad", ["status"]), exec("mullvad", ["dns", "get"])]);
  return {
    dnsFilter: control !== "address" || canary === "failed" ? "unknown" : canary === "nowhere" ? "on" : "off",
    systemProxy: proxy === null ? "unknown" : /HTTPS?Enable\s*:\s*1/.test(proxy) ? "on" : "off",
    vpn: vpn === null ? "unknown" : /^\s*Connected\b/m.test(vpn) ? "on" : "off",
    vpnBlockers: blockers === null ? "unknown" : /Block (?:ads|trackers|malware)\s*:\s*true/i.test(blockers) ? "on" : "off",
  };
}

let last = null, at = 0;
/** readLayers, read at most twice a minute. */
export async function layerState() {
  if (!last || Date.now() - at > FRESH_MS) { at = Date.now(); last = readLayers(); }
  return last;
}

const NAMES = {dnsFilter: "DNS filter", systemProxy: "system proxy", vpn: "VPN", vpnBlockers: "VPN's own blockers"};
/** The states a record's loads ran under, most loads first: [{state, loads}]. A load recorded before layers were is
 *  "not recorded". */
export function layersOf(record) {
  const seen = new Map();
  for (const site of record.sites) for (const config of Object.values(site.configs)) {
    const state = config.layers ? Object.entries(NAMES).map(([k, label]) => `${label} ${config.layers[k] || "unknown"}`).join(", ") : "not recorded";
    seen.set(state, (seen.get(state) || 0) + 1);
  }
  return [...seen].map(([state, loads]) => ({state, loads})).sort((a, b) => b.loads - a.loads);
}
