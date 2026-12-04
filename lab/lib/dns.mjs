// Simulates the Egress Guard DNS filter: which of the lab's hostnames would it refuse to resolve? It reads the
// filter's own cached block lists. Domain lists block a name and everything under it; ".exact" lists (CNAME
// cloaking) block only the exact name.
import fs from "node:fs";
import path from "node:path";

const WILDCARD = ["hagezi-pro.plus.txt"], EXACT = ["adguard-cname-trackers.exact", "adguard-cname-ads.exact"];

const parents = (host) => host.split(".").map((_, i, parts) => parts.slice(i).join(".")).filter((name) => name.includes("."));

/** Returns the subset of `hosts` the DNS filter blocks, or null when its lists are not on this machine. */
export function dnsBlocked(hosts, feedsDir) {
  const dir = path.join(feedsDir, "blocklists");
  if (!WILDCARD.every((f) => fs.existsSync(path.join(dir, f)))) return null;
  const wanted = new Set(hosts.flatMap(parents)), wild = new Set(), exact = new Set();
  const scan = (file, into) => {
    if (!fs.existsSync(file)) return;
    for (const line of fs.readFileSync(file, "utf8").split("\n")) if (wanted.has(line.trim())) into.add(line.trim());
  };
  for (const f of WILDCARD) scan(path.join(dir, f), wild);
  for (const f of EXACT) scan(path.join(dir, f), exact);
  return hosts.filter((host) => exact.has(host) || parents(host).some((name) => wild.has(name)));
}
