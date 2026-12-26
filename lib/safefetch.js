// Fetches attacker-controlled URLs without letting them reach private networks.
import http from "node:http";
import https from "node:https";
import dns from "node:dns";
import net from "node:net";

const blocked = new net.BlockList();
for (const [ip, bits] of [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16],
  ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15], ["224.0.0.0", 3],
]) blocked.addSubnet(ip, bits, "ipv4");
for (const [ip, bits] of [["::", 127], ["fc00::", 7], ["fe80::", 10], ["ff00::", 8], ["64:ff9b::", 96], ["2002::", 16]])
  blocked.addSubnet(ip, bits, "ipv6");

export function isPublicAddress(address) {
  const family = net.isIP(address);
  if (!family) return false;
  return !blocked.check(address, family === 4 ? "ipv4" : "ipv6");
}

// Validation happens inside the socket's own lookup, so DNS rebinding cannot swap the address.
function guardedLookup(hostname, options, callback) {
  dns.lookup(hostname, { ...options, all: true }, (error, addresses) => {
    if (error) return callback(error);
    if (!addresses.length || addresses.some((a) => !isPublicAddress(a.address)))
      return callback(new Error("blocked: private address"));
    if (options.all) return callback(null, addresses);
    callback(null, addresses[0].address, addresses[0].family);
  });
}

export function assertSafeUrl(raw) {
  const url = new URL(raw);
  if (url.protocol !== "http:" && url.protocol !== "https:") throw new Error("blocked: only http(s)");
  if (url.port && !["80", "443"].includes(url.port)) throw new Error("blocked: unusual port");
  const host = url.hostname.replace(/^\[|\]$/g, "");
  if (net.isIP(host) && !isPublicAddress(host)) throw new Error("blocked: private address");
  return url;
}

function getOnce(url, { timeout, maxBytes }) {
  return new Promise((resolve, reject) => {
    const client = url.protocol === "https:" ? https : http;
    const req = client.request(url, {
      method: "GET",
      lookup: guardedLookup,
      signal: AbortSignal.timeout(timeout),
      headers: { "user-agent": "Mozilla/5.0 (compatible; LinkSleuth/1.0)", accept: "text/html,*/*;q=0.5" },
    }, (res) => {
      const chunks = [];
      let size = 0;
      const done = () => resolve({
        status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString("utf8"),
      });
      res.on("data", (chunk) => {
        chunks.push(chunk);
        size += chunk.length;
        if (size >= maxBytes) { done(); res.destroy(); }
      });
      res.on("end", done);
      res.on("error", reject);
    });
    req.on("error", reject);
    req.end();
  });
}

export async function followRedirects(raw, { maxHops = 6, timeout = 6000, maxBytes = 300_000 } = {}) {
  const chain = [];
  let url = assertSafeUrl(raw);
  for (let hop = 0; hop <= maxHops; hop++) {
    const res = await getOnce(url, { timeout, maxBytes });
    chain.push({ url: url.href, status: res.status });
    const location = res.headers.location;
    if (res.status >= 300 && res.status < 400 && location) {
      url = assertSafeUrl(new URL(location, url).href);
      continue;
    }
    return { chain, finalUrl: url.href, status: res.status, body: res.body };
  }
  throw new Error("too many redirects");
}
