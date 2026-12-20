'use strict';
// The ONE guard for outbound HTTP the product makes on a user's behalf.
//
// The rule: a URL a user can type must never be able to reach the host's own
// network. Cloud metadata (169.254.169.254), the compose sidecars, the database
// container, a neighbouring tenant's internal service — all of it sits behind
// addresses that a `fetch()` will happily connect to unless something refuses
// first. On a multi-tenant instance that is a tenant-boundary crossing; on a
// self-hosted one it is still the difference between "posts to my endpoint" and
// "reads my metadata service".
//
// Two properties do the actual work, and BOTH are needed:
//
//   1. Resolve the host and refuse private space. Checking the literal string
//      is not enough — `http://internal.attacker.com` can resolve to 127.0.0.1.
//   2. Follow redirects MANUALLY and re-check every hop. `fetch` follows 3xx by
//      itself, so a public URL that 302s to 169.254.169.254 walks straight past
//      a guard applied only to the URL the user typed.
//
//   3. Connect to the address that was CHECKED. Resolving a name, approving the
//      answer and then handing the NAME to something that resolves it again is
//      two questions, and a hostile DNS server answers them differently (a
//      rebinding attack: public the first time, 127.0.0.1 the second). This
//      used to be listed here as a known and accepted limit, on the grounds
//      that `fetch` does not expose the connection. `node:http` does: the
//      `lookup` option IS the resolution the socket uses, so `guardedLookup`
//      checks every address in the very answer the connection is made from,
//      and there is no second question left to answer differently.
//
// One escape hatch, and it is edition-gated: a self-hoster whose webhook
// receiver genuinely lives on the LAN has no tenant boundary to cross — the
// "attacker" would be the admin themselves — and refusing them would break a
// legitimate setup on upgrade with no way back. `OPSCAT_ALLOW_PRIVATE_TARGETS=1`
// lifts the address check for outbound webhooks, and it is IGNORED in the cloud
// edition, where the boundary is real. It is also what lets a hermetic test
// drive delivery against a loopback stub.
const net = require('net');
const dns = require('dns');
const http = require('http');
const https = require('https');
const zlib = require('zlib');

// Read lazily: edition.js pulls in plans.js -> db.js, and this module is
// required from engines that db.js does not depend on. A getter keeps the
// import graph acyclic and lets a test flip the env var.
function privateTargetsAllowed() {
  if (process.env.OPSCAT_ALLOW_PRIVATE_TARGETS !== '1') return false;
  return require('../edition').isCommunity();
}

const DEFAULT_TIMEOUT_MS = 10000;
const DEFAULT_MAX_REDIRECTS = 3;
const DEFAULT_MAX_BODY_BYTES = 256 * 1024;

/* ---- which addresses are not the public internet ----
 *
 * Decided on NUMBERS, never on the spelling. The version this replaces compared
 * strings — `startsWith('::ffff:')`, then a dotted quad after it — and the URL
 * parser normalises `http://[::ffff:127.0.0.1]/` to `[::ffff:7f00:1]`, which is
 * the same loopback address in a spelling that check had never heard of. Every
 * caller inherited that: one bracketed literal reached the host's own services
 * through a guard that looked complete.
 *
 * The lists are the IANA special-purpose registries. What matters about them is
 * what they would otherwise let through, so the non-obvious entries say why.
 *
 * The DOCUMENTATION ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24,
 * 2001:db8::/32) are deliberately absent. They route nowhere, so a request to
 * one reaches nothing of ours — and they are what every harness uses as "a
 * public address that belongs to nobody", which is the property that keeps
 * those harnesses off the network.
 */
const V4_NOT_PUBLIC = [
  ['0.0.0.0', 8],        // "this network" — 0.0.0.0 connects to localhost on Linux
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],    // carrier-grade NAT; also where some clouds put internal services
  ['127.0.0.0', 8],
  ['169.254.0.0', 16],   // link-local, incl. the metadata service
  ['172.16.0.0', 12],
  ['192.0.0.0', 24],     // IETF protocol assignments
  ['192.88.99.0', 24],   // 6to4 relay anycast
  ['192.168.0.0', 16],
  ['198.18.0.0', 15],    // benchmarking — routed inside more than one provider's network
  ['224.0.0.0', 4],      // multicast
  ['240.0.0.0', 4],      // reserved, incl. the broadcast address
].map(([base, bits]) => ({ base: v4ToInt(base), mask: bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0 }));

function v4ToInt(ip) {
  const p = ip.split('.').map(Number);
  return (((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3]) >>> 0;
}
const v4NotPublic = (n) => V4_NOT_PUBLIC.some((b) => ((n & b.mask) >>> 0) === b.base);

/** An IPv6 address as its eight 16-bit groups, or null. Any spelling. */
function v6Groups(ip) {
  let s = ip.toLowerCase();
  const zone = s.indexOf('%');            // fe80::1%eth0
  if (zone >= 0) s = s.slice(0, zone);
  const tailAt = s.lastIndexOf(':') + 1;  // ::ffff:127.0.0.1 — a dotted tail is two groups
  if (s.slice(tailAt).includes('.')) {
    if (!net.isIPv4(s.slice(tailAt))) return null;
    const n = v4ToInt(s.slice(tailAt));
    s = `${s.slice(0, tailAt)}${(n >>> 16).toString(16)}:${(n & 0xffff).toString(16)}`;
  }
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':') : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const fill = halves.length === 2 ? 8 - head.length - tail.length : 0;
  if (fill < 0) return null;
  const groups = [...head, ...new Array(fill).fill('0'), ...tail].map((g) => parseInt(g, 16));
  return groups.length === 8 && groups.every((g) => g >= 0 && g <= 0xffff) ? groups : null;
}

function v6NotPublic(g) {
  const v4At = (i) => ((g[i] << 16) >>> 0) + g[i + 1];
  const zeroTo = (n) => g.slice(0, n).every((x) => x === 0);
  // An IPv4 address in an IPv6 costume is judged as the IPv4 address it is.
  if (zeroTo(5) && g[5] === 0xffff) return v4NotPublic(v4At(6));        // ::ffff:a.b.c.d (mapped)
  if (zeroTo(6)) return true;                                           // ::, ::1, ::a.b.c.d
  if (g[0] === 0x64 && g[1] === 0xff9b && g.slice(2, 6).every((x) => x === 0)) {
    return v4NotPublic(v4At(6));                                        // 64:ff9b::/96 (NAT64)
  }
  if (g[0] === 0x2002) return v4NotPublic(v4At(1));                     // 2002::/16 (6to4)
  // Global unicast is 2000::/3. Everything outside it — unique-local, link-local,
  // site-local, multicast, the local NAT64 prefix, the discard prefix, and space
  // nobody has assigned — is not the public internet by definition.
  if ((g[0] & 0xe000) !== 0x2000) return true;
  if (g[0] === 0x2001 && g[1] < 0x200) return true;                     // 2001::/23, incl. Teredo
  return false;
}

/**
 * True for anything that is not a public unicast address — and for anything that
 * is not an address at all. A guard that answers "not private" to a string it
 * could not parse has approved it.
 */
function isPrivateAddress(ip) {
  if (typeof ip !== 'string') return true;
  if (net.isIPv4(ip)) return v4NotPublic(v4ToInt(ip));
  if (net.isIPv6(ip)) {
    const groups = v6Groups(ip);
    return !groups || v6NotPublic(groups);
  }
  return true;
}

const REFUSED = 'target resolves to a private address';

// Throws unless `host` (a literal IP or a name) lands on public addresses —
// EVERY address the name resolves to, not the first: a name with one public and
// one loopback record passes a first-answer check and then connects to whichever
// the socket happens to try.
// `allowPrivate` is only ever passed by safeFetch, and only when the escape
// hatch above applies — synthetic checks and vendor feeds are never exempt.
async function assertPublicHost(host, allowPrivate = false) {
  if (allowPrivate) return;
  if (net.isIP(host)) {
    if (isPrivateAddress(host)) throw new Error(REFUSED);
    return;
  }
  const list = await dns.promises.lookup(host, { all: true });
  if (!list.length || list.some((a) => isPrivateAddress(a.address))) throw new Error(REFUSED);
}

/**
 * The addresses a probe may be pointed at: `host` resolved once, every answer
 * public. For the probers that hand the target to another program (`ping`,
 * `traceroute`) or another library (net-snmp) — they are given the ADDRESS, so
 * the name is not resolved a second time by something that checks nothing.
 * @returns {Promise<Array<{address: string, family: number}>>}
 */
async function resolvePublic(host, allowPrivate = false) {
  if (net.isIP(host)) {
    if (!allowPrivate && isPrivateAddress(host)) throw new Error(REFUSED);
    return [{ address: host, family: net.isIPv6(host) ? 6 : 4 }];
  }
  const list = await dns.promises.lookup(host, { all: true });
  if (!list.length) throw new Error('target does not resolve');
  if (!allowPrivate && list.some((a) => isPrivateAddress(a.address))) throw new Error(REFUSED);
  return list;
}

/**
 * A `lookup` for `net.connect` / `tls.connect` / `http.request` that refuses a
 * private answer. Pass it wherever a socket is opened to a host a user named:
 * the check then runs on the answer the connection is made from. Node does not
 * call `lookup` for a literal address, so a literal still needs
 * `assertPublicHost` first.
 */
function guardedLookup(allowPrivate = false) {
  return (hostname, options, callback) => {
    const cb = typeof options === 'function' ? options : callback;
    const opts = typeof options === 'object' && options ? options : {};
    dns.lookup(hostname, { ...opts, all: true }, (err, list) => {
      if (err) return cb(err);
      if (!list.length) return cb(Object.assign(new Error(`getaddrinfo ENOTFOUND ${hostname}`), { code: 'ENOTFOUND' }));
      if (!allowPrivate && list.some((a) => isPrivateAddress(a.address))) return cb(new Error(REFUSED));
      if (opts.all) return cb(null, list);
      return cb(null, list[0].address, list[0].family);
    });
  };
}

const DECODERS = {
  gzip: () => zlib.createGunzip(), 'x-gzip': () => zlib.createGunzip(),
  deflate: () => zlib.createInflate(), br: () => zlib.createBrotliDecompress(),
};

/**
 * ONE request, no redirect following, on a connection whose address was checked.
 * Resolves `{status, headers, body, text}` once the headers and (a bounded part of)
 * the body are in; rejects on a connection error or the timeout.
 *
 *   maxBodyBytes   how much of the body is KEPT (decoded)
 *   maxDrainBytes  how much is read before the socket is dropped. A caller that
 *                  measures a download keeps reading past what it keeps; nobody
 *                  reads without limit — the body used to be buffered whole
 *                  before the cap was applied to it.
 */
function request(rawUrl, {
  method = 'GET', headers = {}, body,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  maxBodyBytes = DEFAULT_MAX_BODY_BYTES,
  maxDrainBytes = maxBodyBytes,
  allowPrivate = false,
} = {}) {
  const url = new URL(rawUrl);
  const mod = url.protocol === 'https:' ? https : http;
  // What `fetch` sent by default, so a receiver sees the request it always saw.
  const sent = { accept: '*/*', 'accept-encoding': 'gzip, deflate, br', 'user-agent': 'node' };
  for (const [k, v] of Object.entries(headers)) sent[k.toLowerCase()] = v;
  let payload = null;
  if (body != null) {
    payload = Buffer.isBuffer(body) ? body : Buffer.from(String(body));
    sent['content-length'] = String(payload.length);
  }
  return new Promise((resolve, reject) => {
    let settled = false;
    let timer = null;
    const settle = (fn, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      fn(value);
    };
    const req = mod.request(url, {
      method, headers: sent, agent: false, lookup: guardedLookup(allowPrivate),
    }, (res) => {
      const kept = [];
      let keptBytes = 0;
      let seen = 0;
      // `body` is the bytes (a feed may be UTF-16); `text` is them as UTF-8,
      // decoded only if somebody reads it.
      const result = () => {
        const bytes = Buffer.concat(kept);
        return { status: res.statusCode, headers: res.headers, body: bytes,
          get text() { return bytes.toString('utf8'); } };
      };
      const decoder = (DECODERS[String(res.headers['content-encoding'] || '').trim().toLowerCase()] || (() => null))();
      const stream = decoder ? res.pipe(decoder) : res;
      stream.on('data', (chunk) => {
        if (keptBytes < maxBodyBytes) {
          const part = chunk.subarray(0, maxBodyBytes - keptBytes);
          kept.push(part);
          keptBytes += part.length;
        }
        seen += chunk.length;
        if (seen >= Math.max(maxDrainBytes, maxBodyBytes)) {
          settle(resolve, result());
          req.destroy();
        }
      });
      stream.on('end', () => settle(resolve, result()));
      // Body unreadable (cut off, bad encoding) — the status is what callers act on.
      stream.on('error', () => settle(resolve, result()));
      res.on('error', () => settle(resolve, result()));
      res.on('aborted', () => settle(resolve, result()));
    });
    timer = setTimeout(() => {
      const e = Object.assign(new Error(`timed out after ${timeoutMs}ms`), { code: 'ETIMEDOUT', name: 'AbortError' });
      settle(reject, e);
      req.destroy();
    }, timeoutMs);
    req.on('error', (e) => settle(reject, e));
    if (payload) req.write(payload);
    req.end();
  });
}

// Guarded fetch: scheme check, per-hop SSRF guard, timeout, redirect cap.
// Returns `{status, ok, text}`; `text` is the size-capped body.
// `allowPrivate` is normally left alone (the escape hatch decides); the one
// caller that passes it is a provider URL on the community edition (llm.js).
async function safeFetch(rawUrl, {
  method = 'GET', headers = {}, body,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  maxRedirects = DEFAULT_MAX_REDIRECTS,
  maxBodyBytes = DEFAULT_MAX_BODY_BYTES,
  allowHttp = true,
  allowPrivate = privateTargetsAllowed(),
} = {}) {
  let url = rawUrl;
  for (let hop = 0; ; hop++) {
    let parsed;
    try { parsed = new URL(url); } catch { throw new Error('invalid URL'); }
    if (parsed.protocol !== 'https:' && !(allowHttp && parsed.protocol === 'http:')) {
      throw new Error(allowHttp ? 'url must be http(s)' : 'url must be https');
    }
    // strip the brackets an IPv6 URL carries before the address is inspected
    await assertPublicHost(parsed.hostname.replace(/^\[|\]$/g, ''), allowPrivate);

    const resp = await request(url, { method, headers, body, timeoutMs, maxBodyBytes, allowPrivate });
    if (resp.status >= 300 && resp.status < 400 && resp.status !== 304) {
      const loc = resp.headers.location;
      if (!loc) throw new Error(`redirect ${resp.status} without a location`);
      if (hop >= maxRedirects) throw new Error('too many redirects');
      url = new URL(loc, url).href;   // re-enters the loop → guarded again
      continue;
    }
    return { status: resp.status, ok: resp.status >= 200 && resp.status < 300, text: resp.text };
  }
}

module.exports = {
  isPrivateAddress, assertPublicHost, resolvePublic, guardedLookup, request, safeFetch, privateTargetsAllowed,
};
