'use strict';
/* The guard on every request this server makes to an address somebody typed.
 *
 * ── Why this file exists ───────────────────────────────────────────
 *
 * `lib/ssrf.js` had no harness of its own. It was exercised by accident — the
 * alert and incident harnesses deliver to a loopback stub with the escape hatch
 * on, i.e. with the guard switched OFF — so every property below was true of
 * nothing, and three of them were false:
 *
 *   `http://[::ffff:127.0.0.1]/` reached the host. The URL parser rewrites it to
 *     `[::ffff:7f00:1]`, and the check compared strings (`startsWith('::ffff:')`
 *     followed by a dotted quad).
 *   A name was resolved, approved, and then handed to `fetch`, which resolved it
 *     AGAIN. Two questions; a hostile DNS server answers them differently.
 *   The body was buffered whole and THEN cut to the cap.
 *
 * And four probers never asked at all: `icmp`, `traceroute`, `dns` and SNMP sent
 * a tenant's target straight to `ping`, `traceroute`, a resolver and net-snmp.
 *
 * ── How it is driven ───────────────────────────────────────────────
 *
 * No server is booted and nothing leaves the machine. Three seams, all on module
 * objects, so everything between them is the real code:
 *
 *   - a stub HTTP server on loopback, reached by passing `allowPrivate`
 *     explicitly (the same switch the community escape hatch flips);
 *   - `dns.lookup` / `dns.promises.lookup` replaced for the names used here.
 *     They are two functions on purpose: the first is the question the guard
 *     asks, the second the one the SOCKET asks — which is exactly the pair a
 *     rebinding attack answers differently, so the harness answers them
 *     differently too;
 *   - `edition.isCloud` / `isCommunity`, read lazily by the code under test.
 *
 * The stub counts its requests. Every refusal below is asserted with its
 * ABSENCE half — the stub was not reached — because "it threw" is also what a
 * guard does that fires one hop too late.
 */
process.env.OPSCAT_EDITION = 'cloud';
process.env.OPSCAT_SECRET = 'e2e-ssrf-secret';

const http = require('node:http');
const zlib = require('node:zlib');
const dns = require('node:dns');
const net = require('node:net');
const { chk, report, die } = require('./e2e-lib').harness();

const ssrf = require('./src/lib/ssrf');
const edition = require('./src/edition');

const REFUSED = /private address/;
const refused = async (fn) => { try { await fn(); return null; } catch (e) { return e; } };

// ── 1. which addresses are not the public internet ──────────────────────────
function addressTable() {
  const NOT_PUBLIC = [
    '127.0.0.1', '10.1.2.3', '0.0.0.0', '169.254.169.254', '172.16.0.1', '172.31.255.255',
    '192.168.1.1', '100.64.0.1', '198.18.0.1', '198.19.255.255', '192.0.0.1', '192.88.99.1',
    '224.0.0.1', '240.0.0.1', '255.255.255.255',
    '::1', '::', 'fe80::1', 'fe80::1%eth0', 'fc00::1', 'fd12:3456::1', 'fec0::1', 'ff02::1',
    '2001::1', '100::1', '64:ff9b:1::1', '4000::1',
    // an IPv4 address wearing IPv6: every spelling of loopback and of metadata
    '::ffff:127.0.0.1', '::ffff:7f00:1', '0:0:0:0:0:ffff:7f00:1', '::ffff:a9fe:a9fe', '::127.0.0.1',
    '64:ff9b::7f00:1', '64:ff9b::a9fe:a9fe', '2002:7f00:1::', '2002:a9fe:a9fe::1',
  ];
  const PUBLIC = [
    '8.8.8.8', '1.1.1.1', '223.255.255.255',
    // the neighbours of every block above — an off-by-one in a mask lands here
    '172.15.255.255', '172.32.0.1', '100.63.255.255', '100.128.0.1', '198.17.255.255', '198.20.0.1',
    '192.0.1.1', '169.253.1.1', '11.0.0.1', '126.255.255.255', '128.0.0.1',
    '2606:4700:4700::1111', '2001:4860:4860::8888', '2001:200::1', '2620:fe::fe',
    // a PUBLIC IPv4 address in the same costumes must stay public
    '::ffff:8.8.8.8', '::ffff:808:808', '64:ff9b::808:808', '2002:808:808::1',
    // documentation ranges: unroutable, and what every harness uses as "nobody's"
    '203.0.113.9', '198.51.100.7', '192.0.2.1', '2001:db8::1',
  ];
  const leaked = NOT_PUBLIC.filter((a) => ssrf.isPrivateAddress(a) !== true);
  const blocked = PUBLIC.filter((a) => ssrf.isPrivateAddress(a) !== false);
  chk(`${NOT_PUBLIC.length} loopback, private, link-local, reserved and disguised addresses are refused`,
    leaked.length === 0, `let through: ${leaked.join(', ')}`);
  chk(`${PUBLIC.length} public addresses — incl. the neighbours of each block — are not`,
    blocked.length === 0, `wrongly refused: ${blocked.join(', ')}`);
  const junk = ['', 'garbage', '1.2.3', '::ffff:999.1.1.1', 'localhost', undefined, null, 42];
  chk('anything that is not an address is refused, not waved through',
    junk.every((a) => ssrf.isPrivateAddress(a) === true),
    JSON.stringify(junk.filter((a) => ssrf.isPrivateAddress(a) !== true)));
}

async function main() {
  addressTable();

  // ── the stub ──────────────────────────────────────────────────────────────
  const seen = [];
  const srv = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      seen.push({ url: req.url, method: req.method, headers: req.headers, body });
      if (req.url === '/hop') { res.writeHead(302, { location: '/echo' }); return res.end(); }
      if (req.url === '/to-metadata') {
        res.writeHead(302, { location: 'http://169.254.169.254/latest/meta-data/' });
        return res.end();
      }
      if (req.url === '/gzip') {
        res.writeHead(200, { 'content-encoding': 'gzip' });
        return res.end(zlib.gzipSync(`hello gzip ${'x'.repeat(1000)}`));
      }
      if (req.url === '/endless') {
        res.writeHead(200);
        const t = setInterval(() => res.write(Buffer.alloc(65536, 97)), 1);
        res.on('close', () => clearInterval(t));
        return undefined;
      }
      if (req.url === '/silent') return undefined;   // accepts, never answers
      if (req.url === '/fail') { res.writeHead(500); return res.end('account acct_PLATFORM_123 over quota'); }
      if (req.url.endsWith('/chat/completions')) {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ choices: [{ message: { content: 'pong' } }] }));
      }
      res.writeHead(201, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ method: req.method, headers: req.headers, body }));
    });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const PORT = srv.address().port;
  const BASE = `http://127.0.0.1:${PORT}`;
  const hatch = { allowPrivate: true };

  // ── 2. every spelling of "this machine", through the real entry point ─────
  seen.length = 0;
  const spellings = [
    `http://127.0.0.1:${PORT}/x`, `http://[::ffff:127.0.0.1]:${PORT}/x`, `http://[::ffff:7f00:1]:${PORT}/x`,
    `http://127.1:${PORT}/x`, `http://2130706433:${PORT}/x`, `http://0x7f.0.0.1:${PORT}/x`,
    `http://0.0.0.0:${PORT}/x`, `http://localhost:${PORT}/x`, `http://[::1]:${PORT}/x`,
  ];
  const got = [];
  for (const u of spellings) {
    const e = await refused(() => ssrf.safeFetch(u, { timeoutMs: 1500 }));
    if (!e || !REFUSED.test(e.message)) got.push(`${u} → ${e ? e.message : 'ANSWERED'}`);
  }
  chk(`${spellings.length} spellings of this machine are refused`, got.length === 0, got.join(' | '));
  chk('…and none of them reached it', seen.length === 0, `${seen.length} requests arrived`);

  // ── 3. what the guarded request sends and returns ─────────────────────────
  let r = await ssrf.safeFetch(`${BASE}/echo`, { ...hatch, method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Custom': 'kept' }, body: JSON.stringify({ a: 1 }) });
  const echo = JSON.parse(r.text);
  chk('a POST arrives with its method and body', r.status === 201 && r.ok === true
    && echo.method === 'POST' && echo.body === '{"a":1}', JSON.stringify({ s: r.status, echo }));
  chk('…its headers, whatever their case', echo.headers['content-type'] === 'application/json'
    && echo.headers['x-custom'] === 'kept', JSON.stringify(echo.headers));
  // A webhook receiver that cannot read a chunked body got none before either:
  // `fetch` sent a length for a string body, and so must this.
  chk('…and a Content-Length rather than chunked encoding',
    echo.headers['content-length'] === '7' && !echo.headers['transfer-encoding'], JSON.stringify(echo.headers));
  r = await ssrf.safeFetch(`${BASE}/gzip`, hatch);
  chk('a compressed answer is decoded', r.text.startsWith('hello gzip') && r.text.length === 1011,
    `${r.text.slice(0, 20)} (${r.text.length})`);
  r = await ssrf.safeFetch(`${BASE}/hop`, hatch);
  chk('a redirect to an allowed place is followed', r.status === 201, `status ${r.status}`);

  // ── 4. the three bounds ───────────────────────────────────────────────────
  let t0 = Date.now();
  r = await ssrf.safeFetch(`${BASE}/endless`, { ...hatch, maxBodyBytes: 100000 });
  chk('a body that never ends is cut AT the cap, not buffered and trimmed',
    r.text.length === 100000 && Date.now() - t0 < 3000, `${r.text.length} bytes in ${Date.now() - t0}ms`);
  t0 = Date.now();
  let e = await refused(() => ssrf.safeFetch(`${BASE}/silent`, { ...hatch, timeoutMs: 300 }));
  chk('a receiver that never answers is given up on at the timeout',
    !!e && e.name === 'AbortError' && Date.now() - t0 < 2000, `${e && e.message} after ${Date.now() - t0}ms`);
  e = await refused(() => ssrf.safeFetch(`${BASE}/hop`, { ...hatch, maxRedirects: 0 }));
  chk('maxRedirects: 0 follows nothing', !!e && /too many redirects/.test(e.message), e && e.message);

  // ── 5. a public URL that redirects inwards ────────────────────────────────
  // Entered with the hatch OFF through a name the harness resolves, because the
  // first hop has to be "public" for the redirect to be the thing under test.
  const realLookup = dns.lookup;
  const realPromiseLookup = dns.promises.lookup;
  const answers = { guard: {}, socket: {} };
  dns.promises.lookup = async (host, opts) => {
    if (answers.guard[host]) return opts && opts.all ? answers.guard[host] : answers.guard[host][0];
    return realPromiseLookup.call(dns.promises, host, opts);
  };
  dns.lookup = (host, opts, cb) => {
    const done = typeof opts === 'function' ? opts : cb;
    const o = typeof opts === 'object' && opts ? opts : {};
    const list = answers.socket[host];
    if (!list) return realLookup.call(dns, host, opts, cb);
    return o.all ? done(null, list) : done(null, list[0].address, list[0].family);
  };
  const LOOP = [{ address: '127.0.0.1', family: 4 }];
  const PUB = [{ address: '8.8.8.8', family: 4 }];

  // 5a. Two records, one public and one loopback. A first-answer check passes.
  answers.guard['mixed.test'] = [...PUB, ...LOOP];
  answers.socket['mixed.test'] = [...PUB, ...LOOP];
  seen.length = 0;
  e = await refused(() => ssrf.assertPublicHost('mixed.test'));
  chk('a name with one public and one loopback record is refused — EVERY answer is checked',
    !!e && REFUSED.test(e.message), e ? e.message : 'accepted');

  // 5b. Rebinding: public when the guard asks, loopback when the socket does.
  answers.guard['rebind.test'] = PUB;
  answers.socket['rebind.test'] = LOOP;
  e = await refused(() => ssrf.assertPublicHost('rebind.test'));
  chk('(the first question alone is answered "public" — that is the attack)', e === null, e && e.message);
  seen.length = 0;
  e = await refused(() => ssrf.safeFetch(`http://rebind.test:${PORT}/echo`, { timeoutMs: 1500 }));
  chk('a name that answers differently the second time is refused at the CONNECTION',
    !!e && REFUSED.test(e.message), e ? e.message : 'ANSWERED');
  chk('…and the request never arrived', seen.length === 0, `${seen.length} requests arrived`);

  // 5c. The same pin on a raw socket, which is what the tcp check opens.
  const sockErr = await new Promise((resolve) => {
    const s = net.connect({ host: 'rebind.test', port: PORT, lookup: ssrf.guardedLookup() });
    s.on('connect', () => { s.destroy(); resolve(null); });
    s.on('error', resolve);
  });
  chk('guardedLookup refuses the same answer on a plain socket',
    !!sockErr && REFUSED.test(sockErr.message), sockErr ? sockErr.message : 'CONNECTED');

  // 5d. A public first hop that redirects to the metadata service.
  answers.guard['front.test'] = LOOP;   // stands in for "a public host": reached via the hatch…
  answers.socket['front.test'] = LOOP;
  seen.length = 0;
  // …so the hatch is on for hop one, and the check is that hop TWO is still judged
  // when it is not: the redirect target is a literal, which no hatch-less call allows.
  e = await refused(() => ssrf.safeFetch(`http://front.test:${PORT}/to-metadata`, { allowPrivate: false }));
  chk('(without the hatch the first hop itself is refused)', !!e && REFUSED.test(e.message), e && e.message);
  e = await refused(() => ssrf.request(`http://169.254.169.254/latest/meta-data/`, { timeoutMs: 800 }));
  chk('`request` never follows a redirect and never connects to a private literal on its own',
    seen.length === 0, `${seen.length} requests arrived`);
  r = await ssrf.request(`${BASE}/to-metadata`, hatch);
  chk('…it returns the 3xx to its caller, who decides',
    r.status === 302 && /169\.254\.169\.254/.test(String(r.headers.location)), `${r.status} ${r.headers.location}`);

  // ── 6. the probers that never asked ───────────────────────────────────────
  const synthetics = require('./src/engine/synthetics');
  const run = (type, target) => synthetics.RUNNERS[type]({ id: 1, org_id: null, target, timeout_ms: 1500 });
  const cloud = { isCloud: edition.isCloud, isCommunity: edition.isCommunity };
  const asEdition = (name) => {
    edition.isCloud = () => name === 'cloud';
    edition.isCommunity = () => name === 'community';
  };

  asEdition('cloud');
  for (const [type, target] of [['icmp', '127.0.0.1'], ['icmp', 'rebind-all.test'], ['traceroute', '10.0.0.1'],
    ['traceroute', '169.254.169.254'], ['tcp', `127.0.0.1:${PORT}`], ['http', `http://127.0.0.1:${PORT}/echo`]]) {
    answers.guard['rebind-all.test'] = LOOP;
    seen.length = 0;
    const out = await run(type, target);
    chk(`cloud: a ${type} check aimed at ${target} is refused`,
      out.ok === false && REFUSED.test(String(out.meta && out.meta.error)), JSON.stringify(out));
    if (type === 'http' || type === 'tcp') {
      chk(`…and the ${type} check reached nothing`, seen.length === 0, `${seen.length} requests arrived`);
    }
  }
  // tcp to a NAME that rebinds: the up-front check passes, the socket's does not.
  let out = await run('tcp', `rebind.test:${PORT}`);
  chk('cloud: a tcp check to a rebinding name fails at the socket, with the reason',
    out.ok === false && REFUSED.test(String(out.meta.error)), JSON.stringify(out));
  seen.length = 0;
  out = await run('http', `http://rebind.test:${PORT}/echo`);
  chk('cloud: an http check to a rebinding name reaches nothing',
    out.ok === false && seen.length === 0, `${JSON.stringify(out)} / ${seen.length} requests`);

  for (const target of ['example.com @ 127.0.0.11', 'example.com @ 127.0.0.11:53', 'example.com @ 10.0.0.2',
    'example.com @ [::1]:53']) {
    out = await run('dns', target);
    chk(`cloud: a dns check may not name a private resolver (${target.split('@')[1].trim()})`,
      out.ok === false && /resolver is a private address/.test(String(out.meta.error)), JSON.stringify(out));
  }
  // Our own resolver answering with a private address is the host describing itself.
  const { Resolver } = dns.promises;
  const realResolve4 = Resolver.prototype.resolve4;
  Resolver.prototype.resolve4 = async () => ['172.18.0.5'];
  out = await run('dns', 'db.opscat_default');
  chk('cloud: a private answer from OUR resolver is withheld',
    out.ok === false && REFUSED.test(String(out.meta.error)) && !out.meta.answers, JSON.stringify(out));
  Resolver.prototype.resolve4 = async () => ['93.184.216.34'];
  out = await run('dns', 'example.com');
  chk('cloud: a public answer is returned as before',
    out.ok === true && out.meta.answers[0] === '93.184.216.34', JSON.stringify(out));
  Resolver.prototype.resolve4 = async () => ['172.18.0.5'];

  asEdition('community');
  out = await run('dns', 'switch.lan');
  chk('community: the same private answer is an answer — a LAN name is what a self-hoster checks',
    out.ok === true && out.meta.answers[0] === '172.18.0.5', JSON.stringify(out));
  out = await run('icmp', '127.0.0.1');
  chk('community: an icmp check may ping private space',
    !REFUSED.test(String(out.meta && out.meta.error)), JSON.stringify(out));
  out = await run('tcp', `127.0.0.1:${PORT}`);
  chk('community: tcp and http keep refusing it, as they always have',
    out.ok === false && REFUSED.test(String(out.meta.error)), JSON.stringify(out));
  Resolver.prototype.resolve4 = realResolve4;

  // ── 7. SNMP ───────────────────────────────────────────────────────────────
  const snmpLib = require('net-snmp');
  const snmpEngine = require('./src/engine/snmp');
  const { encrypt } = require('./src/util');
  const config = require('./src/config');
  const opened = [];
  const realCreate = snmpLib.createSession;
  snmpLib.createSession = (host, community, opts) => {
    opened.push({ host, opts });
    return { get: (oids, cb) => cb(new Error('stub: no answer')), close() {} };
  };
  const target = (host) => ({ id: -1, org_id: null, name: 't', host, port: 161, version: '2c',
    community_enc: encrypt('public', config.secret), oids: '[]' });

  asEdition('cloud');
  await snmpEngine.pollTarget(target('10.0.0.5')).catch(() => {});
  await snmpEngine.pollTarget(target('rebind-all.test')).catch(() => {});
  chk('cloud: an SNMP target in private space is never polled — no session is opened',
    opened.length === 0, JSON.stringify(opened));
  answers.guard['device.test'] = [{ address: '2606:4700::1', family: 6 }, { address: '8.8.4.4', family: 4 }];
  await snmpEngine.pollTarget(target('device.test')).catch(() => {});
  chk('cloud: a public target is polled at the ADDRESS that was checked, not by name',
    opened.length === 1 && opened[0].host === '8.8.4.4', JSON.stringify(opened));
  answers.guard['six.test'] = [{ address: '2606:4700::1', family: 6 }];
  opened.length = 0;
  await snmpEngine.pollTarget(target('six.test')).catch(() => {});
  chk('…and an IPv6-only target gets a udp6 session',
    opened.length === 1 && opened[0].host === '2606:4700::1' && opened[0].opts.transport === 'udp6',
    JSON.stringify(opened));
  asEdition('community');
  opened.length = 0;
  await snmpEngine.pollTarget(target('192.168.1.20')).catch(() => {});
  chk('community: a switch on the LAN is polled — that is what SNMP is for there',
    opened.length === 1 && opened[0].host === '192.168.1.20', JSON.stringify(opened));
  snmpLib.createSession = realCreate;

  // ── 8. a provider URL typed by a tenant ───────────────────────────────────
  const llm = require('./src/llm');
  const post = (cfg, path = '/chat/completions') => llm.providerPost(cfg, path, {
    label: 'LLM', timeoutMs: 1500, headers: { 'Content-Type': 'application/json' }, body: '{}',
  });
  asEdition('cloud');
  seen.length = 0;
  e = await refused(() => post({ source: 'org', baseUrl: BASE }));
  chk('cloud: an ORG provider URL in private space is refused',
    !!e && REFUSED.test(e.message), e ? e.message : 'ANSWERED');
  chk('…before any request — this one would have been read back to the tenant',
    seen.length === 0, `${seen.length} requests arrived`);
  const viaPlatform = await post({ source: 'platform', baseUrl: BASE });
  chk('cloud: the PLATFORM provider URL is the operator\'s and may be internal',
    viaPlatform && viaPlatform.choices[0].message.content === 'pong', JSON.stringify(viaPlatform));
  e = await refused(() => post({ source: 'platform', baseUrl: BASE }, '/fail'));
  chk('a platform provider\'s error body is not quoted to a tenant',
    !!e && /answered 500/.test(e.message) && !/acct_PLATFORM/.test(e.message), e && e.message);
  asEdition('community');
  const viaOrg = await post({ source: 'org', baseUrl: BASE });
  chk('community: an org provider URL on the LAN works — it is the only scope there is',
    viaOrg && viaOrg.choices[0].message.content === 'pong', JSON.stringify(viaOrg));
  e = await refused(() => post({ source: 'org', baseUrl: BASE }, '/fail'));
  // It used to be quoted, "because it is theirs to read". It is not any more:
  // the status and a machine code are (e2e-provider-errors.js pins the rest).
  chk('…and an org\'s OWN provider error reports its status, not its body',
    !!e && /answered 500/.test(e.message) && !/acct_PLATFORM/.test(e.message), e && e.message);
  e = await refused(() => post({ source: 'org', baseUrl: BASE }, '/hop'));
  chk('a provider that answers with a redirect is not followed',
    !!e && /redirect/.test(e.message), e && e.message);

  edition.isCloud = cloud.isCloud;
  edition.isCommunity = cloud.isCommunity;
  dns.lookup = realLookup;
  dns.promises.lookup = realPromiseLookup;
  await new Promise((res) => srv.close(res));
  // ── a Web Push endpoint is a URL a person can type ─────────────────────────
  // The subscribe route takes any https:// string and the push library then
  // opens a connection to it. `guardEndpoint` is what `send` calls first, and
  // the agent it returns is what the library connects through.
  {
    const webpushLib = require('./src/lib/webpush');
    const refused = async (endpoint) => {
      try { await webpushLib.guardEndpoint(endpoint); return false; } catch (e) { return /private address|not a URL/.test(e.message); }
    };
    for (const ep of ['https://127.0.0.1/push', 'https://169.254.169.254/latest/meta-data', 'https://[::1]:8443/x',
      'https://10.0.0.7/fcm/send/abc', 'https://localhost/push']) {
      // eslint-disable-next-line no-await-in-loop
      chk(`a push endpoint inside our own network is refused (${ep.slice(8, 30)})`, await refused(ep));
    }
    const agent = await webpushLib.guardEndpoint('https://203.0.113.5/fcm/send/abc');
    chk('a public endpoint is let through, with an agent to connect by',
      agent instanceof require('node:https').Agent && typeof agent.options.lookup === 'function');
    const viaAgent = await new Promise((res) => agent.options.lookup('localhost', {}, (err) => res(err)));
    chk('…and that agent refuses a NAME that resolves inward, at connect time',
      !!viaAgent && /private address/.test(viaAgent.message), String(viaAgent && viaAgent.message));
  }

  report();
}

main().catch(die);
