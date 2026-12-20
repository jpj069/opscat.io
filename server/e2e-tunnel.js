'use strict';
/* The syslog tunnel: the address IS the identity, and everything that follows.
 *
 * Hermetic: throwaway database, own port (3173), no network, no kernel. The
 * gateway is the REAL binary — `collector/opscat-collector.js` with
 * `OPSCAT_TUNNEL=1` — driven the way a relay drives it, over UDP and TCP.
 *
 * ── The trick that makes this testable at all ───────────────────────────────
 *
 * A WireGuard interface needs a kernel module, a key pair and root. None of
 * that is available here and none of it is what goes wrong. What goes wrong is
 * the ATTRIBUTION: a packet arrives from an inner address and something decides
 * whose logs it becomes. So the pool is `127.0.0.0/8` for this run, the gateway
 * binds `127.0.0.1`, and the harness sends from `127.0.0.2` and `127.0.0.3` by
 * binding its own sockets to those addresses — which Linux allows for the whole
 * loopback range. The packets then have genuinely different source addresses,
 * travelling through the real listener into the real attribution path.
 *
 * What that does NOT cover is stated rather than implied: the WireGuard data
 * plane itself — that the kernel really does drop a packet whose source is not
 * in the sending peer's AllowedIPs. That is the property the whole mode rests
 * on, it belongs to WireGuard rather than to us, and no harness of ours can
 * assert it. What we can assert is that we never trust an address we were not
 * supposed to, which is section 2.
 *
 * ── Why the binding refusal is the first section ────────────────────────────
 *
 * Attribution by source address is only sound because something upstream
 * verified the address. Bound to `0.0.0.0` the identical code would apply that
 * trust to packets from the internet, and anyone could pick an inner address
 * and write into that tenant's logs by spoofing a UDP source. It is one line of
 * configuration between "correct" and "open relay into any customer's logs",
 * with no symptom in between — so the process refuses to start rather than
 * defaulting, and that refusal is checked before anything else.
 *
 *   cd server && node run-e2e.js tunnel
 */
const fs = require('fs');
const os = require('os');
const net = require('net');
const http = require('http');
const path = require('path');
const dgram = require('dgram');
const { spawn } = require('child_process');

const { chk, untilAsync, report, onExit, die } = require('./e2e-lib').harness();

// Environment BEFORE any src/ require — config.js and db.js are singletons.
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'opscat-tunnel-'));
process.env.OPSCAT_DATA_DIR = tmp;
onExit(() => fs.rmSync(tmp, { recursive: true, force: true }));
process.env.OPSCAT_SECRET = 'e2e-tunnel-secret';
process.env.PORT = '3173';
process.env.OPSCAT_EDITION = 'cloud';
process.env.OPSCAT_BASE_URL = 'http://127.0.0.1:3173';
/* Loopback as the inner network — see the header. `wg.serverIp` makes 127.0.0.1
 * ours and allocation starts at 127.0.0.2, which are addresses this machine
 * genuinely owns and can send from. */
process.env.OPSCAT_TUNNEL_NET = '127.0.0.0/8';
process.env.OPSCAT_TUNNEL_ENDPOINT = 'wg.e2e.test:51820';
process.env.OPSCAT_TUNNEL_PUBKEY = 'oVxLPq9K3sZ8YbN1mT4uJhR7cW2dF6gA0iE5nQpXsUk=';
process.env.OPSCAT_TUNNEL_GATEWAY_KEY = 'oct_e2e_tunnel_gateway_key_0123456789abcdef';
process.env.OPSCAT_ADMIN_EMAIL = 'seed-admin@e2e.test';
process.env.OPSCAT_ADMIN_PASSWORD = 'seed-admin-password-1';
process.env.MAIL_TRANSPORT = 'off'; // no live mail, whatever key or relay is exported
delete process.env.SMTP_HOST;

require('./src/index.js'); // boots the app on :3173

const { addMembership } = require('./src/db');
const q = require('./src/db/shim');
const { hashPassword, now, newId, DEFAULT_ORG_ID } = require('./src/util');
const logStore = require('./src/db/log-store');
const wgLib = require('./src/lib/wireguard');

const BASE = 'http://127.0.0.1:3173';
const GW_KEY = process.env.OPSCAT_TUNNEL_GATEWAY_KEY;
const PASS = 'e2e-user-password-1';
const UDP_PORT = 6714;
const TCP_PORT = 6715;
const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
/** A real 32-byte WireGuard-shaped key, generated rather than pasted. */
const peerKey = () => require('crypto').randomBytes(32).toString('base64');

// ── fixtures ────────────────────────────────────────────────────────────────
async function mkOrg(name, plan) {
  const id = newId();
  await q.prepare(`INSERT INTO organizations (id, name, slug, plan, status, created_at)
    VALUES (?, ?, ?, ?, 'active', ?)`).run(id, name, name.toLowerCase(), plan, now());
  return id;
}
async function mkUser(email, role, orgId) {
  const { salt, hash } = hashPassword(PASS);
  const uid = newId();
  await q.prepare(`INSERT INTO users (id, org_id, email, name, role, is_super_admin, pass_salt, pass_hash,
      color, active, must_change_password, created_at)
    VALUES (?, ?, ?, ?, ?, 0, ?, ?, '#388bfd', 1, 0, ?)`)
    .run(uid, orgId, email, email.split('@')[0], role, salt, hash, now());
  await addMembership(uid, orgId, role);
  return email;
}
async function login(email) {
  for (let i = 0; i < 40; i++) {
    let r;
    try {
      r = await fetch(`${BASE}/api/auth/login`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, password: PASS }),
      });
    } catch { await sleep(50); continue; }
    if (r.status === 429) { await sleep(1000); continue; }
    const j = await r.json().catch(() => null);
    return { cookie: (r.headers.get('set-cookie') || '').split(';')[0], csrf: j && j.csrf };
  }
  throw new Error(`login for ${email} stayed rate-limited`);
}
async function call(sess, method, p, body) {
  for (let i = 0; i < 40; i++) {
    const headers = sess ? { cookie: sess.cookie } : {};
    if (method !== 'GET') {
      if (sess) headers['X-OpsCat-CSRF'] = sess.csrf;
      headers['Content-Type'] = 'application/json';
    }
    const r = await fetch(BASE + p, {
      method, headers, body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const j = await r.json().catch(() => null);
    if (r.status === 429) { await sleep(300); continue; }
    return { status: r.status, j };
  }
  throw new Error(`${method} ${p} stayed rate-limited`);
}
/** As the tunnel gateway would call it. */
async function asGateway(method, p, body, key = GW_KEY) {
  const r = await fetch(BASE + p, {
    method,
    headers: Object.assign({ 'content-type': 'application/json' },
      key === null ? {} : { authorization: `Bearer ${key}` }),
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  return { status: r.status, j: await r.json().catch(() => null) };
}
/* Rests are stamped by a trigger on the database's clock, so "time passes" is
 * an UPDATE that moves every stamp back — the same thing a clock seam did when
 * the rests lived in the route's memory. */
const ageRests = (ms) => q.prepare('UPDATE tunnel_released_ips SET released_at = released_at - ?').run(ms);
/* Resting NOW, i.e. inside the window — not merely "has a row". Rows outlive
 * their window (the allocator filters by age), and an address this file
 * released and aged earlier still has one; asking only for the row made two of
 * the checks below pass against a trigger that wrote nothing. Measured. */
const isResting = async (ip) => !!(await q.prepare(`SELECT 1 FROM tunnel_released_ips
  WHERE ip = ? AND released_at > (extract(epoch FROM clock_timestamp()) * 1000)::bigint - ?`)
  .get(ip, 30 * 60 * 1000));
const linesWith = async (orgId, term) => (await logStore.search({
  orgId, since: 0, until: now() + 60000, term, limit: 50,
})).length;

async function waitForServer() {
  for (let i = 0; i < 100; i++) {
    try { if ((await fetch(`${BASE}/api/health`)).ok) return true; } catch { /* not yet */ }
    await sleep(100);
  }
  return false;
}

// ── the gateway under test ──────────────────────────────────────────────────
const gwDir = path.join(tmp, 'gw');
fs.mkdirSync(gwDir);
fs.copyFileSync(path.join(__dirname, '..', 'collector', 'opscat-collector.js'),
  path.join(gwDir, 'opscat-collector.js'));
fs.copyFileSync(path.join(__dirname, 'src', 'lib', 'syslog.js'), path.join(gwDir, 'syslog.js'));
const GW_JS = path.join(gwDir, 'opscat-collector.js');

/* A stub `wg`, so the reconcile drives a REAL argv rather than a mock. It
 * records every invocation and answers `show <if> peers` from a file the
 * harness controls — which is what lets section 5 assert that a peer the
 * server no longer lists is actually removed, on a machine with no WireGuard. */
const WG_LOG = path.join(tmp, 'wg.log');
const WG_PEERS = path.join(tmp, 'wg.peers');
const WG_STUB = path.join(tmp, 'wg-stub.sh');
fs.writeFileSync(WG_PEERS, '');
fs.writeFileSync(WG_STUB, `#!/bin/sh\necho "$@" >> ${WG_LOG}\n`
  + `if [ "$1" = "show" ] && [ "$3" = "peers" ]; then cat ${WG_PEERS}; fi\nexit 0\n`);
fs.chmodSync(WG_STUB, 0o755);
const wgRan = () => (fs.existsSync(WG_LOG) ? fs.readFileSync(WG_LOG, 'utf8').split('\n').filter(Boolean) : []);

function startTunnel(extraEnv = {}, expectExit = false) {
  const env = Object.assign({}, process.env, {
    OPSCAT_TUNNEL: '1',
    OPSCAT_URL: BASE,
    OPSCAT_BIND: '127.0.0.1',
    OPSCAT_UDP_PORT: String(UDP_PORT),
    OPSCAT_TCP_PORT: String(TCP_PORT),
    OPSCAT_WG_BIN: WG_STUB,
    OPSCAT_TUNNEL_IF: 'opscat',
    OPSCAT_FLUSH_MS: '200',
    OPSCAT_POLL_MS: '2000',
    OPSCAT_REPORT_MS: '500',
  }, extraEnv);
  delete env.OPSCAT_COLLECTOR_KEY;
  delete env.OPSCAT_GATEWAY;
  for (const [k, v] of Object.entries(extraEnv)) if (v === null) delete env[k]; else env[k] = v;
  const child = spawn(process.execPath, [GW_JS], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  const out = { text: '', code: null };
  child.stdout.on('data', (b) => { out.text += b.toString(); });
  child.stderr.on('data', (b) => { out.text += b.toString(); });
  child.on('exit', (c) => { out.code = c; });
  onExit(() => { try { child.kill('SIGKILL'); } catch { /* already gone */ } });
  return new Promise((res) => {
    const t = setInterval(() => {
      if (out.code !== null || /listening tcp/.test(out.text)) { clearInterval(t); res({ child, out }); }
    }, 25);
    if (expectExit) setTimeout(() => { clearInterval(t); res({ child, out }); }, 4000).unref?.();
  });
}

const frame = (host, msg) =>
  `<134>1 ${new Date().toISOString()} ${host} e2e - - - ${msg}\n`;

/** One UDP datagram FROM a chosen inner address. */
function sendUdp(from, host, msg) {
  return new Promise((res, rej) => {
    const s = dgram.createSocket('udp4');
    s.bind(0, from, () => {
      s.send(Buffer.from(frame(host, msg)), UDP_PORT, '127.0.0.1', (e) => {
        s.close(); if (e) rej(e); else res();
      });
    });
    s.on('error', rej);
  });
}

// ── the run ─────────────────────────────────────────────────────────────────
(async () => {
  chk('server boots and answers /api/health', await waitForServer());

  const ACME = await mkOrg('AcmeTun', 'pro');
  const GLOBEX = await mkOrg('GlobexTun', 'pro');
  const acme = await login(await mkUser('lead@acme-tun.test', 'lead', ACME));
  const globex = await login(await mkUser('lead@globex-tun.test', 'lead', GLOBEX));

  // ── 1. the peer key, validated as strictly as an SSH key ─────────────────
  const mk = (sess, name, extra) =>
    call(sess, 'POST', '/api/syslog/endpoints', Object.assign({ name, mode: 'tunnel' }, extra));

  chk('a tunnel endpoint without a peer key is refused',
    (await mk(acme, 'no key', {})).status === 400);
  chk('...and a key that is not base64', (await mk(acme, 'junk', { peerPublicKey: 'not-a-key' })).status === 400);
  chk('...and one of the wrong length',
    (await mk(acme, 'short', { peerPublicKey: require('crypto').randomBytes(31).toString('base64') })).status === 400);
  /* The cloud-init lesson: this string is interpolated into two config files, so
   * a "key" carrying a newline writes a directive of its own. */
  const k = peerKey();
  chk('...and one with a newline in it',
    (await mk(acme, 'nl', { peerPublicKey: `${k.slice(0, 43)}\n` })).status === 400);
  chk('...and one with a space', (await mk(acme, 'sp', { peerPublicKey: `${k.slice(0, 43)} ` })).status === 400);
  chk('a real 32-byte key is a real key', wgLib.isPeerKey(k));

  // ── 2. allocation is the tenant boundary ─────────────────────────────────
  const aKey = peerKey();
  const a = await mk(acme, 'Acme HQ', { peerPublicKey: aKey, devicePrefix: 'hq-' });
  chk('a tunnel endpoint is created', a.status === 200 && a.j.mode === 'tunnel');
  chk('...and is given an inner address', a.j.tunnelIp === '127.0.0.2', a.j.tunnelIp);
  chk('...which the response reports back', typeof a.j.tunnelIp === 'string');
  chk('...along with the peer key, which is not a secret', a.j.peerPublicKey === aKey);

  const gKey = peerKey();
  const g = await mk(globex, 'Globex BER', { peerPublicKey: gKey });
  chk('a second org gets the NEXT address', g.j.tunnelIp === '127.0.0.3', g.j.tunnelIp);
  /* The addresses are unique ACROSS organisations, not within one. That is the
   * whole tenant boundary of this path: an address resolves to one endpoint,
   * and the database index rather than any JS is what guarantees it. */
  chk('...so no two endpoints share an address', a.j.tunnelIp !== g.j.tunnelIp);

  /* The gap has to be in the MIDDLE, and getting that wrong is how this check
   * spent its first version testing nothing: delete the HIGHEST address and
   * "lowest free" and "highest plus one" give the same answer, so both
   * implementations pass. Measured — the mutation survived. So: allocate two
   * more, delete the LOWER of them, and demand that hole back. */
  const third = await mk(acme, 'Acme DR', { peerPublicKey: peerKey() });
  const fourth = await mk(acme, 'Acme DR2', { peerPublicKey: peerKey() });
  chk('a third takes 127.0.0.4', third.j.tunnelIp === '127.0.0.4', third.j.tunnelIp);
  chk('a fourth takes 127.0.0.5', fourth.j.tunnelIp === '127.0.0.5', fourth.j.tunnelIp);
  await call(acme, 'DELETE', `/api/syslog/endpoints/${third.j.id}`);
  /* ...but not straight away. The gateway learns that an endpoint is gone only
   * at its next poll; until then the deleted endpoint's peer still sends from
   * that address, and everything arriving here is attributed BY the address.
   * Reallocated at once, the old peer's lines became the next organization's. */
  const resting = await mk(globex, 'Globex too soon', { peerPublicKey: peerKey() });
  chk('a just-released address is NOT handed to the next endpoint',
    resting.j.tunnelIp === '127.0.0.6', resting.j.tunnelIp);
  chk('...and the rest is written down, so a restart inside the window keeps it',
    await isResting('127.0.0.4'));
  await ageRests(29 * 60 * 1000);
  const stillResting = await mk(globex, 'Globex still too soon', { peerPublicKey: peerKey() });
  chk('...nor one minute before the rest is over', stillResting.j.tunnelIp === '127.0.0.7', stillResting.j.tunnelIp);
  await ageRests(2 * 60 * 1000);
  const fifth = await mk(acme, 'Acme DR again', { peerPublicKey: peerKey() });
  chk('a released address is REUSED once it has rested, rather than the pool marching upwards',
    fifth.j.tunnelIp === '127.0.0.4', fifth.j.tunnelIp);
  for (const gone of [fourth, fifth, resting, stillResting]) {
    // eslint-disable-next-line no-await-in-loop
    await call(gone === resting || gone === stillResting ? globex : acme, 'DELETE', `/api/syslog/endpoints/${gone.j.id}`);
  }
  await ageRests(31 * 60 * 1000);

  /* One key, one endpoint, anywhere on the instance. The gateway keys its
   * interface by public key, so a second endpoint naming the same key REPLACES
   * the first one's allowed address — and a public key is public: registering
   * somebody else's was a way to take their tunnel down. */
  const countEndpoints = async () => Number((await q.prepare('SELECT COUNT(*) c FROM syslog_endpoints').get()).c);
  const countKeys = async () => Number((await q.prepare('SELECT COUNT(*) c FROM api_keys').get()).c);
  const beforeDup = await countEndpoints();
  const keysBeforeDup = await countKeys();
  /* Refused by the UNIQUE index alone (there is no read before the write any
   * more), so this sequential request drives exactly the path two concurrent
   * ones would: a 23505 inside the create transaction, which must come back a
   * 409 rather than a 500 — and must take the key minted a line earlier with it. */
  const stolen = await mk(globex, 'Globex with Acme key', { peerPublicKey: aKey });
  chk('a WireGuard key that is already registered is refused, across organizations',
    stolen.status === 409, `${stolen.status} ${JSON.stringify(stolen.j)}`);
  chk('...and no endpoint was written', (await countEndpoints()) === beforeDup);
  chk('...and no key for one: the mint rolled back with the refused insert',
    (await countKeys()) === keysBeforeDup, `${keysBeforeDup} -> ${await countKeys()}`);
  const swapped = await call(globex, 'PATCH', `/api/syslog/endpoints/${g.j.id}`, { peerPublicKey: aKey });
  chk('...nor can an existing endpoint be re-keyed onto it', swapped.status === 409, String(swapped.status));
  chk('...the owner re-sending its own key is an ordinary update',
    (await call(acme, 'PATCH', `/api/syslog/endpoints/${a.j.id}`, { peerPublicKey: aKey })).status === 200);

  // A rename must not move the address: the customer's config file pins it.
  await call(acme, 'PATCH', `/api/syslog/endpoints/${a.j.id}`, { name: 'Acme HQ renamed' });
  const afterRename = (await call(acme, 'GET', '/api/syslog/endpoints')).j.find((x) => x.id === a.j.id);
  chk('a rename leaves the inner address alone', afterRename.tunnelIp === '127.0.0.2');
  chk('...and the peer key', afterRename.peerPublicKey === aKey);
  /* The rest is a trigger on EVERY update of the table, so it has to tell an
   * update that moves an address from one that does not. */
  chk('...and an update that leaves the address alone rests nothing', !(await isResting('127.0.0.2')));

  // ── 2b. an ORGANIZATION deleted rests its addresses too ──────────────────
  /* The release nobody's route sees. Deleting an organization cascades its
   * endpoints away inside Postgres; no application code runs for them, so the
   * rest the endpoint DELETE route used to write was simply never written, and
   * the addresses went straight back into the pool while the gateway still had
   * the old peers configured — the deleted customer's relay writing into
   * whichever organization got the address next. The rest is a trigger now,
   * and each path below is asked the same three questions: the address rests,
   * the next endpoint does NOT get it, and it comes back once the rest is over. */
  const restCase = async (label, orgName, del) => {
    const ORG = await mkOrg(orgName, 'pro');
    const sess = await login(await mkUser(`lead@${orgName.toLowerCase()}.test`, 'lead', ORG));
    const ep = await mk(sess, `${orgName} site`, { peerPublicKey: peerKey() });
    const ip = ep.j && ep.j.tunnelIp;
    await del(ORG);
    const left = Number((await q.prepare('SELECT COUNT(*) c FROM syslog_endpoints WHERE org_id = ?').get(ORG)).c);
    chk(`${label}: the organization's tunnel endpoint is gone with it`, !!ip && left === 0, `${ip} ${left}`);
    chk(`${label}: ...and its address rests`, !!ip && await isResting(ip));
    const next = await mk(globex, `Globex after ${label}`, { peerPublicKey: peerKey() });
    chk(`${label}: ...so the next endpoint, in another organization, does NOT get it`,
      next.status === 200 && next.j.tunnelIp !== ip, `${next.status} ${next.j && next.j.tunnelIp} vs ${ip}`);
    await ageRests(31 * 60 * 1000);
    const later = await mk(globex, `Globex later ${label}`, { peerPublicKey: peerKey() });
    chk(`${label}: ...and does once the rest is over`, later.j.tunnelIp === ip, `${later.j.tunnelIp} vs ${ip}`);
    for (const x of [next, later]) {
      // eslint-disable-next-line no-await-in-loop
      await call(globex, 'DELETE', `/api/syslog/endpoints/${x.j.id}`);
    }
    await ageRests(31 * 60 * 1000);
  };
  /* The platform console's delete is a private (EE) route; the community build
   * has no such page, and says so rather than skipping in silence. */
  if (fs.existsSync(path.join(__dirname, 'src', 'routes', 'superadmin.js'))) {
    const PLATFORM_ADMIN = 'platform@tunnel.test';
    {
      const { salt, hash } = hashPassword(PASS);
      const uid = newId();
      await q.prepare(`INSERT INTO users (id, org_id, email, name, role, is_super_admin, pass_salt, pass_hash,
          color, active, must_change_password, created_at)
        VALUES (?, ?, ?, 'platform', 'admin', 1, ?, ?, '#388bfd', 1, 0, ?)`)
        .run(uid, DEFAULT_ORG_ID, PLATFORM_ADMIN, salt, hash, now());
      await addMembership(uid, DEFAULT_ORG_ID, 'admin');
    }
    const platform = await login(PLATFORM_ADMIN);
    await restCase('platform console delete', 'DoomedTun', async (orgId) => {
      const r = await call(platform, 'DELETE', `/api/superadmin/orgs/${orgId}`);
      chk('the platform console deletes the organization', r.status === 200, `${r.status} ${JSON.stringify(r.j)}`);
    });
  } else {
    console.log('!! e2e-tunnel: no src/routes/superadmin.js (community build) — the platform '
      + 'console delete was not driven; the raw cascade below still is');
  }
  /* And with no application code at all: the property is "any cascade", so the
   * last proof is a DELETE no route of ours has ever seen. */
  await restCase('a raw cascade', 'VanishedTun', async (orgId) => {
    await q.prepare('DELETE FROM organizations WHERE id = ?').run(orgId);
  });
  {
    const moved = await mk(globex, 'Globex moved', { peerPublicKey: peerKey() });
    await q.prepare('UPDATE syslog_endpoints SET tunnel_ip = NULL WHERE id = ?').run(moved.j.id);
    chk('an address taken off an endpoint by ANY write rests too', await isResting(moved.j.tunnelIp));
    await call(globex, 'DELETE', `/api/syslog/endpoints/${moved.j.id}`);
    await ageRests(31 * 60 * 1000);
  }

  // ── 2c. migration 045, against the database that already exists ─────────
  /* A fresh database gets the UNIQUE from schema.sql and never runs 045, so no
   * other harness would execute the file production runs at boot. It is driven
   * here against the OLD world: no constraint, two endpoints sharing a key, and
   * the rests still in the settings row they used to live in. Failing in there
   * is a boot loop, so it has to resolve duplicates rather than refuse them. */
  const MIG45 = fs.readFileSync(path.join(__dirname, 'src', 'migrations', '045-tunnel-identity.sql'), 'utf8');
  await q.exec('ALTER TABLE syslog_endpoints DROP CONSTRAINT IF EXISTS syslog_endpoints_peer_pubkey_key');
  const dupKey = peerKey();
  const insEp = q.prepare(`INSERT INTO syslog_endpoints
    (org_id, name, mode, peer_pubkey, tunnel_ip, enabled, created_at) VALUES (?, ?, 'tunnel', ?, ?, 1, ?)`);
  const olderId = await insEp.insert(ACME, 'Acme original', dupKey, '127.0.0.200', now());
  const newerId = await insEp.insert(GLOBEX, 'Globex copy', dupKey, '127.0.0.201', now());
  const putReleasedRow = (v) => q.prepare(`INSERT INTO settings (key, value) VALUES ('tunnel_released_ips', ?)
    ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`).run(v);
  const releasedRow = async () => !!(await q.prepare(
    "SELECT 1 FROM settings WHERE key = 'tunnel_released_ips'").get());
  await putReleasedRow(JSON.stringify({ '127.0.0.210': Date.now() }));
  let mig45Err = null;
  try { await q.withTx(async () => { await q.exec(MIG45); }); } catch (e) { mig45Err = e; }
  chk('migration 045 applies to a database whose endpoints already share a key',
    mig45Err === null, String(mig45Err));
  const keyOf = async (id) => (await q.prepare('SELECT peer_pubkey FROM syslog_endpoints WHERE id = ?').get(id)).peer_pubkey;
  const clearedRows = async (orgId) => Number((await q.prepare(`SELECT COUNT(*) c FROM audit_log
    WHERE org_id = ? AND action = 'syslog_endpoint_peer_key_cleared'`).get(orgId)).c);
  chk('...the endpoint that registered the key FIRST keeps it', (await keyOf(olderId)) === dupKey);
  chk('...the later one loses it', (await keyOf(newerId)) === null);
  chk('...and its organization is told so, in its own audit trail', (await clearedRows(GLOBEX)) === 1);
  chk('...while the keeper\'s organization gets no such row', (await clearedRows(ACME)) === 0);
  chk('the unique index exists afterwards', !!(await q.prepare(
    "SELECT 1 FROM pg_indexes WHERE indexname = 'idx_syslog_peer_pubkey'").get()));
  chk('the rests the old settings row held are carried over', await isResting('127.0.0.210'));
  chk('...and the settings row is gone', !(await releasedRow()));
  const keysBeforeIdx = await countKeys();
  const dupAfter = await mk(globex, 'Globex dup after 045', { peerPublicKey: dupKey });
  chk('on a migrated database the INDEX refuses a taken key as a 409 too',
    dupAfter.status === 409, `${dupAfter.status} ${JSON.stringify(dupAfter.j)}`);
  chk('...and writes no key', (await countKeys()) === keysBeforeIdx);
  await putReleasedRow('{not json');
  let mig45Again = null;
  try { await q.withTx(async () => { await q.exec(MIG45); }); } catch (e) { mig45Again = e; }
  chk('an unreadable settings row costs its rests, never the boot (and the file applies twice)',
    mig45Again === null, String(mig45Again));
  chk('...and the unreadable row is gone too', !(await releasedRow()));
  await q.prepare('DELETE FROM syslog_endpoints WHERE id IN (?, ?)').run(olderId, newerId);

  // ── 3. the snippets carry no credential of ours ──────────────────────────
  const s = a.j.snippets;
  chk('the tunnel renders wireguard, rsyslog and a verify block',
    !!s.wireguard && !!s.rsyslog && !!s.verify);
  const conf = s.wireguard[1].text;
  chk('the interface takes the allocated address', conf.includes('Address = 127.0.0.2/32'));
  chk('...our public key as the peer', conf.includes(`PublicKey = ${process.env.OPSCAT_TUNNEL_PUBKEY}`));
  /* AllowedIPs is where a tunnel quietly becomes a default route. `0.0.0.0/0`
   * would send the relay's ENTIRE traffic through us — not what was asked for,
   * not what we offer, and a thing nobody notices until their egress IP moves. */
  const allowed = conf.split('\n').filter((l) => l.trim().startsWith('AllowedIPs'));
  chk('...and routes ONLY our inner address into the tunnel',
    allowed.length === 1 && allowed[0].trim() === 'AllowedIPs = 127.0.0.1/32', allowed.join('|'));
  chk('...with a keepalive, because the relay is behind NAT',
    conf.includes('PersistentKeepalive = 25'));
  chk('the private key stays a placeholder — we never see it',
    conf.includes('PrivateKey = <the key from step 1'));
  /* There is no token in this mode, so there must be no token in the config.
   * If one appeared it would mean the mode had quietly become the managed one. */
  chk('no collector key appears anywhere in the tunnel configuration',
    !JSON.stringify(s).includes('ocl_'));
  chk('...and neither does the gateway key', !JSON.stringify(s).includes(GW_KEY));
  chk('the relay snippet uses UDP, which is the point of the mode',
    s.rsyslog[0].text.includes('protocol="udp"'));

  // ── 4. the gateway path, and who may use it ──────────────────────────────
  const peers = await asGateway('GET', '/v1/tunnel/peers');
  chk('the gateway can read the peer list', peers.status === 200);
  chk('...which names both orgs\' peers', peers.j.peers.length === 2);
  chk('...as public keys and addresses', peers.j.peers.every((p) => p.ip && p.publicKey));
  /* The design decision this file exists to protect: the gateway is trusted
   * infrastructure, but a stolen gateway credential must not yield every
   * tenant's write key. So the peer list contains nothing secret at all. */
  chk('...and NOTHING secret', !JSON.stringify(peers.j).includes('ocl_'));
  chk('the peer list reports the network too', peers.j.net === '127.0.0.0/8');

  chk('a wrong gateway key is refused',
    (await asGateway('GET', '/v1/tunnel/peers', undefined, 'oct_wrong')).status === 401);
  chk('...and no key at all',
    (await asGateway('GET', '/v1/tunnel/peers', undefined, null)).status === 401);
  /* Length is checked before timingSafeEqual, which THROWS on a mismatch — a
   * 500 here would be a perfectly good oracle for "your guess was the wrong
   * length", which is the one thing a constant-time compare exists to deny. */
  chk('a key of the wrong LENGTH is a 401, not a 500',
    (await asGateway('GET', '/v1/tunnel/peers', undefined, 'x')).status === 401);
  chk('a session cookie is not a gateway credential',
    (await call(acme, 'GET', '/v1/tunnel/peers')).status === 401);

  // ── 5. the interface is reconciled, including removals ───────────────────
  /* A peer left behind after its endpoint was deleted is a tunnel someone can
   * still send through — and its address may later be reallocated to a
   * different organisation. */
  fs.writeFileSync(WG_PEERS, 'STALEPEERKEYTHATNOLONGEREXISTS=\n');
  fs.writeFileSync(WG_LOG, '');
  const tun = await startTunnel();
  chk('the tunnel gateway starts', /listening tcp/.test(tun.out.text), tun.out.text.slice(-400));
  chk('...and says nothing about tls, which has nothing to add inside a tunnel',
    !/listening tls/.test(tun.out.text));
  await untilAsync(async () => wgRan().some((l) => l.includes('remove')), 10000);
  const ran = wgRan();
  chk('it read the interface\'s current peers', ran.some((l) => l === 'show opscat peers'));
  chk('a peer the server no longer lists is REMOVED',
    ran.some((l) => l === 'set opscat peer STALEPEERKEYTHATNOLONGEREXISTS= remove'));
  chk('acme\'s peer is applied with its own address',
    ran.some((l) => l === `set opscat peer ${aKey} allowed-ips 127.0.0.2/32`));
  chk('globex\'s too', ran.some((l) => l === `set opscat peer ${gKey} allowed-ips 127.0.0.3/32`));

  // ── 6. two tenants, told apart by nothing but the address ────────────────
  await sendUdp('127.0.0.2', 'core-sw-01', 'acme tunnel alpha marker');
  await sendUdp('127.0.0.3', 'core-sw-02', 'globex tunnel bravo marker');
  await sendUdp('127.0.0.2', 'core-sw-01', 'acme tunnel charlie marker');
  await untilAsync(async () => (await linesWith(ACME, 'acme tunnel charlie marker')) > 0
    && (await linesWith(GLOBEX, 'globex tunnel bravo marker')) > 0, 20000);
  chk('acme\'s datagram reaches acme', (await linesWith(ACME, 'acme tunnel alpha marker')) === 1);
  chk('globex\'s reaches globex', (await linesWith(GLOBEX, 'globex tunnel bravo marker')) === 1);
  chk('globex sees NONE of acme\'s', (await linesWith(GLOBEX, 'acme tunnel alpha marker')) === 0);
  chk('acme sees NONE of globex\'s', (await linesWith(ACME, 'globex tunnel bravo marker')) === 0);

  const rows = await logStore.search({
    orgId: ACME, since: 0, until: now() + 60000, term: 'acme tunnel alpha marker', limit: 5,
  });
  /* Applied by the SERVER here, unlike every other syslog path — the gateway
   * does not know which endpoint an address belongs to, and telling it would
   * mean shipping it the mapping this design keeps server-side. */
  chk('the device prefix is applied', !!rows[0] && rows[0].device === 'hq-core-sw-01');
  chk('...and the line is what the device sent',
    !!rows[0] && rows[0].line === 'e2e: acme tunnel alpha marker',
    JSON.stringify(rows[0]));

  // TCP through the same attribution path.
  await new Promise((res, rej) => {
    const c = net.connect({ port: TCP_PORT, host: '127.0.0.1', localAddress: '127.0.0.3' }, () => {
      c.write(frame('core-sw-02', 'globex tunnel tcp marker'), () => { c.end(); res(); });
    });
    c.on('error', rej);
  });
  await untilAsync(async () => (await linesWith(GLOBEX, 'globex tunnel tcp marker')) > 0, 20000);
  chk('TCP inside the tunnel is attributed the same way',
    (await linesWith(GLOBEX, 'globex tunnel tcp marker')) === 1);
  chk('...and still does not leak', (await linesWith(ACME, 'globex tunnel tcp marker')) === 0);

  // ── 7. addresses that are not a tenant ───────────────────────────────────
  /* Two different refusals on purpose. Outside the pool means the packet did
   * not come through the tunnel at all — the gateway is bound wrong or
   * something is forging — and that is not the same event as an address inside
   * the pool that simply belongs to nobody. */
  chk('an address outside the pool is refused as a bad request',
    (await asGateway('POST', '/v1/tunnel/logs',
      { sourceIp: '10.99.0.5', logs: [{ device: 'x', line: 'outside pool marker', sev: 5 }] })).status === 400);
  chk('...and the OUR-side address is outside it too',
    (await asGateway('POST', '/v1/tunnel/logs',
      { sourceIp: '127.0.0.1', logs: [{ device: 'x', line: 'server ip marker', sev: 5 }] })).status === 400);
  chk('an unallocated address inside the pool is a 404, a different answer',
    (await asGateway('POST', '/v1/tunnel/logs',
      { sourceIp: '127.9.9.9', logs: [{ device: 'x', line: 'unallocated marker', sev: 5 }] })).status === 404);
  chk('and none of the three wrote a line anywhere',
    (await linesWith(ACME, 'outside pool marker')) === 0
    && (await linesWith(ACME, 'server ip marker')) === 0
    && (await linesWith(GLOBEX, 'unallocated marker')) === 0);

  // ── 8. the disabled switch, and that it is a switch ──────────────────────
  await call(globex, 'PATCH', `/api/syslog/endpoints/${g.j.id}`, { enabled: false });
  const off = await asGateway('POST', '/v1/tunnel/logs',
    { sourceIp: '127.0.0.3', logs: [{ device: 'core-sw-02', line: 'while disabled marker', sev: 5 }] });
  chk('a disabled endpoint refuses its own address', off.status === 403);
  chk('...and nothing was written', (await linesWith(GLOBEX, 'while disabled marker')) === 0);
  await call(globex, 'PATCH', `/api/syslog/endpoints/${g.j.id}`, { enabled: true });
  const on = await asGateway('POST', '/v1/tunnel/logs',
    { sourceIp: '127.0.0.3', logs: [{ device: 'core-sw-02', line: 'after re-enable marker', sev: 5 }] });
  chk('re-enabling takes effect on the next batch, with no restart anywhere',
    on.status === 200);
  await untilAsync(async () => (await linesWith(GLOBEX, 'after re-enable marker')) > 0, 10000);
  chk('...and the line lands', (await linesWith(GLOBEX, 'after re-enable marker')) === 1);

  // ── 8b. a line is attributed by the peer list it ARRIVED under ───────────
  /* The gateway buffers. A line that arrives, sits in the queue (an outage, a
   * disabled endpoint backing off), and is shipped after a reconcile that gave
   * its address to ANOTHER organization used to be resolved at ship time — i.e.
   * written into the new holder's logs. Now the gateway resolves the address to
   * its endpoint when the line ARRIVES, queues per address-and-endpoint, and the
   * server refuses a batch whose endpoint no longer holds the address.
   *
   * "The original organization" cannot have it either, and that is not a gap:
   * an address only moves once its endpoint is DELETED (and rested), and a
   * deleted endpoint's credential is revoked on every path — a collector's
   * queued lines get a 401 for exactly this. So the claim is the absence in the
   * new holder, the new holder's own lines still landing beside it, and a
   * gateway that survives saying so. */
  const oldKey = peerKey();
  const oldEp = await mk(acme, 'Acme moving site', { peerPublicKey: oldKey });
  const X = oldEp.j.tunnelIp;
  chk('8b: the soon-to-move address is allocated', typeof X === 'string', JSON.stringify(oldEp.j));
  const applied = (key) => wgRan().some((l) => l === `set opscat peer ${key} allowed-ips ${X}/32`);
  chk('8b: ...and the gateway configures its peer', !!(await untilAsync(async () => applied(oldKey), 10000)));
  // Disabled, so its line is HELD: the gateway gets a 403 and backs off with it.
  await call(acme, 'PATCH', `/api/syslog/endpoints/${oldEp.j.id}`, { enabled: false });
  await sendUdp(X, 'moving-dev', 'buffered before reconcile marker');
  await sleep(800);
  await call(acme, 'DELETE', `/api/syslog/endpoints/${oldEp.j.id}`);
  await ageRests(31 * 60 * 1000);
  const newKey = peerKey();
  const newEp = await mk(globex, 'Globex inherits the address', { peerPublicKey: newKey });
  chk('8b: the address is given to another organization', newEp.j.tunnelIp === X, `${newEp.j.tunnelIp} vs ${X}`);
  chk('8b: ...and the gateway reconciles onto the new peer',
    !!(await untilAsync(async () => applied(newKey), 10000)));
  await sendUdp(X, 'new-dev', 'sent after reconcile marker');
  const parked = await untilAsync(async () => /refused — ignoring it/.test(tun.out.text)
    || (await linesWith(GLOBEX, 'buffered before reconcile marker')) > 0, 20000);
  await untilAsync(async () => (await linesWith(GLOBEX, 'sent after reconcile marker')) > 0, 20000);
  chk('8b: the held line was shipped, or refused, by now', !!parked, tun.out.text.slice(-600));
  chk('8b: a line that arrived under the OLD holder is NOT written to the new one',
    (await linesWith(GLOBEX, 'buffered before reconcile marker')) === 0);
  chk('8b: ...nor anywhere else', (await linesWith(ACME, 'buffered before reconcile marker')) === 0);
  chk('8b: the new holder\'s own line, from the same address, lands',
    (await linesWith(GLOBEX, 'sent after reconcile marker')) === 1);
  /* A 404 from the server used to run the COLLECTOR's answer to a refused key —
   * exit — so one stale peer restarted the process carrying every tunnel. */
  chk('8b: the gateway is still running after the refusal', tun.out.code === null, tun.out.text.slice(-400));
  await sendUdp(X, 'new-dev', 'after the refusal marker');
  chk('8b: ...and the parked stale queue does not park the new holder',
    !!(await untilAsync(async () => (await linesWith(GLOBEX, 'after the refusal marker')) > 0, 10000)));
  /* An address the gateway's peer list does not name has no endpoint to belong
   * to — it used to be shipped anyway and resolved by whatever held it at ship
   * time. Counted as unattributed, and never sent. */
  await sendUdp('127.0.0.250', 'nobody', 'unknown address marker');
  chk('8b: a line from an address no peer holds is dropped at the gateway, and SAID so',
    !!(await untilAsync(async () => /gateway: [1-9]\d* messages without a usable source address/.test(tun.out.text), 5000)),
    tun.out.text.slice(-400));
  chk('8b: ...and still the gateway runs', tun.out.code === null);
  /* The server half on its own: a batch naming an endpoint that does not hold
   * the address is refused even when the address IS held. */
  const wrongHolder = await asGateway('POST', '/v1/tunnel/logs', { sourceIp: X, endpointId: Number(oldEp.j.id),
    logs: [{ device: 'x', line: 'stale endpoint id marker', sev: 5 }] });
  chk('a batch for an endpoint that no longer holds the address is a 404', wrongHolder.status === 404,
    `${wrongHolder.status} ${JSON.stringify(wrongHolder.j)}`);
  chk('...and writes nothing, to either organization',
    (await linesWith(GLOBEX, 'stale endpoint id marker')) === 0 && (await linesWith(ACME, 'stale endpoint id marker')) === 0);
  const rightHolder = await asGateway('POST', '/v1/tunnel/logs', { sourceIp: X, endpointId: Number(newEp.j.id),
    logs: [{ device: 'x', line: 'right endpoint id marker', sev: 5 }] });
  chk('...while the holder\'s own id is accepted', rightHolder.status === 200, String(rightHolder.status));

  tun.child.kill('SIGKILL');

  // ── 9. the four ways it must refuse to start ─────────────────────────────
  /* The first is THE one. Attribution by source address is sound only because
   * WireGuard verified the address; bound to every interface the same code
   * would trust a spoofed UDP source from the internet. There is no safe
   * default, so the default is a refusal. */
  const wide = await startTunnel({ OPSCAT_BIND: '0.0.0.0' }, true);
  chk('binding every interface refuses to start', wide.out.code === 2);
  chk('...and says exactly why',
    /must name the tunnel address/.test(wide.out.text));
  const unbound = await startTunnel({ OPSCAT_BIND: null }, true);
  chk('so does no bind address at all — there is no safe default', unbound.out.code === 2);

  const withKey = await startTunnel({ OPSCAT_COLLECTOR_KEY: 'ocl_' + 'a'.repeat(48) }, true);
  chk('a tenant key in a tunnel gateway refuses to start', withKey.out.code === 2);
  const bothModes = await startTunnel({ OPSCAT_GATEWAY: '1' }, true);
  chk('being both gateways at once refuses to start', bothModes.out.code === 2);
  const noKey = await startTunnel({ OPSCAT_TUNNEL_GATEWAY_KEY: null }, true);
  chk('and no gateway key at all', noKey.out.code === 2);

  // ── 9b. a server that is not up yet at boot ──────────────────────────────
  /* Every production boot: compose starts the gateway beside `app`, the first
   * peer poll fails with "fetch failed", and the interface stayed EMPTY until
   * the next POLL_MS — five minutes, seen on 2026-10-28 and 2026-11-19. So the
   * poll interval here is set far beyond the harness's runtime: the only way a
   * peer can reach the stub `wg` in time is the retry path. The "server" is a
   * stub that starts listening only after the gateway has already failed once. */
  const LATE_PORT = 3174;
  const lateKey = peerKey();
  const late = await startTunnel({
    OPSCAT_URL: `http://127.0.0.1:${LATE_PORT}`,
    OPSCAT_TUNNEL_IF: 'late0',
    OPSCAT_UDP_PORT: '6716', OPSCAT_TCP_PORT: '6717',
    OPSCAT_POLL_MS: '600000',
    OPSCAT_PEER_RETRY_MS: '100',
  });
  chk('a gateway whose server is not up yet still starts its listeners',
    late.out.code === null && /listening tcp/.test(late.out.text));
  chk('...and says the first peer poll failed',
    /peer poll failed/.test(late.out.text) && /retrying in \d+ms/.test(late.out.text));
  const lateServer = http.createServer((req, res) => {
    const ok = req.url === '/v1/tunnel/peers' && req.headers.authorization === `Bearer ${GW_KEY}`;
    res.writeHead(ok ? 200 : 401, { 'content-type': 'application/json' });
    res.end(JSON.stringify(ok ? { peers: [{ ip: '127.0.0.9', publicKey: lateKey }] } : {}));
  });
  await new Promise((r) => lateServer.listen(LATE_PORT, '127.0.0.1', r));
  onExit(() => lateServer.close());
  const lateApplied = await untilAsync(async () => wgRan().some((l) =>
    l === `set late0 peer ${lateKey} allowed-ips 127.0.0.9/32`), 5000);
  chk('once the server answers, the peer is applied WITHOUT waiting a full poll interval',
    !!lateApplied);
  // Waited for, not read at once: the wg call above is seen through a file the
  // stub writes DURING the pass, the log line through a pipe after it.
  chk('...and the recovery is logged',
    !!(await untilAsync(async () => /peer poll recovered/.test(late.out.text), 3000)));
  late.child.kill('SIGKILL');
  lateServer.close();

  // ── 10. an instance with no tunnel does not have this door ───────────────
  /* 404 rather than 401: an instance running no gateway should look like one
   * that has never heard of the feature, rather than advertise a locked door. */
  const cfg = require('./src/config');
  const saved = cfg.tunnelGatewayKey;
  cfg.tunnelGatewayKey = '';
  chk('with no gateway key configured, the peer list is a 404',
    (await asGateway('GET', '/v1/tunnel/peers')).status === 404);
  chk('...and so is the ingest endpoint',
    (await asGateway('POST', '/v1/tunnel/logs', { sourceIp: '127.0.0.2', logs: [] })).status === 404);
  cfg.tunnelGatewayKey = saved;

  const savedNet = cfg.tunnelNet;
  cfg.tunnelNet = '';
  chk('an instance with no tunnel network refuses the mode outright',
    (await mk(acme, 'nope', { peerPublicKey: peerKey() })).status === 400);
  cfg.tunnelNet = savedNet;

  // ── 11. org scoping, unchanged by any of this ────────────────────────────
  chk('another org cannot read this endpoint',
    (await call(globex, 'GET', `/api/syslog/endpoints/${a.j.id}/config`)).status === 404);
  chk('...nor patch it',
    (await call(globex, 'PATCH', `/api/syslog/endpoints/${a.j.id}`, { name: 'theirs' })).status === 404);
  chk('...nor delete it',
    (await call(globex, 'DELETE', `/api/syslog/endpoints/${a.j.id}`)).status === 404);

  report();
})().catch(die);
