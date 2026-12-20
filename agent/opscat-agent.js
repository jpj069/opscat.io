#!/usr/bin/env node
'use strict';
/**
 * opscat-agent — single-file, dependency-free host agent for OpsCat.
 *
 * Runs on Linux servers. Every interval it ships a heartbeat + host metrics.
 * Optionally tails journald logs (--logs) and runs synthetic checks (--probe).
 *
 * Config via env vars or CLI flags (flags win):
 *   OPSCAT_URL          base URL of the OpsCat server         (--url)
 *   OPSCAT_AGENT_TOKEN  agent token (Bearer)                  (--token)
 *   OPSCAT_PROBE_KEY    synthetics probe key (Bearer)         (--probe-key)
 *   OPSCAT_PROBE_CONCURRENCY  checks in flight at once, default 16 (--concurrency)
 *   OPSCAT_PROBE_PUBLIC_ONLY  1 = refuse private/loopback/link-local targets. Set
 *                       by OpsCat's cloud-init on MANAGED nodes only; the server
 *                       also says so on every work list (see publicOnly below).
 *
 * Flags:
 *   --logs              ship journald logs to /v1/agents/logs
 *   --probe             run synthetic checks (needs OPSCAT_PROBE_KEY)
 *   --interval <sec>    metrics/heartbeat interval (default 60)
 *   --disk-path <path>  only report these filesystems (comma-separated mount
 *                       points). Default: every local disk on the host.
 *   --no-inventory      do not report open ports, OS, packages and services
 *   --dry-run           collect metrics once, print JSON, exit 0
 *   --dry-run --inventory   print the inventory instead of the metrics
 *   --help              show usage
 *
 * Requires Node >= 18 (global fetch, AbortController).
 */

const os = require('os');
const fs = require('fs');
const net = require('net');
const dns = require('dns');
const http = require('http');
const https = require('https');
const { execFile, spawn } = require('child_process');
const readline = require('readline');

const VERSION = '0.8.0';
const HTTP_TIMEOUT_MS = 10000;
const LOG_QUEUE_CAP = 2000;
const LOG_BATCH = 100;
const LOG_FLUSH_MS = 5000;
/* The work list is refreshed every 30 s, but due-ness is evaluated every 5 s —
 * and those used to be the same number, which is why a 60 s check could run
 * every 90 s. `due` is `now - last >= intervalS * 1000`, so on a 30 s grid a
 * timer firing two milliseconds early misses the boundary and waits a whole
 * further period. Measured, not theorised: docs/BENCHMARKS.md § 4.5.
 *
 * Splitting them costs nothing at the control plane — the list is cached
 * between refreshes — and puts the granularity where the server's own
 * scheduler has it (engine/synthetics.js ticks at 5 s). */
const PROBE_LIST_MS = 30000;
const PROBE_TICK_MS = 5000;
/* 16, and the number came off a real node rather than a guess (BENCHMARKS
 * §6.0.1). On the t3.small the fleet provisions, the pool trades throughput
 * against the LATENCY THIS PRODUCT EXISTS TO REPORT, not against CPU — the box
 * never passed 0.44 of its 2 cores at any setting. Against a target pinned at
 * 150 ms, p50 measured 160 ms at 8, 164 ms at 16, 182 ms at 32 and 261 ms at
 * 64: past 16, what is being reported as the site's latency is increasingly the
 * agent's own queue.
 *
 * So 16 is where capacity is nearly free (+41% for +2% latency, ~1,900 →
 * ~2,600 checks at a 60 s interval) and 32 is where it stops being. It also
 * stays under the node class's sustained CPU allowance (0.23 of the 0.4 vCPU a
 * t3.small holds without burning credits), which 32 does not.
 *
 * Deployed agents pick this up on their next self-update, so a change here is
 * a change to every sensor in the field — measure before moving it again. */
const PROBE_CONCURRENCY = 16;

// --- config ----------------------------------------------------------------
function parseArgs(argv) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const key = a.slice(2);
      const next = argv[i + 1];
      // boolean flags
      if (['logs', 'probe', 'dry-run', 'help', 'no-auto-update', 'inventory', 'no-inventory'].includes(key)) { out[key] = true; continue; }
      if (next !== undefined && !next.startsWith('--')) { out[key] = next; i++; }
      else out[key] = true;
    } else {
      out._.push(a);
    }
  }
  return out;
}

const args = parseArgs(process.argv.slice(2));

if (args.help) { printHelp(); process.exit(0); }

const cfg = {
  url: String(args.url || process.env.OPSCAT_URL || '').replace(/\/+$/, ''),
  token: args.token || process.env.OPSCAT_AGENT_TOKEN || '',
  probeKey: args['probe-key'] || process.env.OPSCAT_PROBE_KEY || '',
  interval: Math.max(5, parseInt(args.interval, 10) || 60),
  /* Explicit mount points to report, or null = discover every local disk.
   * The default used to be '/', which left a data volume mounted elsewhere
   * unmonitored — the one disk on a box that actually fills up. */
  diskPaths: args['disk-path']
    ? String(args['disk-path']).split(',').map((p) => p.trim()).filter(Boolean)
    : null,
  logs: !!args.logs,
  probe: !!args.probe,
  /* How many checks may be in flight at once. The old loop was strictly
   * sequential, which made one node's capacity `interval / per-check` — about
   * 385 checks a minute against a site 50 ms away, while the box itself
   * saturates at ~473 checks a SECOND (docs/BENCHMARKS.md § 6). The limit was
   * the loop, not the hardware, and four agent processes on the same two cores
   * multiplied throughput by exactly four. A pool does the same inside one
   * process, with one probe key and one 90 MB heap instead of four. */
  // Mirrors `agents.auto_update`, which defaults to 1: an agent we shipped keeps
  // itself current unless the operator says otherwise.
  autoUpdate: args['auto-update'] !== 'false' && args['no-auto-update'] !== true
    && process.env.OPSCAT_AUTO_UPDATE !== '0',
  concurrency: Math.max(1, Math.min(64,
    parseInt(args.concurrency || process.env.OPSCAT_PROBE_CONCURRENCY, 10) || PROBE_CONCURRENCY)),
  dryRun: !!args['dry-run'],
  inventory: args['no-inventory'] !== true,
  dryRunInventory: !!args.inventory,
};

// --- logging (never leak secrets) ------------------------------------------
function sanitize(s) {
  s = String(s == null ? '' : s);
  if (cfg.token) s = s.split(cfg.token).join('***');
  if (cfg.probeKey) s = s.split(cfg.probeKey).join('***');
  return s;
}
function logErr(ctx, msg) {
  process.stderr.write('[opscat-agent] ' + new Date().toISOString() + ' ' + ctx + ' failed: ' + sanitize(msg) + '\n');
}
function logInfo(msg) {
  process.stderr.write('[opscat-agent] ' + new Date().toISOString() + ' ' + sanitize(msg) + '\n');
}

// --- tiny helpers ----------------------------------------------------------
// NOTE: this is a long-running daemon, so timers are intentionally NOT unref'd —
// the metrics interval is what keeps the process alive.
const sleep = (ms) => new Promise((r) => { setTimeout(r, ms); });
const round2 = (n) => (Number.isFinite(n) ? Math.round(n * 100) / 100 : n);
function withTimeout(promise, ms, label) {
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error((label || 'operation') + ' timeout')), ms);
    promise.then((v) => { clearTimeout(t); resolve(v); }, (e) => { clearTimeout(t); reject(e); });
  });
}

// --- HTTP ------------------------------------------------------------------
async function httpJson(method, path, token, body, extraHeaders) {
  const url = cfg.url + path;
  const ctrl = new AbortController();
  const to = setTimeout(() => ctrl.abort(), HTTP_TIMEOUT_MS);
  try {
    const res = await fetch(url, {
      method,
      headers: Object.assign(
        { 'Content-Type': 'application/json' },
        token ? { Authorization: 'Bearer ' + token } : {},
        extraHeaders || {}
      ),
      body: body != null ? JSON.stringify(body) : undefined,
      signal: ctrl.signal,
    });
    let data = null;
    try { data = await res.json(); } catch (e) { /* non-JSON / empty */ }
    return { ok: res.ok, status: res.status, data, headers: res.headers };
  } finally {
    clearTimeout(to);
  }
}

async function safePost(path, token, body, ctx) {
  try {
    const r = await httpJson('POST', path, token, body);
    if (!r.ok) { logErr(ctx, 'HTTP ' + r.status); return null; }
    return r.data;
  } catch (e) {
    logErr(ctx, e && e.name === 'AbortError' ? 'timeout' : (e && e.message) || String(e));
    return null;
  }
}

// --- metrics collection (Linux) --------------------------------------------
function readCpuSample() {
  const first = fs.readFileSync('/proc/stat', 'utf8').split('\n', 1)[0];
  // "cpu  user nice system idle iowait irq softirq steal guest guest_nice"
  const parts = first.trim().split(/\s+/).slice(1).map(Number);
  const idle = (parts[3] || 0) + (parts[4] || 0); // idle + iowait counted as idle
  const total = parts.reduce((a, b) => a + (Number.isFinite(b) ? b : 0), 0);
  return { idle, total };
}

async function cpuPercent() {
  try {
    const a = readCpuSample();
    await sleep(1000);
    const b = readCpuSample();
    const idleD = b.idle - a.idle;
    const totalD = b.total - a.total;
    if (totalD <= 0) return 0;
    const pct = 100 * (1 - idleD / totalD);
    return round2(Math.max(0, Math.min(100, pct)));
  } catch (e) {
    return 0;
  }
}

function memInfo() {
  try {
    const txt = fs.readFileSync('/proc/meminfo', 'utf8');
    const kb = (key) => {
      const m = txt.match(new RegExp('^' + key + ':\\s+(\\d+)\\s*kB', 'm'));
      return m ? Number(m[1]) * 1024 : null;
    };
    const total = kb('MemTotal');
    const avail = kb('MemAvailable');
    return {
      memTotal: total || 0,
      memUsed: (total != null && avail != null) ? total - avail : 0,
    };
  } catch (e) {
    return { memTotal: 0, memUsed: 0 };
  }
}

function netCounters() {
  let netRx = 0, netTx = 0;
  try {
    const lines = fs.readFileSync('/proc/net/dev', 'utf8').split('\n');
    for (const l of lines) {
      const idx = l.indexOf(':');
      if (idx < 0) continue;
      const iface = l.slice(0, idx).trim();
      if (!iface || iface === 'lo') continue;
      const cols = l.slice(idx + 1).trim().split(/\s+/).map(Number);
      // receive bytes = col 0, transmit bytes = col 8
      netRx += cols[0] || 0;
      netTx += cols[8] || 0;
    }
  } catch (e) { /* ignore */ }
  return { netRx, netTx };
}

/* Filesystem types that are a real, local disk. Everything else in
 * /proc/mounts is either virtual (tmpfs, proc, overlay, squashfs …) or a
 * network mount (nfs, cifs) — and `df` on a hung network mount blocks, so those
 * are only ever reported when named explicitly with --disk-path. vfat is left
 * out on purpose: on a server it is the EFI partition, which never fills. */
const DISK_FSTYPES = new Set(['ext2', 'ext3', 'ext4', 'xfs', 'btrfs', 'zfs', 'f2fs', 'jfs',
  'reiserfs', 'bcachefs', 'ntfs', 'ntfs3', 'exfat']);
const MAX_DISKS = 16;

// /proc/mounts escapes space, tab, newline and backslash as octal (\040 …).
function unescapeMount(s) {
  return s.replace(/\\([0-7]{3})/g, (_, o) => String.fromCharCode(parseInt(o, 8)));
}

/* Every local disk, once. One device is often mounted several times (bind
 * mounts, btrfs subvolumes), and reporting each would raise the same alert N
 * times — so keep one mount point per device: a writable mount before a
 * read-only one, then '/' if it is one of them, else the shortest path.
 *
 * A read-only mount IS reported, flagged `readonly`. The server needs it: a
 * filesystem the kernel remounted read-only after an I/O error looks exactly
 * like this, and it can only tell "broke just now" from "a mounted image,
 * read-only by design" by having seen the same mount writable before.
 * Returns [] when /proc/mounts is unreadable (not Linux). */
function discoverMounts() {
  let text;
  try { text = fs.readFileSync('/proc/mounts', 'utf8'); } catch (e) { return []; }
  const byDevice = new Map();
  for (const line of text.split('\n')) {
    const cols = line.split(' ');
    if (cols.length < 4 || !DISK_FSTYPES.has(cols[2])) continue;
    const readonly = cols[3].split(',').includes('ro');
    const device = unescapeMount(cols[0]);
    const mount = unescapeMount(cols[1]);
    const cur = byDevice.get(device);
    const better = !cur
      || (cur.readonly && !readonly)
      || (cur.readonly === readonly
        && (mount === '/' || (cur.mount !== '/' && mount.length < cur.mount.length)));
    if (better) byDevice.set(device, { mount, device, fstype: cols[2], readonly });
  }
  return [...byDevice.values()]
    .sort((a, b) => (a.mount === '/' ? -1 : b.mount === '/' ? 1 : a.mount.localeCompare(b.mount)))
    .slice(0, MAX_DISKS);
}

// `df <flag> <mount>` → the numbers of its last line, or null.
function dfRow(flag, mount) {
  return new Promise((resolve) => {
    execFile('df', [flag, mount], { timeout: 5000 }, (err, stdout) => {
      if (err || !stdout) return resolve(null);
      const lines = stdout.trim().split('\n');
      const cols = lines[lines.length - 1].trim().split(/\s+/);
      // df -kP: Filesystem 1024-blocks Used Available Capacity Mounted-on
      // df -iP: Filesystem Inodes      IUsed IFree     IUse%    Mounted-on
      const total = Number(cols[1]);
      const used = Number(cols[2]);
      if (!Number.isFinite(total) || !Number.isFinite(used)) return resolve(null);
      resolve({ device: cols[0], total, used });
    });
  });
}

/* The last good reading per mount. `df` has a 5 s timeout, and on a box under
 * heavy I/O it can miss it for one cycle. Dropping the disk from that one
 * report would read, on the server, as "the disk is gone" — the loudest disk
 * alert there is. So a failed reading is bridged with the previous one for a
 * few cycles; a disk that stays unreadable longer than that IS a finding. */
const lastGoodDisk = new Map();
const DISK_BRIDGE_CYCLES = 3;

/* One entry per disk: { mount, device, fstype, readonly, used, total,
 * inodesUsed, inodesTotal } — sizes in bytes. Inodes are null where the
 * filesystem does not count them (btrfs reports 0). */
async function collectDisks() {
  const explicit = cfg.diskPaths;
  let targets = explicit
    ? explicit.slice(0, MAX_DISKS).map((mount) => ({ mount, device: null, fstype: null, readonly: false }))
    : discoverMounts();
  if (!targets.length) targets = [{ mount: '/', device: null, fstype: null, readonly: false }];
  const read = await Promise.all(targets.map(async (t) => {
    const [space, inodes] = await Promise.all([dfRow('-kP', t.mount), dfRow('-iP', t.mount)]);
    return { t, space, inodes };
  }));
  const out = [];
  for (const { t, space, inodes } of read) {
    let disk = null;
    if (space && space.total > 0) {
      disk = {
        mount: t.mount, device: t.device || space.device, fstype: t.fstype, readonly: !!t.readonly,
        used: space.used * 1024, total: space.total * 1024,
        inodesUsed: inodes && inodes.total > 0 ? inodes.used : null,
        inodesTotal: inodes && inodes.total > 0 ? inodes.total : null,
      };
      lastGoodDisk.set(t.mount, { disk, misses: 0 });
    } else {
      const prev = lastGoodDisk.get(t.mount);
      if (prev && prev.misses < DISK_BRIDGE_CYCLES) {
        prev.misses += 1;
        disk = { ...prev.disk, readonly: !!t.readonly };
      }
    }
    if (disk) out.push(disk);
  }
  return out;
}

async function collectMetrics() {
  const cpuP = cpuPercent();          // takes ~1s
  const diskP = collectDisks();
  const cpuPct = await cpuP;
  const { memUsed, memTotal } = memInfo();
  const disks = await diskP;
  /* diskUsed/diskTotal stay in the payload for servers older than the `disks`
   * list: the root filesystem, or the first disk when '/' is not reported. */
  const primary = disks.find((d) => d.mount === '/') || disks[0];
  const diskUsed = primary ? primary.used : 0;
  const diskTotal = primary ? primary.total : 0;
  const { netRx, netTx } = netCounters();
  return {
    cpuPct,
    load1: round2(os.loadavg()[0]),
    memUsed,
    memTotal,
    diskUsed,
    diskTotal,
    disks,
    netRx,
    netTx,
  };
}

// --- self-update -------------------------------------------------------------
// The server bundles its matching agent script; when the heartbeat reports
// updateAvailable, download it, replace THIS file atomically and exit — the
// systemd unit (Restart=always) relaunches the new version.
let updating = false;
async function selfUpdate() {
  if (updating) return;
  updating = true;
  try {
    const res = await fetch(cfg.url + '/v1/agents/update', {
      headers: { Authorization: 'Bearer ' + cfg.token },
    });
    if (!res.ok) { logErr('update', 'HTTP ' + res.status); updating = false; return; }
    const script = await res.text();
    const m = /const VERSION = '([^']+)'/.exec(script);
    if (!m || m[1] === VERSION || script.length < 10000) {
      logErr('update', 'refusing update: implausible script payload');
      updating = false;
      return;
    }
    fs.writeFileSync(__filename + '.new', script, { mode: 0o755 });
    fs.renameSync(__filename + '.new', __filename);
    logInfo('self-update ' + VERSION + ' -> ' + m[1] + ' installed; exiting for restart');
    setTimeout(() => process.exit(0), 300);
  } catch (e) {
    logErr('update', (e && e.message) || String(e));
    updating = false;
  }
}

// --- container stats (docker CLI; silently off when docker is absent) -------
let dockerAvailable = null; // null = not probed yet
function execCmd(cmd, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(cmd, args, { timeout: timeoutMs, maxBuffer: 1024 * 1024 }, (err, stdout) => {
      resolve({ err, stdout: String(stdout || '') });
    });
  });
}
function parseSize(s) {
  const m = /^([\d.]+)\s*([KMGT]?i?B)$/i.exec(String(s || '').trim());
  if (!m) return null;
  const mult = { b: 1, kb: 1e3, kib: 1024, mb: 1e6, mib: 1048576, gb: 1e9, gib: 1073741824,
    tb: 1e12, tib: 1099511627776 }[m[2].toLowerCase()] || 1;
  return Math.round(parseFloat(m[1]) * mult);
}
async function collectContainers() {
  if (dockerAvailable === false) return null;
  const ps = await execCmd('docker', ['ps', '-a', '--format', '{{json .}}'], 10000);
  if (ps.err) {
    if (dockerAvailable === null) logInfo('docker not available — container monitoring disabled');
    dockerAvailable = false;
    return null;
  }
  dockerAvailable = true;
  const byName = new Map();
  for (const line of ps.stdout.split('\n').filter(Boolean)) {
    try {
      const c = JSON.parse(line);
      byName.set(c.Names, { name: c.Names, image: c.Image, state: String(c.State || '').toLowerCase() });
    } catch (e) { /* skip malformed line */ }
  }
  const stats = await execCmd('docker', ['stats', '--no-stream', '--format', '{{json .}}'], 15000);
  if (!stats.err) {
    for (const line of stats.stdout.split('\n').filter(Boolean)) {
      try {
        const s = JSON.parse(line);
        const c = byName.get(s.Name);
        if (!c) continue;
        c.cpuPct = parseFloat(String(s.CPUPerc).replace('%', ''));
        const mem = String(s.MemUsage || '').split('/');
        c.memUsed = parseSize(mem[0]);
        c.memLimit = parseSize(mem[1]);
      } catch (e) { /* skip malformed line */ }
    }
  }
  return Array.from(byName.values());
}

// --- inventory: open ports, OS, packages, services ---------------------------
/* What is on this box, as opposed to how it is doing: which ports listen, which
 * OS and packages are installed, which services run. It changes rarely, so it
 * is collected every INVENTORY_EVERY_MS rather than every tick, and the package
 * list — a few thousand lines — travels only when its hash changed.
 *
 * Every part is independent and null means NOT KNOWN (the tool is missing),
 * which the server must not read as "nothing is listening / installed". */
const INVENTORY_EVERY_MS = 10 * 60 * 1000;
const crypto = require('crypto');

function execBig(cmd, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(cmd, args, { timeout: timeoutMs, maxBuffer: 16 * 1024 * 1024 }, (err, stdout) => {
      resolve({ err, stdout: String(stdout || '') });
    });
  });
}

function osInfo() {
  const out = { id: null, versionId: null, name: null, kernel: os.release(), arch: os.arch() };
  try {
    for (const line of fs.readFileSync('/etc/os-release', 'utf8').split('\n')) {
      const m = /^([A-Z_]+)=(.*)$/.exec(line.trim());
      if (!m) continue;
      const v = m[2].replace(/^["']|["']$/g, '');
      if (m[1] === 'ID') out.id = v;
      else if (m[1] === 'VERSION_ID') out.versionId = v;
      else if (m[1] === 'PRETTY_NAME') out.name = v;
    }
  } catch (e) { /* not a systemd-era distro */ }
  return out;
}

/* `ss -Hlntup`, one listener per (proto, addr, port):
 *   tcp LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:(("nginx",pid=1,fd=6),…)
 *   udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:(("systemd-resolve",…))
 * The process name needs root; without it the column is simply absent. */
function parseListeners(text) {
  const seen = new Map();
  for (const line of text.split('\n')) {
    const cols = line.trim().split(/\s+/);
    if (cols.length < 5 || (cols[0] !== 'tcp' && cols[0] !== 'udp')) continue;
    const local = cols[4];
    const i = local.lastIndexOf(':');
    if (i < 0) continue;
    const port = parseInt(local.slice(i + 1), 10);
    if (!Number.isInteger(port) || port < 1 || port > 65535) continue;
    const addr = local.slice(0, i).replace(/%.*$/, '').replace(/^\[|\]$/g, '') || '*';
    const pm = /users:\(\("([^"]+)"/.exec(line);
    const key = `${cols[0]}/${addr}:${port}`;
    if (!seen.has(key)) seen.set(key, { proto: cols[0], addr, port, process: pm ? pm[1] : null });
  }
  return [...seen.values()].sort((a, b) => a.port - b.port || a.proto.localeCompare(b.proto)
    || a.addr.localeCompare(b.addr));
}

/* Without `ss` (a minimal container), /proc/net still lists the sockets —
 * minus the process name. Addresses are hex, each 32-bit word in host byte
 * order, so the four bytes of a word are read back to front. */
function hexAddr(hex) {
  const word = (w) => [6, 4, 2, 0].map((i) => parseInt(w.slice(i, i + 2), 16));
  if (hex.length === 8) return word(hex).join('.');
  const bytes = [0, 8, 16, 24].flatMap((o) => word(hex.slice(o, o + 8)));
  if (bytes.every((b) => b === 0)) return '::';
  if (bytes.slice(0, 15).every((b) => b === 0) && bytes[15] === 1) return '::1';
  const groups = [];
  for (let i = 0; i < 16; i += 2) groups.push(((bytes[i] << 8) | bytes[i + 1]).toString(16));
  return groups.join(':');
}
function procListeners() {
  const seen = new Map();
  // TCP: state 0A is LISTEN. UDP has no listen state — every bound socket counts.
  const files = [['tcp', '/proc/net/tcp', '0A'], ['tcp', '/proc/net/tcp6', '0A'],
    ['udp', '/proc/net/udp', null], ['udp', '/proc/net/udp6', null]];
  let any = false;
  for (const [proto, file, state] of files) {
    let text;
    try { text = fs.readFileSync(file, 'utf8'); } catch (e) { continue; }
    any = true;
    for (const line of text.split('\n').slice(1)) {
      const cols = line.trim().split(/\s+/);
      if (cols.length < 4 || (state && cols[3] !== state)) continue;
      const i = cols[1].lastIndexOf(':');
      const port = parseInt(cols[1].slice(i + 1), 16);
      if (!Number.isInteger(port) || port < 1) continue;
      const addr = hexAddr(cols[1].slice(0, i));
      const key = `${proto}/${addr}:${port}`;
      if (!seen.has(key)) seen.set(key, { proto, addr, port, process: null });
    }
  }
  if (!any) return null;
  return [...seen.values()].sort((x, y) => x.port - y.port || x.proto.localeCompare(y.proto)
    || x.addr.localeCompare(y.addr));
}

async function collectListeners() {
  const r = await execBig('ss', ['-Hlntup'], 10000);
  return r.err ? procListeners() : parseListeners(r.stdout);
}

/* Installed packages as [name, version] pairs, from whichever package manager
 * the distro has. Only what the package manager knows — software unpacked by
 * hand or pulled in by npm/pip is not in here, and saying so beats guessing. */
async function collectPackages() {
  let manager = null;
  let list = [];
  const dpkg = await execBig('dpkg-query', ['-W', '-f', '${db:Status-Abbrev}\t${Package}\t${Version}\n'], 20000);
  if (!dpkg.err && dpkg.stdout) {
    manager = 'dpkg';
    for (const line of dpkg.stdout.split('\n')) {
      const c = line.split('\t');
      if (c.length === 3 && c[0].startsWith('ii')) list.push([c[1], c[2]]);
    }
  } else {
    const rpm = await execBig('rpm', ['-qa', '--qf', '%{NAME}\t%{VERSION}-%{RELEASE}\n'], 30000);
    if (!rpm.err && rpm.stdout) {
      manager = 'rpm';
      for (const line of rpm.stdout.split('\n')) {
        const c = line.split('\t');
        if (c.length === 2 && c[0]) list.push([c[0], c[1]]);
      }
    } else {
      const apk = await execBig('apk', ['info', '-v'], 20000);
      if (!apk.err && apk.stdout) {
        manager = 'apk';
        for (const line of apk.stdout.split('\n')) {
          const m = /^(.+)-(\d[^-]*-r\d+)$/.exec(line.trim());
          if (m) list.push([m[1], m[2]]);
        }
      }
    }
  }
  if (!manager) return null;
  list = list.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  const hash = crypto.createHash('sha256').update(list.map((p) => p.join('=')).join('\n')).digest('hex');
  return { manager, hash, list };
}

async function collectServices() {
  const r = await execBig('systemctl', ['list-units', '--type=service', '--state=running',
    '--no-legend', '--plain', '--no-pager'], 10000);
  if (r.err) return null;
  return r.stdout.split('\n').map((l) => l.trim().split(/\s+/)[0]).filter(Boolean)
    .map((u) => u.replace(/\.service$/, '')).sort();
}

async function collectInventory() {
  const [ports, packages, services] = await Promise.all([collectListeners(), collectPackages(), collectServices()]);
  return { os: osInfo(), ports, services, packages };
}

/* Tell the server which address this host connects from — once per IP family,
 * by forcing the connection onto that family. The server stores the SOURCE
 * address it sees (the body is empty and ignored), and that is the only
 * address its outside-in port check will connect to. Both families, because a
 * host that prefers IPv6 would otherwise never show its IPv4 address, and a
 * container-published port is typically reachable on IPv4 only. A family the
 * host has no route for simply fails, quietly. */
function pingAddress(family) {
  return new Promise((resolve) => {
    let u;
    try { u = new URL(cfg.url + '/v1/agents/address'); } catch (e) { return resolve(false); }
    const mod = u.protocol === 'http:' ? require('http') : require('https');
    const req = mod.request({
      hostname: u.hostname.replace(/^\[|\]$/g, ''),
      port: u.port || (u.protocol === 'http:' ? 80 : 443),
      path: u.pathname, method: 'POST', family, timeout: HTTP_TIMEOUT_MS,
      headers: { Authorization: 'Bearer ' + cfg.token, 'Content-Type': 'application/json', 'Content-Length': 2 },
    }, (res) => { res.resume(); res.on('end', () => resolve(res.statusCode === 200)); });
    req.on('timeout', () => req.destroy());
    req.on('error', () => resolve(false));
    req.end('{}');
    return undefined;
  });
}

/* The package list is sent when its hash differs from the last one the server
 * confirmed. The server can also ask for it (`needPackages`) — it has no copy
 * after a fresh install or a restore — and gets it on the next round. */
let lastInventoryAt = 0;
let confirmedPackagesHash = null;
async function reportInventory() {
  if (!cfg.inventory || Date.now() - lastInventoryAt < INVENTORY_EVERY_MS) return;
  lastInventoryAt = Date.now();
  const inv = await collectInventory();
  const pk = inv.packages;
  const sendList = pk && pk.hash !== confirmedPackagesHash;
  const res = await safePost('/v1/agents/inventory', cfg.token, {
    os: inv.os, ports: inv.ports, services: inv.services,
    packageManager: pk ? pk.manager : null,
    packagesHash: pk ? pk.hash : null,
    ...(sendList ? { packages: pk.list } : {}),
  }, 'inventory');
  if (!res) { lastInventoryAt = 0; return; }       // try again next tick
  confirmedPackagesHash = res.needPackages ? null : (pk ? pk.hash : null);
  if (res.needPackages) lastInventoryAt = 0;
  await Promise.all([pingAddress(4), pingAddress(6)]);
}

// --- heartbeat + metrics tick ----------------------------------------------
async function tick() {
  const hb = await safePost('/v1/agents/heartbeat', cfg.token, {
    hostname: os.hostname(),
    platform: os.platform() + ' ' + os.release(),
    version: VERSION,
  }, 'heartbeat');
  if (hb && hb.updateAvailable) selfUpdate();

  const metrics = await collectMetrics();
  await safePost('/v1/agents/metrics', cfg.token, metrics, 'metrics');

  const containers = await collectContainers();
  if (containers && containers.length) {
    await safePost('/v1/agents/containers', cfg.token, { containers }, 'containers');
  }

  await reportInventory();
}

// --- log shipping (journald) -----------------------------------------------
let logQueue = [];
let journalProc = null;
let logFlushTimer = null;

function enqueueLog(entry) {
  if (logQueue.length >= LOG_QUEUE_CAP) logQueue.shift(); // drop-oldest
  logQueue.push(entry);
  if (logQueue.length >= LOG_BATCH) flushLogs();
}

async function flushLogs() {
  if (!logQueue.length) return;
  const batch = logQueue.splice(0, LOG_BATCH);
  await safePost('/v1/agents/logs', cfg.token, { logs: batch }, 'agent-logs');
}

function handleJournalLine(line) {
  if (!line) return;
  let j;
  try { j = JSON.parse(line); } catch (e) { return; }

  let msg = j.MESSAGE;
  if (Array.isArray(msg)) { try { msg = Buffer.from(msg).toString('utf8'); } catch (e) { msg = ''; } }
  if (typeof msg !== 'string') msg = msg == null ? '' : String(msg);
  if (!msg) return;                          // skip empty MESSAGE
  if (/opscat/i.test(msg)) return;           // avoid feedback loops

  const device = (typeof j._HOSTNAME === 'string' && j._HOSTNAME) ? j._HOSTNAME : os.hostname();
  let sev = parseInt(j.PRIORITY, 10);
  if (!Number.isInteger(sev)) sev = 6;
  sev = Math.min(7, Math.max(0, sev));

  const entry = { device: String(device).slice(0, 100), line: msg.slice(0, 8192), sev };
  const us = Number(j.__REALTIME_TIMESTAMP);
  if (Number.isFinite(us) && us > 0) entry.ts = Math.floor(us / 1000); // µs → ms
  enqueueLog(entry);
}

function spawnJournal() {
  try {
    journalProc = spawn('journalctl', ['-f', '-o', 'json', '-n', '0'], { stdio: ['ignore', 'pipe', 'ignore'] });
  } catch (e) {
    logErr('journalctl', (e && e.message) || String(e));
    scheduleJournalRestart();
    return;
  }
  const rl = readline.createInterface({ input: journalProc.stdout });
  rl.on('line', (line) => { try { handleJournalLine(line); } catch (e) { /* ignore */ } });
  journalProc.on('error', (e) => { logErr('journalctl', (e && e.message) || String(e)); });
  journalProc.on('exit', () => {
    if (shuttingDown) return;
    logErr('journalctl', 'exited; restarting in 10s');
    scheduleJournalRestart();
  });
}

function scheduleJournalRestart() {
  if (shuttingDown) return;
  setTimeout(() => { if (!shuttingDown) spawnJournal(); }, 10000);
}

function startLogShipping() {
  logFlushTimer = setInterval(() => { flushLogs().catch(() => {}); }, LOG_FLUSH_MS);
  spawnJournal();
}

// --- managed sensors probe the public internet only --------------------------
/* A MANAGED node is ours: it runs in OpsCat's cloud account and serves every
 * organisation that booked its location. Pointed at 169.254.169.254, the VPC's
 * 10/8, or its own loopback, a tenant's check is a request-forgery primitive
 * into our infrastructure — and the result row it reports back (status,
 * latency, DNS answers) is the channel the answer leaves through. The server
 * has refused private targets for its OWN prober for a long time; the remote
 * agent had no such rule, so the same check that the server would refuse ran
 * here unchallenged.
 *
 * A tenant's own sensor (self-hosted, or bring-your-own-cloud) is the
 * opposite case: probing the switch behind its own firewall is what it is
 * installed for. So the rule is OFF by default and switched on by two things,
 * both of which the SERVER controls rather than the box:
 *
 *   1. OPSCAT_PROBE_PUBLIC_ONLY=1, written into /etc/opscat-agent.env by the
 *      cloud-init the server renders for a managed node, and
 *   2. `X-OpsCat-Probe-Scope: public-only` on the work-list response, which the
 *      server sends for every managed location. That is what reaches nodes that
 *      were provisioned before (1) existed, once they run this binary.
 *
 * Either one turns it on, and once on it stays on for the life of the process:
 * a later response that lacks the header (a proxy that drops it, an older
 * server during a rollback) must not quietly reopen the door.
 *
 * The decision is made on NUMBERS, never on the spelling, and is a copy of
 * server/src/lib/ssrf.js — this file is downloaded on its own and cannot
 * require the server's module. e2e-sensors compares the two over a table of
 * addresses so the copies cannot drift apart unnoticed. */
let publicOnly = process.env.OPSCAT_PROBE_PUBLIC_ONLY === '1';
const PUBLIC_ONLY_SCOPE = 'public-only';
const PRIVATE_REFUSED = 'target resolves to a private address — not allowed on a managed sensor';
const RESOLVER_REFUSED = 'the resolver is a private address — not allowed on a managed sensor';

const V4_NOT_PUBLIC = [
  ['0.0.0.0', 8],        // "this network" — 0.0.0.0 connects to localhost on Linux
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],    // carrier-grade NAT; also where some clouds put internal services
  ['127.0.0.0', 8],
  ['169.254.0.0', 16],   // link-local, incl. the metadata service and the AWS resolver
  ['172.16.0.0', 12],
  ['192.0.0.0', 24],
  ['192.88.99.0', 24],
  ['192.168.0.0', 16],
  ['198.18.0.0', 15],    // benchmarking — routed inside more than one provider's network
  ['224.0.0.0', 4],      // multicast
  ['240.0.0.0', 4],      // reserved, incl. broadcast
].map(([base, bits]) => ({ base: v4ToInt(base), mask: bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0 }));

function v4ToInt(ip) {
  const p = ip.split('.').map(Number);
  return (((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3]) >>> 0;
}
const v4NotPublic = (n) => V4_NOT_PUBLIC.some((b) => ((n & b.mask) >>> 0) === b.base);

// An IPv6 address as its eight 16-bit groups, or null. Any spelling.
function v6Groups(ip) {
  let s = ip.toLowerCase();
  const zone = s.indexOf('%');
  if (zone >= 0) s = s.slice(0, zone);
  const tailAt = s.lastIndexOf(':') + 1;  // ::ffff:127.0.0.1 — a dotted tail is two groups
  if (s.slice(tailAt).includes('.')) {
    if (!net.isIPv4(s.slice(tailAt))) return null;
    const n = v4ToInt(s.slice(tailAt));
    s = s.slice(0, tailAt) + (n >>> 16).toString(16) + ':' + (n & 0xffff).toString(16);
  }
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':') : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const fill = halves.length === 2 ? 8 - head.length - tail.length : 0;
  if (fill < 0) return null;
  const groups = head.concat(new Array(fill).fill('0'), tail).map((g) => parseInt(g, 16));
  return groups.length === 8 && groups.every((g) => g >= 0 && g <= 0xffff) ? groups : null;
}

function v6NotPublic(g) {
  const v4At = (i) => ((g[i] << 16) >>> 0) + g[i + 1];
  const zeroTo = (n) => g.slice(0, n).every((x) => x === 0);
  // An IPv4 address in an IPv6 costume is judged as the IPv4 address it is.
  if (zeroTo(5) && g[5] === 0xffff) return v4NotPublic(v4At(6));        // ::ffff:a.b.c.d
  if (zeroTo(6)) return true;                                           // ::, ::1, ::a.b.c.d
  if (g[0] === 0x64 && g[1] === 0xff9b && g.slice(2, 6).every((x) => x === 0)) {
    return v4NotPublic(v4At(6));                                        // NAT64
  }
  if (g[0] === 0x2002) return v4NotPublic(v4At(1));                     // 6to4
  if ((g[0] & 0xe000) !== 0x2000) return true;                          // outside 2000::/3
  if (g[0] === 0x2001 && g[1] < 0x200) return true;                     // 2001::/23, incl. Teredo
  return false;
}

// True for anything that is not a public unicast address — and for anything
// that is not an address at all: a guard that approves what it could not parse
// has approved it.
function isPrivateAddress(ip) {
  if (typeof ip !== 'string') return true;
  if (net.isIPv4(ip)) return v4NotPublic(v4ToInt(ip));
  if (net.isIPv6(ip)) {
    const groups = v6Groups(ip);
    return !groups || v6NotPublic(groups);
  }
  return true;
}

const privateRefusal = () => Object.assign(new Error(PRIVATE_REFUSED), { code: 'EPRIVATE' });
const refused = (msg) => ({ ok: false, meta: { error: msg || PRIVATE_REFUSED } });
const bareHost = (h) => String(h).replace(/^\[|\]$/g, '');
// Node does not call `lookup` for a literal address, so a literal is judged here.
const privateLiteral = (h) => net.isIP(bareHost(h)) !== 0 && isPrivateAddress(bareHost(h));

/* A `lookup` for http.request / net.connect that refuses a private answer. The
 * socket connects to the address THIS function hands back, so the check runs on
 * the very answer the connection is made from — there is no second DNS question
 * for a rebinding resolver to answer differently. */
function guardedLookup(hostname, options, callback) {
  const cb = typeof options === 'function' ? options : callback;
  const opts = typeof options === 'object' && options ? options : {};
  dns.lookup(hostname, Object.assign({}, opts, { all: true }), (err, list) => {
    if (err) return cb(err);
    if (!list.length) return cb(Object.assign(new Error('getaddrinfo ENOTFOUND ' + hostname), { code: 'ENOTFOUND' }));
    if (list.some((a) => isPrivateAddress(a.address))) return cb(privateRefusal());
    if (opts.all) return cb(null, list);
    return cb(null, list[0].address, list[0].family);
  });
}

/* The one address a probe PROGRAM (ping, traceroute) is handed: the name is
 * resolved once, every answer must be public, and the ADDRESS goes on the
 * command line — `ping name` would resolve it again in a program that checks
 * nothing. EVERY answer, not the first: a name with one public and one loopback
 * record passes a first-answer check and then reaches whichever is tried. */
async function resolvePublic(host) {
  const h = bareHost(host);
  if (net.isIP(h)) {
    if (isPrivateAddress(h)) throw privateRefusal();
    return h;
  }
  const list = await dns.promises.lookup(h, { all: true });
  if (!list.length) throw new Error('target does not resolve');
  if (list.some((a) => isPrivateAddress(a.address))) throw privateRefusal();
  return list[0].address;
}

// The options a socket to a user-named host is opened with.
const connectOpts = () => (publicOnly ? { lookup: guardedLookup } : {});

// --- synthetic probes ------------------------------------------------------
const probeState = new Map(); // checkId -> last run (ms)
let probeTimer = null;

function startProbe() {
  if (!cfg.probeKey) { logErr('probe', 'OPSCAT_PROBE_KEY not set; probe disabled'); return; }
  const run = () => { probeCycle().catch((e) => logErr('probe', (e && e.message) || String(e))); };
  run();
  probeTimer = setInterval(run, PROBE_TICK_MS);
}

/* One cycle at a time. The three server engines all open with `if (running)
 * return` and this did not, so a sweep longer than the poll interval overlapped
 * itself: measured at 200 checks against a 150 ms target, the stub target saw
 * two requests in flight from ONE process and served 730 where 600 were due.
 * The overlapping pass re-runs checks, reports them twice, and adds load to a
 * node that is already behind — the wrong direction for a box under pressure. */
let probeRunning = false;
let probeChecks = [];         // cached work list
let probeListAt = 0;          // when it was last refreshed

/* Self-update for a PROBE-ONLY sensor.
 *
 * `selfUpdate()` above needs an agent token: it is driven by the heartbeat, and
 * a sensor has no token, so a provisioned node kept whatever agent cloud-init
 * downloaded on the day it booted — forever, silently, with the fleet screen
 * showing no version at all. The signal now rides on the work-list response
 * (`X-OpsCat-Agent-Latest`) and the download has a probe-key route of its own.
 *
 * Same mechanics as the host-agent path once it has the script: write beside
 * the file, rename over it, exit and let systemd bring the new one up. The
 * plausibility guard is the same too — a truncated or unexpected payload is
 * refused rather than installed. */
async function selfUpdateProbe(latest) {
  if (updating || !cfg.autoUpdate || !latest || latest === VERSION) return;
  updating = true;
  try {
    const res = await fetch(cfg.url + '/v1/synthetics/agent', {
      headers: { Authorization: 'Bearer ' + cfg.probeKey },
    });
    if (!res.ok) { logErr('update', 'HTTP ' + res.status); updating = false; return; }
    const script = await res.text();
    const m = /const VERSION = '([^']+)'/.exec(script);
    if (!m || m[1] === VERSION || script.length < 10000) {
      logErr('update', 'refusing update: implausible script payload');
      updating = false;
      return;
    }
    fs.writeFileSync(__filename + '.new', script, { mode: 0o755 });
    fs.renameSync(__filename + '.new', __filename);
    logInfo('self-update ' + VERSION + ' -> ' + m[1] + ' installed; exiting for restart');
    setTimeout(() => process.exit(0), 300);
  } catch (e) {
    logErr('update', (e && e.message) || String(e));
    updating = false;
  }
}

async function probeCycle() {
  if (probeRunning) return;
  probeRunning = true;
  try {
    const nowMs = Date.now();
    if (nowMs - probeListAt >= PROBE_LIST_MS || !probeChecks.length) {
      try {
        const r = await httpJson('GET', '/v1/synthetics/checks', cfg.probeKey, null,
          { 'X-OpsCat-Agent-Version': VERSION });
        if (!r.ok) { logErr('probe-fetch', 'HTTP ' + r.status); return; }
        // Read BEFORE the list is used: the checks in this very response must
        // already run under the rule the response carries. Sticky by design.
        const scope = r.headers && r.headers.get('x-opscat-probe-scope');
        if (scope === PUBLIC_ONLY_SCOPE && !publicOnly) {
          publicOnly = true;
          logInfo('the server marks this sensor as managed: private targets are refused from now on');
        }
        probeChecks = Array.isArray(r.data) ? r.data : [];
        probeListAt = Date.now();
        // Fire and forget: an update replaces this process, and a failed one must
        // never stop the checks from running.
        const latest = r.headers && r.headers.get('x-opscat-agent-latest');
        if (latest) selfUpdateProbe(latest).catch(() => {});
      } catch (e) {
        logErr('probe-fetch', e && e.name === 'AbortError' ? 'timeout' : (e && e.message) || String(e));
        return;
      }
    }
    const checks = probeChecks;

    const due = checks.filter((c) => {
      const last = probeState.get(c.id) || 0;
      return Date.now() - last >= (Number(c.intervalS) || 60) * 1000;
    });

    /* A bounded pool, not a sequential loop and not `Promise.all` over
     * everything: a node with 500 checks must not open 500 sockets at once, and
     * one with 5 must not wait for them one at a time. Results are reported in
     * batches of 200 — the server's per-request cap — as they accumulate. */
    let results = [];
    const queue = due.slice();
    const flush = async () => {
      if (!results.length) return;
      const batch = results;
      results = [];
      await reportResults(batch);
    };
    const worker = async () => {
      for (;;) {
        const c = queue.shift();
        if (!c) return;
        probeState.set(c.id, Date.now());
        let res;
        try {
          // eslint-disable-next-line no-await-in-loop
          res = await runCheck(c);
        } catch (e) {
          res = { ok: false, meta: { error: String((e && e.message) || e).slice(0, 200) } };
        }
        if (res == null) continue; // check skipped (e.g. traceroute binary missing)
        results.push(Object.assign({ checkId: c.id, ts: Date.now() }, res));
        // eslint-disable-next-line no-await-in-loop
        if (results.length >= 200) await flush();
      }
    };
    await Promise.all(Array.from({ length: Math.min(cfg.concurrency, Math.max(1, queue.length)) },
      () => worker()));
    await flush();

    // forget state for checks that no longer exist
    const ids = new Set(checks.map((c) => c.id));
    for (const id of Array.from(probeState.keys())) if (!ids.has(id)) probeState.delete(id);
  } finally {
    probeRunning = false;
  }
}

async function reportResults(results) {
  await safePost('/v1/synthetics/report', cfg.probeKey, { results }, 'probe-report');
}

function runCheck(c) {
  const timeoutMs = Math.max(1000, Number(c.timeoutMs) || 5000);
  switch (c.type) {
    case 'http': return checkHttp(c.target, timeoutMs, c.userAgent);
    case 'icmp': return checkIcmp(c.target, timeoutMs);
    case 'dns': return checkDns(c.target, timeoutMs);
    case 'tcp': return checkTcp(c.target, timeoutMs);
    case 'traceroute': return checkTraceroute(c.target, timeoutMs);
    default: return Promise.resolve({ ok: false, meta: { error: 'unknown check type: ' + c.type } });
  }
}

// The server stores http targets with a scheme (util.httpTarget); a row older
// than that rule may not have one, and `https://` is what the server would add.
function httpUrl(target) {
  const s = String(target == null ? '' : target).trim();
  try { return new URL(/^https?:\/\//i.test(s) ? s : 'https://' + s); } catch (e) { return null; }
}

// How much of a response is read before the socket is dropped.
const HTTP_DRAIN_BYTES = 8 * 1024 * 1024;

/* `node:http`, not `fetch`: fetch has no way to say which ADDRESS it connects
 * to, and on a managed sensor the address is the whole question (see
 * guardedLookup). One implementation for both kinds of sensor, so a tenant's
 * check and a managed one measure the same thing.
 *
 * Redirects are NOT followed, and the server-supplied User-Agent is sent, so a
 * sensor and the cloud probe measure the SAME thing. This used to follow
 * redirects and send Node's default `node`, which meant a check could pass from
 * one location and fail from another for reasons that had nothing to do with
 * the target being up. A 3xx counts as reachable — that is the health signal —
 * and not following it is also why a public URL that 302s to the metadata
 * service never gets a second hop to be refused at. */
function checkHttp(target, timeoutMs, userAgent) {
  const url = httpUrl(target);
  if (!url || (url.protocol !== 'http:' && url.protocol !== 'https:')) {
    return Promise.resolve({ ok: false, meta: { error: 'invalid url' } });
  }
  if (publicOnly && privateLiteral(url.hostname)) return Promise.resolve(refused());
  const start = process.hrtime.bigint();
  return new Promise((resolve) => {
    let done = false;
    let req = null;
    const finish = (r) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try { if (req) req.destroy(); } catch (e) { /* ignore */ }
      resolve(r);
    };
    const timer = setTimeout(() => finish({ ok: false, meta: { error: 'timeout' } }), timeoutMs);
    try {
      req = (url.protocol === 'http:' ? http : https).request(url, Object.assign({
        method: 'GET', agent: false,
        headers: { 'User-Agent': userAgent || 'OpsCat-Synthetics/1.0', Accept: '*/*' },
      }, connectOpts()), (res) => {
        const latencyMs = round2(Number(process.hrtime.bigint() - start) / 1e6);
        const answer = () => finish({ ok: res.statusCode < 400, latencyMs, meta: { status: res.statusCode } });
        // drain the body (bounded) so the socket closes cleanly
        let seen = 0;
        res.on('data', (chunk) => { seen += chunk.length; if (seen >= HTTP_DRAIN_BYTES) answer(); });
        res.on('end', answer);
        res.on('error', answer);
        res.on('aborted', answer);
      });
    } catch (e) {
      finish({ ok: false, meta: { error: String((e && e.message) || e).slice(0, 200) } });
      return;
    }
    req.on('error', (e) => finish({ ok: false, meta: { error: String((e && e.message) || e).slice(0, 200) } }));
    req.end();
  });
}

// Guard execFile args: reject a leading '-' (would be read as a flag) and any
// char outside a conservative hostname/IP set. Mirrors the server-side guard.
function isSafeHost(h) {
  return typeof h === 'string' && h.length > 0 && h.length <= 255 &&
    /^[a-zA-Z0-9._:\[\]-]+$/.test(h) && !h.startsWith('-');
}

/* What a probe program is pointed at: on a managed sensor the checked ADDRESS
 * (resolvePublic), anywhere else the target as typed, exactly as before. Either
 * way a refusal is a failed result that says why, never a skip. */
async function probeTarget(host) {
  if (!publicOnly) return { address: String(host) };
  try { return { address: await resolvePublic(host) }; } catch (e) {
    return { error: e && e.code === 'EPRIVATE' ? PRIVATE_REFUSED : String((e && (e.code || e.message)) || e).slice(0, 200) };
  }
}

async function checkIcmp(host, timeoutMs) {
  if (!isSafeHost(host)) return { ok: false, meta: { error: 'invalid target' } };
  const t = await probeTarget(host);
  if (t.error) return { ok: false, meta: { error: t.error } };
  return new Promise((resolve) => {
    const wsec = Math.max(1, Math.ceil(timeoutMs / 1000));
    execFile('ping', ['-n', '-q', '-c', '5', '-i', '0.2', '-W', String(wsec), t.address],
      { timeout: timeoutMs + 8000 }, (err, stdout, stderr) => {
        const out = (stdout || '') + (stderr || '');
        const lossM = out.match(/([\d.]+)%\s*packet loss/i);
        const loss = lossM ? parseFloat(lossM[1]) : 100;
        // iputils:  "rtt min/avg/max/mdev = 0.1/0.2/0.3/0.04 ms"
        // busybox:  "round-trip min/avg/max = 0.1/0.2/0.3 ms"
        let avg = null, jitter = null;
        const m = out.match(/(?:rtt|round-trip)[^=]*=\s*([\d.]+)\/([\d.]+)\/([\d.]+)(?:\/([\d.]+))?\s*ms/i);
        if (m) { avg = parseFloat(m[2]); if (m[4] !== undefined) jitter = parseFloat(m[4]); }
        const result = { ok: loss < 100, meta: { loss, jitter } };
        if (avg != null) result.latencyMs = round2(avg);
        resolve(result);
      });
  });
}

async function checkDns(target, timeoutMs) {
  // supports "name @ server"
  let name = String(target).trim();
  let server = null;
  const m = name.match(/^(\S+)\s*@\s*(\S+)$/);
  if (m) { name = m[1]; server = m[2]; }
  const resolver = new dns.promises.Resolver({ timeout: timeoutMs, tries: 1 });
  if (server) {
    // setServers takes "ip", "ip:port" and "[v6]:port"; the address is judged in
    // all three. A query to the VPC resolver or 169.254.169.253 by name is how a
    // tenant would map our network from inside it.
    const bare = server.replace(/^\[([^\]]+)\](?::\d+)?$/, '$1').replace(/^(\d+\.\d+\.\d+\.\d+):\d+$/, '$1');
    if (publicOnly && privateLiteral(bare)) return refused(RESOLVER_REFUSED);
    try { resolver.setServers([server]); } catch (e) { return { ok: false, meta: { error: 'bad dns server: ' + server } }; }
  }
  const start = process.hrtime.bigint();
  try {
    const addrs = await withTimeout(resolver.resolve4(name), timeoutMs, 'dns');
    const latencyMs = Number(process.hrtime.bigint() - start) / 1e6;
    // The box's OWN resolver answering with a private address is our network
    // describing itself (an instance's internal name, a VPC service) — not
    // something to hand a tenant. A public resolver the tenant named knows
    // nothing of ours, so its answers stand, as they do on the server's prober.
    if (publicOnly && !server && Array.isArray(addrs) && addrs.some((a) => isPrivateAddress(a))) {
      return refused();
    }
    const ok = Array.isArray(addrs) && addrs.length > 0;
    return { ok, latencyMs: round2(latencyMs), meta: { addresses: (addrs || []).slice(0, 10) } };
  } catch (e) {
    return { ok: false, meta: { error: String((e && e.message) || e).slice(0, 200) } };
  }
}

function checkTcp(target, timeoutMs) {
  return new Promise((resolve) => {
    const m = String(target).match(/^\s*(?:\[([^\]]+)\]|([^:]+)):(\d+)\s*$/);
    if (!m) { resolve({ ok: false, meta: { error: 'invalid tcp target (expected host:port)' } }); return; }
    const host = m[1] || m[2];
    const port = Number(m[3]);
    if (publicOnly && privateLiteral(host)) { resolve(refused()); return; }
    const start = process.hrtime.bigint();
    let done = false;
    // `lookup` is the resolution the socket itself uses — checked in place.
    const sock = net.connect(Object.assign({ host, port }, connectOpts()));
    const finish = (ok, meta) => {
      if (done) return;
      done = true;
      try { sock.destroy(); } catch (e) { /* ignore */ }
      const r = { ok, meta };
      if (ok) r.latencyMs = round2(Number(process.hrtime.bigint() - start) / 1e6);
      resolve(r);
    };
    sock.setTimeout(timeoutMs);
    sock.on('connect', () => finish(true, {}));
    sock.on('timeout', () => finish(false, { error: 'timeout' }));
    sock.on('error', (e) => finish(false, { error: String((e && e.message) || e).slice(0, 120) }));
  });
}

async function checkTraceroute(host, timeoutMs) {
  if (!isSafeHost(host)) return { ok: false, meta: { error: 'invalid target' } };
  const t = await probeTarget(host);
  if (t.error) return { ok: false, meta: { error: t.error } };
  return new Promise((resolve) => {
    execFile('traceroute', ['-n', '-q', '1', '-w', '1', '-m', '20', t.address],
      { timeout: Math.max(timeoutMs, 25000) }, (err, stdout) => {
        if (err && err.code === 'ENOENT') { resolve(null); return; } // skip silently if missing
        const out = stdout || '';
        const hops = [];
        let replied = 0;
        for (const line of out.split('\n')) {
          const hm = line.match(/^\s*(\d+)\s+(.*)$/);
          if (!hm) continue;
          const hop = Number(hm[1]);
          const rest = hm[2];
          const ipM = rest.match(/(\d{1,3}(?:\.\d{1,3}){3}|(?:[0-9a-fA-F]{0,4}:){2,}[0-9a-fA-F]{0,4})/);
          const msM = rest.match(/([\d.]+)\s*ms/);
          const ip = ipM ? ipM[1] : null;
          const ms = msM ? round2(parseFloat(msM[1])) : null;
          if (ip) replied++;
          hops.push({ hop, ip, ms });
        }
        resolve({ ok: replied >= 1, meta: { hops } });
      });
  });
}

// --- lifecycle -------------------------------------------------------------
let shuttingDown = false;
const timers = [];

async function shutdown(signal) {
  if (shuttingDown) return;
  shuttingDown = true;
  logInfo('received ' + signal + '; shutting down');
  for (const t of timers) { try { clearInterval(t); } catch (e) { /* ignore */ } }
  try { if (journalProc) journalProc.kill('SIGTERM'); } catch (e) { /* ignore */ }
  try { await withTimeout(flushLogs(), 5000, 'flush'); } catch (e) { /* ignore */ }
  process.exit(0);
}

function printHelp() {
  process.stdout.write([
    'opscat-agent ' + VERSION,
    '',
    'Usage: opscat-agent [options]',
    '',
    'Env:  OPSCAT_URL, OPSCAT_AGENT_TOKEN, OPSCAT_PROBE_KEY',
    '',
    'Options:',
    '  --url <url>          OpsCat base URL (overrides OPSCAT_URL)',
    '  --token <token>      agent token (overrides OPSCAT_AGENT_TOKEN)',
    '  --probe-key <key>    probe key (overrides OPSCAT_PROBE_KEY)',
    '  --logs               ship journald logs to /v1/agents/logs',
    '  --probe              run synthetic checks (needs a probe key)',
    '  --concurrency <n>    checks in flight at once (default 16, max 64)',
    '  --no-auto-update     do not replace this script when the server has a newer one',
    '  --interval <sec>     metrics/heartbeat interval (default 60)',
    '  --disk-path <paths>  only report these mount points (comma-separated);',
    '                       default: every local disk on the host',
    '  --no-inventory       do not report open ports, OS, packages and services',
    '  --dry-run            collect metrics once, print JSON, exit',
    '  --dry-run --inventory  print the inventory instead of the metrics',
    '  --help               show this help',
    '',
  ].join('\n'));
}

async function main() {
  // dry-run: collect metrics once and print them, no network needed
  if (cfg.dryRun) {
    const metrics = cfg.dryRunInventory ? await collectInventory() : await collectMetrics();
    // Print and let the event loop drain naturally — calling process.exit()
    // here can truncate stdout when it is a pipe.
    process.stdout.write(JSON.stringify(metrics, null, 2) + '\n');
    process.exitCode = 0;
    return;
  }

  if (!cfg.url) { logErr('config', 'OPSCAT_URL / --url not set'); process.exit(2); }
  // A host agent needs an agent token; a probe-only sensor needs only a probe
  // key. Require at least one credential for the chosen mode.
  const probeOnly = cfg.probe && !cfg.token;
  if (!cfg.token && !(cfg.probe && cfg.probeKey)) {
    logErr('config', 'need OPSCAT_AGENT_TOKEN (host agent) or --probe with OPSCAT_PROBE_KEY (sensor)');
    process.exit(2);
  }

  // never crash on an unexpected error
  process.on('uncaughtException', (e) => logErr('uncaught', (e && e.message) || String(e)));
  process.on('unhandledRejection', (e) => logErr('unhandledRejection', (e && e.message) || String(e)));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));

  logInfo('starting agent v' + VERSION + ' → ' + cfg.url + (probeOnly ? ' (probe-only sensor)' :
    ' (interval=' + cfg.interval + 's, logs=' + cfg.logs + ', probe=' + cfg.probe + ')')
    + (cfg.probe && publicOnly ? ' — public targets only' : ''));

  // heartbeat + metrics only when running as a host agent (needs the token)
  if (cfg.token) {
    tick().catch((e) => logErr('tick', (e && e.message) || String(e)));
    const metricsTimer = setInterval(() => { tick().catch((e) => logErr('tick', (e && e.message) || String(e))); }, cfg.interval * 1000);
    timers.push(metricsTimer);
    if (cfg.logs) startLogShipping();
  }
  if (cfg.probe) startProbe();
  if (logFlushTimer) timers.push(logFlushTimer);
  if (probeTimer) timers.push(probeTimer);
}

if (require.main === module) {
  main().catch((e) => { logErr('main', (e && e.message) || String(e)); process.exit(1); });
} else {
  // Required, not run: only the address rule is exported, so e2e-sensors can
  // hold this copy against server/src/lib/ssrf.js. Nothing starts.
  module.exports = { isPrivateAddress };
}
