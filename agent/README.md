# opscat-agent

A single-file, dependency-free Node.js host agent for [OpsCat](https://opscat.io).
It runs on Linux servers and reports host health to your OpsCat instance:

- **Heartbeat + metrics** every interval (CPU, load, memory, disk, network).
- **journald logs** (`--logs`) — tails the system journal and ships lines.
- **Synthetic probes** (`--probe`) — runs http / icmp / dns / tcp / traceroute
  (`reputation` checks are deliberately not distributed to agents — they run on the
  OpsCat server, since a blocklist answer does not vary by vantage point)
  checks assigned to this probe location and reports the results.

Requires **Node.js ≥ 18** (uses the built-in `fetch` and `AbortController`).
No npm dependencies.

## Install (one-liner)

No checkout needed — every OpsCat instance serves these files under `/agent/`,
and `install.sh` downloads what it needs when run piped. As root:

```sh
curl -fsSL https://opscat.io/agent/install.sh | sudo \
  OPSCAT_URL=https://opscat.io \
  OPSCAT_AGENT_TOKEN=oca_xxxxxxxx \
  OPSCAT_AGENT_FLAGS="--logs" sh
```

(Register the agent first under Settings → Agents & SNMP — or in onboarding — to get
the `oca_…` token; add `OPSCAT_PROBE_KEY=ocs_…` and `--probe` to also run
synthetic probes from this host.)

From a checkout of this directory the same works offline:

```sh
sudo OPSCAT_URL=https://opscat.io \
     OPSCAT_AGENT_TOKEN=oca_xxxxxxxx \
     OPSCAT_PROBE_KEY=ocs_xxxxxxxx \
     OPSCAT_AGENT_FLAGS="--logs --probe" \
     sh install.sh
```

This will:

1. Copy `opscat-agent.js` to `/opt/opscat-agent/`.
2. Write `/etc/opscat-agent.env` (`chmod 600`) from the `OPSCAT_*` variables.
3. Install + enable the `opscat-agent` systemd unit and start it.

`install.sh` is **idempotent**. To upgrade the agent later, re-run it without the
`OPSCAT_*` variables — it overwrites the script, keeps your existing env file,
runs `systemctl daemon-reload`, and restarts the service:

```sh
sudo sh install.sh
```

Follow the logs:

```sh
journalctl -u opscat-agent -f
```

## Configuration

Config comes from environment variables or CLI flags — **flags win**.

| Env var | Flag | Default | Purpose |
|---------|------|---------|---------|
| `OPSCAT_URL` | `--url <url>` | — | OpsCat base URL (required). |
| `OPSCAT_AGENT_TOKEN` | `--token <token>` | — | Agent token, Bearer auth (required). |
| `OPSCAT_PROBE_KEY` | `--probe-key <key>` | — | Probe key for `--probe`. |
| — | `--logs` | off | Ship journald logs. |
| — | `--probe` | off | Run synthetic checks. |
| — | `--interval <sec>` | `60` | Heartbeat/metrics interval. |
| — | `--no-inventory` | off | Do not report open ports, OS, packages and services (see *Inventory*). |
| — | `--disk-path <paths>` | every local disk | Report only these mount points (comma-separated). Without it the agent discovers every local disk on the host. |
| — | `--dry-run` | — | Collect metrics once, print JSON, exit 0. |
| — | `--help` | — | Show usage. |

When installed via systemd, extra flags go in `OPSCAT_AGENT_FLAGS` in
`/etc/opscat-agent.env` (e.g. `OPSCAT_AGENT_FLAGS="--logs --probe --disk-path /data"`).

### Run manually

```sh
OPSCAT_URL=https://opscat.io OPSCAT_AGENT_TOKEN=oca_xxx \
  node opscat-agent.js --interval 30 --logs

# preview the metrics payload without sending anything:
node opscat-agent.js --dry-run
```

## What gets collected

Every `--interval` seconds the agent POSTs a heartbeat (`hostname`, `platform`,
`version`) and the following metrics (`POST /v1/agents/metrics`):

| Field | Source |
|-------|--------|
| `cpuPct` | Two `/proc/stat` samples 1s apart: `100 * (1 - idle_delta/total_delta)`, where idle counts `idle + iowait`. |
| `load1` | `os.loadavg()[0]` |
| `memUsed` / `memTotal` | `/proc/meminfo`: `MemTotal - MemAvailable`, and `MemTotal` (bytes). |
| `disks` | One entry per local disk: `{ mount, device, fstype, readonly, used, total, inodesUsed, inodesTotal }` (sizes in bytes, from `df -kP` / `df -iP <mount>`). See *Disks* below. |
| `diskUsed` / `diskTotal` | The root filesystem's entry from `disks` (or the first disk when `/` is not reported) — kept for servers older than the `disks` list. |
| `netRx` / `netTx` | Sum of `rx_bytes` / `tx_bytes` across non-`lo` interfaces from `/proc/net/dev` (cumulative counters). |

### Disks

Since 0.5.0 the agent reports **every local disk**, not just `/`. A data volume
mounted somewhere else is the disk that actually fills up, and with the old
default it was invisible.

- Disks are discovered from `/proc/mounts`: real local filesystems only (`ext2/3/4`,
  `xfs`, `btrfs`, `zfs`, `f2fs`, `jfs`, `reiserfs`, `bcachefs`, `ntfs`, `exfat`).
- **Left out on purpose:** virtual filesystems (`tmpfs`, `overlay`, `squashfs`, …),
  the EFI partition (`vfat`) and network mounts (`nfs`, `cifs`) — `df` on a hung
  network mount blocks.
- A read-only mount is reported with `readonly: true`. It never counts as "full"
  (a mounted image is full by design), but the server needs to see it to notice a
  disk that *was* writable and no longer is.
- A device mounted several times (bind mounts, btrfs subvolumes) is reported once:
  a writable mount before a read-only one, then `/`, else its shortest path.
- `inodesUsed` / `inodesTotal` are `null` where the filesystem does not count inodes.
- A single failed `df` (5 s timeout on a box under heavy I/O) is bridged with the
  previous reading for up to 3 cycles, so one slow cycle does not look like a lost disk.
- At most 16 disks. If discovery finds nothing (a container whose root is `overlay`),
  the agent falls back to `/`.
- `--disk-path /,/mnt/data` switches discovery off and reports exactly those mount
  points — also the way to include a network mount deliberately.

What the server raises from the list, one event per disk, with the mount point as
the event target:

| Event | When |
|-------|------|
| `host_disk_high` | >= 90 % full (the root filesystem has no target, as before 0.5.0). |
| `host_disk_filling` | Below 90 %, but at the last hour's growth the disk is full within 6 hours. |
| `host_disk_inodes_high` | >= 90 % of inodes used — free space, but no new file can be created. |
| `host_disk_readonly` | The mount was writable in the previous sample and is read-only now (what the kernel does after an I/O error). A mount that was always read-only never fires. |
| `host_disk_missing` | The previous sample (at most 24 h old) reported the mount and this one does not. Raised once, on the transition. |

## Inventory (open ports, OS, packages, services)

Since 0.6.0 the agent also reports what is **on** the host, every 10 minutes
(`POST /v1/agents/inventory`):

| Part | Source |
|------|--------|
| `os` | `/etc/os-release` (`ID`, `VERSION_ID`, `PRETTY_NAME`) plus kernel release and CPU architecture. |
| `ports` | Listening TCP and bound UDP sockets from `ss -Hlntup`: `{ proto, addr, port, process }`. The process name needs root. Without `ss` the agent reads `/proc/net/{tcp,udp}{,6}` instead — same sockets, no process name. |
| `services` | Running systemd services (`systemctl list-units --type=service --state=running`). |
| `packages` | `[name, version]` for every installed package, from `dpkg-query`, `rpm` or `apk` — whichever the distro has. |

- A part the host cannot answer (no `ss`, no systemd, no package manager) is sent
  as `null` = **not known**. The server never reads that as "nothing there".
- The package list is a few thousand lines, so it travels only when its hash
  changed; the server can ask for it again (`needPackages`).
- **Only what the package manager installed is listed.** A binary unpacked by hand,
  or the npm/pip dependencies of an application, are not in the inventory.
- `--no-inventory` switches all of it off. `--dry-run --inventory` prints what
  would be sent.

The server keeps the latest snapshot per agent and logs every difference to the
previous one (ports, packages, services, OS) for 90 days. Two differences are also
raised as events:

| Event | When |
|-------|------|
| `host_port_opened` | A listener appeared on a non-loopback address, below the ephemeral range (port < 32768). |
| `host_port_closed` | Such a listener disappeared. |

The first report of an agent is the baseline and raises nothing.

## Outside-in port check

Listening is not the same as reachable: the host firewall, the cloud firewall in
front of it, or neither (a container runtime can publish a port past both) decide
that. So the server checks. Every 6 hours it opens a TCP connection to each
listening port the inventory reports and records which ones answer.

- **What the agent does (>= 0.7.0):** after each inventory report it pings
  `POST /v1/agents/address` twice, once forced onto IPv4 and once onto IPv6. The
  body is empty; the server stores the **source address it saw**. Both families,
  because a host that prefers IPv6 would otherwise never show its IPv4 address,
  and a container-published port is typically IPv4-only. A family the host has no
  route for fails quietly.
  A source address that is private is **not stored**: it means the server's own
  ingress hid the real one. That is the case for IPv6 clients of a server whose
  container runtime terminates IPv6 in a userland proxy (they arrive from the
  bridge gateway) — on such a deployment only the IPv4 address is checked.
- **What the server connects to:** only an address it observed that way within
  the last 48 hours, only if it is a public address, and only TCP ports the
  inventory lists as bound to that address or to a wildcard, below port 32768, at
  most 64 per host. Nothing the agent *says* about its address is used.
- **What "open" means:** reachable from the OpsCat server. A firewall that admits
  only named source addresses shows as closed. UDP is not checked.
- **Allowed ports:** 22, 80 and 443 by default (org setting
  `exposure_allowed_ports`), plus a per-host list (`exposureAllowedPorts` on the
  agent). An open port that is not allowed raises `host_port_exposed`.
- **Off switch:** org setting `exposure_checks = 0`. `--no-inventory` on a host
  also ends it there, since there are then no ports to check.

## Log shipping (`--logs`)

Spawns `journalctl -f -o json -n 0` and ships lines to `POST /v1/agents/logs`
in batches (up to 100 lines, flushed every 5s). Field mapping:

- `line` ← `MESSAGE` (empty messages skipped; byte-array messages decoded to UTF-8)
- `device` ← `_HOSTNAME` (falls back to `os.hostname()`)
- `sev` ← `PRIORITY` (default 6)
- `ts` ← `__REALTIME_TIMESTAMP` (µs → ms)

Lines containing `opscat` are skipped to avoid feedback loops. If `journalctl`
exits, it is restarted after 10s. The in-memory log queue is capped at 2000
lines (drop-oldest). Running with `--logs` requires access to the journal,
which is why the systemd unit runs as `root`.

## Probe mode (`--probe`)

Requires `OPSCAT_PROBE_KEY`. Every 30s the agent pulls its work list from
`GET /v1/synthetics/checks` and runs each check whose `intervalS` has elapsed
since its last local run, then POSTs results to `POST /v1/synthetics/report`
(batched, up to 200 per request).

| Type | How | `ok` | `latencyMs` | `meta` |
|------|-----|------|-------------|--------|
| `http` | `fetch(target)` | status < 400 | request duration | `{ status }` |
| `icmp` | `ping -n -q -c 5 -i 0.2 -W <t> <host>` | packet loss < 100% | avg RTT | `{ loss, jitter }` |
| `dns` | `Resolver.resolve4` (supports `name @ server`) | ≥ 1 address | resolve duration | `{ addresses }` |
| `tcp` | `net.connect(host:port)` | connected | connect time | `{ error? }` |
| `traceroute` | `traceroute -n -q 1 -w 1 -m 20 <host>` | ≥ 1 hop replied | — | `{ hops:[{hop,ip,ms}] }` |

`icmp` jitter is `mdev` from iputils (`null` if unavailable / busybox). If the
`traceroute` binary is missing, that check is skipped silently.

## Robustness

- Every HTTP call has a 10s timeout and a catch-all — network errors never crash
  the agent; each failure prints one structured line to stderr:
  `[opscat-agent] <iso-ts> <context> failed: <reason>`.
- `SIGTERM` / `SIGINT` trigger a graceful shutdown with a final log flush.
- Tokens and probe keys are never written to logs (redacted defensively).
- Memory stays small: bounded log queue, no unbounded buffers.

## Uninstall

```sh
sudo systemctl disable --now opscat-agent
sudo rm -f /etc/systemd/system/opscat-agent.service
sudo systemctl daemon-reload
sudo rm -rf /opt/opscat-agent
sudo rm -f /etc/opscat-agent.env
```
