#!/bin/sh
# Brings up the WireGuard interface, then hands over to the collector in tunnel
# mode. Only this image role runs it; a customer's collector never does.
#
# `ip` + `wg` directly rather than `wg-quick`, for two reasons: wg-quick is a
# bash script (Alpine's shell is not bash) and it does a great deal more than we
# want — DNS, routing tables, firewall rules — none of which applies to an
# interface that carries nothing but syslog. (It does get a firewall: its own,
# below, written for exactly that one job.)
set -e

IF="${OPSCAT_TUNNEL_IF:-opscat}"
PORT="${OPSCAT_TUNNEL_LISTEN_PORT:-51820}"

[ -n "$OPSCAT_TUNNEL_PRIVKEY" ] || {
  echo "OPSCAT_TUNNEL_PRIVKEY is required — generate one with `wg genkey`" >&2; exit 2; }
[ -n "$OPSCAT_BIND" ] || {
  echo "OPSCAT_BIND is required: the tunnel address this process listens on" >&2; exit 2; }

# The interface's own firewall, applied BEFORE the interface exists, so there is
# no moment at which it is up and open. (`iifname` matches by name, which is
# what lets the rules precede the device.)
#
# WireGuard's AllowedIPs decides WHO may send through the tunnel; it says
# nothing about WHERE their packets may go once they are out of it, and this
# container is a router on a Docker network. Docker hosts run with
# ip_forward=1, a new network namespace inherits it, and so a peer could route
# a packet through us to every service on the compose network (app, db,
# clickhouse) and to every OTHER customer's peer. Replies to an inner address
# have no route back, so a TCP handshake does not complete — but a one-way
# datagram does, and "blind" is not a boundary. So, on the tunnel interface
# only, and nothing else in this container affected:
#   * nothing is forwarded in or out of it — not peer to peer, not peer to us;
#   * the only thing delivered locally is syslog on our inner address, plus the
#     echo request the customer's verify step (`ping <server ip>`) sends.
# `table` + `delete table` + `table {...}` in one file is nft's idempotent
# replace, and it is one atomic transaction: a restart re-applies it cleanly.
# A ruleset that does not apply is a refusal to start, not a warning — running
# the tunnel without it is running the hole this closes.
UDP_PORT="${OPSCAT_UDP_PORT:-514}"
TCP_PORT="${OPSCAT_TCP_PORT:-514}"
nft -f - <<EOF || { echo "the tunnel firewall did not apply — refusing to start without it" >&2; exit 2; }
table inet opscat_tunnel
delete table inet opscat_tunnel
table inet opscat_tunnel {
  chain input {
    type filter hook input priority filter; policy accept;
    iifname "$IF" ct state established,related accept
    iifname "$IF" ip daddr $OPSCAT_BIND udp dport $UDP_PORT accept
    iifname "$IF" ip daddr $OPSCAT_BIND tcp dport $TCP_PORT accept
    iifname "$IF" ip daddr $OPSCAT_BIND icmp type echo-request accept
    iifname "$IF" counter drop
  }
  chain forward {
    type filter hook forward priority filter; policy accept;
    iifname "$IF" counter drop
    oifname "$IF" counter drop
  }
}
EOF

# Written to a file with a umask rather than passed as an argument: an argument
# is visible in /proc/<pid>/cmdline to anything that can read the process list.
mkdir -p /etc/wireguard
( umask 077; printf '%s' "$OPSCAT_TUNNEL_PRIVKEY" > /etc/wireguard/"$IF".key )

if ! ip link show "$IF" >/dev/null 2>&1; then
  ip link add dev "$IF" type wireguard
fi
wg set "$IF" listen-port "$PORT" private-key /etc/wireguard/"$IF".key
# The gateway's own inner address. /32 on purpose — peers are routed
# individually by `wg set peer ... allowed-ips`, which the collector reconciles
# against the server, so nothing here should claim the whole pool.
ip addr replace "${OPSCAT_BIND}/32" dev "$IF"
ip link set up dev "$IF"
# The pool has to be reachable THROUGH the interface, or replies to a peer would
# be looked up in the host's routing table and go nowhere.
[ -z "$OPSCAT_TUNNEL_NET" ] || ip route replace "$OPSCAT_TUNNEL_NET" dev "$IF"

echo "wireguard: $IF up on :$PORT as $OPSCAT_BIND"
exec node /app/opscat-collector.js
