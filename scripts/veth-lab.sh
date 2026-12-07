#!/usr/bin/env bash
# veth-lab.sh up|down — build/tear down the real-I/O test topology (root).
#
#   tera-src ns [sveth1] <-veth-> [sveth0] host   (forwarder RX)
#   tera-dst ns [dveth1] <-veth-> [dveth0] host   (forwarder TX)
#
# sender runs in tera-src, the forwarder on the host, receiver in tera-dst:
#   ip netns exec tera-src ./sender -iface sveth1 ...
#   ./forwarder -rx-iface sveth0 -tx-iface dveth0 ...
#   ip netns exec tera-dst ./receiver -iface dveth1
set -e

up() {
    ip netns add tera-src
    ip netns add tera-dst
    ip link add sveth0 type veth peer name sveth1 netns tera-src
    ip link add dveth0 type veth peer name dveth1 netns tera-dst
    for l in sveth0 dveth0; do
        sysctl -qw net.ipv6.conf.$l.disable_ipv6=1
        ip link set $l up
    done
    ip netns exec tera-src sysctl -qw net.ipv6.conf.sveth1.disable_ipv6=1
    ip netns exec tera-dst sysctl -qw net.ipv6.conf.dveth1.disable_ipv6=1
    ip netns exec tera-src ip link set sveth1 up
    ip netns exec tera-dst ip link set dveth1 up
    ip netns exec tera-src ip link set lo up
    ip netns exec tera-dst ip link set lo up
    echo "veth lab up"
}

down() {
    ip netns del tera-src 2>/dev/null || true
    ip netns del tera-dst 2>/dev/null || true
    echo "veth lab down"
}

case "${1:-}" in
    up) up ;;
    down) down ;;
    *) echo "usage: $0 up|down" >&2; exit 2 ;;
esac
