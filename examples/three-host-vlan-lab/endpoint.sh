#!/usr/bin/env bash
set -euo pipefail

readonly PHYSICAL_IF=eno2
readonly SENDER_VLAN=vlan.2131
readonly RECEIVER_VLAN=vlan.2154
readonly QUEUES=${TERAPLANE_LAB_QUEUES:-1}

require_vlan() {
    local vlan_if=$1 vid=$2
    ip link show dev "$PHYSICAL_IF" >/dev/null
    if ! ip link show dev "$vlan_if" >/dev/null 2>&1; then
        ip link add link "$PHYSICAL_IF" name "$vlan_if" type vlan id "$vid"
    fi
    ip -d link show dev "$vlan_if" | grep -q "vlan protocol 802.1Q id $vid " || {
        echo "$vlan_if is not VLAN $vid on $PHYSICAL_IF" >&2
        exit 1
    }
    ip link set dev "$PHYSICAL_IF" up
    ip link set dev "$vlan_if" up
}

prepare_nic() {
    local current
    ethtool -K "$PHYSICAL_IF" rxvlan off rx-vlan-filter off txvlan off
    # ixgbe refuses to shrink the channel count while its RSS table still
    # references the queues that would disappear.
    current=$(ethtool -l "$PHYSICAL_IF" | awk '
        /Current hardware settings:/ { current=1; next }
        current && $1 == "Combined:" { print $2; exit }
    ')
    if (( QUEUES < current )); then
        ethtool -X "$PHYSICAL_IF" equal "$QUEUES"
        ethtool -L "$PHYSICAL_IF" combined "$QUEUES"
    else
        ethtool -L "$PHYSICAL_IF" combined "$QUEUES"
        ethtool -X "$PHYSICAL_IF" equal "$QUEUES"
    fi
    for _ in $(seq 1 20); do
        [[ $(cat "/sys/class/net/$PHYSICAL_IF/carrier" 2>/dev/null || true) == 1 ]] && return
        sleep 1
    done
    echo "$PHYSICAL_IF carrier did not recover after queue reconfiguration" >&2
    exit 1
}

case "${1:-}" in
sender)
    require_vlan "$SENDER_VLAN" 2131
    prepare_nic
    ip address replace 198.18.131.2/24 dev "$SENDER_VLAN"
    ip route replace 198.18.154.0/24 via 198.18.131.1 dev "$SENDER_VLAN"
    ;;
receiver)
    require_vlan "$RECEIVER_VLAN" 2154
    prepare_nic
    ip address replace 198.18.154.2/24 dev "$RECEIVER_VLAN"
    ip route replace 198.18.131.0/24 via 198.18.154.1 dev "$RECEIVER_VLAN"
    ;;
cleanup-sender)
    ip route del 198.18.154.0/24 via 198.18.131.1 dev "$SENDER_VLAN" 2>/dev/null || true
    ip address del 198.18.131.2/24 dev "$SENDER_VLAN" 2>/dev/null || true
    ;;
cleanup-receiver)
    ip route del 198.18.131.0/24 via 198.18.154.1 dev "$RECEIVER_VLAN" 2>/dev/null || true
    ip address del 198.18.154.2/24 dev "$RECEIVER_VLAN" 2>/dev/null || true
    ;;
*)
    echo "usage: $0 sender|receiver|cleanup-sender|cleanup-receiver" >&2
    exit 2
    ;;
esac
