#!/usr/bin/env bash
# Helpers for the LACP labs. Source after common.sh.
#
# The partner in these labs is the Linux bonding driver in 802.3ad mode: the
# implementation most switches' LACP is tested against, and one Teraplane
# shares no code with. Each member link is a veth pair straight from Teraplane
# to the partner's namespace. A bridge between them would not do: a Linux
# bridge does not forward frames sent to 01:80:c2:00:00:02.

LACPDUMP="$COMMON_DIR/../tools/lacpdump.py"

# kbond_need : make the bonding driver available, or skip the lab. It is
# loaded with max_bonds=0: loaded any other way it creates a bond0 in the
# host's own namespace. A module this lab loaded is unloaded when it ends.
_KBOND_LOADED=""
kbond_need() {
	[ -d /sys/module/bonding ] && return 0
	if ! modprobe bonding max_bonds=0 2>/dev/null; then
		echo "SKIP: the Linux bonding driver is not available (modprobe bonding)"
		exit $E2E_SKIP
	fi
	_KBOND_LOADED=1
}
# The harness's cleanup deletes the namespaces; the bonds go with them. The
# module is unloaded after that, and only if nothing else on the box has
# started using it since.
_kbond_unload() {
	[ -n "$_KBOND_LOADED" ] || return 0
	_KBOND_LOADED=""
	local i
	for i in 1 2 3 4 5 6 7 8 9 10; do
		[ -z "$(cat /sys/class/net/bonding_masters 2>/dev/null)" ] || return 0   # the host has a bond of its own now
		rmmod bonding 2>/dev/null && return 0   # refused while a dying namespace still holds a bond
		sleep 0.3
	done
	echo "  .... the bonding module is still loaded (rmmod bonding)" >&2
}
trap '_cleanup; _kbond_unload; exit 143' INT TERM
trap '_cleanup; _kbond_unload' EXIT

# mlink <rootif> <ns> <hostif> : a member link: vlink, with IPv6 off on the
# host's end. Teraplane takes that interface's frames, but the host's kernel
# still owns it, and for a few seconds after every link-up it sends MLD
# reports and a neighbor solicitation of its own from the member's MAC. A lab
# that asserts "nothing but LACPDUs left this member" would count those.
mlink() {
	vlink "$@"
	sysctl -qw "net.ipv6.conf.$1.disable_ipv6=1"
}

# kbond <ns> <bond> <cidr|-> <options> <member>... : an 802.3ad bond in a
# namespace over the named members (which are already there). <options> is a
# string of `ip link` bond options, e.g. "lacp_rate fast"; hashing is
# layer3+4 so a lab's flows spread over the members.
kbond() {
	local ns="$1" bond="$2" cidr="$3" opts="$4" m; shift 4
	# shellcheck disable=SC2086
	ip -n "$ns" link add "$bond" type bond mode 802.3ad miimon 100 xmit_hash_policy layer3+4 $opts ||
		{ fail "create kernel bond $bond in $ns ($opts)"; return 1; }
	for m in "$@"; do
		ip -n "$ns" link set "$m" down
		ip -n "$ns" link set "$m" master "$bond" || { fail "enslave $m to $bond"; return 1; }
	done
	ip -n "$ns" link set "$bond" up
	[ "$cidr" = - ] || ip -n "$ns" addr add "$cidr" dev "$bond"
}

# kbond_static <ns> <bond> <cidr|-> <member>... : a bond that does not speak
# LACP (balance-xor): what a switch with a static port channel is.
kbond_static() {
	local ns="$1" bond="$2" cidr="$3" m; shift 3
	ip -n "$ns" link add "$bond" type bond mode balance-xor miimon 100 xmit_hash_policy layer3+4 ||
		{ fail "create static kernel bond $bond in $ns"; return 1; }
	for m in "$@"; do
		ip -n "$ns" link set "$m" down
		ip -n "$ns" link set "$m" master "$bond" || { fail "enslave $m to $bond"; return 1; }
	done
	ip -n "$ns" link set "$bond" up
	[ "$cidr" = - ] || ip -n "$ns" addr add "$cidr" dev "$bond"
}

# kbond_del <ns> <bond> : remove a bond; its members stay, released.
kbond_del() { ip -n "$1" link del "$2" 2>/dev/null; }

# kbond_proc <ns> <bond> : the driver's own account of the bond.
kbond_proc() { ip netns exec "$1" cat "/proc/net/bonding/$2" 2>/dev/null; }

# kbond_member <ns> <bond> <member> <field> : one value from a member's
# section of that account. Fields: mii, aggregator, actor-state,
# partner-state, partner-system, partner-system-priority, partner-key (what
# the driver has for its own port, and for the port and system at the other
# end).
kbond_member() {
	kbond_proc "$1" "$2" | awk -v m="$3" -v f="$4" '
		/^Slave Interface:/ { cur = $3; part = "" }
		cur != m { next }
		/^MII Status:/ && f == "mii" { print $3 }
		/^Aggregator ID:/ && f == "aggregator" { print $3 }
		/details actor lacp pdu:/ { part = "actor" }
		/details partner lacp pdu:/ { part = "partner" }
		/port state:/ && f == part "-state" { print $3 }
		/system mac address:/ && part == "partner" && f == "partner-system" { print $4 }
		/system priority:/ && part == "partner" && f == "partner-system-priority" { print $3 }
		/oper key:/ && part == "partner" && f == "partner-key" { print $3 }'
}

# kbond_bundled <ns> <bond> <member> : true when the driver has the member
# collecting and distributing and sees the same of its partner (state bits
# 0x3c: Synchronization, Collecting, Distributing, and Aggregation).
kbond_bundled() {
	local a p
	a=$(kbond_member "$1" "$2" "$3" actor-state); p=$(kbond_member "$1" "$2" "$3" partner-state)
	[ -n "$a" ] && [ -n "$p" ] && [ $((a & 0x3c)) -eq $((0x3c)) ] && [ $((p & 0x3c)) -eq $((0x3c)) ]
}

# lacp_field <socket> <bond> <member> <jq-ish path> : one value from
# `teractl -json show bonds`. Paths: up, state, flags, selected, receive,
# rxPdus, txPdus, rxBad, rxLoop, expiries, partner.system, partner.flags,
# partner.key, partner.port; and for the bond itself (member "-"): mac,
# lacp.mode, lacp.rate, lacp.system, lacp.systemPriority, lacp.key.
lacp_field() {
	rc "$1" -json show bonds 2>/dev/null | python3 -c '
import json, sys
bond, member, path = sys.argv[1:4]
for b in json.load(sys.stdin):
    if b["name"] != bond:
        continue
    if member == "-":
        v = b
    else:
        m = [m for m in b["members"] if m["name"] == member]
        if not m:
            break
        v = m[0] if path == "up" else m[0].get("lacp") or {}
    for k in path.split("."):
        v = v.get(k) if isinstance(v, dict) else None
    print("" if v is None else str(v).lower() if isinstance(v, bool) else v)
' "$2" "$3" "$4"
}

# lacp_is <socket> <bond> <member> <path> <want> : for wait_for.
lacp_is() { [ "$(lacp_field "$1" "$2" "$3" "$4")" = "$5" ]; }

# lacp_drops <socket> [tx] : frames refused on arrival because their member
# was not in the bundle; with "tx", frames of the router's own that were not
# sent for the same reason.
lacp_drops() {
	local why=lacp-not-collecting
	[ "${2:-}" = tx ] && why=lacp-not-distributing
	rc "$1" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk -v why="$why" '$1 == "drop" && $2 == why { n = $3 } END { print n + 0 }'
}

# drop_count <socket> <why> : the `drop <why>` counter (0 when not shown).
drop_count() {
	rc "$1" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk -v why="$2" '$1 == "drop" && $2 == why { n = $3 } END { print n + 0 }'
}

# bond_oper <socket> <bond> : whether routing may use the bond, and why not,
# as the API reads them: "True/" for a bond in use, "False/lacp" for one whose
# partner has agreed to no member, "False/hold-up" inside the up hold.
# Routing follows the bundle: an LACP bond with no member distributing is not
# eligible, so its connected subnet and the routes through it are withdrawn.
bond_oper() {
	api "$1" "http://x/v1/state/interfaces/$2" | python3 -c 'import sys, json
r = json.load(sys.stdin)["result"]
print("%s/%s" % (r.get("eligible"), r.get("operReason") or ""))' 2>/dev/null
}
bond_oper_is() { [ "$(bond_oper "$1" "$2")" = "$3" ]; }

# routes_have <socket> <prefix> / routes_lack <socket> <prefix> : the prefix
# is (not) in the FIB as `show routes` prints it; neither is read off a
# failed query.
bond_fib_rows() { local o; o=$(rc "$1" show routes 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g') && [ -n "$o" ] && echo "$o"; }
routes_have() { local o; o=$(bond_fib_rows "$1") || return 1; grep -qE "^${2//./\\.} " <<<"$o"; }
routes_lack() { local o; o=$(bond_fib_rows "$1") || return 1; ! grep -qE "^${2//./\\.} " <<<"$o"; }

# udp_flows <ns> <src> <dst> [first source port] : 64 UDP flows, 3 packets each
# (192 packets), which differ in source port only.
udp_flows() {
	ip netns exec "$1" python3 - "$2" "$3" "${4:-20000}" <<'PY'
import socket, sys
src, dst, base = sys.argv[1], sys.argv[2], int(sys.argv[3])
for sport in range(base, base + 64):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((src, sport))
    for _ in range(3):
        s.sendto(b"x" * 32, (dst, 9000))
    s.close()
PY
}

# spread <gen-ns> <src> <dst> <partner-ns> <member>... : send udp_flows through
# Teraplane and count what arrives on each of the partner's members. Leaves the
# counts in SPREAD (one per member, in order) and their sum in SPREAD_SUM.
# With SPREAD_VLAN=<vid> only frames tagged with that VLAN are counted.
# SPREAD_STATS has tcpdump's own totals for each capture (captured, received
# by filter, dropped by kernel): print them when a count is wrong, to tell a
# packet that never arrived from one the capture did not write down.
spread() {
	local gns="$1" src="$2" dst="$3" pns="$4" m pids=() i=0 tag=""; shift 4
	[ -n "${SPREAD_VLAN:-}" ] && tag="vlan $SPREAD_VLAN and "
	for m in "$@"; do
		rm -f "$RUNDIR/spread.$m.pcap"   # a capture that fails to start must count nothing, not the last run's packets
		capture "$pns" "$m" "${tag}udp and dst host $dst and dst port 9000" "$RUNDIR/spread.$m.pcap"; pids+=("$_CAP_PID")
	done
	udp_flows "$gns" "$src" "$dst"
	sleep 0.5
	kill "${pids[@]}" 2>/dev/null; wait "${pids[@]}" 2>/dev/null
	SPREAD=(); SPREAD_SUM=0; SPREAD_STATS=()
	for m in "$@"; do
		SPREAD[i]=$(tcpdump -n -r "$RUNDIR/spread.$m.pcap" 2>/dev/null | wc -l)
		SPREAD_STATS[i]="$m: $(grep -E "packets? (captured|received by filter|dropped by kernel)" "$RUNDIR/spread.$m.pcap.stderr" 2>/dev/null | tr '\n' ',')"
		SPREAD_SUM=$((SPREAD_SUM + SPREAD[i])); i=$((i + 1))
	done
}
