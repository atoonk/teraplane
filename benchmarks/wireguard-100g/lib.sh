# Shared plumbing for the wireguard-100g benchmark. Sourced, not executed.
#
# Every host and credential comes from the environment (see rig.env.example);
# nothing rig-specific is committed. Single definition rule (inherited from
# the tailscale-100g harness): no script in this directory may re-embed an
# ssh line of its own.
#
# Roles:
#   RIG_DUT   - the router under test (teraplane wg0, or kernel wireguard in arm C)
#   RIG_PEER  - the encrypted side: wgswarm peer fleet (encrypts offered load,
#               decrypts + counts returned load)
#   RIG_PLAIN - the plaintext side: teractl AF_XDP generator and the arrival
#               counter for the decrypt direction
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
WORK="${WORK:-$HERE/work}"
mkdir -p "$WORK" "$HERE/results"

require_env() {
	local missing=""
	for v in RIG_DUT RIG_PEER RIG_PLAIN RIG_PASS RIG_DUT_MAC; do
		[ -n "${!v:-}" ] || missing="$missing $v"
	done
	if [ -n "$missing" ]; then
		echo "FATAL: unset:$missing"
		echo "  cp $HERE/rig.env.example $HERE/rig.env; fill it in; then:  . $HERE/rig.env"
		exit 2
	fi
}
require_env

# Rig shape (not secrets): overridable, defaulting to the reference rig.
RIG_NIC=${RIG_NIC:-eno2}
RIG_QUEUES=${RIG_QUEUES:-48}
# VLAN 2049 = the encrypted side (outer WireGuard UDP), 2053 = the plaintext
# side. 2043 stays reserved for the tailscale-100g rig so it remains runnable.
RIG_VLAN_ENC=${RIG_VLAN_ENC:-2049}
RIG_VLAN_PLAIN=${RIG_VLAN_PLAIN:-2053}
RIG_WG_PORT=${RIG_WG_PORT:-51820}
RIG_PEER_PORT_BASE=${RIG_PEER_PORT_BASE:-51000}
DUT_ENC_IP=${DUT_ENC_IP:-192.168.49.1}
DUT_PLAIN_IP=${DUT_PLAIN_IP:-192.168.53.1}
PEER_ENC_IP=${PEER_ENC_IP:-192.168.49.3}
PLAIN_BOX_IP=${PLAIN_BOX_IP:-192.168.53.3}
# Inner addressing: peer i owns 10.99.i.0/24 (its allowed-ips at the DUT);
# decrypt-direction inner traffic targets the plaintext box's sink address.
INNER_SINK_IP=${INNER_SINK_IP:-10.77.0.10}
INNER_SINK_NET=${INNER_SINK_NET:-10.77.0.0/16}
INNER_PEER_NET=${INNER_PEER_NET:-10.99.0.0/16}

_SSHOPTS="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PubkeyAuthentication=no -o PreferredAuthentications=password -o ConnectTimeout=25"
S_dut()   { timeout "${SSH_TIMEOUT:-200}" sshpass -p "$RIG_PASS" ssh -n $_SSHOPTS "ubuntu@$RIG_DUT"   "$1" 2>&1 | grep -v Warning; return 0; }
S_peer()  { timeout "${SSH_TIMEOUT:-300}" sshpass -p "$RIG_PASS" ssh -n $_SSHOPTS "ubuntu@$RIG_PEER"  "$1" 2>&1 | grep -v Warning; return 0; }
S_plain() { timeout "${SSH_TIMEOUT:-200}" sshpass -p "$RIG_PASS" ssh -n $_SSHOPTS "ubuntu@$RIG_PLAIN" "$1" 2>&1 | grep -v Warning; return 0; }
rsh() { # rsh <host> <cmd>
	timeout "${SSH_TIMEOUT:-200}" sshpass -p "$RIG_PASS" ssh -n $_SSHOPTS "ubuntu@$1" "$2" 2>&1 | grep -v Warning; return 0
}
scp_to()   { timeout 180 sshpass -p "$RIG_PASS" scp $_SSHOPTS "$2" "ubuntu@$1:$3" 2>/dev/null; }
scp_from() { timeout 120 sshpass -p "$RIG_PASS" scp $_SSHOPTS "ubuntu@$1:$2" "$3" 2>/dev/null; }

say()  { printf '\n\033[1;36m== %s ==\033[0m\n' "$1"; }
info() { printf '   %s\n' "$1"; }

mac_of() { rsh "$1" "cat /sys/class/net/$2/address"; }

# vlan_up <host> <vid> <addr/plen> - kernel VLAN subinterface on a load box.
# Never used on the DUT while teraplane runs (the dataplane binds the raw NIC).
vlan_up() {
	rsh "$1" "sudo ip link set $RIG_NIC up;
	          sudo ip link add link $RIG_NIC name vlan.$2 type vlan id $2 2>/dev/null;
	          sudo ip link set vlan.$2 up;
	          sudo ip addr flush dev vlan.$2 2>/dev/null;
	          sudo ip addr add $3 dev vlan.$2 2>/dev/null; true"
}

# nic_prep <host> - the mlx5 settings every AF_XDP consumer on this rig needs.
# rx-vlan-filter off and rxvlan off are LOAD-BEARING (tagged frames silently
# vanish or arrive untagged otherwise); rx_striding_rq must stay ON (off
# BREAKS zero-copy RX on this driver); a stale XDP program from a killed
# dataplane must be detached. All documented in the cgnat/tailscale campaigns.
# Stale NTUPLE rules must be deleted: an earlier campaign left three rules
# steering to queue 40 on the peer box, which serialized the whole fleet onto
# one rxLoop (sunk 0.6M/s at 5M offered, one core busy, 47 idle) with nothing
# in the wire counters to say why.
nic_prep() {
	rsh "$1" "for r in \$(ethtool -n $RIG_NIC 2>/dev/null | awk '/^Filter:/{print \$2}'); do sudo ethtool -N $RIG_NIC delete \$r; done;
	          sudo ethtool -K $RIG_NIC rx-vlan-filter off 2>/dev/null;
	          sudo ethtool -K $RIG_NIC rxvlan off 2>/dev/null;
	          sudo ethtool --set-priv-flags $RIG_NIC rx_striding_rq on 2>/dev/null;
	          sudo ip link set dev $RIG_NIC xdp off 2>/dev/null;
	          sudo ip link set $RIG_NIC up; true"
	local vf vo sr
	vf=$(rsh "$1" "ethtool -k $RIG_NIC 2>/dev/null | awk '/^rx-vlan-filter/{print \$2}'")
	vo=$(rsh "$1" "ethtool -k $RIG_NIC 2>/dev/null | awk '/^rx-vlan-offload/{print \$2}'")
	sr=$(rsh "$1" "sudo ethtool --show-priv-flags $RIG_NIC 2>/dev/null | awk '/striding/{print \$3}'")
	info "$1: rx-vlan-filter=$vf rx-vlan-offload=$vo (both off), rx_striding_rq=$sr (on)"
}

# push_file <host> <local> <remote-path> - md5-verified write through sudo.
# scp then sudo-cp: /tmp is sticky and root-owned leftovers make a plain write
# fail silently, after which the REMOTE runs the previous file (cgnat trap).
push_file() {
	local host=$1 local_f=$2 path=$3 want got
	want=$(md5sum < "$local_f" | cut -d' ' -f1)
	scp_to "$host" "$local_f" "/tmp/.push.$$" >/dev/null 2>&1
	rsh "$host" "sudo cp /tmp/.push.$$ '$path' && sudo chmod 0755 '$path' && rm -f /tmp/.push.$$" >/dev/null 2>&1
	got=$(rsh "$host" "sudo md5sum < '$path' 2>/dev/null | cut -d' ' -f1")
	if [ "$want" != "$got" ]; then
		printf 'FATAL %s:%s was not written (want %s, got %s)\n' "$host" "$path" "${want:0:8}" "${got:0:8}" >&2
		return 1
	fi
}

# build_and_push - build teraplane, teractl and wgswarm at HEAD, kill anything
# holding the old binaries (ETXTBSY), install by replace, and HASH-GATE:
# what is installed must be what was built, or the run is meaningless.
build_and_push() {
	say "building and pushing binaries ($(cd "$REPO" && git rev-parse --short HEAD))"
	( cd "$REPO" && go build -o /tmp/wgb-teraplane ./cmd/teraplane \
	             && go build -o /tmp/wgb-teractl ./cmd/teractl ) || return 1
	if [ -d "$REPO/cmd/wgswarm" ]; then
		( cd "$REPO" && go build -o /tmp/wgb-wgswarm ./cmd/wgswarm ) || return 1
	else
		rm -f /tmp/wgb-wgswarm
	fi
	for h in "$RIG_DUT" "$RIG_PEER" "$RIG_PLAIN"; do
		rsh "$h" 'sudo pkill -f "^/tmp/teraplane "; sudo pkill -f /tmp/wgswarm; sudo pkill -f "/tmp/teractl traffic"; true'
	done
	sleep 1
	push_file "$RIG_DUT"   /tmp/wgb-teraplane   /tmp/teraplane   || return 1
	push_file "$RIG_DUT"   /tmp/wgb-teractl /tmp/teractl || return 1
	[ -f /tmp/wgb-wgswarm ] && { push_file "$RIG_PEER" /tmp/wgb-wgswarm /tmp/wgswarm || return 1; }
	push_file "$RIG_PLAIN" /tmp/wgb-teractl /tmp/teractl || return 1
	local want pairs="$RIG_DUT:/tmp/teraplane:/tmp/wgb-teraplane"
	[ -f /tmp/wgb-wgswarm ] && pairs="$pairs $RIG_PEER:/tmp/wgswarm:/tmp/wgb-wgswarm"
	for pair in $pairs; do
		IFS=: read -r h remote localf <<< "$pair"
		want=$(sha256sum "$localf" | cut -d' ' -f1)
		got=$(rsh "$h" "sha256sum $remote | cut -d' ' -f1")
		[ "$want" = "$got" ] || { echo "FATAL: $h:$remote hash mismatch"; return 1; }
	done
	info "hashes verified on all boxes"
}

# rc <teractl-args...> - teractl against the DUT daemon, via ssh.
rc() { S_dut "sudo /tmp/teractl -socket /tmp/teraplane.sock $*"; }

# mac_refresh_start - keep the switch's MAC table warm for the DUT on BOTH
# VLANs. Discovered in the M0 smoke: the fabric floods unknown-unicast, and a
# DUT that never transmits on a VLAN (one-direction tests) ages out of the
# switch table, so the far box's rx_phy counts the GENERATOR's flooded frames
# on top of the routed stream (delivered read double). A 1-per-10s kernel ping
# from each load box makes the DUT reply on that VLAN and stay learned;
# 0.1 pps is measurement-invisible. systemd-run with Restart=always because a
# bare nohup'd ping dies when the generator's XDP attach flaps the link.
mac_refresh_start() {
	S_plain "sudo systemctl stop wgb-macref 2>/dev/null; sudo systemd-run --unit=wgb-macref -p Restart=always -p RestartSec=5 ping -i 10 -I vlan.$RIG_VLAN_PLAIN $DUT_PLAIN_IP 2>&1 | grep -v '^Running' ; true"
	S_peer  "sudo systemctl stop wgb-macref 2>/dev/null; sudo systemd-run --unit=wgb-macref -p Restart=always -p RestartSec=5 ping -i 10 -I vlan.$RIG_VLAN_ENC $DUT_ENC_IP 2>&1 | grep -v '^Running'; true"
}
mac_refresh_stop() {
	S_plain 'sudo systemctl stop wgb-macref 2>/dev/null; true'
	S_peer  'sudo systemctl stop wgb-macref 2>/dev/null; true'
}
