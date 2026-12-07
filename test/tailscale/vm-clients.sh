#!/bin/bash
# vm-clients.sh: the all-on-one-machine VM rig for the tailscale gateway.
#
# Simulates many clients as QEMU/KVM virtual machines attached to the dataplane
# over vhost-user (shared memory, no NIC anywhere), behind TWO Teraplane
# tailscale routers on the same box:
#
#   client VMs (vhost-user) -> router A -> WireGuard -> router B -> server VM
#
# Because the VM legs run at memory speed (~20 Gbit/s VM-to-VM through the
# dataplane with no tunnel), the tunnel itself becomes the measured thing,
# with no 10G NIC cap. Both directions of crypto run on this one box.
#
# Requirements: root, /dev/kvm, test/qemu/prepared.img + id_ed25519 (run
# test/qemu/setup.sh once), a tailscale auth key or pre-registered state dirs.
# The outer transport is the kernel driver: the one-driver rule means a daemon
# whose interfaces are vhost-user VMs has no physical dataplane port for the
# ciphertext, so it rides a kernel socket between the two daemons (loopback).
#
# Usage:
#   sudo TS_AUTHKEY_FILE=/path ./vm-clients.sh up      # routers + 5 VMs
#   sudo ./vm-clients.sh bench                          # baseline + tunnel runs
#   sudo ./vm-clients.sh down
#
# Env: NCLIENTS (default 4), TS_MTU (inner MTU on ts0; default 1280; 1440 is
# the measured optimum between two Teraplane routers), STATE_A/STATE_B
# (existing tailscale state dirs to reuse; new registrations need route
# approval for 10.0.0.0/24 and 10.1.0.0/24 in the admin console).

set -euo pipefail
cd "$(dirname "$0")/../.."
REPO=$(pwd)
RUN=/tmp/ts-test/vmrig
QEMU_DIR=$REPO/test/qemu
NCLIENTS=${NCLIENTS:-4}
TS_MTU=${TS_MTU:-1280}
TS_AUTHKEY_FILE=${TS_AUTHKEY_FILE:-/tmp/ts-test/authkey}
STATE_A=${STATE_A:-$RUN/stateA}
STATE_B=${STATE_B:-$RUN/stateB}
KEY=$QEMU_DIR/id_ed25519

[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }

vmssh() { # port cmd
	ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
		-o ConnectTimeout=4 -o LogLevel=ERROR -i "$KEY" -p "$1" root@127.0.0.1 "$2"
}

gen_confs() {
	mkdir -p "$RUN"
	{
		echo "system { hostname vmrig-a; }"
		echo "interfaces {"
		for i in $(seq 1 "$NCLIENTS"); do
			base=$(((i - 1) * 16)) # /28 per client: gw .base+1, VM .base+2
			printf '    vmc%d { driver vhostuser; vhost-user { socket %s/vmc%d.sock; } mac 02:fe:00:00:11:%02x; address 10.0.0.%d/28; }\n' \
				"$i" "$RUN" "$i" "$i" $((base + 1))
		done
		cat <<EOF
    ts0 {
        driver tailscale;
        mtu $TS_MTU;
        tailscale {
            hostname vmrig-tera-a;
            auth-key-file $TS_AUTHKEY_FILE;
            state-dir $STATE_A;
            advertise-routes [ 10.0.0.0/24 ];
            accept-routes;
            port 42011;
        }
    }
}
routing { table main { } }
EOF
	} >"$RUN/A.conf"
	cat >"$RUN/B.conf" <<EOF
system { hostname vmrig-b; }
interfaces {
    vms1 { driver vhostuser; vhost-user { socket $RUN/vms1.sock; } mac 02:fe:00:00:22:01; address 10.1.0.1/28; }
    ts0 {
        driver tailscale;
        mtu $TS_MTU;
        tailscale {
            hostname vmrig-tera-b;
            auth-key-file $TS_AUTHKEY_FILE;
            state-dir $STATE_B;
            advertise-routes [ 10.1.0.0/24 ];
            accept-routes;
            port 42012;
        }
    }
}
routing { table main { } }
EOF
}

launch_vm() { # name sshport socket mac
	setsid qemu-system-x86_64 \
		-machine q35,accel=kvm -cpu host -m 768 -smp 2 \
		-object memory-backend-memfd,id=mem,size=768M,share=on \
		-numa node,memdev=mem \
		-drive "file=$QEMU_DIR/prepared.img,if=virtio,snapshot=on" \
		-netdev "user,id=mgmt,hostfwd=tcp:127.0.0.1:$2-:22" \
		-device virtio-net-pci,netdev=mgmt \
		-chardev "socket,id=char0,path=$3,reconnect=1" \
		-netdev vhost-user,id=dut,chardev=char0,queues=1 \
		-device "virtio-net-pci,netdev=dut,mac=$4" \
		-name "teraplane-vmrig-$1" -nographic -serial none -monitor none \
		>"$RUN/qemu-$1.log" 2>&1 </dev/null &
}

conf_vm() { # sshport mac addr gw
	local d
	d=$(vmssh "$1" "for i in /sys/class/net/*; do [ \"\$(cat \$i/address)\" = \"$2\" ] && basename \$i; done")
	vmssh "$1" "ip addr flush dev $d; ip addr add $3 dev $d; ip link set $d up;
		ip route replace 10.0.0.0/24 via $4; ip route replace 10.1.0.0/24 via $4;
		ip route replace 100.64.0.0/10 via $4"
}

up() {
	command -v qemu-system-x86_64 >/dev/null || { echo "qemu missing (test/qemu/setup.sh)"; exit 1; }
	[ -f "$QEMU_DIR/prepared.img" ] || { echo "no prepared.img (run test/qemu/setup.sh)"; exit 1; }
	gen_confs
	"$REPO/bin/teraplane" -config "$RUN/A.conf" -socket "$RUN/A.sock" -state-dir "" -log-level error >"$RUN/A.log" 2>&1 &
	"$REPO/bin/teraplane" -config "$RUN/B.conf" -socket "$RUN/B.sock" -state-dir "" -log-level error >"$RUN/B.log" 2>&1 &
	sleep 3
	for i in $(seq 1 "$NCLIENTS"); do
		launch_vm "c$i" $((5610 + i)) "$RUN/vmc$i.sock" "$(printf '02:fe:00:00:aa:%02x' "$i")"
	done
	launch_vm s1 5610 "$RUN/vms1.sock" 02:fe:00:00:aa:99
	echo "waiting for guests to boot..."
	for i in $(seq 0 "$NCLIENTS"); do
		p=$((5610 + i))
		for _ in $(seq 40); do vmssh "$p" true 2>/dev/null && break; sleep 3; done
	done
	for i in $(seq 1 "$NCLIENTS"); do
		base=$(((i - 1) * 16))
		conf_vm $((5610 + i)) "$(printf '02:fe:00:00:aa:%02x' "$i")" "10.0.0.$((base + 2))/28" "10.0.0.$((base + 1))"
	done
	conf_vm 5610 02:fe:00:00:aa:99 10.1.0.2/28 10.1.0.1
	vmssh 5610 "pkill iperf3 2>/dev/null; for p in \$(seq 5201 $((5200 + NCLIENTS))); do iperf3 -s -p \$p -D; done"
	vmssh 5612 "pkill iperf3 2>/dev/null; iperf3 -s -D" 2>/dev/null || true # baseline target on c2
	echo "rig up. Approve 10.0.0.0/24 + 10.1.0.0/24 for new nodes if this is a first registration."
	"$REPO/bin/teractl" -socket "$RUN/A.sock" show tailscale | head -2
	"$REPO/bin/teractl" -socket "$RUN/B.sock" show tailscale | head -2
}

bench() {
	echo "== baseline: c1 -> c2 via router A, no tunnel (the VM-path ceiling) =="
	vmssh 5611 "iperf3 -c 10.0.0.18 -t 10 -i 0 2>&1 | grep receiver"
	echo "== tunnel single flow: c1 -> server VM (double crypto, one box) =="
	vmssh 5611 "iperf3 -c 10.1.0.2 -p 5201 -t 10 -i 0 2>&1 | grep receiver"
	echo "== tunnel P4 from one VM =="
	vmssh 5611 "iperf3 -c 10.1.0.2 -p 5201 -t 10 -P 4 -i 0 2>&1 | grep 'SUM.*receiver'"
	echo "== aggregate: $NCLIENTS client VMs at once =="
	for i in $(seq 1 "$NCLIENTS"); do
		vmssh $((5610 + i)) "iperf3 -c 10.1.0.2 -p $((5200 + i)) -t 12 -i 0 2>&1 | grep receiver | sed 's/^/c$i: /'" &
	done
	wait
	echo "== tunnel drop counters (expect none) =="
	"$REPO/bin/teractl" -socket "$RUN/A.sock" show tailscale | sed -n '1,5p'
	"$REPO/bin/teractl" -socket "$RUN/B.sock" show tailscale | sed -n '1,5p'
}

down() {
	pkill -9 -f '^qemu-system-x86_64 .*-name teraplane-vmrig-' 2>/dev/null || true
	pkill -f "^$REPO/bin/teraplane -config $RUN/" 2>/dev/null || true
	echo "rig down"
}

case "${1:-}" in
up) up ;;
bench) bench ;;
down) down ;;
*) echo "usage: $0 up|bench|down" >&2; exit 1 ;;
esac
