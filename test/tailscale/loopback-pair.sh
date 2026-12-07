#!/usr/bin/env bash
# Phase 1 of docs/PLAN-TAILSCALE-PERF.md, variant A: two routers on ONE box,
# every interface afxdp-generic on veths, `transport dataplane` between them,
# control plane = bin/localcontrol (no tailnet, no internet). The NIC is out
# of the experiment; the rig floor (no-tunnel forwarding through both routers)
# bounds what the rig can prove.
#
#   sudo test/tailscale/loopback-pair.sh up        # control + both routers + tunnel
#   sudo test/tailscale/loopback-pair.sh baseline  # rig floor: A<->B forwarding, no tunnel
#   sudo test/tailscale/loopback-pair.sh bench     # single x3, P4, P8 through the tunnel
#   sudo test/tailscale/loopback-pair.sh status|down
#
# Cores: router A pinned to CORES_A (default 0-5), B to CORES_B (default 6-11),
# so the two daemons do not steal from each other. Override via env.
set -e
cd "$(dirname "$0")/../.."
RUN=/tmp/ts-loopback; mkdir -p $RUN
CORES_A=${CORES_A:-0-5}; CORES_B=${CORES_B:-6-11}
PORT_A=42071; PORT_B=42072

up() {
  [ -x bin/teraplane ] && [ -x bin/localcontrol ] || { echo "run: make build && go build -o bin/localcontrol ./test/tailscale/localcontrol"; exit 1; }
  echo tskey-auth-lab-only > $RUN/authkey; chmod 0600 $RUN/authkey
  mkdir -p $RUN/state-lpA $RUN/state-lpB

  # control plane
  setsid bin/localcontrol -admin 127.0.0.1:9911 > $RUN/control.url 2> $RUN/control.log < /dev/null &
  echo $! > $RUN/control.pid
  for i in $(seq 1 50); do [ -s $RUN/control.url ] && break; sleep 0.2; done
  CTRL=$(head -1 $RUN/control.url); echo "control: $CTRL"

  # topology: cli ns -- p1c A p1a -- p1b B p1s -- srv ns
  for ns in p1cli p1srv; do ip netns del $ns 2>/dev/null || true; ip netns add $ns; done
  ip link del p1c 2>/dev/null || true; ip link add p1c type veth peer name p1ci netns p1cli
  ip link del p1s 2>/dev/null || true; ip link add p1s type veth peer name p1si netns p1srv
  ip link del p1a 2>/dev/null || true; ip link add p1a type veth peer name p1b
  for l in p1c p1s p1a p1b; do ip link set $l up; ethtool -K $l tx off rx off gro off gso off tso off >/dev/null 2>&1 || true; done
  ip -n p1cli link set p1ci up; ip netns exec p1cli ethtool -K p1ci tx off rx off gro off gso off tso off >/dev/null 2>&1 || true
  ip -n p1srv link set p1si up; ip netns exec p1srv ethtool -K p1si tx off rx off gro off gso off tso off >/dev/null 2>&1 || true
  ip -n p1cli addr add 10.90.1.2/24 dev p1ci; ip -n p1cli route add default via 10.90.1.1
  ip -n p1srv addr add 10.90.2.2/24 dev p1si; ip -n p1srv route add default via 10.90.2.1

  mkrouter() { # $1 name  $2 cliIf  $3 cliAddr  $4 wireIf  $5 wireAddr  $6 port  $7 advertise
    cat > $RUN/$1.conf <<EOF
system { hostname $1; }
interfaces {
    $2 { driver afxdp; generic; address $3; }
    $4 { driver afxdp; generic; address $5; }
    ts0 {
        driver tailscale;
        tailscale {
            hostname $1;
            auth-key-file $RUN/authkey;
            state-dir $RUN/state-$1;
            login-server $CTRL;
            advertise-routes [ $7 ];
            accept-routes;
            port $6;
            transport dataplane;
            transport-address ${5%/*};
        }
    }
}
routing { table main { } }
EOF
  }
  mkrouter lpA p1c 10.90.1.1/24 p1a 192.0.2.1/30 $PORT_A 10.90.1.0/24
  mkrouter lpB p1s 10.90.2.1/24 p1b 192.0.2.2/30 $PORT_B 10.90.2.0/24

  setsid taskset -c $CORES_A bin/teraplane -config $RUN/lpA.conf -socket $RUN/A.sock -state-dir "" -log-level warn > $RUN/A.log 2>&1 < /dev/null &
  setsid taskset -c $CORES_B bin/teraplane -config $RUN/lpB.conf -socket $RUN/B.sock -state-dir "" -log-level warn > $RUN/B.log 2>&1 < /dev/null &
  for i in $(seq 1 100); do
    A=$(bin/teractl -socket $RUN/A.sock show tailscale 2>/dev/null | head -1 | grep -c online || true)
    B=$(bin/teractl -socket $RUN/B.sock show tailscale 2>/dev/null | head -1 | grep -c online || true)
    [ "$A" = 1 ] && [ "$B" = 1 ] && break; sleep 1
  done
  bin/teractl -socket $RUN/A.sock show tailscale | head -1
  bin/teractl -socket $RUN/B.sock show tailscale | head -1
  curl -s "http://127.0.0.1:9911/approve?hostname=lpA&routes=10.90.1.0/24"
  curl -s "http://127.0.0.1:9911/approve?hostname=lpB&routes=10.90.2.0/24"
  ip netns exec p1srv iperf3 -s -D
  for i in $(seq 1 60); do
    bin/teractl -socket $RUN/A.sock show routes 2>/dev/null | grep -q "10.90.2.0/24" &&     bin/teractl -socket $RUN/B.sock show routes 2>/dev/null | grep -q "10.90.1.0/24" && break
    sleep 1
  done
  echo "up (both sides have the peer subnet route)." 
}

baseline() {
  # Rig floor: forward cli->A->B->srv over the transport veth with static
  # routes, tunnel unused. Bounds every tunnel number this rig can produce.
  bin/teractl -socket $RUN/A.sock route add 10.90.2.0/24 192.0.2.2 >/dev/null
  bin/teractl -socket $RUN/B.sock route add 10.90.1.0/24 192.0.2.1 >/dev/null
  echo "== rig floor (no tunnel) =="
  ip netns exec p1cli iperf3 -c 10.90.2.2 -t 10 -i 0 | awk '/sender/{print "floor single: "$7" "$8}'
  ip netns exec p1cli iperf3 -c 10.90.2.2 -t 10 -i 0 -P 8 2>/dev/null | awk '/SUM.*sender/{print "floor P8: "$6" "$7}'
  bin/teractl -socket $RUN/A.sock route del 10.90.2.0/24 >/dev/null
  bin/teractl -socket $RUN/B.sock route del 10.90.1.0/24 >/dev/null
}

bench() {
  echo "== through the tunnel (discard run 1: path establishment) =="
  for i in 0 1 2 3; do
    ip netns exec p1cli iperf3 -c 10.90.2.2 -t 10 -i 0 2>&1 | awk -v i=$i '/sender/{print (i==0?"warmup: ":"single run"i": ")$7" "$8"  retr "$9}'
    sleep 2
  done
  ip netns exec p1cli iperf3 -c 10.90.2.2 -t 10 -i 0 -P 4 2>/dev/null | awk '/SUM.*sender/{print "P4: "$6" "$7}'
  sleep 2
  ip netns exec p1cli iperf3 -c 10.90.2.2 -t 10 -i 0 -P 8 2>/dev/null | awk '/SUM.*sender/{print "P8: "$6" "$7}'
  echo "== router A counters =="; bin/teractl -socket $RUN/A.sock show tailscale | sed -n '2,5p'
}

status() { for s in A B; do bin/teractl -socket $RUN/$s.sock show tailscale 2>/dev/null | head -3; echo; done; }

down() {
  pkill -F $RUN/control.pid 2>/dev/null || true
  pkill -f "teraplane -config $RUN/lpA.conf" 2>/dev/null || true
  pkill -f "teraplane -config $RUN/lpB.conf" 2>/dev/null || true
  ip netns exec p1srv pkill iperf3 2>/dev/null || true
  sleep 1
  for l in p1c p1s p1a; do ip link del $l 2>/dev/null || true; done
  for ns in p1cli p1srv; do ip netns del $ns 2>/dev/null || true; done
  echo down.
}

case "${1:-}" in
  up) up ;; baseline) baseline ;; bench) bench ;; status) status ;; down) down ;;
  *) echo "usage: $0 up|baseline|bench|status|down"; exit 1 ;;
esac
