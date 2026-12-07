#!/usr/bin/env python3
# Emit vppctl commands for an IPv6 N-VRF loopback chain equivalent to the teraplane v6
# DUT (cmd/fwdbench buildChain6). Destination prefixes MUST match teraplane: benchDst6
# = 2001:ffff::1/128, and the spread block = 2001::/plen incremented `count` times
# (VPP's count adds 1 to the /plen network, which equals teraplane's big-endian index
# encoding into the network bytes). Next-hop/neighbor addressing is internal to
# each engine and need not match (as in the v4 chain).
import sys
N = int(sys.argv[1]) if len(sys.argv) > 1 else 6
ROUTES = int(sys.argv[2]) if len(sys.argv) > 2 else 0
PLEN = int(sys.argv[3]) if len(sys.argv) > 3 else 64
D = "2001:ffff::1"
print("create memif socket id 1 filename /tmp/fwd-in.sock")
print("create memif socket id 2 filename /tmp/fwd-out.sock")
print("create interface memif id 0 socket-id 1 master hw-addr 02:00:00:00:00:00")
print("create interface memif id 0 socket-id 2 master hw-addr 02:00:00:00:00:01")
for t in range(1, N): print(f"ip6 table add {t}")
print("set interface ip6 table memif1/0 0")
print(f"set interface ip6 table memif2/0 {N-1}")
print("set interface ip address memif1/0 fd00:1::1/64")
print("set interface ip address memif2/0 fd00:2::1/64")
print("set interface state memif1/0 up"); print("set interface state memif2/0 up")
for k in range(N-1):
    mac = f"02:00:00:00:0{k}:aa"
    print(f"loopback create mac {mac}")
    print(f"set interface ip6 table loop{k} {k+1}")
    print(f"set interface ip address loop{k} fd00:1{k}::1/64")
    print(f"set interface state loop{k} up")
    print(f"set ip neighbor loop{k} fd00:1{k}::2 {mac}")
    print(f"ip route add table {k} {D}/128 via fd00:1{k}::2 loop{k}")
print("set ip neighbor memif2/0 fd00:2::2 02:ff:00:00:00:09")
print(f"ip route add table {N-1} {D}/128 via fd00:2::2 memif2/0")

def onward(t):
    return f"via fd00:1{t}::2 loop{t}" if t < N-1 else "via fd00:2::2 memif2/0"
if ROUTES > 0:
    for t in range(N):
        print(f"ip route add table {t} 2001::/{PLEN} count {ROUTES} {onward(t)}")
