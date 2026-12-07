#!/usr/bin/env python3
# Emit vppctl commands for N INDEPENDENT IPv4 loopback chains, one per worker, each
# pinned to its worker via rx-placement (memif + loopbacks), so VPP forwards in its
# native multi-worker mode (N threads, shared process/FIB infra) against the same
# N-in/N-out-socket harness the teraplane multi-worker DUTs use. Chain w uses tables
# [w*H .. w*H+H-1]; all memif-in interfaces share the generator's dst MAC.
import sys
N = int(sys.argv[1]) if len(sys.argv) > 1 else 2   # workers
H = int(sys.argv[2]) if len(sys.argv) > 2 else 6   # hops
ROUTES = int(sys.argv[3]) if len(sys.argv) > 3 else 0
D = "198.18.0.1"
INMAC = "02:00:00:00:00:00"  # == gen routerInMAC, so every worker's memif-in accepts

for w in range(N):
    print(f"create memif socket id {2*w+1} filename /tmp/fwd-in-{w}.sock")
    print(f"create memif socket id {2*w+2} filename /tmp/fwd-out-{w}.sock")
    print(f"create interface memif id 0 socket-id {2*w+1} master hw-addr {INMAC}")
    print(f"create interface memif id 0 socket-id {2*w+2} master hw-addr 02:00:00:00:0{w}:01")
for t in range(N*H):
    if t: print(f"ip table add {t}")

lp = 0
for w in range(N):
    inif, outif = f"memif{2*w+1}/0", f"memif{2*w+2}/0"
    t0, tN = w*H, w*H+H-1
    print(f"set interface ip table {inif} {t0}")
    print(f"set interface ip table {outif} {tN}")
    print(f"set interface ip address {inif} 10.{w}.100.1/24")
    print(f"set interface ip address {outif} 10.{w}.200.1/24")
    print(f"set interface state {inif} up"); print(f"set interface state {outif} up")
    onward = []
    for h in range(H-1):
        name = f"loop{lp}"; mac = f"02:00:{w:02x}:00:{h:02x}:aa"; lp += 1
        print(f"loopback create mac {mac}")
        print(f"set interface ip table {name} {t0+h+1}")
        print(f"set interface ip address {name} 10.{w}.{h}.1/31")
        print(f"set interface state {name} up")
        print(f"set ip neighbor {name} 10.{w}.{h}.2 {mac}")
        onward.append((t0+h, f"via 10.{w}.{h}.2 {name}"))
    print(f"set ip neighbor {outif} 10.{w}.200.2 02:ff:00:00:0{w}:09")
    onward.append((tN, f"via 10.{w}.200.2 {outif}"))
    for (t, via) in onward:
        print(f"ip route add table {t} {D}/32 {via}")
    if ROUTES > 0:
        for (t, via) in onward:
            print(f"ip route add table {t} 11.0.0.0/24 count {ROUTES} {via}")
