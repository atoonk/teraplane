#!/usr/bin/env python3
# Emit the vppctl commands for an N-VRF loopback chain equivalent to the teraplane DUT.
import sys
N = int(sys.argv[1]) if len(sys.argv) > 1 else 6
ROUTES = int(sys.argv[2]) if len(sys.argv) > 2 else 0
ACL = int(sys.argv[3]) if len(sys.argv) > 3 else 0  # ingress ACL rule count per input interface
D = "198.18.0.1"
print("create memif socket id 1 filename /tmp/fwd-in.sock")
print("create memif socket id 2 filename /tmp/fwd-out.sock")
print("create interface memif id 0 socket-id 1 master hw-addr 02:00:00:00:00:00")
print("create interface memif id 0 socket-id 2 master hw-addr 02:00:00:00:00:01")
for t in range(1, N): print(f"ip table add {t}")
print("set interface ip table memif1/0 0")
print(f"set interface ip table memif2/0 {N-1}")
print("set interface ip address memif1/0 10.100.0.1/24")
print("set interface ip address memif2/0 10.200.0.1/24")
print("set interface state memif1/0 up"); print("set interface state memif2/0 up")
for k in range(N-1):
    mac = f"02:00:00:00:0{k}:aa"
    print(f"loopback create mac {mac}")
    print(f"set interface ip table loop{k} {k+1}")
    print(f"set interface ip address loop{k} 10.{k}.0.1/31")
    print(f"set interface state loop{k} up")
    print(f"set ip neighbor loop{k} 10.{k}.0.2 {mac}")
    print(f"ip route add table {k} {D}/32 via 10.{k}.0.2 loop{k}")
print("set ip neighbor memif2/0 10.200.0.2 02:ff:00:00:00:09")
print(f"ip route add table {N-1} {D}/32 via 10.200.0.2 memif2/0")

# The spread /24 block (11.0.0.0 upward): installed in EVERY table pointing ONWARD
# — loopk for k<N-1, memif2/0 for the last table — exactly like teraplane buildChain, so
# a packet to any block prefix traverses the full N-hop chain. Must match the teraplane
# spreadBase (11.0.0.0) and stride (/24). VPP `count` bulk-adds consecutive /24s.
def onward(t):
    return f"via 10.{t}.0.2 loop{t}" if t < N-1 else "via 10.200.0.2 memif2/0"
if ROUTES > 0:
    for t in range(N):
        # NB: VPP requires `count` BEFORE `via` (after `via` is a parse error).
        print(f"ip route add table {t} 11.0.0.0/24 count {ROUTES} {onward(t)}")

# Ingress ACL: ACL non-matching /32 dummy rules (172.16.0.0 upward, disjoint from the
# 10.x traffic) + a final catch-all permit, attached input on every hop's ingress
# interface (memif1/0 + loop0..loop{N-2}). VPP's acl-plugin is a hash/tuple classifier,
# so match cost is ~independent of rule count and order — the contrast with teraplane's
# linear scan. The teraplane DUT installs the equivalent ruleset (docs/RESULTS-FWDBENCH.md).
if ACL > 0:
    rules = [f"permit src 172.16.{i>>8}.{i&255}/32" for i in range(ACL)]
    rules.append("permit src 0.0.0.0/0")  # catch-all so the 10.x traffic passes
    print("set acl-plugin acl " + ", ".join(rules))
    for intf in ["memif1/0"] + [f"loop{k}" for k in range(N-1)]:
        print(f"set acl-plugin interface {intf} input acl 0")
