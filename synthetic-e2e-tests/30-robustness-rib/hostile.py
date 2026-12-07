#!/usr/bin/env python3
# Fire a battery of malformed / hostile frames at the daemon. The daemon must
# never panic — it should drop each with a sane reason and keep forwarding. Run
# inside hostA's namespace: send to the gateway (local-delivery path) and to a
# routed host (forwarding path).
import sys
from scapy.all import (Ether, IP, IPv6, TCP, UDP, ICMP, ICMPv6EchoRequest,
                       ICMPv6ND_NS, ICMPv6NDOptSrcLLAddr, ARP, Dot1Q, Raw,
                       sendp, getmacbyip)

IFACE, GW, DST, DST6 = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
gwmac = getmacbyip(GW) or "ff:ff:ff:ff:ff:ff"

def raw(frame_bytes, n=3):
    for _ in range(n):
        sendp(Ether(dst=gwmac, src="02:aa:aa:aa:aa:aa", type=0x0800) / Raw(load=frame_bytes), iface=IFACE, verbose=0)

def e(pkt, n=3):
    for _ in range(n):
        sendp(pkt, iface=IFACE, verbose=0)

# 1. truncated IPv4 (only 8 bytes of an IP header)
raw(bytes(IP(dst=DST))[:8])
# 2. bad IHL (claims 15 words, tiny packet)
e(Ether(dst=gwmac)/IP(dst=DST, ihl=15)/Raw(b"x"*4))
# 3. bad total length (claims 60000 bytes)
e(Ether(dst=gwmac)/IP(dst=DST, len=60000)/UDP(dport=9)/Raw(b"x"*8))
# 4. IPv4 version nibble wrong (says v7)
e(Ether(dst=gwmac)/IP(dst=DST, version=7)/UDP(dport=9))
# 5. truncated IPv6 (only 12 bytes of the 40-byte header)
raw(bytes(IPv6(dst=DST6))[:12])
# 6. IPv6 payload-length 0 with an ICMPv6 body, to the router (icmpLocal6 path)
e(Ether(dst=gwmac)/IPv6(dst=GW, plen=0)/ICMPv6EchoRequest())
# 7. non-first fragment that claims to be TCP (offset != 0, no L4 header present)
e(Ether(dst=gwmac)/IP(dst=DST, proto=6, frag=10)/Raw(b"\x00"*16))
# 8. an ICMPv6 Neighbor Solicitation with an overrun option length
ns = ICMPv6ND_NS(tgt=GW if ":" in GW else DST6)/ICMPv6NDOptSrcLLAddr(lladdr="02:aa:aa:aa:aa:aa")
b = bytes(IPv6(dst=DST6, hlim=255)/ns)
b = b[:-2] + b"\xff\x00"   # corrupt the trailing option length
e(Ether(dst=gwmac, type=0x86dd)/Raw(load=b))
# 9. bogus ethertype
e(Ether(dst=gwmac, type=0xFFFF)/Raw(b"\x00"*40))
# 10. truncated ARP (ethertype ARP, body too short)
e(Ether(dst=gwmac, type=0x0806)/Raw(b"\x00"*6))
# 11. truncated 802.1Q tag (ethertype vlan, one byte of tag)
e(Ether(dst=gwmac, type=0x8100)/Raw(b"\x0a"))
# 12. zero-length UDP length field
e(Ether(dst=gwmac)/IP(dst=DST)/UDP(dport=9, len=0)/Raw(b"x"*8))
print("hostile battery sent")
