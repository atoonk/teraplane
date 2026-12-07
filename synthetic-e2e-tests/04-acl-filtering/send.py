#!/usr/bin/env python3
# Crafted-packet sender for the ACL filtering scenario. Run inside hostA's
# namespace; scapy routes each packet to the teraplane gateway (ARP/ND handled), so
# the ingress ACL on the router's hostA-facing interface classifies it.
#
#   send.py <kind> <dst4> <dst6>
#
# Each kind is built to match EXACTLY ONE deny/reject term given the filter's
# term order (fragment, packet-length, tcp-flags syn!ack, dport, icmp-type),
# plus control kinds that must fall through to the default permit.
import sys
from scapy.all import (IP, IPv6, TCP, UDP, ICMP, ICMPv6EchoRequest,
                       send, fragment, Raw)

kind, D4, D6 = sys.argv[1], sys.argv[2], sys.argv[3]

if kind == "frag":            # fragmented -> term drop-frag
    send(fragment(IP(dst=D4) / UDP(dport=9999) / Raw(b"X" * 400), fragsize=64), verbose=0)
elif kind == "nofrag":        # small unfragmented UDP -> default permit
    send(IP(dst=D4) / UDP(dport=9999) / Raw(b"X" * 16), verbose=0)
elif kind == "jumbo":         # 1478B non-fragmented (DF) -> term drop-jumbo
    send(IP(dst=D4, flags="DF") / UDP(dport=9998) / Raw(b"X" * 1450), verbose=0)
elif kind == "synflood":      # bare SYN to 7777 -> term drop-synflood
    send(IP(dst=D4) / TCP(dport=7777, flags="S"), verbose=0)
elif kind == "synack":        # SYN+ACK to 7777 (established-ish) -> default permit
    send(IP(dst=D4) / TCP(dport=7777, flags="SA"), verbose=0)
elif kind == "telnet":        # ACK to 23 (has ack, skips synonly) -> term drop-telnet
    send(IP(dst=D4) / TCP(dport=23, flags="A"), verbose=0)
elif kind == "ping":          # ICMP echo (type 8) -> term drop-ping
    send(IP(dst=D4) / ICMP(type=8), verbose=0)
elif kind == "reject":        # ACK to 8080 -> term reject-8080 (ICMP admin-prohibited back)
    send(IP(dst=D4) / TCP(dport=8080, flags="A"), verbose=0)
elif kind == "icmp6":         # ICMPv6 echo -> term drop-icmp6 (family inet6)
    send(IPv6(dst=D6) / ICMPv6EchoRequest(), verbose=0)
elif kind == "udp6":          # plain UDPv6 -> default permit (v6 control)
    send(IPv6(dst=D6) / UDP(dport=9999) / Raw(b"X" * 16), verbose=0)
else:
    sys.exit("unknown kind " + kind)
