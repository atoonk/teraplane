#!/usr/bin/env python3
# ECMP traffic sender. `dist` = many distinct flows (spread by dst); `flow` = one
# fixed 5-tuple repeated (must take one path). ICMP so it mirrors the proven
# scenario-24 pattern; the id field varies per flow so the hash spreads.
import sys
from scapy.all import IP, ICMP, send

mode = sys.argv[1]
if mode == "dist":
    for i in range(1, 161):
        send(IP(dst="10.9.0.%d" % i) / ICMP(id=i), verbose=0)
elif mode == "flow":
    send(IP(dst="10.9.0.55") / ICMP(id=7), count=6, verbose=0)
