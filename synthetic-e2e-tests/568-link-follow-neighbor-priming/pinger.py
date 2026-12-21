#!/usr/bin/env python3
"""pinger.py <out> <seconds> <interval-ms> <dst>...

Sends one ICMP echo to every dst each interval, for seconds, and writes one
line per echo to out: "<dst> <seq> <sent-unix-time> <answered 0|1>". Times
are time.time(), the clock `date +%s.%N` reads, so a lab can compare them
with the moments it saw a route come back.
"""
import os, select, socket, struct, sys, time

out, secs, ivl = sys.argv[1], float(sys.argv[2]), float(sys.argv[3]) / 1000
dsts = sys.argv[4:]
ident = os.getpid() & 0xFFFF


def csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


s4 = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
s6 = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
sent = {}  # (dst, seq) -> time
got = set()


def send(d, seq):
    payload = struct.pack("!d", time.time()) + b"x" * 24
    if ":" in d:
        pkt = struct.pack("!BBHHH", 128, 0, 0, ident, seq) + payload  # kernel fills the checksum
        s6.sendto(pkt, (d, 0))
    else:
        h = struct.pack("!BBHHH", 8, 0, 0, ident, seq)
        c = csum(h + payload)
        s4.sendto(struct.pack("!BBHHH", 8, 0, c, ident, seq) + payload, (d, 0))
    sent[(d, seq)] = time.time()


def drain(until):
    while True:
        t = until - time.time()
        if t <= 0:
            return
        r, _, _ = select.select([s4, s6], [], [], t)
        for s in r:
            data, addr = s.recvfrom(2048)
            if s is s4:
                ihl = (data[0] & 0xF) * 4
                typ, _, _, i, seq = struct.unpack("!BBHHH", data[ihl:ihl + 8])
                if typ == 0 and i == ident:
                    got.add((addr[0], seq))
            else:
                typ, _, _, i, seq = struct.unpack("!BBHHH", data[:8])
                if typ == 129 and i == ident:
                    got.add((socket.inet_ntop(socket.AF_INET6, socket.inet_pton(socket.AF_INET6, addr[0].split("%")[0])), seq))


norm = {d: (socket.inet_ntop(socket.AF_INET6, socket.inet_pton(socket.AF_INET6, d)) if ":" in d else d) for d in dsts}
start = time.time()
seq = 0
while time.time() - start < secs:
    seq = (seq + 1) & 0xFFFF
    for d in dsts:
        send(d, seq)
    drain(start + seq * ivl)
drain(time.time() + 1.0)  # the last answers
with open(out, "w") as f:
    for (d, q), t in sorted(sent.items(), key=lambda x: x[1]):
        f.write("%s %d %.6f %d\n" % (d, q, t, 1 if (norm[d], q) in got else 0))
