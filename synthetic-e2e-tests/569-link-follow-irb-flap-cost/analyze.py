#!/usr/bin/env python3
"""analyze.py <sent> <recv> <ctl-sent> <ctl-recv> <arp-txt> <flaps> <pps>

Prints the cost of each flap of the other member, one "key value" line each:
  flap<N>_lost          datagrams to h1's addresses sent in the 4 s after the
                        flap and never received
  flap<N>_relearn_p50_ms, _max_ms
                        per destination that lost any: from the flap to the
                        first datagram sent after it that arrived
  flap<N>_lat_max_ms, _lat_p99_ms
                        one-way delay of the datagrams sent in the 4 s that
                        arrived (send and receive on one host clock)
  flap<N>_relearn_ms    from the router's first ARP request after the flap to
                        the last answer to one in the 4 s: every neighbor of
                        the unit resolved again
  flap<N>_arp           ARP requests the router sent on the domain in the 4 s
  flap<N>_arp_peak_pps  the most in any 100 ms, per second
  quiet_lost            the same loss in a 4 s window with no flap
  ctl_max_gap_ms        the longest gap between two datagrams of the control
                        flow (not through the irb) that arrived, the whole run
  ctl_lost              control datagrams not received
"""
import sys

sent_f, recv_f, csent_f, crecv_f, arp_f, flaps_f, pps = sys.argv[1:8]
pps = float(pps)
W = 4.0


def load(p):
    out = []
    for ln in open(p):
        a = ln.split()
        if len(a) == 3:
            out.append((int(a[0]), int(a[1]), float(a[2])))
    return out


sent, recv = load(sent_f), load(recv_f)
got = {(i, q): t for i, q, t in recv}
flaps = [float(x) for x in open(flaps_f).read().split()]
arps, replies = [], []
for ln in open(arp_f):
    a = ln.split()
    if len(a) > 1 and "Request" in ln and "tell 10.66.0.1" in ln:
        arps.append(float(a[0]))
    elif len(a) > 1 and "Reply 10.66.0." in ln:
        replies.append(float(a[0]))


def window(t):
    lost = 0
    first_ok = {}
    lost_dst = set()
    lat = []
    for i, q, ts in sent:
        if t <= ts < t + W:
            if (i, q) in got:
                first_ok.setdefault(i, ts)
                lat.append((got[(i, q)] - ts) * 1000)
            else:
                lost += 1
                lost_dst.add(i)
    rl = sorted((first_ok.get(i, t + W) - t) * 1000 for i in lost_dst)
    return lost, rl, sorted(lat)


def p(xs, q):
    return xs[min(len(xs) - 1, int(len(xs) * q))] if xs else 0


for n, t in enumerate(flaps, 1):
    lost, rl, lat = window(t)
    print("flap%d_lost %d" % (n, lost))
    print("flap%d_dsts_hit %d" % (n, len(rl)))
    print("flap%d_relearn_p50_ms %.0f" % (n, rl[len(rl) // 2] if rl else 0))
    print("flap%d_relearn_max_ms %.0f" % (n, rl[-1] if rl else 0))
    print("flap%d_lat_p99_ms %.1f" % (n, p(lat, 0.99)))
    print("flap%d_lat_max_ms %.1f" % (n, lat[-1] if lat else 0))
    a = [x for x in arps if t <= x < t + W]
    r = [x for x in replies if t <= x < t + W]
    print("flap%d_relearn_ms %.0f" % (n, (max(r) - min(a)) * 1000 if a and r else -1))
    print("flap%d_arp %d" % (n, len(a)))
    peak = 0
    for x in a:
        peak = max(peak, sum(1 for y in a if x <= y < x + 0.1))
    print("flap%d_arp_peak_pps %d" % (n, peak * 10))
quiet = flaps[0] - W - 2
ql, _, qlat = window(quiet)
print("quiet_lost %d" % ql)
print("quiet_lat_p99_ms %.1f" % p(qlat, 0.99))
print("quiet_lat_max_ms %.1f" % (qlat[-1] if qlat else 0))
print("quiet_arp %d" % sum(1 for x in arps if quiet <= x < quiet + W))
csent, crecv = load(csent_f), load(crecv_f)
ts = sorted(t for _, _, t in crecv)
gaps = [b - a for a, b in zip(ts, ts[1:])]
print("ctl_max_gap_ms %.0f" % (max(gaps) * 1000 if gaps else -1))
print("ctl_lost %d" % (len(csent) - len(crecv)))
