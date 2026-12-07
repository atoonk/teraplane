import json, sys, collections
# Classify residual sessions. Reads two `show nat sessions` snapshots taken a few
# seconds apart, plus the runtime timeouts, and answers the question that decides
# whether this is a sweep bug or a refresh bug:
#
#     is idle_age already past the timeout that applies to this session?
#
# ageSec is nowSec - lastSeen, i.e. IDLE age, so it is directly comparable.
a = json.load(open(sys.argv[1]))
b = json.load(open(sys.argv[2]))
to = json.load(open(sys.argv[3])).get("timeouts") or {}
sa = {(s["proto"], s["inside"], s["remote"], s["external"]): s for s in (a.get("sessions") or [])}
sb = {(s["proto"], s["inside"], s["remote"], s["external"]): s for s in (b.get("sessions") or [])}
print("runtime timeouts in force:", to)
print("matched total: first %s, second %s; sample %d / %d" %
      (a.get("matched"), b.get("matched"), len(sa), len(sb)))

def tmo(p):
    p = (p or "").lower()
    if p == "udp":  return to.get("udp", 0)
    if p == "icmp": return to.get("icmp", 0)
    return to.get("tcpEstablished", 0)   # worst case for tcp

by_proto = collections.Counter()
by_ext = collections.Counter()
by_idle = collections.Counter()
by_pkts = collections.Counter()
expired = moved_pkts = moved_age = 0
for k, s in sa.items():
    p = s.get("proto")
    by_proto[p] += 1
    by_ext[s.get("external", "").split(":")[0]] += 1
    age = int(s.get("ageSec") or 0)
    t = int(tmo(p) or 0)
    by_idle[f"{(age//30)*30}-{(age//30)*30+29}s"] += 1
    n = int(s.get("packets") or 0)
    by_pkts["1" if n <= 1 else ("2-9" if n < 10 else ("10-99" if n < 100 else "100+"))] += 1
    if t and age >= t:
        expired += 1
    o = sb.get(k)
    if o:
        if int(o.get("packets") or 0) != n: moved_pkts += 1
        if int(o.get("ageSec") or 0) < age:  moved_age += 1   # lastSeen refreshed

print()
print("THE DISCRIMINATOR: %d of %d sampled are already past their timeout" % (expired, len(sa)))
print("  counters moving during the frozen drain: packets %d, lastSeen refreshed %d" % (moved_pkts, moved_age))
print()
print("by protocol   :", dict(by_proto))
print("by external   :", dict(list(by_ext.most_common(5))), "(top 5 of %d)" % len(by_ext))
print("by idle age   :", dict(sorted(by_idle.items(), key=lambda kv: int(kv[0].split('-')[0]))))
print("by packet cnt :", dict(by_pkts))
