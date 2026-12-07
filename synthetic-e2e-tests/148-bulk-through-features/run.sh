#!/usr/bin/env bash
# 148 — a large TCP transfer through the FULL feature path (masquerade NAT + ingress/egress ACL),
# not just plain routing. Every segment is source/destination-rewritten by NAT and evaluated by two
# ACLs, thousands of times, in both directions - a stress test that the composed per-packet mutation
# path never corrupts, truncates, or reorders the byte stream. Scenario 89 proved integrity through
# plain forwarding; this proves it survives the stateful+filtered datapath. The md5 must match.
#
#   inside 10.0.0.10 ─ e148i (nat inside, ingress-acl in) teraplane e148w (nat outside, egress-acl out) ─ wan 203.0.113.2
source "$(dirname "$0")/../lib/common.sh"
T=e148
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-in; nsadd $T-wan
vlink ${T}i $T-in eth0; vlink ${T}w $T-wan eth0
innns $T-in ip addr add 10.0.0.10/24 dev eth0; innns $T-in ip route add default via 10.0.0.1
innns $T-wan ip addr add 203.0.113.2/30 dev eth0; innns $T-wan ip route add default via 203.0.113.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}i {
        driver afpacket;
        address 10.0.0.1/24;
        nat inside;
        ingress-acl in;
    }
    ${T}w {
        driver afpacket;
        address 203.0.113.1/30;
        nat outside;
        egress-acl out;
    }
}
acl {
    filter in {
        term seen {
            protocol tcp;
            count in-tcp;
            action permit;
        }
        default-action permit;
    }
    filter out {
        term seen {
            protocol tcp;
            count out-tcp;
            action permit;
        }
        default-action permit;
    }
}
nat {
    masquerade lan {
        from 10.0.0.0/24;
        to 203.0.113.1;
    }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-in ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-wan ping -c1 -W1 203.0.113.1 >/dev/null 2>&1

section "stream 4 MB over TCP through masquerade + two ACLs, verify md5"
innns $T-wan python3 -c "import os; open('/tmp/e148-src','wb').write(os.urandom(4*1024*1024))"
WANT=$(innns $T-wan md5sum /tmp/e148-src | awk '{print $1}')
info "source md5: $WANT"
innns $T-wan python3 -c "
import socket
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.bind(('203.0.113.2',9999)); s.listen(1)
c,_=s.accept(); c.sendall(open('/tmp/e148-src','rb').read()); c.close(); s.close()
" &
SRV=$!; _PIDS+=("$SRV")
sleep 0.6
GOT=$(innns $T-in python3 -c "
import socket,hashlib
s=socket.socket(); s.settimeout(15); s.connect(('203.0.113.2',9999))
h=hashlib.md5(); n=0
while True:
    b=s.recv(65536)
    if not b: break
    h.update(b); n+=len(b)
print(n, h.hexdigest())
" 2>/dev/null)
wait $SRV 2>/dev/null
RN=$(echo "$GOT" | awk '{print $1}'); RH=$(echo "$GOT" | awk '{print $2}')
info "received: $RN bytes, md5 $RH"
[ "${RN:-0}" -eq $((4*1024*1024)) ] && pass "all 4 MB arrived through the feature path (no truncation)" || fail "byte count off: got ${RN:-0}"
[ -n "$RH" ] && [ "$RH" = "$WANT" ] && pass "md5 matches — NAT + ACL rewrote every packet without corruption" || fail "md5 mismatch: got '$RH' want '$WANT'"

section "the feature path actually processed the whole transfer"
h_in=$(acl_hits "$SOCK" seen 2>/dev/null)   # note: two terms named 'seen'; count via json below
IN=$(rc "$SOCK" -json show acl 2>/dev/null | python3 -c "import json,sys
d=json.load(sys.stdin); tot=0
for f in (d if isinstance(d,list) else d.get('filters',[])):
    for t in f.get('terms',[]):
        if t.get('name')=='seen': tot+=t.get('hits',0)
print(tot)" 2>/dev/null)
info "ACL 'seen' terms counted $IN TCP packets across both directions"
# GRO/TSO can coalesce the 4 MB into as few as ~800 segments under load, so bound well below that while
# still proving the ACL evaluated hundreds of segments across both directions (not just a handful).
[ "${IN:-0}" -gt 400 ] && pass "the ACLs evaluated the many segments of the transfer (both directions: $IN)" || fail "ACL hit count too low ($IN)"
expect_show "a masquerade session exists for the transfer" "$SOCK" "10.0.0.10|203.0.113.1" -- show nat sessions
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
