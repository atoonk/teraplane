#!/usr/bin/env bash
# appfw-demo.sh — a self-contained demonstration of Teraplane's stateful and
# application-aware firewall, on one box, using network namespaces.
#
# Run as root:  sudo scripts/appfw-demo.sh
# Requires a binary built with a classifier: make build NDPI=static
#
#   client ns                    Teraplane                    servers ns
#   10.0.70.10      ---- tpdemo-a ==== tpdemo-b ----      203.0.113.10
#   2001:db8:70::10                                       2001:db8:71::10
#
# The IPFIX collector runs in the ROOT namespace: the exporter sends from the
# daemon's own kernel socket, not through the dataplane.
set -u

BIN="${BIN:-$(cd "$(dirname "$0")/.." && pwd)/bin}"
TERAPLANE="$BIN/teraplane"
CTL="$BIN/teractl"
RUN="$(mktemp -d /tmp/tpdemo.XXXXXX)"
SOCK="$RUN/demo.sock"
RECS="$RUN/records.jsonl"
IPFIX_PORT=$((14000 + RANDOM % 500))
METRICS_PORT=$((19000 + RANDOM % 500))
A=tpdemo-a
B=tpdemo-b
PAUSE="${PAUSE:-0}"

c_hdr()  { printf '\n\033[1;36m== %s ==\033[0m\n' "$*"; }
c_cmd()  { printf '\033[1;33m$ %s\033[0m\n' "$*"; }
c_note() { printf '\033[0;90m  %s\033[0m\n' "$*"; }
step()   { c_hdr "$*"; [ "$PAUSE" = 1 ] && read -rp "  (enter)" _; return 0; }
show()   { c_cmd "teractl $*"; "$CTL" -socket "$SOCK" "$@" 2>&1 | sed 's/^/  /'; }
inns()   { ip netns exec "$1" "${@:2}"; }

cleanup() {
    [ -n "${GPID:-}" ] && kill "$GPID" 2>/dev/null
    [ -n "${CPID:-}" ] && kill "$CPID" 2>/dev/null
    pkill -f "tpdemo-server" 2>/dev/null
    ip netns del $A 2>/dev/null
    ip netns del $B 2>/dev/null
    rm -rf "$RUN"
}
trap cleanup EXIT

[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
[ -x "$TERAPLANE" ] || { echo "no $TERAPLANE — run: make build NDPI=static"; exit 1; }
if ! grep -qa ndpi_finalize_initialization "$TERAPLANE" 2>/dev/null; then
    echo "$TERAPLANE was built without a classifier — run: make build NDPI=static"
    exit 1
fi

step "Lab: two namespaces either side of Teraplane"
# Idempotent: an interrupted previous run must not make this one unreadable.
ip netns del $A 2>/dev/null; ip netns del $B 2>/dev/null
ip link del ${A}v 2>/dev/null; ip link del ${B}v 2>/dev/null
ip netns add $A; ip netns add $B
ip link add ${A}v type veth peer name eth0 netns $A
ip link add ${B}v type veth peer name eth0 netns $B
ip link set ${A}v up; ip link set ${B}v up
inns $A ip link set lo up; inns $B ip link set lo up
inns $A ip addr add 10.0.70.10/24 dev eth0
inns $A ip -6 addr add 2001:db8:70::10/64 dev eth0 nodad
inns $A ip link set eth0 up
inns $A ip route add default via 10.0.70.1
inns $A ip -6 route add default via 2001:db8:70::1
inns $B ip addr add 203.0.113.10/24 dev eth0
inns $B ip -6 addr add 2001:db8:71::10/64 dev eth0 nodad
inns $B ip link set eth0 up
inns $B ip route add default via 203.0.113.1
inns $B ip -6 route add default via 2001:db8:71::1
c_note "client 10.0.70.10 / 2001:db8:70::10  ->  servers 203.0.113.10 / 2001:db8:71::10"

# A hermetic application catalogue, so the demo does not depend on nDPI's
# evolving public database.
cat >"$RUN/protocols.txt" <<'EOP'
host:"work.example"@WorkApp
host:"badware.example"@BadApp
EOP

cat >"$RUN/teraplane.conf" <<EOF
system {
    hostname appfw-demo;
    flows {
        enable;
        udp 20;
        icmp 10;
        export { collector 127.0.0.1; port $IPFIX_PORT; observation-domain 1; }
    }
    dpi {
        enable;
        packet-budget 8;
        classify-timeout 3;
        protocols-file $RUN/protocols.txt;
    }
    metrics { listen 127.0.0.1; port $METRICS_PORT; }
}
interfaces {
    ${A}v {
        driver afpacket;
        address 10.0.70.1/24;
        address 2001:db8:70::1/64;
        ingress-acl lan-out;
    }
    ${B}v {
        driver afpacket;
        address 203.0.113.1/24;
        address 2001:db8:71::1/64;
        ingress-acl wan-in;
    }
}
policers {
    work-cap { rate-limit 5m; burst 256k; }
}
acl {
    filter lan-out {
        term hard-block   { protocol tcp; destination-port 4444; count blocked-port; action deny; }
        term block-bad    { application badapp; count blocked-app; action deny; }
        term throttle     { application workapp; action rate-limit work-cap; }
        term open-web     { protocol tcp; destination-port [ 80 443 8080 8443 ]; state new; action permit; }
        term open-dns     { protocol udp; destination-port 53; state new; action permit; }
        term open-ping    { protocol icmp; state new; action permit; }
        term open-ping6   { protocol icmpv6; state new; action permit; }
        term established  { state established; action permit; }
        default-action deny;
    }
    filter wan-in {
        term returns { state established; count returns; action permit; }
        default-action deny;
    }
}
routing { table main { } }
EOF

step "The configuration"
sed -n '/^system/,/^}/p;/^acl/,$p' "$RUN/teraplane.conf" | sed 's/^/  /'

# The collector: an independent IPFIX decoder, so what it prints is what a real
# collector would see rather than what the exporter believes it sent.
python3 - <<'PYEOF' "$IPFIX_PORT" "$RECS" >/dev/null 2>&1 &
import json, socket, struct, sys, ipaddress
IE = {1:"octets",2:"packets",4:"proto",7:"srcPort",8:"src",11:"dstPort",12:"dst",
      27:"src",28:"dst",96:"app",136:"endReason",152:"start",153:"end",233:"fwEvent",234:"vrf"}
def val(ie, raw):
    if ie in (8,12): return str(ipaddress.IPv4Address(raw))
    if ie in (27,28): return str(ipaddress.IPv6Address(raw))
    if ie == 96: return raw.decode("utf-8","replace")
    return int.from_bytes(raw,"big")
def handle(d, tmpl, out):
    if len(d) < 16: return
    ver, mlen = struct.unpack("!HH", d[:4])
    if ver != 10: return
    off = 16
    while off + 4 <= min(mlen, len(d)):
        sid, slen = struct.unpack("!HH", d[off:off+4])
        if slen < 4: break
        body, off = d[off+4:off+slen], off+slen
        if sid == 2:
            b = 0
            while b + 4 <= len(body):
                tid, cnt = struct.unpack("!HH", body[b:b+4]); b += 4
                f = []
                for _ in range(cnt):
                    ie, ln = struct.unpack("!HH", body[b:b+4]); b += 4
                    if ie & 0x8000: b += 4
                    f.append((ie & 0x7fff, ln))
                tmpl[tid] = f
        elif sid in tmpl:
            f = tmpl[sid]
            minrec = sum(1 if ln == 65535 else ln for _, ln in f)
            b = 0
            while b + minrec <= len(body):
                r = {"v6": sid == 321}
                for ie, ln in f:
                    if ln == 65535:
                        ln = body[b]; b += 1
                        if ln == 255:
                            ln = struct.unpack("!H", body[b:b+2])[0]; b += 2
                    if b + ln > len(body): return
                    r[IE.get(ie, "ie%d" % ie)] = val(ie, body[b:b+ln]); b += ln
                out.write(json.dumps(r) + "\n")
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(sys.argv[1])))
out = open(sys.argv[2], "a", buffering=1)
tmpl = {}
while True:
    try: handle(s.recvfrom(65535)[0], tmpl, out)
    except Exception: pass
PYEOF
CPID=$!
sleep 0.4

"$TERAPLANE" -config "$RUN/teraplane.conf" -socket "$SOCK" -state-dir "" -log-level error \
    >"$RUN/teraplane.log" 2>&1 &
GPID=$!
for i in $(seq 1 50); do "$CTL" -socket "$SOCK" show version >/dev/null 2>&1 && break; sleep 0.2; done
if ! kill -0 $GPID 2>/dev/null; then echo "teraplane failed:"; cat "$RUN/teraplane.log"; exit 1; fi

# Web servers the client can reach, one per family, plus a long-lived listener
# for the application-deny demonstration.
srv() { # <bind> <port>
    inns $B python3 -c "
import socket, sys, threading
fam = socket.AF_INET6 if ':' in '$1' else socket.AF_INET
s = socket.socket(fam, socket.SOCK_STREAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('$1', $2)); s.listen(16)
def serve(c):
    try:
        while True:
            d = c.recv(4096)
            if not d: break
            c.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nok\n')
    except OSError: pass
    c.close()
while True:
    c, _ = s.accept(); threading.Thread(target=serve, args=(c,), daemon=True).start()
" --tpdemo-server >/dev/null 2>&1 &
}
# Wait for each listener from the CLIENT side: that proves the path through the
# router works and warms ARP/ND, which a fixed sleep does neither of.
wait_port() { # <ip> <port>
    local i
    for i in $(seq 1 60); do
        inns $A bash -c "timeout 1 bash -c '</dev/tcp/$1/$2' " >/dev/null 2>&1 && return 0
        sleep 0.25
    done
    echo "  WARNING: $1:$2 never answered; the demo will be thin"
    return 1
}
srv 203.0.113.10 8080; srv 203.0.113.10 8443; srv 2001:db8:71::10 8080
wait_port 203.0.113.10 8080
wait_port 203.0.113.10 8443
wait_port 2001:db8:71::10 8080
# Clear the readiness probes, and let the exporter drain them BEFORE truncating
# the capture: records land up to one drain interval after the flow dies, so
# truncating immediately leaves setup noise in the demo's final table.
"$CTL" -socket "$SOCK" clear flows -all >/dev/null 2>&1
sleep 0.8
: >"$RECS"

step "1. Ordinary traffic is tracked as flows"
c_cmd "curl http://203.0.113.10:8080/   (from the client namespace)"
inns $A curl -s -m3 -o /dev/null -w '  HTTP %{http_code}\n' http://203.0.113.10:8080/ 2>/dev/null
inns $A curl -s -m3 -o /dev/null http://203.0.113.10:8080/ 2>/dev/null
inns $A ping -c1 -W1 203.0.113.10 >/dev/null 2>&1
inns $A bash -c 'echo q | timeout 1 nc -u -w1 203.0.113.10 53' >/dev/null 2>&1
sleep 0.5
show show flows
c_note "One row per conversation, both directions. STATE comes from the TCP state machine;"
c_note "APPLICATION is what the classifier made of it."

step "2. The return path is stateful"
c_cmd "nc 10.0.70.10 7777   (unsolicited, from the server side)"
inns $A bash -c 'timeout 4 nc -l -p 7777 >/dev/null 2>&1 &'
sleep 0.3
if inns $B bash -c 'echo x | timeout 2 nc -w1 10.0.70.10 7777' >/dev/null 2>&1; then
    c_note "PERMITTED (unexpected)"
else
    c_note "Refused. wan-in permits only 'state established', so replies to the client's own"
    c_note "conversations get through and nothing else does."
fi
show show acl

step "3. Applications are identified"
inns $A bash -c 'timeout 3 openssl s_client -connect 203.0.113.10:8443 -servername portal.work.example </dev/null' >/dev/null 2>&1
inns $A curl -s -m3 -o /dev/null -H 'Host: files.work.example' http://203.0.113.10:8080/ 2>/dev/null
# Let classification settle: a flow the classifier cannot name is only final
# once its budget or its timeout runs out.
sleep 4
show show applications
c_note "Names come from the catalogue this router was given, never a classifier's numbering."

step "4. Policy acts on the application"
c_cmd "a client that keeps talking to badware.example"
inns $A python3 -c "
import socket, time
c = socket.create_connection(('203.0.113.10', 8443), timeout=3)
req = b'GET /payload HTTP/1.1\r\nHost: cdn.badware.example\r\nUser-Agent: demo\r\n\r\n'
for _ in range(25):
    try: c.sendall(req)
    except OSError: break
    time.sleep(0.1)
" >/dev/null 2>&1
sleep 0.5
show show acl
c_note "block-bad now has hits: the flow was permitted while unidentified, then denied the"
c_note "moment the classifier named it."
show show dpi
c_note "'leaked before deny' is the honest number: what passed before identification was"
c_note "possible. It is measured, not hidden."

step "5. IPv6 is the same firewall, not a second one"
inns $A curl -s -m3 -o /dev/null -w '  HTTP %{http_code} over IPv6\n' 'http://[2001:db8:71::10]:8080/' 2>/dev/null
sleep 0.5
show show flows -family inet6
c_note "Same terms, same table, same commands. No family qualifier anywhere in the policy."

step "6. Every flow that ends is exported to the collector"
"$CTL" -socket "$SOCK" clear flows -all >/dev/null 2>&1
sleep 1.2
show show flows
c_cmd "what the IPFIX collector decoded"
python3 -c "
import json
rs = [json.loads(l) for l in open('$RECS') if l.strip()]
print('  %-6s %-22s %-22s %-9s %6s %8s %-5s %s' % ('PROTO','SOURCE','DESTINATION','APP','PKTS','OCTETS','END','EVENT'))
for r in rs[-12:]:
    ev = {2:'ended', 3:'DENIED'}.get(r.get('fwEvent'), r.get('fwEvent'))
    end = {1:'idle', 4:'clear'}.get(r.get('endReason'), r.get('endReason'))
    print('  %-6s %-22s %-22s %-9s %6s %8s %-5s %s' % (
        {6:'tcp',17:'udp',1:'icmp',58:'icmpv6'}.get(r.get('proto'), r.get('proto')),
        '%s:%s' % (r.get('src'), r.get('srcPort')), '%s:%s' % (r.get('dst'), r.get('dstPort')),
        r.get('app') or '-', r.get('packets'), r.get('octets'), end, ev))
print('  %d records total' % len(rs))
" 2>/dev/null
c_note "One record per flow, at its end. applicationName carries the same name the policy"
c_note "uses; firewallEvent separates a conversation that ended from one that was stopped."

step "7. The same numbers, for a scraper"
c_cmd "curl -s http://127.0.0.1:$METRICS_PORT/metrics | grep -E 'flow|dpi|app'"
curl -s --max-time 3 "http://127.0.0.1:$METRICS_PORT/metrics" 2>/dev/null \
    | grep -E '^teraplane_(flows|flow_export|dpi|app)' | sed 's/^/  /'
c_note "Per-application series are capped and summed into 'other' beyond the cap, so a"
c_note "router meeting unusual traffic cannot blow up a scraper's cardinality."

step "Done"
c_note "Lab and daemon are torn down on exit. Config kept at: $RUN/teraplane.conf"
[ "$PAUSE" = 1 ] && read -rp "  (enter to tear down)" _
exit 0
