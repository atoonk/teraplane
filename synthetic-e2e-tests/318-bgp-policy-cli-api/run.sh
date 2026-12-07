#!/usr/bin/env bash
# 318 - configure the new BGP policy features through ALL surfaces: the imperative
# CLI `set` path (which is also the REST API PATCH path) and a raw curl to the API,
# not just the config file. Builds an export filter with `as-prepend` via `teractl
# set`, commits, and checks it takes effect on the wire; confirms the candidate
# renders the new grammar; then drives the raw REST API (PATCH set-lines + GET
# candidate) to add an as-path/local-pref rule and see it accepted and printed back.
#
#   peer 10.0.0.10 (AS 65020, receiver) --e318i 10.0.0.1  teraplane  (originates 203.0.113.0/24)
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
command -v curl >/dev/null 2>&1 || { echo "SKIP: curl not installed"; exit 0; }
T=e318
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-p; vlink ${T}i $T-p eth0
innns $T-p ip addr add 10.0.0.10/24 dev eth0
innns $T-p ip route add default via 10.0.0.1

# teraplane starts with BGP + a redistributed static, but NO export filter (default-deny).
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces { ${T}i { driver afpacket; address 10.0.0.1/24; } }
routing {
    table main { route 203.0.113.0/24 { next-hop 10.0.0.10; } }
    bgp {
 local-as 65001; router-id 10.0.0.1;
        redistribute static;
        filter accept-all { permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.0.10 { peer-as 65020; import accept-all; }
    }
}
EOF

cat >"$RUNDIR/bird.conf" <<EOF
router id 10.0.0.10;
protocol device { }
protocol bgp teraplane { local as 65020; neighbor 10.0.0.1 as 65001; ipv4 { import all; export none; }; }
EOF

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-p ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
innns $T-p bird -f -c "$RUNDIR/bird.conf" -s "$RUNDIR/bird.ctl" >"$RUNDIR/bird.log" 2>&1 & _PIDS+=($!)
P() { innns $T-p birdc -s "$RUNDIR/bird.ctl" "$@" 2>/dev/null; }
bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
API() { curl -s --unix-socket "$SOCK" "$@"; }

section "session establishes; peer gets nothing yet (no export filter)"
for i in $(seq 1 60); do bgp | grep -qE "ESTABLISHED" && break; sleep 0.5; done
bgp | grep -qE "ESTABLISHED" && pass "session ESTABLISHED" || { fail "no session"; finish; exit 1; }
sleep 1
P show route 203.0.113.0/24 2>/dev/null | grep -qE "203\.0\.113" && fail "peer already has the route (expected default-deny)" || pass "peer has no route yet (default-deny)"

section "CLI: build an export filter with as-prepend via 'teractl set', then commit"
rc "$SOCK" set routing bgp filter announce permit 203.0.113.0/24 as-prepend 65001 65001 >/dev/null 2>&1 && pass "set: as-prepend rule accepted" || fail "set as-prepend rejected"
rc "$SOCK" set routing bgp neighbor 10.0.0.10 export announce >/dev/null 2>&1 && pass "set: attach export filter accepted" || fail "set export attach rejected"
rc "$SOCK" commit -comment cli-policy >/dev/null 2>&1 && pass "commit accepted" || fail "commit rejected"

section "the CLI-built policy takes effect on the wire (prepended AS-path)"
ok=""; for i in $(seq 1 40); do P show route 203.0.113.0/24 2>/dev/null | grep -qE "203\.0\.113" && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "peer received 203.0.113.0/24 after the CLI commit" || { fail "peer did not receive it"; P show route|sed 's/^/  P: /'; }
ap="$(P show route 203.0.113.0/24 all 2>/dev/null | grep -i as_path)"; info "as_path:$ap"
echo "$ap" | grep -qE "65001[[:space:]]+65001[[:space:]]+65001" && pass "AS-path is 65001 65001 65001 (as-prepend via CLI works)" || fail "as-prepend did not apply"

section "the candidate renders the new grammar (Print round-trips the set actions)"
rc "$SOCK" show config 2>/dev/null | grep -qE "then \{ as-prepend 65001 65001; \}" && pass "show config renders 'then { as-prepend 65001 65001; }'" || { fail "config rendering wrong"; rc "$SOCK" show config 2>/dev/null | grep -A2 announce | sed 's/^/  /'; }

section "RAW REST API: PATCH set-lines with as-path + local-pref, GET candidate shows it"
API -X PATCH --data 'set routing bgp filter cust-in deny as-path _174_' http://x/v1/config/candidate >/dev/null 2>&1
API -X PATCH --data 'set routing bgp filter cust-in permit 192.0.2.0/24 orlonger local-pref 150' http://x/v1/config/candidate >/dev/null 2>&1
cand="$(API http://x/v1/config/candidate 2>/dev/null)"
echo "$cand" | grep -qE 'deny as-path .\\?"_174_\\?".' && pass "API PATCH accepted the as-path rule (rendered in candidate)" || { fail "as-path rule not in candidate"; echo "$cand" | tr ',' '\n' | grep -iE "as-path|174" | sed 's/^/  /'; }
echo "$cand" | grep -qE 'local-pref 150' && pass "API PATCH accepted the local-pref set action (rendered in candidate)" || { fail "local-pref not in candidate"; echo "$cand" | tr ',' '\n' | grep -iE "local-pref|192.0.2" | sed 's/^/  /'; }

section "the API-built rule is valid + commits cleanly"
rc "$SOCK" set routing bgp neighbor 10.0.0.10 import cust-in >/dev/null 2>&1
rc "$SOCK" commit -comment api-policy >/dev/null 2>&1 && pass "API-built policy committed" || fail "API-built policy failed to commit"

section "healthy"
[ -n "$(rc "$SOCK" show interfaces 2>/dev/null)" ] && pass "management socket healthy" || fail "management socket broken"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
