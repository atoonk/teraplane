# Synthetic end-to-end QA tests

Black-box hardening tests for the Teraplane forwarding plane. Each scenario
builds a topology out of **Linux network namespaces + veth pairs**, starts the
**real `teraplane` daemon** binding those veths via `afpacket`, and drives/validates
traffic with standard tools (`ping`, `curl`, `nc`, `traceroute`, `tcpdump`) and
`scapy` for hand-crafted packets. Both positive ("can reach what it should",
"follows the right route") and negative ("this must be dropped/rejected") cases,
plus validation of `teractl show` output and counters.

These complement the in-tree Go tests (`cmd/teraplane/*_e2e_test.go`,
`internal/dataplane/*_test.go`): the same scenarios, but exercised the way a real
operator drives the shipped binary.

## Requirements

- **root** (namespaces + afpacket + tcpdump).
- A Go toolchain (the harness builds `bin/teraplane` and `bin/teractl`).
- `ip tcpdump curl nc traceroute python3 ethtool` on PATH, and **python3-scapy**
  (`apt install python3-scapy`). `telnet` is not required (TCP-connect tests use
  `nc`). `nc` must be **nc-traditional**, not netcat-openbsd: the openbsd build
  accepts `-q` and then never returns the datagram, which fails UDP scenarios in
  a way that looks like a dataplane bug. Preflight checks this.
- Missing tools cause a scenario to `SKIP`, which is **exit 77** (the automake
  convention), never exit 0. A skip that exits 0 is counted as a pass, and a
  green run that asserted nothing is worse than a red one because nobody looks
  twice at it.

## Running

```bash
cd synthetic-e2e-tests
sudo make                 # run every scenario, print a pass/fail matrix
sudo make list            # list scenarios
sudo make 03-nat-flavours # run one scenario
sudo make clean           # tear down any leftover test namespaces/links
sudo make provenance      # what binaries + scenario tree a run would exercise
sudo make repeat N=5 ONLY="203-icmp-error-suppression"   # stability, not one result
```

`make` prints the provenance block first: binary checksums, the linked go-afxdp
version read out of the binary itself, and a digest of every `run.sh` and lib
file. Check it before trusting a result. A full sweep once ran a **stale copy**
of the scenario tree on a remote box and reported green; the digest makes that
visible in the first ten lines instead of being found by accident later.

`make repeat` runs each scenario N times and classifies it STABLE / FLAKY /
BROKEN. One red run is not evidence of a defect and one green run is not
evidence of health -- scenarios that churn routes or policy under traffic are
timing sensitive, so stability is the question worth asking.

Every `run.sh` is also directly executable (`sudo ./03-nat-flavours/run.sh`) and
self-cleaning (a trap deletes its namespaces/links and kills its daemon on exit).
A file lock serializes daemon-owning tests so concurrent runs don't collide.

## Scenarios

| # | Folder | Covers |
|---|--------|--------|
| 01 | routing-reachability | dual-stack routing, ARP + IPv6 ND on the wire, traceroute, no-route negatives |
| 02 | route-specificity-vrf | LPM /24-over-/16, ECMP multipath, VRF isolation, one-way next-table leak |
| 03 | nat-flavours | static-nat 1:1, port-forward DNAT, masquerade PAT, local-destination exclusion |
| 04 | acl-filtering | fragment, packet-length, tcp-flags syn/!ack, dest-port, icmp-type, family inet6, reject (scapy) |
| 05 | irb-bridging-l2 | VLAN bridge + BVI gateway, MAC learning, routing in/out of the domain, v4 + v6 |
| 06 | tunnels-gre | two daemons over a GRE tunnel, dual-stack inner, proto-47 + key on the wire, PMTUD |
| 07 | loadbalancer | Maglev DNAT VIP, flow distribution, drained backend, live backend-sync API |
| 08 | config-validation | a battery of bad configs rejected with the right error; a valid config boots |
| 09 | fragments-mtu | oversize DF -> ICMP Frag Needed / Packet Too Big; a port ACL cannot be bypassed by fragmenting |
| 10 | counters-show | drive known traffic, assert interfaces/counters/neighbors/nat/acl in text and JSON |
| 11 | vxlan-l2-stretch | VXLAN L2 stretch (two daemons), MAC learning over VXLAN, UDP/4789 on the wire, v4+v6 tenant |
| 12 | gre-over-ipv6 | GRE over an IPv6 underlay (two daemons), dual-stack inner, PMTUD, a ping of the far router's own addresses through the tunnel |
| 13 | vxlan-multi-vni | two VNIs over one underlay, VNI tenant isolation |
| 14 | tunnel-negatives | GRE key mismatch, VXLAN VNI mismatch, spoofed-source GRE — all fail safely, no panic |
| 15 | tunnel-plus-features | branch-VPN edge: GRE decap -> ingress ACL -> masquerade composed on one path |
| 16 | inter-vlan-irb | inter-VLAN routing between two BVIs (v4+v6), ACL on a BVI |
| 17 | l2-depth | MAC learning, broadcast + unknown-unicast flooding, split-horizon, gratuitous ARP, QinQ robustness |
| 18 | nat-sessions | PAT TCP/UDP sessions + reuse, UDP port-forward, static-nat ICMP by address |
| 19 | shared-nat-vpcs | two overlapping VPCs masqueraded out one external (in-table + next-table), reverse steering |
| 20 | acl-actions | count, egress ACL, implicit deny, an IPv6 ACL term |
| 21 | policer | a policer capping a flood (conform/exceed accounting) |
| 22 | lb-dsr-weighted-v6 | LB DSR-L2 round-trip, weighted 3:1 distribution, IPv6 VIP |
| 23 | lb-dnat-stickiness | DNAT flow-cache graceful-drain stickiness, dsr-encap IPIP on the wire |
| 24 | ecmp-weighted-recursive | weighted ECMP 3:1, static neighbor, default route |
| 25 | loopback-vrf | loopback peer-pair VRF stitch, traceroute shows the extra hop |
| 26 | config-lifecycle | candidate/commit/diff/rollback, invalid candidate rejected |
| 27 | commit-confirmed | unconfirmed commit auto-rolls-back; confirm makes it permanent; an unconfirmed repair of a boot-tolerated configuration goes back to what the boot gave |
| 28 | live-reconfig | config changes under a continuous ping — forwarding never drops out |
| 29 | memif-forwarding | memif master + trafficgen slave, shared-memory RX, phase constraints |
| 30 | robustness-rib | hostile-packet battery (no panic) + dynamic RIB agent (distance, recursive, TTL lease) |
| 31 | vxlan-irb | route INTO a VXLAN-stretched segment via a BVI (L3 gateway for a VXLAN tenant) |
| 32 | vxlan-multi-vtep | 3-VTEP full mesh, BUM head-end replication, full split-horizon (no broadcast storm) |
| 33 | gre-kernel-interop | a teraplane GRE tunnel to a Linux kernel GRE peer, v4 inner both ways; the kernel peer pings teraplane's own addresses through the tunnel (v4 and v6 inner, also from a source with no return route) |
| 34 | gre-hub-spoke | one hub, two spokes over GRE; spoke-to-spoke via the hub |
| 35 | bridge-mixed-members | a bridge domain with a local port AND a VXLAN member AND a BVI |
| 36 | nat-fragments | fragmented traffic through masquerade + static-nat, reassembly at the host |
| 37 | nat-acl-ordering | acl-input runs pre-NAT (private src), acl-output post-NAT (external src) — proven by hits |
| 38 | acl-match-depth | protocol-number, icmp-type+code, port ranges, first-match ordering (shadowed term) |
| 39 | acl-v6-exthdr | ACL parses past IPv6 ext headers (anti-evasion); ext-header traffic to an allowed port forwards |
| 40 | ecmp-consistency | 4-way ECMP distribution, fixed-flow stickiness, live path removal |
| 41 | acl-reject-depth | reject = ICMP admin-prohibited (not RST), ingress-only, 1/s rate-limit, v4+v6 |
| 42 | route-churn | 40 rapid RIB add/withdraw cycles under a continuous ping; consistent, no wedge/panic |
| 43 | vrf-mesh | 3 VRFs with chained next-table leaks (red->blue->green), specific isolation |
| 44 | ipv6-nd-depth | teraplane answers NS with an NA and GLEANs an unresolved next-hop (its own NS on the wire) |
| 45 | vlan-trunk | 802.1Q trunk: two VLAN subinterfaces on one port, router-on-a-stick, tag separation |
| 46 | mac-move | a station's MAC re-learns on a new port (old entry superseded); broadcast still floods |
| 47 | lb-udp-plus-acl | a UDP VIP composed with an ingress ACL that runs BEFORE the balancer |
| 48 | lb-maglev-consistency | fixed-flow stickiness; removing a backend moves only its flows (survivors stay) |
| 49 | activate-deactivate | deactivate keeps a route in config but stops forwarding; activate restores it |
| 50 | events-stream | the SSE event stream delivers commit + route events; -filter restricts types |
| 51 | workers-graph | show workers RX/TX and show graph node counters advance with a known burst |
| 52 | validate-batch | the live config-validate API rejects bad candidates (HTTP 400); active config untouched |
| 53 | trace-types | packet tracing shows the exact node path per kind (routed/local/no-route/acl-deny/arp/nd) |
| 54 | trafficgen-sink | the built-in generator + sink account for every frame (0 loss/dup/reorder); byte/rate self-consistent |
| 55 | iface-lifecycle | live address add/remove and an MTU change (PMTUD reshapes); shared-subnet secondary removal |
| 56 | afpacketmmap | dual-stack forwarding + an ACL over the PACKET_MMAP driver |
| 57 | drop-accuracy | each drop reason attributed to its own counter (no-route/acl-deny/ttl/mtu/arp-pending/gre-key) |
| 58 | nat-portforward-edge | multiple port-forwards (TCP x2 to different backends + UDP), masquerade coexistence |
| 59 | gre-options | keyless vs keyed (K flag + key) vs sequenced (S flag + monotonic seq) GRE, on the wire |
| 60 | lb-agent-drain | health-agent sync merges over config seeds (add + drain); TTL expiry reverts to static |
| 61 | acl-classifier-scale | a >48-term filter compiles to the TSS classifier; deep/needle terms still fire, default holds |
| 62 | ddos-scrub | DNS-amp drop + SYN-flood/frag/DNS rate-limit; each attack class hits its term + exceed |
| 63 | acl-multifilter-chain | ingress-acl [ a b ]: a tried first, a permit short-circuits b, fall-through to b's default |
| 64 | lb-dsr-encap-roundtrip | full IP-in-IP DSR round trip through a kernel IPIP decapsulator, cross-subnet |
| 65 | lb-config-backend-add | config-plane backend add/remove (set/commit); ~1/N add-consistency |
| 66 | lb-multi-vip | one VIP address, three services keyed by (proto,port) -> distinct backends |
| 67 | acl-family-any | family any / address-less term matches both stacks; inet/inet6 stay stack-pinned |
| 68 | acl-tcp-flags-depth | bare-SYN / FIN-scan / NULL-scan blocked; SYN-ACK, ACK, FIN-ACK, PSH-ACK pass |
| 69 | status-command | teractl status: hostname/versions/workers/uptime, generation increments, confirm deadline |
| 70 | rest-api-surface | REST endpoints direct via curl: read 200+JSON, route POST/DELETE, If-Match 412, validate 400 |
| 71 | rollback-depth | rollback undoes/redoes commits with real forwarding effect; commit history |
| 72 | default-route | 0.0.0.0/0 and ::/0 catch-all vs a specific LPM winner, dual-stack |
| 73 | lpm-depth | overlapping /8../32 (v4) and /32../128 (v6) each select the most specific |
| 74 | bridge-scale | a 6-member bridge: full-mesh L2, complete MAC table, flood-to-all, non-member isolated |
| 75 | irb-multi-subnet | one BVI routing a bridged segment to two L3 subnets, dual-stack |
| 76 | static-nat-bidir | 1:1 static-nat inbound + outbound, ICMP, multiple independent mappings |
| 77 | iface-admin-down | deactivate/activate an interface toggles service; config keeps it (inactive) |
| 78 | config-load-file | config load <file>: diff preview, commit, feature takes effect, bad file rejected |
| 79 | vrf-scale | 8 VRFs with overlapping 10.0.0.0/24: independent forwarding + FIB isolation |
| 80 | route-scale | ~2048 v4 routes: boot, forward, LPM among thousands, responsive |
| 81 | json-output | -json valid across all show commands; content matches the text view; REST parity |
| 82 | ecmp-path-add | an ECMP path added live enters the split (~1/N); deterministic hashing |
| 83 | nat-pat-scale | 50 concurrent masquerade flows: unique external ports, no collision, session per flow |
| 84 | tunnel-ttl | inner TTL decrement into GRE; outer TTL 64; TTL=1 -> Time Exceeded from the ingress |
| 85 | traceroute-multihop | two chained daemons: traceroute shows both routers as hops, per-hop TTL expiry |
| 86 | acl-icmp6-depth | blocking v6 echo (type 128) does NOT break Neighbor Discovery; TCP still flows |
| 87 | gre-pmtu | oversize DF through a tunnel -> Frag Needed advertising the exact tunnel MTU (1476) |
| 88 | ecmp-v6 | equal-cost multipath over the IPv6 FIB: distribution + flow stickiness |
| 89 | tcp-integrity | a 4 MB TCP transfer forwarded intact (md5 matches), no corruption |
| 90 | policer-bitrate | Mbps (byte-rate) policing sheds a large-packet flood; uncapped traffic untouched |
| 91 | arp-behaviors | ARP reply for own addr, learn the requester, gratuitous-ARP MAC update, no reply for unowned |
| 92 | route-batch-atomic | POST /v1/routes:batch all-or-nothing (incl. ECMP); a bad batch is rejected whole; replace mode |
| 93 | subif-features | an ACL bound to a VLAN subinterface filters only that VLAN, not its sibling |
| 94 | mixed-soak | v4/v6 ICMP + TCP + a UDP flood concurrently for 5s; all keep working, no wedge/panic |
| 95 | events-during-churn | 25 commit+route events under a burst all delivered, ordered, unique ids, none lost |
| 96 | ipv6-route-scale | ~2048 v6 routes: boot, forward, LPM, responsive |
| 97 | acl-combo-match | one term ANDs source+dest+proto+sport-range+dport; changing any field misses |
| 98 | config-concurrency | If-Match optimistic concurrency: stale writer gets 412, no lost update, retry succeeds |
| 99 | route-failover | RIB best-path failover: lower-distance path used, withdraw -> backup takes over -> restore |
| 100 | full-stack-edge | routing + ACL + NAT + LB + IRB + GRE all on one daemon, traffic through each |
| 101 | afxdp-forwarding | the AF_XDP driver (generic XDP on veth) forwards dual-stack, same result as afpacket |
| 102 | multi-queue | one afxdp port with `queues 4`: four workers, flows spread across RX queues, no reorder within a flow |
| 103 | df-clear-drop | a DF-clear oversize packet is silently dropped (frag-not-implemented), DF-set draws Frag Needed |
| 104 | mtu-bounds | per-interface MTU floor/ceiling (68..9216, v6 1280, subif <= parent) enforced at config; 9216 forwards a 9000-byte frame whole |
| 105 | fragment-forward | teraplane forwards pre-fragmented packets (routing applies to each fragment), never reassembles |
| 106 | rib-sync-declarative | `:sync` full-set reconcile (level-triggered): drops routes absent from the set, refreshes the lease |
| 107 | unsupported-rejected | uRPF / spanning-tree / a `vlan` inside a `vlan` / VRRP are rejected at config as unknown statements (deferred features; a double tag is written `service-vlan S { vlan C { ... } }`, lab 583) |
| 108 | config-comments | comments and blank lines in a config are parsed and ignored; the effective config is unchanged |
| 109 | icmp-error-quoting | ICMP errors quote the original packet (RFC 792): the inner IP/UDP/TCP header is intact |
| 110 | router-local | the router answers on every configured address and rejects traffic to addresses it does not own |
| 111 | nat-over-ecmp | masquerade composed with an ECMP default route: sessions steer replies back correctly |
| 112 | classifier-soak | a >48-term filter auto-compiles to the TSS classifier; blocked ports stay blocked under a flood |
| 113 | config-churn-soak | commits + RIB add/withdraw + an ACL toggle concurrently with live traffic; no wedge, monotonic generation |
| 114 | events-multi-subscriber | the event stream fans out to multiple subscribers, each filter applied independently (broadcast) |
| 115 | directed-broadcast | subnet-directed and all-ones broadcasts are not forwarded (anti-smurf); unicast unaffected |
| 116 | secondary-address | one port carrying two subnets: both gateways answer, both connected routes install, hairpin routing |
| 117 | irb-nat | NAT-inside on a BVI: a bridged LAN is masqueraded to the WAN through its IRB gateway |
| 118 | irb-acl | ACLs on a BVI, both directions: egress-acl (router->bridge) and ingress-acl (bridge->router), per-term hits |
| 119 | nat-hairpin | NAT hairpin/reflection is not implemented (boundary): fails safely, supported paths keep working |
| 120 | arp-resolution | dynamic next-hop resolution: teraplane ARPs for an unresolved next-hop, learns it; unanswered next-hop drops safely |
| 121 | edge-capstone | branch edge: LAN masquerade + DMZ port-forward + WAN ingress ACL; ACL wins over a shadowed forward |
| 122 | nat-session-persist | a live masquerade session survives an unrelated config commit (no flush, no re-allocation) |
| 123 | dualstack-edge | v4 masqueraded + v6 routed end-to-end on the same ports; one ACL filters each family independently |
| 124 | martian-source | no implicit source validation (martians forwarded by default); an anti-spoof ingress ACL drops them |
| 125 | grand-capstone | IRB + dual-stack + NAT-on-BVI + ACL-on-BVI + static route + ARP resolution composed on one packet path |
| 126 | malformed-packets | bad IP checksum / bogus version / truncated header dropped + counted; well-formed traffic unaffected |
| 127 | ip-options | IPv4 header options (record-route/timestamp/LSRR, IHL>5) dropped + counted; no-option packet passes |
| 128 | ttl-boundary | arriving TTL=2 forwarded, TTL=1 -> Time Exceeded, TTL=0 dropped silently; IPv6 hop-limit twin |
| 129 | icmp-ratelimit | Time-Exceeded + Frag-Needed generation rate-limited (~20/s) under a flood while EVERY packet still drops |
| 130 | router-silent | no ICMP unreachable / no TCP RST / no ICMP redirect for non-echo, closed-port, no-route, or same-iface hops |
| 131 | nat-icmp-error | ICMP errors are not un-NAT'd through masquerade (no ALG): traceroute breaks, data forwards fine |
| 132 | gre-unsupported-flags | GRE with the checksum/routing/version flag dropped (gre-unsupported); plain/keyed GRE decaps fine |
| 133 | dscp-preservation | DSCP/ToS + IPv6 Traffic Class preserved across a routed hop; GRE outer ToS is 0 (inner DSCP preserved) |
| 134 | ipv6-exthdr-depth | AH-wrapped port classified (no evasion); ESP routed but port-invisible; >8-header chain evades a port ACL but an L3 term catches it |
| 135 | ipv6-scopes | multicast + link-local (unicast & all-nodes) destinations not forwarded across a routed hop; ND intact |
| 136 | vlan-pcp | 802.1p PCP reset to 0 across a routed VLAN hop (not preserved); the L3 DSCP inside IS preserved |
| 137 | no-interface-vlan | a frame tagged for an unconfigured VLAN dropped as no-interface; the configured VLANs route normally |
| 138 | bridged-mtu-drop | a bridged over-MTU frame dropped silently (no ICMP); the same size on a routed path draws Frag Needed |
| 139 | state-dir-recovery | kill -9 the daemon + relaunch from the state dir: committed config + rollback ring survive, forwarding resumes |
| 140 | router-on-a-stick | 3 VLAN subinterfaces on one physical port: full inter-VLAN mesh + a per-subif ACL isolating one pair |
| 141 | policer-dual-cap | a policer with both a bps and a pps cap: tiny-packet flood shed by pps, large-packet flood shed by bps |
| 142 | hostname-commit | a live `system hostname` change takes effect + persists + advances the generation without disturbing forwarding |
| 143 | asymmetric-stateless | a flow whose forward and return take different interfaces still completes (stateless forwarding, no NAT to break) |
| 144 | malformed-soak | a multi-second mixed malformed+valid flood: valid flow never stalls, API stays responsive, no leak, panics=0 |
| 145 | counter-conservation | forward exactly N packets one way; egress tx == far-host received == N (no dup, no loss); clean traffic no drop spike |
| 146 | ipv6-frag-acl | `fragment yes` matches non-initial v6 fragments; the L4-carrying initial fragment is classifiable (differs from v4) |
| 147 | nat-portless | GRE (portless) masqueraded by an address-only session; the return GRE is un-NAT'd back to the inside host |
| 148 | bulk-through-features | a 4 MB TCP transfer through masquerade + two ACLs arrives with a matching md5 (feature path doesn't corrupt) |
| 149 | router-ping | router-sourced `teractl ping`: reaches a connected + a routed dest, reports loss for a no-route dest, honors -table |
| 150 | carrier-edge-capstone | SP edge: per-customer VLANs (router-on-a-stick) + per-VLAN ACL + masquerade + DSCP transparency + inter-customer isolation |
| 151 | arp-corners | ARP probe (spa 0.0.0.0) is defended but not learned; NO proxy-ARP for a routed off-subnet target; broadcast-target ARP ignored |
| 152 | ipv6-dad-defense | a DAD NS (src ::) for the router's own address draws a defending NA to ff02::1; the :: source is not learned; unowned draws nothing |
| 153 | ipv6-ra-rs-absent | teraplane sends no Router Advertisements and ignores Router Solicitations (boundary); statically configured hosts route v6 fine |
| 154 | udp-zero-checksum | v4 UDP checksum-0 forwarded; v6 UDP checksum-0 (illegal) also forwarded — the forwarding plane does not validate the L4 checksum |
| 155 | header-transparency | across a routed hop only TTL/hop-limit + header checksum change; ECN, DF, IP-ID, IPv6 Traffic Class, and Flow Label are preserved |
| 156 | nat-icmp-id-demux | two inside hosts pinging with the SAME ICMP id get distinct external ids from PAT; each reply demuxes back to the right host |
| 157 | nat-port-collision | two inside hosts on the SAME source port to the same external get distinct external ports; both connections work concurrently |
| 158 | nat-flavours-coexist | static-nat + port-forward + masquerade on one box, each selecting the right host; static-nat wins over masquerade for its host's egress |
| 159 | p2p-31-link | a /31 point-to-point link (RFC 3021) is accepted and forwards, using the ".0" address as a live host (no reserved network/broadcast) |
| 160 | route-to-self-nexthop | a route whose next-hop is the router's own IP is accepted, drops arp-pending at forward time (no loop/crash), other routes unaffected |
| 161 | ip-forwarding-loop | two routers with mutual defaults: a packet loops, dies at TTL 0 with Time Exceeded (rate-limited), both daemons stay healthy |
| 162 | l2-hairpin-no-stp | a flooded frame reaches other members but never returns out its ingress port (hairpin drop); there is no spanning tree (rejected) |
| 163 | bvi-down-l2-up | removing the BVI's address takes the L3 gateway down while the L2 domain keeps switching; re-adding restores the gateway |
| 164 | bridge-member-flap | deactivating one bridge member removes that station while the rest of the domain keeps switching; re-activating rejoins it |
| 165 | encap-loop-bounded | a self-referential tunnel (underlay routes back into it) is bounded by headroom (encap-no-headroom) + inner-TTL — no infinite encap |
| 166 | tunnel-dest-unreachable | a GRE tunnel whose far endpoint never resolves drops traffic arp-pending on the underlay; no crash; the rest of the router forwards |
| 167 | minimal-config-boot | the smallest one-interface config boots and answers on its address; a live commit adds a second interface and inter-subnet routing begins |
| 168 | remove-iface-under-traffic | deleting an interface under a live flow stops that flow cleanly while a flow on other interfaces is uninterrupted; no crash |
| 169 | statement-order-independence | two configs with the same content in different order render byte-identical and forward identically (declarative, not positional) |
| 170 | ecmp-dead-member | static ECMP with an unresolvable member blackholes ~1/N of flows (no health-check); withdrawing the dead next-hop restores full delivery |
| 171 | arp-flood-resilience | a 2000-request ARP flood keeps the API responsive and forwarding intact; the ARP counters account for it; no wedge |
| 172 | config-reject-battery | /33 prefix, off-link next-hop, sub-1280 MTU on a v6 interface, VLAN id 0, and a dangling tunnel reference are each rejected; a valid config boots |
| 173 | connected-route-priority | a same-prefix static cannot override a connected route (distance), but a more-specific /32 static does (longest-prefix wins) |
| 174 | broadcast-to-router | the router answers a unicast ping to itself but NOT a subnet-broadcast or all-ones-broadcast ping (anti-smurf) |
| 175 | corner-siege-capstone | an edge (masquerade + static-nat server + WAN ACL) under a concurrent ARP-flood + malformed + broadcast + port-scan siege: every defense holds |
| 176 | tiny-fragment-evasion | RFC 1858: a TCP first fragment too short to hold the flags byte used to slip past a `tcp-flags` deny (fail-open); now **failed closed** (counter `tiny-fragment`) |
| 177 | arp-static-poisoning | a spoofed gratuitous ARP used to overwrite a statically-configured neighbor's MAC; static entries are now **immune** to dynamic override |
| 178 | ipv6-tiny-fragment | the RFC 1858 evasion on IPv6 (fragment-header first fragment with the flags in a later fragment); also failed closed (counter `tiny-fragment`) |
| 179 | teardrop-no-reassembly | overlapping/gapped fragments (the teardrop attack) are just forwarded, never reassembled, so the classic overlap-underflow cannot occur |
| 180 | icmp-redirect-ignored | an injected ICMP Redirect does not alter the FIB; the forwarding path never installs a redirect route |
| 181 | land-attack | a src==dst SYN (LAND) is turned around exactly once (no self-perpetuating loop); the box stays healthy |
| 182 | mac-cam-exhaustion | a MAC/CAM flood is bounded by the fixed learning table (floods unknown-unicast once full, no wedge, API responsive) |
| 183 | ihl-length-underflow | packets with an IHL/total-length underflow (header longer than the packet) are rejected at validation, not mis-parsed |
| 184 | port-scan-techniques | SYN/NULL/FIN/XMAS/ACK scans across a `tcp-flags` filter: SYN blocked, stateless scans behave per the term, box unharmed |
| 185 | vlan-double-tag | a double-tagged (QinQ) frame to a single-tag subif is not mis-classified into the inner VLAN (no VLAN hopping) |
| 186 | weird-ip-proto | uncommon/unknown IP protocol numbers are forwarded on their L3 destination without L4 assumptions |
| 187 | mac-flap-flood | rapid MAC flapping between ports does not corrupt the bridge table or wedge learning |
| 188 | ttl-acl-ordering | TTL=0/1 expiry (validation) runs before the ACL, so an expiring packet is dropped/Time-Exceeded regardless of the filter verdict |
| 189 | syn-flood-transit | a transit SYN flood is forwarded statelessly (no half-open table to exhaust); forwarding and the API stay responsive |
| 190 | fragmentation-dos | a flood of tiny out-of-order fragments does not exhaust memory (no reassembly holds); each is forwarded and the box stays healthy |
| 191 | winnuke-urgent | out-of-band/URG-flagged segments (WinNuke) are forwarded normally, no special handling to abuse |
| 192 | nd-static-poisoning | an unsolicited IPv6 Neighbor Advertisement cannot overwrite a static ND entry (the v6 twin of 177) |
| 193 | ack-scan-stateless | a stateless ACK scan is forwarded (documented: no connection state), while a SYN to the same port is blocked by the filter |
| 194 | fraggle-udp | a UDP echo/chargen (fraggle) flood to the router is answered 1:1 (no amplification) and does not starve forwarding |
| 195 | echo-flood-router | an ICMP echo flood at the router's own address is answered 1:1 and does not starve the datapath or the control plane |
| 196 | bogon-ingress-filter | a full BCP 38 bogon deny-list blocks every private/loopback/doc/multicast/reserved source at the WAN while a public source passes |
| 197 | ping-of-death | oversize-reassembly fragments (offset+len past 65535) are forwarded, never assembled, so the reassembly overflow cannot happen |
| 198 | attack-visibility | a mixed barrage lands on distinct named drop counters (bad-checksum / bad-version / acl-deny / tiny-fragment / no-route): attacks are diagnosable, not silent |
| 199 | old-school-siege | a concurrent barrage (tiny-fragment + static-ARP poison + malformed + ACK-scan) under a live flow: both fixes and the classic defenses hold together |
| 200 | hardened-edge-finale | a realistic edge (masquerade + BCP38 bogon filter + tiny-fragment-safe ACL + static-pinned gateway) keeps serving through a sustained old-school barrage |
| 201 | confirmed-forwarding-recovery | commit-confirmed as a data-plane dead-man's switch: a change that cuts forwarding auto-rolls-back and forwarding recovers; a confirmed cut stays in force |
| 202 | nat-udp-checksum-integrity | masqueraded UDP keeps a valid recomputed checksum across a wide sweep, and a no-checksum datagram is preserved (fix #15) |
| 203 | icmp-error-suppression | RFC 1812: a non-first fragment, an ICMP-error payload, and a multicast-source packet that expire draw NO Time Exceeded, while ordinary traceroute still does (fix #16) |
| 204 | pat-return-fragment-boundary | documented boundary: stateless PAT cannot demux a fragmented reply (only the first fragment returns); forward + static NAT are fine |
| 205 | ipv6-rh0-not-source-routed | an RH0 packet is forwarded on its destination, never source-routed to the routing-header segment (RFC 5095 amplification immune); dest-opt transit forwarded |
| 206 | arp-dynamic-still-learns | regression guard for #177: a dynamic ARP entry still re-learns on a legitimate host move (the update a static entry refuses) |
| 207 | nd-dynamic-still-learns | the IPv6 twin of 206 (regression guard for #192): dynamic ND still updates on a host move |
| 208 | candidate-isolation | staged candidate edits don't touch the running dataplane until commit; the diff shows them; discard is clean; commit applies atomically |
| 209 | weighted-ecmp-wire | a 1:3 weighted next-hop split is realized on the wire, and a single flow is pinned to one path |
| 210 | bridge-flood-scope | broadcast + unknown-unicast flood only within the bridge domain, never leaking to a routed port |
| 211 | nat-static-fragment | a 1:1 static NAT translates every fragment in both directions (the contrast to the PAT boundary in 204) |
| 212 | ecn-through-nat | the ECN/DSCP ToS byte (ECT/CE) is preserved through masquerade + routing (RFC 3168) |
| 213 | config-idempotent-recommit | re-committing the identical config is a no-op: empty diff, no forwarding disruption, byte-identical FIB |
| 214 | ipv6-hbh-transit | a Hop-by-Hop options header (PadN unknown option, Router Alert) on transit is forwarded on the destination |
| 215 | tcp-options-transparency | MSS / SACK-permitted / Timestamps / Window Scale and the TCP checksum survive forwarding intact |
| 216 | lb-ipv6-vip | an IPv6 DSR-L2 VIP spreads flows across v6 backends and pins each flow consistently |
| 217 | drop-taxonomy-2 | bad-length / no-interface / mtu-exceeded / ttl-expired each land on their own drop counter (extends 198) |
| 218 | nat-pat-distinct-ports | two inside hosts colliding on the same source port get DISTINCT external ports |
| 219 | mtu-boundary | a 9216-byte packet forwards intact at the maximum MTU; one byte over gets Frag Needed (mtu 9216); an MTU beyond the largest buffer tier is rejected at validation |
| 220 | ipv4-multicast-not-forwarded | with only connected routes a multicast destination has no FIB entry and is dropped (documented: no dedicated multicast filter) |
| 221 | tcp-established-filter | a stateless established filter permits ACK-set segments and blocks new SYNs via tcp-flags |
| 222 | tcp-rst-transit | a RST / RST-ACK is forwarded intact and the router never originates its own RST (router-silent) |
| 223 | gre-key-rotation | rotating a GRE key via commit changes the wire encap key live (fix #17) |
| 224 | ecmp-member-add-consistency | adding an ECMP next-hop moves only ~1/3 of flows (consistent hashing), not a full rehash |
| 225 | round9-capstone | UDP-checksum + ICMP-suppression + ECN + live GRE key rotation via commit-confirmed all hold under a concurrent barrage |
| 226 | rib-basic-inject | RIB agent inject lifecycle: register / add / withdraw / flush, traffic follows the injected route |
| 227 | rib-distance-failover | lower administrative distance wins; withdrawing the winner promotes the runner-up (no black-hole) |
| 228 | rib-vs-static | config-static (distance 1) vs agent route (distance 20) rank by distance, with handoff on removal/re-add |
| 229 | rib-ttl-lease | an unrefreshed source's routes are withdrawn (dead-agent cleanup); a refreshed lease survives |
| 230 | rib-malformed-input | bad prefix/next-hop/family/table + the unspecified next-hop all rejected with 400 (pins fix #18) |
| 231 | rib-recursive-resolution | a next-hop reachable only via another route resolves; unresolves on underlay loss; re-resolves on restore |
| 232 | rib-source-isolation | flushing one source withdraws only its routes; re-register is a clean slate |
| 233 | rib-scale | 60 routes install and forward; flush withdraws all with no leak |
| 234 | rib-single-path-boundary | documented boundary: the agent push API is single-next-hop per (source,prefix); a re-push replaces |
| 235 | rib-persist-across-commit | agent routes survive unrelated config candidate/commit cycles |
| 236 | rib-metric-tiebreak | at equal distance the lower metric wins, with re-selection on a metric change |
| 237 | rib-capstone | dual-homed dynamic edge: failover under load, malformed push rejected mid-stream |
| 238 | rib-vrf-injection | agent routes into VRF tables with per-table isolation |
| 239 | rib-hostile-soak | external-input hardening: malformed + churn + register-spam barrage, daemon stays solid, stable route undisturbed |
| 240 | rib-infra-protection | an agent cannot hijack a connected subnet or the router's own address (both shadowed by distance-0) |
| 241 | rib-flap-convergence | rapid add/withdraw settles to the correct final state, no stuck/leaked route |
| 242 | rib-batch-bounds | a large valid batch installs; an oversized (>1 MB) body is rejected 400, no crash |
| 243 | rib-dual-stack | one source carries v4 + v6 routes, families independent |
| 244 | gre-sequence-rotation | live GRE sequence-flag rotation on the wire (the sequence half of fix #17) |
| 245 | ipv6-pmtud-exact-mtu | a Packet Too Big reports the exact egress MTU; a within-MTU packet forwards |
| 246 | rib-recursive-via-dynamic | cross-source recursion: an overlay resolves via a dynamic underlay, unresolves/re-resolves with it |
| 247 | nat-over-rib-route | masquerade works over a RIB-injected route (NAT + dynamic routing interact correctly) |
| 248 | rib-show-observability | show route explains selected/shadowed/unresolved; all -json valid |
| 249 | rib-nexthop-glean | a dynamic route resolves its unresolved next-hop on the wire (ARP glean) |
| 250 | round10-capstone | a dynamic-routing edge holds distance-failover + infra-protection + malformed-reject under a hostile-input siege |
| 251 | bond-basic-loadbalance | a bond over two veth members into a Linux bridge: reachability both ways, egress load-balanced across both members with per-flow stickiness, RX on either member, show bond |
| 252 | bond-member-live | live bond member add/remove via commit: adding a member moves only ~1/K of flows (consistent hashing), removing it redistributes just its flows; reachability uninterrupted |
| 253 | bond-link-detect | bond member link up/down auto-detection: downing a member shifts its flows to the survivor (reachability holds), up re-adds it, all-members-down takes the bond down, one-up restores it; show bond LINK column |
| 254 | bond-add-then-remote-loss | full bundle lifecycle: grow the bond to three members by commit (traffic on all three), then the REMOTE end of a member link goes away and teraplane auto-detects the carrier loss (back to two, no config change); the remote returning re-adds it |
| 255 | bond-acl | an ingress ACL attaches to a bond and filters member-independently: telnet denied (and counted), web permitted, http through the bundle |
| 256 | bond-nat | a bond as the NAT inside interface: a host behind the bundle is masqueraded to the WAN (real source never leaks), return traffic un-NAT'd and routed back out the bond |
| 257 | bond-member-constraints | the member-vs-bond config policy enforced at commit: a member with its own address/mac/mtu/vlan/bridge/nat, a member in two bonds, a deactivated member, or a shared-memory-driver member are each rejected with a clear reason; the running bond keeps forwarding |
| 258 | bond-vlan-trunk | a bond carrying two routed 802.1Q subinterfaces (bond0.100/.200) trunked into a Linux bridge: teraplane routes between the VLANs through the bond, tagged frames RX-classify on any member and egress tagged with the bond MAC, load-balanced across both members |
| 259 | bond-bridge-member | a bond as an L2 bridge member: a host behind the bond and a host on an access port share one bridge domain, switched through teraplane; bridge egress toward the bond load-balances across both members |
| 260 | bond-min-links | min-links on the wire: a bond with min-links 2 goes fully down (unreachable) when one of two members drops - even though the other member's link is up - and recovers when restored; contrast with the default (one survivor keeps forwarding) |

Scenarios 261-361 are newer and not yet tabled here; the ones below are listed
out of order (362-363 are the only scenarios that put packets through a real
Tailscale tunnel - 356-361 cover only the control plane):

| # | Folder | Covers |
|---|--------|--------|
| 362 | tailscale-datapath-rx | the tunnel RECEIVE path end to end, no internet (tsswarm peer against a local control server): 20k UDP datagrams cross a real WireGuard tunnel on the dataplane transport, are decrypted by the inline RX fast path (fastPathDecrypted > 0, outerRx > 0), and delivered to a LAN host behind the advertised route; also proves the TX fast path stays dark with TERAPLANE_WG_TX_FASTPATH=0 |
| 363 | tailscale-datapath-tx | the tunnel TRANSMIT path - the half that historically rotted unnoticed: a LAN host pushes through the router to a peer, so the router encrypts; runs with default flags and pins the default-on inline TX fast path: it carried the traffic (txFastPathEncrypted > 0, zero punts), the peer counted what it decrypted, and the CLI renders the fastpath-tx line. The 15-20M pps performance twin of these lives in benchmarks/tailscale-100g/ |
| 364 | discard-route | discard (blackhole) routes on the wire: `route 10.66.0.0/16 { discard; }` drops matching traffic at the FIB lookup while the default keeps forwarding; the drop is silent on the wire but attributable (`show counters` advances discard-route, `show route`/`show routes` say "discard"), and a live commit that removes the route restores resolution via the default |
| 365 | nat-commit-preserves-sessions | a commit that TOUCHES the nat section must not flush live sessions (122 covers the untouched case): adding an unrelated static-nat rule and retuning a timeout both leave the masqueraded flow on its original external port, because the shared store is keyed on the port space it owns rather than rebuilt per generation. Also drives the rest of the M0 operator surface on a live daemon: configured timeouts visible in `show nat`, session filters (`-inside`, `-proto`, matched count), pool utilization, and `clear nat sessions` (which refuses to clear everything without `-all`) |
| 410 | ibf-basic | Intent-Based Forwarding on the wire: a policy on the LAN steers matched flows to a group member instead of the routed path (the FIB's own answer is the OTHER upstream, so "it left by B" can only mean the policy decided it), `forward fib` and a no-match still route normally, a flow is pinned to one member for its whole life, weights spread new flows, an operator drain stops new flows without moving established ones, disable moves them, and a group with nothing eligible either falls back to routing or drops and counts it |
| 411 | ibf-multi-isp | three real BGP upstreams (BIRD) all announcing the same prefixes, used the way the operator wants rather than the way best-path picked: general traffic spread 3:2:1, Dutch destinations pinned to one upstream, one destination ASN to the cheap one, a drain that new flows respect and established ones ignore, and the v1 boundary asserted rather than assumed — a member with a live next-hop stays eligible even after its BGP session drops, because v1 health is link and next-hop resolution, not what a neighbour advertised |
| 412 | bgp-true-multipath | BGP multipath end to end: two eBGP peers advertise the same prefix with equal AS-path length, so neither wins. Without `multipath;` exactly one path is installed (the 288 behaviour, unchanged); with it, both are installed as one ECMP route and traffic uses both upstreams. This closes the gap that made multi-homing dishonest: every dynamic route source could express one next-hop per prefix, so a router with two upstreams to a destination forwarded over one of them whatever its routing said |
| 423 | mgmt-plane-safety | the management plane is a trust boundary: a memif/vhost-user socket path pointed at a regular file is refused and the file survives (a config leaf is not a delete instruction), a geoip download outside the state directory is refused, trace count and capture maxwait are bounded; and the status page (`system web`) is a read-only listener whose allow-list judges the TCP peer: X-Forwarded-For / X-Real-IP / Forwarded from a client outside the list are still 403, and trace, capture, the geoip download and the candidate are not routed on it |
| 428 | dualhomed-ebgp-lcp | one FRR speaker on two Linux twins of VLAN interfaces, dual-homed to one native BGP speaker, so both sessions carry the same pair of router ids: both come up, local-pref picks the primary, the backup takes over and the primary wins back. Then Teraplane restarts under the running FRR, with one twin left behind as after a crash: its address is announced again, zebra has both addresses and both sessions come back. On a busy host zebra 8.4.4 can read a new device's address before the device and drops it ("can't find ifp" in its log): it has it again within 15 s, from Teraplane's next announcement. Needs FRR (skips otherwise) |
| 440 | jumbo-afpacket-forward | 9000-byte frames through afpacket on both receive backends (packetio TPACKET_V3 with multi-descriptor frames linearized into one jumbo-tier buffer, and the native one): v4 and v6 DF pings each way, a max-size UDP datagram at full length with a valid checksum, the same over an 802.1Q sub-interface at 9000 on a 9216 parent, and the counters exactly zero for oversize and drops |
| 441 | jumbo-afxdp | jumbo on AF_XDP: an AF_XDP chunk carries chunk−256 bytes, so the old 2048 default could not even deliver mtu 1966 (pinned closed: 4096 chunks from mtu 1775 up); above one chunk the socket is bound multi-buffer, teraplane gathers the kernel's descriptor chain into one buffer on receive and scatters on transmit, and in-place mode is declined for such a port. Run at 1966, 9216 single-queue and 9216 two-queue, then one port alone in-place at 1966 and declined at 9216 |
| 442 | jumbo-pmtud | path MTU discovery from a 9216 ingress into a 1500 egress: Frag Needed 1500 (v4, DF) and Packet Too Big 1500 (v6) on the wire, the sender's kernel converges, a DF-clear v4 jumbo is dropped as frag-not-implemented with NO ICMP (v1 does not fragment; documented), and a GRE tunnel at mtu 9192 over the 9216 underlay carries a 9000-byte inner packet whole and advertises 9192 for one that does not fit |
| 443 | jumbo-bridge-vxlan | jumbo on the L2 and encap paths, each proved on the wire: a bridge of two 9216 members with a BVI at 9000 (the first jumbo floods, the rest are learned-unicast, a routed jumbo crosses the BVI), a 9216 underlay carrying a 9000-byte overlay frame in ONE 9064-byte VXLAN datagram, and MPLS impose/swap/pop on a 9000-byte packet across PE1–P–PE2 |
| 444 | jumbo-memif | jumbo over memif: a frame must fit one memif buffer on transmit, so mtu 9000 needs `buffer-size 10240` on the master and the peer — the 2048 default at 9000 is a validate error, not a counted drop; with 10240 both ways a 9000-byte packet crosses whole in each direction (full length and checksum on the wire, byte-for-byte from the ring), and 9100 toward the peer still draws Frag Needed 9000 |
| 445 | jumbo-lcp-punt | jumbo through the Linux Control Plane: both halves of the punt path at 9000 (wire → pool → TAP write, and TAP read → TxRaw → wire), an 8972-byte ping to the LCP address, and an FRR–BIRD OSPF adjacency whose DBD MTU check (9000 on both ends) is the end-to-end probe — a mismatch never leaves ExStart |
| 446 | jumbo-live-commit | the pool tier and the live commit: teraplane started at 1500 refuses `set mtu 9000` with a message naming the running 2048-byte tier and the remedy (config file + restart), edits under the tier apply live and raise the kernel netdevs, a port-restart commit (adding an interface) rebuilds the pools and accepts 9000, and on a box started at 9000 the MTU moves freely up to 9216 and back — every rule checked with a DF ping that either crosses or draws Frag Needed |
| 447 | jumbo-gso-pass | GSO passthrough meets an egress that cannot take the super-frame: a jumbo host with TSO on hands the router gso_size-8960 super-frames, which a 1500-byte egress must software-segment (the pass decision includes the egress MTU; once PMTUD shrinks the MSS they pass intact again — judged by the per-socket IP-ID sequence), and an AF_PACKET egress whose netdev lacks TSO must segment too, because the qdisc-bypass transmit silently drops what the netdev cannot cut |
| 448 | jumbo-bond | jumbo over a bond: the bond owns its members' MTU (a member with its own `mtu` is refused), both member netdevs sit at 9000 after the open AND after a live raise (a member left at 1500 would take nothing larger on RX and silently lose half the hashed flows on TX), 9000-byte DF pings cross both ways, 120 jumbo UDP flows spread over both members at full length with valid checksums, 9004 draws Frag Needed 9000 from the bond, and a live shrink and raise apply on the wire |
| 449 | jumbo-nat-acl-dpi | 9000-byte packets through the head-only nodes — CGNAT, ingress and egress ACL, and DPI when the binary carries a classifier — asserted at the far host: translated, full length, valid checksums, byte-exact payload, an 8972-byte reply back through the NAT, 32 MiB of TCP in full-MSS segments, and a 4 MiB HTTP POST classified from its head. The 9004-byte probe found that the router's own Frag Needed / Time Exceeded for a translated flow went to the pool address quoting the translated packet (PMTUD hung, traceroute blind at this hop); the error now gets the RFC 5508 reverse translation; the return probe (inside port lowered to 1500 live, the wan's 9000-byte DF reply) asserts the wan learns mtu 1500 from a Frag Needed that quotes the mapping, not the private host |
| 450 | lcp-tap-mac | the TAP keeps the port MAC: a port restart that changes the port's MAC with the mirror topology unchanged (the veth's MAC changed, then afpacket → afxdp) rebuilds the mirror so the TAP follows, and a MAC written onto the TAP by the host (udev's persistent MACAddressPolicy racing our SetMAC on the add event, seen on AL2023) is put back by the link listener and logged |
| 451 | gre-in-vrf | a GRE tunnel in a table other than main: the `route ... { tunnel gre0; }` lands in the table it is written in (`show routes -table cust` lists it, main does not), the outer packet resolves the endpoint in the TUNNEL's table rather than the table the inner packet arrived from, a decapsulated packet is looked up in the tunnel's table and needs an explicit `next-table` leak to reach the customer, and `set interfaces gre0 table main` + commit moves the endpoint resolution live (the ping fails until it is moved back) |
| 452 | flow-export-live | flow export operated live: `system flows enable` + an export block and NO ACL exports every forwarded flow; a second collector (NetFlow v9 on the same address, told apart by port), the active timeout and an `interfaces [...]` list are live commits (no port restart) through which records keep flowing and the per-collector datagram counters carry on (a kept collector keeps its sink); `interfaces [ lan ]` exports what enters lan and nothing that enters wan; a collector that stops listening is counted as send failures on that collector alone, named by `show flows`, announced by an `export-collector` event, and when it returns the records decode at once because the templates are re-taught after a failure, with a recovery event; deleting a collector by port stops its datagrams and leaves the other alone |
| 453 | web-ui | the built-in status page: `system web` on loopback serves the page and its two static files (nothing else under /static, no traversal), the same read-only JSON the unix socket serves under /api/v1 (interfaces match `teractl -json show interfaces`), /api/v1/rates with a non-zero rate under a ping flood from the daemon's one-second sampler, /metrics, and the running configuration with the file's WireGuard private key redacted in text and JSON while `show config` on the socket still prints it; POST/PUT are 405 and the candidate/commit/trace paths are not routed; the event stream carries bgp-neighbor transitions when a bird peer is disabled and re-enabled and the commit that moved the listener; `set system web port` moves it live (old port stops answering, `show web` follows); `listen 10.0.99.1` + `allow 10.0.99.10/32` serves that address, 403s a second address on the same host with or without X-Forwarded-For / X-Real-IP / Forwarded, counts the rejections; and off loopback a block without `allow` is refused at boot and at commit |
| 454 | cgnat-logging-dataplane | attribution records to a collector BEHIND a dataplane port: the collector runs in the WAN namespace at 203.0.113.2, reached only through the afpacket outside interface, and the root namespace has no route there through that port (the exact shape a dpdk/vfio port has, where the kernel would send the datagram out the management default and count it as sent); `test nat logging` and a real block allocation deliver syslog and IPFIX records that decode at that collector, sourced from the dataplane interface's own address with a good UDP checksum, and the block in the record is the block the wire uses; `show nat logging` prints `dataplane via e454w` for it and `kernel` for a loopback collector beside it, which still receives; per-collector `sent` equals the datagrams the collector's socket received with 0 failed; and a collector at an address in the connected /29 that no host answers ARP for is counted failed with `next hop unresolved`, never sent |
| 494 | lacp-kernel-bond | LACP against the Linux bonding driver in 802.3ad mode over two direct veth links: the bundle forms at both ends and each end names the other, traffic spreads over both members both ways with no flow split, and the LACPDUs are decoded from a capture on each member (own MAC as source, 124 bytes, version 1, one key, distinct ports, never in sync toward an unheard partner, never distributing without collecting, one LACPDU a second at the fast rate); the daemon's own `traffic capture` shows them both ways |
| 495 | lacp-member-failure | an LACP member fails three ways, and comes back each time: its link goes down (out of the bundle at the next poll, `show bonds` says `(link down)`); the partner goes silent with the link up (out after the 3 s short timeout, expired then defaulted on the wire, counted once); the partner stops hearing Teraplane (out when the partner says so, no timeout counted). Every flow moves to the surviving member with none lost, and the member rejoins when the fault clears |
| 496 | lacp-wrong-partner | a bond with two links to one switch and a third cabled to another: the third stays out of the bundle as standby (`(other partner)`), nothing but LACPDUs crosses it in either direction and frames arriving on it are counted as `lacp-not-collecting`; when the first switch goes away the bundle moves to the second, and moves back when the first returns with more links |
| 497 | lacp-live-settings | LACP settings changed by commit on a running bond: rate, active/passive and `min-links` change in place without losing a ping; a new system priority renegotiates the bundle; LACP turned off and on again; each checked in `show bonds`, the kernel's own account, and decoded LACPDUs |
| 498 | lacp-no-partner | an LACP bond whose partner does not speak LACP (a static port channel): no bundle and no fallback, nothing forwarded either way, and nothing but LACPDUs leaves the members, the bond's own ARP requests included (`lacp-not-collecting`, `lacp-not-distributing`); the partner turns LACP on, off, on; both ends passive stay silent until one is set active |
| 499 | lacp-vlans-two-workers | an LACP bond that carries VLANs, on two workers (three native-mode AF_XDP interfaces with two queues each), against the kernel's 802.3ad bond with a VLAN device per VLAN: tagged and untagged traffic both ways with the tag on the wire and the bond's MAC as source; flows spread over both members on the bond and on each VLAN whichever worker forwards them; with the partner silent on one member whose link stays up, neither worker sends on it and neither accepts frames put straight on it, tagged or not (`lacp-not-collecting` +384 for 384 frames); a VLAN added by commit works without a ping lost or the bundle renegotiated; after a restart the bond has the same MAC and the kernel sees the same system. Fails when one worker misses a bundle change (mutation checked) |
| 500 | lacp-teraplane-pair | LACP between two Teraplanes that both call their bond `bond0`: different bond MACs and LACP system IDs (the case that could not bundle while the MAC came from the name alone), the bundle forms and each end names the other, traffic spreads over both links both ways, a link down leaves both ends' sets and comes back, one end turned passive keeps and re-forms the bundle, and a stopped router says so: the other takes both links out of use in tens of milliseconds, before any timeout (routed packets for it counted `lacp-not-distributing`), and it returns with the same MAC |
| 501 | lacp-linux-cp-twin | `linux-cp on` on an LACP bond and on a VLAN of it, against the kernel's 802.3ad bond: both twins have the bond's MAC, not a member's; no partner means NO-CARRIER on the twins (admin up, routes linkdown); with the bundle up, ping and TCP from the host through `lcp-bond0` and `lcp-bond0.100` with every frame on the wire, ARP included, from the bond's MAC; routed traffic spreads over both members and none reaches the twin; one member down keeps the twins' carrier; a deaf and silent partner takes it away within the timeout and brings it back. Fails without the punt mark on the bond or with a member's MAC on the twin (mutation checked) |
| 502 | lacp-router-stops | A router that stops tells its LACP partner, against the kernel's 802.3ad bond at the slow rate (a 90 s timeout): on SIGTERM the last frame Teraplane sends on each member is one LACPDU that says out of sync, not collecting, not distributing, and the kernel stops sending on both members well inside a second; the contrast, SIGKILL, says nothing and the kernel still sends on both members 5 s later; a start after either brings the bundle back with the same bond MAC. A second bond added by commit restarts the ports without restarting the daemon: the old runner tells the first bond's partner the same way, the new bond bundles and the first re-forms with its MAC. Fails without the leaving LACPDU (mutation checked) |
| 503 | vrrp-pair | VRRP version 3 between two Teraplanes that are the default gateway of two LANs (IPv4 and IPv6 virtual routers on each): one router alone becomes Active after its Active Down Interval, the second stays Backup; the advertisements on the wire field by field (virtual MAC as source, 224.0.0.18 and ff02::12, TTL 255, the IPv6 pseudo-header checksum, the virtual link-local listed first), one gratuitous ARP and one unsolicited neighbor advertisement with the Router flag per address on takeover; hosts resolve the gateway to the virtual MAC and route through it; a Backup does not answer ARP or neighbor solicitations for the virtual addresses and drops frames sent to the virtual MAC (`vrrp-not-active`). SIGTERM: one priority 0 advertisement per virtual router and the Backup is Active after its skew time, well under a second; the restarted router preempts without a ping lost (it must not answer the other router's gratuitous ARP); SIGKILL says nothing and costs the full interval. Fails with any of 12 product mutations |
| 504 | vrrp-vlan-live-changes | VRRP on a VLAN of a trunk, and everything that changes under a running virtual router. Advertisements, the gratuitous ARP and the neighbor advertisements carry the 802.1Q tag and nothing leaves untagged. The Active Router's link fails: it goes to Init, the Backup is Active when its Active Down Interval runs out (about 3.5 s, measured in ping loss), and the link coming back costs nothing. By commit, with no port restart and without a state change that was not asked for: `preempt off` and on, a priority raised on the Backup and lowered again, `advertise-interval 0.25` (the Backup follows the Active Router's interval and takes over 0.9 s after a SIGKILL), the virtual address replaced (a priority 0 advertisement for the old address, a gratuitous ARP for the new one, the IPv6 router undisturbed), a second group added and removed. Last a commit that does restart the ports, on the Active Router: it says so first, the Backup takes over after its skew time and the router is Active again about 3.4 s later, the process the same |
| 505 | vrrp-keepalived | Teraplane and keepalived 2.2.8 share a default gateway: VRRP version 3 over IPv4 and IPv6, and version 2. Both role directions, priority 0 handover each way, preemption, link failure. keepalived wants the IPv4 version 3 checksum with a pseudo-header, which RFC 9568 leaves out: Teraplane takes either and answers in the form it hears, so a keepalived joining a lone Teraplane is Master for one advertisement and no ping is lost. Needs keepalived |
| 506 | vrrp-frr | Teraplane and FRR's vrrpd (8.4.4) share a default gateway: VRRP version 3 over IPv4 and IPv6, and version 2. Both role directions, priority 0 handover each way, preemption, link failure and return. FRR, like keepalived, wants the IPv4 version 3 checksum with a pseudo-header: Teraplane answers in the form it hears, so an FRR joining a lone Teraplane is Master for one advertisement and no ping is lost. FRR lists only the global address in its IPv6 advertisements and accepts Teraplane's two: Teraplane counts the difference (`addressMismatch`) and says so in `show vrrp`, and keeps working. Needs FRR with vrrpd (skips otherwise) |
| 507 | vrrp-lacp-bond | VRRP on a VLAN of an LACP bond, two workers per router, against the kernel's 802.3ad bonds as the switch's ports (needs the `bonding` module). The virtual router waits for the bundle, advertisements cross the bond once and tagged, traffic for the virtual MAC is taken by both workers on both members and refused by both on the Backup. One member down moves nothing. A switch that stops speaking LACP with the links up takes the bundle away: the virtual router leaves 3 s later and the Backup takes over (about 6 s in all), the goodbye is counted as `lacp-not-distributing` and not sent, and nothing leaves the member links afterwards. LACP back: Backup first, then preemption without loss. SIGTERM and restart. Each virtual router tracks the other side (`track bond0` on the uplink): a bond with its links up and its bundle gone is down to what tracks it, so the uplink's virtual router leaves with one priority 0 advertisement, the Backup has the uplink after its skew time (0.61 s), and host to server works again once it has the LAN. At a start and after a restart the uplink waits for the bundle. |
| 508 | vrrp-track | interface tracking: two routers with a LAN and an uplink, each virtual router tracking the interface of the other side. The LAN link of the Active Router fails: its uplink virtual router leaves too, one advertisement at priority 0 on the uplink wire and then silence, the Backup has the uplink after its skew time and traffic passes both ways once the LAN has moved. The uplink fails: the hosts are told and have a gateway again in 0.6 s. `show vrrp` names the interface that holds a router out and lists what is tracked. `track ... decrement` set by commit with no restart: the priority drops on the wire (200 to 50), the router stays in its group as Backup, the other takes over. A decrement too small moves nothing and host traffic is lost, which is the failure the feature is for and the proof the lab can fail. `track` deleted by commit, and three refused changes |
| 509 | vrrp-linux-cp | VRRP on interfaces with a Linux twin (`linux-cp on`), each router in a namespace of its own. The twins hold the routers' own addresses and never a virtual one, and no advertisement is handed to a twin (an ARP request for the router's own address is, so the capture sees what the twin gets). A prober on the LAN asks three times for every address: the virtual addresses, the virtual link-local one included, are answered three times from the virtual MAC by the Active Router's dataplane and not at all by the Backup, each router's own address three times from its interface MAC by its kernel, and no request is answered twice. Pings to all of them come back once. The kernel behind a twin reaches the LAN as Active and as Backup, from the interface MAC and never the virtual one; a service on it is reachable at the router's own IPv4 and IPv6 addresses, and TCP to a virtual address is dropped and counted (`vrrp-address`). A host behind the virtual gateway reaches the Active Router's address on the far side, ping and TCP in both families: those frames come in for the virtual MAC and are handed to the twin addressed to the twin (before the fix the kernel dropped every one). SIGTERM on the Active Router: the Backup is Active after its skew time (733 ms, 29 pings of 20 ms lost) and answers for the virtual addresses; the returning router preempts without loss and its new twin answers again. |
| 510 | vrrp-owner | the VRRP address owner and `accept off`: a router whose interface addresses are the virtual ones is Active the moment it starts at priority 255 and a second router stays Backup; what makes no sense for an owner is refused in words; the owner stopped, the Backup takes all three addresses (the link-local one too); `accept off` by commit on the Active Router still answers ARP/ND and forwards, and drops what is sent to the addresses; the owner takes the version 3 IPv4 checksum form of a peer and answers it at once (frames made by hand, and keepalived when installed, which was Master for good before the fix) |
| 511 | vrrp-owner-linux-cp | the VRRP address owner on interfaces with a Linux twin: lab 510's owner with lab 509's twins. The owner's twins hold the owned addresses (the configured link-local one too) and the Backup's hold none of them. ARP and neighbor solicitations for the owned addresses are answered by the dataplane from the virtual MAC, once. A host that holds the virtual MAC for an owned address reaches the owner's kernel at it: ping in both families, the link-local address, and a TCP service (before the fix nothing did: the twin's kernel dropped frames for the virtual MAC). A host that holds the interface MAC, which it learns when the owner's kernel asks for it, reaches it too. SIGTERM on the owner while the host holds the owner's interface MAC: the Backup is Active after its skew time (733 ms, 29 pings of 20 ms lost), its gratuitous ARP and unsolicited neighbor advertisement move the host to the virtual MAC, and the address it merely holds answers a ping and no service (`vrrp-address`). The owner is Active again 174 ms after its start, without loss, and its service is back at the owned addresses. |
| 534 | dhcp-client | the DHCPv4 client on a port, against dnsmasq: `dhcp;` gets a lease (address and mask of the server's range, its router and server, 120 s), `show dhcp` says bound, the router becomes 0.0.0.0/0 from source dhcp at distance 254 and the leased network is connected: the peer pings the leased address and a LAN host reaches a server behind the peer through the default route. The renewal at T1, a minute in, for the same address. `no-default-route` by commit takes the route and keeps the address; deleting `dhcp` sends a DHCPRELEASE and the address, its network and the client are gone. A commit that restarts the ports keeps the lease: no DHCPRELEASE or DISCOVER, the same address answers on the new workers, the default route is back; a port restart that fails with a dhcp option changed, or dhcp deleted, in it restores the old configuration with the lease untouched; a live commit that fails after putting an address in the leased network (or the leased address) on the LAN leaves the lease whole on the WAN; SIGTERM gives the lease back. Needs dnsmasq (skips otherwise) |
| 535 | dhcp-vlan | 534 on VLAN 100 of a port: `vlan 100 { dhcp; }` against a dnsmasq that serves only the peer's VLAN 100 device; every DHCP frame on the port is tagged for VLAN 100; lease, default route via the VLAN, renewal at T1, `no-default-route` and the release on delete. Needs dnsmasq (skips otherwise) |
| 536 | dhcp-bond | 534 on an LACP bond against the kernel's 802.3ad bond (needs the `bonding` module): the bundle forms, the DHCPACK is for the bond's MAC, then lease, default route via the bond, renewal at T1, `no-default-route` and the release on delete. Needs dnsmasq (skips otherwise) |
| 537 | dhcp-relay | the DHCPv4 client behind a relay (dnsmasq relaying to a dnsmasq server one hop away): the lease names the far server; a UDP 67 to 68 packet that is not for the client (from a host past the relay to a LAN host) is forwarded, not taken; the renewal at T1 is routed to the server (a unicast frame to the relay's MAC, seen in a capture) and acked at T1, not at T2; `delete dhcp` by commit and SIGTERM both get the DHCPRELEASE to the far server. Needs dnsmasq (skips otherwise) |
| 538 | dhcp-overlap-static | a lease that collides with what the router has is held, not used: a lease for the LAN's own network (a modem handing out the LAN's range) is bound, `show dhcp` says why, nothing of it is installed or in the RIB, the LAN keeps its network and forwarding to fresh LAN addresses works, also after `delete dhcp`; in another table the same lease is used, moved into the LAN's table by commit it is held again and back it is used; with the LAN off the range it is used; a LAN given the leased address holds it again and the address stays the LAN's, and when the LAN lets go the lease is used, network and all. Then `delete dhcp` + `set address <the leased address>` in one commit: the address answers with the peer's neighbor cache flushed. Needs dnsmasq (skips otherwise) |
| 539 | dhcp-ecmp-server | the route to the DHCP server has two next hops (eBGP with `multipath;`), and only one is on the client's link: the renewal at T1 and the DHCPRELEASE leave by the client's own interface, as unicast frames to the relay's MAC, whichever next hop a forwarded packet of the same flow would take; no copy is seen on the other link |
| 540 | dhcp-failed-commit | a commit that fails takes nothing from a lease: a port restart that fails in a commit that deletes the DHCP interface, and a live commit that fails after it made the leased address a static one; the lease, its routes and the traffic are back as they were |
| 541 | dhcp-carried-claim | two clients are leased the same network and a port restart makes the one that used it unusable: the other takes over; a rejected live commit that deletes the first client's dhcp, or also moves its interface to another table, leaves the first client using its lease; one of the two is always used, never both |
| 542 | dhcp-bond-release | `dhcp` deleted from a bond in a commit that restarts the ports: the DHCPRELEASE waits for the bundle and reaches the server, and a second port restart while it waits does not lose it; the address and route are gone at the commit; stopped with SIGTERM while a release waits, the daemon does not wait for it |
| 543 | dhcp-client-id-moves | a client identifier moved between two ports of one server: no RELEASE ends the lease the other port holds; with the identifier on both ports, one RELEASE per lease, by a port whose link is up, also when the daemon stops or both links were down |
| 544 | dhcp-irb | 534 on an IRB unit: `irb { unit 10 { dhcp; } }` in a bridge domain with `l3-interface irb.10`, against dnsmasq behind one bridge port; `show dhcp` names it `irb.10`, the lease, the default route from dhcp at distance 254 via `irb.10`, the peer and a host on the other bridge port ping the leased address, renewal at T1, `no-default-route` by commit and the release on delete. Needs dnsmasq (skips otherwise) |
| 545 | dhcp-irb-domain-move | an irb unit with a lease moves between two bridge domains, each with its own dnsmasq, and each lease is given back once, on its own LAN: a move undone by a failed commit gives nothing back and asks for nothing; a move that stands gives the lease back to the old domain's server (out of the domain's port) and leases from the new one; the gateway and `dhcp` removed together give the lease back; the RELEASE waits for the domain's link; a move with a port restart, with one gateway MAC on both domains and with two, leaves the old lease on its own LAN; a member that leaves the domain, and a domain deleted, give the lease back out of that port; a static address on the unit lives through the failed move |
| 546 | bfd-static | a static default route with `bfd` against FRR bfdd (zebra + bfdd in the peer's namespace, 300 ms each way, multiplier 3): `show bfd` lists the session, down, before the peer answers, and the route is not installed; Up, it is. 100% loss on the peer's side (`tc netem`) takes the session down within 1000 ms (the measured time is printed), diag detection-time-expired, withdraws the route and prints an event; the loss lifted, both come back. FRR's `shutdown` (AdminDown) takes the session down with diag neighbor-signaled-down and the route stays. Needs FRR with bfdd (skips otherwise) |
| 547 | bfd-static-v6-vlan-vrf | 546 in IPv6, on VLAN 100 of a port, in table red: `::/0` follows the session over the tagged sub-interface; loss, return and FRR's AdminDown as in 546. Needs FRR with bfdd (skips otherwise) |
| 548 | bfd-bgp | a BGP neighbor with `bfd` against FRR bgpd + bfdd: BGP comes up, the session's client is the neighbor; 100% loss on the peer's side and BGP is no longer Established within 1000 ms (the hold time is 90 s), the measured time printed; the loss lifted, BFD comes Up and BGP is re-established. Needs FRR with bfdd and bgpd (skips otherwise) |
| 549 | bfd-shared-session | three static routes to one next-hop share one session: one `show bfd` line, three clients. `bfd` deleted from one route: the session stays Up with two clients; from the last: the session is gone and FRR sees our AdminDown (remote diagnostic administratively down). Needs FRR with bfdd (skips otherwise) |
| 552 | static-distance | a static route with two next-hops, one at `distance 10`, and `bfd`, against FRR bfdd on two links: with both sessions Up only the next-hop at distance 1 is installed, `show rib` has the static candidate at distance 1, and the client's pings reach the peer on the first link only; 100% loss on that link takes its session down within 1000 ms and moves the route to the other next-hop, at distance 10, and the pings arrive on the second link only; the loss lifted, the route and the pings are back on the first; both links cut, the route is withdrawn. Needs FRR with bfdd (skips otherwise) |
| 553 | link-oper-status | the carrier of an afpacket port and of an afxdp port (generic XDP), each with a VLAN unit, followed by netlink: the peer's veth end set down and up, the API reads each change back within 200 ms (the measured time is printed), and the VLAN unit, STATE, the since time and a link event follow; a port added by commit is followed from its opening; a port's netdev deleted and re-created under its name stays down (the port is bound to the old device) |
| 554 | static-floating-bgp | a floating static route (next-hop on irb.10 at distance 1, a backup at distance 30) against a BIRD eBGP peer that can announce the same prefix, with `redistribute static`: the primary is the route and BIRD is sent it; with BIRD announcing too, the primary (1) still wins; irb.10 unbound by a commit, the backup (30) loses to eBGP (20), the pings go to BIRD, and BIRD is no longer sent the prefix; BIRD withdrawing, the backup is the route, out its own link, and BIRD is sent it again; irb.10 bound again, the primary is the route. Needs bird2 (skips otherwise) |
| 555 | static-floating-basics | floating static routes in IPv4 and IPv6, no routing protocol: a floating /24 and /48 (primary on irb.10 at distance 1, backup at 30), a more specific /25 and /49 on the backup link, and floating defaults (0.0.0.0/0 and ::/0 at 200 and 250); pings counted per link. With irb.10 bound, every floating route uses its primary and `show rib` has it at 1 (defaults at 200); unbound by a commit, every floating route moves to its backup at 30 (defaults at 250); bound again, back. The more specific routes take their link in every state |
| 556 | tcp-mss-clamp | `tcp-mss mtu` on a 1492-byte WAN: the MSS of a SYN is lowered to 1452 in IPv4 and 1432 in IPv6, whether the SYN leaves by the WAN or enters by it, with the TCP checksum still valid; a SYN-ACK is clamped like a SYN, a smaller MSS is never raised and a segment that is not a SYN is left alone; `tcp-mss 1400` set by a live commit applies to the next SYN in both families, and deleting it stops the clamp |
| 557 | nat-masquerade-multi-from | a masquerade with two `from` behind one `to` (UDP echo on the WAN logging each datagram's source): both ranges translated, a third range not; `set ... from` adds a range live (the plan names it) and an existing mapping keeps its external port; `delete ... from` removes one live: its new packets leave untranslated and a reply to its old mapping still reaches it while the session lives; the same prefixes in another order are no NAT change; the typed JSON has `from` as a string for one prefix and an array for several; a candidate with `to` twice is refused, and a config file with it boots, logs the repeat and uses the last `to` |
| 558 | tcp-mss-gre | `tcp-mss mtu` on a GRE tunnel against a kernel GRE peer, real kernel SYNs captured after the tunnel: 1436 (the tunnel's 1476 less 40) into and out of the tunnel with a correct TCP checksum; `mtu 1380` by commit gives 1340; the mtu deleted by commit gives 1436 again (the tunnel's default, not 1460); a commit that sets the mtu and then fails on a missing geoip database is undone and the MSS is still 1436; `show counters` counts the SYNs lowered |
| 559 | link-follow-routes | routes follow the link with no commit: two afpacket ports to one peer, a floating static (primary through A, backup through B at distance 30) in IPv4 and IPv6, an ECMP route over both, a route through A only and a default through B. The peer's end of A set down (carrier loss; the port stays up for the kernel): within 3 s the floating routes are through B and every ping to them arrives on B's link, the ECMP route keeps B alone and no ping to it enters the dead port, the route through A only is withdrawn and is not resolved again through the default route's next hop (packets to it follow the default), the connected 10.0.0.0/24 and 2001:db8::/64 are out of the table while the router's own addresses on A still answer; the link back up returns all of it, counted per link on the peer |
| 560 | link-follow-lifecycle | a link that is down from before the daemon starts stays out through everything that rebuilds the routes: after the boot, a commit unrelated to the port, a commit that changes the port's address, a commit that touches the port and then fails in the apply (undone), a confirmed commit left to run out, and a port restart (a first VLAN unit on the other port, which is afxdp; the plan has to name the restart). After each: the port's connected subnet is not in the table, the floating route is through the other port, and a ping to it arrives on that port's link only. Then the link comes up and the subnet and the primary return |
| 562 | link-follow-dpdk-vdev | a `driver dpdk` port follows the link under it as packetio names it, not its own name: `dv0` is a net_af_packet vdev over the veth `e562v`, which no interface is called. The peer's end down takes the carrier: with no commit the floating static moves to the other port (pings arrive there), the connected subnet leaves the table, and `show interfaces` says dv0 is not eligible for no carrier; the carrier back returns both after the up hold. Needs `E2E_TAGS=dpdk` (SKIP otherwise) |
| 563 | link-follow-memif | a memif port's link is its peer: with no slave connected at boot its connected subnet is not in the table and the floating static is through the other port (`show interfaces`: not eligible, disconnected); a slave (teractl's generator) connecting moves both to the memif port after the up hold, the slave leaving takes them back with no commit, and a second slave brings them back again |
| 567 | link-follow-bond | a bond's routes follow its bundle, not one member: one member of a static bond losing its carrier moves nothing (checked throughout two seconds); both down take the bond's subnet, its VLAN unit's subnet and the static through it out at once, and the floating backup carries the pings; one member back returns them after the one-second up hold, not before. An LACP bond whose partner's LACPDUs are dropped, every carrier up, is withdrawn the same way, and returns when the partner speaks again |
| 570 | link-follow-redistribute | redistribution follows the link with no commit: `redistribute connected` and `redistribute static` against a BIRD eBGP peer on port B, with a static route, a floating static (distance 30) and the router's subnet on port A and a discard aggregate: A losing its carrier leaves BIRD with exactly B's subnet and the aggregate within 5 s (one snapshot of its table; still so 2 s later); A back leaves it exactly that through the up hold (sampled until just before the hold ends) and gives it exactly all five after it, and BIRD's session to us never leaves Established (the same "since" throughout). Needs bird2 (skips otherwise) |
| 571 | link-follow-bgp-fallover | link hold of a directly connected BGP neighbor: two BIRD eBGP peers, A and B, on two afpacket ports, hold time 90 s; A announces 192.0.2.0/24 and Teraplane passes it on to B. A's end of the link set down: within 1 s A is shown `IDLE (link down on e571a, held ...)` (not shut down), its route has left the RIB and B, and the session to B is up, and that stays so for as long as the link is down; the link back up, the session returns by itself and B has the prefix again. Then down, up and down again inside the up hold, and up into a hold that damping has made seconds long: A stays held and B never has the prefix until routing uses the link, and has it after. One hold and one release are logged per loss, and BIRD B's session is the one from the start. Each step waits for the whole state (A, B, B's route, the RIB) under one deadline; B's BIRD and `show rib` are read as present, absent or error, and an error passes neither check. Needs bird2 (skips otherwise) |
| 572 | link-follow-use-case | what follows the link state, as one router: a port with a VLAN unit and a directly connected BIRD eBGP neighbor A (announces 192.0.2.0/24), a second BIRD peer B that only observes, a static bond of two members, an irb unit over a bridge domain of two members, statics through the port, its VLAN unit and the bond, a floating default (A, then B at distance 30), `redistribute connected` and `redistribute static`, hold time 90 s, and a host that pings through the default. The port's carrier lost: within 1 s the statics through it and its VLAN unit are out of the RIB and the FIB, the default is on its backup (at most 20 of the host's 80 pings lost, and they arrive at B), both subnets are out while the router's own addresses stay, A is `IDLE (link down on e572a)` and not shut down, and B has neither A's prefix nor the subnets and statics; nothing returns in 5 s down, and all of it returns with the link. One bond member down changes nothing, both down withdraw the bond's subnet and its static everywhere, one back returns them; the same for the irb unit and its bridge domain's members. With `link-follow disable` committed on the port, its carrier lost withdraws nothing and A is not held. B's session is the one from the start throughout. Each step is one wait for the whole state under one deadline: one query each of `show interfaces`, `show rib`, `show routes`, `show bgp` and B's BIRD per look, each compared whole, a failed query matching nothing. Needs bird2 and the bonding driver (skips otherwise) |
| 574 | dhcp-linux-cp | 534 on a port with `linux-cp on`, Teraplane in a namespace of its own, against dnsmasq: the lease is on the twin (`ip addr` has the leased address, `ip route` its network as proto kernel and a default route through the leased router as proto dhcp, metric 254), the default route is not imported back (`show rib` has 0.0.0.0/0 from dhcp at 254 and none from lcp, `show routes` and `show route` to the server agree, also after the twin's link flap and on a rebuilt twin), an operator's default at metric 50 on the twin stays beside the lease's through a commit and is the one imported, and a ping from the router's kernel reaches a server behind the WAN from the leased address. A server that moves the client to another address at the renewal: the twin holds the new address only. `no-default-route` by commit takes the route off the twin and keeps the address; an address deleted by hand comes back at the next commit, with the default route the kernel dropped with it; a link down and up of the twin puts the default route back with no commit; the port's link down and up (the cable) keeps the lease and the twin's address and route while link-follow takes the routes out of the RIB and back. A commit that rebuilds the twin and a failed port restart with dhcp deleted keep the lease on the twin with no DHCPRELEASE or DHCPDISCOVER; `deactivate`/`activate` of the interface, and a commit-confirmed that deletes dhcp and runs out, follow it. `delete dhcp` sends a DHCPRELEASE and clears the twin, and a route an operator put through the twin leaves the RIB with the address; a VLAN with dhcp gets its own twin (`lcp-<port>.100`) with the leased address and network; `delete linux-cp` takes the twin and keeps the lease; a lease that runs out clears the twin; the daemon killed leaves no twin. Needs dnsmasq (skips otherwise) |
| 576 | bgp-burst-irb-and-ports | a route burst with neighbors behind an irb unit and on routed ports in one daemon: BIRD peers on a port, on its VLAN unit, on a static bond of two members, and two in a bridge domain with an irb unit (an untagged member and a VLAN member). The bond peer announces 1000, 5000 and 20000 /26s, each withdrawn again, twice over without a restart and every step waited for, then 5000 announced, withdrawn and 20000 announced back to back (which shows the last state reached, nothing about the two before). At every step: exactly that many burst routes at the port session, the VLAN-unit session and both irb neighbors within 30 s (`CONV_BOUND_S`), all five sessions ESTABLISHED, and no host-stack packet lost since the sessions came up by any of `drop queue-full`, `drop graph-queue-full`, `drop refused`, `drop no-dataplane`, `drop no-table` and `send-errors`; each step prints its convergence time and both queues' high-water marks. Over the run: `sent` and `injected` both grew, `inject packets` grew more than `inject batches` (packets share commands), the daemon's log has five `Peer Up`, no `Peer Down` and no failed write. A drop counter that is not printed counts as zero only in an answer of `show counters` that holds `host-stack enqueued`. Needs bird2 and the bonding driver (skips otherwise) |
| 577 | stateful-output-admission | when a connection is established: after a packet of it, in either direction, has passed the forwarding filters, not because an input has tracked it. With `system flows` on and output filters on both sides (established only towards the inside, new and established towards the outside): datagrams, a ping and a TCP connection from outside do not arrive and match nothing as established; the inside's datagram arrives and is new at the output, its answer arrives and is established, the next is established both ways; on fixed ports the outside speaks first and is refused, and the inside then opens the same tuple and gets its answer. The fixed-port sequence again for 64 conversations on four AF_XDP workers, exact counts, and at least two workers busy. A port forward through an inside output filter that permits new connections to the published port only, with an established-only outside: the published server answers, the other forward and a connection the inside opens are refused. `config validate` and the log name that other forward, its internal address and the filter, and not the published one. An inside output filter that permits `state invalid`: a bare ACK from outside is let through and a connection from the same port is still refused. Input filters only, the pattern of the documentation. `show flows` has the refused datagram as observed, the request as admitted and the connection of the bare ACK as picked up |
| 579 | peer-memory-gone | a memif or vhost-user peer empties the file behind its shared memory while traffic runs in it. The router loses that peer and nothing else. For m0 (memif) and then vm0 (vhost-user), with a ping every 20 ms between two veth hosts the whole time: a peer connects, answers ping and sends UDP to a host; it truncates its memory with frames in the rings and holds its end of the connection open. The daemon is the same process with no panic, the ping has no gap, the link goes down once with one line in the log, the interface's peer memory faults read 1 in the API, in `show interfaces` and in the metrics while the other interface's do not change, and a new peer connects and passes traffic. In a binary with the dpdk driver (E2E_TAGS=dpdk) the daemon has EAL running and a net_af_packet vdev as well, which goes on answering |
| 580 | bgp-hard-clear | `clear bgp neighbor` ends the session a neighbor has, whatever its state. Three eBGP neighbors: BIRD A and BIRD B directly connected, FRR F one router away without ebgp-multihop. A established and cleared: its route leaves the RIB and pings to its prefix stop, A is sent Cease, Administrative Reset with the reason, and a second OPEN, the session and the pings are back by themselves within 45 s (gobgp waits 30 s after a reset); a ping to B's prefix loses nothing meanwhile and BIRD B's session is the one from the start. F: Teraplane waits in OPENSENT for an OPEN whose TTL ran out on the way; ebgp-multihop added on F and the neighbor cleared, the session is up and F's prefix answers pings within 10 s. Needs bird2 and FRR (skips otherwise) |
| 581 | bgp-live-addresses | BGP on addresses that come, move and go with no restart of the daemon: FRR peer P1 is up from the start with a client pinging through it, and to the end has had one session. A second interface with BIRD peer P2 added by a commit (P2 passive, then answering no dial, so Teraplane dials and then accepts); an address and peer in another table and an IPv6 pair added without a port restart; a secondary address made P2's `local-address` (the source P2 sees, and the old one accepts nothing on port 179); the other table's interface renumbered with its bgp stanza as it was (the route withdrawn within 3 s, the old address refuses, the session up from the new one); a commit whose port restart fails (sessions and listeners as before); the address P2 accepts taken away and put back while the interface has another (P2 is back from it, and the commit and `show bgp neighbor` say which one a restart would choose); P2 changed to accept only that other one, and up from it by itself; P2 removed, added with `commit -confirm` and rolled back by the timer. Every peer accepts one address of Teraplane only. Needs bird2 and FRR (skips otherwise) |
| 582 | dpdk-virtio-send-ring | a `driver dpdk` port on virtio (net_virtio_user over vhost-net, with the send ring of 1024 that Teraplane uses) goes on sending after a burst has filled its ring. This driver gives sent buffers back only when it is offered more packets. Of each of three UDP bursts faster than vhost-net takes them, at least ten rings full arrive, and then at least 990 of 1000 pings to the host behind the port are answered, and the port reports no failed queue. Needs `E2E_TAGS=dpdk` and /dev/vhost-net (SKIP otherwise) |
| 583 | qinq-routed | routed units behind two tags: `service-vlan 100 { vlan 20 { ... } }` (802.1ad service tag, 802.1Q customer tag) and `service-vlan 300 { protocol 802.1q; ... }` (0x8100 then 0x8100) on an afpacket port, against a peer that tags both ways. IPv4 and IPv6 ping and traceroute both ways with the two tags, in order, on the wire; a plain `vlan 100` beside `service-vlan 100`, either one deleted or deactivated under a continuous ping of the other with no packet lost; ARP isolation between 100.20, 100.30, 200.20 and between the two protocols; the netdev raised from 1500 to 1508 at the first live pair and back to 1500 when the daemon stops, a DF ping of 1472 bytes crossing and 1473 answered with frag-needed, for both protocols; 6 MB of TCP both ways with offloads on, the same bytes at the far end; a pair added, moved, deactivated, activated and deleted live, a commit-confirm rolled back, a `vlan` inside a pair refused, `vlan 300` beside an 802.1q `service-vlan 300` refused with the reason; a `protocol` change that reopens the port and brings the pairs back; a DHCP lease on a pair, released with it; VRRP advertisements behind two tags and the virtual address answering; an FRR BGP session and a BFD session over a pair, BFD down within a second of a cut; 10000 hostile frames of each protocol and no panic; a bond of two veth behind a Linux bridge with a service-vlan of each protocol, a pair of each added and taken away live. The DHCP and BGP/BFD parts are skipped without dnsmasq or FRR (zebra, bgpd, bfdd); the rest needs scapy |
| 584 | qinq-afxdp | routed units behind two tags (802.1ad and 802.1q service-vlans) on `driver afxdp`, in native XDP with one and with two queues and in generic XDP, the mode read from `ip link`: the first pair is announced as a port restart and its reason, the netdev goes to 1508, `rx-vlan-hw-parse` and `rx-vlan-stag-hw-parse` are turned off and given back at stop, a neighbouring port is left alone; ping v4 and v6 with the two tags on the wire, DF 1472 crossing and 1473 answered frag-needed, bulk TCP intact; a second pair of the other protocol with no restart and no packet lost; forged and cut frames of both kinds; a bond of two afxdp members and a bond of afxdp and afpacket members behind a Linux bridge. A veth does not strip tags in hardware: it shows the offloads are switched, not that a card would have stripped; the native part is skipped when the veth falls back to generic XDP; needs scapy |
| 366 | cgnat-pool-subscribers | carrier-grade NAT end to end: a `pool` of public addresses expands correctly (a /29 gives all 8: a routed pool prefix has no broadcast domain), a `cgnat` rule translates subscribers behind it, paired pooling keeps each subscriber on ONE external address, and the per-subscriber limits bind the offender without touching its neighbours — with the refusal COUNTED, because a limit enforced silently is an outage nobody can explain. Also drives `show nat subscribers` and `show nat errors`. The pool is ROUTED to the router, not on-link: the dataplane does not answer ARP for addresses no interface owns, which is what a real allocation looks like anyway |
| 373 | cgnat-pcp-map | Port Control Protocol (RFC 6887) MAP against the CGNAT, driven by the `test/pcp/pcpc` client from the subscriber: ANNOUNCE answers the epoch, MAP grants the suggested port from the subscriber's paired pool address with the lifetime clamped to the configured range, and the mapping WORKS both ways (an unsolicited WAN packet lands on the subscriber, pcap-proven; the subscriber's own socket leaves on the same external port). Refresh keeps the port, a wrong nonce is NOT_AUTHORIZED, lifetime 0 deletes and a never-used port stops admitting inbound, a pcp-only commit keeps the leases, the pinned port counts against the cgnat port quota, `show nat pcp [statistics]` and `clear nat pcp` drive the operator surface (`-inside` with `-all` is refused), removing the pcp block releases every lease and the port it pinned and adding it back serves again. Found the boot-order defect where the first snapshot had no interface roles and every request before the first commit was dropped as not-inside |
| 374 | cgnat-pcp-peer-announce | PEER adopts the external port a live outbound flow already uses (counted as adopted, not created) and the pin outlives the idle sweep that would have reaped the mapping; PEER with no prior traffic creates one; the ANNOUNCE epoch advances with wall time and restarts after `clear nat sessions -all`, which also drops the leases. The section 8.2 wire refusals from raw frames: unknown opcode UNSUPP_OPCODE, FILTER option UNSUPP_OPTION, version 1 UNSUPP_VERSION, unknown mandatory option refused, unknown optional option ignored, truncated MAP body MALFORMED_REQUEST, truncated header and R-bit packets dropped silently and counted |
| 375 | cgnat-pcp-policy | the PCP security controls, each driven to its refusal and each refusal counted: a request from the WAN side is never answered (not-inside), a spoofed Client IP is ADDRESS_MISMATCH, an inside host outside every cgnat rule is dropped (not-subscriber), THIRD_PARTY is UNSUPP_OPTION until `third-party` is committed and then confined to the requester's own rule (a non-subscriber target is dropped, naming oneself is MALFORMED_REQUEST, naming the gateway or the subnet broadcast is NOT_AUTHORIZED and counted local-target), `filter pcp-policy` refuses tcp/25 with NOT_AUTHORIZED and the 1800 s long error lifetime while granting tcp/8080, `max-mappings-per-subscriber` and the cgnat `max-ports-per-subscriber` both answer USER_EX_QUOTA, PREFER_FAILURE turns a taken port into CANNOT_PROVIDE_EXTERNAL, a 40-request burst is rate-limited and counted, a commit adding `filtering address-dependent` to the rule is refused while pcp is configured; then under `mode deterministic` the granted port is inside the subscriber's arithmetic block (`show nat reverse` attributes it) and under `port-block-size` it shares the block the subscriber's traffic uses |
| 376 | cgnat-pcp-vrf | PCP behind two overlapping VPCs (same subnet, same gateway address, a subscriber on the same address in each VRF, one shared CGNAT pool): each VPC's subscriber is answered in its own VPC and VPC B's reply is never seen on VPC A's link (the reply is injected with the request's arrival interface, not resolved from the gateway address), the two leases share an (address, port) key and differ by table, the WAN reaches the right VPC through its mapping, and `clear nat pcp -inside <ip>` clears both VPCs' leases for that address |

## QA findings (bugs this suite caught, fixed in-tree)

- **static-nat masqueraded router-local traffic** — a 1:1-mapped host could not
  reach its own gateway (nat.go local-dst exclusion, mirroring the masquerade fix).
- **IPv6 ND was deaf on a BVI** — the BVI answered ARP but not Neighbor
  Solicitation, so IPv6 routing through any IRB failed (nd.go / nodes.go).
- **show route printed the wrong egress for a next-table leak** — the explain path
  treated the leak sentinel as an adjacency; now it follows the leak (mgmt.go).
- **three IPv6-on-BVI egress bugs** (inter-vlan-irb) — routed/local IPv6 out a BVI
  leaked to a raw port instead of bridging into its domain: ip6-local echo reply had
  no isBVI arc, ip6-rewrite had no BVI arc (rewriteArc guarded `!a.V6`), and
  resolveAdjacency6 sourced from the port MAC not the BVI MAC. Only surfaced with a
  second bridge domain.
- **config-plane loopback routing did not forward** (loopback-vrf) — a loopback pair's
  peer neighbor was never auto-installed, so a route via the peer address stalled on
  ARP; the runner now resolves the peer to its MAC.
- **VXLAN broadcast storm in a 3+ VTEP mesh** (vxlan-multi-vtep) — BUM head-end
  replication only excluded the ingress tunnel, so a frame from one remote VTEP was
  re-flooded to the others; split-horizon now excludes every overlay member for
  overlay-sourced BUM traffic (l2.go).
- **removing a shared-subnet address dropped the whole subnet** (iface-lifecycle) —
  deleting one interface address unconditionally retired the connected route even when
  another address on the same interface still occupied it: the RIB kept the route but
  the FIB went no-route. RemoveInterfaceAddr now keeps the connected route while any
  remaining address shares the subnet (lifecycle.go).
- **ECMP route added via the API collapsed to one next-hop** (ecmp-path-add) — the
  commit-diff apply path rebuilt the RIB entry from the change's primary next-hop alone,
  dropping NextHops/Weights, so a multipath route added imperatively (route API / candidate
  edit) installed only its first path (config-file boot was unaffected). applyChange now
  reads the full route from the effective config (engine.go).
- **tunnel-ingress TTL expiry dropped silently** (tunnel-ttl) — routing into a GRE tunnel
  decrements the inner TTL but on expiry dropped without the ICMP Time Exceeded ordinary
  routing sends (RFC 1812), breaking traceroute through a tunnel. The midchain encap path
  now emits Time Exceeded (v4 + v6) to the inner sender (nodes.go / packet6.go).
- **RFC 1858 tiny-fragment tcp-flags evasion** (tiny-fragment-evasion 176/178) — a stateless
  `tcp-flags` deny (e.g. block inbound SYN) read the flags byte at offset 13 of the first
  fragment, but a first fragment can legally be as short as 8 bytes (ports + seq only), placing
  the flags in a *later* fragment. Such a fragment matched no flags and slipped past the filter
  on default-permit (fail-open) on **both v4 and v6**. Now `aclEval`/`aclEval6` **fail closed**:
  a TCP first fragment too short to hold the flags is dropped (counter `tiny-fragment`,
  `ErrTinyFragment`), so the flags-based term cannot be bypassed by fragmentation. Go
  regressions: `TestACLTinyFragmentSynEvasionFailsClosed` (v4) and the v6 chain in acl6_test.go.
- **static ARP/ND cache poisoning** (arp-static-poisoning 177 / nd-static-poisoning 192) — a
  statically-configured neighbor's MAC was overwritable by a dynamically-learned update, so a
  spoofed gratuitous ARP or unsolicited Neighbor Advertisement could redirect a pinned next-hop.
  `neighborUpdate`/`neighbor6Update` now treat a `NeighborStatic` entry as **immune** to any
  non-static update (the operator's pinning wins); dynamic learning of *new* neighbors is
  unaffected. Go regression: `TestStaticNeighborImmuneToSpoof` (neighbor_test.go).
- **NAT emitted a computed-zero UDP checksum as 0x0000** (nat-udp-checksum-integrity 202) — a
  masqueraded/PAT'd UDP datagram whose recomputed checksum folded to zero was written as
  `0x0000`, which per RFC 768 means "no checksum" and disables the receiver's verification of
  that datagram. `natRewrite` now clamps a computed zero to all-ones (`0xFFFF`); a genuine
  no-checksum datagram (field already 0) still passes through untouched (nat.go). Go regression:
  `TestNATRewriteUDPComputedZeroChecksumBecomesAllOnes`.
- **ICMP errors were generated where RFC 1812 forbids** (icmp-error-suppression 203) — teraplane
  would emit a Time Exceeded / Frag Needed / admin-prohibited in reply to another ICMP error, for
  a non-first fragment (whose quote carries no L4 header), or toward a non-unicast source. The
  choke points `emitICMPError4`/`emitICMPError6` now suppress all three per RFC 1812 §4.3.2.7 /
  RFC 4443 §2.4; ordinary traffic (incl. ICMP-echo traceroute) is unaffected (icmp.go). Go
  regressions: `TestICMPErrorSuppressed4` / `…6`.
- **live GRE key rotation didn't reach the dataplane** (gre-key-rotation 223) — rotating a GRE
  tunnel's key (or sequence) via commit updated `show tunnels` and the config store but left the
  dataplane encapsulating with the OLD key: a silent, security-relevant rotation failure. Two
  causes, both fixed: the config diff summarized a tunnel by source/destination only (so a
  key-only change produced an empty diff and no reconcile), and the live `SetGRE` reconcile
  skipped any already-existing tunnel. `greSummary` now includes key+sequence, and `SetGRE`
  rebuilds a tunnel whose encap options changed (diff.go / runner.go). Go regressions:
  `TestDiffDetectsGREKeyChange`, `TestSetGRERekey`.
- **a RIB agent route with an unspecified next-hop was accepted** (rib-malformed-input 230) — the
  next-hop validation only checked `IsValid()`, and the unspecified address (`0.0.0.0` / `::`) is
  "valid". Left accepted, it recursively resolved down to a covering route (e.g. the default), so
  `rib add s 172.16.0.0/12 0.0.0.0` on a box with a default route silently forwarded the whole /12
  via the default gateway — masking operator error and clashing with the BGP `0.0.0.0` = next-hop-self
  convention. `EphemeralApply` now rejects an unspecified next-hop like any other invalid one
  (ephemeral.go). Go regression: `TestEphemeralRejectsUnspecifiedNextHop`.
- **a GRE tunnel's `mtu` never reached the dataplane** (jumbo-pmtud 442) — the tunnel block
  accepted `mtu` and the interface stayed at the default, so a 9000-byte inner packet over a
  9216 underlay drew Frag Needed 1500 (runner.go).
- **a BVI ignored its unit's `mtu`** (jumbo-bridge-vxlan 443) — the bridge domain's `mtu`
  applied to the members and not to the BVI, so a routed jumbo entering through the BVI was
  refused at 1500 (runner.go). Go regressions: `TestGRETunnelMTUApplied`,
  `TestIRBUnitMTUApplied`.
- **injected LCP frames were not counted on the port** (jumbo-lcp-punt 445) — `TxRaw` sent the
  kernel's frame and counted nothing, so a port whose only traffic was the router's own showed
  `tx=0` (lcp.go). Go regression: `TestTxRawAccountsOnThePort`.
- **a live `set mtu` left the kernel netdev where it was** (jumbo-live-commit 446, jumbo-bond
  448) — the open raised the afpacket/afxdp netdev's MTU and the live commit did not, so a port
  raised to 9000 live took nothing larger than 1500 off the wire; the same for a bond, whose
  raise must land on every member netdev (runner.go `SetMTU`, netdevmtu.go). Go regression:
  `TestSetMTURaisesTheNetdev`.
- **a GSO super-frame was passed to a netdev that could not segment it** (jumbo-gso-pass 447)
  — the passthrough decision asked only whether the egress accepted super-frames, not whether the
  netdev's TSO covered the type (or the egress MTU held the segments); the qdisc-bypass transmit
  drops what the netdev cannot cut, silently. The pass mask is now per type, read from ethtool
  at open, and the egress MTU is a term (interface.go, runner/gsocap.go). Go regression:
  `TestGSOHookCapabilityPerType`, `TestGSOHookCapableEgressSegmentsWhenMTUSmaller`.
- **the router's own ICMP errors for a CGNAT flow went to the pool address** (jumbo-nat-acl-dpi
  449) — nat44 runs before ip4-lookup, so Frag Needed / Time Exceeded raised at egress were built
  for the translated packet: PMTUD hung on the first large packet through CGNAT and traceroute
  showed nothing at this hop. `emitICMPError4` now applies the RFC 5508 reverse translation
  (icmp.go). Go regression: `TestRFC5508_RouterOwnErrorReachesTheInsideHost`.
- **and the same in the return direction** (449, found by `rig-tests/ec2-jumbo.sh mixed` on a
  9001-byte ENA next to a 1500-byte veth) — a reply from outside has its destination restored
  before the inside egress refuses it, so the Frag Needed quoted the private address and port;
  the remote kernel matched it to nothing and never learned the path MTU. `emitICMPError4` now
  applies the outbound translation when the ingress port is nat outside. Go regression:
  `TestRFC5508_RouterOwnErrorReachesTheRemoteHost`; the lab's 1500-behind-9000 return probe.

A harness bug was also fixed: `expect_show` piped `rc … | grep -q`, whose first-match pipe
close SIGPIPE'd teractl mid-write of a large (>48-term) ACL and truncated the stream, so
a present pattern read as absent; it now captures the output first, then greps
(lib/common.sh). The Makefile also bounds each scenario with a hard timeout so one hung
test cannot wedge the serial run.

Round 5 (scenarios 101-125) surfaced no new product bugs — the newer/lower-level areas
proved clean — but it pinned three **documented boundaries** as regression tests, so a
future change that silently alters them is caught: NAT hairpin/reflection is not implemented
and fails safely (119); a broad masquerade also NATs inter-inside (LAN<->DMZ) traffic because
NAT runs pre-routing at the ingress inside interface, not egress-scoped (121, per
docs/DESIGN-NAT.md); and teraplane does no implicit source validation, so martian/spoofed sources
are forwarded unless an anti-spoof ACL is configured (124).

Round 6 (scenarios 126-150) went after malformed-packet handling, ICMP-generation
correctness, IPv6 extension headers, DSCP/PCP, L2/VLAN depth, and crash recovery — driven by
a coverage-gap audit of the dataplane. It surfaced two IPv6-classification findings, **both now
fixed in-tree** (the extension-header evasion 134 and the v4/v6 `fragment` mismatch 146):
(a) a deep IPv6 extension-header chain that couldn't be L4-classified used to **evade a port-based
ACL** on default-permit (134, RFC 7112 territory) — **now fixed in-tree:** `ipv6L4` reports a
`malformed` chain and `aclEval6` **fails closed** (drops it, counter `ipv6-hdr-chain`) instead of
forwarding; ESP/AH/fragments and within-bound chains are unaffected; scenario 134 asserts the
corrected behavior and there are Go regressions (`TestACLv6DeepChainFailsClosed`,
`TestACLv6ESPNotFailedClosed`); (b) `fragment yes` semantics **differed between v4 and v6** — v4 matched the initial
fragment (MF bit) too, v6 matched only non-initial fragments (146). **(b) is now fixed in-tree:**
`ipv6L4` reports a `fragmented` flag and `aclEval6` keys on it, so v6 `fragment yes` matches the
initial fragment too (atomic fragments stay non-fragments on both families); scenario 146 asserts
the corrected behavior and there are Go regressions (`TestACLv6FragmentMatchesFirstAndLater`,
`TestACLv6FirstFragmentStillPortClassifiable`). A third item first *looked*
like an IPv6-on-multi-VLAN-NAT product bug (the capstone's v6 leg wouldn't come up), but the
investigation traced it to a **harness bug in scenario 150 itself**: the topology spec was
`:`-delimited while the IPv6 prefix contains colons, so `cut -d:` handed the customer
`2001::10` with gateway `2001::1` — addresses teraplane never configured. Fixed the delimiter to
`/`; the v6 leg now passes with a plain `expect_ping6`. teraplane's IPv6-on-nat-inside-VLAN-subif
path is fine. Every timing-sensitive round-6 scenario was repeat-run to confirm determinism
before commit, and this dissolved "finding" is the reminder to isolate before blaming the
product.

Round 7 (scenarios 151-175) targeted corner cases and weird inputs, driven by a source-level
survey of behaviors we had never exercised. No new product bugs; instead it pinned a set of
**documented boundaries** as regression tests: no proxy-ARP (151); IPv6 DAD is defended but
RA/RS are not implemented (152/153); the forwarding plane does not validate the L4 checksum, so
even an illegal IPv6 checksum-0 UDP is forwarded (154); a routing loop is bounded by the TTL and
rate-limited ICMP (161); there is no spanning tree, only hairpin drop, so external L2 loops are
the operator's problem (162); static ECMP has no health-check and blackholes ~1/N of flows when a
member is dead (170); a self-referential tunnel is bounded by encap headroom + inner TTL (165).
It also confirmed a batch of safe-failure and robustness properties (route-to-self, unreachable
tunnel dest, delete-under-traffic, ARP flood, a multi-vector siege capstone). Two of the initial
red results were, once again, **bugs in the tests, not the product**: scenario 163 used
off-by-one address arithmetic (`10.50.0.1$i` with `i` from 1, so h1 was `.11` not `.10`, and
"h1 -> h2" was h1 pinging itself), and scenario 170's mitigation used `set ... next-hop` which
*appends* to an ECMP route rather than replacing it (delete-then-readd was needed). Both were
found by isolating the failure before blaming teraplane. Every timing-sensitive round-7 scenario was
repeat-run before commit.

Round 8 (scenarios 176-200) deliberately went bug-hunting through the canon of classic 1990s/2000s
network attacks (teardrop, LAND, ping-of-death, WinNuke, smurf/fraggle, CAM exhaustion, tiny-fragment
evasion, ICMP redirect, VLAN hopping, port scans, bogon spoofing) to see which the forwarding plane
mishandled. It found **two real bugs**, both fixed in-tree with Go regressions and wire scenarios: the
**RFC 1858 tiny-fragment tcp-flags evasion** (fail-open on a fragmented first segment, on both v4 and
v6 - now failed closed) and **static ARP/ND cache poisoning** (a pinned neighbor was overwritable by a
spoofed gratuitous ARP / unsolicited NA - now immune). The remaining classics turned out to be handled
correctly by construction (no reassembly defeats teardrop and ping-of-death; no redirect-route install
ignores ICMP redirects; a stateless flood has no half-open table to exhaust; the fixed learning table
bounds CAM/MAC floods) and are pinned as boundary regressions. Two scenarios (199 old-school-siege, 200
hardened-edge-finale) exercise both fixes plus the classic defenses together under a sustained concurrent
barrage while a legitimate flow keeps running. Every timing-sensitive round-8 scenario was repeat-run
(3x) to confirm determinism before commit.

Round 9 (scenarios 201-225) went after **packet-transformation correctness** - the places a forwarding
plane rewrites bytes and can get it subtly wrong - plus stateful lifecycle and protocol corner cases. A
source-level audit of NAT-of-fragments, checksum recomputation, and ICMP-error construction drove it, and
it found **three real bugs**, all fixed in-tree with Go regressions and wire scenarios: the **NAT UDP
computed-zero checksum** (0x0000 vs 0xFFFF, RFC 768), the **missing RFC 1812 ICMP-error suppression**
(replies to ICMP errors / non-first fragments / non-unicast sources), and **live GRE key rotation not
reaching the dataplane** (empty diff + a reconcile that skipped existing tunnels). It also confirmed a
large batch of correctness properties as regressions - static-NAT fragment handling, ECN/ToS and TCP-
option transparency, weighted-ECMP and consistent-hash member-add, L2 flood containment, IPv6 RH0/HbH
transit, candidate isolation and idempotent re-commit - and pinned two documented boundaries (stateless
PAT can't demux a fragmented reply; a multicast destination follows the ordinary FIB, there is no
dedicated multicast filter). As in earlier rounds, several first-draft "bugs" dissolved under isolation
and were **test artifacts, not product bugs**: an RH0 packet that appeared to be dropped was a BPF-filter
limitation (`udp port N` does not match through an IPv6 extension-header chain - capture broadly on `ip6`
and grep addresses); a "truncated" jumbo UDP was tcpdump decoding port 7000 as the AFS/rx protocol; and a
commit-confirmed "data path still up" flake was `expect_noping`'s 5x retry loop outliving a short confirm
window and catching the post-rollback recovery. Every timing-sensitive round-9 scenario was repeat-run
(3x) before commit.

Round 10 (scenarios 226-250) hardened the **RIB agent API** - the BGP/OSPF-bridge interface where an
external, untrusted speaker registers as a route source and injects/withdraws routes with an
administrative distance and a TTL lease. It is external input, so the emphasis was making it *solid*. A
source-level audit (H1-H6 across the RIB reconciler) found the big properties correct - distance selection
and promotion-on-withdraw, TTL dead-source cleanup, flush isolation, and recursive resolution all hold,
and the earlier ECMP-collapse bug stays fixed - and surfaced one real validation gap, now fixed: an
**unspecified next-hop** (`0.0.0.0` / `::`) was accepted and silently resolved via the default gateway.
The scenarios cover the full lifecycle (inject/withdraw/flush, distance failover, static-vs-dynamic
precedence, TTL leases, recursive and cross-source recursive resolution, VRF injection, dual-stack,
metric tiebreak) and the hardening surface an untrusted agent exposes: malformed-input rejection, a
sustained hostile-input soak (malformed + churn + register spam with a legit flow undisturbed),
infrastructure-route protection (an agent cannot hijack a connected subnet or the router's own address),
flap convergence, request-body bounds (a >1 MB push is rejected, no OOM), and NAT over a dynamic route.
Two capstones (237, 250) run a dual-homed dynamic edge through failover under load and a full hostile
siege. As before, isolation kept test artifacts out of the findings - a "zero next-hop is nice, keep it"
question was resolved by weighing the footgun (masks empty-variable/typo bugs, clashes with BGP
next-hop-self semantics) against the feature framing, and a flaky API-responsiveness threshold was caught
by repeat-running before commit.

Each fixed bug has an in-tree regression test alongside the datapath change.

## Layout

```
lib/common.sh     the harness: preflight, build, topology helpers, start_teraplane,
                  and assertions (expect_ping[6], expect_tcp_open/refused,
                  expect_http, capture/pcap_has, expect_show, expect_reject_config, ...)
NN-name/run.sh    one scenario; sources lib/common.sh, sets a short tag T, builds
                  a topology, writes a teraplane.conf heredoc, asserts, calls finish
NN-name/*.py      scapy helpers for scenarios that craft specific packets
Makefile          runner
```

## Adding a test

Copy an existing folder, pick the next number and a fresh two-letter-ish tag `T`
(used to prefix netns/veth names — keep interface names <= 15 chars), write the
topology + config + assertions, and end with `finish`. It is picked up by `make`
automatically.

A scenario that reaches `finish` having asserted **nothing** is reported as a
failure, not a pass — so a setup step that silently no-ops cannot come back green.

### Waiting: `wait_for`, not `sleep`

Most flakiness in this suite comes from fixed sleeps. A `sleep` is a bet that an
operation completes within a hardcoded window; on a loaded box the bet loses, and
it loses *silently*, surfacing as a confusing assertion failure further down.

Split waits into two kinds and treat them differently:

**Something is expected to happen** — poll for it:

```bash
_route_gone() { ! rc "$SOCK" show config 2>/dev/null | grep -q "ingress-acl lockout"; }
wait_for 30 _route_gone            # returns as soon as it holds; 1 on timeout
info "observed after ${WAIT_ELAPSED_MS}ms"
expect_noshow "the ACL was rolled back" "$SOCK" "ingress-acl lockout" -- show config
```

`wait_for <timeout> <cmd...>` asserts nothing on its own — follow it with a
normal `expect_*` so a real failure is still attributed to the right assertion.
`expect_eventually "<desc>" <timeout> <cmd...>` is the asserting form, and
reports how long the condition actually took. Pick a timeout several times the
sleep it replaces: it is a failure bound, not an expected duration, so being
generous costs nothing on a healthy run. Shell functions work as the predicate.

**Something must NOT happen** — keep the sleep. Absence can only be established
by letting the window elapse; there is no condition to poll for. Say so in a
comment, or someone will "optimize" it into a `wait_for` that asserts nothing:

```bash
# NEGATIVE wait: proves the dead-man's switch does NOT fire after a confirm.
# Do not convert to wait_for.
sleep 6
```

Use `make repeat N=5 ONLY="<scenario>"` to find which sleeps actually need
converting, rather than converting all of them on principle.

## Notes / gotchas baked into the harness

- veth offload is disabled on both ends (`ethtool -K tx off rx off`) — otherwise
  afpacket sees frames with bad checksums.
- `rp_filter=0` and `lo up` in every host namespace.
- teraplane runs with `-state-dir ""` (no rollback ring — ephemeral).
- HTTP servers are raw-socket listeners, not `python -m http.server` (which hangs
  on `getfqdn` in a resolver-less namespace).
- Pings retry a few times to absorb the first-packet ARP/ND resolution drop.
