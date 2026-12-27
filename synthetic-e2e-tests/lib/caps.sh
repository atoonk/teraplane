#!/usr/bin/env bash
# Captures that have everything that arrived. Sourced after common.sh. both_caps
# and end_caps are for the labs with two upstreams, $T-a and $T-b, and one
# destination behind both (410, 414); 418 counts flows, not packets.

# wire_cap <ns> <file> <filter> : a background capture on the namespace's eth0,
# listening when this returns. Its pid is in WCAP. A packet is in the file as
# soon as tcpdump has it (-U), and tcpdump has it as soon as it arrives
# (--immediate-mode): by default the kernel holds packets back for up to a
# second, and a capture stopped before that is short of the last ones.
wire_cap() {
	ip netns exec "$1" tcpdump --immediate-mode -U -ln -i eth0 -w "$2" "$3" >/dev/null 2>"$2.stderr" & WCAP=$!
	_PIDS+=($WCAP)
	wait_for 10 grep -q "listening on" "$2.stderr" || info "the capture in $1 never said it was listening"
}
# both_caps <file-suffix> : start a capture on both upstreams
both_caps() {
	CAPA="$RUNDIR/a$1.pcap"; CAPB="$RUNDIR/b$1.pcap"
	wire_cap $T-a "$CAPA" "ip and dst net 203.0.113.0/24"; QA=$WCAP
	wire_cap $T-b "$CAPB" "ip and dst net 203.0.113.0/24"; QB=$WCAP
}
pkts() { tcpdump -nr "$1" 2>/dev/null | grep -c "203\.0\.113\.5"; }
seen() { [ $(($(pkts "$CAPA") + $(pkts "$CAPB"))) -ge "$1" ]; }
# end_caps <packets> : stop the captures when they hold that many between them,
# or after 5 s. The moment more is for a packet too many. NA and NB are how
# many each upstream got.
end_caps() {
	wait_for 5 seen "$1"; sleep 0.2
	kill $QA $QB 2>/dev/null; wait $QA $QB 2>/dev/null
	NA=$(pkts "$CAPA"); NB=$(pkts "$CAPB")
}
