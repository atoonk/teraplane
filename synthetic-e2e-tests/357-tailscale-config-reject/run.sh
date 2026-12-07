#!/usr/bin/env bash
# 357 — the tailscale configuration battery: every way an operator can get a
# `driver tailscale` block wrong must be refused AT BOOT with a message naming
# the mistake, and the two valid shapes (alongside afpacket; alongside a
# multi-queue NIC) must boot. Runs everywhere: no tailnet, no auth key, no
# internet — this is the shipped binary's validation, not the tunnel.
source "$(dirname "$0")/../lib/common.sh"
T=e357

section "Topology (dummy netdevs for the interfaces the configs reference)"
ip link del ${T}a 2>/dev/null; ip link add ${T}a type dummy && ip link set ${T}a up && _LINK+=("${T}a")
KEY="$RUNDIR/$T.authkey"; echo "tskey-auth-not-a-real-key" >"$KEY"; chmod 0600 "$KEY"

hdr() { cat <<EOF
system { hostname $T; }
routing { table main { } }
EOF
}

section "malformed tailscale configs are rejected with the reason"
{ hdr; echo 'interfaces { ts0 { driver tailscale; tailscale { hostname x; } address 10.9.9.1/24; } }'; } >"$RUNDIR/addr.conf"
expect_reject_config "an address on a tailscale interface is rejected (the tailnet assigns it)" "$RUNDIR/addr.conf" "takes no address|tailnet assigns"

{ hdr; echo 'interfaces { ts0 { driver tailscale; } }'; } >"$RUNDIR/noblock.conf"
expect_reject_config "driver tailscale without a tailscale block is rejected" "$RUNDIR/noblock.conf" "requires a tailscale"

{ hdr; echo 'interfaces { ts0 { driver afpacket; tailscale { hostname x; } } }'; } >"$RUNDIR/wrongdrv.conf"
expect_reject_config "a tailscale block on another driver is rejected" "$RUNDIR/wrongdrv.conf" "requires driver tailscale"

{ hdr; echo 'interfaces { ts0 { driver tailscale; mac 02:00:00:00:00:01; tailscale { hostname x; } } }'; } >"$RUNDIR/mac.conf"
expect_reject_config "a mac on a tailscale interface is rejected" "$RUNDIR/mac.conf" "no bridge, subinterfaces, mac"

{ hdr; echo 'interfaces { ts0 { driver tailscale; tailscale { ephemeral; state-dir /tmp/x; auth-key-file '"$KEY"'; } } }'; } >"$RUNDIR/ephstate.conf"
expect_reject_config "ephemeral plus state-dir is rejected" "$RUNDIR/ephstate.conf" "ephemeral keeps state in memory"

{ hdr; echo 'interfaces { ts0 { driver tailscale; tailscale { ephemeral; } } }'; } >"$RUNDIR/ephnokey.conf"
expect_reject_config "ephemeral without auth-key-file is rejected" "$RUNDIR/ephnokey.conf" "ephemeral requires auth-key-file"

{ hdr; echo 'interfaces { ts0 { driver tailscale; tailscale { login-server not-a-url; } } }'; } >"$RUNDIR/badurl.conf"
expect_reject_config "a non-URL login-server is rejected" "$RUNDIR/badurl.conf" "must be an http"

{ hdr; echo 'interfaces { ts0 { driver tailscale; tailscale { transport dataplane; transport-address 192.0.2.1; } } }'; } >"$RUNDIR/noport.conf"
expect_reject_config "transport dataplane without a fixed port is rejected" "$RUNDIR/noport.conf" "requires a fixed port"

{ hdr; echo 'interfaces { ts0 { driver tailscale; tailscale { transport dataplane; port 41999; } } }'; } >"$RUNDIR/notaddr.conf"
expect_reject_config "transport dataplane without transport-address is rejected" "$RUNDIR/notaddr.conf" "requires transport-address"

{ hdr; echo 'interfaces { ts0 { driver tailscale; linux-cp on; tailscale { hostname x; } } }'; } >"$RUNDIR/lcp.conf"
expect_reject_config "linux-cp on a tailscale interface is rejected with the workaround" "$RUNDIR/lcp.conf" "no Ethernet layer"

section "the valid shapes still boot (rejections are specific, not blanket)"
cat >"$RUNDIR/ok.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.57.0.1/24; }
    ts0 { driver tailscale; tailscale { hostname $T; login-server http://127.0.0.1:1; ephemeral; auth-key-file $KEY; } }
}
routing { table main { } }
EOF
expect_accept_config "tailscale next to an afpacket interface boots" "$RUNDIR/ok.conf"

cat >"$RUNDIR/okonly.conf" <<EOF
system { hostname $T; }
interfaces {
    ts0 { driver tailscale; tailscale { hostname $T; login-server http://127.0.0.1:1; ephemeral; auth-key-file $KEY; } }
}
routing { table main { } }
EOF
expect_accept_config "a tailscale-ONLY config boots (no physical interface at all)" "$RUNDIR/okonly.conf"
finish
