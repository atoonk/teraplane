#!/usr/bin/env python3
"""Generate the per-run configs for the forwarding-throughput suite.

Usage:
  gen-config.py teraplane <feature> <queues> <cores_csv> <ash2mac> <ash3mac> <ash1mac>
  gen-config.py vpp  <worker_cores_csv>

teraplane features: baseline | snat | pat | acl | irb (each processes every test packet).
The traffic is 64B UDP from src 10.0.0.0/20 (4096 flows) to dst 1.0.0.0/16,
forwarded via 10.2.0.2 — router-on-a-stick on VLAN 2131.
"""
import sys


def base(nq, cores, a2, a3, extra_2131="", extra_ifaces=""):
    core_list = cores.replace(",", " ")
    return f"""interfaces {{
    eno2 {{ driver afxdp; queues {nq}; zerocopy; cores [ {core_list} ];
        vlan 2131 {{ address 10.1.0.1/16; address 10.2.0.1/16; address 10.3.0.1/16;{extra_2131} }}{extra_ifaces} }}
}}
routing {{ table main {{ route 1.0.0.0/16 {{ next-hop 10.2.0.2; }} }} neighbor 10.2.0.2 {a2}; neighbor 10.3.0.2 {a3}; }}
"""


# a dummy outside subinterface (no traffic) so NAT validation has an
# inside + outside; the router-on-a-stick path stays on VLAN 2131.
OUTSIDE = "\n        vlan 2132 { address 10.9.0.1/24; nat outside; }"


def irb(nq, cores, a2, a3, a1):
    # IRB/BVI: VLAN 2131 is BRIDGED into domain "lan"; the domain's L3 gateway
    # is the irb interface unit irb.1 (docs/DESIGN-IRB.md). The generator's
    # frames (dst-mac = ash-1's MAC = the BVI's MAC) are bridged to the BVI,
    # ROUTED (bridged->routed crossing), and forwarded out the routed egress
    # VLAN 2132 to ash-2. Exercises the BVI ingress redirect + routing on every
    # packet. (Egress is a routed subif so the route next hop resolves normally.)
    core_list = cores.replace(",", " ")
    return f"""interfaces {{
    eno2 {{ driver afxdp; queues {nq}; zerocopy; cores [ {core_list} ];
        vlan 2131 {{ bridge-domain lan; }}
        vlan 2132 {{ address 10.2.0.1/16; }} }}
    irb {{ unit 1 {{ address 10.1.0.1/16; }} }}
}}
routing {{ table main {{ route 1.0.0.0/16 {{ next-hop 10.2.0.2; }} }} neighbor 10.2.0.2 {a2}; }}
bridge-domains {{
    lan {{ l3-interface irb.1; mac {a1}; }}
}}
"""


def irbbr(nq, cores, a2, a3, a1):
    # IRB with the RETURN PATH bridged back through the gateway: VLAN 2131 is
    # bridged, the BVI (irb.1) owns the egress subnet (10.2.0.0/16), and the
    # route's next hop 10.2.0.2 resolves to the BVI itself. Every packet is
    # bridged up to the BVI, routed, then bridged back OUT the same domain via
    # bvi-output (flood to the single member) — exercises route-via-BVI + the
    # routed->bridged crossing end-to-end (docs/DESIGN-IRB.md).
    core_list = cores.replace(",", " ")
    return f"""interfaces {{
    eno2 {{ driver afxdp; queues {nq}; zerocopy; cores [ {core_list} ];
        vlan 2131 {{ bridge-domain lan; }} }}
    irb {{ unit 1 {{ address 10.2.0.1/16; }} }}
}}
routing {{ table main {{ route 1.0.0.0/16 {{ next-hop 10.2.0.2; }} }} neighbor 10.2.0.2 {a2}; }}
bridge-domains {{
    lan {{ l3-interface irb.1; mac {a1}; }}
}}
"""


def teraplane(feature, nq, cores, a2, a3, a1):
    if feature == "irb":
        return irb(nq, cores, a2, a3, a1)
    if feature == "irbbr":
        return irbbr(nq, cores, a2, a3, a1)
    if feature == "baseline":
        return base(nq, cores, a2, a3)
    if feature == "snat":
        # 4096 static 1:1 rules — every packet's private source (10.0.hi.lo,
        # matching the generator's /20) is translated to a public alias.
        rules = "\n".join(
            f"    static-nat f{i} {{ internal 10.0.{i >> 8}.{i & 255}; external 198.51.{i >> 8}.{i & 255}; }}"
            for i in range(4096))
        return base(nq, cores, a2, a3, " nat inside;", OUTSIDE) + "nat {\n" + rules + "\n}\n"
    if feature == "pat":
        # stateful PAT: the whole /20 behind one external address (a session
        # per flow — exercises the shared session table, NAT-4).
        return base(nq, cores, a2, a3, " nat inside;", OUTSIDE) + \
            "nat { masquerade m { from 10.0.0.0/20; to 198.51.0.1; } }\n"
    if feature == "acl":
        # a 50-term ingress filter the traffic scans in full (non-matching
        # sources) before the default permit — worst-case linear scan.
        terms = "\n".join(
            f"        term t{i} {{ source 198.18.{i % 254}.0/24; protocol udp; action deny; }}"
            for i in range(50))
        return base(nq, cores, a2, a3, " ingress-acl [ big ];") + \
            "acl {\n    filter big {\n        default-action permit;\n" + terms + "\n    }\n}\n"
    raise SystemExit(f"unknown teraplane feature {feature!r}")


def vpp(worker_cores):
    # isolated VPP instance (prefix vpp-teraplane) so the system vpp service is
    # untouched. main on core 0, one worker per RX queue.
    return f"""unix {{
  nodaemon
  cli-listen /run/vpp-teraplane/cli.sock
  runtime-dir /run/vpp-teraplane
  log /tmp/vpp-perf.log
}}
api-segment {{ prefix vpp-teraplane }}
socksvr {{ socket-name /run/vpp-teraplane/api.sock }}
statseg {{ socket-name /run/vpp-teraplane/stats.sock }}
cpu {{
  main-core 0
  corelist-workers {worker_cores}
}}
buffers {{ buffers-per-numa 131072 }}
plugins {{
  plugin default {{ disable }}
  plugin af_xdp_plugin.so {{ enable }}
  plugin ping_plugin.so {{ enable }}
}}
"""


if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "teraplane":
        _, _, feature, nq, cores, a2, a3, a1 = sys.argv
        sys.stdout.write(teraplane(feature, nq, cores, a2, a3, a1))
    elif mode == "vpp":
        sys.stdout.write(vpp(sys.argv[2]))
    else:
        raise SystemExit(f"unknown mode {mode!r}")
