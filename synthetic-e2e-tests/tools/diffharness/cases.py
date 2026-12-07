"""Config pairs for the differential harness, by single-knob mutation.

A config is a plain dict model rendered to Teraplane syntax by render(). Each
base is a model; each case is (base, one mutation), so A and B differ in
exactly the knob the case names, and the harness runs both directions (the
"remove" of every "add" is the B->A comparison).

Topology (built by 460-diff-commit-vs-boot/run.sh; every name starts e9z):

    ns e9z-p1  10.0.1.10  eth0.100 10.0.100.10 --- e9za  (lan)
    ns e9z-p2  10.0.2.10  BIRD AS 65020        --- e9zb  (wan, BGP peer 1)
    ns e9z-p3  10.0.3.10  BIRD AS 65030        --- e9zc  (core, BGP peer 2)
    ns e9z-p4  10.0.4.10  eth0.200 10.0.200.10 --- e9zd  (spare: add/remove, L2, bond member)
"""
import copy
import os

LINUX = ["e9z", "lcp-e9z"]


def iface(addrs=None, **kw):
    d = {"addresses": list(addrs or []), "mtu": None, "table": None, "lcp": None,
         "vlans": {}, "nat": None, "in_acl": [], "out_acl": [], "bd": None}
    d.update(kw)
    return d


def vlan(addrs=None, **kw):
    d = {"addresses": list(addrs or []), "mtu": None, "table": None, "lcp": None, "bd": None}
    d.update(kw)
    return d


def base_routed():
    return {
        "ifaces": {
            "e9za": iface(["10.0.1.1/24", "2001:db8:1::1/64"]),
            "e9zb": iface(["10.0.2.1/24"]),
        },
        "tables": {"main": [("192.0.2.0/24", "10.0.1.10")], "red": []},
        "acl": {}, "nat": [], "mpls": None, "bds": {}, "irb": {}, "flows": False, "bgp": None,
    }


def base_lcp():
    m = base_routed()
    m["ifaces"]["e9za"]["lcp"] = "on"
    m["ifaces"]["e9zb"]["lcp"] = "on"
    return m


def base_vlan(lcp=False):
    m = base_lcp() if lcp else base_routed()
    m["ifaces"]["e9za"]["vlans"][100] = vlan(["10.0.100.1/24"], lcp="on" if lcp else None)
    return m


ACL_WEB = """filter lan-in {
        default-action permit;
        term drop-bogon { source 192.0.2.0/24; action deny; }
        term web { protocol tcp; destination-port 443; action permit; }
    }"""
ACL_WEB_EDITED = """filter lan-in {
        default-action permit;
        term drop-bogon { source 198.18.0.0/15; action deny; }
        term web { protocol tcp; destination-port 8443; action permit; }
    }"""


def base_edge():
    m = base_routed()
    m["ifaces"]["e9za"]["nat"] = "inside"
    m["ifaces"]["e9zb"]["nat"] = "outside"
    m["tables"]["main"].append(("0.0.0.0/0", "10.0.2.10"))
    m["acl"] = {"lan-in": ACL_WEB}
    m["ifaces"]["e9za"]["in_acl"] = ["lan-in"]
    m["nat"] = ["masquerade lan-out { from 10.0.1.0/24; to 10.0.2.1; }"]
    return m


def base_mpls():
    m = base_routed()
    m["ifaces"]["e9zc"] = iface(["10.0.3.1/24"])
    m["mpls"] = {"interfaces": ["e9zb"],
                 "labels": ["label 16101 { swap 16102; next-hop 10.0.2.10; }"]}
    return m


def base_l2():
    m = base_routed()
    m["ifaces"]["e9zc"] = iface(bd="lan")
    m["bds"] = {"lan": "l3-interface irb.1000; mac 02:00:00:00:0a:01;"}
    m["irb"] = {1000: ["10.100.0.1/24"]}
    return m


def _with_lcp(m):
    for d in m["ifaces"].values():
        if d["addresses"]:
            d["lcp"] = "on"
    return m


def base_bgp():
    m = base_routed()
    m["ifaces"]["e9zc"] = iface(["10.0.3.1/24"])
    m["bgp"] = {"local_as": 65001, "router_id": "10.0.2.1",
                "neighbors": {"10.0.2.10": 65020}}
    return m


def _lcp(v):
    if v is None:
        return ""
    if v == "on":
        return " linux-cp on;"
    return f" linux-cp {{ host-if {v}; }}"


def _common(d):
    s = "".join(f" address {a};" for a in d["addresses"])
    if d.get("mtu"):
        s += f" mtu {d['mtu']};"
    if d.get("table"):
        s += f" table {d['table']};"
    if d.get("bd"):
        s += f" bridge-domain {d['bd']};"
    s += _lcp(d.get("lcp"))
    return s


def render(m):
    out = ["system { hostname e9z;" + (" flows { enable; }" if m["flows"] else "") + " }",
           "interfaces {"]
    for name, d in m["ifaces"].items():
        if d.get("bond"):
            s = f"    {name} {{ bond {{" + "".join(f" member {x};" for x in d["bond"]) + " }" + _common(d)
        elif d.get("raw") is not None:
            s = f"    {name} {{ {d['raw']}" + _common(d)
        else:
            s = f"    {name} {{ driver afpacket;" + _common(d)
        if d.get("nat"):
            s += f" nat {d['nat']};"
        if d.get("in_acl"):
            s += " ingress-acl [ " + " ".join(d["in_acl"]) + " ];"
        if d.get("out_acl"):
            s += " egress-acl [ " + " ".join(d["out_acl"]) + " ];"
        for vid, v in sorted(d["vlans"].items()):
            s += f"\n        vlan {vid} {{" + _common(v) + " }"
        s += " }"
        out.append(s)
    if m["irb"]:
        out.append("    irb {" + "".join(
            f" unit {u} {{" + "".join(f" address {a};" for a in addrs)
            + (" " + m["irb_opts"][u] if u in m.get("irb_opts", {}) else "") + " }"
            for u, addrs in sorted(m["irb"].items())) + " }")
    out.append("}")
    if m["bds"]:
        out.append("bridge-domains {" + "".join(f" {n} {{ {b} }}" for n, b in m["bds"].items()) + " }")
    if m["acl"]:
        out.append("acl {\n    " + "\n    ".join(m["acl"].values()) + "\n}")
    if m["nat"]:
        out.append("nat {\n    " + "\n    ".join(m["nat"]) + "\n}")
    if m.get("lb"):
        out.append("loadbalancer {\n    " + "\n    ".join(m["lb"].values()) + "\n}")
    if m["mpls"]:
        out.append("mpls {" + "".join(f" interface {i};" for i in m["mpls"]["interfaces"])
                   + "".join("\n    " + l for l in m["mpls"]["labels"]) + "\n}")
    out.append("routing {")
    for t, routes in m["tables"].items():
        body = "".join(
            f" route {p} {{ discard; }}" if nh == "discard" else
            f" route {p} {{ {nh}; }}" if isinstance(nh, str) and nh.startswith(("next-table ", "tunnel ")) else
            f" route {p} {{" + "".join(f" next-hop {h};" for h in (nh if isinstance(nh, list) else [nh])) + " }"
            for p, nh in routes)
        out.append(f"    table {t} {{{body} }}")
    for ip, mac in sorted(m.get("nbrs", {}).items()):
        out.append(f"    neighbor {ip} {mac};")
    if m["bgp"]:
        b = m["bgp"]
        out.append(f"    bgp {{ local-as {b['local_as']}; router-id {b['router_id']};")
        out.append("        filter accept-all { permit 0.0.0.0/0 orlonger; }")
        for ip, asn in b["neighbors"].items():
            out.append(f"        neighbor {ip} {{ peer-as {asn}; import accept-all; }}")
        out.append("    }")
    out.append("}")
    return "\n".join(out) + "\n"


CASES = {}


def _ping(ns, dst, size=None):
    argv = ["ip", "netns", "exec", ns, "ping", "-n", "-q", "-c", "3", "-i", "0.2", "-W", "1"]
    if size:
        argv += ["-M", "do", "-s", str(size)]
    return argv + [dst]


# Behaviour every case records (see diffharness.with_behaviour). Each is cheap
# when it succeeds; a failing one costs about a second.
BEHAVIOUR = [
    # The peers' kernels cache a learned path MTU (an ICMP frag-needed from an
    # earlier arm) for ten minutes, and the DF probe below would then fail on
    # the sender, not the router. Flushed first, every time.
    ("p1 flushes its PMTU cache", ["ip", "netns", "exec", "e9z-p1", "ip", "route", "flush", "cache"]),
    ("p1 pings its gateway 10.0.1.1", _ping("e9z-p1", "10.0.1.1")),
    ("p2 pings its gateway 10.0.2.1", _ping("e9z-p2", "10.0.2.1")),
    ("p3 pings its gateway 10.0.3.1", _ping("e9z-p3", "10.0.3.1")),
    ("p1 reaches p2 through the router", _ping("e9z-p1", "10.0.2.10")),
    ("p1 reaches p3 through the router", _ping("e9z-p1", "10.0.3.10")),
    ("p1 reaches p2 with a 1450-byte DF ping", _ping("e9z-p1", "10.0.2.10", 1422)),
    ("p1 vlan 100 pings its gateway", _ping("e9z-p1", "10.0.100.1")),
    ("p2 connects to bgp on 10.0.2.1", ["ip", "netns", "exec", "e9z-p2", "nc", "-z", "-w", "1", "10.0.2.1", "179"]),
    ("p3 connects to bgp on 10.0.3.1", ["ip", "netns", "exec", "e9z-p3", "nc", "-z", "-w", "1", "10.0.3.1", "179"]),
]


def case(name, knob, base, mutate, probes=(), ignore=(), tables=("main", "red"), behaviour=None):
    a = base()
    b = copy.deepcopy(a)
    mutate(b)
    CASES[name] = {"knob": knob, "a": render(a), "b": render(b), "probes": list(probes),
                   "ignore": list(ignore), "tables": list(tables), "linux_prefixes": LINUX,
                   "behaviour": BEHAVIOUR if behaviour is None else behaviour}


def setp(path, value):
    def f(m):
        d = m
        for k in path[:-1]:
            d = d[k]
        d[path[-1]] = value
    return f


def appendp(path, value):
    def f(m):
        d = m
        for k in path:
            d = d[k]
        d.append(value)
    return f


I = "ifaces"

# --- addresses -----------------------------------------------------------
for bn, bf in (("routed", base_routed), ("lcp", base_lcp)):
    case(f"{bn}-addr4", "address add/remove (v4 secondary)", bf,
         appendp([I, "e9zb", "addresses"], "10.0.22.1/24"), probes=["10.0.22.9"])
    case(f"{bn}-addr6", "address add/remove (v6)", bf,
         appendp([I, "e9zb", "addresses"], "2001:db8:2::1/64"), probes=["2001:db8:2::9"])
    case(f"{bn}-addr4-replace", "address change (v4 primary renumber)", bf,
         setp([I, "e9zb", "addresses"], ["10.0.20.1/24"]), probes=["10.0.2.9", "10.0.20.9"])
    case(f"{bn}-mtu", "mtu", bf, setp([I, "e9za", "mtu"], 1400))
    case(f"{bn}-table", "table binding", bf, setp([I, "e9zb", "table"], "red"),
         probes=["10.0.2.9"])
    case(f"{bn}-vlan", "vlan add/remove", bf,
         lambda m, lcp=(bn == "lcp"): m[I]["e9za"]["vlans"].__setitem__(
             100, vlan(["10.0.100.1/24"], lcp="on" if lcp else None)),
         probes=["10.0.100.10"])
    case(f"{bn}-route", "static route add/remove", bf,
         appendp(["tables", "main"], ("198.18.0.0/15", "10.0.2.10")), probes=["198.18.1.1"])
    case(f"{bn}-route-nh", "static route next-hop change", bf,
         setp(["tables", "main", 0], ("192.0.2.0/24", "10.0.2.10")))
    case(f"{bn}-route6", "static route add/remove (v6)", bf,
         appendp(["tables", "main"], ("2001:db8:99::/48", "2001:db8:1::10")),
         probes=["2001:db8:99::1"])
    case(f"{bn}-iface", "interface add/remove", bf,
         lambda m, lcp=(bn == "lcp"): m[I].__setitem__(
             "e9zd", iface(["10.0.4.1/24"], lcp="on" if lcp else None)),
         probes=["10.0.4.10"])

case("vlan-mtu", "vlan mtu", lambda: base_vlan(False),
     setp([I, "e9za", "vlans", 100, "mtu"], 1400))
case("lcp-vlan-mtu", "vlan mtu (with linux-cp twin)", lambda: base_vlan(True),
     setp([I, "e9za", "vlans", 100, "mtu"], 1400))
case("lcp-vlan-addr", "vlan address add (with linux-cp twin)", lambda: base_vlan(True),
     appendp([I, "e9za", "vlans", 100, "addresses"], "10.0.101.1/24"))
case("lcp-vlan-table", "vlan table binding (with linux-cp twin)", lambda: base_vlan(True),
     setp([I, "e9za", "vlans", 100, "table"], "red"), probes=["10.0.100.10"])
case("lcp-vlan-lcp", "linux-cp on/off on a vlan", lambda: base_vlan(True),
     setp([I, "e9za", "vlans", 100, "lcp"], None))

# --- linux-cp ------------------------------------------------------------
case("lcp-on", "linux-cp on/off", base_routed, setp([I, "e9za", "lcp"], "on"))
case("lcp-hostif", "linux-cp host-if rename", base_lcp, setp([I, "e9za", "lcp"], "e9zh1"))
case("lcp-hostif-on", "linux-cp host-if from off", base_routed, setp([I, "e9za", "lcp"], "e9zh1"))

# --- ACL ------------------------------------------------------------------
case("acl-attach", "acl attach/detach", base_edge, setp([I, "e9zb", "in_acl"], ["lan-in"]))
case("acl-egress", "acl egress attach/detach", base_edge, setp([I, "e9zb", "out_acl"], ["lan-in"]))
case("acl-edit", "acl edit (terms)", base_edge, setp(["acl", "lan-in"], ACL_WEB_EDITED))
case("acl-detach-only", "acl detach (filter kept)", base_edge, setp([I, "e9za", "in_acl"], []))


# The first filter attached and the last one detached are live: the filter
# nodes go on the arc and come off it with the commit.
def _acl_first(m):
    m["acl"] = {"lan-in": ACL_WEB}
    m["ifaces"]["e9za"]["in_acl"] = ["lan-in"]
    m["ifaces"]["e9zb"]["out_acl"] = ["lan-in"]


case("acl-first", "acl first filter attach / last detach (both directions, with the filter)", base_routed, _acl_first)

# --- NAT ------------------------------------------------------------------
case("nat-portfwd", "nat rule add/remove (port-forward)", base_edge,
     appendp(["nat"], "port-forward web { protocol tcp; external 10.0.2.1 port 8080; internal 10.0.1.80 port 80; }"))
case("nat-static", "nat rule add/remove (static-nat)", base_edge,
     appendp(["nat"], "static-nat host5 { internal 10.0.1.5; external 10.0.2.5; }"),
     probes=["10.0.2.5"])
def base_edge2():
    m = base_edge()
    m["ifaces"]["e9zc"] = iface(["10.0.3.1/24"], nat="inside")
    return m


case("nat-role", "nat inside role on a second interface off", base_edge2, setp([I, "e9zc", "nat"], None),
     probes=["10.0.3.10"])


# The first NAT rule and the last are live: nat44 goes on the input arc and
# comes off it with the rules, and the session store with the masquerade rule.
def _nat_first(rule):
    def f(m):
        m["ifaces"]["e9za"]["nat"] = "inside"
        m["ifaces"]["e9zb"]["nat"] = "outside"
        m["nat"] = [rule]
    return f


case("nat-first-static", "nat first rule add / last rule remove (static-nat, with the roles)", base_routed,
     _nat_first("static-nat host5 { internal 10.0.1.5; external 10.0.2.5; }"), probes=["10.0.2.5"])
case("nat-first-masq", "nat first rule add / last rule remove (masquerade, with the roles)", base_routed,
     _nat_first("masquerade lan-out { from 10.0.1.0/24; to 10.0.2.1; }"))

# --- MPLS -----------------------------------------------------------------
case("mpls-iface", "mpls interface add/remove", base_mpls,
     appendp(["mpls", "interfaces"], "e9zc"))
case("mpls-label", "mpls label add/remove", base_mpls,
     appendp(["mpls", "labels"], "label 16140 { pop; ipv4; }"))
case("mpls-label-nh", "mpls label next-hop change", base_mpls,
     setp(["mpls", "labels", 0], "label 16101 { swap 16102; next-hop 10.0.1.10; }"))

# --- bridge domains --------------------------------------------------------
case("bd-member", "bridge-domain membership add/remove", base_l2,
     lambda m: m[I].__setitem__("e9zd", iface(bd="lan")))
case("bd-move", "routed port into a bridge-domain", base_l2,
     lambda m: m[I].__setitem__("e9zb", iface(bd="lan")), probes=["10.0.2.9"])

# --- irb -------------------------------------------------------------------
# An irb unit lives in the dataplane only as its bridge domain's BVI. Its
# addresses get there with the binding and, while bound, as ordinary address
# changes; a unit no domain names is configuration and nothing else.
BD_MAC = "mac 02:00:00:00:0a:01;"


def _unbind(m):
    m["bds"]["lan"] = BD_MAC


def base_l2_unbound():
    m = base_l2()
    _unbind(m)
    return m


def base_l2_two():
    m = base_l2()
    m["irb"][2000] = ["10.200.0.1/24"]
    return m


def base_l2_vlan():
    m = base_l2()
    m[I]["e9za"]["vlans"][100] = vlan(["10.0.100.1/24"])
    return m


def _unbind_and_add(m):
    _unbind(m)
    m["irb"][1000].append("10.101.0.1/24")


def _unit_and_bind(m):
    m["irb"][2000] = ["10.200.0.1/24"]
    m["bds"]["lan"] = "l3-interface irb.2000; " + BD_MAC


case("irb-addr4", "address add/remove on a bound irb unit (v4)", base_l2,
     appendp(["irb", 1000], "10.101.0.1/24"), probes=["10.101.0.1", "10.101.0.9"])
case("irb-addr6", "address add/remove on a bound irb unit (v6)", base_l2,
     appendp(["irb", 1000], "2001:db8:100::1/64"), probes=["2001:db8:100::1", "2001:db8:100::9"])
case("irb-addr-plen", "prefix length change on a bound irb unit", base_l2,
     setp(["irb", 1000], ["10.100.0.1/16"]), probes=["10.100.0.1", "10.100.0.9", "10.100.9.9"])
case("irb-l3", "l3-interface add/remove (the unit stays)", base_l2, _unbind,
     probes=["10.100.0.1", "10.100.0.9"])
case("irb-l3-addr", "l3-interface removed and an address added to its unit, in one commit", base_l2,
     _unbind_and_add, probes=["10.100.0.1", "10.100.0.9", "10.101.0.1", "10.101.0.9"])
case("irb-rebind", "l3-interface moved to another unit", base_l2_two,
     setp(["bds", "lan"], "l3-interface irb.2000; " + BD_MAC),
     probes=["10.100.0.1", "10.100.0.9", "10.200.0.1", "10.200.0.9"])
case("irb-unit", "unbound irb unit add/remove", base_l2,
     setp(["irb", 2000], ["10.200.0.1/24"]), probes=["10.200.0.1", "10.200.0.9"])
# The unit's number is also a VLAN of the first port (e9za.100): the unit must
# not take that VLAN's frames (p1's vlan 100 ping, in the behaviour list).
case("irb-unit-vid", "unbound irb unit add/remove, numbered like a subinterface of the first port",
     base_l2_vlan, setp(["irb", 100], ["10.200.0.1/24"]), probes=["10.200.0.1", "10.200.0.9", "10.0.100.1"])
case("irb-unit-bind", "irb unit added and bound, in one commit", base_l2_unbound,
     _unit_and_bind, probes=["10.200.0.1", "10.200.0.9", "10.100.0.1"])
# The gateway's MAC is the BVI's: the domain's static entry for it, the source
# of everything the gateway sends, and the seed of its link-local address.
case("irb-mac", "gateway mac change", base_l2,
     setp(["bds", "lan"], "l3-interface irb.1000; mac 02:00:00:00:0a:02;"),
     probes=["10.100.0.1", "10.100.0.9"])
case("irb-l3-mac", "l3-interface removed and the mac changed, in one commit", base_l2,
     setp(["bds", "lan"], "mac 02:00:00:00:0a:02;"), probes=["10.100.0.1", "10.100.0.9"])


# --- a bridge domain with a gateway goes away, and static neighbors under one --
# A static neighbor has no interface in the config: it belongs to whichever
# interface owns its subnet when it is applied. Under a gateway subnet that is
# the BVI, which exists only while the unit is bound, so a bind, an unbind and
# the removal of the domain all move an entry the commit never names.
NBR = {"10.100.0.50": "02:00:00:00:50:50"}


def base_l2_nbr():
    m = base_l2()
    m["nbrs"] = dict(NBR)
    return m


def base_l2_unbound_nbr():
    m = base_l2_unbound()
    m["nbrs"] = dict(NBR)
    return m


def _drop_bd(m):
    del m["bds"]["lan"]
    m[I]["e9zc"] = iface()


def _drop_bd_and_unit(m):
    _drop_bd(m)
    m["irb"] = {}


def _drop_bd_route_port(m):
    del m["bds"]["lan"]
    m["irb"] = {}
    m[I]["e9zc"] = iface(["10.100.0.1/24"])


case("bd-del-gw", "bridge domain with a gateway add/remove (the unit stays)", base_l2, _drop_bd,
     probes=["10.100.0.1", "10.100.0.9"])
case("bd-del-gw-unit", "bridge domain, its gateway and the unit add/remove, in one commit", base_l2,
     _drop_bd_and_unit, probes=["10.100.0.1", "10.100.0.9"])
case("bd-del-gw-routed", "bridge domain with a gateway replaced by a routed port with the gateway's address",
     base_l2, _drop_bd_route_port, probes=["10.100.0.1", "10.100.0.9"])
case("nbr-gw", "static neighbor add/remove under a gateway subnet", base_l2,
     setp(["nbrs"], dict(NBR)), probes=["10.100.0.50", "10.100.0.9"])
case("nbr-gw-bind", "l3-interface add/remove with a static neighbor already under the unit's subnet",
     base_l2_unbound_nbr, setp(["bds", "lan"], "l3-interface irb.1000; " + BD_MAC),
     probes=["10.100.0.50", "10.100.0.9"])
case("nbr-gw-bd-del", "bridge domain with a gateway removed, a static neighbor under its subnet", base_l2_nbr,
     _drop_bd, probes=["10.100.0.50", "10.100.0.9"])
case("nbr-gw-routed", "static neighbor's subnet moved from a gateway to a routed port", base_l2_nbr,
     _drop_bd_route_port, probes=["10.100.0.50", "10.100.0.9"])


def _irb_opt(unit, text):
    return lambda m: m.setdefault("irb_opts", {}).__setitem__(unit, text)


case("irb-unit-mtu", "mtu on a bound irb unit", base_l2, _irb_opt(1000, "mtu 1400;"),
     probes=["10.100.0.1", "10.100.0.9"])
case("irb-unit-table", "bound irb unit moved to another table", base_l2, _irb_opt(1000, "table red;"),
     probes=["10.100.0.1", "10.100.0.9"])

# --- bond ------------------------------------------------------------------
# bond0.<vid> is a subinterface of the bundle, not of a port: tagged frames on
# every member are it. p4 sits behind the only member, tagged 200.
BOND_BEHAVIOUR = BEHAVIOUR + [
    ("p4 pings its gateway 10.0.4.1", _ping("e9z-p4", "10.0.4.1")),
    ("p4 vlan 200 pings its gateway", _ping("e9z-p4", "10.0.200.1")),
]


def base_bond():
    m = base_routed()
    m[I]["e9zd"] = iface()
    m[I]["bond0"] = iface(["10.0.4.1/24"], bond=["e9zd"])
    return m


def base_bond_vlan():
    m = base_bond()
    m[I]["bond0"]["vlans"][200] = vlan(["10.0.200.1/24"])
    return m


case("bond-vlan", "bond vlan add/remove", base_bond,
     lambda m: m[I]["bond0"]["vlans"].__setitem__(200, vlan(["10.0.200.1/24"])),
     probes=["10.0.200.1", "10.0.200.10"], behaviour=BOND_BEHAVIOUR)
case("bond-vlan-addr", "address add/remove on a bond vlan", base_bond_vlan,
     appendp([I, "bond0", "vlans", 200, "addresses"], "10.0.201.1/24"),
     probes=["10.0.201.1", "10.0.201.9"], behaviour=BOND_BEHAVIOUR)
case("bond-vlan-second", "second bond vlan add/remove", base_bond_vlan,
     lambda m: m[I]["bond0"]["vlans"].__setitem__(300, vlan(["10.0.30.1/24"])),
     probes=["10.0.30.1", "10.0.200.1"], behaviour=BOND_BEHAVIOUR)

# --- system flows ----------------------------------------------------------
case("flows", "system flows enable/disable", base_routed, setp(["flows"], True))
case("flows-edge", "system flows with acl+nat", base_edge, setp(["flows"], True))

# --- BGP ------------------------------------------------------------------
case("bgp-neighbor", "bgp neighbor add/remove", base_bgp,
     lambda m: m["bgp"]["neighbors"].__setitem__("10.0.3.10", 65030),
     probes=["198.51.100.1", "198.51.100.129"])
def base_bgp_off():
    m = base_bgp()
    m["bgp"] = None
    return m


case("bgp-on", "bgp on/off", base_bgp_off,
     setp(["bgp"], {"local_as": 65001, "router_id": "10.0.2.1",
                    "neighbors": {"10.0.2.10": 65020}}),
     probes=["198.51.100.1"])


def base_bgp_lcp():
    # The 347 shape: linux-cp on the lan side, the embedded speaker on the
    # others. An interface with linux-cp punts its control traffic (TCP 179
    # included) to the twin, so the speaker cannot peer across it.
    m = base_bgp()
    m["ifaces"]["e9za"]["lcp"] = "on"
    return m


case("bgp-lcp-neighbor", "bgp neighbor add/remove with a linux-cp twin beside it", base_bgp_lcp,
     lambda m: m["bgp"]["neighbors"].__setitem__("10.0.3.10", 65030),
     probes=["198.51.100.1", "198.51.100.129"])

# --- linux-cp imports after a live edit ------------------------------------
# A routing daemon on the twin installs a route; where it lands (which table,
# whether it is there at all) is state the commit must carry, though nothing
# shows it until something is imported. The route is deleted and re-added
# after every boot and commit so each arm sees a fresh RTM_NEWROUTE.
TWIN_ROUTE = [["ip", "route", "del", "198.18.7.0/24", "dev", "lcp-e9zb"],
              ["ip", "route", "add", "198.18.7.0/24", "via", "10.0.2.10", "dev", "lcp-e9zb", "proto", "static"]]
for nm, knob, base, mut in (
        ("lcp-import-table", "table binding, then a twin import", base_lcp, setp([I, "e9zb", "table"], "red")),
        ("lcp-import-addr", "address renumber, then a twin import", base_lcp, setp([I, "e9zb", "addresses"], ["10.0.2.1/24", "10.0.22.1/24"])),
        ("lcp-import-mtu", "mtu, then a twin import", base_lcp, setp([I, "e9zb", "mtu"], 1400)),
        ("lcp-import-off", "linux-cp off withdraws twin imports", base_lcp, setp([I, "e9zb", "lcp"], None)),
        ("lcp-import-hostif", "host-if rename withdraws twin imports", base_lcp, setp([I, "e9zb", "lcp"], "e9zh2"))):
    case(nm, knob, base, mut, probes=["198.18.7.1"])
    CASES[nm]["stimulus"] = TWIN_ROUTE

# --- the host stack (native BGP) across live interface edits ---------------
# The embedded speaker's host stack is built at boot with the router's
# addresses and MTU; these ask whether a live edit reaches it.
case("bgp-addr4", "address add with the embedded speaker running", base_bgp,
     appendp([I, "e9zc", "addresses"], "10.0.33.1/24"),
     behaviour=BEHAVIOUR + [("p3 connects to bgp on the added 10.0.33.1",
                             ["ip", "netns", "exec", "e9z-p3", "sh", "-c",
                              "ip route replace 10.0.33.0/24 via 10.0.3.1; nc -z -w 1 10.0.33.1 179"])])
case("bgp-mtu", "mtu with the embedded speaker running", base_bgp, setp([I, "e9zc", "mtu"], 1400))
case("bgp-iface", "interface add with the embedded speaker running", base_bgp,
     lambda m: m[I].__setitem__("e9zd", iface(["10.0.4.1/24"])),
     behaviour=BEHAVIOUR + [("p4 connects to bgp on 10.0.4.1",
                             ["ip", "netns", "exec", "e9z-p4", "nc", "-z", "-w", "1", "10.0.4.1", "179"])])
case("bgp-table", "table binding of a non-peering interface with the speaker running", base_bgp,
     setp([I, "e9zc", "table"], "red"))
# A static route through a rebound interface is refused by validation unless
# it moves tables in the same commit (a next hop must be on a connected subnet
# of ITS table), so the valid shape of "move this interface to a VRF" carries
# its routes along. Two edits, one operator intent.


def _move_b_to_red(m):
    m[I]["e9zb"]["table"] = "red"
    m["tables"]["main"] = [r for r in m["tables"]["main"] if r[0] != "198.18.8.0/24"]
    m["tables"]["red"].append(("198.18.8.0/24", "10.0.2.10"))


def _main_route_via_b(m):
    m["tables"]["main"].append(("198.18.8.0/24", "10.0.2.10"))
    return m


case("routed-table-move", "table binding moving its static route along", lambda: _main_route_via_b(base_routed()),
     _move_b_to_red, probes=["198.18.8.1"])
case("lcp-table-move", "table binding moving its static route along, with twins", lambda: _main_route_via_b(base_lcp()),
     _move_b_to_red, probes=["198.18.8.1"])
case("routed-mtu-egress", "mtu on the egress interface (the DF probe crosses it)", base_routed,
     setp([I, "e9zb", "mtu"], 1400))

# --- one prefix, two owners ----------------------------------------------
# A prefix an interface address covers and a static route names has two
# writers for one FIB slot: the interface lifecycle (connected, local) and the
# RIB (next-hop, discard). The connected route wins while the address exists.
# These cases move the slot from one writer to the other inside one commit, in
# both directions: a writer that withdraws after the other has written must
# not take the other's route with it (an address removal used to delete the
# static that had just been installed on its prefix).


def _plus_route(base, route):
    def f():
        m = base()
        m["tables"]["main"].append(route)
        return m
    return f


def _plus_addr(base, ifn, addr):
    def f():
        m = base()
        m[I][ifn]["addresses"].append(addr)
        return m
    return f


def _addr_becomes_route(route):
    def f(m):
        m[I]["e9zb"]["addresses"].remove("10.0.22.1/24")
        m["tables"]["main"].append(route)
    return f


case("routed-discard", "static discard add/remove", base_routed,
     appendp(["tables", "main"], ("198.18.0.0/15", "discard")), probes=["198.18.1.1"])
case("routed-discard-nh", "static route discard to next-hop", _plus_route(base_routed, ("198.18.0.0/15", "discard")),
     setp(["tables", "main", 1], ("198.18.0.0/15", "10.0.2.10")), probes=["198.18.1.1"])
case("routed-discard-covers-nh", "discard add/remove over a static route's next hop", base_routed,
     appendp(["tables", "main"], ("10.0.1.10/32", "discard")), probes=["192.0.2.1", "10.0.1.10"])
for bn, bf in (("routed", base_routed), ("lcp", base_lcp)):
    case(f"{bn}-addr-over-discard", "address add/remove on a prefix a discard route names",
         _plus_route(bf, ("10.0.22.0/24", "discard")),
         appendp([I, "e9zb", "addresses"], "10.0.22.1/24"), probes=["10.0.22.9", "10.0.22.1"])
    case(f"{bn}-addr-over-static", "address add/remove on a prefix a next-hop route names",
         _plus_route(bf, ("10.0.22.0/24", "10.0.2.10")),
         appendp([I, "e9zb", "addresses"], "10.0.22.1/24"), probes=["10.0.22.9", "10.0.22.1"])
case("routed-addr-to-discard", "address replaced by a discard route for its prefix, in one commit",
     _plus_addr(base_routed, "e9zb", "10.0.22.1/24"),
     _addr_becomes_route(("10.0.22.0/24", "discard")), probes=["10.0.22.9", "10.0.22.1"])
case("routed-addr-to-static", "address replaced by a next-hop route for its prefix, in one commit",
     _plus_addr(base_routed, "e9zb", "10.0.22.1/24"),
     _addr_becomes_route(("10.0.22.0/24", "10.0.2.10")), probes=["10.0.22.9", "10.0.22.1"])
# A next-table leak is a RIB route like the two above: it competes for the
# slot by distance, and it is installed and withdrawn by the same apply.
LEAK = "next-table red"
case("routed-leak", "next-table leak add/remove", base_routed,
     appendp(["tables", "main"], ("198.18.0.0/15", LEAK)), probes=["198.18.1.1"])
case("routed-leak-nh", "static route leak to next-hop", _plus_route(base_routed, ("198.18.0.0/15", LEAK)),
     setp(["tables", "main", 1], ("198.18.0.0/15", "10.0.2.10")), probes=["198.18.1.1"])
case("routed-leak-discard", "static route leak to discard", _plus_route(base_routed, ("198.18.0.0/15", LEAK)),
     setp(["tables", "main", 1], ("198.18.0.0/15", "discard")), probes=["198.18.1.1"])
# Two tables that each leak the same prefix to the other have no answer for it:
# the lookup is bounded and ends in a miss. The second leak closes the loop.
case("routed-leak-loop", "next-table leak back to the table that leaks to it (a loop) add/remove",
     _plus_route(base_routed, ("198.18.0.0/15", LEAK)),
     appendp(["tables", "red"], ("198.18.0.0/15", "next-table main")), probes=["198.18.1.1"])
for bn, bf in (("routed", base_routed), ("lcp", base_lcp)):
    case(f"{bn}-addr-over-leak", "address add/remove on a prefix a next-table leak names",
         _plus_route(bf, ("10.0.22.0/24", LEAK)),
         appendp([I, "e9zb", "addresses"], "10.0.22.1/24"), probes=["10.0.22.9", "10.0.22.1"])
case("routed-addr-to-leak", "address replaced by a next-table leak for its prefix, in one commit",
     _plus_addr(base_routed, "e9zb", "10.0.22.1/24"),
     _addr_becomes_route(("10.0.22.0/24", LEAK)), probes=["10.0.22.9", "10.0.22.1"])
# A host address has a local route and no connected one: the same slot.
case("routed-host-addr4", "host address add/remove (v4 /32)", base_routed,
     appendp([I, "e9zb", "addresses"], "10.0.99.1/32"), probes=["10.0.99.1"])
case("routed-host-addr6", "host address add/remove (v6 /128)", base_routed,
     appendp([I, "e9zb", "addresses"], "2001:db8:99::1/128"), probes=["2001:db8:99::1"])

# --- load balancer -------------------------------------------------------
# An edit that keeps the lb nodes in the graph is applied to the running
# workers; /v1/state/lb is read back from the workers' programs, so a commit
# that skipped the push shows up as a difference from the boot.
def _vip(name, addr, backends, mode="dsr-l2", port=80):
    return (f"vip {name} {{ address {addr}; protocol tcp; port {port}; mode {mode};"
            + "".join(f" backend {b};" for b in backends) + " }")


def base_lb():
    m = base_routed()
    m["lb"] = {"web": _vip("web", "203.0.113.10", ["10.0.2.10", "10.0.2.11"])}
    return m


def base_lb6():
    m = base_lb()
    m["ifaces"]["e9zb"]["addresses"].append("2001:db8:2::1/64")
    m["lb"]["web6"] = _vip("web6", "2001:db8:ff::10", ["2001:db8:2::10"])
    return m


L = "lb"
case("lb-backend", "lb backend add/remove", base_lb,
     setp([L, "web"], _vip("web", "203.0.113.10", ["10.0.2.10", "10.0.2.11", "10.0.2.12"])))
case("lb-weight", "lb backend weight", base_lb,
     setp([L, "web"], _vip("web", "203.0.113.10", ["10.0.2.10", "10.0.2.11 weight 5"])))
case("lb-drain", "lb backend drained (weight 0)", base_lb,
     setp([L, "web"], _vip("web", "203.0.113.10", ["10.0.2.10", "10.0.2.11 weight 0"])))
case("lb-backends-none", "lb every backend removed", base_lb,
     setp([L, "web"], _vip("web", "203.0.113.10", [])))
case("lb-mode", "lb mode dsr-l2/dnat", base_lb,
     setp([L, "web"], _vip("web", "203.0.113.10", ["10.0.2.10", "10.0.2.11"], mode="dnat")))
case("lb-port", "lb vip port", base_lb,
     setp([L, "web"], _vip("web", "203.0.113.10", ["10.0.2.10", "10.0.2.11"], port=8080)))
case("lb-addr", "lb vip address", base_lb,
     setp([L, "web"], _vip("web", "203.0.113.20", ["10.0.2.10", "10.0.2.11"])),
     probes=["203.0.113.10", "203.0.113.20"])
case("lb-vip-second", "lb second vip add/remove", base_lb,
     setp([L, "api"], _vip("api", "203.0.113.11", ["10.0.2.10"], port=443)),
     probes=["203.0.113.11"])
case("lb-vip-first", "lb first vip add / last vip remove (live: the lb nodes go on and off the arc)", base_routed,
     setp([L], {"web": _vip("web", "203.0.113.10", ["10.0.2.10", "10.0.2.11"])}),
     probes=["203.0.113.10"])
case("lb6-weight", "lb ipv6 backend weight", base_lb6,
     setp([L, "web6"], _vip("web6", "2001:db8:ff::10", ["2001:db8:2::10 weight 4"])))
case("lb6-vip-second", "lb second ipv6 vip add/remove", base_lb6,
     setp([L, "api6"], _vip("api6", "2001:db8:ff::11", ["2001:db8:2::10"], port=443)))
case("lb6-vip-first", "lb first ipv6 vip beside ipv4 (live: lb6 goes on and off the arc)", base_lb,
     lambda m: (m["ifaces"]["e9zb"]["addresses"].append("2001:db8:2::1/64"),
                m[L].__setitem__("web6", _vip("web6", "2001:db8:ff::10", ["2001:db8:2::10"]))))


# --- routes into tunnel interfaces -------------------------------------------
# A route into a GRE or a WireGuard interface is a RIB route (rib.KindTunnel).
# Adding or removing a GRE interface is live; adding or removing a WireGuard
# interface is still a port restart, and a change to its listen port restarts
# the node only. A recreated tunnel (a rekey) has a new
# interface id, and the routes into it must follow.
def _gre(dst, extra=""):
    return iface(raw=f"tunnel {{ source 10.0.1.1; destination {dst};{extra} }}")


def base_gre():
    m = base_routed()
    m[I]["gre1"] = _gre("10.0.1.10")
    m[I]["gre2"] = _gre("10.0.2.10")
    return m


TUN = ("198.18.0.0/15", "tunnel gre1")


def _add_gre_and_route(m):
    m[I]["gre1"] = _gre("10.0.1.10")
    m["tables"]["main"].append(TUN)


case("gre-add-with-route", "gre tunnel and a route into it, added/removed together (live)", base_routed,
     _add_gre_and_route, probes=["198.18.1.1"])
case("gre-route", "route into a gre tunnel add/remove", base_gre,
     appendp(["tables", "main"], TUN), probes=["198.18.1.1"])
case("gre-route-move", "route moves from one gre tunnel to another", _plus_route(base_gre, TUN),
     setp(["tables", "main", 1], ("198.18.0.0/15", "tunnel gre2")), probes=["198.18.1.1"])
case("gre-route-nh", "route into a tunnel becomes a next-hop route", _plus_route(base_gre, TUN),
     setp(["tables", "main", 1], ("198.18.0.0/15", "10.0.2.10")), probes=["198.18.1.1"])
case("gre-route-discard", "route into a tunnel becomes a discard", _plus_route(base_gre, TUN),
     setp(["tables", "main", 1], ("198.18.0.0/15", "discard")), probes=["198.18.1.1"])
case("gre-route-leak", "route into a tunnel becomes a next-table leak", _plus_route(base_gre, TUN),
     setp(["tables", "main", 1], ("198.18.0.0/15", "next-table red")), probes=["198.18.1.1"])
case("gre-rekey-under-route", "gre tunnel rekeyed (recreated) under a route into it", _plus_route(base_gre, TUN),
     setp([I, "gre1"], _gre("10.0.1.10", " key 7;")), probes=["198.18.1.1"])
case("gre-addr-over-route", "address add/remove on a prefix a tunnel route names",
     _plus_route(base_gre, ("10.0.22.0/24", "tunnel gre1")),
     appendp([I, "e9zb", "addresses"], "10.0.22.1/24"), probes=["10.0.22.9", "10.0.22.1"])

# WireGuard. The keys are fixed test constants (base64 of 32 bytes); the peer
# does not exist, so the node runs and never completes a handshake.
_WG_KEY = "GEYqbUGXWcJ0bEQgUZGlmmKq1Ms1Z3Hd6rtmJLwSjlM="
_WG_PEER = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="


def _wg(port=51820):
    return iface(["10.9.0.1/24"], raw=(
        f"driver wireguard; wireguard {{ private-key {_WG_KEY}; listen-port {port}; listen-address 10.0.1.1;"
        f" peer far {{ public-key {_WG_PEER}; endpoint 10.0.1.10:51821; allowed-ips [ 10.9.0.2/32 198.18.0.0/15 ]; }} }}"))


def base_wg():
    m = base_routed()
    m[I]["wg0"] = _wg()
    return m


WGR = ("198.18.0.0/15", "tunnel wg0")
case("wg-route", "route into a wireguard interface add/remove", base_wg,
     appendp(["tables", "main"], WGR), probes=["198.18.1.1"])
case("wg-route-nh", "route into a wireguard interface becomes a next-hop route", _plus_route(base_wg, WGR),
     setp(["tables", "main", 1], ("198.18.0.0/15", "10.0.2.10")), probes=["198.18.1.1"])
case("wg-port-under-route", "wireguard listen-port change under a route (node restart, no port restart)", _plus_route(base_wg, WGR),
     setp([I, "wg0"], _wg(51830)), probes=["198.18.1.1"])


# --- routes into tailscale interfaces ----------------------------------------
# The tailnet ranges are RIB routes of the source `tailscale`, built from the
# configuration: they are in the table the interface is bound to whether or
# not its node runs. The node here starts and never logs in (its login server
# is a closed port on loopback, so nothing leaves the box), which is the case
# the routes have to hold in: traffic for the tailnet is dropped at the tunnel,
# not sent out by the default route. A `table` change is a live rebind and the
# routes move with it; everything else about the interface is a port restart.
#
# The node has to start. One that cannot (a key file that does not exist) is
# reported differently by a boot and by a commit: the commit leaves a line in
# the degraded history and the harness compares that history, so every case
# would differ in that one line and say nothing about routes. The key file is
# a fake one the lab writes (DIFF_TS_KEY).
_TS_KEY = os.environ.get("DIFF_TS_KEY", "/nonexistent/DIFF_TS_KEY-is-not-set")


def _ts(table=None, accept=False):
    return iface(table=table, raw=(
        "driver tailscale; tailscale { hostname e9z-ts; ephemeral;"
        " auth-key-file " + _TS_KEY + "; login-server http://127.0.0.1:9;"
        + (" accept-routes;" if accept else "") + " }"))


def base_ts():
    m = base_routed()
    m[I]["ts0"] = _ts()
    m["tables"]["main"].append(("0.0.0.0/0", "10.0.2.10"))
    return m


_TS_PROBES = ["100.100.1.1", "100.64.0.1", "100.127.255.254"]
case("ts-add", "tailscale interface add/remove (port restart)", _plus_route(base_routed, ("0.0.0.0/0", "10.0.2.10")),
     setp([I, "ts0"], _ts()), probes=_TS_PROBES)
case("ts-table", "tailscale interface moves to another table (live rebind)", base_ts,
     setp([I, "ts0"], _ts(table="red")), probes=_TS_PROBES)
case("ts-accept-routes", "tailscale accept-routes on/off (port restart)", base_ts,
     setp([I, "ts0"], _ts(accept=True)), probes=_TS_PROBES)
case("ts-static-over-range", "static route for the tailnet range beside the interface", base_ts,
     appendp(["tables", "main"], ("100.64.0.0/10", "10.0.1.10")), probes=_TS_PROBES)
case("ts-static-inside-range", "static route inside the tailnet range", base_ts,
     appendp(["tables", "main"], ("100.100.0.0/16", "10.0.1.10")), probes=_TS_PROBES)
case("ts-discard-over-range", "discard for the tailnet range beside the interface", base_ts,
     appendp(["tables", "main"], ("100.64.0.0/10", "discard")), probes=_TS_PROBES)
