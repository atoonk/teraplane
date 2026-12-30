#!/usr/bin/env python3
"""Differential harness: does a LIVE commit reach the state a fresh boot builds?

For a config pair (A, B) it compares, after normalising what legitimately
varies (counters, timestamps, ifindexes, generations, uptime):

  fresh-B  vs  boot A, commit B          the forward edit
  fresh-A  vs  boot B, commit A          the reverse edit (teardown of boot state)
  fresh-A  vs  boot A, commit B, commit A the round trip

"State" is everything the API and the CLI expose (every /v1/state/* view,
the RIB, a FIB lookup per address of interest per table, the BGP per-neighbor
RIBs) plus the Linux objects the daemon owns: its twins (MTU, MAC, flags,
master, addresses, routes) and the dataplane veths it binds.

The class it hunts is state built at boot or at a port restart that a live
commit never updates or never withdraws (f352f54, db0e968, 3f7f5ba).

It does not build topology. The lab that drives it (460-diff-commit-vs-boot)
creates the namespaces and veths and passes them in; this file owns only the
daemons it starts, and kills only those.

Usage (normally via the lab):
  diffharness.py --teraplane BIN --workdir DIR --out DIR --cases cases.py [--only a,b] [--repeat N]
"""
import argparse
import difflib
import http.client
import importlib.util
import ipaddress
import json
import os
import re
import signal
import socket
import subprocess
import sys
import time

# --- the unix-socket API ----------------------------------------------------


class UnixHTTP(http.client.HTTPConnection):
    def __init__(self, path, timeout=10):
        super().__init__("localhost", timeout=timeout)
        self._path = path

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self._path)
        self.sock = s


def api(sock, method, path, body=None, timeout=20):
    """Returns (http status, decoded envelope or None)."""
    c = UnixHTTP(sock, timeout=timeout)
    try:
        hdr = {}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            hdr["Content-Type"] = "application/json"
        c.request(method, path, body=data, headers=hdr)
        r = c.getresponse()
        raw = r.read()
        try:
            return r.status, json.loads(raw)
        except ValueError:
            return r.status, {"raw": raw.decode(errors="replace")}
    finally:
        c.close()


def result(env):
    if isinstance(env, dict) and "result" in env:
        return env["result"]
    return env


# --- normalisation ------------------------------------------------------------
#
# Keys dropped wherever they appear. Each one is something that legitimately
# differs between two runs that hold the same configuration: a traffic counter,
# a clock, a kernel-assigned index, or a generation number that counts commits.
# A count of OBJECTS (routes, neighbors, subscribers, members) is deliberately
# kept: "the twin holds 3 routes after a boot and 5 after a commit" is exactly
# the shape of the bug class.
DROP_KEYS = {
    # clocks and generations
    "uptimeSec", "uptime", "generation", "time", "since", "age", "ageSec",
    "lastChange", "lastUpdate", "established", "establishedAt", "lastError",
    "lastEstablished", "downtime", "lastSeen", "expires", "expiresIn", "created",
    "updated", "timestamp", "ts", "elapsed", "ageMs", "idleSec", "lastRx",
    "lastTx", "nextRetry", "uptimeMs", "timeSinceLast", "linkSince",
    # kernel-assigned indices
    "ifindex", "ifIndex", "vif", "link_index", "fd",
    # traffic counters
    "rxPackets", "rxBytes", "txPackets", "txBytes", "rxDrops", "txDrops",
    "drops", "errors", "calls", "vectors", "vectorsPerCall", "hits", "bytes",
    "packets", "implicitDenies", "switched", "switchedBytes", "imposed",
    "imposedBytes", "disposed", "disposedBytes", "snat", "dnat", "passthrough",
    "matched", "returned", "expired", "cleared", "tableFull", "indexFull",
    "records", "interim", "exported", "dropped", "buffered", "messages",
    "sendFails", "redecided", "appResteered", "appRewalks", "noMember",
    "injected", "punted", "received", "sent", "updatesReceived", "updatesSent",
    "messagesReceived", "messagesSent", "flaps", "rxErrors", "txErrors",
    "notifications", "keepalives", "opens", "refreshes", "withdrawals",
    "panics", "outOfPorts", "msgRcvd", "msgSent", "uptimeSecs",
    # NAT and flow tables: sessions are made by traffic and are MEANT to
    # survive a commit (session persistence), so they are not config state.
    "mappings", "sessActive", "sessCreated", "portsFree", "portsUsed", "util",
    "icmp", "tcp", "udp", "other", "active", "v4Active", "v6Active",
    "indexUsed", "indexEntries", "subscribers",
    # What the NAT sweep did, which goes on with the clock, and the sessions that a change of the rules ended.
    "sessExpired", "sessCleared", "sweepPasses", "sweepExamined", "sweepOwing", "sweepLagSec",
}
# Keys whose name says counter: anything ending in these.
DROP_SUFFIX = ("Packets", "Pkts", "Bytes", "Drops", "Hits", "Errors", "Count_", "Ns", "Ms")


def drop_key(k):
    if k in DROP_KEYS:
        return True
    return any(k.endswith(s) for s in DROP_SUFFIX)


def norm(v):
    if isinstance(v, dict):
        return {k: norm(x) for k, x in sorted(v.items()) if not drop_key(k)}
    if isinstance(v, list):
        items = [norm(x) for x in v]
        # Order of a list of objects is not state: sort by canonical form.
        return sorted(items, key=lambda x: json.dumps(x, sort_keys=True))
    return v


def flatten(v, prefix=""):
    """path = value lines; a diff of these names exactly what changed."""
    out = []
    if isinstance(v, dict):
        if not v:
            out.append(f"{prefix} = {{}}")
        for k, x in v.items():
            out += flatten(x, f"{prefix}.{k}" if prefix else k)
    elif isinstance(v, list):
        if not v:
            out.append(f"{prefix} = []")
        for x in v:
            # Index-free: a list element is named by its own content so one
            # extra element does not renumber every line after it.
            ident = ident_of(x)
            out += flatten(x, f"{prefix}[{ident}]")
    else:
        out.append(f"{prefix} = {json.dumps(v)}")
    return out


IDENT_KEYS = ("name", "interface", "prefix", "ip", "ifname", "dst", "local",
              "label", "address", "neighbor", "peer", "id", "hostIf", "table")


def ident_of(x):
    if isinstance(x, dict):
        parts = [f"{k}={x[k]}" for k in IDENT_KEYS if k in x and not isinstance(x[k], (dict, list))]
        if parts:
            return ",".join(parts[:3])
        return json.dumps(x, sort_keys=True)[:60]
    return json.dumps(x)


# --- daemon lifecycle ----------------------------------------------------------


class Daemon:
    def __init__(self, teraplane, workdir, tag):
        self.teraplane = teraplane
        self.workdir = workdir
        self.tag = tag
        self.sock = os.path.join(workdir, f"{tag}.sock")
        self.proc = None
        self.log = os.path.join(workdir, f"{tag}.log")

    def start(self, conf_text):
        # A fresh copy of the config file for every boot: a commit REWRITES the
        # file it was booted from, so reusing one silently boots the last
        # commit instead of the config the case names.
        conf = os.path.join(self.workdir, f"{self.tag}.conf")
        with open(conf, "w") as f:
            f.write(conf_text)
        try:
            os.unlink(self.sock)
        except FileNotFoundError:
            pass
        self.proc = subprocess.Popen(
            [self.teraplane, "-config", conf, "-socket", self.sock, "-state-dir", "",
             "-log-level", "info"],
            stdout=open(self.log, "w"), stderr=subprocess.STDOUT,
            start_new_session=True)
        register_pid(self.proc.pid)
        for _ in range(150):
            if self.proc.poll() is not None:
                raise RuntimeError(f"teraplane exited at boot (rc {self.proc.returncode}): "
                                   + open(self.log).read()[-3000:])
            if os.path.exists(self.sock):
                try:
                    st, _ = api(self.sock, "GET", "/v1/status", timeout=2)
                    if st == 200:
                        return
                except OSError:
                    pass
            time.sleep(0.1)
        raise RuntimeError("teraplane socket never answered: " + open(self.log).read()[-3000:])

    def stop(self):
        if not self.proc:
            return
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                print(f"  WARN pid {self.proc.pid} ignored SIGTERM for 10s; SIGKILL", flush=True)
                self.proc.kill()
                self.proc.wait()
        unregister_pid(self.proc.pid)
        self.proc = None

    def commit(self, conf_text):
        st, env = api(self.sock, "PUT", "/v1/config/candidate", {"text": conf_text})
        if st != 200:
            return False, {"stage": "candidate", "status": st, "body": env}
        st, env = api(self.sock, "POST", "/v1/config/commit", {}, timeout=60)
        if st != 200:
            return False, {"stage": "commit", "status": st, "body": env}
        return True, result(env)


_PIDS = set()
_PIDFILE = None


def register_pid(p):
    _PIDS.add(p)
    _write_pids()


def unregister_pid(p):
    _PIDS.discard(p)
    _write_pids()


def _write_pids():
    if _PIDFILE:
        with open(_PIDFILE, "w") as f:
            f.write("\n".join(str(p) for p in _PIDS))


def kill_own():
    for p in list(_PIDS):
        try:
            os.kill(p, signal.SIGTERM)
        except ProcessLookupError:
            pass
    deadline = time.time() + 10
    while time.time() < deadline and any(_alive(p) for p in _PIDS):
        time.sleep(0.1)
    for p in list(_PIDS):
        if _alive(p):
            os.kill(p, signal.SIGKILL)


def _alive(p):
    try:
        os.kill(p, 0)
        return True
    except ProcessLookupError:
        return False


# --- observing ------------------------------------------------------------------

ENDPOINTS = [
    "/v1/status", "/v1/config/active", "/v1/state/interfaces",
    "/v1/state/neighbors", "/v1/state/tables", "/v1/state/bridge-domains",
    "/v1/state/tunnels", "/v1/state/bonds", "/v1/state/policers",
    "/v1/rib/sources", "/v1/ports", "/v1/prefix-sets", "/v1/state/forwarding",
    "/v1/state/bgp", "/v1/state/bmp", "/v1/state/linux-cp", "/v1/state/mpls",
    "/v1/state/wireguard", "/v1/state/tailscale", "/v1/state/nat",
    "/v1/state/acl",
    "/v1/state/flows", "/v1/state/dpi", "/v1/state/lb", "/v1/state/lb/agents",
    "/v1/state/geoip", "/v1/state/graph", "/v1/state/workers",
]

IP_RE = re.compile(r"(?<![\w:.])((?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{0,4}){2,7})(?:/(\d{1,3}))?(?![\w:.])")


def addresses_of_interest(texts, extra):
    """Every address in either config, the .5 / ::5 host inside each prefix,
    and the extra probes the case names."""
    out = set(extra)
    for t in texts:
        for m in IP_RE.finditer(t):
            try:
                a = ipaddress.ip_address(m.group(1))
            except ValueError:
                continue
            out.add(str(a))
            if m.group(2):
                try:
                    n = ipaddress.ip_network(f"{a}/{m.group(2)}", strict=False)
                    if n.num_addresses > 8:
                        out.add(str(n.network_address + 5))
                except ValueError:
                    pass
    return sorted(out, key=lambda s: (":" in s, s))


def sh(*cmd):
    r = subprocess.run(cmd, capture_output=True, text=True)
    return r.stdout


def ipj(*args):
    out = sh("ip", "-j", *args)
    try:
        return json.loads(out) if out.strip() else []
    except ValueError:
        return {"raw": out}


LINK_KEEP = ("ifname", "mtu", "address", "flags", "operstate", "master", "link",
             "promiscuity", "linkinfo", "group", "allmulti")


def linux_state(prefixes):
    """The Linux objects the daemon owns or binds: every link whose name starts
    with one of `prefixes` (the case's veths, lcp-* twins, named host-ifs)."""
    links = ipj("-d", "link", "show")
    mine = [l for l in links if isinstance(l, dict)
            and any(l.get("ifname", "").startswith(p) for p in prefixes)]
    out = {}
    for l in mine:
        name = l["ifname"]
        info = {k: l.get(k) for k in LINK_KEEP if k in l}
        if "flags" in info:
            info["flags"] = sorted(info["flags"])
        li = l.get("linkinfo") or {}
        info["linkinfo"] = {"kind": li.get("info_kind"),
                            "vlan_id": (li.get("info_data") or {}).get("id"),
                            "slave": li.get("info_slave_kind")}
        addrs = ipj("addr", "show", "dev", name)
        al = []
        for a in addrs:
            for ai in a.get("addr_info", []):
                al.append(f"{ai.get('local')}/{ai.get('prefixlen')} scope {ai.get('scope')}")
        info["addresses"] = sorted(al)
        rts = []
        for fam in ("-4", "-6"):
            for r in ipj(fam, "route", "show", "table", "all", "dev", name):
                if not isinstance(r, dict):
                    continue
                keep = {k: r.get(k) for k in ("dst", "gateway", "table", "protocol",
                                              "scope", "type", "prefsrc", "metric") if k in r}
                rts.append(keep)
        info["routes"] = sorted(rts, key=lambda x: json.dumps(x, sort_keys=True))
        out[name] = info
    return out


def dump(d, case, addrs):
    st = {}
    for ep in ENDPOINTS:
        try:
            code, env = api(d.sock, "GET", ep)
        except OSError as e:
            st[ep] = {"error": str(e)}
            continue
        r = result(env)
        if ep == "/v1/config/active" and isinstance(r, dict):
            # The text is compared modulo whitespace: a commit stores the
            # candidate text, a boot the file; both are the same config.
            r = {"text": " ".join((r.get("text") or "").split())}
        if ep == "/v1/state/graph" and isinstance(r, list):
            # The nodes packets can reach. A feature node a commit switched
            # off keeps its line for its counters, marked off; a boot that
            # never had it on does not list it, and both are the same graph.
            # One left on by a commit that should have switched it off has no
            # mark, and shows here.
            r = [x.get("name") for x in r if not x.get("off")]
        st[ep] = {"status": code, "result": r}
    tables = []
    tr = st.get("/v1/state/tables", {}).get("result")
    if isinstance(tr, list):
        tables = sorted(t.get("name") for t in tr if isinstance(t, dict))
    for t in sorted(set(tables) | set(case.get("tables", []))):
        code, env = api(d.sock, "GET", f"/v1/state/routes?table={t}")
        st[f"/v1/state/routes?table={t}"] = {"status": code, "result": result(env)}
        code, env = api(d.sock, "GET", f"/v1/rib?table={t}")
        st[f"/v1/rib?table={t}"] = {"status": code, "result": result(env)}
        for a in addrs:
            code, env = api(d.sock, "GET", f"/v1/state/lookup?ip={a}&table={t}")
            st[f"lookup {t} {a}"] = {"status": code, "result": result(env)}
    bgp = st.get("/v1/state/bgp", {}).get("result") or {}
    for n in (bgp.get("neighbors") or []) if isinstance(bgp, dict) else []:
        ip = n.get("address") or n.get("neighbor") or n.get("ip")
        if ip:
            code, env = api(d.sock, "GET", f"/v1/state/bgp/neighbors/{ip}/routes")
            st[f"bgp-routes {ip}"] = {"status": code, "result": result(env)}
    st["linux"] = linux_state(case["linux_prefixes"])
    # Neighbours the daemon LEARNED (ARP/ND it answered or solicited, or the
    # kernel imported through a twin) are a function of traffic, not of the
    # config: a peer the daemon talked to before a commit stays resolved,
    # with its glean /32, until it ages out. They are recorded so the
    # comparison can set them aside, and checked separately (learned_invariant).
    nb = st.get("/v1/state/neighbors", {}).get("result") or []
    st["_learned"] = sorted({n.get("ip") for n in nb if isinstance(n, dict)
                             and n.get("origin") in ("learned", "kernel")})
    # Dynamic MAC entries are learned from traffic: set aside, except one on
    # an interface that is no longer a member of the domain, which is a leak.
    bds = st.get("/v1/state/bridge-domains", {}).get("result")
    orphans = []
    if isinstance(bds, list):
        for bd in bds:
            if not isinstance(bd, dict):
                continue
            mem = set(bd.get("members") or []) | {bd.get("bvi")}
            for m in bd.get("macs") or []:
                if not m.get("static") and m.get("iface") not in mem:
                    orphans.append(f"{bd.get('name')}:{m.get('mac')}@{m.get('iface')}")
            bd["macs"] = [m for m in bd.get("macs") or [] if m.get("static")]
    st["bridge_mac_orphans"] = sorted(orphans)
    # Glean host routes (a /32 or /128 the dataplane installs for a neighbour
    # it resolved on a connected subnet: next hop == the prefix itself) are the
    # same traffic-derived state in the FIB; they are set aside here.
    for k in [k for k in st if k.startswith("/v1/state/routes?table=")]:
        rs = st[k].get("result")
        if isinstance(rs, list):
            st[k]["result"] = [r for r in rs if not (
                isinstance(r, dict) and r.get("origin") in ("neighbor", "static")
                and r.get("prefix", "").split("/")[0] == r.get("nextHop")
                and r.get("prefix", "").split("/")[-1] in ("32", "128"))]
    # ...but a learned neighbour on an interface the config no longer has is
    # not traffic, it is a leak, and is compared like everything else.
    ifs = st.get("/v1/state/interfaces", {}).get("result") or []
    names = {i.get("name") for i in ifs if isinstance(i, dict)}
    st["learned_orphans"] = sorted(f"{n.get('ip')}@{n.get('interface')}" for n in nb
                                   if isinstance(n, dict) and n.get("origin") in ("learned", "kernel")
                                   and n.get("interface") not in names)
    return norm(st)


def bgp_ready(d, want):
    """True when every neighbor the config names is Established."""
    if not want:
        return True
    _, env = api(d.sock, "GET", "/v1/state/bgp")
    r = result(env) or {}
    got = {}
    for n in r.get("neighbors") or []:
        ip = n.get("address") or n.get("neighbor") or n.get("ip")
        got[ip] = str(n.get("sessionState") or n.get("state") or "").lower()
    return all("establish" in got.get(w, "") for w in want)


def settle(d, case, conf_text, addrs, min_wait=2.0, max_wait=40.0):
    """Dump until two consecutive dumps agree (and BGP is up when configured).
    Returns (dump, settled?)."""
    want_bgp = re.findall(r"neighbor\s+(\S+)\s*\{\s*peer-as", conf_text)
    t0 = time.time()
    time.sleep(min_wait)
    prev = None
    while True:
        cur = dump(d, case, addrs)
        ready = bgp_ready(d, want_bgp)
        if ready and prev is not None and cur == prev:
            return with_behaviour(cur, case), True
        if time.time() - t0 > max_wait:
            return with_behaviour(cur, case), False
        prev = cur if ready else None
        time.sleep(1.0 if want_bgp else 0.5)


def with_behaviour(st, case):
    """Behavioural probes, run once per arm AFTER the state dump: pings and
    connects whose outcome depends on state no view shows directly (the host
    stack's addresses, a twin's table, an MTU in the forwarding path). Only
    the outcome is recorded. The traffic they make is set aside by
    traffic_filter in the arm that follows."""
    res = {}
    for label, argv in case.get("behaviour", []):
        r = subprocess.run(argv, capture_output=True)
        res[label] = "ok" if r.returncode == 0 else "fail"
    if res:
        st = dict(st)
        st["behaviour"] = res
    return st


def twins_gone(prefixes, base_links):
    """After a daemon stops, the links it created must go. Returns the names
    still present that were not there before the daemon started."""
    now = set(linux_state(prefixes).keys())
    return sorted(now - base_links)


# --- the comparison ------------------------------------------------------------


def traffic_filter(a, b):
    """Patterns for lines that differ only because one arm has talked to a
    host the other has not yet (see dump): the learned neighbour itself, its
    glean host route, the FIB lookup of that address, and the FIB route count."""
    la, lb = set(a.get("_learned", [])), set(b.get("_learned", []))
    pats = []
    for ip in la | lb:
        e = re.escape(ip)
        pats += [rf"^[-+]/v1/state/neighbors\.result\[interface=[^,\]]*,ip={e}\]",
                 rf"^[-+]/v1/state/routes\?table=\S+\.result\[interface=[^,\]]*,prefix={e}/(32|128),",
                 rf"^[-+]lookup \S+ {e}\.result\.fib\.",
                 r"^[-+]/v1/state/tables\.result\[name=[^\]]*\]\.routes = ",
                 r"^[-+]/v1/state/linux-cp\.result\.pairs\[.*\]\.neighbors = ",
                 r"^[-+]_learned"]
    # Resolution state of a lookup is the neighbour's, not the route's.
    pats += [r"^[-+]lookup \S+ \S+\.result\.fib\.neighbor(Mac|State) = "]
    if la or lb:
        # ...and so is whether a route through a learned next hop is
        # "resolved": one arm has ARPed for it, the other not yet.
        pats += [r"^[-+]/v1/state/routes\?table=\S+\.result\[.*\]\.resolved = ",
                 r"^[-+]lookup \S+ \S+\.result\.fib\.resolved = ",
                 r"^[-+]/v1/state/neighbors\.result\[interface=[^,\]]*,ip=[^\]]*\]\.(state|mac|resolved) = ",
                 # An arm with no neighbour at all prints its table as one
                 # line (null) where the other arm has only what it learned
                 # from traffic. A neighbour that is not traffic-derived still
                 # shows: its own lines are not set aside.
                 r"^[-+]/v1/state/neighbors\.result = (null|\[\])$"]
    return [re.compile(p) for p in pats], sorted(la ^ lb)


def diff(a, b, la, lb):
    fa = flatten(a)
    fb = flatten(b)
    return list(difflib.unified_diff(sorted(fa), sorted(fb), la, lb, n=0, lineterm=""))


def run_case(name, case, args, notes):
    A, B = case["a"], case["b"]
    addrs = addresses_of_interest([A, B], case.get("probes", []))
    prefixes = case["linux_prefixes"]
    outdir = os.path.join(args.out, name)
    os.makedirs(outdir, exist_ok=True)
    base_links = set(linux_state(prefixes).keys())
    dumps = {}
    d = Daemon(args.teraplane, args.workdir, "e9z")

    def stimulate(text):
        # A case may poke the Linux side after the daemon settles (a routing
        # daemon installing a route on a twin, say) so that state which is only
        # CONSULTED later, like the table a twin's imports land in, becomes
        # observable. Commands run in the same order in every arm.
        for cmd in case.get("stimulus", []):
            subprocess.run(cmd, capture_output=True)
        if case.get("stimulus"):
            return settle(d, case, text, addrs)
        return None

    def boot(text, label):
        if case.get("before_boot"):
            case["before_boot"]()
        d.start(text)
        s, ok = settle(d, case, text, addrs)
        r = stimulate(text)
        if r:
            s, ok = r
        if not ok:
            notes.append(f"{label}: state did not settle within the window")
        return s

    def live(text, label):
        ok, res = d.commit(text)
        with open(os.path.join(outdir, f"{label}.commit.json"), "w") as f:
            json.dump(res, f, indent=1, sort_keys=True)
        if not ok:
            notes.append(f"{label}: COMMIT FAILED: {json.dumps(res)[:600]}")
        elif isinstance(res, dict) and res.get("warnings"):
            notes.append(f"{label}: commit warned: {res['warnings']}")
        s, ok2 = settle(d, case, text, addrs)
        r = stimulate(text)
        if r:
            s, ok2 = r
        if not ok2:
            notes.append(f"{label}: state did not settle within the window")
        return s, ok, res

    def stop(label):
        alive = d.proc is not None and d.proc.poll() is None
        if d.proc is not None and not alive:
            notes.append(f"{label}: DAEMON DIED (rc {d.proc.returncode}) before stop")
        d.stop()
        try:
            with open(d.log) as src, open(os.path.join(outdir, f"{label}.daemon.log"), "w") as dst:
                dst.write(src.read())
        except OSError:
            pass
        left = []
        for _ in range(50):
            left = twins_gone(prefixes, base_links)
            if not left:
                break
            time.sleep(0.2)
        if left:
            notes.append(f"{label}: links outlived the daemon: {left}")
            for l in left:
                sh("ip", "link", "del", l)

    # arm 1: boot A, commit B, commit A
    try:
        dumps["fresh-A"] = boot(A, "fresh-A")
        dumps["live-B"], okB, resB = live(B, "A->B")
        if okB:
            dumps["round-trip-A"], _, _ = live(A, "A->B->A")
    finally:
        stop("arm1")
    # arm 2: boot B, commit A
    try:
        dumps["fresh-B"] = boot(B, "fresh-B")
        dumps["live-A"], _, _ = live(A, "B->A")
    finally:
        stop("arm2")

    for k, v in dumps.items():
        with open(os.path.join(outdir, f"{k}.json"), "w") as f:
            json.dump(v, f, indent=1, sort_keys=True)

    comparisons = [("fresh-B", "live-B", "A->B"), ("fresh-A", "live-A", "B->A"),
                   ("fresh-A", "round-trip-A", "A->B->A")]
    ignore = [re.compile(p) for p in case.get("ignore", [])]
    findings = []
    for fx, lx, what in comparisons:
        if fx not in dumps or lx not in dumps:
            continue
        lines = diff(dumps[fx], dumps[lx], fx, lx)
        tpats, tips = traffic_filter(dumps[fx], dumps[lx])
        body = [l for l in lines[2:] if not l.startswith("@@")
                and not any(p.search(l) for p in ignore + tpats)]
        if tips and len(body) < len([l for l in lines[2:] if not l.startswith("@@")]):
            notes.append(f"{what}: set aside traffic-derived differences for learned neighbour(s) {tips}")
        tag = what.replace('>', '')
        if len(lines) > 2:
            with open(os.path.join(outdir, f"diff-{tag}.raw.txt"), "w") as f:
                f.write("\n".join(lines) + "\n")
        if body:
            findings.append((what, body))
            with open(os.path.join(outdir, f"diff-{tag}.txt"), "w") as f:
                f.write("\n".join(lines[:2] + body) + "\n")
    # A pair whose two configs observe identically is a vacuous case: the knob
    # never reached any observable, so a green result there asserts nothing.
    vac = diff(dumps.get("fresh-A", {}), dumps.get("fresh-B", {}), "A", "B")
    vacuous = len(vac) <= 2
    return findings, notes, vacuous


def write_summary(out, summary):
    with open(os.path.join(out, "summary.json"), "w") as f:
        json.dump([{"case": c, "knob": k, "pass": p, "failed": w, "notes": n, "vacuous": v}
                   for c, k, p, w, n, v in summary], f, indent=1)


def main():
    global _PIDFILE
    ap = argparse.ArgumentParser()
    ap.add_argument("--teraplane", required=True)
    ap.add_argument("--workdir", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--cases", required=True)
    ap.add_argument("--only", default="")
    ap.add_argument("--repeat", type=int, default=1)
    ap.add_argument("--pidfile", default="")
    args = ap.parse_args()
    _PIDFILE = args.pidfile or None

    def on_term(signum, frame):
        kill_own()
        sys.exit(143)
    signal.signal(signal.SIGTERM, on_term)
    signal.signal(signal.SIGINT, on_term)

    spec = importlib.util.spec_from_file_location("cases", args.cases)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    cases = mod.CASES
    only = [x for x in args.only.split(",") if x]
    names = [n for n in cases if not only or any(re.fullmatch(o, n) for o in only)]
    if not names:  # a selection that matches nothing must not read as a green run
        print(f"no case matches --only {args.only!r} (full-match regexes against the names in {args.cases})")
        sys.exit(2)
    os.makedirs(args.out, exist_ok=True)
    summary = []
    total_fail = 0
    try:
        for name in names:
            for rep in range(args.repeat):
                label = name if args.repeat == 1 else f"{name}#{rep + 1}"
                print(f"\n== {label}: {cases[name].get('knob', '')} ==", flush=True)
                t0 = time.time()
                notes = []
                try:
                    findings, notes, vacuous = run_case(label, cases[name], args, notes)
                except Exception as e:  # a case that cannot run is a failure, not a skip
                    import traceback
                    findings, notes, vacuous = [("harness", [f"error: {e}"] + traceback.format_exc().splitlines()[-6:])], notes, False
                for n in notes:
                    print(f"  NOTE {n}", flush=True)
                if vacuous:
                    print("  WARN vacuous pair: A and B observe identically", flush=True)
                if findings:
                    total_fail += 1
                    for what, body in findings:
                        print(f"  FAIL {what}: {len(body)} differing lines", flush=True)
                        for l in body[:40]:
                            print(f"       {l}", flush=True)
                        if len(body) > 40:
                            print(f"       ... ({len(body) - 40} more, see {args.out}/{label})", flush=True)
                else:
                    print(f"  PASS live commit == fresh boot, all three comparisons ({time.time() - t0:.0f}s)", flush=True)
                summary.append((label, cases[name].get("knob", ""), not findings,
                                [w for w, _ in findings], notes, vacuous))
                write_summary(args.out, summary)  # after every case: a timeout keeps what ran
    finally:
        kill_own()
    write_summary(args.out, summary)
    print("\n== summary ==")
    for c, k, p, w, n, v in summary:
        tag = "PASS" if p else "FAIL"
        extra = (" [" + ", ".join(w) + "]") if w else ""
        extra += " (vacuous)" if v else ""
        extra += f" ({len(n)} notes)" if n else ""
        print(f"  {tag} {c}{extra}")
    print(f"\n  {len(summary) - total_fail} passed, {total_fail} failed; dumps in {args.out}")
    sys.exit(1 if total_fail else 0)


if __name__ == "__main__":
    main()
