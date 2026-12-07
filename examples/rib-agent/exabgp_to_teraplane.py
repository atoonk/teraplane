#!/usr/bin/env python3
"""exabgp -> Teraplane RIB bridge.

Run as an exabgp `process` with `encoder json`. exabgp streams parsed BGP
updates to this script's stdin as one JSON object per line; we translate each
announced prefix into a POST to the Teraplane RIB and each withdrawn prefix
into a DELETE. Every learned route lands under one ephemeral source named
"exabgp" (administrative distance 20, the eBGP convention), carrying a lease
that we refresh on each update so a dead bridge is auto-withdrawn.

No dependencies beyond the standard library. Wire it up in exabgp.conf:

    process teraplane {
        run /usr/local/bin/exabgp_to_teraplane.py;
        encoder json;
    }
    neighbor 203.0.113.1 {
        ...
        api { processes [ teraplane ]; }
    }
"""
import http.client
import json
import socket
import sys

SOCK = "/run/teraplane/api.sock"
SOURCE = "exabgp"
DISTANCE = 20
TTL_SECONDS = 30   # lease; refreshed on every update


class _UnixConn(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost")
        self._path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect(self._path)


def api(method, path, body=None):
    c = _UnixConn(SOCK)
    c.request(method, path, json.dumps(body) if body is not None else None,
              {"Content-Type": "application/json"})
    resp = c.getresponse()
    resp.read()
    c.close()
    return resp.status


def register():
    api("PUT", f"/v1/rib/sources/{SOURCE}",
        {"distance": DISTANCE, "ttlSeconds": TTL_SECONDS})


def announce(routes):
    if routes:
        api("POST", f"/v1/rib/sources/{SOURCE}/routes", {"routes": routes})


def withdraw(prefix, table="main"):
    # the prefix slash MUST be percent-encoded (10.9.0.0/16 -> 10.9.0.0%2F16)
    api("DELETE", f"/v1/rib/sources/{SOURCE}/routes/{table}/{prefix.replace('/', '%2F')}")


def handle_update(update):
    """Walk one exabgp `update` object's announce/withdraw NLRI."""
    for family in ("ipv4 unicast", "ipv6 unicast"):
        ann = update.get("announce", {}).get(family, {})
        # announce is keyed by next-hop: { "<next-hop>": [ {"nlri": "p/l"}, ... ] }
        for next_hop, nlris in ann.items():
            routes = [{"prefix": n["nlri"], "nextHop": next_hop} for n in nlris]
            announce(routes)
        for n in update.get("withdraw", {}).get(family, []):
            withdraw(n["nlri"])


def main():
    register()
    for line in sys.stdin:                      # exabgp feeds one JSON msg per line
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        if msg.get("type") != "update":
            # keepalive/notification/state — a heartbeat opportunity: refresh lease
            register()
            continue
        update = msg.get("neighbor", {}).get("message", {}).get("update", {})
        if update:
            handle_update(update)
        else:
            register()                          # end-of-RIB etc. — keep the lease warm


if __name__ == "__main__":
    main()
