#!/usr/bin/env python3
"""Minimal RIB provisioning for Teraplane in pure-stdlib Python.

Same three steps as simple.sh — register a source, announce routes, withdraw —
over the management unix socket. A real integration (e.g. bridging a BGP speaker)
just calls announce()/withdraw() as routes are learned and withdrawn.

    python3 rib_agent.py            # (edit SOCK below if needed)
"""
import http.client
import json
import socket

SOCK = "/run/teraplane/api.sock"
SOURCE = "my-agent"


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
    data = resp.read()
    c.close()
    return json.loads(data) if data else {}


def register(distance=20, ttl_seconds=0):
    # ttl_seconds > 0 arms a lease: refresh (any write) before it lapses or the
    # daemon withdraws this source's routes — a crashed agent leaves nothing.
    api("PUT", f"/v1/rib/sources/{SOURCE}",
        {"distance": distance, "ttlSeconds": ttl_seconds})


def announce(routes):
    # routes: list of {"prefix": "...", "nextHop": "...", "metric": 0}
    api("POST", f"/v1/rib/sources/{SOURCE}/routes", {"routes": routes})


def withdraw_all():
    api("DELETE", f"/v1/rib/sources/{SOURCE}")


if __name__ == "__main__":
    register(distance=20)
    announce([
        {"prefix": "10.9.0.0/16", "nextHop": "192.168.1.10"},
        {"prefix": "10.20.0.0/16", "nextHop": "192.168.2.10"},
    ])
    print("announced — see them with: teractl show rib")
    # withdraw_all()   # uncomment to clean up
