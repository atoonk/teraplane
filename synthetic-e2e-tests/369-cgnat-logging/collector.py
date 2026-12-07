#!/usr/bin/env python3
"""A real syslog and IPFIX collector, for the CGNAT attribution-logging scenario.

Listens on two UDP ports and appends one line per decoded record to a file, so
the shell scenario can assert on what a collector would ACTUALLY have received
rather than on what the router says it sent.

Output lines:
  SYSLOG <MSGID> <ISADDR> <XSADDR> <PBLO> <PBHI>
  IPFIX  <natEvent> <sourceIPv4> <postNATSourceIPv4> <portRangeStart> <portRangeEnd>
  IPFIX-TEMPLATE <id> <fieldcount>
  DGRAM  <syslog|ipfix> <source-ip>:<port>     one per datagram, before its records

Usage: collector.py <syslog-port> <ipfix-port> <out-file> [bind-address]
The bind address defaults to 127.0.0.1; a scenario whose collector sits on
the far side of a dataplane port runs this in that namespace with its address.
"""
import socket, struct, sys, select, re

syslog_port, ipfix_port, out_path = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
bind_addr = sys.argv[4] if len(sys.argv) > 4 else "127.0.0.1"

ss = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
ss.bind((bind_addr, syslog_port))
si = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
si.bind((bind_addr, ipfix_port))

out = open(out_path, "a", buffering=1)

# Learned IPFIX templates: id -> list of (element_id, length)
templates = {}

SD = re.compile(r'(\w+)="([^"]*)"')


def handle_syslog(data):
    try:
        text = data.decode("utf-8", "replace")
    except Exception:
        return
    # <PRI>1 TIMESTAMP HOST APP PROCID MSGID [SD ...]
    parts = text.split(" ", 6)
    if len(parts) < 7:
        return
    msgid = parts[5]
    sd = dict(SD.findall(parts[6]))
    out.write("SYSLOG %s %s %s %s %s\n" % (
        msgid, sd.get("ISADDR", "-"), sd.get("XSADDR", "-"),
        sd.get("PBLO", "-"), sd.get("PBHI", "-")))


def handle_ipfix(data):
    if len(data) < 16:
        return
    ver, length, _exp, _seq, _dom = struct.unpack("!HHIII", data[:16])
    if ver != 10 or length != len(data):
        out.write("IPFIX-BAD version=%d len=%d actual=%d\n" % (ver, length, len(data)))
        return
    off = 16
    while off + 4 <= len(data):
        sid, slen = struct.unpack("!HH", data[off:off + 4])
        if slen < 4 or off + slen > len(data):
            return
        body = data[off + 4:off + slen]
        if sid == 2:  # template set
            p = 0
            while p + 4 <= len(body):
                tid, cnt = struct.unpack("!HH", body[p:p + 4])
                p += 4
                fields = []
                for _ in range(cnt):
                    if p + 4 > len(body):
                        break
                    eid, flen = struct.unpack("!HH", body[p:p + 4])
                    p += 4
                    if eid & 0x8000:
                        p += 4
                    fields.append((eid & 0x7FFF, flen))
                templates[tid] = fields
                out.write("IPFIX-TEMPLATE %d %d\n" % (tid, cnt))
        elif sid >= 256:
            fields = templates.get(sid)
            if not fields:
                out.write("IPFIX-ORPHAN %d\n" % sid)
            else:
                reclen = sum(f[1] for f in fields)
                if reclen:
                    for p in range(0, len(body) - reclen + 1, reclen):
                        rec = body[p:p + reclen]
                        vals = {}
                        q = 0
                        for eid, flen in fields:
                            raw = rec[q:q + flen]
                            q += flen
                            vals[eid] = int.from_bytes(raw, "big")
                        ip = lambda v: ".".join(str((v >> s) & 255) for s in (24, 16, 8, 0))
                        out.write("IPFIX %d %s %s %s %s\n" % (
                            vals.get(230, -1), ip(vals.get(8, 0)), ip(vals.get(225, 0)),
                            vals.get(361, "-"), vals.get(362, "-")))
        off += slen


while True:
    r, _, _ = select.select([ss, si], [], [], 60)
    if not r:
        break
    for s in r:
        data, peer = s.recvfrom(65535)
        out.write("DGRAM %s %s:%d\n" % ("syslog" if s is ss else "ipfix", peer[0], peer[1]))
        if s is ss:
            handle_syslog(data)
        else:
            handle_ipfix(data)
