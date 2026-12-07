#!/usr/bin/env python3
"""A minimal IPFIX and NetFlow v9 collector, for scenario 405.

It decodes only what Teraplane's flow export sends: an IPFIX (RFC 7011) or
v9 (RFC 3954) header, template sets, options template sets, and data sets
for templates 324 (v4), 325 (v6) and 326 (the interface-name options
records), including IPFIX's one variable-length IE, applicationName, which v9
carries as a fixed NUL-padded string. Records are appended to a file as JSON,
one per line, with the packet's "version" (9 or 10), so the shell can assert
on them.

It is deliberately independent of Teraplane's own encoder: a collector that
shared the encoder's assumptions could not catch the encoder being wrong.
"""
import json, socket, struct, sys, ipaddress

IE_NAMES = {
    1: "octets", 2: "packets", 4: "proto", 5: "tos", 6: "tcpFlags",
    7: "srcPort", 8: "srcIP4", 10: "inIf", 11: "dstPort", 12: "dstIP4",
    14: "outIf", 15: "nextHop4", 16: "srcAS", 17: "dstAS", 27: "srcIP6",
    28: "dstIP6", 62: "nextHop6", 82: "ifName", 96: "app", 136: "endReason",
    152: "start", 153: "end", 233: "fwEvent", 234: "vrf",
}


def decode_value(ie, raw):
    if ie in (8, 12, 15):
        return str(ipaddress.IPv4Address(raw))
    if ie in (27, 28, 62):
        return str(ipaddress.IPv6Address(raw))
    if ie in (96, 82):  # NUL padded when fixed-length (v9, and ifName in both)
        return raw.rstrip(b"\0").decode("utf-8", "replace")
    return int.from_bytes(raw, "big")


def parse_template_set(body, templates, options=False):
    b = 0
    while b + 4 <= len(body):
        tid, cnt = struct.unpack("!HH", body[b:b + 4])
        b += 4
        if options:  # RFC 7011 §3.4.2.2: the scope field count follows
            b += 2
        fields = []
        for _ in range(cnt):
            ie, ln = struct.unpack("!HH", body[b:b + 4])
            b += 4
            if ie & 0x8000:  # enterprise-specific: skip the PEN
                b += 4
            fields.append((ie & 0x7fff, ln))
        templates[tid] = fields


def parse_v9_template_set(body, templates, options=False):
    # RFC 3954 §5.2/§6.1. An options template declares scope and option
    # LENGTHS in octets; its scope field types are the v9 scope kinds
    # (2 = interface), which the record decoder maps back to ingressInterface
    # so both formats produce the same JSON.
    b = 0
    while b + 4 <= len(body):
        if options:
            if b + 6 > len(body):
                break
            tid, slen, olen = struct.unpack("!HHH", body[b:b + 6])
            b += 6
            if tid == 0:  # padding
                break
            fields = []
            for i in range((slen + olen) // 4):
                ft, ln = struct.unpack("!HH", body[b:b + 4])
                b += 4
                if i < slen // 4 and ft == 2:
                    ft = 10  # ingressInterface, as the IPFIX template says
                fields.append((ft, ln))
        else:
            tid, cnt = struct.unpack("!HH", body[b:b + 4])
            b += 4
            if tid == 0:
                break
            fields = []
            for _ in range(cnt):
                ft, ln = struct.unpack("!HH", body[b:b + 4])
                b += 4
                fields.append((ft, ln))
        templates[tid] = fields


def parse_data_set(sid, body, fields, out, version, seq):
    # A set may be padded to a 4-byte boundary (RFC 7011 §3.3.1, RFC 3954
    # §5.3), so stop when what is left cannot hold another record rather than
    # parsing the padding.
    minrec = sum(1 if ln == 65535 else ln for _, ln in fields)
    b = 0
    while b + minrec <= len(body):
        rec = {"template": sid, "version": version, "seq": seq}
        for ie, ln in fields:
            if ln == 65535:  # RFC 7011 §7: variable length
                ln = body[b]
                b += 1
                if ln == 255:  # 3-byte form
                    ln = struct.unpack("!H", body[b:b + 2])[0]
                    b += 2
            if b + ln > len(body):
                return
            rec[IE_NAMES.get(ie, "ie%d" % ie)] = decode_value(ie, body[b:b + ln])
            b += ln
        out.write(json.dumps(rec) + "\n")


def handle(data, templates, out):
    if len(data) < 16:
        return
    ver = struct.unpack("!H", data[:2])[0]
    if ver == 10:
        _ver, mlen, _exp, seq, _dom = struct.unpack("!HHIII", data[:16])
        off, tmpl_id, opt_id = 16, 2, 3
        parse_tmpl = parse_template_set
    elif ver == 9:
        if len(data) < 20:
            return
        _ver, _count, _up, _secs, seq, _src = struct.unpack("!HHIIII", data[:20])
        mlen = len(data)
        off, tmpl_id, opt_id = 20, 0, 1
        parse_tmpl = parse_v9_template_set
    else:
        return
    while off + 4 <= min(mlen, len(data)):
        sid, slen = struct.unpack("!HH", data[off:off + 4])
        if slen < 4:
            break
        body, off = data[off + 4:off + slen], off + slen
        if sid == tmpl_id:
            parse_tmpl(body, templates)
        elif sid == opt_id:
            parse_tmpl(body, templates, options=True)
        elif sid in templates:
            parse_data_set(sid, body, templates[sid], out, ver, seq)


def main(bindaddr, port, outpath):
    fam = socket.AF_INET6 if ":" in bindaddr else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((bindaddr, port))
    out = open(outpath, "a", buffering=1)
    templates = {}
    while True:
        data, _ = s.recvfrom(65535)
        try:
            handle(data, templates, out)
        except Exception as e:
            # One malformed datagram must never end the collection. The first
            # version let an exception kill the loop, and the scenario then
            # reported "the router exported no IPv6" for what was really a dead
            # collector — a failure of the instrument reading as a failure of
            # the product.
            print("skipped a datagram: %r" % (e,), flush=True)


if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2]), sys.argv[3])
