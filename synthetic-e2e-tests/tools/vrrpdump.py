#!/usr/bin/env python3
"""Decode what VRRP puts on the wire, one line a frame, for the labs to assert on.

    vrrpdump.py <pcap>             every frame it knows
    vrrpdump.py <pcap> <src-mac>   only those sent from that MAC

It prints VRRP advertisements, ARP, and IPv6 neighbor solicitations and
advertisements:

    <seconds> advert <src mac> > <dst mac> vlan=<id|-> <ip src> > <ip dst> \
        ttl=<n> tos=<hex> v<version> vrid=<n> prio=<n> int=<seconds> \
        addrs=<a,b,...> csum=<message|pseudo|both|BAD> [auth=<type>] len=<frame bytes>
    <seconds> arp <src mac> > <dst mac> vlan=<id|-> op=<request|reply> \
        sender=<ip>,<mac> target=<ip>,<mac> [gratuitous]
    <seconds> na <src mac> > <dst mac> vlan=<id|-> <ip src> > <ip dst> \
        hlim=<n> target=<ip> flags=<RSO, a dash for a clear bit> tlla=<mac|->
    <seconds> ns <src mac> > <dst mac> vlan=<id|-> <ip src> > <ip dst> \
        hlim=<n> target=<ip> slla=<mac|->

csum says which checksum the advertisement carries: over the VRRP message
alone (RFC 9568 for IPv4, RFC 3768), or with a pseudo-header in front (RFC 9568
for IPv6, and what keepalived sends for IPv4 version 3). "both" cannot be told
apart (it happens when the pseudo-header sums to zero) and BAD is neither.
An advertisement that is cut short, or whose address count does not fit its
length, is printed as "<seconds> advert <src mac> MALFORMED <why>".

Seconds count from the first frame in the file.
"""
import ipaddress
import struct
import sys


def mac(b):
    return ":".join("%02x" % x for x in b)


def csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return s


def frames(path):
    d = open(path, "rb").read()
    if len(d) < 24:
        return
    magic = d[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        end = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        end = ">"
    else:
        sys.exit("%s: not a pcap file" % path)
    div = 1e9 if magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d") else 1e6
    o, t0 = 24, None
    while o + 16 <= len(d):
        sec, frac, caplen, _ = struct.unpack(end + "IIII", d[o:o + 16])
        o += 16
        t = sec + frac / div
        if t0 is None:
            t0 = t
        yield t - t0, d[o:o + caplen]
        o += caplen


def advert(v6, l3hdr, msg, src, dst, ttl, tos):
    if len(msg) < 8:
        return "MALFORMED %d bytes of VRRP" % len(msg)
    ver, typ = msg[0] >> 4, msg[0] & 15
    vrid, prio, count = msg[1], msg[2], msg[3]
    alen = 16 if v6 else 4
    need = 8 + count * alen + (8 if ver == 2 else 0)
    if typ != 1:
        return "MALFORMED type %d" % typ
    if len(msg) < need:
        return "MALFORMED %d addresses do not fit %d bytes" % (count, len(msg))
    extra = ""
    if ver == 2:
        interval = "%d" % msg[5]
        extra = " auth=%d" % msg[4]
    else:
        interval = "%.2f" % ((struct.unpack("!H", msg[4:6])[0] & 0x0FFF) / 100.0)
    addrs = [str(ipaddress.ip_address(msg[8 + i * alen:8 + (i + 1) * alen])) for i in range(count)]
    if v6:
        pseudo = l3hdr[8:40] + struct.pack("!IxxxB", len(msg), 112)
    else:
        pseudo = l3hdr[12:20] + struct.pack("!BBH", 0, 112, len(msg))
    plain, with_ph = csum(msg) == 0xFFFF, csum(pseudo + msg) == 0xFFFF
    form = "both" if plain and with_ph else "message" if plain else "pseudo" if with_ph else "BAD"
    return "%s > %s ttl=%d tos=0x%02x v%d vrid=%d prio=%d int=%s addrs=%s csum=%s%s" % (
        src, dst, ttl, tos, ver, vrid, prio, interval, ",".join(addrs), form, extra)


def decode(f):
    """Returns (src mac, kind, text) for a frame it knows, None otherwise."""
    if len(f) < 14:
        return None
    dstm, srcm = mac(f[0:6]), mac(f[6:12])
    et, l3, vlan = struct.unpack("!H", f[12:14])[0], 14, "-"
    if et == 0x8100 and len(f) >= 18:
        vlan = str(struct.unpack("!H", f[14:16])[0] & 0x0FFF)
        et, l3 = struct.unpack("!H", f[16:18])[0], 18
    head = "%s > %s vlan=%s " % (srcm, dstm, vlan)
    p = f[l3:]
    if et == 0x0806 and len(p) >= 28:
        op = struct.unpack("!H", p[6:8])[0]
        sha, spa, tha, tpa = p[8:14], p[14:18], p[18:24], p[24:28]
        text = "op=%s sender=%s,%s target=%s,%s" % (
            {1: "request", 2: "reply"}.get(op, str(op)),
            ipaddress.ip_address(spa), mac(sha), ipaddress.ip_address(tpa), mac(tha))
        if spa == tpa:
            text += " gratuitous"
        return srcm, "arp", head + text
    if et == 0x0800 and len(p) >= 20 and p[9] == 112:
        ihl = (p[0] & 15) * 4
        tot = struct.unpack("!H", p[2:4])[0]
        if tot > len(p) or tot < ihl:
            return srcm, "advert", "%s MALFORMED total length %d of %d captured" % (srcm, tot, len(p))
        text = advert(False, p[:ihl], p[ihl:tot], ipaddress.ip_address(p[12:16]), ipaddress.ip_address(p[16:20]), p[8], p[1])
        if text.startswith("MALFORMED"):
            return srcm, "advert", "%s %s" % (srcm, text)
        return srcm, "advert", head + text + " len=%d" % len(f)
    if et == 0x86DD and len(p) >= 40:
        nh, hlim = p[6], p[7]
        plen = struct.unpack("!H", p[4:6])[0]
        src, dst = ipaddress.ip_address(p[8:24]), ipaddress.ip_address(p[24:40])
        body = p[40:40 + plen]
        if nh == 112:
            if plen > len(p) - 40:
                return srcm, "advert", "%s MALFORMED payload length %d of %d captured" % (srcm, plen, len(p) - 40)
            tc = ((p[0] & 15) << 4) | (p[1] >> 4)
            text = advert(True, p[:40], body, src, dst, hlim, tc)
            if text.startswith("MALFORMED"):
                return srcm, "advert", "%s %s" % (srcm, text)
            return srcm, "advert", head + text + " len=%d" % len(f)
        if nh == 58 and len(body) >= 24 and body[0] == 136:
            fl = body[4]
            flags = "".join(c if fl & b else "-" for c, b in (("R", 0x80), ("S", 0x40), ("O", 0x20)))
            tlla, o = "-", 24
            while o + 2 <= len(body) and body[o + 1] > 0:
                if body[o] == 2 and o + 8 <= len(body):
                    tlla = mac(body[o + 2:o + 8])
                o += body[o + 1] * 8
            return srcm, "na", head + "%s > %s hlim=%d target=%s flags=%s tlla=%s" % (
                src, dst, hlim, ipaddress.ip_address(body[8:24]), flags, tlla)
        if nh == 58 and len(body) >= 24 and body[0] == 135:
            slla, o = "-", 24
            while o + 2 <= len(body) and body[o + 1] > 0:
                if body[o] == 1 and o + 8 <= len(body):
                    slla = mac(body[o + 2:o + 8])
                o += body[o + 1] * 8
            return srcm, "ns", head + "%s > %s hlim=%d target=%s slla=%s" % (
                src, dst, hlim, ipaddress.ip_address(body[8:24]), slla)
    return None


def main():
    if len(sys.argv) not in (2, 3):
        sys.exit(__doc__)
    only = sys.argv[2].lower() if len(sys.argv) == 3 else None
    for t, f in frames(sys.argv[1]):
        got = decode(f)
        if got is None:
            continue
        srcm, kind, text = got
        if only and srcm != only:
            continue
        print("%.3f %s %s" % (t, kind, text))


if __name__ == "__main__":
    main()
