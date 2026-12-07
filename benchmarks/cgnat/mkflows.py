#!/usr/bin/env python3
"""Write a PCAP that carries N distinct CGNAT flows, and check one back.

WireBlast varies the source PORT per flow; `--src-ip` takes one address. One
instance therefore looks like one subscriber, and a subscriber cannot hold
10,000 ports (8 blocks maximum). Replay solves it: the pcap generator copies
frames out of the capture verbatim, rewriting only the MACs, so whatever source
addresses and ports are baked into the file are what reaches the DUT.

So the capture IS the flow table we want to create: SUBS addresses times PORTS
source ports, one UDP frame each, looped at the wanted packet rate.

    mkflows.py --out /tmp/cgnat-flows.pcap --subs 100 --ports 100
    mkflows.py --check /tmp/cgnat-flows.pcap

The checker exists because a capture with a bad checksum still replays
perfectly and the DUT silently drops every frame: the generator would report
100k pps, the run would look busy, and no session would ever be created. It
recomputes both checksums over every frame rather than trusting the writer.
"""

import argparse
import struct
import sys

ETH_HDR = 14
IP_HDR = 20
UDP_HDR = 8
# The classic minimum Ethernet frame is 64 bytes on the wire, of which the last
# four are the FCS the NIC appends. A capture holds the other 60.
DEFAULT_FRAME = 60

PCAP_MAGIC = 0xA1B2C3D4
LINKTYPE_ETHERNET = 1


def ones_complement(data: bytes) -> int:
    """The Internet checksum of a byte string of even or odd length."""
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def mac_for(ip: int) -> bytes:
    """A locally administered MAC derived from the address, so every subscriber
    is distinguishable in a capture of the lab without a lookup table."""
    return bytes((0x02, 0x00)) + struct.pack("!I", ip)


def build_frame(src_ip: int, src_port: int, dst_ip: int, dst_port: int,
                dst_mac: bytes, ident: int, frame_len: int) -> bytes:
    payload_len = frame_len - ETH_HDR - IP_HDR - UDP_HDR
    payload = bytes(payload_len)

    udp_len = UDP_HDR + payload_len
    ip_len = IP_HDR + udp_len

    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0x00, ip_len,
        ident & 0xFFFF, 0x0000,
        64, 17, 0,
        struct.pack("!I", src_ip), struct.pack("!I", dst_ip),
    )
    ip = ip[:10] + struct.pack("!H", ones_complement(ip)) + ip[12:]

    udp = struct.pack("!HHHH", src_port, dst_port, udp_len, 0)
    pseudo = struct.pack("!4s4sBBH",
                         struct.pack("!I", src_ip), struct.pack("!I", dst_ip),
                         0, 17, udp_len)
    csum = ones_complement(pseudo + udp + payload)
    # A zero UDP checksum means "not computed", which is legal but would hide a
    # writer bug from the checker. RFC 768 says transmit it as all ones instead.
    if csum == 0:
        csum = 0xFFFF
    udp = udp[:6] + struct.pack("!H", csum)

    eth = dst_mac + mac_for(src_ip) + struct.pack("!H", 0x0800)
    return eth + ip + udp + payload


def parse_ip(s: str) -> int:
    parts = [int(p) for p in s.split(".")]
    if len(parts) != 4 or any(p < 0 or p > 255 for p in parts):
        raise ValueError("not an IPv4 address: %s" % s)
    return (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]


def fmt_ip(v: int) -> str:
    return "%d.%d.%d.%d" % ((v >> 24) & 255, (v >> 16) & 255, (v >> 8) & 255, v & 255)


def parse_mac(s: str) -> bytes:
    b = bytes(int(x, 16) for x in s.replace("-", ":").split(":"))
    if len(b) != 6:
        raise ValueError("not a MAC address: %s" % s)
    return b


def write(args) -> int:
    base_src = parse_ip(args.src_base)
    dst_ip = parse_ip(args.dst_ip)
    dst_mac = parse_mac(args.dst_mac)

    if args.frame_len < ETH_HDR + IP_HDR + UDP_HDR:
        print("frame length %d is smaller than the headers" % args.frame_len,
              file=sys.stderr)
        return 1

    # Port-major order, so each consecutive run of `subs` frames touches every
    # subscriber once. Subscriber-major would hand one subscriber its whole
    # port block in a burst while the other 99 sit idle, which is neither the
    # harder case for the allocator nor what a real access network looks like.
    tuples = []
    for p in range(args.ports):
        for s in range(args.subs):
            tuples.append((base_src + s, args.port_base + p))
    if args.order == "subs-major":
        tuples.sort(key=lambda t: (t[0], t[1]))

    out = open(args.out, "wb")
    out.write(struct.pack("!IHHiIII", PCAP_MAGIC, 2, 4, 0, 0, 65535,
                          LINKTYPE_ETHERNET))

    n = 0
    for rep in range(args.pkts_per_flow):
        for src_ip, src_port in tuples:
            frame = build_frame(src_ip, src_port, dst_ip, args.dst_port,
                                dst_mac, n, args.frame_len)
            # One microsecond apart, so the file is sane in Wireshark and
            # --pcap-timing original would still pace it. The run uses
            # --pcap-timing rate, which ignores these.
            out.write(struct.pack("!IIII", n // 1000000, n % 1000000,
                                  len(frame), len(frame)))
            out.write(frame)
            n += 1
    out.close()

    flows = len(tuples)
    print("wrote %s: %d frames, %d distinct flows (%d subscribers x %d ports), "
          "%d-byte frames" % (args.out, n, flows, args.subs, args.ports,
                              args.frame_len))
    print("  subscribers %s .. %s, ports %d .. %d, to %s:%d" % (
        fmt_ip(base_src), fmt_ip(base_src + args.subs - 1),
        args.port_base, args.port_base + args.ports - 1,
        fmt_ip(dst_ip), args.dst_port))
    return 0


def check(path: str) -> int:
    """Re-read the file and prove it: frame count, distinct tuples, and both
    checksums recomputed. A capture the DUT would silently drop must not pass."""
    data = open(path, "rb").read()
    if len(data) < 24:
        print("check: file is too short to hold a pcap header", file=sys.stderr)
        return 1
    magic = struct.unpack("!I", data[:4])[0]
    if magic == PCAP_MAGIC:
        end = "!"
    elif magic == 0xD4C3B2A1:
        end = "<"
    else:
        print("check: not a classic pcap (magic %08x)" % magic, file=sys.stderr)
        return 1
    link = struct.unpack(end + "I", data[20:24])[0]
    if link != LINKTYPE_ETHERNET:
        print("check: linktype %d, expected Ethernet" % link, file=sys.stderr)
        return 1

    off = 24
    n = 0
    tuples = set()
    subs = set()
    sizes = set()
    bad_ip = bad_udp = bad_proto = 0
    while off + 16 <= len(data):
        _, _, incl, orig = struct.unpack(end + "IIII", data[off:off + 16])
        off += 16
        if off + incl > len(data):
            print("check: frame %d is truncated by the file" % n, file=sys.stderr)
            return 1
        f = data[off:off + incl]
        off += incl
        n += 1
        sizes.add(incl)
        if incl != orig:
            print("check: frame %d was captured short (%d of %d)"
                  % (n, incl, orig), file=sys.stderr)
            return 1
        if struct.unpack("!H", f[12:14])[0] != 0x0800:
            bad_proto += 1
            continue
        ip = f[ETH_HDR:ETH_HDR + IP_HDR]
        if ip[9] != 17:
            bad_proto += 1
            continue
        if ones_complement(ip) != 0:
            bad_ip += 1
        ip_len = struct.unpack("!H", ip[2:4])[0]
        src_ip, dst_ip = struct.unpack("!II", ip[12:20])
        udp = f[ETH_HDR + IP_HDR:ETH_HDR + ip_len]
        sport, dport = struct.unpack("!HH", udp[:4])
        pseudo = struct.pack("!IIBBH", src_ip, dst_ip, 0, 17, len(udp))
        if ones_complement(pseudo + udp) != 0:
            bad_udp += 1
        tuples.add((src_ip, sport, dst_ip, dport))
        subs.add(src_ip)

    print("check %s: %d frames, %d distinct 5-tuples, %d subscribers, "
          "frame sizes %s" % (path, n, len(tuples), len(subs),
                              sorted(sizes)))
    fails = 0
    if bad_ip:
        print("  FAIL %d frames have a bad IPv4 checksum" % bad_ip); fails += 1
    if bad_udp:
        print("  FAIL %d frames have a bad UDP checksum" % bad_udp); fails += 1
    if bad_proto:
        print("  FAIL %d frames are not IPv4/UDP" % bad_proto); fails += 1
    if n == 0:
        print("  FAIL the capture is empty"); fails += 1
    if fails == 0:
        print("  ok   every frame is IPv4/UDP with both checksums correct")
    return 1 if fails else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", metavar="PCAP",
                    help="verify an existing capture instead of writing one")
    ap.add_argument("--out", default="/tmp/cgnat-flows.pcap")
    ap.add_argument("--subs", type=int, default=100,
                    help="distinct subscriber source addresses (default 100)")
    ap.add_argument("--ports", type=int, default=100,
                    help="source ports per subscriber (default 100)")
    ap.add_argument("--src-base", default="100.64.1.1",
                    help="first subscriber address (default 100.64.1.1)")
    ap.add_argument("--port-base", type=int, default=20000)
    ap.add_argument("--dst-ip", default="203.0.113.2")
    ap.add_argument("--dst-port", type=int, default=9000)
    ap.add_argument("--dst-mac", default="02:00:00:00:00:01",
                    help="next hop MAC; wireblast --dst-mac overrides it at replay")
    ap.add_argument("--frame-len", type=int, default=DEFAULT_FRAME,
                    help="captured frame bytes, excluding the 4-byte FCS (default 60)")
    ap.add_argument("--pkts-per-flow", type=int, default=1,
                    help="frames per flow, to lengthen the loop period (default 1)")
    ap.add_argument("--order", choices=("port-major", "subs-major"),
                    default="port-major")
    args = ap.parse_args()

    if args.check:
        return check(args.check)
    return write(args)


if __name__ == "__main__":
    sys.exit(main())
