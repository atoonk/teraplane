#!/usr/bin/env python3
"""flow.py: paced UDP flows for 569, and what arrived of them.

  flow.py send <out> <seconds> <pps-per-dst> <port> <dst>...
      Sends one datagram to every dst each 1/pps second, round robin, and
      writes one line per datagram to out: "<idx> <seq> <sent-time>".
  flow.py sink <out> <port>
      Receives until killed, and writes "<idx> <seq> <recv-time>" per
      datagram (flushed on SIGTERM).

Times are time.time(), the clock `date +%s.%N` reads.
"""
import signal, socket, struct, sys, time

mode = sys.argv[1]
if mode == "send":
    out, secs, pps, port = sys.argv[2], float(sys.argv[3]), float(sys.argv[4]), int(sys.argv[5])
    dsts = sys.argv[6:]
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 << 20)
    lines = []
    t0 = time.time()
    rnd = 0
    while time.time() - t0 < secs:
        due = t0 + rnd / pps
        d = due - time.time()
        if d > 0:
            time.sleep(d)
        for i, dst in enumerate(dsts):
            now = time.time()
            try:
                s.sendto(struct.pack("!IId", i, rnd, now) + b"x" * 32, (dst, port))
            except OSError:
                pass
            lines.append("%d %d %.6f\n" % (i, rnd, now))
        rnd += 1
    with open(out, "w") as f:
        f.writelines(lines)
elif mode == "sink":
    out, port = sys.argv[2], int(sys.argv[3])
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
    s.bind(("0.0.0.0", port))
    lines = []

    def stop(*_):
        with open(out, "w") as f:
            f.writelines(lines)
        sys.exit(0)

    signal.signal(signal.SIGTERM, stop)
    while True:
        data = s.recv(2048)
        now = time.time()
        if len(data) >= 16:
            i, seq, _ = struct.unpack("!IId", data[:16])
            lines.append("%d %d %.6f\n" % (i, seq, now))
