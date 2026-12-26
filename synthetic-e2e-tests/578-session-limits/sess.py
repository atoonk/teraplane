#!/usr/bin/env python3
"""TCP helpers for lab 578.

  sess.py server <ip> <port> <name>
      Answer every line a client sends with <name>, on as many connections at
      once as there are clients.

  sess.py probe <host> <port> <timeout>
      One connection, one line. Prints the server's name, or FAIL.

  sess.py squat <dead-host> <port> <n> <host> <port>
      Open n connections to <dead-host>, which never answers, and leave them
      unanswered. At once try a real connection to <host> (0.4 s), then again
      1.5 s after the first SYN. Prints "early=<name|FAIL> late=<name|FAIL>".

  sess.py hold <host> <port> <n>
      Open n connections and exchange a line on each. Then read commands on
      stdin: "ping" exchanges another line on each and prints "alive <k>",
      "close" closes them all and exits. Prints "held <k>" first.

  sess.py openers <host> <port> <rate> <seconds>
      Start <rate> connections a second for <seconds> and never wait for any
      of them: whatever answers is not read. They are closed at the end.

  sess.py stream <host> <port> <n> <rate> <timeout>
      n connections, <rate> a second, one line on each, each closed at once.
      Prints "ok=<k>/<n>": how many got their answer within <timeout>.

  sess.py reuse <host1> <host2> <port> <sport>
      One connection from source port <sport> to <host1>, closed; then, at
      once, one from the same source port to <host2>. Prints
      "first=<name|FAIL> second=<name|FAIL>".
"""
import socket
import sys
import threading
import time


def serve(ip, port, name):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((ip, port))
    s.listen(64)

    def client(c):
        try:
            while True:
                if not c.recv(4096):
                    return
                c.sendall((name + "\n").encode())
        except OSError:
            pass
        finally:
            c.close()

    while True:
        c, _ = s.accept()
        threading.Thread(target=client, args=(c,), daemon=True).start()


def exchange(c):
    c.sendall(b"hi\n")
    return c.recv(64).decode().strip()


def probe(host, port, timeout):
    try:
        c = socket.create_connection((host, port), timeout)
        c.settimeout(timeout)
        got = exchange(c)
        c.close()
        return got or "FAIL"
    except OSError:
        return "FAIL"


def squat(dead, dport, n, host, port):
    half = []
    t0 = time.monotonic()
    for _ in range(n):
        c = socket.socket()
        c.setblocking(False)
        try:
            c.connect((dead, dport))
        except BlockingIOError:
            pass
        half.append(c)
    early = probe(host, port, 0.4)
    time.sleep(max(0, t0 + 1.5 - time.monotonic()))
    late = probe(host, port, 2)
    for c in half:
        c.close()
    print("early=%s late=%s" % (early, late), flush=True)


def hold(host, port, n):
    conns = []
    for _ in range(n):
        try:
            c = socket.create_connection((host, port), 3)
            c.settimeout(3)
            if exchange(c):
                conns.append(c)
        except OSError:
            pass
    print("held %d" % len(conns), flush=True)
    for line in sys.stdin:
        cmd = line.strip()
        if cmd == "ping":
            alive = 0
            for c in conns:
                try:
                    if exchange(c):
                        alive += 1
                except OSError:
                    pass
            print("alive %d" % alive, flush=True)
        elif cmd == "close":
            break
    for c in conns:
        c.close()


def openers(host, port, rate, seconds):
    held = []
    t0 = time.monotonic()
    for i in range(int(rate * seconds)):
        time.sleep(max(0, t0 + i / rate - time.monotonic()))
        c = socket.socket()
        c.setblocking(False)
        try:
            c.connect((host, port))
        except (BlockingIOError, OSError):
            pass
        held.append(c)
    time.sleep(max(0, t0 + seconds - time.monotonic()))
    for c in held:
        c.close()


def stream(host, port, n, rate, timeout):
    ok = 0
    t0 = time.monotonic()
    for i in range(n):
        time.sleep(max(0, t0 + i / rate - time.monotonic()))
        if probe(host, port, timeout) != "FAIL":
            ok += 1
    print("ok=%d/%d" % (ok, n), flush=True)


def from_port(host, port, sport, timeout):
    try:
        c = socket.socket()
        c.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        c.settimeout(timeout)
        c.bind(("", sport))
        c.connect((host, port))
        got = exchange(c)
        c.close()
        return got or "FAIL"
    except OSError:
        return "FAIL"


def reuse(host1, host2, port, sport):
    first = from_port(host1, port, sport, 2)
    time.sleep(0.2)
    second = from_port(host2, port, sport, 0.6)
    print("first=%s second=%s" % (first, second), flush=True)


def main():
    a = sys.argv[1:]
    if a[0] == "server":
        serve(a[1], int(a[2]), a[3])
    elif a[0] == "probe":
        print(probe(a[1], int(a[2]), float(a[3])), flush=True)
    elif a[0] == "squat":
        squat(a[1], int(a[2]), int(a[3]), a[4], int(a[5]))
    elif a[0] == "hold":
        hold(a[1], int(a[2]), int(a[3]))
    elif a[0] == "openers":
        openers(a[1], int(a[2]), float(a[3]), float(a[4]))
    elif a[0] == "stream":
        stream(a[1], int(a[2]), int(a[3]), float(a[4]), float(a[5]))
    elif a[0] == "reuse":
        reuse(a[1], a[2], int(a[3]), int(a[4]))


main()
