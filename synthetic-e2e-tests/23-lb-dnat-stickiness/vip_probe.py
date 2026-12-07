#!/usr/bin/env python3
# Connect to a VIP from a FIXED local port and print the backend's identifying
# response body. SO_LINGER(1,0) makes close() send a RST instead of entering
# TIME_WAIT, so the same source port (= the same 5-tuple / LB flow) can be reused
# immediately across the drain — which is exactly what the flow-cache test needs.
import socket, struct, sys

vip, port, lport = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
s.bind(('', lport))
s.settimeout(2)
try:
    s.connect((vip, port))
    s.sendall(b'GET / HTTP/1.0\r\n\r\n')
    data = b''
    while True:
        chunk = s.recv(1024)
        if not chunk:
            break
        data += chunk
    print(data.split(b'\r\n\r\n', 1)[-1].decode(errors='replace').strip())
except Exception:
    print('')
finally:
    s.close()
