#!/usr/bin/env python
# SPDX-License-Identifier: Apache-2.0
# Test server that accepts one TCP connection, reads what the client sends
# and never answers, as a peer whose replies are lost does. It keeps the
# connection open until the client closes it or the test kills the server.
import datetime
import socket
import sys

port = int(sys.argv[1])
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
sock.bind(("127.0.0.1", port))
sock.listen(1)
print(datetime.datetime.now().strftime("%H:%M:%S"), "SILENTSERVER: listening on port", port, flush=True)

conn, addr = sock.accept()
print(datetime.datetime.now().strftime("%H:%M:%S"), "SILENTSERVER: got connection request", flush=True)
received = 0
while True:
    data = conn.recv(4096)
    if not data:
        break
    received += len(data)
print(datetime.datetime.now().strftime("%H:%M:%S"), "SILENTSERVER: client closed after", received, "bytes",
      flush=True)
conn.close()
sock.close()
