#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""With the receiver out of file descriptors, connections it cannot accept
must be closed promptly instead of waiting in the listen backlog."""

import os
import socket
import sys
import time

PORT = int(os.environ["TESTPORT"])
ADDR = ("127.0.0.1", PORT)
COUNT = 40
now = getattr(time, "monotonic", time.time)

socks = []
for _ in range(COUNT):
    s = socket.create_connection(ADDR, timeout=2)
    s.settimeout(0.05)
    socks.append(s)
    time.sleep(0.02)

refused = 0
deadline = now() + 3
pending = list(socks)
while pending and now() < deadline:
    still = []
    for s in pending:
        try:
            data = s.recv(4096)
        except socket.timeout:
            still.append(s)
            continue
        except ConnectionResetError:
            data = b""
        if not data:
            refused += 1
    pending = still

for s in socks:
    s.close()

print("connections: %d, closed by receiver: %d" % (COUNT, refused))
if refused == 0:
    print("FAIL: no connection was closed although the receiver had no descriptors left")
    sys.exit(1)
