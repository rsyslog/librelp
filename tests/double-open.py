#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A second "open" on an open session gets exactly one error response."""

import os
import socket
import time

PORT = int(os.environ["TESTPORT"])
OFFERS = b"relp_version=0\ncommands=syslog\n"
OPEN = b"%d open %d " + OFFERS + b"\n"


def main():
    sock = socket.create_connection(("127.0.0.1", PORT), timeout=2)
    sock.settimeout(0.5)
    sock.sendall(OPEN % (1, len(OFFERS)))
    data = b""
    deadline = time.time() + 2
    while b"200 OK" not in data and time.time() < deadline:
        try:
            data += sock.recv(4096)
        except socket.timeout:
            pass
    if b"200 OK" not in data:
        raise RuntimeError("first open not accepted: %r" % data)

    sock.sendall(OPEN % (2, len(OFFERS)))
    data = b""
    deadline = time.time() + 3
    while time.time() < deadline:  # read until the server closes
        try:
            chunk = sock.recv(4096)
        except socket.timeout:
            continue
        except ConnectionError:
            break
        if not chunk:
            break
        data += chunk
    sock.close()
    count = data.count(b" rsp ")
    if count != 1 or b"500 protocol error" not in data:
        raise RuntimeError("expected exactly one 500 protocol error response, got: %r" % data)


if __name__ == "__main__":
    main()
