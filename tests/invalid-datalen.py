#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A frame header without DATALEN digits must be rejected; "0" must work."""

import os
import socket
import time

PORT = int(os.environ["TESTPORT"])
OFFERS = b"relp_version=0\ncommands=syslog\n"
OPEN = b"1 open " + str(len(OFFERS)).encode() + b" " + OFFERS + b"\n"


def connect():
    sock = socket.create_connection(("127.0.0.1", PORT), timeout=2)
    sock.settimeout(2)
    return sock


def read_until(sock, needle):
    data = b""
    deadline = time.time() + 2
    while needle not in data and time.time() < deadline:
        try:
            chunk = sock.recv(4096)
        except socket.timeout:
            continue
        except ConnectionError:
            break
        if not chunk:
            break
        data += chunk
    return data


def expect_rejected(frame):
    sock = connect()
    sock.sendall(frame)
    data = read_until(sock, b"rsp")
    sock.close()
    if b"rsp" in data:
        raise RuntimeError("frame %r was not rejected: %r" % (frame, data))


def main():
    # missing DATALEN, both for an unopened and an opened session
    expect_rejected(b"1 open \n")
    expect_rejected(b"1 open\n")

    sock = connect()
    sock.sendall(OPEN)
    if b"200 OK" not in read_until(sock, b"200 OK"):
        raise RuntimeError("valid open was not accepted")
    sock.sendall(b"2 close \n")
    data = read_until(sock, b"2 rsp")
    sock.close()
    if b"2 rsp" in data:
        raise RuntimeError("close without DATALEN was accepted: %r" % data)

    # a valid frame with DATALEN 0 must still be processed
    sock = connect()
    sock.sendall(OPEN)
    if b"200 OK" not in read_until(sock, b"200 OK"):
        raise RuntimeError("valid open was not accepted")
    sock.sendall(b"2 close 0\n")
    data = read_until(sock, b"2 rsp 0\n")
    sock.close()
    if b"2 rsp 0\n" not in data:
        raise RuntimeError("frame with DATALEN 0 not processed: %r" % data)


if __name__ == "__main__":
    main()
