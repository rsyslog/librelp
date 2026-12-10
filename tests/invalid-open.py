#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

import os
import socket
import time


def main():
    port = int(os.environ["TESTPORT"])
    send_invalid_open(port, b"relp_version\n", 12)

    # Each of these is otherwise a valid open (base offers present), so
    # only the limit violation can make the server answer with an error.
    base = b"relp_version=0\ncommands=syslog\n"
    rejected = {
        "too many offer values": b"relp_version=0\ncommands=" + b",".join([b"syslog"] * 65) + b"\n",
        "too long offer name": b"x" * 33 + b"=1\n" + base,
        "too long offer value": b"relp_software=" + b"v" * 256 + b"\n" + base,
        "too many offers": b"".join(b"o%d=1\n" % i for i in range(31)) + base,
    }
    for what, offers in rejected.items():
        response = send_invalid_open(port, offers)
        if b"500" not in response or b"200 OK" in response:
            raise RuntimeError("open with %s was not rejected: %r" % (what, response))

    # limits are inclusive: maximum sized names, values and counts still work
    accepted = {
        "maximum name length": b"x" * 32 + b"=1\n" + base,
        "maximum value length": b"relp_software=" + b"v" * 255 + b"\n" + base,
        "maximum offer count": b"".join(b"o%d=1\n" % i for i in range(30)) + base,
        "maximum value count": b"relp_version=0\ncommands=" + b",".join([b"syslog"] * 64) + b"\n",
        "normal open": base,
    }
    for what, offers in accepted.items():
        response = send_invalid_open(port, offers)
        if b"200 OK" not in response:
            raise RuntimeError("open with %s was not accepted: %r" % (what, response))


def send_invalid_open(port, offers, length=None):
    trailer = b""
    if length is None:
        length = len(offers)
        trailer = b"\n"  # frame terminator, without it the server waits for more data
    frame = b"1 open " + str(length).encode("ascii") + b" " + offers + trailer
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(2)
    sock.connect(("127.0.0.1", port))
    sock.sendall(frame)
    try:
        response = sock.recv(1024)
    except socket.timeout:
        response = b""
    time.sleep(0.1)
    sock.close()
    return response


if __name__ == "__main__":
    main()
