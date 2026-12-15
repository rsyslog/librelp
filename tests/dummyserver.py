#!/usr/bin/env python
# SPDX-License-Identifier: Apache-2.0
# a very simple "dummy" server for testing purposes
# written 2018-11-19 by Rainer Gerhards, released under ASL 2.0
import socket
import sys
import datetime

port = int(sys.argv[1])
# --silent: read until the client closes and never answer, like a server
# whose replies are lost
silent = len(sys.argv) > 2 and sys.argv[2] == "--silent"
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
sock.bind(("127.0.0.1", port))
sock.listen(1)
print (datetime.datetime.now().strftime("%H:%M:%S"), "DUMMYSERVER: listening on port", port)

conn, addr = sock.accept()
print (datetime.datetime.now().strftime("%H:%M:%S"), "DUMMYSERVER: got connection request")
if silent:
    while conn.recv(4096):
        pass
else:
    data = conn.recv(1024)
print (datetime.datetime.now().strftime("%H:%M:%S"), "DUMMYSERVER: done receive")
conn.shutdown(socket.SHUT_RDWR)
sock.shutdown(socket.SHUT_RDWR)
conn.close()
sock.close()
print (datetime.datetime.now().strftime("%H:%M:%S"), "DUMMYSERVER: shutting down")
