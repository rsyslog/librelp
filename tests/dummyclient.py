#!/usr/bin/env python
# SPDX-License-Identifier: Apache-2.0

import socket
import os

port = int(os.environ['TESTPORT'])
print("dummyclient info: connecting to port %d, then closing without sending data" % port)
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.connect(("127.0.0.1", port))
s.close()
