#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
. ${srcdir:=$(pwd)}/test-framework.sh

CALLBACK_FILE=${TESTDIR}/session-callbacks.log

startup_receiver -C ${CALLBACK_FILE} $OPT_VERBOSE

./send -t 127.0.0.1 -p $TESTPORT -m "testmessage" $OPT_VERBOSE

# These clients send no application messages. The first performs only
# RELP open/close; the second closes the transport without a RELP open.
PORTS=$("$PYTHON" - <<'PYTHON_EOF'
import os
import socket

target = ("127.0.0.1", int(os.environ["TESTPORT"]))
with socket.create_connection(target, timeout=5) as opened, socket.create_connection(
    target, timeout=5
) as unopened, opened.makefile("rb") as response:
    offers = b"relp_version=0\ncommands=syslog\n"
    opened.sendall(b"1 open " + str(len(offers)).encode() + b" " + offers + b"\n")
    header = response.readline()
    if not header.startswith(b"1 rsp ") or b"200 OK" not in header:
        raise RuntimeError(f"server did not accept the RELP open: {header!r}")
    # Drain the response frame, using the declared payload length.
    _, _, length, first_payload_line = header.split(b" ", 3)
    response.read(int(length) + 1 - len(first_payload_line))
    opened.sendall(b"2 close 0\n")
    header = response.readline()
    if header != b"2 rsp 0\n":
        raise RuntimeError(f"server did not acknowledge the RELP close: {header!r}")
    print(opened.getsockname()[1], unopened.getsockname()[1])
PYTHON_EOF
) || { stop_receiver; exit 1; }
read -r OPENED_PORT UNOPENED_PORT <<< "$PORTS"

$PYTHON ${srcdir}/invalid-open.py || { stop_receiver; exit 1; }

for i in $(seq 1 100); do
	if check_output_only "session open failed reason=" ${CALLBACK_FILE}; then
		break
	fi
	./msleep 10
done
check_output "session open failed reason=" ${CALLBACK_FILE}

for i in $(seq 1 100); do
	if check_output_only "closed session peer=127.0.0.1 port=$UNOPENED_PORT established=0" "$CALLBACK_FILE"; then
		break
	fi
	./msleep 10
done

stop_receiver

check_output "opened session peer=127.0.0.1 port=$OPENED_PORT established=1" "$CALLBACK_FILE"
check_output "closed session peer=127.0.0.1 port=$OPENED_PORT established=1" "$CALLBACK_FILE"
check_output "closed session peer=127.0.0.1 port=$UNOPENED_PORT established=0" "$CALLBACK_FILE"
if grep -Fq "opened session peer=127.0.0.1 port=$UNOPENED_PORT " "$CALLBACK_FILE"; then
	echo "a transport-only connection produced a session-open callback"
	exit 1
fi

check_output "testmessage"
check_output "session opened" ${CALLBACK_FILE}
check_output "session closed reason=" ${CALLBACK_FILE}
check_output "session open failed reason=" ${CALLBACK_FILE}
terminate
