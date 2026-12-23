#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# A max data size of 0 combined with oversize mode "truncate" must not
# abort the session: the truncated frame buffer is still allocated. With
# size 0 even the "open" frame is truncated, so the client's connect is
# expected to fail with an error response from the server.
. ${srcdir:=$(pwd)}/test-framework.sh
export errorlog="error.$LIBRELP_DYN.log"
startup_receiver -o truncate -m 0 -e $TESTDIR/$errorlog

echo 'Send Message...'
./send -t 127.0.0.1 -p $TESTPORT -m "testmessage" -d 154 1>>$TESTDIR/client.err.log 2>&1

stop_receiver
check_output "error.*frame too long" $TESTDIR/$errorlog
if grep -q -i "out of memory" $TESTDIR/$errorlog $TESTDIR/client.err.log; then
	echo "FAIL: session aborted with out of memory"
	exit 1
fi
# the (truncated, hence invalid) open frame must be answered with a
# proper RELP error response, not by dropping the connection
check_output "peer sent error response" $TESTDIR/client.err.log
terminate
