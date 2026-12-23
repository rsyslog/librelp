#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# When accept() fails because the receiver has no file descriptor left,
# pending connections must be refused, and the receiver must keep working
# once descriptors are free again.
. ${srcdir:=$(pwd)}/test-framework.sh
if ! command -v prlimit > /dev/null 2>&1; then
	echo "SKIP: prlimit not available"
	exit 77
fi

startup_receiver
prlimit --pid $RECEIVE_PID --nofile=32:32 || { echo "SKIP: prlimit failed"; stop_receiver; exit 77; }
$PYTHON ${srcdir}/accept-fd-exhaustion.py || { stop_receiver; exit 1; }
./send -t 127.0.0.1 -p $TESTPORT -m "afterexhaustion" $OPT_VERBOSE || { stop_receiver; exit 1; }
stop_receiver
check_output "afterexhaustion"
terminate
