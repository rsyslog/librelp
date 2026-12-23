#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# A frame header without DATALEN digits is invalid; DATALEN 0 is valid.
. ${srcdir:=$(pwd)}/test-framework.sh
startup_receiver $OPT_VERBOSE

$PYTHON ${srcdir}/invalid-datalen.py || { stop_receiver; exit 1; }

# the server must still serve regular clients afterwards
./send -t 127.0.0.1 -p $TESTPORT -m "testmessage" $OPT_VERBOSE

stop_receiver
check_output "testmessage"
terminate
