#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
. ${srcdir:=$(pwd)}/test-framework.sh

export errorlog="error.$LIBRELP_DYN.log"
startup_receiver -1 1 -2 2 -3 3 -e $TESTDIR/$errorlog
$PYTHON ${srcdir}/session-limits.py || exit 1
stop_receiver
# The script is refused twice within seconds. Only the first refusal may be
# reported, because reports are limited to one per minute.
check_output "session limit (1) reached, connections refused since last report: 1" $TESTDIR/$errorlog
if [ "$(grep -c 'session limit' $TESTDIR/$errorlog)" -ne 1 ]; then
	printf 'FAIL: refused connections must be reported only once per minute\n'
	cat $TESTDIR/$errorlog
	exit 1
fi

actual_test() {
	startup_receiver -l $TEST_TLS_LIB -T -a name \
		-x ${srcdir}/tls-certs/ca.pem -y ${srcdir}/tls-certs/cert.pem \
		-z ${srcdir}/tls-certs/key.pem -P testbench.rsyslog.com \
		-1 1 -2 2
	$PYTHON ${srcdir}/session-limits.py --tls-stall || exit 1
	./send -l $TEST_TLS_LIB -t 127.0.0.1 -p $TESTPORT -m recovered \
		-T -a name -x ${srcdir}/tls-certs/ca.pem \
		-y ${srcdir}/tls-certs/cert.pem -z ${srcdir}/tls-certs/key.pem \
		-P testbench.rsyslog.com || exit 1
	stop_receiver
	check_output recovered
}
do_tls_subtests
terminate
