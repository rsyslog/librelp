#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Several permitted peers on the receiver: only the second one matches the
# client certificate (testbench.rsyslog.com). It is written with the root
# dot, so its pattern ends in an empty component. A non-matching entry after
# the match must not undo it.
. ${srcdir:=$(pwd)}/test-framework.sh

function actual_test() {
	startup_receiver -l $TEST_TLS_LIB -T -a "name" -x ${srcdir}/tls-certs/ca.pem -y ${srcdir}/tls-certs/cert.pem -z ${srcdir}/tls-certs/key.pem -P '*.example.net' -P '*.rsyslog.com.' -P 'other.*.example.org' -e error.out.log

	echo 'Send Message...'
	./send -t 127.0.0.1 -l $TEST_TLS_LIB -p $TESTPORT -m "testmessage" -T -a "name" -x ${srcdir}/tls-certs/ca.pem -y ${srcdir}/tls-certs/cert.pem -z ${srcdir}/tls-certs/key.pem -P '*.rsyslog.com' $OPT_VERBOSE

	stop_receiver
	check_output "testmessage"
}

do_tls_subtests
terminate
