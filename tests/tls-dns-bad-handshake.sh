#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
#
# Regression test: a TLS listener with reverse DNS lookups enabled (the
# rsyslog imrelp default) must survive a peer whose first TLS handshake
# fails. With DNS on, the session is parked before TLS starts; when the
# deferred handshake failed with OpenSSL, the session was destroyed in its
# initial state and the destructor sent "serverclose" through the freed SSL
# object (SSL_write(NULL), crash). Regression from librelp 2.0.0.
#
# Oracle: a legitimate TLS sender delivers a message before and after three
# connections that send non-TLS bytes at once; the receiver must still be
# running at the end and both messages must be in the output. Without the
# fix the OpenSSL receiver dies on the first bad connection, so the second
# send fails and the liveness check fails.
. ${srcdir:=$(pwd)}/test-framework.sh

send_garbage() {
	# connect and send bytes that are not a TLS ClientHello right away, so
	# they are already queued when the parked session starts TLS
	exec 3<>/dev/tcp/127.0.0.1/$TESTPORT || return 1
	printf '\026\003\001\000\005GARBAGE-NOT-TLS-GARBAGE-NOT-TLS' >&3
	sleep 0.3
	exec 3>&- 3<&-
}

actual_test() {
	startup_receiver -l $TEST_TLS_LIB -T -D -N -e ${TESTDIR}/error.out.log

	./send -l $TEST_TLS_LIB -t 127.0.0.1 -p $TESTPORT -m "before-garbage" -T \
		$OPT_VERBOSE 1>>${OUTFILE} 2>&1

	for i in 1 2 3; do
		send_garbage
	done
	sleep 1

	if ! kill -0 $RECEIVE_PID 2>/dev/null; then
		printf 'FAIL: receiver died after a failed first TLS handshake (DNS on)\n'
		cat ${OUTFILE}
		exit 1
	fi

	./send -l $TEST_TLS_LIB -t 127.0.0.1 -p $TESTPORT -m "after-garbage" -T \
		$OPT_VERBOSE 1>>${OUTFILE} 2>&1

	stop_receiver
	if check_output_only "relpTcpLastSSLErrorMsg\: Errorstack\: error\:.*\:no shared cipher"; then
		printf "\nSKIP: openssl reported 'no shared cipher'\n"
		terminate
		exit 77
	fi
	check_output "before-garbage"
	check_output "after-garbage"
}

do_tls_subtests
terminate
