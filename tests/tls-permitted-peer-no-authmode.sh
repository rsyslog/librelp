#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
#
# Intent: a permitted-peer list must restrict who may connect even when no
# auth mode is set. Earlier versions ignored the list in that case and fell
# back to anonymous TLS, so any peer was accepted (finder: enclave.ai).
#
# Per TLS library this test checks:
#  1. listener with own certificate and peer list, no auth mode:
#     a) the listed sender (matching fingerprint) is accepted; the sender
#        also only lists the receiver's fingerprint, so the client side
#        check passes, too;
#     b) a sender without certificate is rejected;
#     c) a sender with a certificate that is not listed is rejected.
#  2. client side: a sender with a peer list but no auth mode must refuse
#     an anonymous receiver.
#  3. a listener with a peer list but without own certificate cannot
#     authenticate peers, so it must refuse to start with an error.
# Oracle: the message text of each case appears in the receiver output only
# when it is expected to be accepted; case 3 checks the exit status and the
# error message of the receiver.
. ${srcdir:=$(pwd)}/test-framework.sh

SENDLOG="$TESTDIR/send.log"
GOOD_FP='SHA1:5C:C6:62:D5:9D:25:9F:BC:F3:CB:61:FA:D2:B3:8B:61:88:D7:06:C3'

expect_not_received() {
	if check_output_only "$1"; then
		printf 'FAIL: message "%s" was accepted but must be rejected\n' "$1"
		cat "$OUTFILE"
		exit 1
	fi
}

actual_test() {
	# 1. listener with own certificate and peer list, but no auth mode
	startup_receiver -l "$TEST_TLS_LIB" -T -x "${srcdir}/tls-certs/ca.pem" \
		-y "${srcdir}/tls-certs/cert.pem" -z "${srcdir}/tls-certs/key.pem" \
		-P "$GOOD_FP" -e "$TESTDIR/error.out.log"

	./send -l "$TEST_TLS_LIB" -t 127.0.0.1 -p "$TESTPORT" -m "listed-peer" -T \
		-x "${srcdir}/tls-certs/ca.pem" -y "${srcdir}/tls-certs/cert.pem" \
		-z "${srcdir}/tls-certs/key.pem" -P "$GOOD_FP" $OPT_VERBOSE 1>>"$SENDLOG" 2>&1

	./send -l "$TEST_TLS_LIB" -t 127.0.0.1 -p "$TESTPORT" -m "no-cert-peer" -T \
		$OPT_VERBOSE 1>>"$SENDLOG" 2>&1

	./send -l "$TEST_TLS_LIB" -t 127.0.0.1 -p "$TESTPORT" -m "unlisted-cert-peer" -T \
		-x "${srcdir}/tls-certs/ossl-ca.pem" -y "${srcdir}/tls-certs/ossl-server-cert.pem" \
		-z "${srcdir}/tls-certs/ossl-server-key.pem" -P "$GOOD_FP" \
		$OPT_VERBOSE 1>>"$SENDLOG" 2>&1
	stop_receiver

	check_output "listed-peer"
	expect_not_received "no-cert-peer"
	expect_not_received "unlisted-cert-peer"

	# 2. client with peer list but no auth mode against an anonymous receiver
	startup_receiver -l "$TEST_TLS_LIB" -T -e "$TESTDIR/error.out.log"
	./send -l "$TEST_TLS_LIB" -t 127.0.0.1 -p "$TESTPORT" -m "anon-server" -T \
		-P "$GOOD_FP" $OPT_VERBOSE 1>>"$SENDLOG" 2>&1
	stop_receiver
	expect_not_received "anon-server"

	# 3. listener with peer list but without own certificate must not start
	rm -f "$RECEIVE_PIDFILE" "$TESTDIR/error.nocert.log"
	# A receiver that starts keeps running; the timeout (exit 124) then
	# means the configuration was wrongly accepted.
	timeout 10 ./receive -l "$TEST_TLS_LIB" -p "$TESTPORT" -F "$RECEIVE_PIDFILE" \
		-O "$TESTDIR/nocert.out" -T -P "$GOOD_FP" -e "$TESTDIR/error.nocert.log" \
		1>>"$SENDLOG" 2>&1
	rc=$?
	if [ "$rc" -eq 0 ] || [ "$rc" -eq 124 ]; then
		printf 'FAIL: receiver without own certificate started with a peer list (rc %d)\n' "$rc"
		exit 1
	fi
	check_output "permitted peers are configured, but the listener has no own certificate" \
		"$TESTDIR/error.nocert.log"
}

do_tls_subtests
terminate
