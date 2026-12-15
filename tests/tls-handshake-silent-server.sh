#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# A server that accepts the TCP connection but never answers the ClientHello
# must make the connect fail once the connect timeout has passed, instead of
# blocking the client forever in the TLS handshake.
. ${srcdir:=$(pwd)}/test-framework.sh

function actual_test() {
	ERROR_FILE=${TESTDIR}/dummyserver-error.log
	rm -f ${ERROR_FILE} ${TESTDIR}/dummyserver.log
	timeout 30s $PYTHON -u ${srcdir}/dummyserver.py $TESTPORT --silent >${TESTDIR}/dummyserver.log 2>&1 &
	DUMMYSERVER_PID=$!
	for i in $(seq 1 100); do
		if check_output_only "DUMMYSERVER: listening" ${TESTDIR}/dummyserver.log; then
			break
		fi
		./msleep 10
	done
	check_output "DUMMYSERVER: listening" ${TESTDIR}/dummyserver.log

	timeout 20s ./send -l $TEST_TLS_LIB -t 127.0.0.1 -p $TESTPORT -m "testmessage" -T -a "name" \
		-x ${srcdir}/tls-certs/ca.pem -y ${srcdir}/tls-certs/cert.pem \
		-z ${srcdir}/tls-certs/key.pem -P 'testbench.rsyslog.com' \
		--connect-timeout 2 --connect-retries 1 -e ${ERROR_FILE} >${TESTDIR}/send.log 2>&1
	ret=$?
	kill $DUMMYSERVER_PID 2>/dev/null
	wait $DUMMYSERVER_PID 2>/dev/null

	if [ $ret -eq 124 ]; then
		printf 'FAIL: send still blocked in the TLS handshake after 20 seconds\n'
		exit 1
	fi
	check_output "send: FAILURE in 'relpCltConnect'" ${TESTDIR}/send.log
	check_output "TLS handshake did not complete within 2 seconds" ${ERROR_FILE}
}

do_tls_subtests
terminate
