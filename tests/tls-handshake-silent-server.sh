#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# A server that accepts the TCP connection but never answers the ClientHello
# must make the connect fail once the connect timeout (10 seconds by default)
# has passed, instead of blocking the client forever in the TLS handshake.
. ${srcdir:=$(pwd)}/test-framework.sh

function actual_test() {
	ERROR_FILE=${TESTDIR}/silentserver-error.log
	rm -f ${ERROR_FILE} ${TESTDIR}/silentserver.log
	timeout 60s $PYTHON -u ${srcdir}/silentserver.py $TESTPORT >${TESTDIR}/silentserver.log 2>&1 &
	SILENTSERVER_PID=$!
	for i in $(seq 1 100); do
		if check_output_only "SILENTSERVER: listening" ${TESTDIR}/silentserver.log; then
			break
		fi
		./msleep 10
	done
	check_output "SILENTSERVER: listening" ${TESTDIR}/silentserver.log

	start=$(date +%s)
	timeout 40s ./send -l $TEST_TLS_LIB -t 127.0.0.1 -p $TESTPORT -m "testmessage" -T -a "name" \
		-x ${srcdir}/tls-certs/ca.pem -y ${srcdir}/tls-certs/cert.pem \
		-z ${srcdir}/tls-certs/key.pem -P 'testbench.rsyslog.com' \
		--connect-retries 1 -e ${ERROR_FILE} >${TESTDIR}/send.log 2>&1
	ret=$?
	elapsed=$(( $(date +%s) - start ))
	kill $SILENTSERVER_PID 2>/dev/null
	wait $SILENTSERVER_PID 2>/dev/null

	if [ $ret -eq 124 ]; then
		printf 'FAIL: send still blocked in the TLS handshake after 40 seconds\n'
		exit 1
	fi
	if [ $elapsed -gt 30 ]; then
		printf 'FAIL: send took %d seconds to give up\n' $elapsed
		exit 1
	fi
	check_output "send: FAILURE in 'relpCltConnect'" ${TESTDIR}/send.log
	check_output "TLS handshake did not complete within 10 seconds" ${ERROR_FILE}
}

do_tls_subtests
terminate
