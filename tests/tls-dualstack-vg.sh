#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
#
# Intent: a TLS listener that binds several addresses (IPv4 and IPv6 when
# no bind address is given) must set up its TLS state only once. Earlier
# versions repeated the setup per address, so the first SSL_CTX or GnuTLS
# credential set was overwritten and leaked.
#
# Setup: receiver without bind address (listens on 0.0.0.0 and ::) under
# valgrind, one TLS message from a client. Oracle: message arrives and
# valgrind reports no definitely lost block. Skipped without IPv6.
. ${srcdir:=$(pwd)}/test-framework.sh
check_command_available valgrind
if [ "$VALGRIND" == "NO" ] ; then
	echo "valgrind tests are not permitted by environment config"
	exit 77
fi
if ! $PYTHON -c 'import socket; s=socket.socket(socket.AF_INET6); s.bind(("::1", 0))' 2>/dev/null ; then
	echo "IPv6 is not available, cannot test dual-stack listener"
	exit 77
fi
export valgrind="$valgrind --leak-check=full --show-leak-kinds=definite --errors-for-leak-kinds=definite --error-exitcode=10"

function actual_test() {
	startup_receiver_valgrind -l $TEST_TLS_LIB -T -a "name" -e error.out.log -O $OUTFILE \
		-x ${srcdir}/tls-certs/ca.pem -y ${srcdir}/tls-certs/cert.pem \
		-z ${srcdir}/tls-certs/key.pem -P "rsyslog-client"

	echo 'Send Message...'
	./send -l $TEST_TLS_LIB -t 127.0.0.1 -p $TESTPORT -m "testmessage" -T \
		-a "name" -x ${srcdir}/tls-certs/ca.pem -y ${srcdir}/tls-certs/cert.pem \
		-z ${srcdir}/tls-certs/key.pem -P "rsyslog-client" $OPT_VERBOSE

	stop_receiver

	check_output "testmessage"
}

do_tls_subtests
terminate
