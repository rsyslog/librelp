#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Check that the OpenSSL backend refuses TLS 1.1 by default. Anonymous
# mode is used because its cipher string sets @SECLEVEL=0, which would
# otherwise allow TLS 1.1 even on OpenSSL 3.
. ${srcdir:=$(pwd)}/test-framework.sh
export errorlog="error.$LIBRELP_DYN.log"

function actual_test() {
	if [ "$TEST_TLS_LIB" != "openssl" ]; then
		echo "SKIP: For $TEST_TLS_LIB"
		return
	fi

	# 1. client limited to TLS 1.1, server default: must be refused
	startup_receiver -l openssl -T -e $TESTDIR/$errorlog
	./send -l openssl -t 127.0.0.1 -p $TESTPORT -m "tls11message" -T \
		-c "MinProtocol=TLSv1;MaxProtocol=TLSv1.1" \
		-e $TESTDIR/$errorlog $OPT_VERBOSE
	stop_receiver
	if check_output_only "tls11message"; then
		printf "\nFAIL: TLS 1.1 connection was accepted\n"
		cat $OUTFILE
		exit 1
	fi

	# 2. the server can still lower the minimum via tlsConfigCmd
	startup_receiver -l openssl -T -e $TESTDIR/$errorlog \
		-c "MinProtocol=TLSv1"
	./send -l openssl -t 127.0.0.1 -p $TESTPORT -m "tls11allowed" -T \
		-c "MinProtocol=TLSv1;MaxProtocol=TLSv1.1" \
		-e $TESTDIR/$errorlog $OPT_VERBOSE
	stop_receiver
	check_output "tls11allowed"
}

do_tls_subtests
terminate
