#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
#
# Regression test for the identity extraction in tls.authmode "name".
#
# Every certificate used here is signed by the trusted testbench CA, so the
# chain check passes and only the name check decides.  The receiver permits
# "sender.example.com" (or "*.example.com"); the sending peer presents a
# certificate whose real identity is different but which carries the
# permitted name somewhere it must not count:
#   ou-first/ou-last/o-only  "CN=sender.example.com" as text inside OU or O
#   two-cn                   two CN attributes (ambiguous identity)
#   uri-san/email-san        URI or e-mail SAN instead of a dNSName
#   nul-san                  dNSName "sender.example.com\0.evil.example.org"
#   nl-san                   dNSName with a line break (log line injection)
#   long-san                 overlong dNSName in front of a matching one
# namecheck-good is the control: CN=sender.example.com must be accepted.
#
# Oracle: a message is accepted if and only if it shows up in the receiver
# output.  For nl-san the auth error text must not contain the raw line break,
# i.e. no output line may start with the forged text; the same holds for the
# debug output, which the receiver writes because it runs with -v (the "good"
# case proves that this output was captured).  The server-side checks
# (receiver checks the client) run for both TLS libraries; the client-side
# check (sender checks the server certificate) uses the same code and is
# covered by one accept and one reject case.
# The certificates are created by tls-certs/gen-namecheck-certs.py.
. ${srcdir:=$(pwd)}/test-framework.sh

CERTS=${srcdir}/tls-certs
TO=""
if command -v timeout > /dev/null 2>&1; then
	TO="timeout 60"
fi

# $1 case name, $2 permitted peer, $3 expected result (accept|reject)
server_side_case() {
	local msg="msg-$TEST_TLS_LIB-$1"
	local errf="$TESTDIR/err-$TEST_TLS_LIB-$1.log"
	local dbgf="$TESTDIR/dbg-$TEST_TLS_LIB-$1.log"
	: > "$errf"
	startup_receiver -v -l $TEST_TLS_LIB -T -a "name" -x $CERTS/ca.pem \
		-y $CERTS/cert.pem -z $CERTS/key.pem -P "$2" -e "$errf" > "$dbgf" 2>&1
	$TO ./send -t 127.0.0.1 -l $TEST_TLS_LIB -p $TESTPORT -m "$msg" -T -a "certvalid" \
		-x $CERTS/ca.pem -y $CERTS/namecheck-$1.pem -z $CERTS/namecheck-key.pem \
		$OPT_VERBOSE > /dev/null 2>&1
	stop_receiver
	check_result "server" "$1" "$msg" "$3" "$errf"
	if ! grep -q 'checking DNSname: ' "$dbgf" && [ "$1" = "good" ]; then
		printf 'FAIL: no debug output captured (%s)\n' "$TEST_TLS_LIB"
		FAILED=1
	fi
	if grep -q '^receive: FORGED-LINE' "$dbgf"; then
		printf 'FAIL: certificate name copied unescaped into the debug output (%s)\n' \
			"$TEST_TLS_LIB"
		FAILED=1
	fi
}

# $1 case name of the server certificate, $2 expected result (accept|reject)
client_side_case() {
	local msg="msg-client-$TEST_TLS_LIB-$1"
	local errf="$TESTDIR/err-client-$TEST_TLS_LIB-$1.log"
	: > "$errf"
	startup_receiver -l $TEST_TLS_LIB -T -a "certvalid" -x $CERTS/ca.pem \
		-y $CERTS/namecheck-$1.pem -z $CERTS/namecheck-key.pem
	$TO ./send -t 127.0.0.1 -l $TEST_TLS_LIB -p $TESTPORT -m "$msg" -T -a "name" \
		-x $CERTS/ca.pem -y $CERTS/cert.pem -z $CERTS/key.pem \
		-P "sender.example.com" -e "$errf" $OPT_VERBOSE > /dev/null 2>&1
	stop_receiver
	check_result "client" "$1" "$msg" "$2" "$errf"
}

# $1 side, $2 case, $3 message, $4 expected, $5 error file
check_result() {
	local got=reject
	if grep -q -- "$3" "$OUTFILE"; then
		got=accept
	fi
	printf '%s %s-side %-10s expected %-6s got %s\n' "$TEST_TLS_LIB" "$1" "$2" "$4" "$got"
	if [ "$got" != "$4" ]; then
		printf 'FAIL: %s-side name check for %s (%s): expected %s, got %s\n' \
			"$1" "$2" "$TEST_TLS_LIB" "$4" "$got"
		cat "$5"
		FAILED=1
	fi
	if grep -q '^receive: FORGED-LINE' "$5" "$OUTFILE"; then
		printf 'FAIL: certificate name copied unescaped into the error text (%s)\n' \
			"$TEST_TLS_LIB"
		cat "$5"
		FAILED=1
	fi
}

function actual_test() {
	server_side_case good "sender.example.com" accept
	server_side_case ou-first "sender.example.com" reject
	server_side_case ou-last "sender.example.com" reject
	server_side_case o-only "sender.example.com" reject
	server_side_case two-cn "sender.example.com" reject
	server_side_case uri-san "sender.example.com" reject
	server_side_case email-san "*.example.com" reject
	server_side_case nul-san "sender.example.com" reject
	server_side_case nl-san "*.example.org" reject
	server_side_case long-san "sender.example.com" reject
	client_side_case good accept
	client_side_case ou-first reject
}

FAILED=0
do_tls_subtests
if [ $FAILED -ne 0 ]; then
	printf '\nFAIL: name check accepted a non-permitted identity, see above\n'
	exit 1
fi
terminate
