#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
#
# Intent: applying tls.tlscfgcmd (SSL_CONF_cmd) must not leak the
# SSL_CONF_CTX helper. Earlier versions leaked one per accepted connection
# and one per client connect, so any peer could grow the memory of a
# listener just by connecting (finder: enclave.ai).
#
# Setup: OpenSSL receiver and sender with a TLS config command, both under
# valgrind. Three connections are made so a per-connection leak shows up
# several times. Oracle: after a normal shutdown, valgrind must not report
# a definitely lost block allocated in relpTcpSetSslConfCmd_ossl (the
# SSL_CONF_CTX_new call) in either process.
. ${srcdir:=$(pwd)}/test-framework.sh
check_command_available valgrind
if [ "$VALGRIND" == "NO" ] ; then
	echo "valgrind tests are not permitted by environment config"
	exit 77
fi
if ! ./have_tlslib "openssl"; then
	echo "OpenSSL support is not available"
	exit 77
fi

export TLSLIB="-l openssl"
mkdir -p "$TESTDIR"
rcv_vg_log="$TESTDIR/valgrind-receiver.log"
snd_vg_log="$TESTDIR/valgrind-sender.log"
vg_opts="--leak-check=full --show-leak-kinds=definite"
CONFCMD="MinProtocol=TLSv1.2"

printf 'Starting Receiver under valgrind...\n'
../libtool --mode=execute $valgrind $vg_opts --log-file="$rcv_vg_log" \
	./receive $TLSLIB -p $TESTPORT -O $OUTFILE -F $RECEIVE_PIDFILE \
	-T -a "name" -x ${srcdir}/tls-certs/ca.pem \
	-y ${srcdir}/tls-certs/cert.pem -z ${srcdir}/tls-certs/key.pem \
	-P "testbench.rsyslog.com" -c "$CONFCMD" -e $TESTDIR/error.log $OPT_VERBOSE &
export RECEIVE_PID=$!
wait_process_startup_via_pidfile $RECEIVE_PIDFILE

for i in 1 2 3; do
	../libtool --mode=execute $valgrind $vg_opts --log-file="$snd_vg_log.$i" \
		./send $TLSLIB -t 127.0.0.1 -p $TESTPORT -m "testmessage-$i" -T \
		-a "name" -x ${srcdir}/tls-certs/ca.pem -y ${srcdir}/tls-certs/cert.pem \
		-z ${srcdir}/tls-certs/key.pem -P "testbench.rsyslog.com" \
		-c "$CONFCMD" $OPT_VERBOSE >> $TESTDIR/sender.log 2>&1
done

stop_receiver
check_output "testmessage-3"

for f in "$rcv_vg_log" "$snd_vg_log".*; do
	if ! grep -q "ERROR SUMMARY" "$f"; then
		printf 'FAIL: valgrind log %s missing or incomplete\n' "$f"
		exit 1
	fi
	if grep -A6 "definitely lost in loss record" "$f" | grep -q "relpTcpSetSslConfCmd_ossl"; then
		printf 'FAIL: SSL_CONF_CTX leaked, see %s\n' "$f"
		cat "$f"
		exit 1
	fi
done
terminate
