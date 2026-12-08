#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Check that the listen socket and accepted sockets are close-on-exec.
# Uses /proc/<pid>/fdinfo, so the test is skipped where that is missing.
. ${srcdir:=$(pwd)}/test-framework.sh
if [ ! -d /proc/self/fdinfo ]; then
	echo "SKIP: /proc/self/fdinfo not available"
	exit 77
fi
startup_receiver $OPT_VERBOSE

# hold one connection open so that the receiver has an accepted socket
exec 3<>/dev/tcp/127.0.0.1/$TESTPORT
sleep 1

nsock=0
nfail=0
for fd in /proc/$RECEIVE_PID/fd/*; do
	case "$(readlink "$fd")" in
	socket:*)
		nsock=$((nsock + 1))
		flags=$(awk '/^flags:/ {print $2}' "/proc/$RECEIVE_PID/fdinfo/${fd##*/}")
		# O_CLOEXEC is 02000000 (octal) in the fdinfo flags
		if (( (8#$flags & 8#2000000) == 0 )); then
			echo "FAIL: socket fd ${fd##*/} is not close-on-exec (flags $flags)"
			nfail=$((nfail + 1))
		fi
		;;
	esac
done
exec 3>&-

stop_receiver
if [ $nsock -lt 2 ]; then
	echo "FAIL: expected a listen and an accepted socket, found $nsock socket(s)"
	exit 1
fi
if [ $nfail -ne 0 ]; then
	exit 1
fi
echo "checked $nsock socket(s), all close-on-exec"
terminate
