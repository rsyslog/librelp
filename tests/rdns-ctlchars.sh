#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# A reverse DNS name with control characters must not become the peer's
# host name; see rdns-ctlchars.c for setup and oracle.
. ${srcdir:=$(pwd)}/test-framework.sh
if ! ./rdns_ctlchars "$TESTPORT"; then
	exit 1
fi
terminate
