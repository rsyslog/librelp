#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# A hanging reverse DNS lookup for one peer must not delay other senders;
# see rdns-nonblocking.c for setup and oracle.
. ${srcdir:=$(pwd)}/test-framework.sh
if ! ./rdns_nonblocking "$TESTPORT"; then
	exit 1
fi
terminate
