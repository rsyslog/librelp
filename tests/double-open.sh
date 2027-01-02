#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# A second "open" on an already open session yields exactly one error response.
. ${srcdir:=$(pwd)}/test-framework.sh
startup_receiver $OPT_VERBOSE

$PYTHON ${srcdir}/double-open.py || { stop_receiver; exit 1; }

stop_receiver
terminate
