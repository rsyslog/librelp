/* SPDX-License-Identifier: Apache-2.0 */

/*
 * Verify the transaction number wrap: after 999999999 the next txnr is 1
 * (doc/relp.md), and the largest txnr can still be put into a frame.
 */
#include "config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "librelp.h"
#include "relp.h"
#include "relpframe.h"
#include "sendbuf.h"

static int failures = 0;

static void
expect_next(const relpTxnr_t txnr, const relpTxnr_t expected)
{
	const relpTxnr_t next = relpEngineNextTXNR(txnr);
	if(next != expected) {
		fprintf(stderr, "relpEngineNextTXNR(%d) = %d, expected %d\n",
			(int) txnr, (int) next, (int) expected);
		++failures;
	}
}

static void
expect_frame(const relpTxnr_t txnr, const relpRetVal expected)
{
	relpSendbuf_t *sendbuf = NULL;
	relpOctet_t data[] = "x";
	const relpRetVal iRet = relpFrameBuildSendbuf(&sendbuf, txnr, (unsigned char*) "syslog", 6,
		data, 1, NULL, NULL);
	if(iRet != expected) {
		fprintf(stderr, "relpFrameBuildSendbuf(txnr %d) returned %d, expected %d\n",
			(int) txnr, (int) iRet, (int) expected);
		++failures;
	}
	if(sendbuf != NULL)
		relpSendbufDestruct(&sendbuf);
}

int
main(void)
{
	expect_next(1, 2);
	expect_next(999999998, 999999999);
	expect_next(999999999, 1);

	expect_frame(999999999, RELP_RET_OK);
	expect_frame(relpEngineNextTXNR(999999999), RELP_RET_OK);
	expect_frame(1000000000, RELP_RET_INVALID_TXNR);

	if(failures != 0) {
		fprintf(stderr, "txnr-wrap: %d check(s) failed\n", failures);
		return 1;
	}
	printf("txnr-wrap: OK\n");
	return 0;
}
