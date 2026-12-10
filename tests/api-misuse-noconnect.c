/* SPDX-License-Identifier: Apache-2.0 */
/* Calling client functions before a successful connect, or debug-printing
 * without having set a dbgprint hook, must not crash. */
#include "config.h"
#include <stdio.h>
#include <stdlib.h>

#include "librelp.h"

#define CHECK(cond, msg) do { \
	if(!(cond)) { \
		fprintf(stderr, "FAIL: %s\n", msg); \
		exit(1); \
	} \
} while(0)

int
main(void)
{
	relpEngine_t *engine = NULL;
	relpClt_t *clt = NULL;
	relpRetVal ret;

	/* deliberately no relpEngineSetDbgprint() */
	ret = relpEngineConstruct(&engine);
	CHECK(ret == RELP_RET_OK, "relpEngineConstruct failed");
	/* debug-prints internally */
	(void) relpEngineSetTLSLibByName(engine, "invalid-lib-name");
	ret = relpEngineCltConstruct(engine, &clt);
	CHECK(ret == RELP_RET_OK, "relpEngineCltConstruct failed");

	ret = relpCltReconnect(clt);
	CHECK(ret == RELP_RET_INVALID_HDL, "relpCltReconnect without session did not return INVALID_HDL");
	relpCltHintBurstBegin(clt);
	relpCltHintBurstEnd(clt);

	ret = relpEngineCltDestruct(engine, &clt);
	CHECK(ret == RELP_RET_OK, "relpEngineCltDestruct failed");
	ret = relpEngineDestruct(&engine);
	CHECK(ret == RELP_RET_OK, "relpEngineDestruct failed");
	return 0;
}
