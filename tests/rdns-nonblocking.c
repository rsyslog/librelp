/* SPDX-License-Identifier: Apache-2.0 */

/*
 * Verify that a slow reverse DNS lookup does not block the event loop.
 *
 * Earlier versions resolved the peer name with a blocking getnameinfo()
 * call in the event loop thread right after accept(). A peer whose PTR
 * zone does not answer could stall RELP reception for all senders for
 * several seconds per connection (finder: enclave.ai).
 *
 * Setup: a listener with DNS lookups enabled runs in its own thread.
 * getnameinfo() is wrapped (GNU ld --wrap): name lookups #1 and #3 sleep
 * SLOW_LOOKUP_SEC seconds (non-answering PTR server), the others answer at
 * once with LEGIT_NAME. Lookup #1 is an "attacker" connection that sends
 * nothing. Then two RELP clients send one message each:
 *  1. lookup #2 is fast: the message must arrive within MAX_DELIVERY_SEC with
 *     host LEGIT_NAME, which shows the event loop was not blocked and the
 *     deferred lookup result is applied before the session is used;
 *  2. lookup #3 hangs: the parked session must be activated with the numeric
 *     address after the park timeout, so the message must arrive within
 *     MAX_PARKED_SEC with host "127.0.0.1".
 * Both limits are well below SLOW_LOOKUP_SEC, so a blocking or unbounded
 * wait fails the test.
 */
#include "config.h"

#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "librelp.h"

#define SLOW_LOOKUP_SEC 8
#define MAX_DELIVERY_SEC 4
#define LEGIT_NAME "legit.example.invalid"
#define MAX_PARKED_SEC 5 /* park timeout (2 s) plus event loop granularity */

int __real_getnameinfo(const struct sockaddr *sa, socklen_t salen, char *host, socklen_t hostlen,
	char *serv, socklen_t servlen, int flags);
int __wrap_getnameinfo(const struct sockaddr *sa, socklen_t salen, char *host, socklen_t hostlen,
	char *serv, socklen_t servlen, int flags);

static pthread_mutex_t mut = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
static int nameLookups;
static int msgReceived;
static char rcvdHost[256];
static char rcvdMsg[256];

int
__wrap_getnameinfo(const struct sockaddr *const sa, const socklen_t salen, char *const host,
	const socklen_t hostlen, char *const serv, const socklen_t servlen, const int flags)
{
	int nLookup;
	if(!(flags & NI_NAMEREQD))
		return __real_getnameinfo(sa, salen, host, hostlen, serv, servlen, flags);
	pthread_mutex_lock(&mut);
	nLookup = ++nameLookups;
	pthread_mutex_unlock(&mut);
	if(nLookup == 1 || nLookup == 3) {
		sleep(SLOW_LOOKUP_SEC); /* non-answering PTR server */
		return EAI_AGAIN;
	}
	snprintf(host, hostlen, "%s", LEGIT_NAME);
	return 0;
}

static relpRetVal
onSyslogRcv(void *pUsr __attribute__((unused)), unsigned char *pHostname,
	unsigned char *pIP __attribute__((unused)), unsigned char *pMsg, size_t lenMsg)
{
	pthread_mutex_lock(&mut);
	snprintf(rcvdMsg, sizeof(rcvdMsg), "%.*s", (int) lenMsg, (char*) pMsg);
	snprintf(rcvdHost, sizeof(rcvdHost), "%s", (char*) pHostname);
	msgReceived = 1;
	pthread_cond_signal(&cond);
	pthread_mutex_unlock(&mut);
	return RELP_RET_OK;
}

static void
discard_debug(char *const fmt __attribute__((unused)), ...)
{
}

static void *
engineThread(void *arg)
{
	relpEngineRun((relpEngine_t*) arg);
	return NULL;
}

static int
rawConnect(const int port)
{
	struct sockaddr_in addr;
	const int s = socket(AF_INET, SOCK_STREAM, 0);
	if(s < 0)
		return -1;
	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	addr.sin_port = htons(port);
	if(connect(s, (struct sockaddr*) &addr, sizeof(addr)) != 0) {
		close(s);
		return -1;
	}
	return s;
}

/* send msg with a fresh client; check delivery time and host name */
static int
sendAndCheck(const char *const port, const char *const msg, const char *const expHost, const long maxSec)
{
	relpEngine_t *cltEngine = NULL;
	relpClt_t *clt = NULL;
	struct timespec start, now, rt;
	long elapsed;
	int bOK = 0;
	int ret = 1;

	pthread_mutex_lock(&mut);
	msgReceived = 0;
	pthread_mutex_unlock(&mut);
	clock_gettime(CLOCK_MONOTONIC, &start);
	if(relpEngineConstruct(&cltEngine) != RELP_RET_OK
	   || relpEngineSetDbgprint(cltEngine, discard_debug) != RELP_RET_OK
	   || relpEngineSetEnableCmd(cltEngine, (unsigned char*) "syslog", eRelpCmdState_Required)
		!= RELP_RET_OK
	   || relpEngineCltConstruct(cltEngine, &clt) != RELP_RET_OK
	   || relpCltSetTimeout(clt, SLOW_LOOKUP_SEC * 2) != RELP_RET_OK
	   || relpCltConnect(clt, AF_INET, (unsigned char*) port, (unsigned char*) "127.0.0.1") != RELP_RET_OK
	   || relpCltSendSyslog(clt, (unsigned char*) msg, strlen(msg)) != RELP_RET_OK) {
		fprintf(stderr, "FAIL: client failed to send '%s'\n", msg);
		goto done;
	}
	pthread_mutex_lock(&mut);
	while(!msgReceived) {
		clock_gettime(CLOCK_MONOTONIC, &now);
		if(now.tv_sec - start.tv_sec >= SLOW_LOOKUP_SEC * 2)
			break;
		clock_gettime(CLOCK_REALTIME, &rt);
		rt.tv_sec += 1;
		pthread_cond_timedwait(&cond, &mut, &rt);
	}
	bOK = msgReceived && strcmp(rcvdMsg, msg) == 0;
	pthread_mutex_unlock(&mut);
	clock_gettime(CLOCK_MONOTONIC, &now);
	elapsed = (long) (now.tv_sec - start.tv_sec);

	if(!bOK) {
		fprintf(stderr, "FAIL: message '%s' not received\n", msg);
		goto done;
	}
	if(elapsed >= maxSec) {
		fprintf(stderr, "FAIL: '%s' took %ld s (limit %ld s), a lookup blocked delivery\n",
			msg, elapsed, maxSec);
		goto done;
	}
	if(strcmp(rcvdHost, expHost) != 0) {
		fprintf(stderr, "FAIL: '%s': callback saw host '%s', expected '%s'\n", msg, rcvdHost, expHost);
		goto done;
	}
	printf("'%s' delivered after %ld s with host '%s'\n", msg, elapsed, rcvdHost);
	ret = 0;
done:
	if(clt != NULL)
		relpEngineCltDestruct(cltEngine, &clt);
	if(cltEngine != NULL)
		relpEngineDestruct(&cltEngine);
	return ret;
}

int
main(int argc, char *argv[])
{
	relpEngine_t *srvEngine = NULL;
	relpSrv_t *srv = NULL;
	pthread_t tid;
	int bThread = 0;
	int attacker = -1, waker = -1;
	int rc = EXIT_FAILURE;

	if(argc != 2) {
		fprintf(stderr, "usage: %s port\n", argv[0]);
		return EXIT_FAILURE;
	}

	if(relpEngineConstruct(&srvEngine) != RELP_RET_OK
	   || relpEngineSetDbgprint(srvEngine, discard_debug) != RELP_RET_OK
	   || relpEngineSetEnableCmd(srvEngine, (unsigned char*) "syslog", eRelpCmdState_Required) != RELP_RET_OK
	   || relpEngineSetSyslogRcv2(srvEngine, onSyslogRcv) != RELP_RET_OK
	   || relpEngineSetDnsLookupMode(srvEngine, 1) != RELP_RET_OK
	   || relpEngineListnerConstruct(srvEngine, &srv) != RELP_RET_OK
	   || relpSrvSetLstnPort(srv, (unsigned char*) argv[1]) != RELP_RET_OK
	   || relpEngineListnerConstructFinalize(srvEngine, srv) != RELP_RET_OK) {
		fprintf(stderr, "failed to set up the listener\n");
		goto done;
	}
	if(pthread_create(&tid, NULL, engineThread, srvEngine) != 0) {
		fprintf(stderr, "failed to start the engine thread\n");
		goto done;
	}
	bThread = 1;

	/* attacker: connect and stay silent; its lookup hangs */
	if((attacker = rawConnect(atoi(argv[1]))) < 0) {
		perror("attacker connect");
		goto done;
	}
	usleep(300000); /* let the event loop accept it and start the lookup */

	/* 1. lookup #2 answers at once: delivered promptly with the resolved name */
	if(sendAndCheck(argv[1], "msg-fast-lookup", LEGIT_NAME, MAX_DELIVERY_SEC) != 0)
		goto done;
	/* 2. lookup #3 hangs, too: the parked session must be activated with the
	 * numeric address after the park timeout instead of waiting for it */
	if(sendAndCheck(argv[1], "msg-hanging-lookup", "127.0.0.1", MAX_PARKED_SEC) != 0)
		goto done;
	rc = EXIT_SUCCESS;

done:
	if(bThread) {
		relpEngineSetStop(srvEngine);
		/* the loop may wait without timeout when no session is open */
		waker = rawConnect(atoi(argv[1]));
		pthread_join(tid, NULL);
	}
	if(attacker >= 0)
		close(attacker);
	if(waker >= 0)
		close(waker);
	if(srvEngine != NULL)
		relpEngineDestruct(&srvEngine);
	return rc;
}
