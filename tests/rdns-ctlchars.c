/* SPDX-License-Identifier: Apache-2.0 */

/*
 * Verify that a reverse DNS name with control characters is not used as
 * the peer's host name.
 *
 * The host name librelp hands to the syslog callback becomes, for example,
 * rsyslog's fromhost. DNS resolvers in glibc refuse names with control
 * characters, but /etc/hosts, NSS modules and other resolvers return them
 * unchanged.
 *
 * Setup: a listener with DNS lookups enabled runs in its own thread.
 * getnameinfo() is wrapped (GNU ld --wrap): name lookup #1 answers with
 * CTL_NAME (contains ESC), the others answer with LEGIT_NAME. Two RELP
 * clients send one message each.
 * Oracle: message 1 must arrive with host "127.0.0.1" (the numeric
 * address replaces the unusable name), message 2 with LEGIT_NAME (ordinary
 * names are unchanged, and the wrapper is really in effect). Without the
 * fix, message 1 arrives with CTL_NAME and the test fails.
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

#define SLOW_LOOKUP_SEC 8 /* client timeout base, no lookup sleeps here */
#define MAX_DELIVERY_SEC 5
#define LEGIT_NAME "legit.example.invalid"
#define CTL_NAME "evil\033[31mred.example.invalid"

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
	snprintf(host, hostlen, "%s", (nLookup == 1) ? CTL_NAME : LEGIT_NAME);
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
		fprintf(stderr, "FAIL: '%s' took %ld s (limit %ld s)\n",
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
	int waker = -1;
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

	/* 1. the name with a control character is replaced by the address */
	if(sendAndCheck(argv[1], "msg-ctl-name", "127.0.0.1", MAX_DELIVERY_SEC) != 0)
		goto done;
	/* 2. an ordinary name is used as is */
	if(sendAndCheck(argv[1], "msg-legit-name", LEGIT_NAME, MAX_DELIVERY_SEC) != 0)
		goto done;
	rc = EXIT_SUCCESS;

done:
	if(bThread) {
		relpEngineSetStop(srvEngine);
		/* the loop may wait without timeout when no session is open */
		waker = rawConnect(atoi(argv[1]));
		pthread_join(tid, NULL);
	}
	if(waker >= 0)
		close(waker);
	if(srvEngine != NULL)
		relpEngineDestruct(&srvEngine);
	return rc;
}
