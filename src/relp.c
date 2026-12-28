/* SPDX-License-Identifier: Apache-2.0 */

/* The RELP (reliable event logging protocol) core protocol library.
 *
 * Copyright 2008-2025 by Rainer Gerhards and Adiscon GmbH.
 *
 * This file is part of librelp.
 *
 * Licensed under the Apache License, Version 2.0.
 * See COPYING.ASL20 for the license text.
 */
#include "config.h"
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <string.h>
#include <errno.h>
#include <limits.h>
#include <unistd.h>
#include <assert.h>
#include <fcntl.h>
#include <netdb.h>
#include <pthread.h>
#include "relp.h"
#include "relpsrv.h"
#include "relpclt.h"
#include "relpframe.h"
#include "relpsess.h"
#include "cmdif.h"
#include "sendq.h"
#include "dbllinklist.h"
#include "tcp.h"


/* ------------------------------ some internal functions ------------------------------ */

void LIBRELP_ATTR_FORMAT(printf, 4, 5)
relpEngineCallOnGenericErr(relpEngine_t *const pThis, const char *eobj, relpRetVal ecode, const char *fmt, ...)
{
	va_list ap;
	char emsg[1024];

	va_start(ap, fmt);
	vsnprintf(emsg, sizeof(emsg), fmt, ap);
	emsg[sizeof(emsg)/sizeof(char) - 1] = '\0'; /* just to be on the safe side... */
	va_end(ap);

	pThis->dbgprint((char*)"librelp: generic error: ecode %d, eobj %s,"
		"emsg '%s'\n", ecode, eobj, emsg);
	if(pThis->onGenericErr != NULL) {
		pThis->onGenericErr((char*)eobj, emsg, ecode);
	}
}

const char *
_relpEngine_strerror_r(const int errnum, char *buf, const size_t buflen) {
#if !defined(HAVE_STRERROR_R) || defined(STRERROR_R_CHAR_P)
#	if defined(HAVE_STRERROR_R)
	const char *const message = strerror_r(errnum, buf, buflen);
#	else
	const char *const message = strerror(errnum);
#	endif
	if(message != buf) {
		snprintf(buf, buflen, "%s", message);
	}
#else
	strerror_r(errnum, buf, buflen);
#endif
	return buf;
}

#if defined(HAVE_EPOLL_CREATE1) || defined(HAVE_EPOLL_CREATE)
static relpRetVal
addToEpollSet(relpEngine_t *const pThis, epolld_type_t typ, void *ptr, int sock, epolld_t **pepd)
{
	epolld_t *epd = NULL;
	ENTER_RELPFUNC;

	CHKmalloc(epd = calloc(1, sizeof *epd));
	epd->typ = typ;
	epd->ptr = ptr;
	epd->sock = sock;
	epd->ev.events = EPOLLIN;
	epd->ev.data.ptr = (void*) epd;

	pThis->dbgprint((char*)"librelp: add socket %d to epoll set (ptr %p)\n", sock, ptr);
	if(epoll_ctl(pThis->efd, EPOLL_CTL_ADD, sock, &epd->ev) != 0) {
		char errStr[1024];
		int eno = errno;
		relpEngineCallOnGenericErr(pThis, "librelp", RELP_RET_ERR_EPOLL_CTL,
			"os error (%d) during EPOLL_CTL_ADD: %s",
			eno, _relpEngine_strerror_r(eno, errStr, sizeof(errStr)));
		ABORT_FINALIZE(RELP_RET_ERR_EPOLL_CTL);
	}
	*pepd = epd;

finalize_it:
	if(iRet != RELP_RET_OK) {
		free(epd);
	}
	LEAVE_RELPFUNC;
}

/* we do not return error states, as we are unable to handle them intelligently
 * in any case...
 */
static void
delFromEpollSet(relpEngine_t *const pThis, epolld_t *epd)
{
	int r;
	pThis->dbgprint((char*)"librelp: delete sock %d from epoll set\n", epd->sock);
	if(pThis->efd != -1 && (r = epoll_ctl(pThis->efd, EPOLL_CTL_DEL, epd->sock, &epd->ev)) != 0) {
		char errStr[1024];
		int eno = errno;
		relpEngineCallOnGenericErr(pThis, "librelp", RELP_RET_ERR_EPOLL_CTL,
			"os error (%d) during EPOLL_CTL_DEL: %s",
			eno, _relpEngine_strerror_r(eno, errStr, sizeof(errStr)));
	}
	free(epd);
}

static relpRetVal
addSessToEpoll(relpEngine_t *const pThis, relpEngSessLst_t *pSessLstEntry)
{
	relpRetVal iRet = addToEpollSet(pThis, epolld_sess, pSessLstEntry,
		relpSessGetSock(pSessLstEntry->pSess), &pSessLstEntry->epevt);
	if(iRet == RELP_RET_OK)
		pSessLstEntry->epollState = epoll_rdonly;
	return iRet;
}

static void
delSessFromEpoll(relpEngine_t *const pThis, relpEngSessLst_t *pSessEtry)
{
	if(pSessEtry->epevt != NULL) {
		if(pThis->efd != -1) {
			delFromEpollSet(pThis, pSessEtry->epevt);
		} else {
			free(pSessEtry->epevt);
		}
		pSessEtry->epevt = NULL;
	}
}
#endif

/* Register the server and transfer ownership to the engine. The caller
 * may still query its bound port until the first relpEngineRun().
 * rgerhards, 2008-03-17
 */
static relpRetVal
relpEngineAddToSrvList(relpEngine_t *const pThis, relpSrv_t *pSrv)
{
	relpEngSrvLst_t *pSrvLstEntry;

	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Engine);
	RELPOBJ_assert(pSrv, Srv);

	if((pSrvLstEntry = calloc(1, sizeof(relpEngSrvLst_t))) == NULL)
		ABORT_FINALIZE(RELP_RET_OUT_OF_MEMORY);

	pSrvLstEntry->pSrv = pSrv;

	pthread_mutex_lock(&pThis->mutSrvLst);
	DLL_Add(pSrvLstEntry, pThis->pSrvLstRoot, pThis->pSrvLstLast);
	++pThis->lenSrvLst;
	pthread_mutex_unlock(&pThis->mutSrvLst);

finalize_it:
	LEAVE_RELPFUNC;
}


/* add an entry to our session list. The session object is handed over and must
 * no longer be accessed by the caller.
 * rgerhards, 2008-03-17
 */
static relpRetVal
relpEngineAddToSess(relpEngine_t *const pThis, relpSess_t *pSess)
{
	relpEngSessLst_t *pSessLstEntry = NULL;
	int linked = 0;

	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Engine);
	RELPOBJ_assert(pSess, Sess);

#	if !defined(HAVE_EPOLL_CREATE1) && !defined(HAVE_EPOLL_CREATE)
	/* A newly accepted session is visited in this select cycle too. */
	if(relpSessGetSock(pSess) < 0 || relpSessGetSock(pSess) >= FD_SETSIZE)
		ABORT_FINALIZE(RELP_RET_IO_ERR);
#	endif

	if((pSessLstEntry = calloc(1, sizeof(relpEngSessLst_t))) == NULL)
		ABORT_FINALIZE(RELP_RET_OUT_OF_MEMORY);

	pSessLstEntry->pSess = pSess;

	pthread_mutex_lock(&pThis->mutSessLst);
	DLL_Add(pSessLstEntry, pThis->pSessLstRoot, pThis->pSessLstLast);
	++pThis->lenSessLst;
	linked = 1;
	pthread_mutex_unlock(&pThis->mutSessLst);
#	if defined(HAVE_EPOLL_CREATE1) || defined(HAVE_EPOLL_CREATE)
	CHKRet(addSessToEpoll(pThis, pSessLstEntry));
#	endif

finalize_it:
	if(iRet != RELP_RET_OK && pSessLstEntry != NULL) {
		if(linked) {
			pthread_mutex_lock(&pThis->mutSessLst);
			DLL_Del(pSessLstEntry, pThis->pSessLstRoot, pThis->pSessLstLast);
			--pThis->lenSessLst;
			pthread_mutex_unlock(&pThis->mutSessLst);
		}
		free(pSessLstEntry);
	}
	LEAVE_RELPFUNC;
}


/* Delete an entry from our session list. The session object is destructed.
 * rgerhards, 2008-03-17
 */
static relpRetVal
relpEngineDelSess(relpEngine_t *const pThis, relpEngSessLst_t *pSessLstEntry, relpRetVal reason)
{
	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Engine);
	assert(pSessLstEntry != NULL);
	relpSess_t *const pSess = pSessLstEntry->pSess;

#	if defined(HAVE_EPOLL_CREATE1) || defined(HAVE_EPOLL_CREATE)
	delSessFromEpoll(pThis, pSessLstEntry);
#	endif
	pthread_mutex_lock(&pThis->mutSessLst);
	DLL_Del(pSessLstEntry, pThis->pSessLstRoot, pThis->pSessLstLast);
	--pThis->lenSessLst;
	pthread_mutex_unlock(&pThis->mutSessLst);

	if(pThis->onSessClose != NULL) {
		pThis->onSessClose(pSess->pUsr, pSess, reason);
	}

	relpSessDestruct(&pSessLstEntry->pSess);
	free(pSessLstEntry);

	LEAVE_RELPFUNC;
}

/* ---------------------- deferred reverse DNS lookups ----------------------
 * A reverse lookup can block for many seconds (non-answering PTR server).
 * It must therefore not run in the event loop, which serves all sessions.
 * New server connections are accepted with the numeric address only and
 * "parked": they are not polled and TLS is not started. A small pool of
 * resolver threads does the lookup; when done, the worker queues the result
 * and writes to a wake-up pipe that the event loop polls. The event loop
 * then completes the accept and adds the session (relpEngineRdnsCollect).
 * If too many lookups are pending, new connections use the numeric address
 * as host name instead of waiting (as with DNS lookups disabled).
 * The worker threads touch no librelp object other than their job. On
 * shutdown, jobs a worker still holds are marked orphaned (the worker frees
 * them) and the engine joins the workers, so no thread outlives the engine
 * (the library may be unloaded afterwards). A worker blocked in the system
 * resolver delays shutdown by at most the resolver timeout.
 */
#define RDNS_NUM_WORKERS 4
#define RDNS_MAX_PENDING 1024
/* A parked connection waits at most this long for its name; then it is
 * activated with the numeric address, whether or not the lookup finished.
 * This bounds how long slow PTR answers can hold session slots. */
#define RDNS_PARK_TIMEOUT_SEC 2

typedef struct rdnsJob_s {
	struct rdnsJob_s *pNext;
	relpSess_t *pSess;	/* owned by the engine thread, never touched by workers */
	struct sockaddr_storage addr;
	socklen_t addrLen;
	char szIP[NI_MAXHOST];
	char szName[NI_MAXHOST+64];
	relpRetVal result;
	int bOrphan;		/* engine gave up the job while a worker held it */
	time_t deadline;	/* CLOCK_MONOTONIC seconds, see RDNS_PARK_TIMEOUT_SEC */
} rdnsJob_t;

struct relpRdns_s {
	pthread_mutex_t mut;
	pthread_cond_t cond;
	rdnsJob_t *pTodoRoot, *pTodoLast;
	rdnsJob_t *pDoneRoot, *pDoneLast;
	rdnsJob_t *pBusy;	/* jobs a worker currently resolves */
	int nPending;		/* jobs not yet collected by the engine */
	int refcnt;		/* engine plus one per running worker */
	int bShutdown;
	int wakeFd[2];
	int nThreads;
	pthread_t tids[RDNS_NUM_WORKERS];
};

static void
rdnsJobEnqueue(rdnsJob_t **ppRoot, rdnsJob_t **ppLast, rdnsJob_t *pJob)
{
	pJob->pNext = NULL;
	if(*ppLast == NULL)
		*ppRoot = pJob;
	else
		(*ppLast)->pNext = pJob;
	*ppLast = pJob;
}

static void
rdnsFree(struct relpRdns_s *pRdns)
{
	if(pRdns->wakeFd[0] != -1)
		close(pRdns->wakeFd[0]);
	if(pRdns->wakeFd[1] != -1)
		close(pRdns->wakeFd[1]);
	pthread_cond_destroy(&pRdns->cond);
	pthread_mutex_destroy(&pRdns->mut);
	free(pRdns);
}

static void *
rdnsWorker(void *arg)
{
	struct relpRdns_s *const pRdns = (struct relpRdns_s*) arg;
	rdnsJob_t *pJob;
	rdnsJob_t **ppJob;
	int bLast;

	pthread_mutex_lock(&pRdns->mut);
	while(1) {
		while(!pRdns->bShutdown && pRdns->pTodoRoot == NULL)
			pthread_cond_wait(&pRdns->cond, &pRdns->mut);
		if(pRdns->bShutdown)
			break;
		pJob = pRdns->pTodoRoot;
		pRdns->pTodoRoot = pJob->pNext;
		if(pRdns->pTodoRoot == NULL)
			pRdns->pTodoLast = NULL;
		pJob->pNext = pRdns->pBusy;
		pRdns->pBusy = pJob;
		pthread_mutex_unlock(&pRdns->mut);

		pJob->result = relpTcpLookupHostName((struct sockaddr*) &pJob->addr, pJob->addrLen,
			pJob->szIP, pJob->szName, sizeof(pJob->szName));

		pthread_mutex_lock(&pRdns->mut);
		for(ppJob = &pRdns->pBusy ; *ppJob != pJob ; ppJob = &(*ppJob)->pNext)
			;
		*ppJob = pJob->pNext;
		if(pJob->bOrphan) {
			free(pJob);
		} else {
			rdnsJobEnqueue(&pRdns->pDoneRoot, &pRdns->pDoneLast, pJob);
			/* the pipe is non-blocking; if it is full, a wake-up is pending anyway */
			if(write(pRdns->wakeFd[1], "r", 1) < 0) {
				/* nothing we can do, see above */
			}
		}
	}
	bLast = (--pRdns->refcnt == 0);
	pthread_mutex_unlock(&pRdns->mut);
	if(bLast)
		rdnsFree(pRdns);
	return NULL;
}

static int
rdnsSetFdFlags(const int fd)
{
	int flags;
	if((flags = fcntl(fd, F_GETFL)) == -1 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) == -1)
		return -1;
	if((flags = fcntl(fd, F_GETFD)) == -1 || fcntl(fd, F_SETFD, flags | FD_CLOEXEC) == -1)
		return -1;
	return 0;
}

/* start the resolver on first use. On failure the caller falls back to
 * the numeric address, so a peer can never make the event loop wait.
 */
static relpRetVal
relpEngineRdnsStart(relpEngine_t *const pThis)
{
	struct relpRdns_s *pRdns = NULL;
	int i;
	ENTER_RELPFUNC;

	if(pThis->pRdns != NULL) {
#		if defined(HAVE_EPOLL_CREATE1) || defined(HAVE_EPOLL_CREATE)
		if(pThis->rdnsEpd == NULL)
			ABORT_FINALIZE(RELP_RET_ERR_EPOLL_CTL); /* results could not be collected */
#		endif
		FINALIZE;
	}
	CHKmalloc(pRdns = calloc(1, sizeof(*pRdns)));
	pRdns->wakeFd[0] = pRdns->wakeFd[1] = -1;
	pthread_mutex_init(&pRdns->mut, NULL);
	pthread_cond_init(&pRdns->cond, NULL);
	pRdns->refcnt = 1;
	if(pipe(pRdns->wakeFd) != 0
	   || rdnsSetFdFlags(pRdns->wakeFd[0]) != 0 || rdnsSetFdFlags(pRdns->wakeFd[1]) != 0) {
		ABORT_FINALIZE(RELP_RET_IO_ERR);
	}
#	if !defined(HAVE_EPOLL_CREATE1) && !defined(HAVE_EPOLL_CREATE)
	if(pRdns->wakeFd[0] >= FD_SETSIZE)
		ABORT_FINALIZE(RELP_RET_IO_ERR);
#	endif

	pthread_mutex_lock(&pRdns->mut);
	for(i = 0 ; i < RDNS_NUM_WORKERS ; ++i) {
		if(pthread_create(&pRdns->tids[i], NULL, rdnsWorker, pRdns) != 0)
			break;
		++pRdns->refcnt;
		++pRdns->nThreads;
	}
	pthread_mutex_unlock(&pRdns->mut);
	if(i == 0)
		ABORT_FINALIZE(RELP_RET_ERR_INTERNAL);

#	if defined(HAVE_EPOLL_CREATE1) || defined(HAVE_EPOLL_CREATE)
	if(pThis->efd != -1) {
		if(addToEpollSet(pThis, epolld_rdns, NULL, pRdns->wakeFd[0], &pThis->rdnsEpd) != RELP_RET_OK) {
			pThis->pRdns = pRdns; /* workers run: let the normal shutdown stop them */
			pThis->rdnsEpd = NULL;
			ABORT_FINALIZE(RELP_RET_ERR_EPOLL_CTL);
		}
	}
#	endif
	pThis->pRdns = pRdns;
	pRdns = NULL;

finalize_it:
	if(pRdns != NULL && pThis->pRdns != pRdns) {
		/* no worker was started (or the pipe failed) */
		rdnsFree(pRdns);
	}
	LEAVE_RELPFUNC;
}

static int
relpEngineRdnsPending(relpEngine_t *const pThis)
{
	int n = 0;
	if(pThis->pRdns != NULL) {
		pthread_mutex_lock(&pThis->pRdns->mut);
		n = pThis->pRdns->nPending;
		pthread_mutex_unlock(&pThis->pRdns->mut);
	}
	return n;
}

/* stop the resolver: destruct all parked sessions, orphan jobs that a
 * worker currently holds and tell the workers to terminate. Workers that
 * are blocked in the system resolver finish later on their own.
 */
static void
relpEngineRdnsStop(relpEngine_t *const pThis)
{
	struct relpRdns_s *const pRdns = pThis->pRdns;
	rdnsJob_t *pJob, *pNext;
	int bLast;

	if(pRdns == NULL)
		return;
#	if defined(HAVE_EPOLL_CREATE1) || defined(HAVE_EPOLL_CREATE)
	if(pThis->rdnsEpd != NULL) {
		delFromEpollSet(pThis, pThis->rdnsEpd);
		pThis->rdnsEpd = NULL;
	}
#	endif
	pthread_mutex_lock(&pRdns->mut);
	pRdns->bShutdown = 1;
	for(pJob = pRdns->pTodoRoot ; pJob != NULL ; pJob = pNext) {
		pNext = pJob->pNext;
		relpSessDestruct(&pJob->pSess);
		free(pJob);
	}
	for(pJob = pRdns->pDoneRoot ; pJob != NULL ; pJob = pNext) {
		pNext = pJob->pNext;
		relpSessDestruct(&pJob->pSess);
		free(pJob);
	}
	for(pJob = pRdns->pBusy ; pJob != NULL ; pJob = pJob->pNext) {
		if(pJob->pSess != NULL)
			relpSessDestruct(&pJob->pSess);
		pJob->bOrphan = 1;
	}
	pRdns->pTodoRoot = pRdns->pTodoLast = NULL;
	pRdns->pDoneRoot = pRdns->pDoneLast = NULL;
	pRdns->nPending = 0;
	pthread_cond_broadcast(&pRdns->cond);
	pthread_mutex_unlock(&pRdns->mut);
	for(int i = 0 ; i < pRdns->nThreads ; ++i)
		pthread_join(pRdns->tids[i], NULL);
	pthread_mutex_lock(&pRdns->mut);
	bLast = (--pRdns->refcnt == 0);
	pthread_mutex_unlock(&pRdns->mut);
	if(bLast)
		rdnsFree(pRdns);
	pThis->pRdns = NULL;
}

/* complete parked accepts whose lookup has finished. Called by the event
 * loop when the wake-up pipe is readable.
 */
static void
relpEngineRdnsCollect(relpEngine_t *const pThis)
{
	struct relpRdns_s *const pRdns = pThis->pRdns;
	rdnsJob_t *pJob, *pNext;
	char drain[64];

	if(pRdns == NULL)
		return;
	while(read(pRdns->wakeFd[0], drain, sizeof(drain)) > 0)
		;
	pthread_mutex_lock(&pRdns->mut);
	pJob = pRdns->pDoneRoot;
	pRdns->pDoneRoot = pRdns->pDoneLast = NULL;
	for(pNext = pJob ; pNext != NULL ; pNext = pNext->pNext)
		--pRdns->nPending;
	pthread_mutex_unlock(&pRdns->mut);

	for( ; pJob != NULL ; pJob = pNext) {
		pNext = pJob->pNext;
		if(pJob->result == RELP_RET_MALICIOUS_HNAME) {
			/* same as the synchronous path: refuse the connection */
			pThis->dbgprint((char*)"Malicious PTR record, IP = \"%s\" HOST = \"%s\"\n",
				pJob->szIP, pJob->szName);
			relpSessDestruct(&pJob->pSess);
		} else if(relpSessAcceptFinish(pJob->pSess, pJob->szName) != RELP_RET_OK
			  || relpEngineAddToSess(pThis, pJob->pSess) != RELP_RET_OK) {
			relpSessDestruct(&pJob->pSess);
		}
		free(pJob);
	}
}

/* activate parked connections whose lookup did not finish in time with the
 * numeric address. A job still queued is dropped; a job a worker holds is
 * orphaned (the worker frees it). Called from the event loop once per cycle.
 */
static void
relpEngineRdnsExpire(relpEngine_t *const pThis)
{
	struct relpRdns_s *const pRdns = pThis->pRdns;
	rdnsJob_t *pJob;
	relpSess_t *expired[64];
	int nExpired = 0;
	struct timespec now;

	if(pRdns == NULL || clock_gettime(CLOCK_MONOTONIC, &now) != 0)
		return;
	do {
		nExpired = 0;
		pthread_mutex_lock(&pRdns->mut);
		/* queued jobs are in FIFO order, so the oldest are first */
		while(nExpired < 64 && (pJob = pRdns->pTodoRoot) != NULL && now.tv_sec >= pJob->deadline) {
			pRdns->pTodoRoot = pJob->pNext;
			if(pRdns->pTodoRoot == NULL)
				pRdns->pTodoLast = NULL;
			expired[nExpired++] = pJob->pSess;
			--pRdns->nPending;
			free(pJob);
		}
		for(pJob = pRdns->pBusy ; nExpired < 64 && pJob != NULL ; pJob = pJob->pNext) {
			if(!pJob->bOrphan && now.tv_sec >= pJob->deadline) {
				expired[nExpired++] = pJob->pSess;
				pJob->pSess = NULL;
				pJob->bOrphan = 1;
				--pRdns->nPending;
			}
		}
		pthread_mutex_unlock(&pRdns->mut);
		for(int i = 0 ; i < nExpired ; ++i) {
			relpSess_t *pSess = expired[i];
			pThis->dbgprint((char*)"librelp: reverse lookup for %s timed out, using the "
				"numeric address\n", (char*) pSess->pTcp->pRemHostIP);
			if(relpSessAcceptFinish(pSess, NULL) != RELP_RET_OK
			   || relpEngineAddToSess(pThis, pSess) != RELP_RET_OK)
				relpSessDestruct(&pSess);
		}
	} while(nExpired == 64);
}

/* accept a new server connection. With DNS lookups enabled, the lookup is
 * handed to the resolver threads; the connection is parked until it is done.
 */
static void
relpEngineAcceptSess(relpEngine_t *const pThis, relpSrv_t *const pSrv, const int sock)
{
	relpSess_t *pNewSess = NULL;
	rdnsJob_t *pJob = NULL;
	struct sockaddr_storage addr;
	socklen_t addrLen = sizeof(addr);
	struct relpRdns_s *pRdns;
	int bResolve;

	if(!pThis->bEnableDns) {
		if(relpSessAcceptAndConstruct(&pNewSess, pSrv, sock) == RELP_RET_OK) {
			if(relpEngineAddToSess(pThis, pNewSess) != RELP_RET_OK)
				relpSessDestruct(&pNewSess);
		}
		return;
	}

	if(relpSessAcceptAndConstructDeferred(&pNewSess, pSrv, sock, &addr, &addrLen) != RELP_RET_OK)
		return;

	bResolve = (relpEngineRdnsStart(pThis) == RELP_RET_OK
		    && relpEngineRdnsPending(pThis) < RDNS_MAX_PENDING
		    && (pJob = calloc(1, sizeof(*pJob))) != NULL);
	if(!bResolve) {
		/* resolver unavailable or overloaded: never wait, use the IP */
		pThis->dbgprint((char*)"librelp: reverse lookup skipped for %s (resolver busy "
			"or unavailable)\n", (char*) pNewSess->pTcp->pRemHostIP);
		if(relpSessAcceptFinish(pNewSess, NULL) != RELP_RET_OK
		   || relpEngineAddToSess(pThis, pNewSess) != RELP_RET_OK)
			relpSessDestruct(&pNewSess);
		return;
	}

	pJob->pSess = pNewSess;
	memcpy(&pJob->addr, &addr, sizeof(addr));
	pJob->addrLen = addrLen;
	{
		struct timespec now;
		pJob->deadline = (clock_gettime(CLOCK_MONOTONIC, &now) == 0 ? now.tv_sec : 0)
			+ RDNS_PARK_TIMEOUT_SEC;
	}
	snprintf(pJob->szIP, sizeof(pJob->szIP), "%s", (char*) pNewSess->pTcp->pRemHostIP);
	pRdns = pThis->pRdns;
	pthread_mutex_lock(&pRdns->mut);
	rdnsJobEnqueue(&pRdns->pTodoRoot, &pRdns->pTodoLast, pJob);
	++pRdns->nPending;
	pthread_cond_signal(&pRdns->cond);
	pthread_mutex_unlock(&pRdns->mut);
}
/* -------------------- end of deferred reverse DNS lookups -------------------- */

/* ------------------------------ end of internal functions ------------------------------ */

/** Construct a RELP engine instance
 * This is the first thing that a caller must do before calling any
 * RELP function. The relp engine must only destructed after all RELP
 * operations have been finished.
 */
PART_OF_API
relpRetVal
relpEngineConstruct(relpEngine_t **ppThis)
{
	relpEngine_t *pThis;

	ENTER_RELPFUNC;
	assert(ppThis != NULL);
	if((pThis = calloc(1, sizeof(relpEngine_t))) == NULL) {
		ABORT_FINALIZE(RELP_RET_OUT_OF_MEMORY);
	}

	RELP_CORE_CONSTRUCTOR(pThis, Engine);
	#if !defined(ENABLE_TLS) && defined(ENABLE_TLS_OPENSSL)
		/* if we only have openssl, it's only sensible to use it by default ;-) */
		pThis->tls_lib = RELP_USE_OPENSSL;
	#else	/* otherwise, use GnuTLS for max compatibility */
		pThis->tls_lib = RELP_USE_GNUTLS;
	#endif
	pThis->protocolVersion = RELP_CURR_PROTOCOL_VERSION;
	pThis->maxSessions = 500;
	pThis->openTimeout = 30;
	pThis->idleTimeout = 3600;
#	if defined(HAVE_EPOLL_CREATE1) || defined(HAVE_EPOLL_CREATE)
	pThis->efd = -1;
#	endif
	pthread_mutex_init(&pThis->mutSrvLst, NULL);
	pthread_mutex_init(&pThis->mutSessLst, NULL);

	*ppThis = pThis;

finalize_it:
	LEAVE_RELPFUNC;
}


/** Destruct a RELP engine instance
 * Should be called only a after all RELP functions have been terminated.
 * Terminates librelp operations, no calls are permitted after engine
 * destruction.
 */
PART_OF_API
relpRetVal
relpEngineDestruct(relpEngine_t **ppThis)
{
	relpEngine_t *pThis;
	relpEngSrvLst_t *pSrvL, *pSrvLNxt;
	relpEngSessLst_t *pSessL, *pSessLNxt;

	ENTER_RELPFUNC;
	assert(ppThis != NULL);
	pThis = *ppThis;
	RELPOBJ_assert(pThis, Engine);

	/* stop the resolver and drop sessions still waiting for it */
	relpEngineRdnsStop(pThis);

	/* now destruct all currently existing sessions */
	for(pSessL = pThis->pSessLstRoot ; pSessL != NULL ; pSessL = pSessLNxt) {
		pSessLNxt = pSessL->pNext;
		relpEngineDelSess(pThis, pSessL, RELP_RET_SESSION_CLOSED);
	}

	/* and now all existing servers... */
	for(pSrvL = pThis->pSrvLstRoot ; pSrvL != NULL ; pSrvL = pSrvLNxt) {
		pSrvLNxt = pSrvL->pNext;
		relpSrvDestruct(&pSrvL->pSrv);
		free(pSrvL);
	}

	/* destruct TLS structures */
	relpTcpExitTLS();

	pthread_mutex_destroy(&pThis->mutSrvLst);
	pthread_mutex_destroy(&pThis->mutSessLst);
	/* done with de-init work, now free engine object itself */
	free(pThis);
	*ppThis = NULL;

	LEAVE_RELPFUNC;
}


static void dbgprintDummy(char LIBRELP_ATTR_UNUSED *fmt, ...) {}
/* set a pointer to the debug function inside the engine. To reset a debug
 * function that already has been set, provide a NULL function pointer.
 * rgerhards, 2008-03-17
 */
PART_OF_API
relpRetVal
relpEngineSetDbgprint(relpEngine_t *const pThis, void (*dbgprint)(char *fmt, ...) LIBRELP_ATTR_FORMAT(printf, 1, 2))
{
	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Engine);

	pThis->dbgprint = (dbgprint == NULL) ? dbgprintDummy : dbgprint;
	LEAVE_RELPFUNC;
}


PART_OF_API
relpRetVal
relpEngineSetTLSLib(relpEngine_t *const pThis, const int tls_lib)
{
	if(pThis == NULL) {
		return RELP_RET_PARAM_ERROR;
	}
	RELPOBJ_assert(pThis, Engine);

	pThis->dbgprint((char*)"relpEngineSetTLSLib, req lib is %d\n", tls_lib);
	relpRetVal result = RELP_RET_NOT_SUPPORTED;
#if defined(WITH_TLS)
	switch(tls_lib) {
	case RELP_USE_GNUTLS:
#	if defined(ENABLE_TLS)
		result = RELP_RET_OK;
#	endif
		break;
	case RELP_USE_OPENSSL:
#	if defined(ENABLE_TLS_OPENSSL)
		result = RELP_RET_OK;
#	endif
		break;
	default:
		result = RELP_RET_PARAM_ERROR;
		break;
	}
#else
	pThis->dbgprint((char*)"relpEngineSetTLSLib, error, librelp not with TLS support\n");
#endif
	if(result == RELP_RET_OK) {
		pThis->tls_lib = tls_lib;
	}
	pThis->dbgprint((char*)"relpEngineSetTLSLib, lib now %d, ret %d\n", pThis->tls_lib, result);
	return result;
}


PART_OF_API
relpRetVal
relpEngineSetTLSLibByName(relpEngine_t *const pThis, const char *const name)
{
	if(pThis == NULL || name == NULL) {
		return RELP_RET_PARAM_ERROR;
	}
	RELPOBJ_assert(pThis, Engine);

	int tls_lib;
	if(!strcasecmp(name, "gnutls")) {
		tls_lib = RELP_USE_GNUTLS;
	} else if(!strcasecmp(name, "openssl")) {
		tls_lib = RELP_USE_OPENSSL;
	} else {
		relpEngineCallOnGenericErr(pThis, "librelp", RELP_RET_PARAM_ERROR,
				"invalid tls lib '%s' requested; this version of "
				"librelp only supports 'gnutls', 'openssl'", name);
		return RELP_RET_NOT_SUPPORTED;
	}

	return relpEngineSetTLSLib(pThis, tls_lib);
}

/* create a new listener to be added to the engine. This is the new-style
 * calling convention, which permits us to set various properties before
 * the listener is actually started. New callers should use it. Sequence
 * is:
 * * relpEngineListnerConstruct()
 * * ... set properties ... (via relpSrv...() family)
 * * relgEngineListnerConstructFinalize()
 * rgerhards, 2013-05-14
 */
PART_OF_API
relpRetVal
relpEngineListnerConstruct(relpEngine_t *const pThis, relpSrv_t **ppSrv)
{
	relpSrv_t *pSrv;
	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Engine);

	CHKRet(relpSrvConstruct(&pSrv, pThis));
	CHKRet(relpSrvSetFamily(pSrv, pThis->ai_family));
	*ppSrv = pSrv;
finalize_it:
	LEAVE_RELPFUNC;
}
PART_OF_API
relpRetVal
relpEngineListnerConstructFinalize(relpEngine_t *const pThis, relpSrv_t *pSrv)
{
	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Engine);
	CHKRet(relpSrvRun(pSrv));
	CHKRet(relpEngineAddToSrvList(pThis, pSrv));
finalize_it:
	LEAVE_RELPFUNC;
}

/* unfortunately, we need to duplicate some functionality to support the <= 0.1.2
 * callback interface (which did not contain a user pointer) and the >= 0.1.3
 * callback interface. I have thought a lot about doing this smarter, but there
 * is no better way the API offers. The functions ending in ...2() are the new
 * interface. -- rgerhards, 2008-07-08
 */

/* a dummy for callbacks not set by the caller */
static relpRetVal relpSrvSyslogRcvDummy2(void LIBRELP_ATTR_UNUSED *pUsr,
        unsigned char LIBRELP_ATTR_UNUSED *pHostName,
        unsigned char LIBRELP_ATTR_UNUSED *pIP, unsigned char LIBRELP_ATTR_UNUSED *pMsg,
        size_t LIBRELP_ATTR_UNUSED lenMsg)
{ return RELP_RET_NOT_IMPLEMENTED;
}
static relpRetVal relpSrvSyslogRcvDummy3(void LIBRELP_ATTR_UNUSED *pUsr,
       unsigned char LIBRELP_ATTR_UNUSED *pHostName,
       unsigned char LIBRELP_ATTR_UNUSED *pIP, unsigned char LIBRELP_ATTR_UNUSED *pPort,
       unsigned char LIBRELP_ATTR_UNUSED *pMsg,
       size_t LIBRELP_ATTR_UNUSED lenMsg)
{ return RELP_RET_NOT_IMPLEMENTED; }
/* set the syslog receive callback. If NULL is provided, it is set to the
 * not implemented dummy.
 */
PART_OF_API
relpRetVal
relpEngineSetSyslogRcv2(relpEngine_t *const pThis, relpRetVal (*pCB)(void *, unsigned char*,
       unsigned char*, unsigned char*, size_t))
{
       ENTER_RELPFUNC;
       RELPOBJ_assert(pThis, Engine);

       pThis->onSyslogRcv = NULL;
       pThis->onSyslogRcv3 = NULL;
       pThis->onSyslogRcv2 = (pCB == NULL) ? relpSrvSyslogRcvDummy2 : pCB;
       LEAVE_RELPFUNC;
}

/* set the syslog receive callback. If NULL is provided, it is set to the
 * not implemented dummy.
 */
PART_OF_API
relpRetVal
relpEngineSetSyslogRcv3(relpEngine_t *const pThis, relpRetVal (*pCB)(void *, unsigned char*,
       unsigned char*, unsigned char*, unsigned char*, size_t))
{
       ENTER_RELPFUNC;
       RELPOBJ_assert(pThis, Engine);

       pThis->onSyslogRcv = NULL;
       pThis->onSyslogRcv2 = NULL;
       pThis->onSyslogRcv3 = (pCB == NULL) ? relpSrvSyslogRcvDummy3 : pCB;
       LEAVE_RELPFUNC;
}

/**
 * Set an event handler that shall receive information when authentication
 * has been failed.
 *
 * Most importantly, this permits the caller to emit error messages on
 * failed authentication. It is also suggested to output the credentials,
 * so that the user knows what to do (e.g. add fingerprint for newly
 * setup peer).
 *
 * This handler will only be called in a mode with authenticaton.
 * Practically, this means when TLS support is enabled.
 *
 * Callback parameters:
 *
 * pUsr     - the user pointer set
 * authinfo - the credentials that have been used to authenticate
 *            the remote peer. This may be a fingerprint or something
 *            else, depending on authentication settings.
 * errmsg   - error message as far as librelp is concerned
 * errcode  - contains librelp error status that lead to the failed auth.
 */
PART_OF_API
relpRetVal
relpEngineSetOnAuthErr(relpEngine_t *const pThis, void (*pCB)(void*pUsr, char *authinfo, char*errmsg, relpRetVal errcode) )
{
	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Engine);
	pThis->onAuthErr = pCB;
	LEAVE_RELPFUNC;
}

/**
 * Set an event handler that shall receive information when some error
 * occured for which no special handler exists. Note that even if the
 * special handler (e.g. AuthErr) is not set, this handler here will
 * not be called. This permits the lib-user to set fine-grained control
 * on which error messages it intends to handle.
 *
 * Callback parameters:
 *
 * pUsr     - the user pointer set
 * objinfo  - some information identifying the object in error; depends
 *            on the actual error case.
 * errmsg   - error message as far as librelp is concerned
 * errcode  - contains librelp error status
 */
PART_OF_API
relpRetVal
relpEngineSetOnErr(relpEngine_t *const pThis, void (*pCB)(void*pUsr, char *objinfo, char*errmsg, relpRetVal errcode) )
{
	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Engine);
	pThis->onErr = pCB;
	LEAVE_RELPFUNC;
}

/**
 * Set an event handler that shall receive information when some GENERIC
 * error occured for which no special handler exists. A generic error is
 * one that cannot be assigned to a specific listener or session.
 * Callback parameters:
 *
 * objinfo  - some information identifying the object in error; depends
 *            on the actual error case.
 * errmsg   - error message as far as librelp is concerned
 * errcode  - contains librelp error status
 */
PART_OF_API
relpRetVal
relpEngineSetOnGenericErr(relpEngine_t *const pThis, void (*pCB)(char *objinfo, char*errmsg, relpRetVal errcode) )
{
	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Engine);
	pThis->onGenericErr = pCB;
	LEAVE_RELPFUNC;
}

PART_OF_API
relpRetVal
relpEngineSetOnSessOpen(relpEngine_t *const pThis, void (*pCB)(void*pUsr, const relpSess_t *pSess) )
{
	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Engine);
	pThis->onSessOpen = pCB;
	LEAVE_RELPFUNC;
}

PART_OF_API
relpRetVal
relpEngineSetOnSessClose(relpEngine_t *const pThis,
		void (*pCB)(void*pUsr, const relpSess_t *pSess, relpRetVal reason) )
{
	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Engine);
	pThis->onSessClose = pCB;
	LEAVE_RELPFUNC;
}

PART_OF_API
relpRetVal
relpEngineSetOnSessOpenFail(relpEngine_t *const pThis,
		void (*pCB)(void*pUsr, const relpSess_t *pSess, relpRetVal reason) )
{
	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Engine);
	pThis->onSessOpenFail = pCB;
	LEAVE_RELPFUNC;
}

/* Deprecated, use relpEngineListnerConstruct() family of functions.
 * See there for further information.
 */
PART_OF_API
relpRetVal
relpEngineAddListner2(relpEngine_t *const pThis, unsigned char *pLstnPort, void *pUsr)
{
	relpSrv_t *pSrv = NULL;
	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Engine);
	CHKRet(relpEngineListnerConstruct(pThis, &pSrv));
	CHKRet(relpSrvSetUsrPtr(pSrv, pUsr));
	CHKRet(relpSrvSetLstnPort(pSrv, pLstnPort));
	CHKRet(relpEngineListnerConstructFinalize(pThis, pSrv));
finalize_it:
	if(iRet != RELP_RET_OK) {
		if(pSrv != NULL) {
			relpSrvDestruct(&pSrv);
		}
	}
	LEAVE_RELPFUNC;
}
/* a dummy for callbacks not set by the caller */
static relpRetVal relpSrvSyslogRcvDummy(unsigned char LIBRELP_ATTR_UNUSED *pHostName,
	unsigned char LIBRELP_ATTR_UNUSED *pIP, unsigned char LIBRELP_ATTR_UNUSED *pMsg,
	size_t LIBRELP_ATTR_UNUSED lenMsg)
{ return RELP_RET_NOT_IMPLEMENTED;
}

/* set the syslog receive callback. If NULL is provided, it is set to the
 * not implemented dummy.
 */
PART_OF_API
relpRetVal
relpEngineSetSyslogRcv(relpEngine_t *const pThis, relpRetVal (*pCB)(unsigned char*, unsigned char*, unsigned char*, size_t))
{
	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Engine);

       pThis->onSyslogRcv = (pCB == NULL) ? relpSrvSyslogRcvDummy : pCB;
       pThis->onSyslogRcv2 = NULL;
       pThis->onSyslogRcv3 = NULL;
       LEAVE_RELPFUNC;
}

/* Deprecated, use relpEngineListnerConstruct() family of functions.
 * See there for further information.
 */
PART_OF_API
relpRetVal
relpEngineAddListner(relpEngine_t *const pThis, unsigned char *pLstnPort)
{
	relpSrv_t *pSrv = NULL;
	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Engine);
	CHKRet(relpEngineListnerConstruct(pThis, &pSrv));
	CHKRet(relpSrvSetLstnPort(pSrv, pLstnPort));
	CHKRet(relpEngineListnerConstructFinalize(pThis, pSrv));
finalize_it:
	if(iRet != RELP_RET_OK) {
		if(pSrv != NULL) {
			relpSrvDestruct(&pSrv);
		}
	}
	LEAVE_RELPFUNC;
}


/* the setStop method sets a flag that stops the server after the next select.
 * In order to interrupt the select(), it is suggested to send a signal. If no
 * signal is sent, it may take rather long to stop the server (until another
 * machine sends data).
 */
PART_OF_API
relpRetVal
relpEngineSetStop(relpEngine_t *const pThis)
{
	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Engine);
	pThis->bStop = 1;
	LEAVE_RELPFUNC;
}


/* set the socket family to use
 */
PART_OF_API
relpRetVal
relpEngineSetFamily(relpEngine_t *const pThis, int ai_family)
{
	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Engine);
	pThis->ai_family = ai_family;
	LEAVE_RELPFUNC;
}

PART_OF_API
relpRetVal
relpEngineSetMaxSessions(relpEngine_t *const pThis, unsigned maxSessions)
{
	RELPOBJ_assert(pThis, Engine);
	if(maxSessions == 0)
		return RELP_RET_INVALID_PARAM;
	pThis->maxSessions = maxSessions;
	return RELP_RET_OK;
}

PART_OF_API
relpRetVal
relpEngineSetOpenTimeout(relpEngine_t *const pThis, unsigned seconds)
{
	RELPOBJ_assert(pThis, Engine);
	if(seconds == 0)
		return RELP_RET_INVALID_PARAM;
	pThis->openTimeout = seconds;
	return RELP_RET_OK;
}

PART_OF_API
relpRetVal
relpEngineSetIdleTimeout(relpEngine_t *const pThis, unsigned seconds)
{
	RELPOBJ_assert(pThis, Engine);
	if(seconds == 0)
		return RELP_RET_INVALID_PARAM;
	pThis->idleTimeout = seconds;
	return RELP_RET_OK;
}

/* Expire sessions between event batches so epoll never holds a pointer to a
 * session removed by this sweep. An incomplete open has an absolute deadline;
 * incoming bytes must not extend it. */
static void
expireServerSessions(relpEngine_t *const pThis)
{
	struct timespec now;
	if(clock_gettime(CLOCK_MONOTONIC, &now) != 0)
		return;
	for(relpEngSessLst_t *entry = pThis->pSessLstRoot, *next; entry != NULL; entry = next) {
		next = entry->pNext;
		relpSess_t *const sess = entry->pSess;
		if(sess->acceptedAt == (time_t)-1) {
			sess->acceptedAt = sess->lastActivity = now.tv_sec;
			continue;
		}
		const time_t since = sess->bServerConnOpen ? sess->lastActivity : sess->acceptedAt;
		const unsigned limit = sess->bServerConnOpen ? pThis->idleTimeout : pThis->openTimeout;
		if(now.tv_sec >= since && (unsigned long)(now.tv_sec - since) >= limit) {
			pThis->dbgprint((char*)"librelp: server session %d timed out\n", relpSessGetSock(sess));
			sess->sessState = eRelpSessState_BROKEN;
			relpEngineDelSess(pThis, entry, RELP_RET_TIMED_OUT);
		}
	}
}

/* helper for relpEngineRun; receives data when it is time to
 * do so. Includes all housekeeping, like closing the session.
 */
static relpRetVal
doRecv(relpEngine_t *const pThis, relpEngSessLst_t *pSessEtry, int sock)
{
	relpRetVal localRet;
	localRet = relpSessRcvData(pSessEtry->pSess); /* errors are handled there */
	/* if we had an error during processing, we must shut down the session. This
	 * is part of the protocol specification: errors are recovered by aborting the
	 * session, which may eventually be followed by a new connect.
	 */
	if(localRet != RELP_RET_OK) {
		pThis->dbgprint((char*)"relp session %d iRet %d, tearing it down\n",
				sock, localRet);
		relpEngineDelSess(pThis, pSessEtry, localRet);
	}
	return localRet;
}
/* helper for relpEngineRun; sends session data when it is time
 * to send. Includes all housekeeping, like closing the session.
 */
static void
doSend(relpEngine_t *const pThis, relpEngSessLst_t *pSessEtry, int sock)
{
	relpRetVal localRet;
	localRet = relpSessSndData(pSessEtry->pSess); /* errors are handled there */
	/* if we had an error during processing, we must shut down the session. This
	 * is part of the protocol specification: errors are recovered by aborting the
	 * session, which may eventually be followed by a new connect.
	 */
	if(localRet != RELP_RET_OK) {
		pThis->dbgprint((char*)"relp session %d iRet %d during send, tearing it down\n",
				sock, localRet);
		relpEngineDelSess(pThis, pSessEtry, localRet);
	}
}

/* Tell the application that connections are refused because maxSessions is
 * reached. A peer can cause refusals at will, so at most one report is made
 * per REFUSAL_REPORT_INTERVAL. Each report carries the number of refusals
 * since the previous one. Only called from the event loop thread.
 */
#define REFUSAL_REPORT_INTERVAL 60 /* seconds */
static void
reportRefusedSession(relpEngine_t *const pThis)
{
	struct timespec now;
	if(pThis->nRefused < UINT_MAX)
		++pThis->nRefused;
	if(clock_gettime(CLOCK_MONOTONIC, &now) != 0)
		return;
	if(pThis->bRefusalReported && now.tv_sec - pThis->lastRefusalReport < REFUSAL_REPORT_INTERVAL)
		return;
	relpEngineCallOnGenericErr(pThis, "librelp", RELP_RET_SESSION_LIMIT,
		"session limit (%u) reached, connections refused since last report: %u",
		pThis->maxSessions, pThis->nRefused);
	pThis->nRefused = 0;
	pThis->bRefusalReported = 1;
	pThis->lastRefusalReport = now.tv_sec;
}

static void
handleConnectionRequest(relpEngine_t *const pThis, relpSrv_t *pSrv, int sock)
{
	pThis->dbgprint((char*)"new connect on RELP socket #%d\n", sock);
	pthread_mutex_lock(&pThis->mutSessLst);
	const unsigned nSess = (unsigned)pThis->lenSessLst;
	pthread_mutex_unlock(&pThis->mutSessLst);
	/* sessions parked for a reverse lookup count against the limit, too */
	const int atCapacity = nSess + (unsigned)relpEngineRdnsPending(pThis) >= pThis->maxSessions;
	if(atCapacity) {
		const int rejectedSock = accept(sock, NULL, NULL);
		if(rejectedSock >= 0) {
			close(rejectedSock);
			reportRefusedSession(pThis);
		}
		return;
	}
	relpEngineAcceptSess(pThis, pSrv, sock);
}


#if defined(HAVE_EPOLL_CREATE1) || defined(HAVE_EPOLL_CREATE)

static relpRetVal
epoll_set_events(relpEngine_t *const pThis, relpEngSessLst_t *pSessEtry, int sock, uint32_t events)
{
	ENTER_RELPFUNC;
	/* TODO: remove the status dbgprint's once we have some practice drill 2013-07-05 */
	pThis->dbgprint((char*)"librelp: epoll_set_events sock %d, target bits %2.2x, current %2.2x\n",
		sock, events, pSessEtry->epevt->ev.events);
	if(pSessEtry->epevt->ev.events != events) {
		pSessEtry->epevt->ev.events = events;
		pThis->dbgprint((char*)"librelp: epoll_set_events sock %d, setting new bits\n", sock);
		if(epoll_ctl(pThis->efd, EPOLL_CTL_MOD, sock, &pSessEtry->epevt->ev) != 0) {
			char errStr[1024];
			int eno = errno;
			relpEngineCallOnGenericErr(pThis, "librelp", RELP_RET_ERR_EPOLL_CTL,
				"os error (%d) during EPOLL_CTL_MOD: %s",
				eno, _relpEngine_strerror_r(eno, errStr, sizeof(errStr)));
			ABORT_FINALIZE(RELP_RET_ERR_EPOLL_CTL);
		}
	}
finalize_it:
	LEAVE_RELPFUNC;
}

static relpRetVal
engineEventLoopInit(relpEngine_t LIBRELP_ATTR_UNUSED *pThis)
{
#	define NUM_EPOLL_EVENTS 10
	relpEngSrvLst_t *pSrvEtry;
	int i;
	int nLstn;
	int sock;
	ENTER_RELPFUNC;
#if defined(EPOLL_CLOEXEC) && defined(HAVE_EPOLL_CREATE1)
	pThis->efd = epoll_create1(EPOLL_CLOEXEC);
	if(pThis->efd < 0 && errno == ENOSYS)
#endif
	{
		pThis->efd = epoll_create(NUM_EPOLL_EVENTS);
	}

	if(pThis->efd < 0) {
		pThis->dbgprint((char*)"epoll_create1() could not create fd\n");
		ABORT_FINALIZE(RELP_RET_IO_ERR);
	}

	/* Add the listen sockets to the epoll set. These
	 * never change, so we can do it just once in init.
	 */
	for(pSrvEtry = pThis->pSrvLstRoot ; pSrvEtry != NULL ; pSrvEtry = pSrvEtry->pNext) {
		nLstn = relpSrvGetNumLstnSocks(pSrvEtry->pSrv);
		if(nLstn == 0)
			continue;
		CHKmalloc(pSrvEtry->epevts = (epolld_t **)calloc(nLstn, sizeof(epolld_t *)));
		for(i = 0 ; i < nLstn ; ++i) {
			sock = relpSrvGetLstnSock(pSrvEtry->pSrv, i+1);
			CHKRet(addToEpollSet(pThis, epolld_lstn, pSrvEtry->pSrv, sock,
				&(pSrvEtry->epevts[i])));
		}
	}
	if(pThis->pRdns != NULL && pThis->rdnsEpd == NULL) {
		CHKRet(addToEpollSet(pThis, epolld_rdns, NULL, pThis->pRdns->wakeFd[0], &pThis->rdnsEpd));
	}
finalize_it:
	LEAVE_RELPFUNC;
}
static relpRetVal
engineEventLoopExit(relpEngine_t LIBRELP_ATTR_UNUSED *pThis)
{
	relpEngSrvLst_t *pSrvEtry;
	ENTER_RELPFUNC;
	for(pSrvEtry = pThis->pSrvLstRoot ; pSrvEtry != NULL ; pSrvEtry = pSrvEtry->pNext) {
		const int nLstn = relpSrvGetNumLstnSocks(pSrvEtry->pSrv);
		if(pSrvEtry->epevts == NULL)
			continue;
		for(int i = 0 ; i < nLstn ; ++i) {
			if(pSrvEtry->epevts[i] != NULL)
				delFromEpollSet(pThis, pSrvEtry->epevts[i]);
		}
		free(pSrvEtry->epevts);
		pSrvEtry->epevts = NULL;
	}
	if(pThis->rdnsEpd != NULL) {
		delFromEpollSet(pThis, pThis->rdnsEpd);
		pThis->rdnsEpd = NULL;
	}
	if(pThis->efd != -1) {
		close(pThis->efd);
		pThis->efd = -1;
	}
	LEAVE_RELPFUNC;
}

static relpRetVal
handleSessIO(relpEngine_t *const pThis, epolld_t *epd)
{
	relpEngSessLst_t *pSessEtry;

	pSessEtry = (relpEngSessLst_t*) epd->ptr;
	if(relpSessTcpRequiresRtry(pSessEtry->pSess)) {
		relpTcp_t *const pTcp = pSessEtry->pSess->pTcp;
		if(relpTcpRtryOp(pTcp) == relpTCP_RETRY_send) {
			doSend(pThis, pSessEtry, epd->sock);
		} else if(relpTcpRtryOp(pTcp) == relpTCP_RETRY_recv) {
			doRecv(pThis, pSessEtry, epd->sock);
		} else {
#			if defined(ENABLE_TLS) || defined(ENABLE_TLS_OPENSSL)
				const relpRetVal localRet = relpTcpRtryHandshake(pTcp);
				if(localRet != RELP_RET_OK) {
					pThis->dbgprint((char*)"relp session %d handshake iRet %d, tearing it down\n",
							epd->sock, localRet);
				    relpEngineDelSess(pThis, pSessEtry, localRet);
				}
#			else
					pThis->dbgprint((char*)"librelp error: handshake retry requested in "
							"non-TLS mode");

#			endif /* #ifdef ENABLE_TLS | ENABLE_TLS_OPENSSL*/
		}
	} else {
		if(doRecv(pThis, pSessEtry, epd->sock) == RELP_RET_OK) {
			if(epd->ev.events & EPOLLOUT) {
				doSend(pThis, pSessEtry, epd->sock);
			}
		}
	}
	return RELP_RET_OK;
}

static relpRetVal
engineEventLoopRun(relpEngine_t *const pThis)
{
	relpEngSessLst_t *pSessEtry;
	int i;
	int sock;
	struct epoll_event events[128];
	epolld_t *epd;

	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Engine);

	pThis->bStop = 0;
	while(!relpEngineShouldStop(pThis)) {
		expireServerSessions(pThis);
		relpEngineRdnsExpire(pThis);
		/* very naive implementation, O(n) - can change this once things work...
		 * But even the naive implementation is better than select, e.g. has no
		 * limit on the number of sockets.
		 */
		for(pSessEtry = pThis->pSessLstRoot ; pSessEtry != NULL ; pSessEtry = pSessEtry->pNext) {
			sock = relpSessGetSock(pSessEtry->pSess);
#			if defined(ENABLE_TLS) || defined(ENABLE_TLS_OPENSSL)
			if(relpSessTcpRequiresRtry(pSessEtry->pSess)) {
				pThis->dbgprint((char*)"librelp: retry op requested for sock %d\n", sock);
				if(relpTcpGetRtryDirection(pSessEtry->pSess->pTcp) == 0) {
					epoll_set_events(pThis, pSessEtry, sock, EPOLLIN);
				} else {
					epoll_set_events(pThis, pSessEtry, sock, EPOLLOUT);
				}
			} else
#			endif /* #ifdef ENABLE_TLS | ENABLE_TLS_OPENSSL */
			{
				/* now check if a send request is outstanding and, if so, add it */
				if(relpSendqIsEmpty(pSessEtry->pSess->pSendq)) {
					epoll_set_events(pThis, pSessEtry, sock, EPOLLIN);
				} else {
					epoll_set_events(pThis, pSessEtry, sock, EPOLLIN | EPOLLOUT);
				}
			}
		}

		/* wait for io to become ready */
		if(relpEngineShouldStop(pThis)) break;
		pThis->dbgprint((char*)"librelp: doing epoll_wait\n");
		const int nEvents = epoll_wait(pThis->efd, events, sizeof(events)/sizeof(struct epoll_event),
			(pThis->lenSessLst || relpEngineRdnsPending(pThis)) ? 1000 : -1);
		pThis->dbgprint((char*)"librelp: done epoll_wait, nEvents:%d\n", nEvents);
		if(relpEngineShouldStop(pThis)) break;

		for(i = 0 ; i < nEvents ; ++i) {
			if(relpEngineShouldStop(pThis)) break;
			epd = (epolld_t*) events[i].data.ptr;
			switch(epd->typ) {
			case epolld_lstn:
				handleConnectionRequest(pThis, epd->ptr, epd->sock);
				break;
			case epolld_sess:
				handleSessIO(pThis, epd);
				break;
			case epolld_rdns:
				relpEngineRdnsCollect(pThis);
				break;
			default:
				relpEngineCallOnGenericErr(pThis, "librelp", RELP_RET_ERR_INTERNAL,
					"invalid epolld_type_t %d after epoll", epd->typ);
				break;
			}
		}
	}

	LEAVE_RELPFUNC;
}
#else /* no epoll support available */
static inline relpRetVal engineEventLoopInit(relpEngine_t LIBRELP_ATTR_UNUSED *pThis) { return RELP_RET_OK; }
static inline relpRetVal engineEventLoopExit(relpEngine_t LIBRELP_ATTR_UNUSED *pThis) { return RELP_RET_OK; }
static relpRetVal
engineEventLoopRun(relpEngine_t *const pThis)
{
	relpEngSrvLst_t *pSrvEtry;
	relpEngSessLst_t *pSessEtry;
	relpEngSessLst_t *pSessEtryNext;
	relpTcp_t *pTcp;
	relpRetVal localRet;
	int iSocks;
	int sock;
	int nfds;
	fd_set readfds;
	fd_set writefds;

	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Engine);

	pThis->bStop = 0;
	while(!relpEngineShouldStop(pThis)) {
		expireServerSessions(pThis);
		relpEngineRdnsExpire(pThis);
	        int maxfds = 0;
	        FD_ZERO(&readfds);
	        FD_ZERO(&writefds);

		/* Add the listen sockets to the list of read descriptors.  */
		for(pSrvEtry = pThis->pSrvLstRoot ; pSrvEtry != NULL ; pSrvEtry = pSrvEtry->pNext) {
			for(iSocks = 1 ; iSocks <= relpSrvGetNumLstnSocks(pSrvEtry->pSrv) ; ++iSocks) {
				sock = relpSrvGetLstnSock(pSrvEtry->pSrv, iSocks);
				if(sock < 0 || sock >= FD_SETSIZE) {
					relpEngineCallOnGenericErr(pThis, "librelp", RELP_RET_IO_ERR,
						"listener socket %d exceeds select descriptor range", sock);
					ABORT_FINALIZE(RELP_RET_IO_ERR);
				}
				FD_SET(sock, &readfds);
				if(sock > maxfds) maxfds = sock;
			}
		}

		/* wake-up pipe of the reverse DNS resolver (range checked at creation) */
		if(pThis->pRdns != NULL) {
			sock = pThis->pRdns->wakeFd[0];
			FD_SET(sock, &readfds);
			if(sock > maxfds) maxfds = sock;
		}

		/* Add all sessions for reception and sending (they all have just one socket) */
		for(pSessEtry = pThis->pSessLstRoot ; pSessEtry != NULL ; pSessEtry = pSessEtry->pNext) {
			sock = relpSessGetSock(pSessEtry->pSess);
			if(sock < 0 || sock >= FD_SETSIZE) {
				relpEngineCallOnGenericErr(pThis, "librelp", RELP_RET_IO_ERR,
					"session socket %d exceeds select descriptor range", sock);
				ABORT_FINALIZE(RELP_RET_IO_ERR);
			}
#			if defined(ENABLE_TLS) || defined(ENABLE_TLS_OPENSSL)
			if(relpSessTcpRequiresRtry(pSessEtry->pSess)) {
				pThis->dbgprint((char*)"librelp: retry op requested for sock %d\n", sock);
				if(relpTcpGetRtryDirection(pSessEtry->pSess->pTcp) == 0) {
					FD_SET(sock, &readfds);
				} else {
					FD_SET(sock, &writefds);
				}
			} else
#			endif /* #ifdef ENABLE_TLS | ENABLE_TLS_OPENSSL*/
			{
				FD_SET(sock, &readfds);
				/* now check if a send request is outstanding and, if so, add it */
				if(!relpSendqIsEmpty(pSessEtry->pSess->pSendq)) {
					FD_SET(sock, &writefds);
				}
			}
			if(sock > maxfds) maxfds = sock;
		}

		/* done adding all sockets */
		if(pThis->dbgprint != dbgprintDummy) {
			pThis->dbgprint((char*)"librelp: calling select, active file descriptors (max %d): ", maxfds);
			for(nfds = 0; nfds <= maxfds; ++nfds)
				if(FD_ISSET(nfds, &readfds))
					pThis->dbgprint((char*)"%d ", nfds);
			pThis->dbgprint((char*)"\n");
		}

		/* wait for io to become ready */
		if(relpEngineShouldStop(pThis)) break;
		struct timeval timeout = { 1, 0 };
		nfds = select(maxfds+1, (fd_set *) &readfds, &writefds, NULL,
			(pThis->lenSessLst || relpEngineRdnsPending(pThis)) ? &timeout : NULL);
		pThis->dbgprint((char*)"relp select returns, nfds %d\n", nfds);
		if(relpEngineShouldStop(pThis)) break;

		if(nfds == -1) {
			if(errno == EINTR) {
				pThis->dbgprint((char*)"relp select interrupted\n");
			} else {
				pThis->dbgprint((char*)"relp select returned error %d\n", errno);
			}
			continue;
		}

		if(nfds && pThis->pRdns != NULL && FD_ISSET(pThis->pRdns->wakeFd[0], &readfds)) {
			relpEngineRdnsCollect(pThis);
			--nfds;
		}

		/* and then start again with the servers (new connection request) */
		for(pSrvEtry = pThis->pSrvLstRoot ; nfds && pSrvEtry != NULL ; pSrvEtry = pSrvEtry->pNext) {
			for(iSocks = 1 ; nfds && iSocks <= relpSrvGetNumLstnSocks(pSrvEtry->pSrv) ; ++iSocks) {
				if(relpEngineShouldStop(pThis)) break;
				sock = relpSrvGetLstnSock(pSrvEtry->pSrv, iSocks);
				if(FD_ISSET(sock, &readfds)) {
					handleConnectionRequest(pThis, pSrvEtry->pSrv, sock);
					--nfds; /* indicate we have processed one */
				}
			}
		}

		/* now check if we have some action waiting for sessions */
		for(pSessEtry = pThis->pSessLstRoot ; nfds && pSessEtry != NULL ; pSessEtry = pSessEtryNext) {
			if(relpEngineShouldStop(pThis)) break;
			pSessEtryNext = pSessEtry->pNext; /* we need to cache this as we may delete the entry! */
			sock = relpSessGetSock(pSessEtry->pSess);
			if(relpSessTcpRequiresRtry(pSessEtry->pSess)) {
				pTcp = pSessEtry->pSess->pTcp;
				if(FD_ISSET(sock, &readfds) || FD_ISSET(sock, &writefds)) {
					if(relpTcpRtryOp(pTcp) == relpTCP_RETRY_send) {
						doSend(pThis, pSessEtry, sock);
						--nfds; /* indicate we have processed one */
					} else if(relpTcpRtryOp(pTcp) == relpTCP_RETRY_recv) {
						doRecv(pThis, pSessEtry, sock);
						--nfds; /* indicate we have processed one */
					} else {
#						if defined(ENABLE_TLS) || defined(ENABLE_TLS_OPENSSL)
							localRet = relpTcpRtryHandshake(pSessEtry->pSess->pTcp);
							if(localRet != RELP_RET_OK) {
								pThis->dbgprint((char*)"relp session %d handshake "
										"iRet %d, tearing it down\n",
										sock, localRet);
							    relpEngineDelSess(pThis, pSessEtry, localRet);
							}
#						else
							pThis->dbgprint((char*)"librelp error: handshake retry "
									"requested in non-TLS mode");

#						endif /* #ifdef ENABLE_TLS | ENABLE_TLS_OPENSSL */
					}
				}
			} else {
				if(FD_ISSET(sock, &readfds)) {
					if(doRecv(pThis, pSessEtry, sock) != RELP_RET_OK)
						continue; /* else write may cause invld mem access! */
					--nfds; /* indicate we have processed one */
				}
				if(FD_ISSET(sock, &writefds)) {
					doSend(pThis, pSessEtry, sock);
					--nfds; /* indicate we have processed one */
				}
			}
		}

	}

finalize_it:
	LEAVE_RELPFUNC;
}
#endif /* epoll/select support */

/* The "Run" method starts the relp engine. Most importantly, this means the engine begins
 * to read and write data to its peers. This method must be called on its own thread as it
 * will not return until the engine is finished. Note that the engine itself may (or may
 * not ;)) spawn additional threads. This is an implementation detail not to be cared of by
 * caller.
 * Note that the engine MUST be running even if the caller intends to just SEND messages.
 * This is necessary because relp is a full-duplex protcol where acks and commands (e.g.
 * "abort" may be received at any time.
 *
 * This function is implemented as a select() server. I know that epoll() wold probably
 * be much better, but I implement the first version as select() because of portability.
 * Once everything has matured, we may begin to provide performance-optimized versions for
 * the several flavours of enhanced OS APIs.
 * rgerhards, 2008-03-17
 */
PART_OF_API
relpRetVal
relpEngineRun(relpEngine_t *const pThis)
{
	relpRetVal loopRet;
	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Engine);

	pthread_mutex_lock(&pThis->mutSrvLst);
	pThis->runStarted = 1;
	pthread_mutex_unlock(&pThis->mutSrvLst);

	iRet = engineEventLoopInit(pThis);
	if(iRet != RELP_RET_OK) {
		engineEventLoopExit(pThis);
		goto finalize_it;
	}
	loopRet = engineEventLoopRun(pThis);
	iRet = engineEventLoopExit(pThis);
	if(loopRet != RELP_RET_OK)
		iRet = loopRet;
finalize_it:
	LEAVE_RELPFUNC;
}


/* as a quick hack, we provide our command handler prototypes here
 * right in front of the dispatcher. This saves us many otherwise-unneeded
 * header files (and will go away if we make them dynamically loadable).
 * rgerhards, 2008-03-17
 */
/* core (protocol) commands */
PROTOTYPEcommand(S, Init)
PROTOTYPEcommand(S, Close)
PROTOTYPEcommand(C, Serverclose)
PROTOTYPEcommand(S, Rsp)
/* extension commands */
PROTOTYPEcommand(S, Syslog)

/* process an incoming command
 * This function receives a RELP frame and dispatches it to the correct
 * command handler. If the command is unknown, it responds with an error
 * return state but does not process anything. The frame is NOT destructed
 * by this function - this must be done by the caller.
 * rgerhards, 2008-03-17
 */
relpRetVal
relpEngineDispatchFrame(relpEngine_t *const pThis, relpSess_t *pSess, relpFrame_t *pFrame)
{
	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Engine);
	RELPOBJ_assert(pSess, Sess);
	RELPOBJ_assert(pFrame, Frame);

	pThis->dbgprint((char*)"relp engine is dispatching frame with command '%s'\n", pFrame->cmd);

	/* Only complete frames count as activity for the idle deadline. Bytes of
	 * an unfinished frame do not, so a peer cannot hold its session open by
	 * trickling single octets. */
	if(pSess->pSrv != NULL) {
		struct timespec now;
		if(clock_gettime(CLOCK_MONOTONIC, &now) == 0)
			pSess->lastActivity = now.tv_sec;
	}

	/* currently, we hardcode the commands. Over time, they may be dynamically
	 * loaded and, when so, should come from a linked list.
	 * NOTE: the command handler are sorted so that most frequently used are
	 * at the top of the list!
	 */
	if(!strcmp((char*)pFrame->cmd, "syslog")) {
		if(pSess->pSrv == NULL)
			ABORT_FINALIZE(RELP_RET_INVALID_CMD);
		CHKRet(relpSCSyslog(pFrame, pSess));
	} else if(!strcmp((char*)pFrame->cmd, "rsp")) {
		if(pSess->pClt == NULL)
			ABORT_FINALIZE(RELP_RET_INVALID_CMD);
		CHKRet(relpSCRsp(pFrame, pSess));
	} else if(!strcmp((char*)pFrame->cmd, "open")) {
		if(pSess->pSrv == NULL)
			ABORT_FINALIZE(RELP_RET_INVALID_CMD);
		CHKRet(relpSCInit(pFrame, pSess));
	} else if(!strcmp((char*)pFrame->cmd, "close")) {
		if(pSess->pSrv == NULL)
			ABORT_FINALIZE(RELP_RET_INVALID_CMD);
		CHKRet(relpSCClose(pFrame, pSess));
	} else if(!strcmp((char*)pFrame->cmd, "serverclose")) {
		if(pSess->pClt == NULL)
			ABORT_FINALIZE(RELP_RET_INVALID_CMD);
		CHKRet(relpCCServerclose(pFrame, pSess));
	} else {
		pThis->dbgprint((char*)"invalid or not supported relp command '%s'\n", pFrame->cmd);
		ABORT_FINALIZE(RELP_RET_INVALID_CMD);
	}

finalize_it:
	LEAVE_RELPFUNC;
}


/* This relp engine function constructs a relp client and adds it to any
 * necessary engine structures. As of now, there are no such structures to
 * which it needs to be added, but that may change in the future. So librelp
 * users should always call the client-generating functions inside the engine.
 * rgerhards, 2008-03-19
 */
PART_OF_API
relpRetVal
relpEngineCltConstruct(relpEngine_t *const pThis, relpClt_t **ppClt)
{
	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Engine);
	assert(ppClt != NULL);

	CHKRet(relpCltConstruct(ppClt, pThis));
	pThis->dbgprint((char*)"relp engine created new client %p\n", (void*) *ppClt);

finalize_it:
	LEAVE_RELPFUNC;
}


/* Destruct a relp client inside the engine. Counterpart to
 * relpEngineCltConstruct(), see comment there for details.
 * rgerhards, 2008-03-19
 */
PART_OF_API
relpRetVal
relpEngineCltDestruct(relpEngine_t *const pThis, relpClt_t **ppClt)
{
	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Engine);
	assert(ppClt != NULL);
	RELPOBJ_assert(*ppClt, Clt);

	pThis->dbgprint((char*)"relp engine destructing client %p\n", (void*) *ppClt);
	CHKRet(relpCltDestruct(ppClt));

finalize_it:
	LEAVE_RELPFUNC;
}


/* return a version string for librelp. This is also meant to be used during
 * a configure library entry point check.
 * rgerhards, 2008-03-25
 */
PART_OF_API
const char *
relpEngineGetVersion(void)
{
#	ifdef DEBUG
		return (char*) (VERSION "(debug mode)");
#	else
		return (char*) (VERSION);
#	endif
}

PART_OF_API
void
relpEngineSetShutdownImmdtPtr(relpEngine_t *const pThis, int *ptr)
{
	if(pThis->bShutdownImmdt != ptr)
		pThis->bShutdownImmdt = ptr;
}

/* Enable or disable a command. Note that a command can not be enabled once
 * it has been set to forbidden! There will be no error return state in this
 * case. -- rgerhards, 2008-03-27
 */
PART_OF_API
relpRetVal
relpEngineSetEnableCmd(relpEngine_t *const pThis, unsigned char *pszCmd, relpCmdEnaState_t stateCmd)
{
	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Engine);
	assert(pszCmd != NULL);

	if(!strcmp((char*)pszCmd, "syslog")) {
		if(pThis->stateCmdSyslog != eRelpCmdState_Forbidden)
			pThis->stateCmdSyslog = stateCmd;
	} else {
		pThis->dbgprint((char*)"tried to set unknown command '%s' to %d\n", pszCmd, stateCmd);
		ABORT_FINALIZE(RELP_RET_UNKNOWN_CMD);
	}

finalize_it:
	LEAVE_RELPFUNC;
}


/* Enable (1) or Disable (0) DNS hostname resolution when accepting a remote
 * session. If disabled, the IP address will be used as the hostname.
 * rgerhards, 2008-03-31
 */
PART_OF_API
relpRetVal
relpEngineSetDnsLookupMode(relpEngine_t *const pThis, const int iMode)
{
	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Engine);

	if(iMode != 0 && iMode != 1)
		ABORT_FINALIZE(RELP_RET_INVALID_PARAM);

	pThis->bEnableDns = iMode;

finalize_it:
	LEAVE_RELPFUNC;
}
