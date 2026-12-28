/* SPDX-License-Identifier: Apache-2.0 */

/* The RELP (reliable event logging protocol) core protocol library.
 *
 * This file is meant to be included by applications using the relp library.
 * For relp library files themselves, include "relp.h".
 *
 * Copyright 2008-2025 by Rainer Gerhards and Adiscon GmbH.
 *
 * This file is part of librelp.
 *
 * Licensed under the Apache License, Version 2.0.
 * See COPYING.ASL20 for the license text.
 */
#ifndef LIBRELP_H_INCLUDED
#define	LIBRELP_H_INCLUDED

#include <stddef.h>

#if defined(__GNUC__)
	#define LIBRELP_ATTR_NORETURN __attribute__ ((noreturn))
	#define LIBRELP_ATTR_NONNULL(...) __attribute__((nonnull(__VA_ARGS__)))
	#define LIBRELP_ATTR_UNUSED __attribute__((unused))
	#define LIBRELP_ATTR_DEPRECATED __attribute__((deprecated))
	#define LIBRELP_ATTR_FORMAT(fmttype, n, m) __attribute__((format(fmttype, n, m)))
#else
	#define LIBRELP_ATTR_NORETURN
	#define LIBRELP_ATTR_NONNULL(...)
	#define LIBRELP_ATTR_UNUSED
	#define LIBRELP_ATTR_DEPRECATED
	#define LIBRELP_ATTR_FORMAT(fmttype, n, m)
#endif

/* define some of our types that a caller must know about */
typedef unsigned char relpOctet_t;
typedef int relpTxnr_t;
typedef int relpRetVal;

/* our objects (forward definitions) */
typedef struct relpEngine_s relpEngine_t;
typedef struct relpClt_s relpClt_t;
typedef struct relpSrv_s relpSrv_t;
typedef struct relpSess_s relpSess_t;
typedef struct relpFrame_s relpFrame_t;
typedef struct relpSendbuf_s relpSendbuf_t;
typedef struct relpOffers_s relpOffers_t;
typedef struct relpOffer_s relpOffer_t;

/* IDs of librelp objects */
typedef enum relpObjID_e {
	eRelpObj_Invalid = 0,	/**< invalid object, must be zero to detect unitilized value */
	eRelpObj_Engine = 1,
	eRelpObj_Sess = 2,
	eRelpObj_Frame = 3,
	eRelpObj_Clt = 4,
	eRelpObj_Srv = 5,
	eRelpObj_Sendq = 6,
	eRelpObj_Sendqe = 7,
	eRelpObj_Sendbuf = 8,
	eRelpObj_Tcp = 9,
	eRelpObj_Offers = 10,
	eRelpObj_Offer = 11,
	eRelpObj_OfferValue = 12
} relpObjID_t;

/** authentication modes for TLS */
typedef enum relpAuthMode_e {
	eRelpAuthMode_None = 0,
	eRelpAuthMode_Fingerprint = 1,
	eRelpAuthMode_Name = 2,
	eRelpAuthMode_CertValid = 3
} relpAuthMode_t;

typedef enum relpCmdEnaState_e { /* command enabled state - what are we permitted to do/request? */
	eRelpCmdState_Unset = 0, /**< calloc default, not desired, not forbidden */
	eRelpCmdState_Forbidden = 1, /**< command is not permitted to be used */
	eRelpCmdState_Desired = 2, /**< client/server intends to use this feature */
	eRelpCmdState_Required = 3, /**< client/server requires the use of this feature */
	eRelpCmdState_Enabled = 4, /**< feature can be used (set during open handshake) */
	eRelpCmdState_Disabled = 5  /**< feature can NOT be used (set during open handshake) */
} relpCmdEnaState_t;

/* macro to assert we are dealing with the right relp object */
#ifdef NDEBUG
#	define RELPOBJ_assert(obj, type)
#else /* debug case */
#	define RELPOBJ_assert(pObj, type) \
		assert((pObj) != NULL); \
		assert((pObj)->objID == eRelpObj_##type)

#endif /* # ifdef NDEBUG */


/* now define our externally-visible error codes */
#ifndef RELPERR_BASE
	/* provide a basis for error numbers if not configured */
#	define RELPERR_BASE 10000
#endif

/* we may argue if RELP_RET_OK should also be relative to RELPERR_BASE. I have deciced against it,
 * because if it is 0, we can use it together with other project's iRet mechanisms, which is quite
 * useful. -- rgerhards, 2008-03-17
 */
#define RELP_RET_OK		0			/**< everything went well, no error */
#define RELP_RET_OUT_OF_MEMORY	RELPERR_BASE + 1	/**< out of memory occured */
#define RELP_RET_INVALID_FRAME	RELPERR_BASE + 2	/**< relp frame received is invalid */
#define RELP_RET_PARAM_ERROR	RELPERR_BASE + 3	/**< an (API) calling parameer is in error */
#define RELP_RET_INVALID_PORT	RELPERR_BASE + 4	/**< invalid port value */
#define RELP_RET_COULD_NOT_BIND	RELPERR_BASE + 5	/**< could not bind socket, defunct */
#define RELP_RET_ACCEPT_ERR	RELPERR_BASE + 6	/**< error during accept() system call */
#define RELP_RET_SESSION_BROKEN	RELPERR_BASE + 7	/**< the RELP session is broken */
#define RELP_RET_SESSION_CLOSED	RELPERR_BASE + 8	/**< the RELP session was closed (not an error) */
#define RELP_RET_INVALID_CMD	RELPERR_BASE + 9	/**< the command contained in a RELP frame was unknown */
#define RELP_RET_DATA_TOO_LONG	RELPERR_BASE + 10	/**< DATALEN exceeds permitted length */
#define RELP_RET_INVALID_TXNR	RELPERR_BASE + 11	/**< a txnr is invalid (probably code error) */
#define RELP_RET_INVALID_DATALEN RELPERR_BASE + 12	/**< DATALEN field is invalid (probably code error) */
#define RELP_RET_PARTIAL_WRITE  RELPERR_BASE + 13	/**< only partial data written (state, not an error) */
#define RELP_RET_IO_ERR         RELPERR_BASE + 14	/**< IO error occured */
#define RELP_RET_TIMED_OUT      RELPERR_BASE + 15	/**< timeout occured */
#define RELP_RET_NOT_FOUND      RELPERR_BASE + 16	/**< searched entity not found */
#define RELP_RET_NOT_IMPLEMENTED RELPERR_BASE + 17	/**< functionality not implemented */
#define RELP_RET_INVALID_RSPHDR RELPERR_BASE + 18	/**< "rsp" packet header is invalid */
#define RELP_RET_END_OF_DATA    RELPERR_BASE + 19	/**< no more data available */
#define RELP_RET_RSP_STATE_ERR	RELPERR_BASE + 20	/**< error status in relp rsp frame */
#define RELP_RET_INVALID_OFFER	RELPERR_BASE + 21	/**< invalid offer (e.g. malformed) during open */
#define RELP_RET_UNKNOWN_CMD	RELPERR_BASE + 22	/**< command is unknown (e.g. not in this version) */
#define RELP_RET_CMD_DISABLED	RELPERR_BASE + 23	/**< tried to use a cmd that is disabled in this session */
#define RELP_RET_INVALID_HDL	RELPERR_BASE + 24	/**< invalid object handle (pointer) provided by caller */
#define RELP_RET_INCOMPAT_OFFERS RELPERR_BASE + 25	/**< client and server offers are incompatible */
/** The remote peer does not support a feature required by us. */
#define RELP_RET_RQD_FEAT_MISSING RELPERR_BASE + 26
#define RELP_RET_MALICIOUS_HNAME RELPERR_BASE + 27	/**< remote peer is trying malicious things with its hostname */
#define RELP_RET_INVALID_HNAME	RELPERR_BASE + 28	/**< remote peer's hostname invalid or unobtainable */
#define RELP_RET_ADDR_UNKNOWN 	RELPERR_BASE + 29	/**< remote peer's IP address could not be obtained */
#define RELP_RET_INVALID_PARAM 	RELPERR_BASE + 30	/**< librelp API called with wrong parameter */
#define RELP_RET_ERR_TLS_SETUP 	RELPERR_BASE + 31	/**< problem during TLS setup */
#define RELP_RET_INVLD_TLS_PRIO	RELPERR_BASE + 32	/**< TLS setup used invalid TLS priority string */
#define RELP_RET_AUTH_ERR_FP	RELPERR_BASE + 33	/**< auth failed: non-permitted peer fingerprint */
#define RELP_RET_AUTH_ERR_NAME	RELPERR_BASE + 34	/**< auth failed: no permitted peer name found */
#define RELP_RET_AUTH_NO_CERT	RELPERR_BASE + 35	/**< auth failed: peer did not present a certificate */
#define RELP_RET_AUTH_CERT_INVL RELPERR_BASE + 36	/**< auth failed: peer certificate invalid
							     (did not pass validation) */
#define RELP_RET_INVLD_AUTH_MD	RELPERR_BASE + 37	/**< lib user tried to set invalid auth mode */
#define RELP_RET_INVLD_WILDCARD	RELPERR_BASE + 38	/**< invalid wildcard given in permitted peer name */
#define RELP_RET_ERR_TLS_HANDS 	RELPERR_BASE + 39	/**< TLS handshake failed */
#define RELP_RET_ERR_TLS	RELPERR_BASE + 40	/**< generic TLS error */
#define RELP_RET_ERR_INVAL	RELPERR_BASE + 41	/**< some parameter is invalid (like EINVAL) */
#define RELP_RET_ERR_EPOLL_CTL	RELPERR_BASE + 42	/**< epoll_ctl() failed */
#define RELP_RET_ERR_INTERNAL	RELPERR_BASE + 43	/**< internal error in librelp (bug) */
#define RELP_RET_WRN_NO_KEEPALIVE RELPERR_BASE + 44	/**< KEEPALIVE cannot be enabled */
#define RELP_RET_ERR_NO_TLS	RELPERR_BASE + 45	/**< librelp compiled without TLS support */
#define RELP_RET_ERR_NO_TLS_AUTH RELPERR_BASE + 46	/**< platform does not provide TLS auth support */
#define RELP_RET_SESSION_OPEN	RELPERR_BASE + 47	/**< RELP session is (already) open */
#define RELP_RET_EAGAIN		RELPERR_BASE + 48	/**< transport write made no progress */
#define RELP_RET_NOT_SUPPORTED	RELPERR_BASE + 49	/**< requested feature/param not supported */
#define RELP_RET_SESSION_LIMIT	RELPERR_BASE + 50	/**< connection refused, max number of sessions reached */

/* relp frame oversize modes */
#define RELP_OVERSIZE_ABORT 0				/**< abort connection on oversize frame */
#define RELP_OVERSIZE_TRUNCATE 1			/**< truncate oversize frame, keep connection active */
#define RELP_OVERSIZE_ACCEPT 2				/**< accept oversize frame irrespective of risk */

/* TLS library selection */
#define	RELP_USE_GNUTLS		0
#define	RELP_USE_OPENSSL	1

/* some macros to work with librelp error codes */
#define CHKRet(code) if((iRet = code) != RELP_RET_OK) goto finalize_it
/* macro below is to be used if we need our own handling, eg for cleanup */
#define CHKRet_Hdlr(code) if((iRet = code) != RELP_RET_OK)

#ifdef __cplusplus
extern "C" {
#endif

/* prototypes needed by library users */
const char *relpEngineGetVersion(void); /* use this entry point for configure check */
void relpEngineSetShutdownImmdtPtr(relpEngine_t *pThis, int *ptr);
relpRetVal relpEngineConstruct(relpEngine_t **ppThis);
relpRetVal relpEngineDestruct(relpEngine_t **ppThis);
relpRetVal relpEngineSetTLSLib(relpEngine_t *pThis, int tls_lib);
relpRetVal relpEngineSetTLSLibByName(relpEngine_t *pThis, const char *name);
relpRetVal relpEngineSetDbgprint(relpEngine_t *pThis,
	void (*dbgprint)(char *fmt, ...) LIBRELP_ATTR_FORMAT(printf, 1, 2));
relpRetVal relpEngineAddListner(relpEngine_t *pThis, unsigned char *pLstnPort) LIBRELP_ATTR_DEPRECATED;
relpRetVal relpEngineAddListner2(relpEngine_t *pThis, unsigned char *pLstnPort, void*) LIBRELP_ATTR_DEPRECATED;
relpRetVal relpEngineListnerConstruct(relpEngine_t *pThis, relpSrv_t **ppSrv);
relpRetVal relpEngineListnerConstructFinalize(relpEngine_t *pThis, relpSrv_t *pSrv);
relpRetVal relpEngineSetStop(relpEngine_t *pThis);
relpRetVal relpEngineSetFamily(relpEngine_t *pThis, int ai_family);
/** Limit accepted server sessions across all listeners (default: 500). Must be positive.
 * Configure before relpEngineRun(). Connections above the limit are closed. This is
 * reported via the generic error callback with RELP_RET_SESSION_LIMIT, at most once
 * per minute. */
relpRetVal relpEngineSetMaxSessions(relpEngine_t *pThis, unsigned maxSessions);
/** Set the absolute deadline for completing TLS and RELP open (default: 30 seconds). Must be positive.
 * Configure before relpEngineRun(). */
relpRetVal relpEngineSetOpenTimeout(relpEngine_t *pThis, unsigned seconds);
/** Set inactivity deadline after RELP open (default: 3600 seconds). Must be positive.
 * Configure before relpEngineRun(). */
relpRetVal relpEngineSetIdleTimeout(relpEngine_t *pThis, unsigned seconds);
relpRetVal relpEngineRun(relpEngine_t *pThis);
relpRetVal relpEngineCltDestruct(relpEngine_t *pThis, relpClt_t **ppClt);
relpRetVal relpEngineCltConstruct(relpEngine_t *pThis, relpClt_t **ppClt);
relpRetVal relpEngineSetSyslogRcv(relpEngine_t *pThis,
                                  relpRetVal (*pCB)(unsigned char*, unsigned char*, unsigned char*, size_t));
relpRetVal relpEngineSetSyslogRcv2(relpEngine_t *pThis,
                                  relpRetVal (*pCB)(void*, unsigned char*, unsigned char*, unsigned char*, size_t));
relpRetVal relpEngineSetSyslogRcv3(relpEngine_t *pThis,
                                  relpRetVal (*pCB)(void*, unsigned char*, unsigned char*, unsigned char*, unsigned char*, size_t));
relpRetVal relpEngineSetEnableCmd(relpEngine_t *pThis, unsigned char *pszCmd, relpCmdEnaState_t stateCmd);
relpRetVal relpEngineSetDnsLookupMode(relpEngine_t *pThis, int iMode);
relpRetVal relpEngineSetOnAuthErr(relpEngine_t *pThis,
			          void (*pCB)(void*pUsr, char *authinfo, char*errmsg, relpRetVal errcode) );
relpRetVal relpEngineSetOnErr(relpEngine_t *pThis,
				void (*pCB)(void*pUsr, char *objinfo, char*errmsg, relpRetVal errcode) );
relpRetVal relpEngineSetOnGenericErr(relpEngine_t *pThis,
				void (*pCB)(char *objinfo, char*errmsg, relpRetVal errcode) );
/**
 * Set a session-open callback.
 *
 * Callback signature:
 *   void cb(void *pUsr, const relpSess_t *pSess)
 *
 * The callback is invoked after a server-side RELP session successfully
 * completes the open handshake and is ready for traffic. The callback runs
 * on the relpEngineRun() thread. The relpSess_t pointer is only valid for the
 * duration of the callback and must not be retained.
 *
 * Callback parameters:
 *
 * pUsr  - user pointer from relpSrvSetUsrPtr()
 * pSess - session being opened (read-only, ephemeral)
 */
relpRetVal relpEngineSetOnSessOpen(relpEngine_t *pThis,
				void (*pCB)(void*pUsr, const relpSess_t *pSess) );
/**
 * Set a session-close callback.
 *
 * Callback signature:
 *   void cb(void *pUsr, const relpSess_t *pSess, relpRetVal reason)
 *
 * The callback fires when a session is removed from the engine, regardless
 * of the close cause (protocol close, I/O error, or engine shutdown). The
 * reason parameter contains the relpRetVal that triggered teardown; engine
 * shutdown uses RELP_RET_SESSION_CLOSED. The callback may run from
 * relpEngineRun() or relpEngineDestruct(); pSess is valid only during the
 * callback.
 *
 * Callback parameters:
 *
 * pUsr   - user pointer from relpSrvSetUsrPtr()
 * pSess  - session being closed (read-only, ephemeral)
 * reason - relpRetVal that caused teardown
 */
relpRetVal relpEngineSetOnSessClose(relpEngine_t *pThis,
				void (*pCB)(void*pUsr, const relpSess_t *pSess, relpRetVal reason) );
/**
 * Set a session-open-failed callback.
 *
 * Callback signature:
 *   void cb(void *pUsr, const relpSess_t *pSess, relpRetVal reason)
 *
 * The callback fires when the server-side open handshake fails. It is
 * invoked before the error response is sent. The callback runs on the
 * relpEngineRun() thread and pSess is valid only during the callback.
 *
 * Callback parameters:
 *
 * pUsr   - user pointer from relpSrvSetUsrPtr()
 * pSess  - session that failed to open (read-only, ephemeral)
 * reason - relpRetVal describing the failure
 */
relpRetVal relpEngineSetOnSessOpenFail(relpEngine_t *pThis,
				void (*pCB)(void*pUsr, const relpSess_t *pSess, relpRetVal reason) );

/**
 * Read the numeric peer address and port and whether this server-side
 * session successfully completed the RELP open handshake.
 *
 * Call only during a session lifecycle callback. The returned strings are
 * owned by librelp, must not be modified, and are valid only until the
 * callback returns. All output pointers are required. On error, any
 * provided outputs are reset to NULL, NULL, and 0, respectively.
 */
relpRetVal relpSessGetPeerInfo(const relpSess_t *pSess,
			     const char **peerIP, const char **peerPort, int *established);

/* Query a borrowed listener after relpEngineListnerConstructFinalize()
 * succeeds and before the first relpEngineRun(). The engine owns the
 * listener. Do not race this call with setup, run or destruction.
 *
 * family accepts AF_INET, AF_INET6 or AF_UNSPEC (all listening sockets).
 * On success, *pPort is the single distinct matching port in host byte
 * order. On failure it is reset to zero if supplied. Returns
 * RELP_RET_INVALID_PARAM for invalid arguments or lifecycle state,
 * RELP_RET_NOT_FOUND for no matching socket, RELP_RET_INVALID_PORT
 * for different matching ports, or RELP_RET_IO_ERR on a socket error.
 */
relpRetVal relpSrvGetBoundPort(relpSrv_t *pThis, int family, unsigned short *pPort);

/* exposed server property set functions */
relpRetVal relpSrvSetLstnPort(relpSrv_t *pThis, unsigned char *pLstnPort);
relpRetVal relpSrvSetLstnAddr(relpSrv_t *pThis, unsigned char *pLstnAddr);
relpRetVal relpSrvSetUsrPtr(relpSrv_t *pThis, void *pUsr);
void relpSrvEnableTLS(relpSrv_t *pThis) LIBRELP_ATTR_DEPRECATED;
void relpSrvEnableTLSZip(relpSrv_t *pThis) LIBRELP_ATTR_DEPRECATED;
relpRetVal relpSrvEnableTLS2(relpSrv_t *pThis);
relpRetVal relpSrvEnableTLSZip2(relpSrv_t *pThis);
void relpSrvSetDHBits(relpSrv_t *pThis, int bits);
void relpSrvSetKeepAlive(relpSrv_t *pThis, const int bEnabled, const int iKeepAliveIntvl,
	const int iKeepAliveProbes, const int iKeepAliveTime);
relpRetVal relpSrvSetGnuTLSPriString(relpSrv_t *pThis, char *pristr);
relpRetVal relpSrvSetOwnCert(relpSrv_t *pThis, char *cert);
relpRetVal relpSrvSetTlsConfigCmd(relpSrv_t *pThis, char *cfgcmd);
relpRetVal relpSrvSetCACert(relpSrv_t *pThis, char *cert);
relpRetVal relpSrvSetPrivKey(relpSrv_t *pThis, char *cert);
relpRetVal relpSrvSetAuthMode(relpSrv_t *pThis, char *mode);
relpRetVal relpSrvAddPermittedPeer(relpSrv_t *pThis, char *peer);
relpRetVal relpSrvSetMaxDataSize(relpSrv_t *pThis, size_t maxSize);
relpRetVal relpSrvSetOversizeMode(relpSrv_t *const pThis, const int oversizeMode);

/* exposed relp client functions */
relpRetVal relpCltConnect(relpClt_t *pThis, int protFamily, unsigned char *port, unsigned char *host);
relpRetVal relpCltSendSyslog(relpClt_t *pThis, unsigned char *pMsg, size_t lenMsg);
relpRetVal relpCltSetTimeout(relpClt_t *pThis, unsigned timeout);
relpRetVal relpCltSetConnTimeout(relpClt_t *pThis, int connTimeout);
relpRetVal relpCltSetWindowSize(relpClt_t *pThis, int sizeWindow);
/* Resolve and store the source address for the next connect or reconnect.
 * Each call resolves the hostname again. NULL clears the binding.
 * An invalid address returns RELP_RET_ERR_INVAL. A temporary or system
 * resolver failure returns RELP_RET_IO_ERR. Any error preserves the binding.
 */
relpRetVal relpCltSetClientIP(relpClt_t *pThis, unsigned char *ipAddr);
relpRetVal relpCltEnableTLS(relpClt_t *pThis);
relpRetVal relpCltEnableTLSZip(relpClt_t *pThis);
relpRetVal relpCltSetGnuTLSPriString(relpClt_t *pThis, char *pristr);
relpRetVal relpCltSetCACert(relpClt_t *pThis, char *file);
relpRetVal relpCltSetOwnCert(relpClt_t *pThis, char *file);
relpRetVal relpCltSetPrivKey(relpClt_t *pThis, char *file);
relpRetVal relpCltSetTlsConfigCmd(relpClt_t *pThis, char *cfgcmd);
relpRetVal relpCltSetAuthMode(relpClt_t *pThis, char *mode);
relpRetVal relpCltAddPermittedPeer(relpClt_t *pThis, char *peer);
relpRetVal relpCltSetUsrPtr(relpClt_t *pThis, void *pUsr);
relpRetVal relpCltReconnect(relpClt_t *pThis);
void relpCltHintBurstBegin(relpClt_t *pThis);
void relpCltHintBurstEnd(relpClt_t *pThis);

#ifdef __cplusplus
}
#endif

#endif /* #ifndef RELP_H_INCLUDED */
