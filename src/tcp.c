/* SPDX-License-Identifier: Apache-2.0 */

/* This implements the relp mapping onto TCP.
 *
 * Copyright 2008-2026 by Rainer Gerhards and Adiscon GmbH.
 *
 * This file is part of librelp.
 *
 * Licensed under the Apache License, Version 2.0.
 * See COPYING.ASL20 for the license text.
 *
 * Note: gnutls_certificate_set_verify_function is problematic, as it
 *       is not available in old GnuTLS versions, but rather important
 *       for verifying certificates correctly.
 */
#include "config.h"
#include <stdio.h>
#include <stdlib.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netdb.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <assert.h>
#include "relp.h"
#include "relpsrv.h"
#include "relpclt.h"
#include "relpsess.h"
#include "tcp.h"
#ifdef ENABLE_TLS
#	include <gnutls/gnutls.h>
#	include <gnutls/x509.h>
#	ifdef HAVE_GNUTLS_CERTIFICATE_SET_VERIFY_FUNCTION
#		include "gnutls_fingerprint.h"
#	endif
	static int called_gnutls_global_init = 0;
#endif
#ifdef ENABLE_TLS_OPENSSL
#	include <openssl/ssl.h>
#	include <openssl/x509v3.h>
#	include <openssl/err.h>
#	if OPENSSL_VERSION_NUMBER >= 0x30000000L && !defined(LIBRESSL_VERSION_NUMBER)
#		include <openssl/bioerr.h>
#	endif
#	if OPENSSL_VERSION_NUMBER < 0x30000000L || defined(LIBRESSL_VERSION_NUMBER)
	/* the "get1" name was added in OpenSSL 3.0, the old one is deprecated */
#		define SSL_get1_peer_certificate(ssl) SSL_get_peer_certificate(ssl)
#	endif
#endif /* #ifdef ENABLE_TLS_OPENSSL */


#ifndef SOL_TCP
#  define SOL_TCP (getprotobyname("tcp")->p_proto)
#endif

/* GnuTLS transports the socket descriptor as a pointer-sized value
 * (gnutls_transport_ptr_t), so the casts in the transport setup are
 * intentional. Silence the related warning only around that code, and
 * only for compilers that know GCC diagnostic pragmas.
 */
#if defined(__GNUC__) && !defined(_AIX)
#	define RELP_DIAG_ALLOW_INT_TO_PTR_BEGIN \
		_Pragma("GCC diagnostic push") \
		_Pragma("GCC diagnostic ignored \"-Wint-to-pointer-cast\"")
#	define RELP_DIAG_ALLOW_INT_TO_PTR_END _Pragma("GCC diagnostic pop")
#else
#	define RELP_DIAG_ALLOW_INT_TO_PTR_BEGIN
#	define RELP_DIAG_ALLOW_INT_TO_PTR_END
#endif

/*  AIX: MSG_DONTWAIT not supported */
#if defined(_AIX) && !defined(MSG_DONTWAIT)
#define MSG_DONTWAIT    MSG_NONBLOCK
#endif

static relpRetVal LIBRELP_ATTR_NONNULL() relpTcpAcceptConnReqInitTLS(NOTLS_UNUSED relpTcp_t *const pThis,
	NOTLS_UNUSED relpSrv_t *const pSrv);
#if defined(WITH_TLS)
static relpRetVal relpTcpPermittedPeerWildcardCompile(tcpPermittedPeerEntry_t *pEtry);
#endif
static relpRetVal LIBRELP_ATTR_NONNULL() relpTcpLstnInitTLS(relpTcp_t *const pThis);
#if defined(WITH_TLS)
static relpRetVal LIBRELP_ATTR_NONNULL() relpTcpTLSSetPrio(relpTcp_t *const pThis);
#endif

/* helper to call onErr if set */
static void
callOnErr(const relpTcp_t *__restrict__ const pThis,
	char *__restrict__ const emsg,
	const relpRetVal ecode)
{
	char objinfo[1024];
	pThis->pEngine->dbgprint((char*)"librelp: generic error: ecode %d, "
		"emsg '%s'\n", ecode, emsg);
	if(pThis->pEngine->onErr != NULL) {
		if(pThis->pSrv == NULL) { /* client */
			snprintf(objinfo, sizeof(objinfo), "conn to srvr %s:%s",
				 pThis->pClt->pSess->srvAddr,
				 pThis->pClt->pSess->srvPort);
		} else if(pThis->pRemHostIP == NULL) { /* server listener */
			snprintf(objinfo, sizeof(objinfo), "lstn %s",
				 pThis->pSrv->pLstnPort);
		} else { /* server connection to client */
			snprintf(objinfo, sizeof(objinfo), "lstn %s: conn to clt %s/%s",
				 pThis->pSrv->pLstnPort, pThis->pRemHostIP,
				 pThis->pRemHostName);
		}
		objinfo[sizeof(objinfo)-1] = '\0';
		pThis->pEngine->onErr(pThis->pUsr, objinfo, emsg, ecode);
	}
}

#if  defined(WITH_TLS)
/* forward definitions */
#ifdef HAVE_GNUTLS_CERTIFICATE_SET_VERIFY_FUNCTION
static int relpTcpVerifyCertificateCallback(gnutls_session_t session);
static int relpTcpChkPeerName(relpTcp_t *const pThis, void* cert);
#endif /* #ifdef HAVE_GNUTLS_CERTIFICATE_SET_VERIFY_FUNCTION */
#if defined(HAVE_GNUTLS_CERTIFICATE_SET_VERIFY_FUNCTION) || defined(ENABLE_TLS_OPENSSL)
static void relpTcpChkOnePeerName(relpTcp_t *const pThis, char *peername, int *pbFoundPositiveMatch);
static int relpTcpAddToCertNamesBuffer(relpTcp_t *const pThis, char *const buf,
	const size_t buflen, int *p_currIdx, const char *const certName);
#endif /* defined(HAVE_GNUTLS_CERTIFICATE_SET_VERIFY_FUNCTION) || defined(ENABLE_TLS_OPENSSL) */


/* helper to free permittedPeer structure */
static inline void
relpTcpFreePermittedPeers(relpTcp_t *const pThis)
{
	int i;
	for(i = 0 ; i < pThis->permittedPeers.nmemb ; ++i) {
		tcpPermittedPeerWildcardComp_t *pWildcard;
		tcpPermittedPeerWildcardComp_t *pWildcardToDel;

		free(pThis->permittedPeers.peer[i].name);
		for(pWildcard = pThis->permittedPeers.peer[i].wildcardRoot ; pWildcard != NULL ; ) {
			pWildcardToDel = pWildcard;
			pWildcard = pWildcard->pNext;
			free(pWildcardToDel->pszDomainPart);
			free(pWildcardToDel);
		}
	}
	pThis->permittedPeers.nmemb = 0;
	free(pThis->permittedPeers.peer);
	pThis->permittedPeers.peer = NULL;
}

/* helper to call onAuthErr if set */
static inline void
callOnAuthErr(relpTcp_t *const pThis, const char *authdata, const char *emsg, relpRetVal ecode)
{
	pThis->pEngine->dbgprint((char*)"librelp: auth error: authdata:'%s', ecode %d, "
		"emsg '%s'\n", authdata, ecode, emsg);
	if(pThis->pEngine->onAuthErr != NULL) {
		pThis->pEngine->onAuthErr(pThis->pUsr, (char*)authdata, (char*)emsg, ecode);
	}
}
#endif /* #ifdef  WITH_TLS */

#ifdef ENABLE_TLS_OPENSSL
/* Helper to detect when OpenSSL is initialized */
static int called_openssl_global_init = 0;
static pthread_mutex_t mutSsl = PTHREAD_MUTEX_INITIALIZER;

/* Debug trace for the socket BIO of a TLS session. It only reports
 * which BIO operation ran and, once it finished, its result. The trace
 * is emitted through the engine debug hook and is therefore silent unless
 * the caller enabled librelp debugging.
 */
static const char *
relpTcpBioOpName(const int oper)
{
	switch(oper & ~BIO_CB_RETURN) {
	case BIO_CB_FREE:	return "free";
	case BIO_CB_READ:	return "read";
	case BIO_CB_WRITE:	return "write";
	case BIO_CB_PUTS:	return "puts";
	case BIO_CB_GETS:	return "gets";
	case BIO_CB_CTRL:	return "ctrl";
	default:		return "other";
	}
}

static void
relpTcpBioTrace(BIO *const bio, const int oper, const long result)
{
	const relpTcp_t *const pThis = (const relpTcp_t *) (void *) BIO_get_callback_arg(bio);
	if(pThis == NULL)
		return;
	if(oper & BIO_CB_RETURN) {
		pThis->pEngine->dbgprint((char*)"librelp tls bio %p: %s done, result %ld\n",
			(void *)bio, relpTcpBioOpName(oper), result);
	} else {
		pThis->pEngine->dbgprint((char*)"librelp tls bio %p: %s (%s)\n",
			(void *)bio, relpTcpBioOpName(oper), BIO_method_name(bio));
	}
}

#if !defined(LIBRESSL_VERSION_NUMBER)
static long
relpTcpBioTraceCb(BIO *bio, int oper, LIBRELP_ATTR_UNUSED const char *argp,
	LIBRELP_ATTR_UNUSED size_t len, LIBRELP_ATTR_UNUSED int argi,
	LIBRELP_ATTR_UNUSED long argl, int ret, LIBRELP_ATTR_UNUSED size_t *processed)
{
	relpTcpBioTrace(bio, oper, (long) ret);
	return (oper & BIO_CB_RETURN) ? (long) ret : 1;
}
#	define RELP_BIO_SET_TRACE(bio) BIO_set_callback_ex((bio), relpTcpBioTraceCb)
#else
static long
relpTcpBioTraceCb(BIO *bio, int oper, LIBRELP_ATTR_UNUSED const char *argp,
	LIBRELP_ATTR_UNUSED int argi, LIBRELP_ATTR_UNUSED long argl, long ret)
{
	relpTcpBioTrace(bio, oper, ret);
	return (oper & BIO_CB_RETURN) ? ret : 1;
}
#	define RELP_BIO_SET_TRACE(bio) BIO_set_callback((bio), relpTcpBioTraceCb)
#endif

void relpTcpLastSSLErrorMsg(int ret, relpTcp_t *const pThis, const char* pszCallSource)
{
	unsigned long un_error = 0;
	char psz[256];
	char errstr[512];
	char errmsg[1024];
	/* Save errno */
	int org_errno = errno;

	if (pThis->ssl == NULL) {
		/* Output Error Info*/
		pThis->pEngine->dbgprint((char*)"relpTcpLastSSLErrorMsg: %s Error %d\n", pszCallSource, ret);
	} else {
		// Get Error details
		long iSSLErr = SSL_get_error(pThis->ssl, ret);
		ERR_error_string_n(iSSLErr, errstr, sizeof(errstr));

		/* Output error message */
		pThis->pEngine->dbgprint((char*)"relpTcpLastSSLErrorMsg: %s Error %s: %s(%ld) (ret=%d, errno=%d)\n",
			pszCallSource,
			(iSSLErr == SSL_ERROR_SSL ? "SSL_ERROR_SSL" :
			(iSSLErr == SSL_ERROR_SYSCALL ? "SSL_ERROR_SYSCALL" : "SSL_ERROR_UNKNOWN")),
			errstr, iSSLErr, ret, org_errno);
	}

	/* Loop through errors */
	while ((un_error = ERR_get_error()) > 0){
		ERR_error_string_n(un_error, psz, 256);
		snprintf(errmsg, sizeof(errmsg),"relpTcpLastSSLErrorMsg: OpenSSL Error Stack: %s\n", psz);
		callOnErr(pThis, errmsg, RELP_RET_ERR_TLS);
	}
}

// TODO: openssl vs. gnutls?
/* Convert a fingerprint to printable data. The  conversion is carried out
 * according IETF I-D syslog-transport-tls-12. The fingerprint string is
 */
static relpRetVal
GenFingerprintStr_ossl(unsigned char *pFingerprint, size_t sizeFingerprint,
	char * fpBuf,const size_t bufLen)
{
	size_t iSrc, iDst;
	ENTER_RELPFUNC;

	if (bufLen <= 5) {
		ABORT_FINALIZE(RELP_RET_OUT_OF_MEMORY);
	}

	strncpy(fpBuf,"SHA1", bufLen);
	iDst=4;

	for(iSrc = 0; iSrc < sizeFingerprint && iSrc < bufLen; ++iSrc, iDst += 3) {
		sprintf(fpBuf+iDst, ":%2.2X", (unsigned char) pFingerprint[iSrc]);
	}

finalize_it:
	LEAVE_RELPFUNC;
}


/* Check the peer's ID in fingerprint auth mode. */
static int
relpTcpChkPeerFingerprint_ossl(relpTcp_t *const pThis, X509* cert)
{
	int i;
	unsigned int n;
	unsigned char fingerprint[20 /*EVP_MAX_MD_SIZE*/];
	char fpPrintable[256];

	size_t size;
	int bFoundPositiveMatch;
	const EVP_MD *fdig = EVP_sha1();
	ENTER_RELPFUNC;

	/* obtain the SHA1 fingerprint */
	size = sizeof(fingerprint);
	if (!X509_digest(cert,fdig,fingerprint,&n)) {
		pThis->pEngine->dbgprint((char*)"relpTcpChkPeerFingerprint: error X509cert is not valid!\n");
		ABORT_FINALIZE(RELP_RET_ERR_TLS);
	}

	// TODO: fingerprint gtls vs ossl
	GenFingerprintStr_ossl(fingerprint, size, fpPrintable,sizeof(fpPrintable));
	pThis->pEngine->dbgprint((char*)"relpTcpChkPeerFingerprint: "
		"peer's certificate SHA1 fingerprint: %s\n", fpPrintable);

	/* now search through the permitted peers to see if we can find a permitted one */
	bFoundPositiveMatch = 0;
	for(i = 0 ; i < pThis->permittedPeers.nmemb ; ++i)
	{
		pThis->pEngine->dbgprint((char*)"relpTcpChkPeerFingerprint: checking peer '%s','%s'\n",
			fpPrintable, pThis->permittedPeers.peer[i].name);
		if(!strcmp(fpPrintable, pThis->permittedPeers.peer[i].name)) {
			pThis->pEngine->dbgprint((char*)"relpTcpChkPeerFingerprint: "
				"peer's certificate MATCH found: %s\n",
				pThis->permittedPeers.peer[i].name);
			bFoundPositiveMatch = 1;
			break;
		}
	}

	if(!bFoundPositiveMatch) {
		pThis->pEngine->dbgprint((char*)"relpTcpChkPeerFingerprint: invalid peer fingerprint, "
			"not permitted to talk to it\n");
		callOnAuthErr(pThis, fpPrintable, "non-permited fingerprint", RELP_RET_AUTH_ERR_FP);
		ABORT_FINALIZE(RELP_RET_AUTH_ERR_FP);
	}
finalize_it:
	LEAVE_RELPFUNC;
}

/* Length of an ASN1_STRING. OpenSSL 4.1 deprecates ASN1_STRING_length()
 * in favour of ASN1_STRING_get_length(). A negative legacy result maps to
 * SIZE_MAX, which callers reject as too long.
 */
static size_t
relpOsslAsn1StrLen(const ASN1_STRING *const str)
{
#if OPENSSL_VERSION_NUMBER >= 0x40100000L && !defined(LIBRESSL_VERSION_NUMBER)
	return ASN1_STRING_get_length(str);
#else
	const int len = ASN1_STRING_length(str);
	return (len < 0) ? SIZE_MAX : (size_t) len;
#endif
}

/* Obtain the common name (CN) of the certificate subject. The CN is read
 * from the CN attribute itself (by OID), never by searching the printed
 * subject, so text like "CN=x" inside another attribute (O, OU, ...) is not
 * mistaken for the CN. Returns 0 on success, 1 if there is no CN, 2 if the
 * CN is not usable as a name (too long, embedded NUL, not convertible) and
 * 3 if the subject carries more than one CN (ambiguous identity).
 */
static int
relpTcpGetCN_ossl(X509 *const cert, char *const namebuf, const size_t lenNamebuf)
{
	/* OpenSSL 4 returns a const name. OpenSSL 1.1.1 does not yet accept one
	 * in X509_NAME_get_index_by_NID(), hence the casts below (it only reads).
	 */
	const X509_NAME *const subj = X509_get_subject_name(cert);
	unsigned char *utf8 = NULL;
	int idx;
	int len;
	int r;

	if(subj == NULL) {
		return 1;
	}
	idx = X509_NAME_get_index_by_NID((X509_NAME *) subj, NID_commonName, -1);
	if(idx < 0) {
		return 1;
	}
	if(X509_NAME_get_index_by_NID((X509_NAME *) subj, NID_commonName, idx) >= 0) {
		return 3;
	}
	len = ASN1_STRING_to_UTF8(&utf8,
		X509_NAME_ENTRY_get_data(X509_NAME_get_entry(subj, idx)));
	if(len <= 0 || utf8 == NULL || (size_t) len >= lenNamebuf
	   || memchr(utf8, '\0', (size_t) len) != NULL) {
		r = 2;
	} else {
		memcpy(namebuf, utf8, (size_t) len);
		namebuf[len] = '\0';
		r = 0;
	}
	OPENSSL_free(utf8);
	return r;
}

/* Check the peer's ID in name auth mode. */
static int
relpTcpChkPeerName_ossl(relpTcp_t *const pThis, void *vcert)
{
	int r;
	int bFoundPositiveMatch = 0;
	char cnBuf[1024];
	char allNames[32*1024]; /* work buffer */
	int iAllNames = 0;
	X509 *cert = (X509*)vcert;

	/* Helpers for altName */
	int iLoop;
	int san_names_nb = -1;
	GENERAL_NAMES *san_names = NULL;
	GENERAL_NAME *gnDnsName;
	int gtype;
	ASN1_STRING *asDnsName;
	const unsigned char *sanData;
	size_t sanLen;
	char sanName[1024];

	ENTER_RELPFUNC;

	bFoundPositiveMatch = 0;
	allNames[0] = '\0';

	if((r = relpTcpGetCN_ossl(cert, cnBuf, sizeof(cnBuf))) == 0) {
		if(relpTcpAddToCertNamesBuffer(pThis, allNames, sizeof(allNames),
				&iAllNames, cnBuf) != 0)
			ABORT_FINALIZE(RELP_RET_AUTH_CERT_INVL);
		relpTcpChkOnePeerName(pThis, cnBuf, &bFoundPositiveMatch);
	} else {
		pThis->pEngine->dbgprint((char*)"relpTcpChkPeerName_ossl: no usable CN (%d), "
			"not checking it\n", r);
	}

	if(!bFoundPositiveMatch) {
		/* Try to extract altname within the SAN extension from the certificate */
		san_names = X509_get_ext_d2i((X509 *) cert, NID_subject_alt_name, NULL, NULL);
		if (san_names == NULL) {
			pThis->pEngine->dbgprint((char*)"relpTcpChkPeerName_ossl: "
				"X509_get_ext_d2i returned no ALTNAMES\n");
		} else {
			/* Loop through each name within the extension */
			san_names_nb = sk_GENERAL_NAME_num(san_names);
			for (iLoop=0; iLoop<san_names_nb; iLoop++) {
				/* Get DNSName from san_names */
				gnDnsName = sk_GENERAL_NAME_value(san_names, iLoop);
				asDnsName = GENERAL_NAME_get0_value(gnDnsName, &gtype);
				if(gtype != GEN_DNS)
					continue;
				if(asDnsName == NULL) {
					callOnAuthErr(pThis, allNames, "certificate has an unreadable "
						"DNS name", RELP_RET_AUTH_CERT_INVL);
					ABORT_FINALIZE(RELP_RET_AUTH_CERT_INVL);
				}
				sanLen = relpOsslAsn1StrLen(asDnsName);

				sanData = ASN1_STRING_get0_data(asDnsName);
				if(sanLen == 0 || sanLen >= sizeof(sanName) || sanData == NULL
				   || memchr(sanData, '\0', sanLen) != NULL) {
					callOnAuthErr(pThis, allNames, "certificate has an invalid DNS "
						"name (empty, too long or embedded NUL)", RELP_RET_AUTH_CERT_INVL);
					ABORT_FINALIZE(RELP_RET_AUTH_CERT_INVL);
				}
				memcpy(sanName, sanData, sanLen);
				sanName[sanLen] = '\0';

				/* Add to Names Buffer first */
				if (relpTcpAddToCertNamesBuffer(pThis, allNames, sizeof(allNames),
						&iAllNames, sanName) != 0)
					ABORT_FINALIZE(RELP_RET_AUTH_CERT_INVL);

				/* Perform PeerName check on AltName */
				relpTcpChkOnePeerName(pThis, sanName, &bFoundPositiveMatch);

				/* Stop if match was found */
				if (bFoundPositiveMatch)
					break;
			}
		}
	}

	if(!bFoundPositiveMatch) {
		pThis->pEngine->dbgprint((char*)"relpTcpChkPeerName_ossl: invalid peername, "
			"not permitted to talk to it\n");
		callOnAuthErr(pThis, allNames, "no permited name found", RELP_RET_AUTH_ERR_NAME);
		ABORT_FINALIZE(RELP_RET_AUTH_ERR_NAME);
	} else {
		pThis->pEngine->dbgprint((char*)"relpTcpChkPeerName_ossl: permitted to talk!\n");
	}

finalize_it:
	/* Free mem */
	if (san_names != NULL){
		GENERAL_NAMES_free(san_names);
	}

	LEAVE_RELPFUNC;
}

/* Format the subject or issuer name of a certificate for diagnostics.
 * A missing certificate or name yields "(none)".
 */
static void
relpTcpCertNameText(const X509_NAME *const name, char *const buf, const size_t lenBuf)
{
	if(name == NULL || X509_NAME_oneline(name, buf, (int) lenBuf) == NULL) {
		snprintf(buf, lenBuf, "(none)");
	}
}

/* OpenSSL chain verification hook. It reports every certificate that
 * failed verification through the auth error callback. An expired
 * certificate is reported but does not abort the chain walk here; the
 * final verdict is taken from the stored verify result after the
 * handshake. All other errors keep OpenSSL's failure status.
 */
static int
relpTcpVerifyCb_ossl(const int preverifyOk, X509_STORE_CTX *const store)
{
	SSL *const ssl = X509_STORE_CTX_get_ex_data(store, SSL_get_ex_data_X509_STORE_CTX_idx());
	relpTcp_t *const pThis = (relpTcp_t *) SSL_get_ex_data(ssl, 0);
	assert(pThis != NULL);

	if(preverifyOk) {
		pThis->pEngine->dbgprint((char*)"relpTcpVerifyCb_ossl: certificate verified\n");
		return preverifyOk;
	}

	X509 *const cert = X509_STORE_CTX_get_current_cert(store);
	const int depth = X509_STORE_CTX_get_error_depth(store);
	const int verr = X509_STORE_CTX_get_error(store);
	const char *const verrText = X509_verify_cert_error_string(verr);
	const int onlyExpired = (verr == X509_V_OK || verr == X509_V_ERR_CERT_HAS_EXPIRED);
	char issuer[256];
	char subject[256];
	char msg[1024];

	relpTcpCertNameText((cert == NULL) ? NULL : X509_get_issuer_name(cert), issuer, sizeof(issuer));
	relpTcpCertNameText((cert == NULL) ? NULL : X509_get_subject_name(cert), subject, sizeof(subject));
	snprintf(msg, sizeof(msg), "%s at chain depth %d: subject '%s', issuer '%s', error %d: %s",
		onlyExpired ? "Certificate expired" : "Certificate error",
		depth, subject, issuer, verr, verrText);
	pThis->pEngine->dbgprint((char*)"relpTcpVerifyCb_ossl: certificate validation failed: %s\n", msg);
	callOnAuthErr(pThis, verrText, msg, RELP_RET_AUTH_CERT_INVL);

	return onlyExpired ? 1 : 0;
}
#endif /* #ifdef ENABLE_TLS_OPENSSL */

/** Construct a RELP tcp instance
 * This is the first thing that a caller must do before calling any
 * RELP function. The relp tcp must only destructed after all RELP
 * operations have been finished. Parameter pParent contains a pointer
 * to the "parent" client or server object, depending on connType.
 */
relpRetVal
relpTcpConstruct(relpTcp_t **ppThis, relpEngine_t *const pEngine,
	const int connType,
	void *const pParent)
{
	relpTcp_t *pThis;

	ENTER_RELPFUNC;
	assert(ppThis != NULL);
	if((pThis = calloc(1, sizeof(relpTcp_t))) == NULL) {
		ABORT_FINALIZE(RELP_RET_OUT_OF_MEMORY);
	}

	RELP_CORE_CONSTRUCTOR(pThis, Tcp);
	if(connType == RELP_SRV_CONN) {
		pThis->pSrv = (relpSrv_t*) pParent;
	} else {
		pThis->pClt = (relpClt_t*) pParent;
	}
	pThis->sock = -1;
	pThis->pEngine = pEngine;
	pThis->iSessMax = 500;	/* default max nbr of sessions - TODO: make configurable -- rgerhards, 2008-03-17*/
	pThis->bTLSActive = 0;
	pThis->dhBits = DEFAULT_DH_BITS;
	pThis->pristring = NULL;
	pThis->authmode = eRelpAuthMode_None;
	pThis->caCertFile = NULL;
	pThis->ownCertFile = NULL;
	pThis->privKeyFile = NULL;
	pThis->tlsConfigCmd = NULL;
	pThis->pUsr = NULL;
	pThis->permittedPeers.nmemb = 0;
	pThis->permittedPeers.peer = NULL;
	#ifdef ENABLE_TLS
	pThis->xcred = NULL;
	#endif

	*ppThis = pThis;

finalize_it:
	LEAVE_RELPFUNC;
}


#if defined(ENABLE_TLS)
static relpRetVal LIBRELP_ATTR_NONNULL()
relpTcpDestructTLS_gtls(relpTcp_t *pThis)
{
	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Tcp);

	if(pThis->session != NULL) {
		gnutls_deinit(pThis->session);
		pThis->session = NULL;
	}
	if (pThis->xcred != NULL) {
		gnutls_certificate_free_credentials(pThis->xcred);
		pThis->xcred = NULL;
	}
	if(pThis->anoncred != NULL) {
		gnutls_anon_free_client_credentials(pThis->anoncred);
		pThis->anoncred = NULL;
	}
	if(pThis->anoncredSrv != NULL) {
		gnutls_anon_free_server_credentials(pThis->anoncredSrv);
		pThis->anoncredSrv = NULL;
	}
	if(pThis->dh_params != NULL) {
		gnutls_dh_params_deinit(pThis->dh_params);
		pThis->dh_params = NULL;
	}
	pThis->bTLSActive = 0;

	LEAVE_RELPFUNC;
}
#endif  /* defined(ENABLE_TLS) */
#if defined(ENABLE_TLS_OPENSSL)
#if !defined(MSG_NOSIGNAL) && !defined(SO_NOSIGPIPE)
static ssize_t sendNoSigpipe(const int sock, const void *const buf, const size_t len);
#endif

#if !defined(LIBRESSL_VERSION_NUMBER)
/* OpenSSL's socket BIO writes with write(2). If the peer has closed the
 * connection, that raises SIGPIPE, which terminates an application that
 * does not ignore it. The plain TCP path avoids this in relpTcpSend(). This
 * minimal socket BIO does the same for TLS: it reads with recv() and writes
 * like relpTcpSend(). It supports what OpenSSL's TLS code and librelp use
 * (set/get fd, close flag, EOF, flush); librelp owns the socket and creates
 * the BIO with BIO_NOCLOSE.
 */
typedef struct {
	int fd;
	int bEOF;
} relpBioNoSigpipeData_t;

static BIO_METHOD *bioMethNoSigpipe = NULL;
static int bioMethNoSigpipeInitDone = 0;

static int
relpBioNsCreate(BIO *const b)
{
	relpBioNoSigpipeData_t *const d = calloc(1, sizeof(relpBioNoSigpipeData_t));
	if(d == NULL)
		return 0;
	d->fd = -1;
	BIO_set_data(b, d);
	BIO_set_init(b, 0);
	return 1;
}

static int
relpBioNsDestroy(BIO *const b)
{
	relpBioNoSigpipeData_t *const d = BIO_get_data(b);
	if(d != NULL) {
		if(BIO_get_shutdown(b) && BIO_get_init(b) && d->fd != -1)
			close(d->fd);
		free(d);
		BIO_set_data(b, NULL);
	}
	BIO_set_init(b, 0);
	return 1;
}

static int
relpBioNsRead(BIO *const b, char *const buf, const int len)
{
	relpBioNoSigpipeData_t *const d = BIO_get_data(b);
	ssize_t r;

	if(buf == NULL || len <= 0 || d == NULL)
		return 0;
	errno = 0;
	r = recv(d->fd, buf, (size_t) len, 0);
	BIO_clear_retry_flags(b);
	if(r <= 0) {
		if(BIO_sock_should_retry((int) r))
			BIO_set_retry_read(b);
		else if(r == 0)
			d->bEOF = 1;
	}
	return (int) r;
}

static int
relpBioNsWrite(BIO *const b, const char *const buf, const int len)
{
	relpBioNoSigpipeData_t *const d = BIO_get_data(b);
	ssize_t written;

	if(buf == NULL || len < 0 || d == NULL)
		return -1;
	errno = 0;
#	if defined(MSG_NOSIGNAL)
	written = send(d->fd, buf, (size_t) len, MSG_NOSIGNAL);
#	elif defined(SO_NOSIGPIPE)
	written = send(d->fd, buf, (size_t) len, 0); /* SO_NOSIGPIPE is set on the socket */
#	else
	written = sendNoSigpipe(d->fd, buf, (size_t) len);
#	endif
	BIO_clear_retry_flags(b);
	if(written <= 0 && BIO_sock_should_retry((int) written))
		BIO_set_retry_write(b);
	return (int) written;
}

static int
relpBioNsPuts(BIO *const b, const char *const str)
{
	return relpBioNsWrite(b, str, (int) strlen(str));
}

static long
relpBioNsCtrl(BIO *const b, const int cmd, const long num, void *const ptr)
{
	relpBioNoSigpipeData_t *const d = BIO_get_data(b);
	long ret = 1;

	if(d == NULL)
		return 0;
	switch(cmd) {
	case BIO_C_SET_FD:
		d->fd = *((int *) ptr);
		d->bEOF = 0;
		BIO_set_shutdown(b, (int) num);
		BIO_set_init(b, 1);
		break;
	case BIO_C_GET_FD:
		if(BIO_get_init(b)) {
			if(ptr != NULL)
				*((int *) ptr) = d->fd;
			ret = d->fd;
		} else {
			ret = -1;
		}
		break;
	case BIO_CTRL_GET_CLOSE:
		ret = BIO_get_shutdown(b);
		break;
	case BIO_CTRL_SET_CLOSE:
		BIO_set_shutdown(b, (int) num);
		break;
	case BIO_CTRL_EOF:
		ret = d->bEOF;
		break;
	case BIO_CTRL_DUP:
	case BIO_CTRL_FLUSH:
		ret = 1;
		break;
	default:
		ret = 0;
		break;
	}
	return ret;
}

/* returns NULL if the method cannot be created; caller then uses the
 * plain socket BIO. Called with mutSsl held.
 */
static BIO_METHOD *
relpTcpGetBioMethNoSigpipe_ossl(void)
{
	BIO_METHOD *meth;
	int idx;

	if(bioMethNoSigpipeInitDone)
		return bioMethNoSigpipe;
	bioMethNoSigpipeInitDone = 1;
	if((idx = BIO_get_new_index()) == -1)
		return NULL;
	meth = BIO_meth_new(idx | BIO_TYPE_SOURCE_SINK | BIO_TYPE_DESCRIPTOR,
		"librelp socket (no SIGPIPE)");
	if(meth == NULL)
		return NULL;
	if(   !BIO_meth_set_write(meth, relpBioNsWrite)
	   || !BIO_meth_set_read(meth, relpBioNsRead)
	   || !BIO_meth_set_puts(meth, relpBioNsPuts)
	   || !BIO_meth_set_ctrl(meth, relpBioNsCtrl)
	   || !BIO_meth_set_create(meth, relpBioNsCreate)
	   || !BIO_meth_set_destroy(meth, relpBioNsDestroy)) {
		BIO_meth_free(meth);
		return NULL;
	}
	bioMethNoSigpipe = meth;
	return bioMethNoSigpipe;
}
#endif /* !defined(LIBRESSL_VERSION_NUMBER) */

BIO *
relpTcpNewSocketBio_ossl(const int sock)
{
	BIO *bio = NULL;
#	if defined(SO_NOSIGPIPE)
	const int noSigPipe = 1;
	/* best effort: covers OpenSSL's own socket BIO on platforms with it */
	(void) setsockopt(sock, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, sizeof(noSigPipe));
#	endif
#	if !defined(LIBRESSL_VERSION_NUMBER)
	BIO_METHOD *meth;
	pthread_mutex_lock(&mutSsl);
	meth = relpTcpGetBioMethNoSigpipe_ossl();
	pthread_mutex_unlock(&mutSsl);
	if(meth != NULL) {
		bio = BIO_new(meth);
		if(bio != NULL)
			BIO_set_fd(bio, sock, BIO_NOCLOSE);
		return bio;
	}
#	endif
	/* relpTcp_t owns sock and closes it in relpTcpDestruct(). */
	bio = BIO_new_socket(sock, BIO_NOCLOSE);
	return bio;
}

static relpRetVal LIBRELP_ATTR_NONNULL()
relpTcpDestructTLS_ossl(relpTcp_t *pThis)
{
	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Tcp);

	if(pThis->ssl != NULL) {
		if(pThis->bTLSActive) {
			pThis->pEngine->dbgprint((char*)"relpTcpDestruct_ossl: try "
				"shutdown #1 for [%p]\n", (void *) pThis->ssl);
			const int sslRet = SSL_shutdown(pThis->ssl);
			if (sslRet <= 0) {
				const int sslErr = SSL_get_error(pThis->ssl, sslRet);
				pThis->pEngine->dbgprint((char*)"relpTcpDestruct_ossl: shutdown failed with err = %d, "
					"forcing ssl shutdown!\n", sslErr);

				/* ignore those SSL Errors on shutdown */
				if(	sslErr != SSL_ERROR_SYSCALL &&
						sslErr != SSL_ERROR_ZERO_RETURN &&
						sslErr != SSL_ERROR_WANT_READ &&
						sslErr != SSL_ERROR_WANT_WRITE) {
					/* Output Warning only */
					relpTcpLastSSLErrorMsg(sslRet, pThis, "relpTcpDestruct_ossl");
				}

				pThis->pEngine->dbgprint((char*)"relpTcpDestruct_ossl: session closed (un)successfully \n");
			} else {
				pThis->pEngine->dbgprint((char*)"relpTcpDestruct_ossl: session closed successfully \n");
			}
		}

		pThis->bTLSActive = 0;
		SSL_free(pThis->ssl);
		pThis->ssl = NULL;
	}

	LEAVE_RELPFUNC;
}
#endif /* defined(ENABLE_TLS_OPENSSL) */
/* TLS-part of RELP tcp instance destruction - brought to its own function
 * to make things easier.
 */
static relpRetVal LIBRELP_ATTR_NONNULL()
relpTcpDestructTLSBeforeSocketClose(NOTLS_UNUSED relpTcp_t *pThis,
	const int sendCloseNotify)
{
	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Tcp);
	#if defined(ENABLE_TLS)
		if(pThis->pEngine->tls_lib == 0 && sendCloseNotify && pThis->bTLSActive
		   && pThis->session != NULL && pThis->sock != -1) {
			int sslRet;

			/* Do not retry EAGAIN: teardown must not block on a nonblocking socket. */
			do {
				sslRet = gnutls_bye(pThis->session, GNUTLS_SHUT_WR);
			} while(sslRet == GNUTLS_E_INTERRUPTED);
		}
	#else
		(void) pThis;
		(void) sendCloseNotify;
	#endif
	#if defined(ENABLE_TLS_OPENSSL)
		/* A partial SSL object can own a BIO that still refers to this socket. */
		if(pThis->pEngine->tls_lib != 0 && pThis->ssl != NULL && !pThis->bTLSActive) {
			relpTcpDestructTLS_ossl(pThis);
		}
	#endif
	LEAVE_RELPFUNC;
}

static relpRetVal LIBRELP_ATTR_NONNULL()
relpTcpDestructTLSAfterSocketClose(NOTLS_UNUSED relpTcp_t *pThis)
{
	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Tcp);
	#if defined(ENABLE_TLS)
		if(pThis->pEngine->tls_lib == 0
		   && (pThis->session != NULL || pThis->xcred != NULL || pThis->anoncred != NULL
		       || pThis->anoncredSrv != NULL || pThis->dh_params != NULL)) {
			relpTcpDestructTLS_gtls(pThis);
		}
	#endif
	#if defined(ENABLE_TLS_OPENSSL)
		if(pThis->pEngine->tls_lib != 0 && pThis->ssl != NULL && pThis->bTLSActive) {
			relpTcpDestructTLS_ossl(pThis);
		}
	#endif
	#if defined(WITH_TLS)
		relpTcpFreePermittedPeers(pThis);
	#endif
	LEAVE_RELPFUNC;
}

static relpRetVal
relpTcpDestructInternal(relpTcp_t **ppThis, const int sendCloseNotify)
{
	relpTcp_t *pThis;

	ENTER_RELPFUNC;
	assert(ppThis != NULL);
	pThis = *ppThis;
	/* AVOID freeing pThis AGAIN! */
	if (pThis != NULL) {
		RELPOBJ_assert(pThis, Tcp);
		// Only DEBUG if pThis  is available
		pThis->pEngine->dbgprint((char*)"relpTcpDestruct for %p\n", (void *) pThis);

		/* GnuTLS needs a live transport to send close_notify. */
		relpTcpDestructTLSBeforeSocketClose(pThis, sendCloseNotify);

		if(pThis->sock != -1) {
			shutdown(pThis->sock, SHUT_RDWR);
			close(pThis->sock);
			pThis->sock = -1;
		}

		if(pThis->socks != NULL) {
			/* if we have some sockets at this stage, we need to close them */
			for(int i = 1 ; i <= pThis->socks[0] ; ++i) {
				shutdown(pThis->socks[i], SHUT_RDWR);
				close(pThis->socks[i]);
			}
			free(pThis->socks);
		}
		relpTcpDestructTLSAfterSocketClose(pThis);
		#ifdef ENABLE_TLS_OPENSSL
		if(pThis->ctx != NULL) {
			SSL_CTX_free(pThis->ctx);
			pThis->ctx = NULL;
		}
		#endif

		free(pThis->pRemHostIP);
		free(pThis->pRemHostName);
		free(pThis->pRemHostPort);
		free(pThis->pristring);
		free(pThis->caCertFile);
		free(pThis->ownCertFile);
		free(pThis->privKeyFile);
		free(pThis->tlsConfigCmd);

		/* done with de-init work, now free tcp object itself */
		free(pThis);
		*ppThis = NULL;
	}

	LEAVE_RELPFUNC;
}

/** Destruct a RELP tcp instance */
relpRetVal
relpTcpDestruct(relpTcp_t **ppThis)
{
	return relpTcpDestructInternal(ppThis, 1);
}

#ifdef ENABLE_TLS
/* helper to call an error code handler if gnutls failed. If there is a failure,
 * an error message is pulled form gnutls and the error message properly
 * populated.
 * Returns 1 if an error was detected, 0 otherwise. This can be used as a
 * shortcut for error handling (safes doing it twice).
 */
static int
chkGnutlsCode(relpTcp_t *const pThis, const char *emsg, relpRetVal ecode, const int gnuRet)
{
	int r;

	if(gnuRet == GNUTLS_E_SUCCESS) {
		r = 0;
	} else {
		char msgbuf[4096];
		r = 1;
		snprintf(msgbuf, sizeof(msgbuf), "%s [gnutls error %d: %s]",
			 emsg, gnuRet, gnutls_strerror(gnuRet));
		msgbuf[sizeof(msgbuf)-1] = '\0';
		callOnErr(pThis, msgbuf, ecode);
	}
	return r;
}
#endif /* #ifdef ENABLE_TLS */

/* abort a tcp connection. This is much like relpTcpDestruct(), but tries
 * to discard any unsent data. -- rgerhards, 2008-03-24
 */
relpRetVal
relpTcpAbortDestruct(relpTcp_t **ppThis)
{
	struct linger ling;

	ENTER_RELPFUNC;
	assert(ppThis != NULL);
	RELPOBJ_assert((*ppThis), Tcp);

	if((*ppThis)->sock != -1) {
		ling.l_onoff = 1;
		ling.l_linger = 0;
		if(setsockopt((*ppThis)->sock, SOL_SOCKET, SO_LINGER, &ling, sizeof(ling)) < 0 ) {
			(*ppThis)->pEngine->dbgprint((char*)"could not set SO_LINGER, errno %d\n", errno);
		}
	}

	iRet = relpTcpDestructInternal(ppThis, 0);

	LEAVE_RELPFUNC;
}


#ifdef HAVE_STRUCT_SOCKADDR_SA_LEN
#	define SALEN(sa) ((sa)->sa_len)
#else
static inline size_t SALEN(struct sockaddr *sa) {
	switch (sa->sa_family) {
	case AF_INET:  return (sizeof(struct sockaddr_in));
	case AF_INET6: return (sizeof(struct sockaddr_in6));
	default:       return 0;
	}
}
#endif


/* we may later change the criteria, thus we encapsulate it
 * into a function.
 */
static inline int8_t
isAnonAuth(relpTcp_t *const pThis)
{
	return pThis->ownCertFile == NULL && pThis->authmode == eRelpAuthMode_None;
}

/* The resolved name is handed to the application as the peer's host name,
 * e.g. rsyslog uses it as fromhost and HOSTNAME fallback. DNS resolvers in
 * glibc reject names with control characters, but /etc/hosts, NSS modules
 * and other resolvers return them unchanged. Such a name is not a usable
 * host name, so the numeric address is used instead.
 */
static int
nameHasControlChars(const char *const name)
{
	const unsigned char *p;
	for(p = (const unsigned char *)name ; *p != '\0' ; ++p) {
		if(*p < 0x20 || *p == 0x7f)
			return 1;
	}
	return 0;
}

/* Resolve the host name for a peer address (reverse lookup plus the check
 * that the PTR record does not contain a numeric address). This may block
 * for as long as the system resolver needs, so the engine runs it in a
 * resolver thread (see relp.c). It must therefore not touch any librelp
 * object. On failure, or if the name contains control characters, the
 * numeric address szIP is used as name.
 * Returns RELP_RET_MALICIOUS_HNAME if the PTR record is numeric; pszName
 * then holds a "[MALICIOUS:IP=...]" marker.
 */
relpRetVal
relpTcpLookupHostName(const struct sockaddr *const pAddr, const socklen_t addrLen,
	const char *const szIP, char *const pszName, const size_t lenName)
{
	struct addrinfo hints, *res;
	int error;

	error = getnameinfo(pAddr, addrLen, pszName, lenName, NULL, 0, NI_NAMEREQD);
	if(error != 0 || nameHasControlChars(pszName)) {
		snprintf(pszName, lenName, "%s", szIP);
		return RELP_RET_OK;
	}
	memset (&hints, 0, sizeof (struct addrinfo));
	hints.ai_flags = AI_NUMERICHOST;
	hints.ai_socktype = SOCK_STREAM;
	/* we now do a lookup once again. This one should fail,
	 * because we should not have obtained a non-numeric address. If
	 * we got a numeric one, someone messed with DNS!
	 */
	if(getaddrinfo(pszName, NULL, &hints, &res) == 0) {
		freeaddrinfo (res);
		snprintf(pszName, lenName, "[MALICIOUS:IP=%s]", szIP);
		return RELP_RET_MALICIOUS_HNAME;
	}
	return RELP_RET_OK;
}

/* Set pRemHost based on the address provided. This is to be called upon accept()ing
 * a connection request. It must be provided by the socket we received the
 * message on as well as a NI_MAXHOST size large character buffer for the FQDN.
 * Please see http://www.hmug.org/man/3/getnameinfo.php (under Caveats)
 * for some explanation of the code found below. If we detect a malicious
 * hostname, we return RELP_RET_MALICIOUS_HNAME and let the caller decide
 * on how to deal with that.
 * If bResolve is 0, no reverse lookup is done and the numeric address is
 * used as host name; the engine then resolves it later without blocking.
 * rgerhards, 2008-03-31
 */
static relpRetVal
relpTcpSetRemHost(relpTcp_t *const pThis, struct sockaddr *pAddr, const int bResolve)
{
	relpEngine_t *pEngine;
	int error;
	unsigned char szIP[NI_MAXHOST] = "";
	unsigned char szHname[NI_MAXHOST+64] = ""; /* 64 extra bytes for message text */
	unsigned char szPort[NI_MAXSERV] = "";
	size_t len;

	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Tcp);
	pEngine = pThis->pEngine;
	assert(pAddr != NULL);

	if((error = getnameinfo(pAddr, SALEN(pAddr), (char*)szIP, sizeof(szIP), (char*)szPort,
	            sizeof(szPort), NI_NUMERICHOST | NI_NUMERICSERV)) != 0) {
		pThis->pEngine->dbgprint((char*)"Malformed from address %s\n", gai_strerror(error));
		strcpy((char*)szHname, "???");
		strcpy((char*)szIP, "???");
		strcpy((char*)szPort, "???");
		ABORT_FINALIZE(RELP_RET_INVALID_HNAME);
	}

	if(bResolve && pEngine->bEnableDns) {
		iRet = relpTcpLookupHostName(pAddr, SALEN(pAddr), (char*)szIP,
			(char*)szHname, sizeof(szHname));
		if(iRet == RELP_RET_MALICIOUS_HNAME) {
			pEngine->dbgprint((char*)"Malicious PTR record, "
				"IP = \"%s\" HOST = \"%s\"", szIP, szHname);
		}
	} else {
		strcpy((char*)szHname, (char*)szIP);
	}

	/* We now have the names, so now let's allocate memory and store them permanently.
	 * (side note: we may hold on to these values for quite a while, thus we trim their
	 * memory consumption)
	 */
	len = strlen((char*)szIP) + 1; /* +1 for \0 byte */
	if((pThis->pRemHostIP = malloc(len)) == NULL)
		ABORT_FINALIZE(RELP_RET_OUT_OF_MEMORY);
	memcpy(pThis->pRemHostIP, szIP, len);

	len = strlen((char*)szHname) + 1; /* +1 for \0 byte */
	if((pThis->pRemHostName = malloc(len)) == NULL) {
		free(pThis->pRemHostIP); /* prevent leak */
		pThis->pRemHostIP = NULL;
		ABORT_FINALIZE(RELP_RET_OUT_OF_MEMORY);
	}
	memcpy(pThis->pRemHostName, szHname, len);

	len = strlen((char*)szPort) + 1; /* +1 for \0 byte */
	if((pThis->pRemHostPort = malloc(len)) == NULL) {
		free(pThis->pRemHostIP);
		free(pThis->pRemHostName);
		pThis->pRemHostIP = NULL;
		pThis->pRemHostName = NULL;
		ABORT_FINALIZE(RELP_RET_OUT_OF_MEMORY);
	}
	memcpy(pThis->pRemHostPort, szPort, len);

finalize_it:
	LEAVE_RELPFUNC;
}

/* Replace the host name of an accepted connection with the result of a
 * deferred reverse lookup.
 */
relpRetVal
relpTcpSetRemHostName(relpTcp_t *const pThis, const char *const pszName)
{
	unsigned char *pNew;
	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Tcp);
	if((pNew = (unsigned char*) strdup(pszName)) == NULL)
		ABORT_FINALIZE(RELP_RET_OUT_OF_MEMORY);
	free(pThis->pRemHostName);
	pThis->pRemHostName = pNew;
finalize_it:
	LEAVE_RELPFUNC;
}

/* this copies a *complete* permitted peers structure into the
 * tcp object.
 */
relpRetVal
relpTcpSetPermittedPeers(relpTcp_t LIBRELP_ATTR_UNUSED *pThis,
	relpPermittedPeers_t LIBRELP_ATTR_UNUSED *pPeers)
{
	ENTER_RELPFUNC;
#if  defined(WITH_TLS)
	int i;
	relpTcpFreePermittedPeers(pThis);
	if(pPeers->nmemb != 0) {
		if((pThis->permittedPeers.peer =
			calloc(pPeers->nmemb, sizeof(tcpPermittedPeerEntry_t))) == NULL) {
			ABORT_FINALIZE(RELP_RET_OUT_OF_MEMORY);
		}
		pThis->permittedPeers.nmemb = pPeers->nmemb;
		for(i = 0 ; i < pPeers->nmemb ; ++i) {
			if((pThis->permittedPeers.peer[i].name = strdup(pPeers->name[i])) == NULL) {
				ABORT_FINALIZE(RELP_RET_OUT_OF_MEMORY);
			}
			CHKRet(relpTcpPermittedPeerWildcardCompile(&(pThis->permittedPeers.peer[i])));
		}
	}
#else
	ABORT_FINALIZE(RELP_RET_ERR_NO_TLS);
#endif /* #ifdef  WITH_TLS */
finalize_it:
	LEAVE_RELPFUNC;
}

relpRetVal
relpTcpSetUsrPtr(relpTcp_t *const pThis, void *pUsr)
{
	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Tcp);
	pThis->pUsr = pUsr;
	LEAVE_RELPFUNC;
}

relpRetVal
relpTcpSetAuthMode(relpTcp_t *const pThis, relpAuthMode_t authmode)
{
	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Tcp);
	pThis->authmode = authmode;
	LEAVE_RELPFUNC;
}

/* Set how many seconds relpTcpConnect() waits for the TCP connection
 * to be established. The session passes its effective value right
 * before it connects.
 */
relpRetVal
relpTcpSetConnTimeout(relpTcp_t *const pThis, const int seconds)
{
	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Tcp);
	pThis->connectTimeoutSec = seconds;
	LEAVE_RELPFUNC;
}

/* Mark a socket close-on-exec, so that it is not inherited by programs
 * the application starts (e.g. rsyslog's omprog). Failure is not fatal:
 * the socket works either way, it is only reported in the debug log.
 */
static void
relpTcpSetCloexec(relpEngine_t *const pEngine, const int sock)
{
	const int flags = fcntl(sock, F_GETFD);
	if(flags == -1 || fcntl(sock, F_SETFD, flags | FD_CLOEXEC) == -1) {
		pEngine->dbgprint((char*)"librelp: cannot set FD_CLOEXEC on fd %d, errno %d\n",
			sock, errno);
	}
}

#if defined(WITH_TLS)
/* relpTcpConnect() leaves the socket in non-blocking mode. The client
 * side TLS setup of both libraries runs its handshake on a blocking
 * socket, so it clears O_NONBLOCK first.
 */
static relpRetVal LIBRELP_ATTR_NONNULL()
relpTcpClearNonBlocking(relpTcp_t *const pThis)
{
	ENTER_RELPFUNC;
	const int flags = fcntl(pThis->sock, F_GETFL);
	if(flags == -1 || fcntl(pThis->sock, F_SETFL, flags & ~O_NONBLOCK) == -1) {
		pThis->pEngine->dbgprint((char*)"librelp: cannot switch fd %d to blocking mode, errno %d\n",
			pThis->sock, errno);
		ABORT_FINALIZE(RELP_RET_IO_ERR);
	}
finalize_it:
	LEAVE_RELPFUNC;
}
#endif /* #if defined(WITH_TLS) */

relpRetVal
relpTcpSetGnuTLSPriString(relpTcp_t *const pThis, char *pristr)
{
	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Tcp);

	free(pThis->pristring);
	if(pristr == NULL) {
		pThis->pristring = NULL;
	} else {
		if((pThis->pristring = strdup(pristr)) == NULL)
			ABORT_FINALIZE(RELP_RET_OUT_OF_MEMORY);
	}
finalize_it:
	LEAVE_RELPFUNC;
}

relpRetVal
relpTcpSetCACert(relpTcp_t *const pThis, char *cert)
{
	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Tcp);

	free(pThis->caCertFile);
	if(cert == NULL) {
		pThis->caCertFile = NULL;
	} else {
		if((pThis->caCertFile = strdup(cert)) == NULL)
			ABORT_FINALIZE(RELP_RET_OUT_OF_MEMORY);
	}
finalize_it:
	LEAVE_RELPFUNC;
}

relpRetVal
relpTcpSetOwnCert(relpTcp_t *const pThis, char *cert)
{
	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Tcp);

	free(pThis->ownCertFile);
	if(cert == NULL) {
		pThis->ownCertFile = NULL;
	} else {
		if((pThis->ownCertFile = strdup(cert)) == NULL)
			ABORT_FINALIZE(RELP_RET_OUT_OF_MEMORY);
	}
finalize_it:
	LEAVE_RELPFUNC;
}

relpRetVal
relpTcpSetPrivKey(relpTcp_t *const pThis, char *cert)
{
	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Tcp);

	free(pThis->privKeyFile);
	if(cert == NULL) {
		pThis->privKeyFile = NULL;
	} else {
#if		defined(HAVE_GNUTLS_CERTIFICATE_SET_VERIFY_FUNCTION) || defined(ENABLE_TLS_OPENSSL)
			if((pThis->privKeyFile = strdup(cert)) == NULL)
				ABORT_FINALIZE(RELP_RET_OUT_OF_MEMORY);
#		else
			ABORT_FINALIZE(RELP_RET_ERR_NO_TLS_AUTH);
#		endif
	}
finalize_it:
	LEAVE_RELPFUNC;
}

relpRetVal
relpTcpSetTlsConfigCmd(relpTcp_t *const pThis, char *cfgcmd)
{
	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Tcp);
	free(pThis->tlsConfigCmd);
	if(cfgcmd == NULL) {
		pThis->tlsConfigCmd = NULL;
	} else {
		if((pThis->tlsConfigCmd = strdup(cfgcmd)) == NULL)
			ABORT_FINALIZE(RELP_RET_OUT_OF_MEMORY);
	}
finalize_it:
	LEAVE_RELPFUNC;
}

/* Enable TLS mode. */
relpRetVal
relpTcpEnableTLS(relpTcp_t LIBRELP_ATTR_UNUSED *pThis)
{
	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Tcp);
#if  defined(WITH_TLS)
	pThis->bEnableTLS = 1;
#else
	iRet = RELP_RET_ERR_NO_TLS;
#endif /* #ifdef  WITH_TLS */
	LEAVE_RELPFUNC;
}

relpRetVal
relpTcpEnableTLSZip(relpTcp_t LIBRELP_ATTR_UNUSED *pThis)
{
	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Tcp);
#if defined(ENABLE_TLS)
/* || defined(ENABLE_TLS_OPENSSL)*/
	pThis->bEnableTLSZip = 1;
#else
	iRet = RELP_RET_ERR_NO_TLS;
#endif /* #ifdef ENABLE_TLS */
	LEAVE_RELPFUNC;
}

relpRetVal
relpTcpSetDHBits(relpTcp_t *const pThis, const int bits)
{
	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Tcp);
	pThis->dhBits = bits;
	LEAVE_RELPFUNC;
}

#if  defined(ENABLE_TLS)
/* set TLS priority string, common code both for client and server */
static relpRetVal LIBRELP_ATTR_NONNULL()
relpTcpTLSSetPrio_gtls(relpTcp_t *const pThis)
{
	const char *prioSource;
	int gnuRet;
	ENTER_RELPFUNC;

	if(pThis->pristring != NULL) {
		/* the caller configured an explicit priority string */
		prioSource = pThis->pristring;
		gnuRet = gnutls_priority_set_direct(pThis->session, pThis->pristring, NULL);
	} else if(pThis->authmode == eRelpAuthMode_None) {
		/* anonymous sessions need the anon DH key exchange enabled */
		prioSource = pThis->bEnableTLSZip ? "NORMAL:+ANON-DH:+COMP-ALL"
						  : "NORMAL:+ANON-DH:+COMP-NULL";
		gnuRet = gnutls_priority_set_direct(pThis->session, prioSource, NULL);
	} else {
		/* certificate based sessions follow the system crypto policy */
		prioSource = "to recommended system default";
		gnuRet = gnutls_set_default_priority(pThis->session);
	}

	switch(gnuRet) {
	case GNUTLS_E_SUCCESS:
		break;
	case GNUTLS_E_INVALID_REQUEST:
		ABORT_FINALIZE(RELP_RET_INVLD_TLS_PRIO);
	default:
		ABORT_FINALIZE(RELP_RET_ERR_TLS_SETUP);
	}

finalize_it:
	pThis->pEngine->dbgprint((char*)"relpTcpTLSSetPrio_gtls: Setting ciphers '%s' iRet=%d\n",
		prioSource, iRet);
	if(iRet != RELP_RET_OK) {
		chkGnutlsCode(pThis, "Failed to set GnuTLS priority", iRet, gnuRet);
	}
	LEAVE_RELPFUNC;
}
#elif defined(WITH_TLS) /* #ifdef ENABLE_TLS */
static relpRetVal LIBRELP_ATTR_NONNULL()
relpTcpTLSSetPrio_gtls(LIBRELP_ATTR_UNUSED relpTcp_t *const pThis)
{
	return RELP_RET_ERR_INTERNAL;
}
#endif /*  defined(ENABLE_TLS)*/
#if  defined(ENABLE_TLS_OPENSSL)
/* set TLS priority string, common code both for client and server */
static relpRetVal LIBRELP_ATTR_NONNULL()
relpTcpTLSSetPrio_ossl(relpTcp_t *const pThis)
{
	char pristringBuf[4096];
	char *pristring;
	ENTER_RELPFUNC;
	/* Compute priority string (in simple cases where the user does not care...) */
	if(pThis->pristring == NULL) {
		if (pThis->authmode == eRelpAuthMode_None) {
			#if !defined(LIBRESSL_VERSION_NUMBER)
			 /* NOTE: do never use: +eNULL, it DISABLES encryption! */
			strncpy(pristringBuf, "ALL:+COMPLEMENTOFDEFAULT:+ADH:+ECDH:+aNULL@SECLEVEL=0",
				sizeof(pristringBuf));
			#else
			strncpy(pristringBuf, "ALL:+COMPLEMENTOFDEFAULT:+ADH:+ECDH:+aNULL",
				sizeof(pristringBuf));
			#endif
		} else {
			strncpy(pristringBuf, "DEFAULT", sizeof(pristringBuf));
		}
		pristringBuf[sizeof(pristringBuf)-1] = '\0';
		pristring = pristringBuf;
	} else {
		/* We use custom CipherString if used sets it by SslConfCmd */
		pristring = pThis->pristring;
	}

	if ( SSL_set_cipher_list(pThis->ssl, pristring) == 0 ){
		pThis->pEngine->dbgprint((char*)"relpTcpTLSSetPrio_ossl: Error setting ciphers '%s'\n", pristring);
		ABORT_FINALIZE(RELP_RET_ERR_TLS_SETUP);
	}

finalize_it:
	pThis->pEngine->dbgprint((char*)"relpTcpTLSSetPrio_ossl: Setting ciphers '%s' iRet=%d\n", pristring, iRet);
	LEAVE_RELPFUNC;
}
#elif defined(WITH_TLS)
static relpRetVal LIBRELP_ATTR_NONNULL()
relpTcpTLSSetPrio_ossl(LIBRELP_ATTR_UNUSED relpTcp_t *const pThis)
{
	return RELP_RET_ERR_INTERNAL;
}
#endif /*  defined(ENABLE_TLS_OPENSSL)*/


#ifdef ENABLE_TLS
RELP_DIAG_ALLOW_INT_TO_PTR_BEGIN
static relpRetVal LIBRELP_ATTR_NONNULL()
relpTcpAcceptConnReqInitTLS_gtls(relpTcp_t *const pThis, relpSrv_t *const pSrv)
{
	int r;
	ENTER_RELPFUNC;

	r = gnutls_init(&pThis->session, GNUTLS_SERVER | GNUTLS_NO_SIGNAL);
	if(chkGnutlsCode(pThis, "Failed to initialize GnuTLS", RELP_RET_ERR_TLS_SETUP, r)) {
		ABORT_FINALIZE(RELP_RET_ERR_TLS_SETUP);
	}

	if(pSrv->pTcp->pristring != NULL)
		pThis->pristring = strdup(pSrv->pTcp->pristring);
	pThis->authmode = pSrv->pTcp->authmode;
	pThis->pUsr = pSrv->pUsr;
	CHKRet(relpTcpTLSSetPrio(pThis));
	gnutls_session_set_ptr(pThis->session, pThis);

	if(isAnonAuth(pSrv->pTcp)) {
		r = gnutls_credentials_set(pThis->session, GNUTLS_CRD_ANON, pSrv->pTcp->anoncredSrv);
		if(chkGnutlsCode(pThis, "Failed setting anonymous credentials", RELP_RET_ERR_TLS_SETUP, r)) {
			ABORT_FINALIZE(RELP_RET_ERR_TLS_SETUP);
		}
	} else { /* cert-based auth */
		if(pSrv->pTcp->caCertFile == NULL) {
			gnutls_certificate_send_x509_rdn_sequence(pThis->session, 0);
		}
		r = gnutls_credentials_set(pThis->session, GNUTLS_CRD_CERTIFICATE, pSrv->pTcp->xcred);
		if(chkGnutlsCode(pThis, "Failed setting certificate credentials", RELP_RET_ERR_TLS_SETUP, r)) {
			ABORT_FINALIZE(RELP_RET_ERR_TLS_SETUP);
		}
	}
	gnutls_dh_set_prime_bits(pThis->session, pThis->dhBits);
	gnutls_certificate_server_set_request(pThis->session, GNUTLS_CERT_REQUEST);

	gnutls_transport_set_ptr(pThis->session, (gnutls_transport_ptr_t) pThis->sock);
	r = gnutls_handshake(pThis->session);
	if(r == GNUTLS_E_INTERRUPTED || r == GNUTLS_E_AGAIN) {
		pThis->pEngine->dbgprint((char*)"librelp: gnutls_handshake retry "
			"necessary (this is OK and expected)\n");
		pThis->rtryOp = relpTCP_RETRY_handshake;
	} else if(r != GNUTLS_E_SUCCESS) {
		chkGnutlsCode(pThis, "TLS handshake failed", RELP_RET_ERR_TLS_HANDS, r);
		ABORT_FINALIZE(RELP_RET_ERR_TLS_HANDS);
	}

	pThis->bTLSActive = 1;

finalize_it:
	if(iRet != RELP_RET_OK)
		pThis->bTLSActive = 0;
	LEAVE_RELPFUNC;
}
RELP_DIAG_ALLOW_INT_TO_PTR_END

#elif defined(WITH_TLS) /* #ifdef ENABLE_TLS */
static relpRetVal LIBRELP_ATTR_NONNULL()
relpTcpAcceptConnReqInitTLS_gtls(LIBRELP_ATTR_UNUSED relpTcp_t *const pThis, LIBRELP_ATTR_UNUSED relpSrv_t *const pSrv)
{
	return RELP_RET_ERR_INTERNAL;
}
#endif /* #ifdef ENABLE_TLS */

#ifdef ENABLE_TLS_OPENSSL
RELP_DIAG_ALLOW_INT_TO_PTR_BEGIN

/* One-time OpenSSL library setup including readable error strings.
 * Returns 1 on success, 0 on failure.
 */
static int
relpOsslLibraryInit(void)
{
	return OPENSSL_init_ssl(OPENSSL_INIT_LOAD_SSL_STRINGS | OPENSSL_INIT_LOAD_CRYPTO_STRINGS, NULL) == 1;
}

/* global init OpenSSL */
static relpRetVal
relpTcpInitTLS(relpTcp_t *const pThis)
{
	ENTER_RELPFUNC;
	pThis->pEngine->dbgprint((char*)"relpTcpInitTLS: Init OpenSSL library\n");

	/* Setup OpenSSL library once per process */
	pthread_mutex_lock(&mutSsl);
	if(!called_openssl_global_init) {
		if(!relpOsslLibraryInit()) {
			pthread_mutex_unlock(&mutSsl);
			pThis->pEngine->dbgprint((char*)"relpTcpInitTLS: Error OpenSSL initialization failed\n");
			ABORT_FINALIZE(RELP_RET_IO_ERR);
		}
		called_openssl_global_init = 1;
	}
	pthread_mutex_unlock(&mutSsl);
	/* Each client or listener owns the context containing its trust store. */
	pThis->ctx = SSL_CTX_new(SSLv23_method());
	if(pThis->ctx == NULL)
		ABORT_FINALIZE(RELP_RET_ERR_TLS_SETUP);

	/* Set CTX Options */
	SSL_CTX_set_options(pThis->ctx, SSL_OP_NO_SSLv2);		/* Disable insecure SSLv2 Protocol */
	SSL_CTX_set_options(pThis->ctx, SSL_OP_NO_SSLv3);		/* Disable insecure SSLv3 Protocol */
	SSL_CTX_sess_set_cache_size(pThis->ctx,1024);			/* TODO: make configurable? */

	/* No SSL_CTX_set_ecdh_auto(): automatic ECDH curve selection is
	 * always on since OpenSSL 1.1.0, where the macro is a no-op.
	 */

	SSL_CTX_set_timeout(pThis->ctx, 30);	/* Default Session Timeout, TODO: Make configureable */
	SSL_CTX_set_mode(pThis->ctx, SSL_MODE_AUTO_RETRY);

	/* After CA Cert Init, set default VERIFY Options for OpenSSL CTX - and CALLBACK */
	SSL_CTX_set_verify(pThis->ctx, SSL_VERIFY_NONE, relpTcpVerifyCb_ossl);

	/* Init CA Certificate first */
	if(	pThis->caCertFile != NULL ) {
		if (SSL_CTX_load_verify_locations(pThis->ctx, pThis->caCertFile, NULL) != 1) {
			callOnErr(pThis, (char*)"relpTcpInitTLS: Error, CA certificate could not be accessed."
					" Is the file at the right path? And do we have the permissions?\n",
					RELP_RET_ERR_TLS_SETUP);
			/* Output Additional OpenSSL output */
			relpTcpLastSSLErrorMsg(0, pThis, "relpTcpInitTLS");
			ABORT_FINALIZE(RELP_RET_ERR_TLS_SETUP);
		} else
			pThis->pEngine->dbgprint((char*)"relpTcpInitTLS: Successfully initialized CA certificate #1\n");
	} else {
		pThis->pEngine->dbgprint((char*)"relpTcpInitTLS: CA certificate MISSING\n");
	}
finalize_it:
	if(iRet != RELP_RET_OK) {
		SSL_CTX_free(pThis->ctx);
		pThis->ctx = NULL;
	}
	LEAVE_RELPFUNC;
}

/* Perform additional certificate name checks
 */
static relpRetVal
relpTcpChkPeerAuth(relpTcp_t *const pThis)
{
	X509 *certpeer = NULL;
	int r;
	ENTER_RELPFUNC;

	/* Get peer certificate from SSL */
	certpeer = SSL_get1_peer_certificate(pThis->ssl);
	if ( certpeer == NULL ) {
		if(pThis->authmode == eRelpAuthMode_None ) {
			pThis->pEngine->dbgprint((char*)"relpTcpChkPeerAuth: peer certificate for [%p] invalid, "
				"but allowed in anon auth mode\n", (void *) pThis);
		} else
			ABORT_FINALIZE(RELP_RET_AUTH_NO_CERT);
	} else {
		/* verify client cert at first **/
		r = SSL_get_verify_result(pThis->ssl);
		if (r != X509_V_OK) {
			if (r == X509_V_ERR_CERT_HAS_EXPIRED) {
				callOnAuthErr(pThis, (char*) X509_verify_cert_error_string(r),
					"certificate validation failed, certificate expired!",
					RELP_RET_AUTH_CERT_INVL);
				ABORT_FINALIZE(RELP_RET_AUTH_CERT_INVL);
			} else {
				callOnAuthErr(pThis, (char*) X509_verify_cert_error_string(r),
					"certificate validation failed",
					RELP_RET_AUTH_CERT_INVL);
				ABORT_FINALIZE(RELP_RET_AUTH_CERT_INVL);
			}
		}

		/* Now check for auth modes */
		if(pThis->authmode == eRelpAuthMode_CertValid ) {
			pThis->pEngine->dbgprint((char*)"relpTcpChkPeerAuth: certvalid mode - success\n");
		} else if(pThis->authmode == eRelpAuthMode_Name ) {
			CHKRet(relpTcpChkPeerName_ossl(pThis, certpeer));
			pThis->pEngine->dbgprint((char*)"relpTcpChkPeerAuth: name mode - success\n");
		} else if(pThis->authmode == eRelpAuthMode_Fingerprint) {
			CHKRet(relpTcpChkPeerFingerprint_ossl(pThis, certpeer));
			pThis->pEngine->dbgprint((char*)"relpTcpChkPeerAuth: fingerprint mode - success\n");
		} else {
			pThis->pEngine->dbgprint((char*)"relpTcpChkPeerAuth: anon mode - success\n");
		}
	}

finalize_it:
	if(certpeer != NULL)
		X509_free(certpeer);
	LEAVE_RELPFUNC;
}


/* Perform all necessary checks after Handshake
 */
static relpRetVal
relpTcpPostHandshakeCheck(relpTcp_t *const pThis)
{
	ENTER_RELPFUNC;
	char szDbg[255];
	const SSL_CIPHER* sslCipher;

	/* Some extra output for debugging openssl */
	if (SSL_get_shared_ciphers(pThis->ssl,szDbg, sizeof szDbg) != NULL)
		pThis->pEngine->dbgprint((char*)"relpTcpPostHandshakeCheck: Debug Shared ciphers = %s\n", szDbg);
	sslCipher = (const SSL_CIPHER*) SSL_get_current_cipher(pThis->ssl);
	if (sslCipher != NULL)
		pThis->pEngine->dbgprint((char*)"relpTcpPostHandshakeCheck: Debug Version: %s Name: %s\n",
			SSL_CIPHER_get_version(sslCipher), SSL_CIPHER_get_name(sslCipher));

	FINALIZE;

finalize_it:
	LEAVE_RELPFUNC;
}

/* Perform all necessary checks after Handshake
 */
static relpRetVal LIBRELP_ATTR_NONNULL(1)
relpTcpSslInitCerts(relpTcp_t *const pThis, char *ownCertFile, char *privKeyFile)
{
	ENTER_RELPFUNC;

	if(	ownCertFile!= NULL ) {
		if (SSL_use_certificate_chain_file(pThis->ssl, ownCertFile) != 1) {
			callOnErr(pThis, (char*)"relpTcpSslInitCerts: error, Certificate file could not be "
				"accessed. Is the file at the right path? And do we have the "
				"permissions?", RELP_RET_ERR_TLS_SETUP);
			/* Output Additional OpenSSL output */
			relpTcpLastSSLErrorMsg(0, pThis, "relpTcpSslInitCerts");
			ABORT_FINALIZE(RELP_RET_ERR_TLS_SETUP);
		} else
			pThis->pEngine->dbgprint((char*)"relpTcpSslInitCerts: Successfully "
				"initialized certificate file\n");
	} else
		pThis->pEngine->dbgprint((char*)"relpTcpSslInitCerts: certificate file MISSING\n");

	if(	privKeyFile!= NULL ) {
		if (SSL_use_PrivateKey_file(pThis->ssl, privKeyFile, SSL_FILETYPE_PEM) != 1) {
			callOnErr(pThis, (char*)"relpTcpSslInitCerts: Error, Key file could not be accessed. "
				"Is the file at the right path? And do we have the permissions?"
				, RELP_RET_ERR_TLS_SETUP);
			/* Output Additional OpenSSL output */
			relpTcpLastSSLErrorMsg(0, pThis, "relpTcpSslInitCerts");
			ABORT_FINALIZE(RELP_RET_ERR_TLS_SETUP);
		} else
			pThis->pEngine->dbgprint((char*)"relpTcpSslInitCerts: Successfully initialized key file\n");
	} else
		pThis->pEngine->dbgprint((char*)"relpTcpSslInitCerts: key file MISSING\n");
	FINALIZE;

finalize_it:
	LEAVE_RELPFUNC;
}

/* return direction in which retry must be done. We maps openssl retry state to
 * "0 if trying to read data, 1 if trying to write data."
 */
static int
relpTcpGetRtryDirection_ossl(relpTcp_t *const pThis)
{
	if (pThis->rtryOsslErr == SSL_ERROR_WANT_READ)
		return 0; /* try to read data */
	else if (pThis->rtryOsslErr == SSL_ERROR_WANT_WRITE ||
		pThis->rtryOp == relpTCP_RETRY_send)
		return 1; /* try to write data */
	else
		return 0; /* try to read data = default */
}

/* Perform all necessary actions for Handshake
 */
static relpRetVal
relpTcpRtryHandshake_ossl(relpTcp_t *const pThis)
{
	int res, resErr;
	char errmsg[1024];
	ENTER_RELPFUNC;
	pThis->pEngine->dbgprint((char*)"relpTcpRtryHandshake: "
		"Starting TLS Handshake for ssl[%p]\n", (void *)pThis->ssl);

	if (pThis->sslState == osslServer) {
		/* Handle Server SSL Object */
		if((res = SSL_accept(pThis->ssl)) <= 0) {
			/* Obtain SSL Error code */
			resErr = SSL_get_error(pThis->ssl, res);
			if(	resErr == SSL_ERROR_WANT_READ ||
				resErr == SSL_ERROR_WANT_WRITE) {
				pThis->rtryOp = relpTCP_RETRY_handshake;
				pThis->rtryOsslErr = resErr; /* Store SSL ErrorCode into */
				pThis->pEngine->dbgprint((char*)"relpTcpRtryHandshake: Server handshake does not "
					"complete immediately - setting to retry (this is OK and normal)\n");
				FINALIZE;
			} else if(resErr == SSL_ERROR_SYSCALL) {
				callOnErr(pThis, (char*)"relpTcpRtryHandshake_ossl: Server handshake failed with "
						"SSL_ERROR_SYSCALL - Aborting handshake.", RELP_RET_ERR_TLS_SETUP);
				relpTcpLastSSLErrorMsg(res, pThis, "relpTcpRtryHandshake Server");
				ABORT_FINALIZE(RELP_RET_ERR_TLS_SETUP);
			} else {
				snprintf(errmsg, sizeof(errmsg),
				"relpTcpRtryHandshake_ossl: Server handshake failed with %d - Aborting handshake.",
					resErr);
				callOnErr(pThis, errmsg, RELP_RET_ERR_TLS_SETUP);
				relpTcpLastSSLErrorMsg(res, pThis, "relpTcpRtryHandshake Server");
				ABORT_FINALIZE(RELP_RET_ERR_TLS_SETUP);
			}
		} else
			pThis->pEngine->dbgprint((char*)"relpTcpRtryHandshake: Server handshake finished for ssl[%p]\n",
				(void *)pThis->ssl);
	} else {
		/* Handle Client SSL Object */
		if((res = SSL_do_handshake(pThis->ssl)) <= 0) {
			/* Obtain SSL Error code */
			resErr = SSL_get_error(pThis->ssl, res);
			if(	resErr == SSL_ERROR_WANT_READ ||
				resErr == SSL_ERROR_WANT_WRITE) {
				pThis->rtryOp = relpTCP_RETRY_handshake;
				pThis->rtryOsslErr = resErr; /* Store SSL ErrorCode into */
				pThis->pEngine->dbgprint((char*)"relpTcpRtryHandshake: "
					"Client handshake does not complete immediately "
					"- setting to retry (this is OK and normal)\n");
				FINALIZE;
			} else if(resErr == SSL_ERROR_SYSCALL) {
				callOnErr(pThis, (char*)"relpTcpRtryHandshake_ossl: Client handshake failed with "
						"SSL_ERROR_SYSCALL - Aborting handshake.", RELP_RET_ERR_TLS_SETUP);
				relpTcpLastSSLErrorMsg(res, pThis, "relpTcpRtryHandshake Client");
				ABORT_FINALIZE(RELP_RET_ERR_TLS_SETUP /*RS_RET_RETRY*/);
			} else {
				snprintf(errmsg, sizeof(errmsg),
				"relpTcpRtryHandshake_ossl: Client handshake failed with %d - Aborting handshake.",
					resErr);
				callOnErr(pThis, errmsg, RELP_RET_ERR_TLS_SETUP);
				relpTcpLastSSLErrorMsg(res, pThis, "relpTcpRtryHandshake Client");
				ABORT_FINALIZE(RELP_RET_ERR_TLS_SETUP);
			}
		} else
			pThis->pEngine->dbgprint((char*)"relpTcpRtryHandshake: Client handshake finished for ssl[%p]\n",
				(void *)pThis->ssl);
	}

	pThis->rtryOp = relpTCP_RETRY_none;
	pThis->rtryOsslErr = SSL_ERROR_NONE;
	CHKRet(relpTcpPostHandshakeCheck(pThis));
	CHKRet(relpTcpChkPeerAuth(pThis));

finalize_it:
	LEAVE_RELPFUNC;
}

static relpRetVal
relpTcpSetSslConfCmd_ossl(relpTcp_t *const pThis, char *tlsConfigCmd)
{
	ENTER_RELPFUNC;

	/* Skip function if function is NULL tlsConfigCmd */
	if (tlsConfigCmd == NULL) {
		pThis->pEngine->dbgprint((char*)"relpTcpSetSslConfCmd_ossl: tlsConfigCmd is NULL\n");
		LEAVE_RELPFUNC;
	} else {
		pThis->pEngine->dbgprint((char*)"relpTcpSetSslConfCmd_ossl: set to '%s'\n", tlsConfigCmd);
		char errmsg[1424];
#if !defined(LIBRESSL_VERSION_NUMBER)
		char *pCurrentPos;
		char *pNextPos;
		char *pszCmd;
		char *pszValue;
		int iConfErr;

		/* Set working pointer */
		pCurrentPos = tlsConfigCmd;
		if (pCurrentPos != NULL && strlen(pCurrentPos) > 0) {
			// Create CTX Config Helper
			SSL_CONF_CTX *cctx;
			cctx = SSL_CONF_CTX_new();
			if (cctx == NULL) {
				callOnErr(pThis, (char*)"relpTcpSetSslConfCmd_ossl: cannot allocate "
					"SSL_CONF_CTX", RELP_RET_OUT_OF_MEMORY);
				ABORT_FINALIZE(RELP_RET_OUT_OF_MEMORY);
			}
			if (pThis->sslState == osslServer) {
				SSL_CONF_CTX_set_flags(cctx, SSL_CONF_FLAG_SERVER);
			} else {
				SSL_CONF_CTX_set_flags(cctx, SSL_CONF_FLAG_CLIENT);
			}
			SSL_CONF_CTX_set_flags(cctx, SSL_CONF_FLAG_FILE);
			SSL_CONF_CTX_set_flags(cctx, SSL_CONF_FLAG_SHOW_ERRORS);
			/* Apply connection settings to the SSL object when it exists.
			 * Listener setup configures its own context instead. */
			if (pThis->ssl != NULL) {
				SSL_CONF_CTX_set_ssl(cctx, pThis->ssl);
			} else {
				SSL_CONF_CTX_set_ssl_ctx(cctx, pThis->ctx);
			}

			do
			{
				pNextPos = index(pCurrentPos, '=');
				if (pNextPos != NULL) {
					while (	*pCurrentPos != '\0' &&
						(*pCurrentPos == ' ' || *pCurrentPos == '\t') )
						pCurrentPos++;
					pszCmd = strndup(pCurrentPos, pNextPos-pCurrentPos);
					pCurrentPos = pNextPos+1;
					pNextPos = index(pCurrentPos, '\n');
					pNextPos = (pNextPos == NULL ? index(pCurrentPos, ';') : pNextPos);
					pszValue = (pNextPos == NULL ?
							strdup(pCurrentPos) :
							strndup(pCurrentPos, pNextPos - pCurrentPos));
					pCurrentPos = (pNextPos == NULL ? NULL : pNextPos+1);

					/* Add SSL Conf Command */
					iConfErr = SSL_CONF_cmd(cctx, pszCmd, pszValue);
					if (iConfErr > 0) {
						pThis->pEngine->dbgprint((char*)"relpTcpSetSslConfCmd_ossl: "
							"Successfully added Command '%s':'%s'\n",
							pszCmd, pszValue);
						if(!strcmp(pszCmd, "CipherString")) {
							relpTcpSetGnuTLSPriString(pThis,pszValue);
							pThis->pEngine->dbgprint((char*)"relpTcpSetSslConfCmd_ossl: "
								"Copy Custom CipherString '%s' to GnuTLSPriString\n",
								pszValue);
						}
					}
					else {
						snprintf(errmsg, sizeof(errmsg),
							"Failed to added Command: %s:'%s' "
							"in relpTcpSetSslConfCmd_ossl with error '%d'",
							pszCmd, pszValue, iConfErr);
						callOnErr(pThis, errmsg, RELP_RET_ERR_TLS);
					}

					free(pszCmd);
					free(pszValue);
				} else {
					/* Abort further parsing */
					pCurrentPos = NULL;
				}
			}
			while (pCurrentPos != NULL);

			/* Finalize SSL Conf */
			iConfErr = SSL_CONF_CTX_finish(cctx);
			if (!iConfErr) {
				snprintf(errmsg, sizeof(errmsg),
					"Failed setting openssl command parameters: %s"
					"Open ssl error info may follow in next messages",
					tlsConfigCmd);
				callOnErr(pThis, errmsg, RELP_RET_ERR_TLS);
				relpTcpLastSSLErrorMsg(0, pThis, "relpTcpSetSslConfCmd_ossl");
			}
			/* The settings now live in the SSL object or context; the
			 * helper is needed no longer. It was leaked before, once per
			 * accepted connection (finder: enclave.ai). */
			SSL_CONF_CTX_free(cctx);
		}
#else
		snprintf(errmsg, sizeof(errmsg),
			"Warning: OpenSSL Version too old to set tlsConfigCmd ('%s')"
			"by SSL_CONF_cmd API.",
			tlsConfigCmd);
		callOnErr(pThis, errmsg, RELP_RET_ERR_TLS);
#endif
	}

#if OPENSSL_VERSION_NUMBER >= 0x10002000L && !defined(LIBRESSL_VERSION_NUMBER)
finalize_it:
#endif
	LEAVE_RELPFUNC;
}

static relpRetVal LIBRELP_ATTR_NONNULL()
relpTcpAcceptConnReqInitTLS_ossl(relpTcp_t *const pThis, relpSrv_t *const pSrv)
{
	BIO *client = NULL;
	ENTER_RELPFUNC;

	pThis->pEngine->dbgprint((char*)"relpTcpAcceptConnReqInitTLS_ossl: "
		"Accepting connection for [%p] ... \n", (void *)pThis);

	if(!(pThis->ssl = SSL_new(pSrv->pTcp->ctx))) {
		relpTcpLastSSLErrorMsg(0, pThis, "relpTcpAcceptConnReqInitTLS_ossl");
	}

	// Set SSL_MODE_AUTO_RETRY to SSL obj
	SSL_set_mode(pThis->ssl, SSL_MODE_AUTO_RETRY);

	// Copy Properties from Server TCP obj over
	pThis->authmode = pSrv->pTcp->authmode;
	pThis->pUsr = pSrv->pUsr;
	pThis->pristring = (pSrv->pTcp->pristring != NULL ? strdup(pSrv->pTcp->pristring) : NULL);
	pThis->tlsConfigCmd = (pSrv->pTcp->tlsConfigCmd != NULL ? strdup(pSrv->pTcp->tlsConfigCmd) : NULL);

	if(!isAnonAuth(pThis->pSrv->pTcp)) {
		CHKRet(relpTcpSslInitCerts(pThis, pThis->pSrv->ownCertFile, pThis->pSrv->privKey));
	} else
		pThis->authmode = eRelpAuthMode_None;

	/* Set TLS Options if configured */
	CHKRet(relpTcpSetSslConfCmd_ossl(pThis, pThis->tlsConfigCmd));

	/* Set TLS Priority Options */
	CHKRet(relpTcpTLSSetPrio(pThis));

	SSL_set_ex_data(pThis->ssl, 0, pThis);

	if (pThis->authmode != eRelpAuthMode_None) {
		pThis->pEngine->dbgprint((char*)"relpTcpAcceptConnReqInitTLS_ossl: enable certificate checking\n");
		/* Enable certificate valid checking */
		SSL_set_verify(pThis->ssl, SSL_VERIFY_PEER|SSL_VERIFY_FAIL_IF_NO_PEER_CERT, relpTcpVerifyCb_ossl);
		SSL_set_verify_depth(pThis->ssl, 4);
	} else {
		SSL_set_verify(pThis->ssl, SSL_VERIFY_NONE, relpTcpVerifyCb_ossl);
	}

	/*set Server state */
	pThis->sslState = osslServer;

	/* Create BIO from ptcp socket! */
	client = relpTcpNewSocketBio_ossl(pThis->sock);
	pThis->pEngine->dbgprint((char*)"relpTcpAcceptConnReqInitTLS_ossl: Init client BIO[%p] done\n", (void *)client);

	/* debug trace of BIO operations */
	BIO_set_callback_arg(client, (char *)pThis);
	RELP_BIO_SET_TRACE(client);

/* TODO: still needed? Set to NON blocking ! */
BIO_set_nbio( client, 1 );

	SSL_set_bio(pThis->ssl, client, client);
	SSL_set_accept_state(pThis->ssl); /* sets ssl to work in server mode. */

	pThis->bTLSActive = 1;

	/* We now do the handshake */
	CHKRet(relpTcpRtryHandshake(pThis));

finalize_it:
	/* Accept appears to be done here */
	pThis->pEngine->dbgprint((char*)"relpTcpAcceptConnReqInitTLS_ossl: END iRet = %d, "
		"pThis=[%p], pThis->rtryCall=%d\n",
		iRet, (void *) pThis, pThis->rtryOp);
	if(iRet != RELP_RET_OK) {
		if (pThis->ssl != NULL) {
			/* Client BIO is freed within SSL_free() */
			SSL_free(pThis->ssl);
			pThis->ssl = NULL;
		}
		pThis->bTLSActive = 0;
	}

	LEAVE_RELPFUNC;
}


/* Wrapper function for openssl lib client init */
static relpRetVal
relpTcpConnectTLSInit_ossl(relpTcp_t *const pThis)
{
	int sockflags;
	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Tcp);
	pThis->pEngine->dbgprint((char*)"relpTcpConnectTLSInit openssl\n");

	/* SSL Objects */
	BIO *conn = NULL;

	CHKRet(relpTcpClearNonBlocking(pThis));

	CHKRet(relpTcpInitTLS(pThis));

	/*if we reach this point we are in tls mode */
	pThis->pEngine->dbgprint((char*)"relpTcpConnectTLSInit: TLS Mode\n");

	/* The client role must be known before the configured TLS commands
	 * are applied below, as some of them are only valid for clients.
	 */
	pThis->sslState = osslClient;

	if(!(pThis->ssl = SSL_new(pThis->ctx))) {
		relpTcpLastSSLErrorMsg(0, pThis, "relpTcpConnectTLSInit");
		ABORT_FINALIZE(RELP_RET_IO_ERR);
	}

	// Set SSL_MODE_AUTO_RETRY to SSL obj
	SSL_set_mode(pThis->ssl, SSL_MODE_AUTO_RETRY);

	/* Load certificate data into SSL object */
	if(!isAnonAuth(pThis)) {
		pThis->pEngine->dbgprint((char*)"relpTcpConnectTLSInit: Init Client Certs \n");
		CHKRet(relpTcpSslInitCerts(pThis, pThis->ownCertFile, pThis->privKeyFile));
	} else
		pThis->authmode = eRelpAuthMode_None;

	/* Set TLS Options if configured */
	CHKRet(relpTcpSetSslConfCmd_ossl(pThis, pThis->tlsConfigCmd));

	/* Set TLS Priority Options */
	CHKRet(relpTcpTLSSetPrio(pThis));

	SSL_set_ex_data(pThis->ssl, 0, (void*)pThis);
	if(pThis->authmode == eRelpAuthMode_CertValid
	   || pThis->authmode == eRelpAuthMode_Name)
		SSL_set_verify(pThis->ssl, SSL_VERIFY_PEER, relpTcpVerifyCb_ossl);

	/* Create BIO from ptcp socket! */
	conn = relpTcpNewSocketBio_ossl(pThis->sock);
	pThis->pEngine->dbgprint((char*)"relpTcpConnectTLSInit: Init conn BIO[%p] done\n", (void *)conn);

	/* debug trace of BIO operations */
	BIO_set_callback_arg(conn, (char *)pThis);
	RELP_BIO_SET_TRACE(conn);

/* TODO: still needed? Set to NON blocking ! */
BIO_set_nbio( conn, 1 );

	SSL_set_bio(pThis->ssl, conn, conn);
	conn = NULL; /* SSL owns the BIO after SSL_set_bio() */
	SSL_set_connect_state(pThis->ssl); /*sets ssl to work in client mode.*/

	/* Perform the TLS handshake */
	pThis->pEngine->dbgprint((char*)"relpTcpConnectTLSInit: try handshake for [%p]\n", (void *)pThis);
	CHKRet(relpTcpRtryHandshake(pThis));

	/* set the socket to non-blocking IO (we do this on the recv() for non-TLS */
	if((sockflags = fcntl(pThis->sock, F_GETFL)) != -1) {
		sockflags |= O_NONBLOCK;
		/* SETFL could fail too, so get it caught by the subsequent
		 * error check.  */
		if(fcntl(pThis->sock, F_SETFL, sockflags) == -1) {
			callOnErr(pThis, (char*) "error setting socket to non-blocking",
				RELP_RET_ERR_TLS_SETUP);
			ABORT_FINALIZE(RELP_RET_ERR_TLS_SETUP);
		}
	}

finalize_it:
	/* Connect appears to be done here */
	pThis->pEngine->dbgprint((char*)"relpTcpConnectTLSInit: END iRet = %d, pThis=[%p], pNsd->rtryOp=%d\n",
		iRet, (void *) pThis, pThis->rtryOp);
	if(iRet != RELP_RET_OK)	{
		if(pThis->ssl != NULL) {
			/* SSL owns conn after SSL_set_bio(). */
			SSL_free(pThis->ssl);
			pThis->ssl = NULL;
		} else if(conn != NULL) {
			BIO_free(conn);
		}
		SSL_CTX_free(pThis->ctx);
		pThis->ctx = NULL;
	}
	LEAVE_RELPFUNC;
}

/* Wrapper function for openssl lib server init */
static relpRetVal LIBRELP_ATTR_NONNULL()
relpTcpLstnInitTLS_ossl(relpTcp_t *const pThis)
{
	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Tcp);

	CHKRet(relpTcpInitTLS(pThis));

	/* Set TLS Options if configured */
	CHKRet(relpTcpSetSslConfCmd_ossl(pThis, pThis->tlsConfigCmd));

	pThis->pEngine->dbgprint((char*)"relpTcpLstnInitTLS openssl init done \n");

finalize_it:
	if(iRet != RELP_RET_OK) {
		SSL_CTX_free(pThis->ctx);
		pThis->ctx = NULL;
	}
	LEAVE_RELPFUNC;
}

static void
relpTcpExitTLS_ossl(void)
{
	/* OpenSSL's process-wide state may still be used by another engine. */
}

RELP_DIAG_ALLOW_INT_TO_PTR_END



#elif defined(WITH_TLS) /* #ifdef ENABLE_TLS_OPENSSL*/
/* here follow stub functions to use when openssl is not enabled */

static int
relpTcpChkPeerName_ossl(LIBRELP_ATTR_UNUSED relpTcp_t *const pThis, LIBRELP_ATTR_UNUSED void *vcert)
{
	return RELP_RET_ERR_INTERNAL;
}

static relpRetVal LIBRELP_ATTR_NONNULL()
relpTcpGetRtryDirection_ossl(LIBRELP_ATTR_UNUSED relpTcp_t *const pThis)
{
	return RELP_RET_ERR_INTERNAL;
}

static relpRetVal LIBRELP_ATTR_NONNULL()
relpTcpRtryHandshake_ossl(LIBRELP_ATTR_UNUSED relpTcp_t *const pThis)
{
	return RELP_RET_ERR_INTERNAL;
}

static relpRetVal LIBRELP_ATTR_NONNULL()
relpTcpLstnInitTLS_ossl(LIBRELP_ATTR_UNUSED relpTcp_t *const pThis)
{
	return RELP_RET_ERR_INTERNAL;
}

static relpRetVal LIBRELP_ATTR_NONNULL()
relpTcpAcceptConnReqInitTLS_ossl(LIBRELP_ATTR_UNUSED relpTcp_t *const pThis, LIBRELP_ATTR_UNUSED relpSrv_t *const pSrv)
{
	return RELP_RET_ERR_INTERNAL;
}

static relpRetVal LIBRELP_ATTR_NONNULL()
relpTcpConnectTLSInit_ossl(LIBRELP_ATTR_UNUSED relpTcp_t *const pThis)
{
	return RELP_RET_ERR_INTERNAL;
}
#endif /* #ifdef ENABLE_TLS_OPENSSL */

/* Enable KEEPALIVE handling on the socket.  */
static void
EnableKeepAlive(const relpTcp_t *__restrict__ const pThis,
	const relpSrv_t *__restrict__ const pSrv,
	const int sock)
{
	int ret;
	int optval;
	socklen_t optlen;

	optval = 1;
	optlen = sizeof(optval);
	ret = setsockopt(sock, SOL_SOCKET, SO_KEEPALIVE, &optval, optlen);
	if(ret < 0) {
		pThis->pEngine->dbgprint((char*)"librelp: EnableKeepAlive socket call "
					"returns error %d\n", ret);
		goto done;
	}

#	if defined(TCP_KEEPCNT)
	if(pSrv->iKeepAliveProbes > 0) {
		optval = pSrv->iKeepAliveProbes;
		optlen = sizeof(optval);
		ret = setsockopt(sock, SOL_TCP, TCP_KEEPCNT, &optval, optlen);
	} else {
		ret = 0;
	}
#	else
	ret = -1;
#	endif
	if(ret < 0) {
		callOnErr(pThis, (char*) "librelp cannot set keepalive probes - ignored",
			  RELP_RET_WRN_NO_KEEPALIVE);
	}

#	if defined(TCP_KEEPCNT)
	if(pSrv->iKeepAliveTime > 0) {
		optval = pSrv->iKeepAliveTime;
		optlen = sizeof(optval);
		ret = setsockopt(sock, SOL_TCP, TCP_KEEPIDLE, &optval, optlen);
	} else {
		ret = 0;
	}
#	else
	ret = -1;
#	endif
	if(ret < 0) {
		callOnErr(pThis, (char*) "librelp cannot set keepalive time - ignored",
			  RELP_RET_WRN_NO_KEEPALIVE);
	}

#	if defined(TCP_KEEPCNT)
	if(pSrv->iKeepAliveIntvl > 0) {
		optval = pSrv->iKeepAliveIntvl;
		optlen = sizeof(optval);
		ret = setsockopt(sock, SOL_TCP, TCP_KEEPINTVL, &optval, optlen);
	} else {
		ret = 0;
	}
#	else
	ret = -1;
#	endif
	if(ret < 0) {
		callOnErr(pThis, (char*) "librelp cannot set keepalive intvl - ignored",
			  RELP_RET_WRN_NO_KEEPALIVE);
	}

	// pThis->pEngine->dbgprint((char*)"KEEPALIVE enabled for socket %d\n", sock);

done:
	return;
}

/* a portable way to put the current thread asleep. Note that
 * using the sleep() API family may result in the whole process
 * to be put asleep on some platforms.
 */
static void
doSleep(int iSeconds, const int iuSeconds)
{
	struct timeval tvSelectTimeout;
	tvSelectTimeout.tv_sec = iSeconds;
	tvSelectTimeout.tv_usec = iuSeconds; /* micro seconds */
	select(0, NULL, NULL, NULL, &tvSelectTimeout);
}

/* accept an incoming connection request, sock provides the socket on which we can
 * accept the new session.
 * If pAddrOut is NULL, the host name is resolved and TLS is set up right away.
 * Otherwise only the numeric address is stored, the peer address is returned
 * in *pAddrOut / *pAddrLen for a later, non-blocking reverse lookup, and the
 * caller must call relpTcpAcceptConnReqFinish() before the connection is used.
 * rgerhards, 2008-03-17
 */
static relpRetVal
relpTcpDoAcceptConnReq(relpTcp_t **ppThis, const int sock, relpSrv_t *const pSrv,
	struct sockaddr_storage *const pAddrOut, socklen_t *const pAddrLen)
{
	relpTcp_t *pThis = NULL;
	int sockflags;
	struct sockaddr_storage addr;
	socklen_t addrlen = sizeof(addr);
	int iNewSock = -1;
	relpEngine_t *pEngine = pSrv->pEngine;

	ENTER_RELPFUNC;
	assert(ppThis != NULL);

	iNewSock = accept(sock, (struct sockaddr*) &addr, &addrlen);
	if(iNewSock < 0) {
		char errStr[1024];
		_relpEngine_strerror_r(errno, errStr, sizeof(errStr));
		pSrv->pEngine->dbgprint((char*)"error during accept, sleeping 20ms: %s\n", errStr);
		doSleep(0, 20000);
		pSrv->pEngine->dbgprint((char*)"END SLEEP\n");
		ABORT_FINALIZE(RELP_RET_ACCEPT_ERR);
	}
	relpTcpSetCloexec(pEngine, iNewSock);

	/* construct our object so that we can use it... */
	CHKRet(relpTcpConstruct(&pThis, pEngine, RELP_SRV_CONN, pSrv));
	pThis->pUsr = pSrv->pUsr;

	if(pSrv->bKeepAlive)
		EnableKeepAlive(pThis, pSrv, iNewSock);

	/* TODO: obtain hostname, normalize (callback?), save it */
	CHKRet(relpTcpSetRemHost(pThis, (struct sockaddr*) &addr, pAddrOut == NULL));
	pThis->pEngine->dbgprint((char*)"remote host is '%s', ip '%s'\n", pThis->pRemHostName, pThis->pRemHostIP);

	/* set the new socket to non-blocking IO */
	if((sockflags = fcntl(iNewSock, F_GETFL)) != -1) {
		sockflags |= O_NONBLOCK;
		/* SETFL could fail too, so get it caught by the subsequent
		 * error check.
		 */
		sockflags = fcntl(iNewSock, F_SETFL, sockflags);
	}
	if(sockflags == -1) {
		pThis->pEngine->dbgprint((char*)"error %d setting fcntl(O_NONBLOCK) "
			"on relp socket %d", errno, iNewSock);
		ABORT_FINALIZE(RELP_RET_IO_ERR);
	}

	pThis->sock = iNewSock;
	iNewSock = -1; /* ownership transferred to pThis */
	if(pAddrOut == NULL) {
		CHKRet(relpTcpAcceptConnReqInitTLS(pThis, pSrv));
	} else {
		memcpy(pAddrOut, &addr, sizeof(addr));
		*pAddrLen = addrlen;
	}

	*ppThis = pThis;

finalize_it:
	if(iRet != RELP_RET_OK) {
		if(pThis != NULL)
			relpTcpDestruct(&pThis);
		if(iNewSock >= 0)
			close(iNewSock);
	}

	LEAVE_RELPFUNC;
}

relpRetVal
relpTcpAcceptConnReq(relpTcp_t **ppThis, const int sock, relpSrv_t *const pSrv)
{
	return relpTcpDoAcceptConnReq(ppThis, sock, pSrv, NULL, NULL);
}

/* accept a connection, but defer the reverse lookup and the TLS setup, see
 * relpTcpDoAcceptConnReq().
 */
relpRetVal
relpTcpAcceptConnReqDeferred(relpTcp_t **ppThis, const int sock, relpSrv_t *const pSrv,
	struct sockaddr_storage *const pAddr, socklen_t *const pAddrLen)
{
	assert(pAddr != NULL && pAddrLen != NULL);
	return relpTcpDoAcceptConnReq(ppThis, sock, pSrv, pAddr, pAddrLen);
}

/* complete a deferred accept: start TLS if it is enabled */
relpRetVal
relpTcpAcceptConnReqFinish(relpTcp_t *const pThis, relpSrv_t *const pSrv)
{
	return relpTcpAcceptConnReqInitTLS(pThis, pSrv);
}

#if defined(HAVE_GNUTLS_CERTIFICATE_SET_VERIFY_FUNCTION) || defined(ENABLE_TLS_OPENSSL)
/* check a peer against a wildcard entry. This is a more lengthy
 * operation.
 */
static void
relpTcpChkOnePeerWildcard(tcpPermittedPeerWildcardComp_t *pRoot,
	const char *peername,
	int *pbFoundPositiveMatch,
	relpEngine_t *const pEngine)
{
	tcpPermittedPeerWildcardComp_t *pWildcard;
	const char *pC;
	const char *pStart; /* start of current domain component */
	int iWildcard, iName; /* work indexes for backward comparisons */

	*pbFoundPositiveMatch = 0;
	pWildcard = pRoot;
	pC = peername;
	while(*pC != '\0') {
		if(pWildcard == NULL) {
			/* we have more domain components than we have wildcards --> no match */
			goto done;
		}
		pStart = pC;
		while(*pC != '\0' && *pC != '.') {
			++pC;
		}

		/* got the component, now do the match */
		switch(pWildcard->wildcardType) {
			case tcpPEER_WILDCARD_NONE:
				if(   pWildcard->lenDomainPart != pC - pStart
				   || strncmp((char*)pStart, (char*)pWildcard->pszDomainPart, pC - pStart)) {
					goto done;
				}
				break;
			case tcpPEER_WILDCARD_AT_START:
				/* we need to do the backwards-matching manually */
				if(pWildcard->lenDomainPart > pC - pStart) {
					goto done;
				}
				iName = (size_t) (pC - pStart) - pWildcard->lenDomainPart;
				iWildcard = 0;
				while(iWildcard < pWildcard->lenDomainPart) {
					if(pWildcard->pszDomainPart[iWildcard] != pStart[iName]) {
						goto done;
					}
					++iName;
					++iWildcard;
				}
				break;
			case tcpPEER_WILDCARD_AT_END:
				if(   pWildcard->lenDomainPart > pC - pStart
				   || strncmp((char*)pStart, (char*)pWildcard->pszDomainPart,
					pWildcard->lenDomainPart)) {
					goto done;
				}
				break;
			case tcpPEER_WILDCARD_MATCH_ALL:
				/* everything is OK, just continue */
				break;
			case tcpPEER_WILDCARD_EMPTY_COMPONENT:
				if(pC - pStart > 0) {
				   	/* if it is not empty, it is no match... */
					goto done;
				}
				break;
			default:assert(0); /* make sure we die when debugging */
				relpEngineCallOnGenericErr(pEngine,
					"librelp", RELP_RET_ERR_INTERNAL,
					"invalid wildcardType %d in %s:%d",
					pWildcard->wildcardType, __FILE__, __LINE__);
				break;
		}
		pWildcard =  pWildcard->pNext; /* we processed this entry */

		/* skip '.' if we had it and so prepare for next iteration */
		if(*pC == '.')
			++pC;
	}

	/* The peer name is used up. It matches if the pattern is used up, too,
	 * or if the only thing left is one empty component, which is what a
	 * pattern written with the trailing root dot ("example.com.") ends in.
	 */
	*pbFoundPositiveMatch = (pWildcard == NULL)
		|| (pWildcard->wildcardType == tcpPEER_WILDCARD_EMPTY_COMPONENT
		    && pWildcard->pNext == NULL);
done:	return;
}

/* Perform a match on ONE peer name obtained from the certificate. This name
 * is checked against the set of configured credentials. *pbFoundPositiveMatch is
 * set to 1 if the ID matches. *pbFoundPositiveMatch must have been initialized
 * to 0 by the caller (this is a performance enhancement as we expect to be
 * called multiple times).
 */
static void
relpTcpChkOnePeerName(relpTcp_t *const pThis, char *peername, int *pbFoundPositiveMatch)
{
	int i;

	/* stop at the first permitted peer entry that matches */
	for(i = 0 ; i < pThis->permittedPeers.nmemb && !*pbFoundPositiveMatch ; ++i) {
		pThis->pEngine->dbgprint((char*)"relpTcpChkOnePeerName: compare with "
			"permitted name '%s'\n", pThis->permittedPeers.peer[i].name);

		if(pThis->permittedPeers.peer[i].wildcardRoot == NULL) {
			/* simple string, only, no wildcards */
			*pbFoundPositiveMatch = !strcmp(peername, pThis->permittedPeers.peer[i].name);
		} else {
			relpTcpChkOnePeerWildcard(pThis->permittedPeers.peer[i].wildcardRoot,
			        peername, pbFoundPositiveMatch, pThis->pEngine);
		}
	}
}

/* helper to consistently add names to error message buffer.
 * Certificate names are peer-controlled. Control characters, DEL and the
 * backslash are written as \xHH so that a name cannot break the error
 * message (e.g. inject a fake log line) when the caller logs it. The debug
 * output shows the name in this escaped form, too; do not print it elsewhere.
 */
static int
relpTcpAddToCertNamesBuffer(relpTcp_t *const pThis,
	char *const buf,
	const size_t buflen,
	int *p_currIdx,
	const char *const certName)
{
	static const char prefix[] = "DNSname: ";
	static const char suffix[] = "; ";
	size_t idx;
	size_t i;
	assert(buf != NULL);
	assert(p_currIdx != NULL);
	assert(*p_currIdx >= 0 && (size_t) *p_currIdx < buflen);
	idx = (size_t) *p_currIdx;

	if(buflen - idx <= sizeof(prefix) - 1)
		goto too_long;
	memcpy(buf + idx, prefix, sizeof(prefix) - 1);
	idx += sizeof(prefix) - 1;
	for(i = 0 ; certName[i] != '\0' ; ++i) {
		const unsigned char c = (unsigned char) certName[i];
		if(c < 0x20 || c == 0x7f || c == '\\') {
			if(buflen - idx <= 4)
				goto too_long;
			snprintf(buf + idx, 5, "\\x%02x", c);
			idx += 4;
		} else {
			if(buflen - idx <= 1)
				goto too_long;
			buf[idx++] = (char) c;
		}
	}
	if(buflen - idx <= sizeof(suffix) - 1)
		goto too_long;
	memcpy(buf + idx, suffix, sizeof(suffix) - 1);
	idx += sizeof(suffix) - 1;
	buf[idx] = '\0';
	pThis->pEngine->dbgprint((char*)"relpTcpAddToCertNamesBuffer: checking %s\n",
		buf + *p_currIdx);
	*p_currIdx = (int) idx;
	return 0;

too_long:
	buf[*p_currIdx] = '\0';
	callOnAuthErr(pThis, "", "certificate validation failed, names "
		"inside certificate are way too long (> 32KiB)",
		RELP_RET_AUTH_CERT_INVL);
	return RELP_RET_PARAM_ERROR;
}
#endif /* defined(HAVE_GNUTLS_CERTIFICATE_SET_VERIFY_FUNCTION) || defined(ENABLE_TLS_OPENSSL) */


#if defined(ENABLE_TLS)
#ifdef HAVE_GNUTLS_CERTIFICATE_SET_VERIFY_FUNCTION
static const char *
relpTcpFingerprintPinAt(const void *const context, const size_t index)
{
	const tcpPermittedPeers_t *const peers = context;
	if(peers == NULL || peers->nmemb < 0 || index >= (size_t) peers->nmemb ||
	   peers->peer == NULL)
		return NULL;
	return peers->peer[index].name;
}

/* Check the peer's ID in fingerprint auth mode. */
static int
relpTcpChkPeerFingerprint(relpTcp_t *const pThis, gnutls_x509_crt_t cert)
{
	char peerFingerprint[RELP_GNUTLS_FINGERPRINT_AUTHINFO_SIZE];
	int gnuRet = GNUTLS_E_SUCCESS;
	size_t pinCount = pThis->permittedPeers.nmemb > 0 ?
		(size_t) pThis->permittedPeers.nmemb : 0;
	const relpGnuTLSFingerprintResult_t result = relpGnuTLSFingerprintCheck(cert,
		pinCount, relpTcpFingerprintPinAt, &pThis->permittedPeers,
		peerFingerprint, sizeof(peerFingerprint), &gnuRet);
	const char *authInfo = peerFingerprint;
	const char *failureReason;

	if(result == RELP_GNUTLS_FINGERPRINT_ERROR) {
		chkGnutlsCode(pThis, "Failed to obtain fingerprint from certificate",
			RELP_RET_ERR_TLS, gnuRet);
		authInfo = "GnuTLS certificate fingerprint unavailable";
		failureReason = "unable to compute certificate fingerprint";
	} else if(result == RELP_GNUTLS_FINGERPRINT_INVALID_ARGUMENT) {
		pThis->pEngine->dbgprint((char*)"GnuTLS fingerprint check called with invalid arguments\n");
		authInfo = "GnuTLS fingerprint policy";
		failureReason = "GnuTLS fingerprint policy check unavailable";
	} else {
		failureReason = "non-permitted fingerprint";
	}
	if(result != RELP_GNUTLS_FINGERPRINT_MATCH) {
		pThis->pEngine->dbgprint((char*)"GnuTLS fingerprint authentication rejected, "
			"peer fingerprint '%s'\n", authInfo);
		callOnAuthErr(pThis, authInfo, failureReason, RELP_RET_AUTH_ERR_FP);
		return GNUTLS_E_CERTIFICATE_ERROR;
	}
	return GNUTLS_E_SUCCESS;
}
#endif /* HAVE_GNUTLS_CERTIFICATE_SET_VERIFY_FUNCTION */


#if defined(HAVE_GNUTLS_CERTIFICATE_SET_VERIFY_FUNCTION)
/* Obtain the common name (CN) of the GnuTLS certificate subject. The CN is
 * read from the CN attribute itself (by OID), never by searching the printed
 * DN, so text like "CN=x" inside another attribute (O, OU, ...) is not
 * mistaken for the CN. Returns 0 on success, 1 if there is no CN, 2 if the
 * CN is not usable as a name (too long, embedded NUL) and 3 if the subject
 * carries more than one CN (ambiguous identity).
 */
static int
relpTcpGetCNFromCert(relpTcp_t *const pThis, gnutls_x509_crt_t cert, char *namebuf, const size_t lenNamebuf)
{
	int gnuRet;
	size_t size;
	char second[8];

	size = lenNamebuf;
	gnuRet = gnutls_x509_crt_get_dn_by_oid(cert, GNUTLS_OID_X520_COMMON_NAME, 0, 0,
		namebuf, &size);
	if(gnuRet == GNUTLS_E_REQUESTED_DATA_NOT_AVAILABLE)
		return 1;
	if(gnuRet == GNUTLS_E_SHORT_MEMORY_BUFFER)
		return 2;
	if(chkGnutlsCode(pThis, "Failed to obtain CN from certificate", RELP_RET_ERR_TLS, gnuRet))
		return 2;
	if(size == 0 || size >= lenNamebuf || memchr(namebuf, '\0', size) != NULL)
		return 2;
	namebuf[size] = '\0';

	size = sizeof(second);
	gnuRet = gnutls_x509_crt_get_dn_by_oid(cert, GNUTLS_OID_X520_COMMON_NAME, 1, 0,
		second, &size);
	if(gnuRet != GNUTLS_E_REQUESTED_DATA_NOT_AVAILABLE)
		return 3;
	return 0;
}


/* Check the peer's ID in name auth mode. */
static int
relpTcpChkPeerName_gtls(relpTcp_t *const pThis, void *vcert)
{
	int ret;
	unsigned int status = 0;
	char cnBuf[1024]; /* this is sufficient for the DNSNAME... */
	char szAltName[1024]; /* this is sufficient for the DNSNAME... */
	int iAltName;
	char allNames[32*1024]; /* for error-reporting */
	int iAllNames;
	int r;
	size_t szAltNameLen;
	int bFoundPositiveMatch;
	int gnuRet;
	gnutls_x509_crt_t cert = (gnutls_x509_crt_t) vcert;
	ENTER_RELPFUNC;

	ret = gnutls_certificate_verify_peers2(pThis->session, &status);
	if(ret < 0) {
		callOnAuthErr(pThis, "", "certificate validation failed",
			RELP_RET_AUTH_CERT_INVL);
		ABORT_FINALIZE(GNUTLS_E_CERTIFICATE_ERROR);
	}
	if(status != 0) { /* Certificate is not trusted */
		callOnAuthErr(pThis, "", "certificate validation failed",
			RELP_RET_AUTH_CERT_INVL);
		ABORT_FINALIZE(GNUTLS_E_CERTIFICATE_ERROR);
	}

	bFoundPositiveMatch = 0;
	iAllNames = 0;
	allNames[0] = '\0';

	/* first search through the dNSName subject alt names */
	for(iAltName = 0 ; !bFoundPositiveMatch ; ++iAltName) {
		szAltNameLen = sizeof(szAltName);
		gnuRet = gnutls_x509_crt_get_subject_alt_name(cert, iAltName,
				szAltName, &szAltNameLen, NULL);
		if(gnuRet == GNUTLS_E_REQUESTED_DATA_NOT_AVAILABLE)
			break; /* no more names */
		if(gnuRet == GNUTLS_E_X509_UNKNOWN_SAN)
			continue; /* name type we do not know - cannot be a dNSName */
		if(gnuRet < 0) {
			/* includes GNUTLS_E_SHORT_MEMORY_BUFFER: an overlong name must
			 * neither be truncated nor hide the names behind it */
			callOnAuthErr(pThis, allNames, "certificate has an unreadable or "
				"too long subject alt name", RELP_RET_AUTH_CERT_INVL);
			ABORT_FINALIZE(GNUTLS_E_CERTIFICATE_ERROR);
		}
		if(gnuRet != GNUTLS_SAN_DNSNAME)
			continue;
		if(szAltNameLen == 0 || szAltNameLen >= sizeof(szAltName)
		   || memchr(szAltName, '\0', szAltNameLen) != NULL) {
			callOnAuthErr(pThis, allNames, "certificate has an invalid DNS "
				"name (empty, too long or embedded NUL)", RELP_RET_AUTH_CERT_INVL);
			ABORT_FINALIZE(GNUTLS_E_CERTIFICATE_ERROR);
		}
		szAltName[szAltNameLen] = '\0';
		if (relpTcpAddToCertNamesBuffer(pThis, allNames, sizeof(allNames),
				&iAllNames, szAltName) != 0) {
			ABORT_FINALIZE(GNUTLS_E_CERTIFICATE_ERROR);
		}
		relpTcpChkOnePeerName(pThis, szAltName, &bFoundPositiveMatch);
		/* do NOT stop on a non-match, there may be multiple dNSName's! */
	}

	if(!bFoundPositiveMatch) {
		/* if we did not succeed so far, we try the CN of the subject... */
		if((r = relpTcpGetCNFromCert(pThis, cert, cnBuf, sizeof(cnBuf))) == 0) {
			if (relpTcpAddToCertNamesBuffer(pThis, allNames, sizeof(allNames), &iAllNames, cnBuf)) {
				ABORT_FINALIZE(GNUTLS_E_CERTIFICATE_ERROR);
			}
			relpTcpChkOnePeerName(pThis, cnBuf, &bFoundPositiveMatch);
		} else {
			pThis->pEngine->dbgprint((char*)"relpTcpChkPeerName_gtls: no usable CN (%d), "
				"not checking it\n", r);
		}
	}

	if(!bFoundPositiveMatch) {
		callOnAuthErr(pThis, allNames, "no permited name found", RELP_RET_AUTH_ERR_NAME);
		ABORT_FINALIZE(GNUTLS_E_CERTIFICATE_ERROR);
	}
finalize_it:

	LEAVE_RELPFUNC;
}

/* Check that the peer certificate chains to a trusted CA. */
static int
relpTcpChkPeerCertValid_gtls(relpTcp_t *const pThis)
{
	int ret;
	unsigned int status = 0;

	ret = gnutls_certificate_verify_peers2(pThis->session, &status);
	if(ret < 0) {
		callOnAuthErr(pThis, "", "certificate validation failed",
			RELP_RET_AUTH_CERT_INVL);
		return GNUTLS_E_CERTIFICATE_ERROR;
	}
	if(status != 0) { /* Certificate is not trusted */
		callOnAuthErr(pThis, "", "certificate validation failed",
			RELP_RET_AUTH_CERT_INVL);
		return GNUTLS_E_CERTIFICATE_ERROR;
	}

	return 0;
}

/* This function will verify the peer's certificate, and check
 * if the hostname matches, as well as the activation, expiration dates.
 */
static int
relpTcpVerifyCertificateCallback(gnutls_session_t session)
{
	int r = 0;
	const gnutls_datum_t *cert_list;
	unsigned int list_size = 0;
	gnutls_x509_crt_t cert;
	int bMustDeinitCert = 0;

	relpTcp_t *const pThis = (relpTcp_t*) gnutls_session_get_ptr(session);

	/* This function only works for X.509 certificates.  */
	if(gnutls_certificate_type_get(session) != GNUTLS_CRT_X509) {
		r = GNUTLS_E_CERTIFICATE_ERROR; goto done;
	}

	cert_list = gnutls_certificate_get_peers(pThis->session, &list_size);

	if(list_size < 1) {
		callOnAuthErr(pThis, "", "peer did not provide a certificate",
			      RELP_RET_AUTH_NO_CERT);
		r = GNUTLS_E_CERTIFICATE_ERROR; goto done;
	}

	/* If we reach this point, we have at least one valid certificate.
	 * We always use only the first certificate. As of GnuTLS documentation, the
	 * first certificate always contains the remote peer's own certificate. All other
	 * certificates are issuer's certificates (up the chain). We are only interested
	 * in the first certificate, which is our peer. -- rgerhards, 2008-05-08
	 */
	gnutls_x509_crt_init(&cert);
	bMustDeinitCert = 1; /* indicate cert is initialized and must be freed on exit */
	r = gnutls_x509_crt_import(cert, &cert_list[0], GNUTLS_X509_FMT_DER);
	if(chkGnutlsCode(pThis, "Failed to import peer certificate", RELP_RET_AUTH_CERT_INVL, r)) {
		callOnAuthErr(pThis, "", "certificate validation failed",
			RELP_RET_AUTH_CERT_INVL);
		r = GNUTLS_E_CERTIFICATE_ERROR; goto done;
	}
	if(pThis->authmode == eRelpAuthMode_Fingerprint) {
		r = relpTcpChkPeerFingerprint(pThis, cert);
	} else if(pThis->authmode == eRelpAuthMode_Name) {
		r = relpTcpChkPeerName(pThis, (void*)cert);
	} else if(pThis->authmode == eRelpAuthMode_CertValid) {
		r = relpTcpChkPeerCertValid_gtls(pThis);
	} else {
		r = GNUTLS_E_CERTIFICATE_ERROR;
	}

	if(r != 0) goto done;

	/* notify gnutls to continue handshake normally */
	r = 0;

done:
	if(bMustDeinitCert)
		gnutls_x509_crt_deinit(cert);
	return r;
}
#endif /* #ifdef HAVE_GNUTLS_CERTIFICATE_SET_VERIFY_FUNCTION */

#if 0 /* enable if needed for debugging */
static void logFunction(int level, const char *msg)
{
	fprintf(stdout, "DDDD: GnuTLS log msg, level %d: %s", level, msg);
	fflush(stdout);
}
#endif

/* initialize the listener for TLS use */
static relpRetVal LIBRELP_ATTR_NONNULL()
relpTcpLstnInitTLS_gtls(relpTcp_t *const pThis)
{
	int r;
	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Tcp);

	gnutls_global_init();
	/* uncomment for (very intense) debug help
	 * gnutls_global_set_log_function(logFunction);
	 * gnutls_global_set_log_level(10); // 0 (no) to 9 (most), 10 everything
	 */

	if(isAnonAuth(pThis)) {
		r = gnutls_dh_params_init(&pThis->dh_params);
		if(chkGnutlsCode(pThis, "Failed to initialize dh_params", RELP_RET_ERR_TLS_SETUP, r)) {
			ABORT_FINALIZE(RELP_RET_ERR_TLS_SETUP);
		}
		r = gnutls_dh_params_generate2(pThis->dh_params, pThis->dhBits);
		if(chkGnutlsCode(pThis, "Failed to generate dh_params", RELP_RET_ERR_TLS_SETUP, r)) {
			ABORT_FINALIZE(RELP_RET_ERR_TLS_SETUP);
		}
		r = gnutls_anon_allocate_server_credentials(&pThis->anoncredSrv);
		if(chkGnutlsCode(pThis, "Failed to allocate server credentials", RELP_RET_ERR_TLS_SETUP, r)) {
			ABORT_FINALIZE(RELP_RET_ERR_TLS_SETUP);
		}
		gnutls_anon_set_server_dh_params(pThis->anoncredSrv, pThis->dh_params);
	} else {
#		ifdef HAVE_GNUTLS_CERTIFICATE_SET_VERIFY_FUNCTION
		r = gnutls_certificate_allocate_credentials(&pThis->xcred);
		if(chkGnutlsCode(pThis, "Failed to allocate certificate credentials", RELP_RET_ERR_TLS_SETUP, r)) {
			ABORT_FINALIZE(RELP_RET_ERR_TLS_SETUP);
		}
		if(pThis->caCertFile != NULL) {
			r = gnutls_certificate_set_x509_trust_file(pThis->xcred,
				pThis->caCertFile, GNUTLS_X509_FMT_PEM);
			if(r < 0) {
				chkGnutlsCode(pThis, "Failed to set certificate trust files",
								RELP_RET_ERR_TLS_SETUP, r);
				ABORT_FINALIZE(RELP_RET_ERR_TLS_SETUP);
			}
			pThis->pEngine->dbgprint((char*)"librelp: obtained %d certificates from %s\n",
				r, pThis->caCertFile);
		}
		r = gnutls_certificate_set_x509_key_file (pThis->xcred,
			pThis->ownCertFile, pThis->privKeyFile, GNUTLS_X509_FMT_PEM);
		if(chkGnutlsCode(pThis, "Failed to set certificate key files", RELP_RET_ERR_TLS_SETUP, r)) {
			ABORT_FINALIZE(RELP_RET_ERR_TLS_SETUP);
		}
		if(pThis->authmode == eRelpAuthMode_None)
			pThis->authmode = eRelpAuthMode_Fingerprint;
		gnutls_certificate_set_verify_function(pThis->xcred, relpTcpVerifyCertificateCallback);
#		else /* #ifdef HAVE_GNUTLS_CERTIFICATE_SET_VERIFY_FUNCTION   */
		ABORT_FINALIZE(RELP_RET_ERR_NO_TLS_AUTH);
#		endif /* #ifdef HAVE_GNUTLS_CERTIFICATE_SET_VERIFY_FUNCTION   */
	}
finalize_it:
	LEAVE_RELPFUNC;
}
#elif defined(WITH_TLS) /* #ifdef ENABLE_TLS */
static relpRetVal LIBRELP_ATTR_NONNULL()
relpTcpLstnInitTLS_gtls(LIBRELP_ATTR_UNUSED relpTcp_t *const pThis)
{
	return RELP_RET_ERR_INTERNAL;
}
#endif /* defined(ENABLE_TLS)*/


#if defined(WITH_TLS)
/* add a wildcard entry to this permitted peer. Entries are always
 * added at the tail of the list. pszStr and lenStr identify the wildcard
 * entry to be added. Note that the string is NOT \0 terminated, so
 * we must rely on lenStr for when it is finished.
 * rgerhards, 2008-05-27
 */
static relpRetVal
AddPermittedPeerWildcard(tcpPermittedPeerEntry_t *pEtry, char* pszStr, const int lenStr)
{
	tcpPermittedPeerWildcardComp_t *pNew = NULL;
	int iSrc;
	int iDst;
	ENTER_RELPFUNC;

	if((pNew = calloc(1, sizeof(tcpPermittedPeerWildcardComp_t))) == NULL) {
		ABORT_FINALIZE(RELP_RET_OUT_OF_MEMORY);
	}

	if(lenStr == 0) {
		pNew->wildcardType = tcpPEER_WILDCARD_EMPTY_COMPONENT;
		FINALIZE;
	} else {
		/* alloc memory for the domain component. We may waste a byte or
		 * two, but that's ok.
		 */
		if((pNew->pszDomainPart = malloc(lenStr +1 )) == NULL) {
			ABORT_FINALIZE(RELP_RET_OUT_OF_MEMORY);
		}
	}

	if(pszStr[0] == '*') {
		pNew->wildcardType = tcpPEER_WILDCARD_AT_START;
		iSrc = 1; /* skip '*' */
	} else {
		iSrc = 0;
	}

	for(iDst = 0 ; iSrc < lenStr && pszStr[iSrc] != '*' ; ++iSrc, ++iDst)  {
		pNew->pszDomainPart[iDst] = pszStr[iSrc];
	}

	if(iSrc < lenStr) {
		if(iSrc + 1 == lenStr && pszStr[iSrc] == '*') {
			if(pNew->wildcardType == tcpPEER_WILDCARD_AT_START) {
				ABORT_FINALIZE(RELP_RET_INVLD_WILDCARD);
			} else {
				pNew->wildcardType = tcpPEER_WILDCARD_AT_END;
			}
		} else {
			/* we have an invalid wildcard, something follows the asterisk! */
			ABORT_FINALIZE(RELP_RET_INVLD_WILDCARD);
		}
	}

	if(lenStr == 1 && pNew->wildcardType == tcpPEER_WILDCARD_AT_START) {
		pNew->wildcardType = tcpPEER_WILDCARD_MATCH_ALL;
	}

	/* if we reach this point, we had a valid wildcard. We now need to
	 * properly terminate the domain component string.
	 */
	pNew->pszDomainPart[iDst] = '\0';
	pNew->lenDomainPart = (int16_t) strlen((char*)pNew->pszDomainPart);

finalize_it:
	if(iRet != RELP_RET_OK) {
		if(pNew != NULL) {
			if(pNew->pszDomainPart != NULL)
				free(pNew->pszDomainPart);
			free(pNew);
		}
	} else {
		/* add the element to linked list */
		if(pEtry->wildcardRoot == NULL) {
			pEtry->wildcardRoot = pNew;
			pEtry->wildcardLast = pNew;
		} else {
			pEtry->wildcardLast->pNext = pNew;
		}
		pEtry->wildcardLast = pNew;
	}
	LEAVE_RELPFUNC;
}

#endif /* #if defined(WITH_TLS) */

#if  defined(WITH_TLS)
/* Compile a wildcard - must not yet be compiled */
static relpRetVal
relpTcpPermittedPeerWildcardCompile(tcpPermittedPeerEntry_t *pEtry)
{
	char *pC;
	char *pStart;
	ENTER_RELPFUNC;

	/* first check if we have a wildcard */
	for(pC = pEtry->name ; *pC != '\0' && *pC != '*' ; ++pC)
		/*EMPTY, just skip*/;

	if(*pC == '\0') { /* no wildcard found, we are done */
		FINALIZE;
	}

	/* if we reach this point, the string contains wildcards. So let's
	 * compile the structure. To do so, we must parse from dot to dot
	 * and create a wildcard entry for each domain component we find.
	 * We must also flag problems if we have an asterisk in the middle
	 * of the text (it is supported at the start or end only).
	 */
	pC = pEtry->name;
	while(*pC) {
		pStart = pC;
		/* find end of domain component */
		for( ; *pC != '\0' && *pC != '.' ; ++pC)
			/*EMPTY, just skip*/;
		CHKRet(AddPermittedPeerWildcard(pEtry, pStart, pC - pStart));
		/* now check if we have an empty component at end of string */
		if(*pC == '.' && *(pC + 1) == '\0') {
			/* pStart is a dummy, it is not used if length is 0 */
			CHKRet(AddPermittedPeerWildcard(pEtry, pStart, 0));
		}
		if(*pC != '\0')
			++pC;
	}

finalize_it:
	LEAVE_RELPFUNC;
}

#endif /*  defined(WITH_TLS) */


/* Resolve the local endpoint(s) a listener binds to. The service must
 * be given; a NULL node selects the wildcard address of every enabled
 * family. On success the caller owns *pList and frees it with
 * freeaddrinfo().
 */
static relpRetVal LIBRELP_ATTR_NONNULL(1, 2, 5)
relpTcpResolveListenEndpoints(relpTcp_t *const pThis, const char *const service,
	const char *const node, const int family, struct addrinfo **const pList)
{
	struct addrinfo want;
	ENTER_RELPFUNC;

	memset(&want, 0, sizeof(want));
	want.ai_family = family;
	want.ai_socktype = SOCK_STREAM;
	want.ai_flags = AI_PASSIVE;
	const int gaiRet = getaddrinfo(node, service, &want, pList);
	if(gaiRet != 0) {
		pThis->pEngine->dbgprint((char*)"error %d querying port '%s'\n", gaiRet, service);
		*pList = NULL;
		ABORT_FINALIZE(RELP_RET_INVALID_PORT);
	}

finalize_it:
	LEAVE_RELPFUNC;
}

/* Open the listen socket(s) of a server.
 * pLstnPort names the port or service and must not be NULL.
 * pLstnAddr names the local address to bind; NULL means all local
 * addresses. ai_family restricts the address family (AF_UNSPEC for any).
 */
relpRetVal
relpTcpLstnInit(relpTcp_t *const pThis, unsigned char *pLstnPort, unsigned char *pLstnAddr, int ai_family)
{
	struct addrinfo *res = NULL, *r;
	int maxs, *s, on = 1;
	int sockflags;
	unsigned char *pLstnPt;

	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Tcp);

	pLstnPt = pLstnPort;
	assert(pLstnPt != NULL);

	pThis->pEngine->dbgprint((char*)"creating relp tcp listen socket on port %s\n", pLstnPt);

	CHKRet(relpTcpResolveListenEndpoints(pThis, (const char *) pLstnPt, (const char *) pLstnAddr,
		ai_family, &res));

	/* Count max number of sockets we may open */
	for(maxs = 0, r = res; r != NULL ; r = r->ai_next, maxs++)
		/* EMPTY */;
	pThis->socks = malloc((maxs+1) * sizeof(int));
	if (pThis->socks == NULL) {
		pThis->pEngine->dbgprint((char*)"couldn't allocate memory for TCP listen sockets, "
			"suspending RELP message reception.\n");
		ABORT_FINALIZE(RELP_RET_OUT_OF_MEMORY);
	}

	*pThis->socks = 0;   /* num of sockets counter at start of array */
	s = pThis->socks + 1;
	for(r = res; r != NULL ; r = r->ai_next) {
		*s = socket(r->ai_family, r->ai_socktype, r->ai_protocol);
		if (*s < 0) {
			if(!(r->ai_family == PF_INET6 && errno == EAFNOSUPPORT))
				pThis->pEngine->dbgprint((char*)"creating relp tcp listen socket\n");
				/* it is debatable if PF_INET with EAFNOSUPPORT should
				 * also be ignored...
				 */
			continue;
		}
		relpTcpSetCloexec(pThis->pEngine, *s);

#ifdef IPV6_V6ONLY
		if (r->ai_family == AF_INET6) {
			int iOn = 1;
			if (setsockopt(*s, IPPROTO_IPV6, IPV6_V6ONLY,
				(char *)&iOn, sizeof (iOn)) < 0) {
				close(*s);
				*s = -1;
				continue;
			}
		}
#endif
		if(setsockopt(*s, SOL_SOCKET, SO_REUSEADDR, (char *) &on, sizeof(on)) < 0 ) {
			pThis->pEngine->dbgprint((char*)"error %d setting relp/tcp socket option\n", errno);
			close(*s);
			*s = -1;
			continue;
		}

		/* We use non-blocking IO! */
		if((sockflags = fcntl(*s, F_GETFL)) != -1) {
			sockflags |= O_NONBLOCK;
			/* SETFL could fail too, so get it caught by the subsequent
			 * error check.
			 */
			sockflags = fcntl(*s, F_SETFL, sockflags);
		}
		if(sockflags == -1) {
			pThis->pEngine->dbgprint((char*)"error %d setting fcntl(O_NONBLOCK) on relp socket\n", errno);
			close(*s);
			*s = -1;
			continue;
		}

	        if( (bind(*s, r->ai_addr, r->ai_addrlen) < 0)
#ifndef IPV6_V6ONLY
		     && (errno != EADDRINUSE)
#endif
	           ) {
			char msgbuf[4096];
			snprintf(msgbuf, sizeof(msgbuf), "error while binding relp tcp socket "
				 "on port '%s'", pLstnPort);
			msgbuf[sizeof(msgbuf)-1] = '\0';
			callOnErr(pThis, msgbuf, errno);
			close(*s);
			*s = -1;
			continue;
		}

		CHKRet(relpTcpLstnInitTLS(pThis));

		if(listen(*s,pThis->iSessMax / 10 + 5) < 0) {
			/* If the listen fails, it most probably fails because we ask
			 * for a too-large backlog. So in this case we first set back
			 * to a fixed, reasonable, limit that should work. Only if
			 * that fails, too, we give up.
			 */
			pThis->pEngine->dbgprint((char*)"listen with a backlog of %d failed - "
				"retrying with default of 32.\n", pThis->iSessMax / 10 + 5);
			if(listen(*s, 32) < 0) {
				pThis->pEngine->dbgprint((char*)"relp listen error %d, suspending\n", errno);
	                	close(*s);
				*s = -1;
				continue;
			}
		}

		(*pThis->socks)++;
		s++;
	}

	if(*pThis->socks != maxs)
		pThis->pEngine->dbgprint((char*)"We could initialize %d RELP TCP listen sockets out of %d we received "
		 	"- this may or may not be an error indication.\n", *pThis->socks, maxs);

	if(*pThis->socks == 0) {
		pThis->pEngine->dbgprint((char*)"No RELP TCP listen socket could successfully be initialized, "
			 "message reception via RELP disabled.\n");
		/* free(pThis->socks);
		*	DONE IN relpTcpDestruct!
		*/
		ABORT_FINALIZE(RELP_RET_COULD_NOT_BIND);
	}

finalize_it:
	if(res != NULL)
		freeaddrinfo(res);

	LEAVE_RELPFUNC;
}

/* -- first TLS-lib specific versions -- */
#if  defined(ENABLE_TLS)
static relpRetVal LIBRELP_ATTR_NONNULL()
relpTcpRcv_gtls(relpTcp_t *const pThis, relpOctet_t *const pRcvBuf, ssize_t *const pLenBuf)
{
	ENTER_RELPFUNC;
	int lenRcvd;
	RELPOBJ_assert(pThis, Tcp);

	lenRcvd = gnutls_record_recv(pThis->session, pRcvBuf, *pLenBuf);
	if(lenRcvd > 0) {
		*pLenBuf = lenRcvd;
		pThis->pEngine->dbgprint((char*)"relpTcpRcv_gtls: gnutls_record_recv SUCCESS len %d\n", lenRcvd);
	} else {
		*pLenBuf = -1;
		if(lenRcvd == GNUTLS_E_INTERRUPTED || lenRcvd == GNUTLS_E_AGAIN) {
			pThis->pEngine->dbgprint((char*)"relpTcpRcv_gtls: gnutls_record_recv must be retried %d\n", lenRcvd);
			pThis->rtryOp = relpTCP_RETRY_recv;
		} else {
			pThis->rtryOp = relpTCP_RETRY_none;
			chkGnutlsCode(pThis, "TLS record reception failed", RELP_RET_IO_ERR, lenRcvd);
			ABORT_FINALIZE(RELP_RET_IO_ERR);
		}
	}

finalize_it:
	LEAVE_RELPFUNC;
}
#else
static relpRetVal LIBRELP_ATTR_NONNULL()
relpTcpRcv_gtls(LIBRELP_ATTR_UNUSED relpTcp_t *const pThis, LIBRELP_ATTR_UNUSED relpOctet_t *const pRcvBuf,
	LIBRELP_ATTR_UNUSED ssize_t *const pLenBuf)
{
	return RELP_RET_ERR_INTERNAL;
}
#endif  /* defined(ENABLE_TLS) */
#if  defined(ENABLE_TLS_OPENSSL)
static relpRetVal LIBRELP_ATTR_NONNULL()
relpTcpRcv_ossl(relpTcp_t *const pThis, relpOctet_t *const pRcvBuf, ssize_t *const pLenBuf)
{
	ENTER_RELPFUNC;
	int lenRcvd;
	RELPOBJ_assert(pThis, Tcp);

	lenRcvd = SSL_read(pThis->ssl, pRcvBuf, *pLenBuf);
	if(lenRcvd > 0) {
		pThis->rtryOp = relpTCP_RETRY_none;
		pThis->pEngine->dbgprint((char*)"relpTcpRcv_ossl: SSL_read SUCCESS len %d\n", lenRcvd);
		pThis->rtryOp = relpTCP_RETRY_none;
		pThis->rtryOsslErr = SSL_ERROR_NONE;
		*pLenBuf = lenRcvd;
	} else {
		*pLenBuf = -1;
		int err = SSL_get_error(pThis->ssl, lenRcvd);
		if(	err == SSL_ERROR_ZERO_RETURN ) {
			pThis->pEngine->dbgprint((char*)"relpTcpRcv_ossl: SSL_ERROR_ZERO_RETURN received, "
				"connection may closed already\n");
			pThis->rtryOp = relpTCP_RETRY_none;
			ABORT_FINALIZE(RELP_RET_IO_ERR);
		} else if(err != SSL_ERROR_WANT_READ &&
			err != SSL_ERROR_WANT_WRITE) {
			/* Output error and abort */
			relpTcpLastSSLErrorMsg(lenRcvd, pThis, "relpTcpRcv_ossl");
			pThis->rtryOp = relpTCP_RETRY_none;
			ABORT_FINALIZE(RELP_RET_IO_ERR);
		} else {
			pThis->pEngine->dbgprint((char*)"relpTcpRcv_ossl: SSL_get_error = %d, setting RETRY \n", err);
			pThis->rtryOp =  relpTCP_RETRY_recv;
			pThis->rtryOsslErr = err; /* Store SSL ErrorCode into*/
		}
	}

finalize_it:
	LEAVE_RELPFUNC;
}
#else
static relpRetVal LIBRELP_ATTR_NONNULL()
relpTcpRcv_ossl(LIBRELP_ATTR_UNUSED relpTcp_t *const pThis, LIBRELP_ATTR_UNUSED relpOctet_t *const pRcvBuf,
	LIBRELP_ATTR_UNUSED ssize_t *const pLenBuf)
{
	return RELP_RET_ERR_INTERNAL;
}
#endif  /* defined(ENABLE_TLS_OPENSSL) */

/* A TLS transport whose library object is gone (for example after a
 * failed handshake) must not be used: report an I/O error instead.
 */
static int
relpTcpTLSObjAvailable(const relpTcp_t *const pThis)
{
#if defined(ENABLE_TLS)
	if(pThis->pEngine->tls_lib == 0)
		return pThis->session != NULL;
#endif
#if defined(ENABLE_TLS_OPENSSL)
	if(pThis->pEngine->tls_lib != 0)
		return pThis->ssl != NULL;
#endif
	(void) pThis;
	return 0;
}

/* receive data from a tcp socket
 * The lenBuf parameter must contain the max buffer size on entry and contains
 * the number of octets read (or -1 in case of error) on exit. This function
 * never blocks, not even when called on a blocking socket. That is important
 * for client sockets, which are set to block during send, but should not
 * block when trying to read data. If *pLenBuf is -1, an error occured and
 * errno holds the exact error cause.
 * rgerhards, 2008-03-17
 */
relpRetVal LIBRELP_ATTR_NONNULL()
relpTcpRcv(relpTcp_t *const pThis, relpOctet_t *const pRcvBuf, ssize_t *const pLenBuf)
{
	ENTER_RELPFUNC;
	int lenRcvd = 0;
	RELPOBJ_assert(pThis, Tcp);

	if(pThis->bEnableTLS) {
		if(!relpTcpTLSObjAvailable(pThis)) {
			*pLenBuf = -1;
			ABORT_FINALIZE(RELP_RET_IO_ERR);
		}
		if(pThis->pEngine->tls_lib == 0) {
			relpTcpRcv_gtls(pThis, pRcvBuf, pLenBuf);
		} else {
			relpTcpRcv_ossl(pThis, pRcvBuf, pLenBuf);
		}
	} else {
		pThis->rtryOp = relpTCP_RETRY_none;
		*pLenBuf = lenRcvd = recv(pThis->sock, pRcvBuf, *pLenBuf, MSG_DONTWAIT);
		if(lenRcvd > 0) {
			pThis->pEngine->dbgprint((char*)"relpTcpRcv: read %zd bytes from sock %d\n",
				*pLenBuf, pThis->sock);
		} else if(lenRcvd == 0) {
			pThis->pEngine->dbgprint((char*)"relpTcpRcv: read 0 bytes, invalidating closed socket\n");
		} else {
			// Handle for errno code
			if(errno == EAGAIN) {
				// Set mode to Retry
				pThis->rtryOp = relpTCP_RETRY_recv;
			} else if(errno == ECONNRESET) {
				pThis->pEngine->dbgprint((char*)"relpTcpRcv: read failed with errno ECONNRESET!\n");
#if defined(_AIX)
			} else if(	errno == 0 ||
						errno == EINTR) {
				// Check alternative ERRNO codes for AIX 7.x
				pThis->rtryOp = relpTCP_RETRY_recv;
#endif
			} else {
				pThis->pEngine->dbgprint((char*)"relpTcpRcv: read failed errno='%d'\n", errno);
			}
		}
	}

finalize_it:
	pThis->pEngine->dbgprint((char*)"relpTcpRcv return. relptcp [%p], iRet %d, max %d, lenRcvd %d, pLenBuf %zd\n",
		(void *) pThis, iRet, RELP_RCV_BUF_SIZE, lenRcvd, *pLenBuf);
	LEAVE_RELPFUNC;
}


/* helper for CORK option manipulation. As this is not portable, the
 * helper abstracts it. Note that it is a null-operation if no
 * such option is available on the platform in question.
 */
static void
setCORKopt(const relpTcp_t *const pThis, const int onOff)
{
#if defined(TCP_CORK)
	if(setsockopt(pThis->sock, SOL_TCP, TCP_CORK, &onOff, sizeof (onOff)) == -1) {
		pThis->pEngine->dbgprint((char*)"relpTcp: setsockopt() TCP_CORK failed\n");
	}
#elif defined(TCP_NOPUSH)
	if(setsockopt(pThis->sock, IPPROTO_TCP, TCP_NOPUSH, &onOff, sizeof (onOff)) == -1) {
		pThis->pEngine->dbgprint((char*)"relpTcp: setsockopt() TCP_NOPUSH failed\n");
	}
#endif
}
/* this function is called to hint librelp that a "burst" of data is to be
 * sent. librelp can than try to optimize it's handling. Right now, this
 * means we turn on the CORK option and will turn it off when we are
 * hinted that the burst is over.
 * The function is intentionally void as it must operate in a way that
 * does not interfere with normal operations.
 */
void
relpTcpHintBurstBegin(relpTcp_t *const pThis)
{
	setCORKopt(pThis, 1);
}
/* this is the counterpart to relpTcpHintBurstBegin -- see there for doc */
void
relpTcpHintBurstEnd(relpTcp_t *const pThis)
{
	setCORKopt(pThis, 0);
}


/* -- first TLS-lib specific versions -- */
#if defined(ENABLE_TLS)
static relpRetVal LIBRELP_ATTR_NONNULL()
relpTcpSend_gtls(relpTcp_t *const pThis, relpOctet_t *const pBuf, ssize_t *const pLenBuf)
{
	ssize_t written;
	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Tcp);

	written = gnutls_record_send(pThis->session, pBuf, *pLenBuf);
	pThis->pEngine->dbgprint((char*)"relpTcpSend_gtls: TLS send returned %d\n", (int) written);
	if(written == GNUTLS_E_AGAIN || written == GNUTLS_E_INTERRUPTED) {
		pThis->rtryOp = relpTCP_RETRY_send;
		written = 0;
	} else {
		pThis->rtryOp = relpTCP_RETRY_none;
		if(written < 1) {
			chkGnutlsCode(pThis, "TLS record write failed", RELP_RET_IO_ERR, written);
			ABORT_FINALIZE(RELP_RET_IO_ERR);
		}
	}

	*pLenBuf = written;
finalize_it:
	LEAVE_RELPFUNC;
}
#else
static relpRetVal LIBRELP_ATTR_NONNULL()
relpTcpSend_gtls(LIBRELP_ATTR_UNUSED relpTcp_t *const pThis, LIBRELP_ATTR_UNUSED relpOctet_t *const pBuf,
	LIBRELP_ATTR_UNUSED ssize_t *const pLenBuf)
{
	return RELP_RET_ERR_INTERNAL;
}
#endif /* defined(ENABLE_TLS) */
#if defined(ENABLE_TLS_OPENSSL)
static relpRetVal LIBRELP_ATTR_NONNULL()
relpTcpSend_ossl(relpTcp_t *const pThis, relpOctet_t *const pBuf, ssize_t *const pLenBuf)
{
	ssize_t written;
	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Tcp);

	written = SSL_write(pThis->ssl, pBuf, *pLenBuf);
	if(written > 0) {
		pThis->rtryOp = relpTCP_RETRY_none;
		pThis->pEngine->dbgprint((char*)"relpTcpSend_ossl: SSL_write SUCCESS\n");
		pThis->rtryOp = relpTCP_RETRY_none;
		pThis->rtryOsslErr = SSL_ERROR_NONE;
	} else {
		const int err = SSL_get_error(pThis->ssl, written);
		if(	err == SSL_ERROR_ZERO_RETURN ) {
			pThis->pEngine->dbgprint((char*)"relpTcpSend_ossl: SSL_ERROR_ZERO_RETURN received, "
				"peer closed the TLS connection\n");
			pThis->rtryOp = relpTCP_RETRY_none;
			pThis->rtryOsslErr = SSL_ERROR_NONE;
			ABORT_FINALIZE(RELP_RET_IO_ERR);
		} else if(err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
			/* Check for SSL Shutdown: simply abort then (is this right???) */
			if(SSL_get_shutdown(pThis->ssl) == SSL_RECEIVED_SHUTDOWN) {
				pThis->pEngine->dbgprint((char*)"relpTcpSend_ossl: received SSL_RECEIVED_SHUTDOWN!\n");
				ABORT_FINALIZE(RELP_RET_IO_ERR);
			}
			pThis->pEngine->dbgprint((char*)"relpTcpSend_ossl: openssl needs to %s - retry requested\n",
				err == SSL_ERROR_WANT_READ ? "read" : "write");
			relpTcpLastSSLErrorMsg( (int)written, pThis, "relpTcpSend_ossl UNEXPECTED");
			pThis->rtryOp = relpTCP_RETRY_send;
			pThis->rtryOsslErr = err; /* Store SSL ErrorCode into */
			written = 0;
		} else {
			/* Output error and abort */
			relpTcpLastSSLErrorMsg( (int)written, pThis, "relpTcpSend_ossl");
			pThis->rtryOsslErr = err; /* Store SSL ErrorCode into*/
			ABORT_FINALIZE(RELP_RET_IO_ERR);
		}
	}

	*pLenBuf = written;
finalize_it:
	LEAVE_RELPFUNC;
}
#else
static relpRetVal LIBRELP_ATTR_NONNULL()
relpTcpSend_ossl(LIBRELP_ATTR_UNUSED relpTcp_t *const pThis, LIBRELP_ATTR_UNUSED relpOctet_t *const pBuf,
	LIBRELP_ATTR_UNUSED ssize_t *const pLenBuf)
{
	return RELP_RET_ERR_INTERNAL;
}
#endif /* defined(ENABLE_TLS_OPENSSL) */
/* send a buffer via TCP.
 * On entry, pLenBuf contains the number of octets to
 * write. On exit, it contains the number of octets actually written.
 * If this number is lower than on entry, only a partial buffer has
 * been written.
 * rgerhards, 2008-03-19
 */
#if !defined(MSG_NOSIGNAL) && !defined(SO_NOSIGPIPE)
/* Suppress only the SIGPIPE generated by this send, without changing the
 * process-wide signal disposition or consuming one already pending. */
static ssize_t
sendNoSigpipe(const int sock, const void *const buf, const size_t len)
{
	sigset_t block, oldmask, pending;
	const struct timespec nowait = {0, 0};
	ssize_t written;
	int savedErrno;
	int r;

	sigemptyset(&block);
	sigaddset(&block, SIGPIPE);
	r = pthread_sigmask(SIG_BLOCK, &block, &oldmask);
	if(r != 0) {
		errno = r;
		return -1;
	}
	if(sigpending(&pending) != 0) {
		savedErrno = errno;
		pthread_sigmask(SIG_SETMASK, &oldmask, NULL);
		errno = savedErrno;
		return -1;
	}

	written = send(sock, buf, len, 0);
	savedErrno = errno;
	if(written == -1 && savedErrno == EPIPE && !sigismember(&pending, SIGPIPE)) {
		while(sigtimedwait(&block, NULL, &nowait) == -1 && errno == EINTR)
			;
	}
	r = pthread_sigmask(SIG_SETMASK, &oldmask, NULL);
	if(r != 0) {
		errno = r;
		return -1;
	}
	errno = savedErrno;
	return written;
}
#endif

relpRetVal LIBRELP_ATTR_NONNULL()
relpTcpSend(relpTcp_t *const pThis, relpOctet_t *const pBuf, ssize_t *const pLenBuf)
{
	ssize_t written;
	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Tcp);

	if(pThis->bEnableTLS) {
		if(!relpTcpTLSObjAvailable(pThis))
			ABORT_FINALIZE(RELP_RET_IO_ERR);
		if(pThis->pEngine->tls_lib == 0) {
			CHKRet(relpTcpSend_gtls(pThis, pBuf, pLenBuf));
		} else {
			CHKRet(relpTcpSend_ossl(pThis, pBuf, pLenBuf));
		}
	} else {
		pThis->pEngine->dbgprint((char*)"relpTcpSend: send data: '%.*s'\n", (int) *pLenBuf, pBuf);
#ifdef MSG_NOSIGNAL
		written = send(pThis->sock, pBuf, *pLenBuf, MSG_NOSIGNAL);
#elif defined(SO_NOSIGPIPE)
		const int noSigPipe = 1;
		if(setsockopt(pThis->sock, SOL_SOCKET, SO_NOSIGPIPE,
				&noSigPipe, sizeof(noSigPipe)) != 0)
			ABORT_FINALIZE(RELP_RET_IO_ERR);
		written = send(pThis->sock, pBuf, *pLenBuf, 0);
#else
		written = sendNoSigpipe(pThis->sock, pBuf, *pLenBuf);
#endif
		const int errno_save = errno;
		pThis->pEngine->dbgprint((char*)"relpTcpSend: sock %d, lenbuf %zd, send returned %d [errno %d]\n",
			(int)pThis->sock, *pLenBuf, (int) written, errno_save);
		if(written == -1) {
			switch(errno_save) {
				case EAGAIN:
#if defined(_AIX)
				// AIX Workarround handling other ERRNO codes
				case 0:
				case EINTR:
#endif
					/* this is fine, just retry... */
					written = 0;
					break;
				default: {
					char msgbuf[900];
					char errStr[800];
					_relpEngine_strerror_r(errno, errStr, sizeof(errStr));
					snprintf(msgbuf, sizeof(msgbuf), "error sending relp: %s", errStr);
					msgbuf[sizeof(msgbuf)-1] = '\0';
					callOnErr(pThis, msgbuf, RELP_RET_IO_ERR);
					ABORT_FINALIZE(RELP_RET_IO_ERR);
					}
					break;
			}
		}
		*pLenBuf = written;
	}

finalize_it:
	LEAVE_RELPFUNC;
}

#ifdef ENABLE_TLS
RELP_DIAG_ALLOW_INT_TO_PTR_BEGIN
/* this is only called for client-initiated sessions */
static relpRetVal LIBRELP_ATTR_NONNULL()
relpTcpConnectTLSInit_gtls(relpTcp_t *const pThis)
{
	int r;
	int sockflags;
	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Tcp);
	pThis->pEngine->dbgprint((char*)"relpTcpConnectTLSInit_gnutls\n");

	CHKRet(relpTcpClearNonBlocking(pThis));

	if(!called_gnutls_global_init) {
		gnutls_global_init();
		/* uncomment for (very intense) debug help
		 * gnutls_global_set_log_function(logFunction);
		 * gnutls_global_set_log_level(10); // 0 (no) to 9 (most), 10 everything
		 */
		pThis->pEngine->dbgprint((char*)"DDDD: gnutls_global_init() called\n");
		called_gnutls_global_init = 1;
	}
	r = gnutls_init(&pThis->session, GNUTLS_CLIENT | GNUTLS_NO_SIGNAL);
	if(chkGnutlsCode(pThis, "Failed to initialize GnuTLS", RELP_RET_ERR_TLS_SETUP, r)) {
		ABORT_FINALIZE(RELP_RET_ERR_TLS_SETUP);
	}

	gnutls_session_set_ptr(pThis->session, pThis);
	CHKRet(relpTcpTLSSetPrio(pThis));

	if(isAnonAuth(pThis)) {
		r = gnutls_anon_allocate_client_credentials(&pThis->anoncred);
		if(chkGnutlsCode(pThis, "Failed to allocate client credentials", RELP_RET_ERR_TLS_SETUP, r)) {
			ABORT_FINALIZE(RELP_RET_ERR_TLS_SETUP);
		}
		/* put the anonymous credentials to the current session */
		r = gnutls_credentials_set(pThis->session, GNUTLS_CRD_ANON, pThis->anoncred);
		if(chkGnutlsCode(pThis, "Failed to set credentials", RELP_RET_ERR_TLS_SETUP, r)) {
			ABORT_FINALIZE(RELP_RET_ERR_TLS_SETUP);
		}
	} else {
#ifdef HAVE_GNUTLS_CERTIFICATE_SET_VERIFY_FUNCTION
		r = gnutls_certificate_allocate_credentials(&pThis->xcred);
		if(chkGnutlsCode(pThis, "Failed to allocate certificate credentials", RELP_RET_ERR_TLS_SETUP, r)) {
			ABORT_FINALIZE(RELP_RET_ERR_TLS_SETUP);
		}
		if(pThis->caCertFile != NULL) {
			r = gnutls_certificate_set_x509_trust_file(pThis->xcred,
				pThis->caCertFile, GNUTLS_X509_FMT_PEM);
			if(r < 0) {
				chkGnutlsCode(pThis, "Failed to set certificate trust file", RELP_RET_ERR_TLS_SETUP, r);
				ABORT_FINALIZE(RELP_RET_ERR_TLS_SETUP);
			}
			pThis->pEngine->dbgprint((char*)"librelp: obtained %d certificates from %s\n",
				r, pThis->caCertFile);
		}
		if(pThis->ownCertFile != NULL) {
			r = gnutls_certificate_set_x509_key_file (pThis->xcred,
				pThis->ownCertFile, pThis->privKeyFile, GNUTLS_X509_FMT_PEM);
			if(chkGnutlsCode(pThis, "Failed to set certificate key file", RELP_RET_ERR_TLS_SETUP, r)) {
				ABORT_FINALIZE(RELP_RET_ERR_TLS_SETUP);
			}
		}
		r = gnutls_credentials_set(pThis->session, GNUTLS_CRD_CERTIFICATE, pThis->xcred);
		if(chkGnutlsCode(pThis, "Failed to set credentials", RELP_RET_ERR_TLS_SETUP, r)) {
			ABORT_FINALIZE(RELP_RET_ERR_TLS_SETUP);
		}
		if(pThis->authmode == eRelpAuthMode_None)
			pThis->authmode = eRelpAuthMode_Fingerprint;
		gnutls_certificate_set_verify_function(pThis->xcred, relpTcpVerifyCertificateCallback);
#		else /* #ifdef HAVE_GNUTLS_CERTIFICATE_SET_VERIFY_FUNCTION   */
		ABORT_FINALIZE(RELP_RET_ERR_NO_TLS_AUTH);
#		endif /* #ifdef HAVE_GNUTLS_CERTIFICATE_SET_VERIFY_FUNCTION   */
	}

	gnutls_transport_set_ptr(pThis->session, (gnutls_transport_ptr_t) pThis->sock);
	//gnutls_handshake_set_timeout(pThis->session, GNUTLS_DEFAULT_HANDSHAKE_TIMEOUT);

	/* Perform the TLS handshake */
	do {
		r = gnutls_handshake(pThis->session);
		pThis->pEngine->dbgprint((char*)"DDDD: gnutls_handshake: %d: %s\n", r, gnutls_strerror(r));
		if(r == GNUTLS_E_INTERRUPTED || r == GNUTLS_E_AGAIN) {
			pThis->pEngine->dbgprint((char*)"librelp: gnutls_handshake must be retried\n");
			pThis->rtryOp = relpTCP_RETRY_handshake;
		} else if(r != GNUTLS_E_SUCCESS) {
			chkGnutlsCode(pThis, "TLS handshake failed", RELP_RET_ERR_TLS_SETUP, r);
			ABORT_FINALIZE(RELP_RET_ERR_TLS_SETUP);
		}
	}
	while(0);
	//while (r < 0 && gnutls_error_is_fatal(r) == 0);

	/* set the socket to non-blocking IO (we do this on the recv() for non-TLS */
	if((sockflags = fcntl(pThis->sock, F_GETFL)) != -1) {
		sockflags |= O_NONBLOCK;
		/* SETFL could fail too, so get it caught by the subsequent
		 * error check.  */
		if(fcntl(pThis->sock, F_SETFL, sockflags) == -1) {
			callOnErr(pThis, (char*) "error setting socket to non-blocking",
				RELP_RET_ERR_TLS_SETUP);
			ABORT_FINALIZE(RELP_RET_ERR_TLS_SETUP);
		}
	}
finalize_it:
	LEAVE_RELPFUNC;
}
RELP_DIAG_ALLOW_INT_TO_PTR_END

#elif defined(WITH_TLS) /* #ifdef ENABLE_TLS */
static relpRetVal LIBRELP_ATTR_NONNULL()
relpTcpConnectTLSInit_gtls(LIBRELP_ATTR_UNUSED relpTcp_t *const pThis)
{
	return RELP_RET_ERR_INTERNAL;
}
#endif /* #ifdef ENABLE_TLS */



/* GENERIC TLS SUPPORT LAYER ========================================
 * abstracts TLS calls between various libs (no tls/gtls/ossl).
 */

#if defined(WITH_TLS)
/* A permitted-peer list means that only the listed peers may connect
 * (see relpSrvAddPermittedPeer()). With the default auth mode "none"
 * the list used to be ignored and anonymous TLS was used, so any peer
 * was accepted. Make the list effective: without an explicit auth mode,
 * check the peer certificate against the list by fingerprint, as the
 * GnuTLS listener with an own certificate already did. A listener
 * without an own certificate cannot request client certificates, so
 * such a configuration is rejected instead of silently running open.
 * bIsListener is 1 for the listening socket, 0 for a client.
 */
static relpRetVal LIBRELP_ATTR_NONNULL()
relpTcpEnforcePermittedPeers(relpTcp_t *const pThis, const int bIsListener)
{
	ENTER_RELPFUNC;
	if(pThis->permittedPeers.nmemb == 0 || pThis->authmode != eRelpAuthMode_None)
		FINALIZE;

	if(bIsListener && pThis->ownCertFile == NULL) {
		callOnErr(pThis, (char*)"permitted peers are configured, but the listener has "
			"no own certificate, so peers cannot be authenticated; configure "
			"a certificate or remove the permitted peers", RELP_RET_ERR_TLS_SETUP);
		ABORT_FINALIZE(RELP_RET_ERR_TLS_SETUP);
	}
	pThis->pEngine->dbgprint((char*)"librelp: permitted peers set without auth mode, "
		"using fingerprint auth mode\n");
	pThis->authmode = eRelpAuthMode_Fingerprint;

finalize_it:
	LEAVE_RELPFUNC;
}
#endif /* #if defined(WITH_TLS) */

static relpRetVal LIBRELP_ATTR_NONNULL()
relpTcpConnectTLSInit(NOTLS_UNUSED relpTcp_t *const pThis)
{
	ENTER_RELPFUNC;
	#if  defined(WITH_TLS)
	if(pThis->bEnableTLS) {
		CHKRet(relpTcpEnforcePermittedPeers(pThis, 0));
		// Only DEBUG this if TLS enabled!
		pThis->pEngine->dbgprint((char*)"relpTcpConnectTLSInit: lib: %d\n", pThis->pEngine->tls_lib);
		if(pThis->pEngine->tls_lib == 0) {
			CHKRet(relpTcpConnectTLSInit_gtls(pThis));
		} else {
			CHKRet(relpTcpConnectTLSInit_ossl(pThis));
		}
		pThis->bTLSActive = 1;
	}
finalize_it:
	#endif /* #ifdef  WITH_TLS*/
	LEAVE_RELPFUNC;

}

#ifdef HAVE_GNUTLS_CERTIFICATE_SET_VERIFY_FUNCTION
static int
relpTcpChkPeerName(NOTLS_UNUSED relpTcp_t *const pThis, NOTLS_UNUSED void* cert)
{
	ENTER_RELPFUNC;
	#if  defined(WITH_TLS)
	if(pThis->pEngine->tls_lib == 0) {
		iRet = (relpTcpChkPeerName_gtls(pThis, cert));
	} else {
		iRet = (relpTcpChkPeerName_ossl(pThis, cert));
	}
	#endif /* #ifdef  WITH_TLS*/
	LEAVE_RELPFUNC;
}
#endif

static relpRetVal LIBRELP_ATTR_NONNULL()
relpTcpAcceptConnReqInitTLS(NOTLS_UNUSED relpTcp_t *const pThis, NOTLS_UNUSED relpSrv_t *const pSrv)
{
	ENTER_RELPFUNC;
	#if  defined(WITH_TLS)
	if(pSrv->pTcp->bEnableTLS) {
		pThis->bEnableTLS = 1;
		pThis->pSrv = pSrv;
		CHKRet(relpTcpSetPermittedPeers(pThis, &(pSrv->permittedPeers)));
		if(pSrv->pEngine->tls_lib == 0) {
			CHKRet(relpTcpAcceptConnReqInitTLS_gtls(pThis, pSrv));
		} else {
			CHKRet(relpTcpAcceptConnReqInitTLS_ossl(pThis, pSrv));
		}
	}
finalize_it:
	#endif /* #ifdef  WITH_TLS*/
	LEAVE_RELPFUNC;
}

#if defined(WITH_TLS)
static relpRetVal LIBRELP_ATTR_NONNULL()
relpTcpTLSSetPrio(relpTcp_t *const pThis)
{
	ENTER_RELPFUNC;
	if(pThis->pEngine->tls_lib == 0) {
		iRet = relpTcpTLSSetPrio_gtls(pThis);
	} else {
		iRet = relpTcpTLSSetPrio_ossl(pThis);
	}
	LEAVE_RELPFUNC;
}
#endif /* #if defined(WITH_TLS) */

static relpRetVal LIBRELP_ATTR_NONNULL()
relpTcpLstnInitTLS(NOTLS_UNUSED relpTcp_t *const pThis)
{
	ENTER_RELPFUNC;
	#if  defined(WITH_TLS)
	if(pThis->bEnableTLS) {
		CHKRet(relpTcpEnforcePermittedPeers(pThis, 1));
		if(pThis->pEngine->tls_lib == 0) {
			iRet = relpTcpLstnInitTLS_gtls(pThis);
		} else {
			iRet = relpTcpLstnInitTLS_ossl(pThis);
		}
	}
finalize_it:
	#endif /* #ifdef  WITH_TLS*/
	LEAVE_RELPFUNC;

}

/* end GENERIC TLS SUPPORT LAYER ======================================== */



/* Wait for a non-blocking connect() started on pThis->sock to finish.
 * The wait is limited to connectTimeoutSec seconds, measured on the
 * monotonic clock; interrupted waits resume with the remaining time.
 * Returns RELP_RET_TIMED_OUT if the connection was not established in
 * time and RELP_RET_IO_ERR if it failed.
 */
static relpRetVal LIBRELP_ATTR_NONNULL()
relpTcpAwaitConnect(relpTcp_t *const pThis)
{
	struct timespec deadline;
	struct timespec now;
	struct pollfd pfd;
	int sockErr = 0;
	socklen_t lenSockErr = sizeof(sockErr);
	int ready;
	ENTER_RELPFUNC;

	if(clock_gettime(CLOCK_MONOTONIC, &deadline) != 0)
		ABORT_FINALIZE(RELP_RET_IO_ERR);
	deadline.tv_sec += (pThis->connectTimeoutSec > 0) ? pThis->connectTimeoutSec : 0;

	pfd.fd = pThis->sock;
	pfd.events = POLLOUT;
	for(;;) {
		if(clock_gettime(CLOCK_MONOTONIC, &now) != 0)
			ABORT_FINALIZE(RELP_RET_IO_ERR);
		long long waitMs = (long long) (deadline.tv_sec - now.tv_sec) * 1000
			+ (deadline.tv_nsec - now.tv_nsec) / 1000000;
		if(waitMs < 0)
			waitMs = 0;
		/* poll() takes an int; very long timeouts are waited in slices */
		const int slice = (waitMs > INT_MAX) ? INT_MAX : (int) waitMs;
		pfd.revents = 0;
		ready = poll(&pfd, 1, slice);
		if(ready == -1 && errno == EINTR)
			continue;
		if(ready == 0 && slice == INT_MAX)
			continue;
		break;
	}

	if(ready == -1) {
		pThis->pEngine->dbgprint((char*)"librelp: waiting for connect failed, errno %d\n", errno);
		ABORT_FINALIZE(RELP_RET_IO_ERR);
	}
	if(ready == 0) {
		pThis->pEngine->dbgprint((char*)"librelp: connect did not complete within %d seconds\n",
			pThis->connectTimeoutSec);
		ABORT_FINALIZE(RELP_RET_TIMED_OUT);
	}

	if(getsockopt(pThis->sock, SOL_SOCKET, SO_ERROR, &sockErr, &lenSockErr) == -1) {
		pThis->pEngine->dbgprint((char*)"librelp: cannot read connect result, errno %d\n", errno);
		ABORT_FINALIZE(RELP_RET_IO_ERR);
	}
	if(sockErr != 0) {
		pThis->pEngine->dbgprint((char*)"librelp: connect failed, socket error %d\n", sockErr);
		ABORT_FINALIZE(RELP_RET_IO_ERR);
	}

finalize_it:
	LEAVE_RELPFUNC;
}


/* open a connection to a remote host (server).
 * This is only use for client initiated connections.
 * rgerhards, 2008-03-19
 */
relpRetVal
relpTcpConnect(relpTcp_t *const pThis,
	const int family,
	unsigned char *port,
	unsigned char *host,
	const relpSourceBind_t *binding)
{
	struct addrinfo *res = NULL;
	struct addrinfo hints;
	const struct addrinfo *destination;
	char errmsg[1424];
	int bindError;

	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Tcp);
	assert(port != NULL);
	assert(host != NULL);
	assert(pThis->sock == -1);

	memset(&hints, 0, sizeof(hints));
	hints.ai_family = family;
	hints.ai_socktype = SOCK_STREAM;
	if(getaddrinfo((char*)host, (char*)port, &hints, &res) != 0) {
		pThis->pEngine->dbgprint((char*)"error %d in getaddrinfo\n", errno);
		ABORT_FINALIZE(RELP_RET_IO_ERR);
	}

	/* destination points into the resolver list owned by res. */
	for(destination = res; destination != NULL; destination = destination->ai_next) {
		if(relpSourceBindAllowsFamily(binding, destination->ai_family))
			break;
	}
	if(destination == NULL) {
		callOnErr(pThis, (char *)"local and remote RELP addresses have no common IP family", RELP_RET_IO_ERR);
		ABORT_FINALIZE(RELP_RET_IO_ERR);
	}

	if((pThis->sock = socket(destination->ai_family, destination->ai_socktype, destination->ai_protocol)) == -1) {
		ABORT_FINALIZE(RELP_RET_IO_ERR);
	}
	relpTcpSetCloexec(pThis->pEngine, pThis->sock);
	bindError = relpSourceBindApply(binding, pThis->sock, destination->ai_family);
	if(bindError != 0) {
		char errStr[1200];
		_relpEngine_strerror_r(bindError, errStr, sizeof(errStr));
		snprintf(errmsg, sizeof(errmsg), "could not bind the configured local RELP address: '%s'", errStr);
		callOnErr(pThis, errmsg, RELP_RET_IO_ERR);
		ABORT_FINALIZE(RELP_RET_IO_ERR);
	}

	if(fcntl(pThis->sock, F_SETFL, O_NONBLOCK) == -1) {
		callOnErr(pThis, (char*) "error setting socket to non-blocking",
			RELP_RET_IO_ERR);
		ABORT_FINALIZE(RELP_RET_IO_ERR);
	}
	if(connect(pThis->sock, destination->ai_addr, destination->ai_addrlen) == -1) {
#if defined(_AIX)
		// AIX Workarround handling other ERRNO codes
		if(	errno != 0 &&
			errno != EINTR &&
			errno != EINPROGRESS) {
#else
		if(	errno != EINPROGRESS) {
#endif
			char errStr[1200];
			_relpEngine_strerror_r(errno, errStr, sizeof(errStr));
			snprintf(errmsg, sizeof(errmsg), "error connecting: '%s'", errStr);
			callOnErr(pThis, errmsg, RELP_RET_IO_ERR);
			ABORT_FINALIZE(RELP_RET_IO_ERR);
		}
	}

	CHKRet(relpTcpAwaitConnect(pThis));

	CHKRet(relpTcpConnectTLSInit(pThis));

finalize_it:
	if(res != NULL)
		freeaddrinfo(res);
	if(iRet != RELP_RET_OK) {
		if(pThis->sock != -1) {
			close(pThis->sock);
			pThis->sock = -1;
		}
	}

	LEAVE_RELPFUNC;
}

#ifdef ENABLE_TLS
/* return direction in which retry must be done. We return the original
 * gnutls code, which means:
 * "0 if trying to read data, 1 if trying to write data."
 */
static int LIBRELP_ATTR_NONNULL()
relpTcpGetRtryDirection_gtls(relpTcp_t *const pThis)
{
	return gnutls_record_get_direction(pThis->session);
}
#elif defined(WITH_TLS) /* #ifdef ENABLE_TLS */
static relpRetVal LIBRELP_ATTR_NONNULL()
relpTcpGetRtryDirection_gtls(LIBRELP_ATTR_UNUSED relpTcp_t *const pThis)
{
	return RELP_RET_ERR_INTERNAL;
}
#endif /* #ifdef ENABLE_TLS */

#ifdef ENABLE_TLS
static relpRetVal LIBRELP_ATTR_NONNULL()
relpTcpRtryHandshake_gtls(relpTcp_t *const pThis)
{
	int r;
	ENTER_RELPFUNC;
	r = gnutls_handshake(pThis->session);
	if(r < 0) {
		pThis->pEngine->dbgprint((char*)"librelp: state %d during retry handshake: %s\n",
			r, gnutls_strerror(r));
	}
	if(r == GNUTLS_E_INTERRUPTED || r == GNUTLS_E_AGAIN) {
		; /* nothing to do, just keep our status... */
	} else if(r == 0) {
		pThis->rtryOp = relpTCP_RETRY_none;
	} else {
		chkGnutlsCode(pThis, "TLS handshake failed", RELP_RET_ERR_TLS_SETUP, r);
		ABORT_FINALIZE(RELP_RET_ERR_TLS_SETUP);
	}

finalize_it:
	LEAVE_RELPFUNC;
}
#elif defined(WITH_TLS) /* #ifdef ENABLE_TLS */
static relpRetVal LIBRELP_ATTR_NONNULL()
relpTcpRtryHandshake_gtls(LIBRELP_ATTR_UNUSED relpTcp_t *const pThis)
{
	return RELP_RET_ERR_INTERNAL;
}
#endif /* #ifdef ENABLE_TLS */


/* wait until a socket is writable again. This is primarily for use in client cases.
 * It does NOT take care of our regular event loop, and must not be used by parts
 * of the code that are driven by this loop. Returns 0 if a timeout occured and 1
 * otherwise.
 */
int
relpTcpWaitWriteable(relpTcp_t *const pThis, struct timespec *const tTimeout)
{
	int r;
	struct timespec tCurr; /* current time */
	struct pollfd pfd;

	clock_gettime(CLOCK_REALTIME, &tCurr);
	const int timeout =   (tTimeout->tv_sec - tCurr.tv_sec) * 1000
			    + (tTimeout->tv_nsec - tCurr.tv_nsec) / 1000000;
	if(timeout < 0) {
		r = 0; goto done;
	}

	pThis->pEngine->dbgprint((char*)"librelp: telpTcpWaitWritable doing poll() "
		"on fd %d, timoeut %d\n", pThis->sock, timeout);

	pfd.fd = pThis->sock;
	pfd.events = POLLOUT;
	r = poll(&pfd, 1, timeout);
done:	return r;
}

relpRetVal LIBRELP_ATTR_NONNULL()
relpTcpRtryHandshake(NOTLS_UNUSED relpTcp_t *const pThis)
{
	ENTER_RELPFUNC;
	#if  defined(WITH_TLS)
	if(pThis->pEngine->tls_lib == 0) {
		iRet = relpTcpRtryHandshake_gtls(pThis);
	} else {
		iRet = relpTcpRtryHandshake_ossl(pThis);
	}
	#endif /* #ifdef  WITH_TLS*/
	LEAVE_RELPFUNC;
}

int LIBRELP_ATTR_NONNULL()
relpTcpGetRtryDirection(NOTLS_UNUSED relpTcp_t *const pThis)
{
	int r = 0;
	#if  defined(WITH_TLS)
		if (pThis->bTLSActive == 1) {
			if(pThis->pEngine->tls_lib == 0) {
				r = relpTcpGetRtryDirection_gtls(pThis);
			} else {
				r = relpTcpGetRtryDirection_ossl(pThis);
			}
		}
	#endif /* #ifdef  WITH_TLS*/
	return r;
}

void
relpTcpExitTLS(void) {
#ifdef ENABLE_TLS_OPENSSL
	// Call OSSL exit!
	relpTcpExitTLS_ossl();
#endif /* #ifdef ENABLE_TLS_OPENSSL */
	return;
}
