/* SPDX-License-Identifier: Apache-2.0 */

/* This module implements the RELP frame object.
 *
 * Copyright 2008-2020 by Rainer Gerhards and Adiscon GmbH.
 *
 * This file is part of librelp.
 *
 * Licensed under the Apache License, Version 2.0.
 * See COPYING.ASL20 for the license text.
 *
 * ALL CONTRIBUTORS PLEASE NOTE that by sending contributions, you assign
 * your copyright to Adiscon GmbH, Germany.
 */
#include "config.h"
#include <stdlib.h>
#include <stdio.h>
#include <ctype.h>
#include <string.h>
#include <assert.h>
#include "relp.h"
#include "relpframe.h"

/* Decide how many incoming payload bytes the session will retain before
 * allocating a buffer. The wire length still controls when the payload ends.
 */
static relpRetVal
relpFramePlanPayload(relpSess_t *const pSess, const size_t wireLen)
{
	pSess->maxCharsStore = wireLen;
	if(wireLen <= pSess->maxDataSize)
		return RELP_RET_OK;

	if(pSess->pSrv == NULL) {
		relpEngineCallOnGenericErr(pSess->pEngine,
			"librelp", RELP_RET_DATA_TOO_LONG,
			"server response frame too long, size %zu, "
			"configured max %zu - "
			"session will be closed (aborted)",
			wireLen, pSess->maxDataSize);
		return RELP_RET_DATA_TOO_LONG;
	}

	switch(pSess->pSrv->oversizeMode) {
		case RELP_OVERSIZE_ABORT:
			relpEngineCallOnGenericErr(pSess->pEngine,
				"librelp", RELP_RET_DATA_TOO_LONG,
				"frame too long, size %zu, configured max %zu - "
				"session will be closed (aborted)",
				wireLen, pSess->maxDataSize);
			return RELP_RET_DATA_TOO_LONG;
		case RELP_OVERSIZE_TRUNCATE:
			relpEngineCallOnGenericErr(pSess->pEngine,
				"librelp", RELP_RET_DATA_TOO_LONG,
				"frame too long, size %zu, configured max %zu - "
				"frame will be truncated, but session continues",
				wireLen, pSess->maxDataSize);
			pSess->maxCharsStore = pSess->maxDataSize;
			break;
		case RELP_OVERSIZE_ACCEPT:
			relpEngineCallOnGenericErr(pSess->pEngine,
				"librelp", RELP_RET_DATA_TOO_LONG,
				"frame too long, size %zu, configured max %zu - "
				"frame will still be accepted and session continues. "
				"An oversized frame can indicate an attack.",
				wireLen, pSess->maxDataSize);
			break;
		default:
			relpEngineCallOnGenericErr(pSess->pEngine,
				"librelp", RELP_RET_ERR_INTERNAL,
				"librelp error: invalid oversizeMode in %s:%d "
				"mode currently is %d - session aborted",
				__FILE__, __LINE__, pSess->pSrv->oversizeMode);
			assert(0);
			return RELP_RET_ERR_INTERNAL;
	}

	return RELP_RET_OK;
}


/** Construct a RELP frame instance
 */
static relpRetVal
relpFrameConstruct(relpFrame_t **ppThis, relpEngine_t *const pEngine)
{
	relpFrame_t *pThis;

	ENTER_RELPFUNC;
	assert(ppThis != NULL);
	if((pThis = calloc(1, sizeof(relpFrame_t))) == NULL) {
		ABORT_FINALIZE(RELP_RET_OUT_OF_MEMORY);
	}

	RELP_CORE_CONSTRUCTOR(pThis, Frame);
	pThis->pEngine = pEngine;

	*ppThis = pThis;

finalize_it:
	LEAVE_RELPFUNC;
}


/** Destruct a RELP frame instance
 */
static relpRetVal
relpFrameDestruct(relpFrame_t **ppThis)
{
	relpFrame_t *pThis;

	ENTER_RELPFUNC;
	assert(ppThis != NULL);
	pThis = *ppThis;
	RELPOBJ_assert(pThis, Frame);

	if(pThis->pData != NULL)
		free(pThis->pData);

	/* done with de-init work, now free object itself */
	free(pThis);
	*ppThis = NULL;

	LEAVE_RELPFUNC;
}


/* Release any frame still owned by the session's receive parser. */
void
relpFrameDiscardPendingReceive(relpSess_t *const pSess)
{
	if(pSess->pCurrRcvFrame != NULL)
		relpFrameDestruct(&pSess->pCurrRcvFrame);
}


/* Process a received octet.
 * This is a state machine. The transport driver needs to pass in octets received
 * one after the other. This function builds frames and submits them for processing
 * as need arises. Please note that the frame pointed to be ppThis may change during
 * processing. It may be NULL after a frame has fully be processed. On Init, the
 * caller can pass in a NULL pointer.
 * rgerhards, 2008-03-16
 */
relpRetVal LIBRELP_ATTR_NONNULL()
relpFrameProcessOctetRcvd(relpFrame_t **const ppThis,
	const relpOctet_t c,
	relpSess_t *const pSess)
{
	relpFrame_t *pThis;
	int frame_alloced = 0;
	ENTER_RELPFUNC;
	assert(ppThis != NULL);
	pThis = *ppThis;

	/* we allow NULL pointers, as we would not like to have unprocessed frame.
	 * Instead, a NULL frame pointer means that we have finished the previous frame
	 * (or did never before receive one) and so this character must be the first
	 * of a new frame. -- rgerhards, 2008-03-17
	 */
	if(pThis == NULL) {
		CHKRet(relpFrameConstruct(&pThis, pSess->pEngine));
		pThis->rcvState = eRelpFrameRcvState_BEGIN_FRAME;
		frame_alloced = 1;
	}

	switch(pThis->rcvState) {
		case eRelpFrameRcvState_BEGIN_FRAME:
			if(!isdigit(c))
				ABORT_FINALIZE(RELP_RET_INVALID_FRAME);
			pThis->rcvState = eRelpFrameRcvState_IN_TXNR;
			/* FALLTHROUGH */
		case eRelpFrameRcvState_IN_TXNR:
			if(isdigit(c)) {
				if(pThis->iRcv++ == 9) { /* more than max permitted nbr of digits? */
					ABORT_FINALIZE(RELP_RET_INVALID_FRAME);
				}
				pThis->txnr = pThis->txnr * 10 + c - '0';
			} else if(c == ' ') { /* field terminator */
				pThis->rcvState = eRelpFrameRcvState_IN_CMD;
				pThis->iRcv = 0;
			} else { /* oh, oh, invalid char! */
				ABORT_FINALIZE(RELP_RET_INVALID_FRAME);
			}
			break;
		case eRelpFrameRcvState_IN_CMD:
			if(isalpha(c)) {
				if(pThis->iRcv == 32) { /* more than max permitted nbr of digits? */
					ABORT_FINALIZE(RELP_RET_INVALID_FRAME);
				}
				pThis->cmd[pThis->iRcv] = c;
				++pThis->iRcv;
			} else if(c == ' ') { /* field terminator */
				pThis->cmd[pThis->iRcv] = '\0'; /* to make it suitable for strcmp() */
				pThis->rcvState = eRelpFrameRcvState_IN_DATALEN;
				pThis->iRcv = 0;
			} else { /* oh, oh, invalid char! */
				ABORT_FINALIZE(RELP_RET_INVALID_FRAME);
			}
			break;
		case eRelpFrameRcvState_IN_DATALEN:
			if(isdigit(c)) {
				if(pThis->iRcv++ == 9)
					ABORT_FINALIZE(RELP_RET_INVALID_FRAME);
				pThis->lenData = pThis->lenData * 10 + c - '0';
				break;
			}
			if(pThis->lenData == 0) {
				pThis->rcvState = eRelpFrameRcvState_IN_TRAILER;
				pThis->iRcv = 0;
				goto do_trailer;
			}
			if(c != ' ')
				ABORT_FINALIZE(RELP_RET_INVALID_FRAME);

			CHKRet(relpFramePlanPayload(pSess, pThis->lenData));
			/* maxCharsStore can be 0 (max data size 0 in truncate mode);
			 * malloc(0) may return NULL, so always allocate one byte.
			 */
			pThis->pData = malloc(pSess->maxCharsStore > 0 ? pSess->maxCharsStore : 1);
			if(pThis->pData == NULL)
				ABORT_FINALIZE(RELP_RET_OUT_OF_MEMORY);

			pThis->rcvState = eRelpFrameRcvState_IN_DATA;
			pThis->iRcv = 0;
			break;
		case eRelpFrameRcvState_IN_DATA:
			if(pThis->iRcv < pThis->lenData) {
				if(pThis->iRcv < pSess->maxCharsStore) {
					pThis->pData[pThis->iRcv] = c;
				}
				++pThis->iRcv;
				break;
			} else { /* end of data */
				if(pSess->maxCharsStore < pThis->lenData) {
					pThis->lenData = pSess->maxCharsStore;
				}
				pThis->rcvState = eRelpFrameRcvState_IN_TRAILER;
				pThis->iRcv = 0;
			}
			/*FALLTHROUGH*/
		case eRelpFrameRcvState_IN_TRAILER:
		do_trailer:
			if(c != '\n')
				ABORT_FINALIZE(RELP_RET_INVALID_FRAME);
			pThis->rcvState = eRelpFrameRcvState_FINISHED;
			/* submit frame to processor */
			/* NOTE: do not abort in any case, because we need to destruct the frame! */
			if(pThis->txnr != 0 && pSess->sessType == eRelpSess_Server) {
				if(pThis->txnr != pSess->txnr)  {
					iRet = RELP_RET_INVALID_TXNR;
				} else {
					pSess->txnr = relpEngineNextTXNR(pSess->txnr);
				}
			}
			if(iRet == RELP_RET_OK) {
				iRet = relpEngineDispatchFrame(pSess->pEngine, pSess, pThis);
			}
			relpFrameDestruct(&pThis);
			break;
		case eRelpFrameRcvState_FINISHED:
			assert(0); /* this shall never happen */
			break;
		default:assert(0); /* make sure we die when debugging */
			relpEngineCallOnGenericErr(pSess->pEngine,
				"librelp", RELP_RET_ERR_INTERNAL,
				"invalid FrameRcvState %d in %s:%d",
				pThis->rcvState, __FILE__, __LINE__);
			break;
	}

	*ppThis = pThis;

finalize_it:
	if(iRet != RELP_RET_OK) {
		if(frame_alloced) {
			relpFrameDestruct(&pThis);
		}
	}
	LEAVE_RELPFUNC;
}


/* Update an already-existing Sendbuf with a new txnr. This function is needed
 * during recovery of failed connections where a queue of unsent messages
 * exists.
 * rgerhards, 2008-03-23
 */
relpRetVal
relpFrameRewriteTxnr(relpSendbuf_t *pSendbuf, relpTxnr_t txnr)
{
	char bufTxnr[16];
	size_t lenTxnr;
	relpOctet_t *ptrMembuf;

	ENTER_RELPFUNC;
	RELPOBJ_assert(pSendbuf, Sendbuf);
	
	pSendbuf->txnr = txnr;

	lenTxnr = snprintf(bufTxnr, sizeof(bufTxnr), "%d", (int) txnr);
	if(lenTxnr > 9)
		ABORT_FINALIZE(RELP_RET_INVALID_TXNR);

	/* we have always enough space inside the frame to patch in the new
	 * txnr - it was reserved during initial frame creation. So now patch it...
	 */
	ptrMembuf = pSendbuf->pData + 9 - lenTxnr; /* set ptr to start of area we intend to write to */
	pSendbuf->lenData = pSendbuf->lenData - pSendbuf->lenTxnr + lenTxnr;
	pSendbuf->lenTxnr = lenTxnr;
	memcpy(ptrMembuf, bufTxnr, lenTxnr);

	/* The frame header has changed (possibly also its length), so a send
	 * offset recorded for the previous header no longer refers to the same
	 * octet. A frame with a new txnr is always transmitted from its start.
	 * The rest of the frame remains unchanged.
	 */
	pSendbuf->bufPtr = 0;

finalize_it:
	LEAVE_RELPFUNC;
}


/* create a relpSendbuf_t with a valid relp frame. While this is a frame object
 * function, it does not accept the frame object itself but rather the individual
 * frame parameters. The reason is that we want to save the overhead of constructing
 * and desructing a frame object in cases where the frame object itself is not
 * needed (e.g. when sending a "rsp" frame). This method
 * is meant to be invoked immediately before sending a frame. So the txnr must
 * be passed in, as it is at the top of the frame. Note that it should only be called
 * from within a mutex-protected region that ensures the txnr remains
 * consistent. The sendbuf is allocated inside this function
 * and a pointer to it passed to the caller. The caller is responsible
 * for destructing it. -- rgerhards, 2008-03-19
 */
relpRetVal
relpFrameBuildSendbuf(relpSendbuf_t **ppSendbuf, relpTxnr_t txnr, unsigned char *pCmd, const size_t lenCmd,
		      relpOctet_t *pData, size_t lenData, relpSess_t *pSess,
		      relpRetVal (*rspHdlr)(relpSess_t*, relpFrame_t*))
{
	char bufTxnr[16];
	size_t lenTxnr;
	char bufDatalen[16];
	size_t lenDatalen;
	relpSendbuf_t *pSendbuf = NULL;
	relpOctet_t *ptrMembuf;

	ENTER_RELPFUNC;
	assert(ppSendbuf != NULL);
	
	CHKRet(relpSendbufConstruct(&pSendbuf, pSess));
	pSendbuf->txnr = txnr;
	pSendbuf->rspHdlr = rspHdlr;

	lenTxnr = snprintf(bufTxnr, sizeof(bufTxnr), "%d", (int) txnr);
	if(lenTxnr > 9)
		ABORT_FINALIZE(RELP_RET_INVALID_TXNR);

	lenDatalen = snprintf(bufDatalen, sizeof(bufDatalen), "%d", (int) lenData);
	if(lenDatalen > 9)
		ABORT_FINALIZE(RELP_RET_INVALID_DATALEN);
	
	/* we got everything, so now let's get our membuf [+1 for SP's and TRAILER]
	 * We do a trick in our calculation: we always assign 9 bytes for the txnr, even
	 * though it may be less than that. The reason is that on a sessin recovery case,
	 * we can put another, potentially longer, txnr into the frame. This saves us from
	 * copying the while frame just to adjust the txnr. -- rgerhards, 2008-03-23
	 */
	pSendbuf->lenData = lenTxnr + 1 + lenCmd + 1 + lenDatalen + 1;
	if(lenData > 0)
		pSendbuf->lenData += 1 + lenData;

	/* +1 for the terminating NUL written after the trailer for debug output */
	if((pSendbuf->pData = malloc(pSendbuf->lenData + (9 - lenTxnr) + 1)) == NULL)
		ABORT_FINALIZE(RELP_RET_OUT_OF_MEMORY);

	ptrMembuf = pSendbuf->pData + 9 - lenTxnr; /* set ptr to start of area we intend to write to */
	pSendbuf->lenTxnr = lenTxnr;

	memcpy(ptrMembuf, bufTxnr, lenTxnr); ptrMembuf += lenTxnr;
	*ptrMembuf++ = ' ';
	memcpy(ptrMembuf, pCmd, lenCmd); ptrMembuf += lenCmd;
	*ptrMembuf++ = ' ';
	memcpy(ptrMembuf, bufDatalen, lenDatalen); ptrMembuf += lenDatalen;
	if(lenData > 0) {
		/* a data part (and its SP-delemiter) is only written if there is data... */
		*ptrMembuf++ = ' ';
		memcpy(ptrMembuf, pData, lenData); ptrMembuf += lenData;
	}

	*ptrMembuf = '\n';
	*++ptrMembuf = '\0'; /* for debug output only, not part of the frame */

	*ppSendbuf = pSendbuf; /* save new buffer */

finalize_it:
	if(iRet != RELP_RET_OK) {
		if(pSendbuf != NULL)
			relpSendbufDestruct(&pSendbuf);
	}

	LEAVE_RELPFUNC;
}


/* return the next character from the framebuf or indicate end of buffer (-1).
 * rgerhards, 2008-03-24
 */
relpRetVal
relpFrameGetNextC(relpFrame_t *const pThis, unsigned char *const pC)
{
	ENTER_RELPFUNC;
	RELPOBJ_assert(pThis, Frame);
	assert(pC != NULL);

	if(pThis->idxData >= pThis->lenData)
		iRet = RELP_RET_END_OF_DATA;
	else
		*pC = pThis->pData[pThis->idxData++];

	LEAVE_RELPFUNC;
}
