/* SPDX-License-Identifier: Apache-2.0 */
/* An interrupted plain-TCP recv()/send() must be reported as "retry", not as
 * a fatal error that would tear down the session. */
#include "config.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

#include "librelp.h"
#include "tcp.h"

static int interruptNext;

ssize_t __wrap_recv(int fd, void *buf, size_t len, int flags);
ssize_t __real_recv(int fd, void *buf, size_t len, int flags);
ssize_t __wrap_send(int fd, const void *buf, size_t len, int flags);
ssize_t __real_send(int fd, const void *buf, size_t len, int flags);

ssize_t
__wrap_recv(const int fd, void *const buf, const size_t len, const int flags)
{
	if(interruptNext) {
		errno = EINTR;
		return -1;
	}
	return __real_recv(fd, buf, len, flags);
}

ssize_t
__wrap_send(const int fd, const void *const buf, const size_t len, const int flags)
{
	if(interruptNext) {
		errno = EINTR;
		return -1;
	}
	return __real_send(fd, buf, len, flags);
}

static void
discard_debug(char *const fmt __attribute__((unused)), ...)
{
}

int
main(void)
{
	relpEngine_t *engine = NULL;
	relpTcp_t *tcp = NULL;
	int sockets[2] = {-1, -1};
	relpOctet_t buf[16] = "test";
	ssize_t length;
	int rc = EXIT_FAILURE;

	if(relpEngineConstruct(&engine) != RELP_RET_OK
	   || relpEngineSetDbgprint(engine, discard_debug) != RELP_RET_OK
	   || relpTcpConstruct(&tcp, engine, RELP_CLT_CONN, NULL) != RELP_RET_OK
	   || socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) != 0) {
		fprintf(stderr, "could not construct plaintext EINTR test\n");
		goto done;
	}
	tcp->sock = sockets[0];
	sockets[0] = -1;

	interruptNext = 1;
	length = sizeof(buf);
	if(relpTcpRcv(tcp, buf, &length) != RELP_RET_OK || length != -1 || relpTcpRtryOp(tcp) != relpTCP_RETRY_recv) {
		fprintf(stderr, "interrupted recv was not reported as retry\n");
		goto done;
	}
	length = 4;
	if(relpTcpSend(tcp, buf, &length) != RELP_RET_OK || length != 0) {
		fprintf(stderr, "interrupted send was not reported as retry\n");
		goto done;
	}
	rc = EXIT_SUCCESS;

done:
	interruptNext = 0;
	if(tcp != NULL)
		(void) relpTcpDestruct(&tcp);
	if(engine != NULL)
		(void) relpEngineDestruct(&engine);
	if(sockets[0] != -1)
		close(sockets[0]);
	if(sockets[1] != -1)
		close(sockets[1]);
	return rc;
}
