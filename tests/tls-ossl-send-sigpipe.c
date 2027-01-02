/* SPDX-License-Identifier: Apache-2.0 */
/* Writing TLS data to a peer that has closed the connection must produce
 * an error, not terminate the process with SIGPIPE. This checks the socket
 * BIO that librelp hands to OpenSSL for every TLS connection.
 */
#include "config.h"

#if defined(ENABLE_TLS_OPENSSL)

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/bio.h>
#include <openssl/ssl.h>

#include "librelp.h"
#include "tcp.h"

int
main(void)
{
	int sockets[2] = {-1, -1};
	static const char data[] = "test";
	BIO *bio = NULL;
	int written;
	int rc = EXIT_FAILURE;

	if(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) != 0) {
		perror("socketpair");
		goto done;
	}
	if(signal(SIGPIPE, SIG_DFL) == SIG_ERR)
		goto done;
	close(sockets[1]);
	sockets[1] = -1;

	if((bio = relpTcpNewSocketBio_ossl(sockets[0])) == NULL) {
		fprintf(stderr, "could not create socket BIO\n");
		goto done;
	}
	written = BIO_write(bio, data, (int) sizeof(data) - 1);
	if(written > 0) {
		fprintf(stderr, "write to a closed peer succeeded\n");
		goto done;
	}
	if(BIO_should_retry(bio)) {
		fprintf(stderr, "write to a closed peer was reported as retryable\n");
		goto done;
	}
	rc = EXIT_SUCCESS;

done:
	if(bio != NULL)
		BIO_free(bio); /* BIO_NOCLOSE: the socket is closed below */
	if(sockets[0] != -1)
		close(sockets[0]);
	if(sockets[1] != -1)
		close(sockets[1]);
	return rc;
}

#else
int
main(void)
{
	return 77;
}
#endif
