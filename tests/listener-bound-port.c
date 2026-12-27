/* SPDX-License-Identifier: Apache-2.0 */
/* Check the public API without choosing a port before the listener binds.
 * connect() can complete on a listening socket before the engine accepts
 * any connection. Query each listener while the others are still open. */
#include "config.h"
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "librelp.h"
#include "relpsrv.h"

#define CHECK(expr) do { \
	if(!(expr)) { \
		fprintf(stderr, "listener-bound-port:%d: %s failed\n", __LINE__, #expr); \
		goto done; \
	} \
} while(0)

static int
connectLoopback(const unsigned short port)
{
	const int fd = socket(AF_INET, SOCK_STREAM, 0);
	if(fd < 0)
		return -1;
	struct sockaddr_in address = {0};
	address.sin_family = AF_INET;
	address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	address.sin_port = htons(port);
	const int rc = connect(fd, (struct sockaddr *)&address, sizeof(address));
	close(fd);
	return rc;
}

/* Model a multi-address service without relying on DNS aliases, IPv6 or
 * the kernel assigning different numbers across families. Borrow two real
 * listening sockets for the query only. Restore ownership on every exit. */
static int
checkAddressList(relpSrv_t *const server, const relpSrv_t *const other, const unsigned short expected)
{
	int result = EXIT_FAILURE;
	int *const original = server->pTcp->socks;
	int sockets[] = {2, original[1], original[1]};
	unsigned short port;
	server->pTcp->socks = sockets;
	CHECK(relpSrvGetBoundPort(server, AF_UNSPEC, &port) == RELP_RET_OK && port == expected);
	sockets[2] = relpSrvGetLstnSock(other, 1);
	CHECK(relpSrvGetBoundPort(server, AF_INET, &port) == RELP_RET_INVALID_PORT && port == 0);
	port = 1;
	CHECK(relpSrvGetBoundPort(server, AF_UNSPEC, &port) == RELP_RET_INVALID_PORT && port == 0);
	sockets[2] = -1;
	port = 1;
	CHECK(relpSrvGetBoundPort(server, AF_INET, &port) == RELP_RET_IO_ERR && port == 0);
	result = EXIT_SUCCESS;
done:
	server->pTcp->socks = original;
	return result;
}

int
main(void)
{
	relpEngine_t *engine = NULL;
	relpSrv_t *loopback = NULL, *other = NULL, *wildcard = NULL;
	unsigned char dynamic[] = "0", address[] = "127.0.0.1";
	unsigned short port = 1, first, ipv4, ipv6;
	int stop = 1;
	int result = EXIT_FAILURE;

	CHECK(relpEngineConstruct(&engine) == RELP_RET_OK);
	CHECK(relpEngineSetDbgprint(engine, NULL) == RELP_RET_OK);
	CHECK(relpEngineSetFamily(engine, AF_INET) == RELP_RET_OK);
	CHECK(relpEngineListnerConstruct(engine, &loopback) == RELP_RET_OK);
	CHECK(relpSrvSetLstnPort(loopback, dynamic) == RELP_RET_OK);
	CHECK(relpSrvSetLstnAddr(loopback, address) == RELP_RET_OK);
	CHECK(relpSrvGetBoundPort(loopback, AF_INET, &port) == RELP_RET_INVALID_PARAM && port == 0);
	CHECK(relpEngineListnerConstructFinalize(engine, loopback) == RELP_RET_OK);
	CHECK(relpSrvGetBoundPort(loopback, AF_INET, &first) == RELP_RET_OK && first != 0);
	CHECK(connectLoopback(first) == 0);
	CHECK(relpSrvGetBoundPort(loopback, AF_UNSPEC, &port) == RELP_RET_OK && port == first);
	CHECK(relpSrvGetBoundPort(loopback, AF_INET6, &port) == RELP_RET_NOT_FOUND && port == 0);
	CHECK(relpSrvGetBoundPort(loopback, AF_INET, NULL) == RELP_RET_INVALID_PARAM);
	port = 1;
	CHECK(relpSrvGetBoundPort(loopback, -1, &port) == RELP_RET_INVALID_PARAM && port == 0);
	port = 1;
	CHECK(relpSrvGetBoundPort(NULL, AF_INET, &port) == RELP_RET_INVALID_PARAM && port == 0);

	CHECK(relpEngineListnerConstruct(engine, &other) == RELP_RET_OK);
	CHECK(relpSrvSetLstnPort(other, dynamic) == RELP_RET_OK);
	CHECK(relpSrvSetLstnAddr(other, address) == RELP_RET_OK);
	CHECK(relpEngineListnerConstructFinalize(engine, other) == RELP_RET_OK);
	CHECK(relpSrvGetBoundPort(other, AF_INET, &port) == RELP_RET_OK && port != first && port != 0);
	CHECK(checkAddressList(loopback, other, first) == EXIT_SUCCESS);

	/* Available families and whether the kernel picks equal numbers for
	 * both families vary. Never assume that two ephemeral ports differ. */
	CHECK(relpEngineSetFamily(engine, AF_UNSPEC) == RELP_RET_OK);
	CHECK(relpEngineListnerConstruct(engine, &wildcard) == RELP_RET_OK);
	CHECK(relpSrvSetLstnPort(wildcard, dynamic) == RELP_RET_OK);
	CHECK(relpEngineListnerConstructFinalize(engine, wildcard) == RELP_RET_OK);
	CHECK(relpSrvGetBoundPort(loopback, AF_INET, &port) == RELP_RET_OK && port == first);
	/* Determine which wildcard sockets actually started. A connection
	 * alone could also succeed on one of our other open listeners. */
	unsigned short expected4 = 0, expected6 = 0;
	for(int i = 1; i <= relpSrvGetNumLstnSocks(wildcard); ++i) {
		struct sockaddr_storage endpoint;
		socklen_t length = sizeof(endpoint);
		CHECK(getsockname(relpSrvGetLstnSock(wildcard, i), (struct sockaddr *)&endpoint, &length) == 0);
		if(endpoint.ss_family == AF_INET) {
			struct sockaddr_in addr4;
			CHECK(length >= sizeof(addr4));
			memcpy(&addr4, &endpoint, sizeof(addr4));
			expected4 = ntohs(addr4.sin_port);
			CHECK(expected4 != 0);
		} else if(endpoint.ss_family == AF_INET6) {
			struct sockaddr_in6 addr6;
			CHECK(length >= sizeof(addr6));
			memcpy(&addr6, &endpoint, sizeof(addr6));
			expected6 = ntohs(addr6.sin6_port);
			CHECK(expected6 != 0);
		}
	}
	CHECK(expected4 != 0 || expected6 != 0);
	const relpRetVal ret4 = relpSrvGetBoundPort(wildcard, AF_INET, &ipv4);
	if(expected4 != 0) {
		CHECK(ret4 == RELP_RET_OK && ipv4 == expected4);
		CHECK(connectLoopback(ipv4) == 0);
	} else {
		CHECK(ret4 == RELP_RET_NOT_FOUND && ipv4 == 0);
	}
	const relpRetVal ret6 = relpSrvGetBoundPort(wildcard, AF_INET6, &ipv6);
	if(expected6 != 0) {
		CHECK(ret6 == RELP_RET_OK && ipv6 == expected6);
	} else {
		CHECK(ret6 == RELP_RET_NOT_FOUND && ipv6 == 0);
	}
	if(expected4 != 0 && expected6 != 0 && expected6 != expected4) {
		CHECK(relpSrvGetBoundPort(wildcard, AF_UNSPEC, &port) == RELP_RET_INVALID_PORT && port == 0);
	} else {
		CHECK(relpSrvGetBoundPort(wildcard, AF_UNSPEC, &port) == RELP_RET_OK);
		CHECK(port == (expected4 != 0 ? expected4 : expected6));
	}

	/* Enter and leave the event loop without a worker, timer or signal. */
	relpEngineSetShutdownImmdtPtr(engine, &stop);
	CHECK(relpEngineRun(engine) == RELP_RET_OK);
	port = 1;
	CHECK(relpSrvGetBoundPort(loopback, AF_INET, &port) == RELP_RET_INVALID_PARAM && port == 0);
	result = EXIT_SUCCESS;
done:
	if(engine != NULL && relpEngineDestruct(&engine) != RELP_RET_OK)
		result = EXIT_FAILURE;
	return result;
}
