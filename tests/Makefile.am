# SPDX-License-Identifier: Apache-2.0
TEST_EXTENSIONS=.sh
check_PROGRAMS=receive send chkseq have_tlslib msleep listener_bound_port

listener_bound_port_SOURCES=listener-bound-port.c
listener_bound_port_LDADD=../src/librelp.la $(socket_libs) $(pthread_libs)
listener_bound_port_CFLAGS=$(AM_CFLAGS) -I${top_srcdir}/src $(GNUTLS_CFLAGS) $(OPENSSL_CFLAGS) $(WARN_CFLAGS)

if BUILD_STATIC
check_PROGRAMS+=plain_send_sigpipe
plain_send_sigpipe_SOURCES=plain-send-sigpipe.c
plain_send_sigpipe_LDADD=../src/.libs/librelp.a $(GNUTLS_LIBS) $(OPENSSL_LIBS) $(rt_libs) $(socket_libs) $(pthread_libs)
plain_send_sigpipe_CFLAGS=$(AM_CFLAGS) -I${top_srcdir}/src $(WARN_CFLAGS)
check_PROGRAMS+=plain_eintr
plain_eintr_SOURCES=plain-eintr.c
plain_eintr_LDADD=../src/.libs/librelp.a $(GNUTLS_LIBS) $(OPENSSL_LIBS) $(rt_libs) $(socket_libs) $(pthread_libs)
plain_eintr_LDFLAGS=-Wl,--wrap=recv -Wl,--wrap=send
plain_eintr_CFLAGS=$(AM_CFLAGS) -I${top_srcdir}/src $(WARN_CFLAGS)
check_PROGRAMS+=txnr_wrap
txnr_wrap_SOURCES=txnr-wrap.c
txnr_wrap_LDADD=../src/.libs/librelp.a $(GNUTLS_LIBS) $(OPENSSL_LIBS) $(rt_libs) $(socket_libs) $(pthread_libs)
txnr_wrap_CFLAGS=$(AM_CFLAGS) -I${top_srcdir}/src $(WARN_CFLAGS)
if OS_SOLARIS_WRAP
else
# Observe connection settings using the linker's wrap option.
check_PROGRAMS+=client_source_reconnect
client_source_reconnect_SOURCES=client-source-reconnect.c
client_source_reconnect_LDADD=../src/.libs/librelp.a $(GNUTLS_LIBS) $(OPENSSL_LIBS) $(rt_libs) $(socket_libs) $(pthread_libs)
client_source_reconnect_LDFLAGS=-Wl,--wrap=relpSessConnect -Wl,--wrap=relpSessTryReestablish -Wl,--wrap=getaddrinfo -Wl,--wrap=bind
client_source_reconnect_CFLAGS=$(AM_CFLAGS) -I${top_srcdir}/src $(WARN_CFLAGS)
SOURCE_BIND_TESTS=client-source-reconnect.sh
# A slow reverse lookup must not block the event loop (wraps getnameinfo).
check_PROGRAMS+=rdns_nonblocking
rdns_nonblocking_SOURCES=rdns-nonblocking.c
rdns_nonblocking_LDADD=../src/.libs/librelp.a $(GNUTLS_LIBS) $(OPENSSL_LIBS) $(rt_libs) $(socket_libs) $(pthread_libs)
rdns_nonblocking_LDFLAGS=-Wl,--wrap=getnameinfo
rdns_nonblocking_CFLAGS=$(AM_CFLAGS) -I${top_srcdir}/src $(WARN_CFLAGS)
RDNS_TESTS=rdns-nonblocking.sh
# A reverse name with control characters must not be used (wraps getnameinfo).
check_PROGRAMS+=rdns_ctlchars
rdns_ctlchars_SOURCES=rdns-ctlchars.c
rdns_ctlchars_LDADD=../src/.libs/librelp.a $(GNUTLS_LIBS) $(OPENSSL_LIBS) $(rt_libs) $(socket_libs) $(pthread_libs)
rdns_ctlchars_LDFLAGS=-Wl,--wrap=getnameinfo
rdns_ctlchars_CFLAGS=$(AM_CFLAGS) -I${top_srcdir}/src $(WARN_CFLAGS)
RDNS_TESTS+=rdns-ctlchars.sh
endif
endif

if ENABLE_TLS_OPENSSL
if BUILD_STATIC
# This white-box test needs internal symbols that are not exported by librelp.
check_PROGRAMS+=tls_ossl_fd_reuse
tls_ossl_fd_reuse_SOURCES=tls-ossl-fd-reuse.c
tls_ossl_fd_reuse_LDADD=../src/.libs/librelp.a $(GNUTLS_LIBS) $(OPENSSL_LIBS) $(rt_libs) $(socket_libs) $(pthread_libs)
tls_ossl_fd_reuse_CFLAGS=$(AM_CFLAGS) -I${top_srcdir}/src $(WARN_CFLAGS)
if OS_SOLARIS_WRAP
else
check_PROGRAMS+=tls_ossl_retry_state
tls_ossl_retry_state_SOURCES=tls-ossl-retry-state.c
tls_ossl_retry_state_LDADD=../src/.libs/librelp.a $(GNUTLS_LIBS) $(OPENSSL_LIBS) $(rt_libs) $(socket_libs) $(pthread_libs)
tls_ossl_retry_state_LDFLAGS=-Wl,--wrap=SSL_write -Wl,--wrap=SSL_read -Wl,--wrap=SSL_get_error
tls_ossl_retry_state_CFLAGS=$(AM_CFLAGS) -I${top_srcdir}/src $(WARN_CFLAGS)
endif
endif
endif

if ENABLE_TLS
if BUILD_STATIC
check_PROGRAMS+=permitted_peer_lifetime
permitted_peer_lifetime_SOURCES=permitted-peer-lifetime.c
permitted_peer_lifetime_LDADD=../src/.libs/librelp.a $(GNUTLS_LIBS) $(OPENSSL_LIBS) $(rt_libs) $(socket_libs) $(pthread_libs)
permitted_peer_lifetime_CFLAGS=$(AM_CFLAGS) -I${top_srcdir}/src $(WARN_CFLAGS)
# These white-box fixtures use GNU ld --wrap interposition. Solaris Studio
# accepts the option but does not provide compatible runtime interposition.
if OS_SOLARIS_WRAP
else
check_PROGRAMS+=tcp_accept_fd_reuse tls_gtls_lifecycle
tcp_accept_fd_reuse_SOURCES=tcp-accept-fd-reuse.c
tcp_accept_fd_reuse_LDADD=../src/.libs/librelp.a $(GNUTLS_LIBS) $(OPENSSL_LIBS) $(rt_libs) $(socket_libs) $(pthread_libs)
tcp_accept_fd_reuse_LDFLAGS=-Wl,--wrap=accept -Wl,--wrap=close
tcp_accept_fd_reuse_CFLAGS=$(AM_CFLAGS) -I${top_srcdir}/src $(WARN_CFLAGS)
tls_gtls_lifecycle_SOURCES=tls-gtls-lifecycle.c
tls_gtls_lifecycle_LDADD=../src/.libs/librelp.a $(GNUTLS_LIBS) $(OPENSSL_LIBS) $(rt_libs) $(socket_libs) $(pthread_libs)
tls_gtls_lifecycle_LDFLAGS=-Wl,--wrap=gnutls_bye -Wl,--wrap=gnutls_deinit \
	-Wl,--wrap=gnutls_certificate_free_credentials \
	-Wl,--wrap=gnutls_anon_free_client_credentials \
	-Wl,--wrap=gnutls_anon_free_server_credentials \
	-Wl,--wrap=gnutls_dh_params_deinit
tls_gtls_lifecycle_CFLAGS=$(AM_CFLAGS) -I${top_srcdir}/src $(WARN_CFLAGS)
endif
endif
endif

receive_SOURCES=receive.c
receive_LDADD=../src/.libs/librelp.la
receive_CFLAGS=$(AM_CFLAGS) -I${top_srcdir}/src $(WARN_CFLAGS)

send_SOURCES=send.c
send_LDADD=../src/.libs/librelp.la
send_CFLAGS=$(AM_CFLAGS) -I${top_srcdir}/src $(WARN_CFLAGS)

msleep_SOURCES = msleep.c

chkseq_SOURCES=chkseq.c
have_tlslib_SOURCES=have_tlslib.c

VALGRIND_TESTS= \
	duplicate-receiver-vg.sh \
	basic-sessionbreak-vg.sh


# TLS tests that work both with gnutls and openssl
TLS_TESTS=  \
	tls-basic.sh \
	tls-basic-realistic.sh \
	tls-basic-anon.sh \
	tls-basic-certvalid.sh \
	tls-gtls-certvalid-no-trust-anchor.sh \
	tls-basic-fingerprint.sh \
	tls-basic-wildcard.sh \
	tls-wildcard-multi-peer.sh \
	tls-basic-tlscommand.sh \
	tls-basic-tlscommand-ciphers.sh \
	tls-basic-certchain.sh \
	tls-certvalid-untrusted.sh \
	tls-basic-certvalid-mixed.sh \
	tls-client-auth-no-cert.sh \
	tls-dns-bad-handshake.sh \
	tls-permitted-peer-no-authmode.sh \
	tls-name-check-identity.sh \
	tls-receiver-abort.sh \
	tls-missing-param-sender.sh \
	tls-missing-param-receiver.sh
GNUTLS_TESTS=tls-gnutls-sha256-fingerprint.sh
TLS_VALGRIND_TESTS= \
	tls-basic-vg.sh \
	tls-ossl-connect-failure-vg.sh \
	tls-ossl-confcmd-leak-vg.sh

# static tests specific to GnuTLS
GTLS_STATIC_TESTS= \
	tcp-accept-fd-reuse.sh \
	tls-gtls-lifecycle.sh
TLS_STATIC_TESTS= \
	permitted-peer-lifetime.sh

# test specific to openssl
OSSL_TESTS= \
	tls-ossl-certvalid-no-trust-anchor.sh \
	tls-wrong-permittedPeer.sh \
	tls-wrong-authname.sh \
	tls-wrong-signedcert.sh \
	tls-ossl-client-untrusted-server.sh
OSSL_STATIC_TESTS= \
	tls-ossl-fd-reuse.sh
OSSL_WRAP_STATIC_TESTS= \
	tls-ossl-retry-state.sh
# reenable tests when stable
#	tls-basic-brokencert.sh

TESTS=  selftest_receive_watchdog.sh \
	selftest_receive_usage.sh \
	basic.sh \
	basic-realistic.sh \
	session-callbacks.sh \
	receiver-abort.sh \
	long-msg.sh \
	oversize-msg-abort-errmsg.sh \
	oversize-msg-accept-errmsg.sh \
	truncate-oversize-msg.sh \
	send-noconnect.sh \
	send-dummyserver-no-waitstate-errmsg.sh \
	receive-emptyconnect.sh \
	$(SOURCE_BIND_TESTS) \
	$(RDNS_TESTS)
TESTS+=listener-bound-port.sh
TESTS+=session-limits.sh
TESTS+=syslog-callback-failure.sh
TESTS+=socket-cloexec.sh
if BUILD_STATIC
TESTS+=plain-send-sigpipe.sh
TESTS+=plain-eintr.sh
TESTS+=txnr-wrap.sh
endif
if !ENABLE_TLS_GENERIC
check_PROGRAMS+=tls-request-no-tls
tls_request_no_tls_SOURCES=tls-request-no-tls.c
tls_request_no_tls_LDADD=../src/.libs/librelp.a $(rt_libs) $(socket_libs) $(pthread_libs)
tls_request_no_tls_CFLAGS=$(AM_CFLAGS) -I${top_srcdir}/src $(WARN_CFLAGS)
TESTS+=tls-request-no-tls
endif
if ENABLE_TLS_GENERIC
TESTS+=$(TLS_TESTS)
endif
if ENABLE_TLS
TESTS+=$(GNUTLS_TESTS)
# The policy test compiles the matcher directly so that it also runs in
# shared-only builds; the matcher is not part of the exported library API.
check_PROGRAMS+=gnutls_fingerprint_policy
gnutls_fingerprint_policy_SOURCES=gnutls-fingerprint-policy.c ../src/gnutls_fingerprint.c
gnutls_fingerprint_policy_LDADD=$(GNUTLS_LIBS)
gnutls_fingerprint_policy_CFLAGS=$(AM_CFLAGS) $(GNUTLS_CFLAGS) -I${top_srcdir}/src $(WARN_CFLAGS)
gnutls_fingerprint_policy_CPPFLAGS=-DTEST_CERT_DIR=\"$(srcdir)/tls-certs\"
TESTS+=gnutls-fingerprint-policy.sh
if BUILD_STATIC
TESTS+=$(TLS_STATIC_TESTS)
if OS_SOLARIS_WRAP
else
TESTS+=$(GTLS_STATIC_TESTS)
endif
endif
endif
if ENABLE_TLS_OPENSSL
TESTS+=$(OSSL_TESTS)
if BUILD_STATIC
TESTS+=$(OSSL_STATIC_TESTS)
if OS_SOLARIS_WRAP
else
TESTS+=$(OSSL_WRAP_STATIC_TESTS)
endif
TESTS+=tls-openssl-retry-state.sh
check_PROGRAMS+=tls-openssl-retry-state

tls_openssl_retry_state_SOURCES=tls-openssl-retry-state.c ../src/tcp.c
tls_openssl_retry_state_LDADD=../src/.libs/librelp.a $(GNUTLS_LIBS) $(OPENSSL_LIBS) $(rt_libs) $(socket_libs) $(pthread_libs)
tls_openssl_retry_state_CFLAGS=$(AM_CFLAGS) -I${top_srcdir}/src $(WARN_CFLAGS)
tls_openssl_retry_state_CPPFLAGS=-DTEST_CERT_DIR=\"$(srcdir)/tls-certs\"
endif
endif

if HAVE_VALGRIND
TESTS+=$(VALGRIND_TESTS)
if ENABLE_TLS_GENERIC
TESTS+=$(TLS_VALGRIND_TESTS)
endif # ENABLE_TLS_GENERIC
endif # HAVE_VALGRIND

EXTRA_DIST=$(TESTS) \
	$(TLS_TESTS) \
	$(GNUTLS_TESTS) \
	$(GTLS_STATIC_TESTS) \
	$(OSSL_TESTS) \
	$(OSSL_STATIC_TESTS) \
	$(OSSL_WRAP_STATIC_TESTS) \
	$(TLS_VALGRIND_TESTS) \
	$(VALGRIND_TESTS) \
	set-envvars.in \
	dummyclient.py \
	dummyserver.py \
	invalid-open.py \
	session-limits.py \
	client-source-reconnect.sh \
	session-callbacks.sh \
	test-framework.sh \
	known_issues.supp \
	receive.c \
	send.c \
	tls-ossl-fd-reuse.c \
	tls-ossl-retry-state.c \
	tcp-accept-fd-reuse.c \
	rdns-nonblocking.c \
	rdns-ctlchars.c \
	tls-gtls-lifecycle.c \
	gnutls-fingerprint-policy.c \
	gnutls-fingerprint-policy.sh \
	permitted-peer-lifetime.c \
	txnr-wrap.c \
	plain-eintr.c \
	plain-eintr.sh \
	tls-openssl-retry-state.sh \
	tls-openssl-retry-state.c \
	tls-request-no-tls.c \
	tls-certs/ca.pem \
	tls-certs/namecheck-good.pem \
	tls-certs/namecheck-ou-first.pem \
	tls-certs/namecheck-ou-last.pem \
	tls-certs/namecheck-o-only.pem \
	tls-certs/namecheck-two-cn.pem \
	tls-certs/namecheck-uri-san.pem \
	tls-certs/namecheck-email-san.pem \
	tls-certs/namecheck-nul-san.pem \
	tls-certs/namecheck-nl-san.pem \
	tls-certs/namecheck-long-san.pem \
	tls-certs/namecheck-key.pem \
	tls-certs/gen-namecheck-certs.py \
	tls-certs/cert.pem \
	tls-certs/key.pem \
	tls-certs/certchain.pem \
	tls-certs/ossl-ca.pem \
	tls-certs/ossl-ca-key.pem \
	tls-certs/ossl-client-cert.pem \
	tls-certs/ossl-client-key.pem \
	tls-certs/ossl-client-certchain.pem \
	tls-certs/ossl-clientbrok-cert.pem \
	tls-certs/ossl-clientbrok-key.pem \
	tls-certs/ossl-server-cert.pem \
	tls-certs/ossl-server-key.pem \
	tls-certs/ossl-server-certchain.pem
