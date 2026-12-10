# SPDX-License-Identifier: Apache-2.0
if OS_SOLARIS
then
	PTHREADS_CFLAGS = -pthread
else
if OS_AIX
	PTHREADS_CFLAGS = -qthreaded
else
	PTHREADS_CFLAGS = -mt
endif
endif

AM_CFLAGS=-fvisibility=hidden

lib_LTLIBRARIES = librelp.la

EXTRA_DIST = librelp.h

librelp_la_SOURCES = \
	librelp.h \
	relp.c \
	relp.h \
	relpsess.c \
	relpsess.h \
	relpframe.c \
	relpframe.h \
	tcp.c \
	tcp.h \
	sourcebind.c \
	sourcebind.h \
	sendq.c \
	sendq.h \
	sendbuf.c \
	sendbuf.h \
	offers.c \
	offers.h \
	relpclt.c \
	relpclt.h \
	relpsrv.c \
	relpsrv.h \
	scsyslog.c \
	scrsp.c \
	copen.c \
	cclose.c \
	cserverclose.c \
	dbllinklist.h \
	cmdif.h \
	compat/strndup.c
if ENABLE_TLS
librelp_la_SOURCES += gnutls_fingerprint.c gnutls_fingerprint.h
endif
librelp_la_CPPFLAGS = $(AM_CLFAGS) $(PTHREADS_CFLAGS) $(GNUTLS_CFLAGS) $(OPENSSL_CFLAGS) $(WARN_CFLAGS) $(HARDEN_CPPFLAGS)
librelp_la_CFLAGS = $(AM_CFLAGS) $(HARDEN_CFLAGS)
librelp_la_LIBADD = $(rt_libs) $(GNUTLS_LIBS) $(OPENSSL_LIBS)
# info on version-info:
# http://www.gnu.org/software/libtool/manual/html_node/Updating-version-info.html
librelp_la_LDFLAGS = -version-info 6:1:6 -export-symbols-regex '^relp[^_]*$$' $(HARDEN_LDFLAGS)

include_HEADERS = librelp.h
