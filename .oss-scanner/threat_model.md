# librelp threat model (OSS Scanner entry point)

librelp implements RELP, the Reliable Event Logging Protocol: a TCP protocol
with optional TLS (GnuTLS or OpenSSL) that carries syslog messages with
application-level acknowledgements. rsyslog uses it in imrelp (server) and
omrelp (client); other applications link it too. The library runs inside
the application's process and with its privileges.

The trust model in `/src/SECURITY.md` (sections "Trust Model" and
"Severity, CVEs, and Embargo") is authoritative. This file restates it for
the scanner and adds how to exercise the code in this image.

## Trust boundaries

Untrusted:

- RELP peers on the network, both servers (for librelp clients) and clients
  (for librelp servers), before and after the TLS handshake;
- every byte of a RELP frame: transaction number, command, data length,
  offers, message data, and the frame trailer;
- TLS peers the configuration should reject: wrong certificate, wrong
  fingerprint or name, or not in the permitted peers list;
- connection behaviour: timing, half-closed connections, many sessions,
  responses out of order or never sent.

Trusted (administrator authority, findings that need it are hardening):

- the application that uses librelp and every setting it applies through
  the API (TLS mode, certificates and keys, permitted peers, authentication
  mode, window size, maximum data size, callbacks);
- files only the administrator can write (certificates, keys, priority
  strings) and the process environment.

## Where to spend effort

1. Frame parsing and session state in `src/relpframe.c`, `src/relpsess.c`,
   `src/relpsrv.c`, `src/relpclt.c`, `src/offers.c` and the command handlers
   (`src/copen.c`, `src/cclose.c`, `src/scsyslog.c`, `src/scrsp.c`,
   `src/cserverclose.c`).
2. Transport and TLS in `src/tcp.c` and `src/gnutls_fingerprint.c`: handshake
   and retry state, peer authentication, permitted-peer matching, wildcard
   names, fingerprints, connection setup and teardown.
3. Send window, send queue and buffers (`src/sendq.c`, `src/sendbuf.c`),
   including resource use a peer can force (sessions, window, memory).

## Rating

A finding is a vulnerability only if an untrusted party controls input that
reaches the defect on a production build (optimized, no sanitizers) in a
supported configuration, and users would have to act. A rare option still
counts; it lowers the severity, not the class. Otherwise it is hardening.
When in doubt, rate it as hardening and say what proof is missing.

- Memory corruption reachable by an unauthenticated peer before or without
  TLS authentication: High, Critical only with shown control of execution.
- The same after successful TLS authentication of the peer: lower by one
  step; the peer is still untrusted for content.
- Authentication bypass (a peer the configuration should reject is
  accepted): High.
- Denial of service by one peer (crash, hang, unbounded memory or
  descriptor use): Medium when the default settings allow it, Low when it
  needs a non-default setting.
- Defects that need a malicious configured server for a librelp client:
  the server is untrusted for content, but say whether the attack needs a
  compromised server or works on the network path (plain RELP, TLS without
  peer verification).
- Races or use-after-free seen only under a sanitizer, with no effect on an
  optimized build after a documented attempt, and input-dependent
  `assert()` failures without memory corruption in the release build:
  hardening.
- Count a reproducer as triggered on any sanitizer report (ASan, UBSan) or
  crash, not only on the text a script looks for.

## How to exercise it in this image

- One in-tree ASan + UBSan build in `/src` with both TLS drivers. The
  library is `src/.libs/librelp.so` and `src/.libs/librelp.a`.
- `tests/receive` is a small RELP server and `tests/send` a small RELP
  client built on the library; run either with `-h` for options (TLS,
  certificates, permitted peers, authentication mode, driver). Test
  certificates are in `tests/tls-certs/`. A raw socket client (for example
  a short Python script, see `tests/dummyclient.py`) can send any bytes.
- Testbench: `make check TESTS="basic.sh tls-basic.sh"`; the scripts in
  `tests/` are the best reproducer templates.
- ASan leak detection is off by default (`ASAN_OPTIONS=detect_leaks=0`);
  enable it when needed, and for memory-growth claims show that memory
  grows with peer input.

## Things to leave alone

- Defects inside GnuTLS or OpenSSL (report upstream); librelp's use of
  their APIs stays in scope.
- Plain-TCP RELP without TLS provides no peer authentication or
  confidentiality by design.
- Test programs and scripts in `tests/` as a production surface.
- One-time leaks at shutdown or on setup errors.
- Unsigned integer wrap-around without a resulting memory or logic error.
