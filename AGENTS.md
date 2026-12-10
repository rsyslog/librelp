<!-- SPDX-License-Identifier: Apache-2.0 -->

# Notes for AI agents (and new contributors)

This file tells AI coding agents how to work on librelp. It applies to
humans just as well. Read it before you change anything. Machine-local
notes belong in `AGENTS.local.md`, which git ignores.

librelp is a small C library that implements RELP, the Reliable Event
Logging Protocol. Its main user is rsyslog (imrelp/omrelp). It runs in
production on a very large number of systems, so a pull request is judged
by whether it is correct, small and verified, not by its size.

## Before you start

- Security issues are never handled in public. If you think you found a
  vulnerability, stop and follow [SECURITY.md](SECURITY.md) (private
  report, AI use disclosure). Do not open an issue or a pull request for
  it. Clear hardening without an attack path may go to a public PR; if you
  are unsure, report privately.
- Read the code you change and its callers. Do not guess at function
  names, return codes or behaviour; check them in `src/`.
- One topic per pull request. Do not mix a fix with reformatting,
  renames or unrelated cleanup.

## Repository layout

- `src/` library sources. The public API is what `src/librelp.h`
  declares; everything else is internal. Note that the linker exports
  every non-static symbol matching `^relp[^_]*$` (see `src/Makefile.am`),
  which includes some internal functions; applications must not use
  those, and they are not part of the API. Do not rename existing
  symbols.
- `src/relpframe.c`, `src/relpsess.c`, `src/offers.c` framing, sessions
  and offers; `src/tcp.c` sockets and TLS (GnuTLS and OpenSSL);
  `src/c*.c` / `src/sc*.c` command handlers.
- `doc/relp.md` the RELP protocol specification.
- `tests/` test programs (`send`, `receive`, and small `*.c` programs) and
  the shell tests (`*.sh`) that drive them through
  `tests/test-framework.sh`.
- `devtools/` CI and container helper scripts; `.github/workflows/` the
  GitHub Actions jobs.
- `ChangeLog` user-visible changes, newest version first.

## Build and test

```sh
autoreconf -fi
./configure --enable-tls --enable-tls-openssl   # both TLS backends
make
make check
```

TLS needs OpenSSL 1.1.1 or newer, or GnuTLS 3.6.5 or newer. Also check a
build without TLS when you touch `src/tcp.c` or the build system:

```sh
./configure --disable-tls --disable-tls-openssl && make check
```

If autoconf-archive is installed, configure in a git checkout enables a
strict warning set (`AX_COMPILER_FLAGS`) with warnings as errors, as CI
does. Install it, and fix warnings instead of silencing them.

`tests/test-suite.log` and the `tests/*.log` files show why a test failed.
Tests ending in `-vg.sh` run under valgrind; they need valgrind installed
(`--disable-valgrind` skips them).

`devtools/devcontainer.sh` runs a command in the rsyslog development
container, which the container-based CI jobs use. Other jobs run directly
on the GitHub-hosted runners; see `.github/workflows/`.

## Rules for changes

- **Tests.** A bug fix comes with a test that fails without the fix, where
  that is possible. New behaviour comes with a test. Add the `.sh` file to
  the right list in `tests/Makefile.am` (`TESTS`, or one of the TLS or
  valgrind lists) so that it runs and is shipped in the tarball. Use a new
  `tests/*.c` program only when `send` and `receive` cannot do the job.
- **API and ABI.** Do not change or remove existing declarations in
  `librelp.h`. The library keeps the soname `librelp.so.0`; existing
  applications must run unchanged. New public functions may be added to
  `librelp.h`; existing signatures and structures are never changed.
  The libtool version-info is set by the maintainer at release time, not
  in a pull request.
- **Protocol.** librelp must keep working with older librelp versions
  and other RELP implementations on the other end. If code and
  `doc/relp.md` disagree, say so in the PR; do not silently change either.
- **Style.** Follow the style of the surrounding code: tabs, its brace style,
  `ENTER_RELPFUNC` / `CHKRet()` / `ABORT_FINALIZE()` / `finalize_it:` /
  `LEAVE_RELPFUNC` for error handling, C99. `devtools/check-codestyle.sh`
  runs the style checker (`rsyslog_stylecheck`, included in the rsyslog
  development container).
- **License.** librelp is Apache-2.0. Every new file starts with an SPDX
  license identifier line for Apache-2.0; copy it from an existing file of
  the same type. Do not copy code from other projects. The REUSE CI job
  checks the headers.
- **ChangeLog.** Add an entry for every user-visible change to the
  "unreleased" section at the top of `ChangeLog`: one summary line with
  the issue or PR number, then a few lines on what changes for users.
  Follow the existing entries.

## Commits and pull requests

- One commit per pull request. If review needs changes, amend and
  force-push your own branch.
- The commit message is the main documentation of the change. Write it
  like the existing ones (for example the commit "tls: require OpenSSL
  1.1.1 and GnuTLS 3.6.5"):
  - subject `area: what changes`, no final period,
    about 70 characters at most;
  - the motivation first: what was wrong or missing, and why it matters;
  - only claims you have checked, with concrete facts (function names,
    versions, test names, what you ran and what it printed);
  - what does **not** change (behaviour, API, configuration);
  - `Closes #N` for the issue it fixes.
- Say how an AI was used. A change written with an AI agent carries a
  `Co-Authored-By:` trailer for it. The PR description names the tool and
  the exact model and version, says what was generated and what a human
  checked, and says `AI use: none` for changes made without AI. This
  matches the disclosure that [SECURITY.md](SECURITY.md) asks for in
  reports.
- Run `make check` (and the no-TLS build where relevant) before you open
  the pull request, and say in the description what you ran.
- The maintainer reviews and merges. Do not ask for a merge of a PR whose
  CI is red.

## What we do not want

- Pull requests that "improve" code without a concrete problem: mass
  reformatting, renames, rewriting working code in another style, or
  adding abstraction layers.
- Unverified claims in code comments, commit messages or PR
  descriptions ("this fixes a race", "this is faster") without evidence.
- Changes generated from a scanner or AI finding without a reproducer or
  an explanation of how the code is reached.
- Edits to generated files (`configure`, `Makefile.in`, `aclocal.m4`) or
  to files copied in from Autoconf, Automake or Libtool.
