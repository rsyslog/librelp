# How we would like patches made

## Size and scope of a fix
- Fix the root cause, as narrowly as practical. If the same faulty pattern
  exists in a shared helper, fix the helper rather than one call site.
- Keep the public API and ABI in src/librelp.h unchanged unless the fix
  cannot work otherwise; say so in the commit message if it changes.
- No unrelated refactoring, renames or style changes in the same patch.
- Do not edit the ChangeLog file.

## Code style
- Follow the surrounding code: return codes of type relpRetVal, the
  CHKRet / ABORT_FINALIZE / finalize_it error-handling pattern, and free resources on
  every error path.
- Keep GnuTLS and OpenSSL code paths consistent: a fix in one TLS driver
  usually needs the matching change in the other.
- Comment only non-obvious invariants, such as a size calculation.

## Tests
- Add a regression test under tests/ that fails without the fix, as a shell
  test using tests/test-framework.sh (or a small C program next to it), and
  register it in tests/Makefile.am. Start the test with a short comment that
  says what it checks and how it decides pass or fail.

## Branch and commit message
- Against the default branch.
- Subject line in the form "area: what changed", for example
  "relpframe: bound data length before allocation". The body explains the
  root cause and the fix in plain words.
