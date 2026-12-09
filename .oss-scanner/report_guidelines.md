# How we would like reports written

## Layout and length
- One root cause per report. If the same root cause is reachable through
  several commands or code paths, list all of them in one report.
- Sections in this order: Summary, Affected component, Preconditions,
  Reproduction, Impact, Suggested fix.
- Keep it short: about one page plus the reproducer.

## What every report should state
- The affected source file and function, and which side is affected
  (RELP server, RELP client, or both).
- The minimal setup that reaches the code: TLS on or off, TLS driver
  (GnuTLS or OpenSSL), authentication mode, permitted peers, and any setting
  that differs from the library defaults (window size, maximum data size).
- Who controls the input: unauthenticated network peer, TLS-authenticated
  peer, configured RELP server, or the application/administrator.
- The exact sink, the missing or insufficient guard, and the demonstrated
  impact.
- A reproducer that runs against the in-tree build: the tests/receive or
  tests/send command line (or a small program using the API), the input
  bytes (hex or a small script), and the sanitizer output or other observed
  result.
- The librelp git commit that was tested.

## Style
- Plain text or simple Markdown. Start the title with the area, for
  example "relpframe: ..." or "tls: ...".
- Use wording that matches the proof. If a step is not demonstrated, say so
  instead of assuming it. Do not use "RCE" or "arbitrary code execution"
  unless it has been shown.
