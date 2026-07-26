# Security model

Dotenv files are untrusted, sensitive data. `envtui` never sources them,
invokes a shell for them, interpolates expressions, or resolves referenced
files. `$()`, backticks, and `${…}` remain literal and are marked dynamic.

Raw values live in zeroizing wrappers only while one scan is being parsed and
audited. Their `Debug` output is always `<redacted>`. Completed reports retain
key, line, flags, length, and masked preview only. Tracing fields contain
operation metadata and safe paths, never raw lines or values.

Secret detection is heuristic. It combines sensitive key fragments, known
prefixes, private-key headers, credentialed URLs, JWT structure, and entropy.
Messages always say “Potential secret-like value detected.” A tracked
potential secret is Critical; an untracked one is Warning.

Git access is read-only through embedded libgit2. No Git command, index edit,
ignore edit, commit, remote access, telemetry, or network request is made.

Generated files are contained below the canonical project root. Symlink
destinations are rejected. Existing files require confirmation or `--force`;
the new content is flushed and synced in a same-directory temporary file
before atomic persistence.

