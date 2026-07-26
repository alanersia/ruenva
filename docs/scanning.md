# Scoped scanning

Unrestricted global scanning is prohibited because it can cross security
boundaries, expose unrelated credentials, block on network or device
filesystems, consume unbounded resources, and inspect repositories whose owner
never authorized access. `envtui` therefore has no “scan everything” mode and
never chooses `/`, a whole home directory, mounted disks, Docker volumes,
`/proc`, `/sys`, `/dev`, `/run`, or package caches automatically.

Every scan begins with a path supplied by a CLI argument, a versioned workspace
manifest, or a project the user explicitly registered. The path must exist and
be a directory. It is canonicalized before traversal. Filesystem roots
(including Windows volume roots) are rejected. An explicitly supplied home
directory is accepted only with a visible warning.

Containment is enforced at three points:

1. Include/exclude globs are rejected when absolute or containing `..`, then
   matched against paths relative to the canonical root.
2. Every candidate is canonicalized and must start with the canonical root.
   With symlink following enabled, symlinked directories receive the same
   check before traversal.
3. The parser and generator canonicalize again immediately before each read or
   write, closing the normal discovery/read time-of-check gap.

Hard-excluded directory names are filtered before descent even if ignore-file
handling is disabled. `.gitignore`, `.ignore`, repository excludes, and global
Git ignore rules are respected by default. Hidden filtering is deliberately
disabled because dotenv filenames begin with a dot.

Depth, candidate count, per-file size, total bytes, and worker count are
bounded. Reaching a limit or encountering an inaccessible entry produces a
partial report with warnings. Traversal and final output are filename-sorted
for deterministic results.

