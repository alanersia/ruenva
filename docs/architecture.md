# Architecture

`apps/cli` owns argument parsing, exit codes, terminal setup, tracing, and
explicit user actions. Library dependencies flow inward:

```text
core
├── config
├── discovery
├── parser
└── git
    └── audit (scan coordinator and sanitized report)
        ├── generator
        └── tui
            └── cli
```

The coordinator runs on a joined background thread in the TUI. Discovery is
single-threaded and filename-sorted. Candidate paths enter a bounded channel;
at most the configured worker count reads and parses them. Results return
through another bounded channel, are sorted again, audited, converted to
masked summaries, and only then enter application state.

The UI thread polls terminal input and scan events. Replaceable progress
events use `try_send`; completion and error events are retained. Cancellation
is a shared atomic flag checked during discovery and before reads. No worker
is detached, and shutdown joins all workers.

Domain types and machine-readable output are terminal-independent.
Configuration and JSON reports are versioned. The cache stores only canonical
path, modification time, size, and an optional content-fingerprint field; it
never stores environment values.

