# Graph Report - .  (2026-07-26)

## Corpus Check
- cluster-only mode — file stats not available

## Summary
- 356 nodes · 836 edges · 15 communities
- Extraction: 96% EXTRACTED · 4% INFERRED · 0% AMBIGUOUS · INFERRED: 33 edges (avg confidence: 0.83)
- Token cost: 0 input · 0 output

## Community Hubs (Navigation)
- Community 0
- Community 1
- Community 2
- Community 3
- Community 4
- Community 5
- Community 6
- Community 7
- Community 8
- Community 9
- Community 10
- Community 11
- Community 12
- Community 13
- Community 14

## God Nodes (most connected - your core abstractions)
1. `App` - 41 edges
2. `scan_project()` - 21 edges
3. `Config` - 19 edges
4. `AuditSettings` - 18 edges
5. `Project` - 18 edges
6. `run()` - 17 edges
7. `ScanReport` - 17 edges
8. `generate_example()` - 16 edges
9. `ConfigError` - 14 edges
10. `AuditFinding` - 14 edges

## Surprising Connections (you probably didn't know these)
- `No global or automatic project discovery` --semantically_similar_to--> `Global scanning prohibition`  [INFERRED] [semantically similar]
  UNSUPPORTED.md → docs/scanning.md
- `No shell execution or interpolation` --semantically_similar_to--> `Dotenv files as untrusted sensitive data`  [INFERRED] [semantically similar]
  UNSUPPORTED.md → docs/security.md
- `run()` --calls--> `config_path()`  [INFERRED]
  apps/cli/src/commands.rs → crates/envtui-config/src/lib.rs
- `run()` --calls--> `load_workspace()`  [INFERRED]
  apps/cli/src/commands.rs → crates/envtui-config/src/lib.rs
- `run()` --calls--> `validate_root()`  [INFERRED]
  apps/cli/src/commands.rs → crates/envtui-discovery/src/lib.rs

## Import Cycles
- None detected.

## Communities (15 total, 0 thin omitted)

### Community 0 - "Community 0"
Cohesion: 0.10
Nodes (30): AuditFinding, Option, active_scan_can_be_cancelled_and_joined(), App, draw(), draw_alerts(), draw_main(), draw_onboarding() (+22 more)

### Community 1 - "Community 1"
Cohesion: 0.10
Nodes (43): audit_entries(), audit_git(), audit_typos_and_case(), AuditError, AuditSettings, baseline_keys(), build_matrix(), credentialed_url() (+35 more)

### Community 2 - "Community 2"
Cohesion: 0.09
Nodes (30): AuditSeverity, deserialize(), EnvironmentEntrySummary, EnvironmentFile, EnvironmentFileKind, GitFileStatus, ParseDiagnostic, Project (+22 more)

### Community 3 - "Community 3"
Cohesion: 0.16
Nodes (29): AuditConfig, cache_path(), cache_status(), CachedFileMetadata, Config, config_path(), ConfigError, GitConfig (+21 more)

### Community 4 - "Community 4"
Cohesion: 0.20
Nodes (23): CommandFailure, doctor(), generate_example(), JsonEnvelope, print_audit(), print_generation_preview(), print_json(), print_sarif() (+15 more)

### Community 5 - "Community 5"
Cohesion: 0.17
Nodes (19): Arc, AtomicBool, CancellationToken, CandidateFile, compile_globs(), discover(), DiscoveryError, DiscoveryReport (+11 more)

### Community 6 - "Community 6"
Cohesion: 0.23
Nodes (21): EnvironmentEntry, ChangeKind, compare_existing(), contained_destination(), generated_example_never_copies_sensitive_values(), GenerationChange, GenerationError, GenerationPreview (+13 more)

### Community 7 - "Community 7"
Cohesion: 0.15
Nodes (18): Args, AuditSeverity, BaselineArg, Command, ConfigCommand, OutputFormat, Option, PathBuf (+10 more)

### Community 8 - "Community 8"
Cohesion: 0.22
Nodes (14): compile(), detects_tracked_and_ignored_files(), GitError, GitInspector, libgit2_version(), Error, GlobSet, Option (+6 more)

### Community 9 - "Community 9"
Cohesion: 0.11
Nodes (19): Bounded deterministic scan pipeline, Cargo workspace crate boundaries, Secret-safe application state, Non-assertive secret findings, Global scanning prohibition, Hard-excluded directories, Bounded partial deterministic scan results, Three-point root containment (+11 more)

### Community 10 - "Community 10"
Cohesion: 0.23
Nodes (17): needs_more_quoted_input(), parse(), parse_entry(), parse_quoted(), ParsedFile, ParseError, parses_supported_syntax_without_execution(), preserves_duplicates_and_multiline_quotes() (+9 more)

### Community 11 - "Community 11"
Cohesion: 0.20
Nodes (14): build_generation_preview(), handle_key(), install_panic_hook(), Drop, Option, Path, Result, Self (+6 more)

### Community 12 - "Community 12"
Cohesion: 0.61
Nodes (9): envtui, envtui-audit, envtui-config, envtui-core, envtui-discovery, envtui-generator, envtui-git, envtui-parser (+1 more)

### Community 13 - "Community 13"
Cohesion: 0.29
Nodes (7): envtui architecture, Audit rules, Scoped scanning, Security model, envtui, MVP product boundary, Unsupported features

### Community 14 - "Community 14"
Cohesion: 0.40
Nodes (5): Environment comparison baseline selection, Conservative typo detection, Stable ENV001–ENV012 audit codes, Environment key-presence matrix, Versioned JSON and SARIF audit output

## Knowledge Gaps
- **11 isolated node(s):** `Environment key-presence matrix`, `Versioned JSON and SARIF audit output`, `Atomic .env.example generation`, `Bounded background TUI scanning`, `Unsupported features` (+6 more)
  These have ≤1 connection - possible missing edges or undocumented components.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `App` connect `Community 0` to `Community 1`, `Community 2`, `Community 3`, `Community 4`, `Community 5`, `Community 6`, `Community 11`?**
  _High betweenness centrality (0.162) - this node is a cross-community bridge._
- **Why does `Config` connect `Community 3` to `Community 0`, `Community 2`, `Community 11`, `Community 4`?**
  _High betweenness centrality (0.149) - this node is a cross-community bridge._
- **Why does `run()` connect `Community 4` to `Community 3`, `Community 5`, `Community 7`?**
  _High betweenness centrality (0.118) - this node is a cross-community bridge._
- **Are the 7 inferred relationships involving `scan_project()` (e.g. with `scan()` and `classify_environment()`) actually correct?**
  _`scan_project()` has 7 INFERRED edges - model-reasoned connections that need verification._
- **What connects `Environment key-presence matrix`, `Versioned JSON and SARIF audit output`, `Atomic .env.example generation` to the rest of the system?**
  _11 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `Community 0` be split into smaller, more focused modules?**
  _Cohesion score 0.10083256244218317 - nodes in this community are weakly interconnected._
- **Should `Community 1` be split into smaller, more focused modules?**
  _Cohesion score 0.10241545893719807 - nodes in this community are weakly interconnected._