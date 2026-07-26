# Audit rules

| Code | Default severity | Meaning |
| --- | --- | --- |
| `ENV001_MISSING_KEY` | Warning | A selected baseline key is absent |
| `ENV002_DUPLICATE_KEY` | Warning | A key occurs repeatedly in one file |
| `ENV003_SECRET_IN_TRACKED_FILE` | Critical | A tracked value looks secret-like |
| `ENV004_NOT_GITIGNORED` | Error | A runtime dotenv file is not ignored |
| `ENV005_EXAMPLE_OUT_OF_SYNC` | Warning | Runtime and example keys differ |
| `ENV006_EMPTY_VALUE` | Warning | A baseline runtime key is empty |
| `ENV007_KEY_TYPO` | Warning | A conservative edit-distance match exists |
| `ENV008_SINGLE_ENV_KEY` | Info | A key exists in only one file |
| `ENV009_INCONSISTENT_KEY_CASE` | Warning | Case or separators differ |
| `ENV010_TRACKED_RUNTIME_FILE` | Error | A non-allowed runtime file is tracked |
| `ENV011_EXAMPLE_IGNORED` | Warning | A safe example file is ignored |
| `ENV012_SECRET_LIKE_VALUE` | Warning | An untracked value looks secret-like |

The automatic baseline is `.env.example`/example files when present and the
union otherwise. Library callers can select union, examples, one file, or
majority occurrence.

Typo checks skip keys shorter than five characters. Normalized equality checks
case and hyphen/underscore differences; Damerau-Levenshtein distance is at
most one for shorter keys and two for keys at least twelve characters long.
Suggestions never modify files.

Secret checks are configurable and testable. They do not prove that a value is
a credential and never place the raw value in a finding.

