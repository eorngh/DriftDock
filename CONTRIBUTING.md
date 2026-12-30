# Contributing

Run from a clean checkout with Python 3.10 or later. The audit and all
tests use the standard library.

```sh
python -B -W error -m unittest discover -s tests -v
python -B -m driftdock examples/green.json
```

## Where to change a rule

| Module in `driftdock/` | Responsibility |
| --- | --- |
| `reader.py` | Bounded path traversal, byte inspection, strict JSON decoding |
| `schema.py`, `_label.py` | Closed v1 schema, printable labels, limits and identity uniqueness |
| `android.py` | Play and installed-device comparisons |
| `shared.py` | Web and server dependencies, hash delta and handoff |
| `audit.py` | Coordination, explicit local inspection and redacted failures |
| `result.py` | Findings, stable machine output and exit precedence |
| `html.py`, `theme.py` | Escaped standalone HTML and inline visual assets |
| `__main__.py` | CLI syntax and UTF-8 output |

Add a failing regression case before changing a rule. Cover a known match,
a known mismatch and a gap in the evidence. Preserve IDs and exit behavior
within a report version. Update the [input guide](docs/input.md) and the
three examples together for contract changes.

## Review checklist

- Use synthetic data under `example.invalid` only. Keep private manifests
  and binaries in an ignored directory. Do not attach real logs or secrets.
- Never echo a value, input key, absolute path or exception string into a
  report. Use controlled messages and zero-based indexes. Escape all display
  text even when it currently comes from constants.
- Keep the audit offline. No service clients, account changes, executable
  hooks, deployment steps or downloads belong in the CLI.
- Test both report formats, determinism and all exit states. Use a fresh
  extract if a managed workspace hard-links tracked files.
- Review the [evidence boundary](docs/positioning.md) when describing results.
  Keep platform behavior separate from stricter project decisions.
