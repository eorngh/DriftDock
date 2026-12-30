# Changelog

## 0.2.0-rc.1

Release candidate for testing against [0.1.0](#010). The CLI still uses
Python 3.10+ and the standard library.

### Changes that can affect an audit

- A rotation record with a conflicting observed endpoint blocks even if the
  other fingerprint is missing. Matching partial evidence stays unknown.
- A file that changes or becomes impossible to recheck after its initial
  observation can yield `evidence_unstable` with exit code 2. This includes
  a new hard link detected before the second artifact is hashed. Existing
  invalid paths still fail their first check.
- Optional labels must fit the Unicode 15.0 printability limit and the
  running interpreter's printable set. Use printable ASCII across runtimes.
- Failed report writes return 2. Discard any output from that attempt.

### Understanding findings

- Check signer roles, rotation direction, the Play version ceiling and
  artifact positions using redacted field references.
- A reciprocal digest match points out a possible upload/device mix-up.
  Both mismatches remain blockers.
- Reports distinguish a listed operation with unknown compatibility from
  an unlisted requirement. They identify when a block relies on a complete
  inventory declaration.
- A web path may have both missing hash evidence and conflicting raw/gzip
  representations. The report describes both causes.
- The standalone HTML report highlights blockers and missing evidence,
  explains empty comparisons and improves navigation on narrow screens.

### Compatibility

Manifest and report schema versions remain 1. Existing status names and
exit codes are unchanged. Consumers should allow the optional
`web_delta.uncompared` and `error.action` fields and use check IDs and
states instead of matching prose. Some error codes and references are more
specific. See the [input and output guide](docs/input.md).

## 0.1.0

Initial offline audit of Android, shared web and server release evidence.
