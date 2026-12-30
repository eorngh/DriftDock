# Manifest v1

[Complete example](../examples/green.json) · [Quickstart](../README.md) · [Platform sources](positioning.md)

One manifest describes one existing Android app and its candidate replacement.
The target is a single Play version sequence and a single shared live HTTPS
origin. Evaluate other variants or signing cohorts separately. A test track
does not isolate clients that use the same web URL.

## Structure

Supply a UTF-8 JSON object without a BOM. Unknown fields, repeated keys and
ambiguous identities are errors. All fields below are required unless marked
optional. A nullable field must still be present. Use integer values for
version codes, never strings, floats or booleans.

| Top-level field | Contents |
| --- | --- |
| `schema` | Integer `1`. |
| `label` | Optional. Up to 120 printable code points. Kept out of both reports. |
| `policy` | Trusted expectations. |
| `current` | Highest used Play code, installed device, older-client dependencies and two inventories. |
| `candidate` | Upload, candidate device APK, proposed inventories and handoff evidence. Optional lineage and local artifacts. |

No private keys, account data, credentials, customer data or logs belong in
this file. Leave out secret material even when keeping the manifest local.

A label must be printable both on the running Python version and under
the bundled Unicode 15.0 printability limit. For portability across Python
versions, use printable ASCII or omit this optional field.

### Policy

| Key | Meaning |
| --- | --- |
| `package` | Application ID. At least two dot-separated ASCII segments, each starting with a letter followed by letters, digits or underscores. Maximum 255 characters. Case-sensitive. |
| `origin` | Canonical lowercase HTTPS origin such as `https://example.invalid`. ASCII DNS-style names with at least two labels. No port, trailing slash, path, credentials or query. Maximum 261 characters. |
| `upload_cert` | SHA-256 fingerprint of the registered Play **upload** certificate. |
| `app_cert` | SHA-256 fingerprint expected on the **distributed candidate APK** for this cohort. |
| `required_paths` | One or more exact web file paths the proposed site must serve. |
| `required_operations` | Compatible server operations required for the new release. Use an empty array only if none are needed. |

All fingerprints and digests are exactly 64 hexadecimal characters. Case is
ignored for hex only. Remove certificate display separators before entry.
The upload and app signing roles can have the same certificate.

### Current and candidate

| Location | Type and purpose |
| --- | --- |
| `current.highest_play_code` | Integer 0 through 2100000000, or `null` if unknown. Zero asserts no earlier Play upload. Include inactive tracks and used codes. |
| `current.device` | Installed Android binary record. |
| `current.legacy` | Object with `paths` and `operations` arrays. Include every dependency still needed by older shells and cached clients. An empty array declares no dependencies of that type. |
| `candidate.upload` | Binary record of the file intended for Play. |
| `candidate.device` | Binary record of the APK for the target device cohort. Use unknowns if no distribution evidence is available. |
| `current.web`, `candidate.web` | File inventories for the existing and proposed sites. |
| `current.server`, `candidate.server` | Operation inventories for the existing and proposed backends. |
| `candidate.handoff` | Optional object. Missing fields or object yield unknown findings. |
| `candidate.lineage` | Optional object for a specific signing transition. |
| `candidate.artifacts` | Optional array of local byte comparisons. |

### Android binary records

Use `package`, `version_code`, `signer` and `source` for each binary.
The first three may individually be `null`, leaving the associated checks
unknown. A version is a positive integer through 2147483647. The signer is
the SHA-256 fingerprint of the one signing certificate for this record.

- `source: "manual"` means the operator supplied metadata.
- `source: "external_tool"` means the operator transcribed a tool result.
  DriftDock neither runs that tool nor authenticates its output.

All package IDs must match policy. The new upload code must exceed
`current.highest_play_code` and stay at or below 2100000000. This deliberately
strict project rule excludes parallel multi-APK version ranges. Device
comparison permits equality with the installed code. It does not predict
whether Play will offer an update. Candidate upload and device codes must
also agree for this one-variant model.

Compare the upload signer to `upload_cert` and the new APK signer to
`app_cert`. Then compare the installed and candidate APK signers. A change
requires a `candidate.lineage` object containing `from` (installed fingerprint),
`to` (candidate fingerprint) and `verified` (boolean). True asserts that an
external verifier confirmed **this directed transition** for the cohort.
Without that confirmation the transition is unknown. Contradictory
endpoints block, even when a different transition was verified. Do not
supply a rotation for an unchanged signer. A confirmed rotation cannot
override a wrong candidate certificate.

If one device fingerprint is missing, the observed endpoint still has to
agree with the corresponding end of any supplied transition. A conflict
blocks. Otherwise the transition stays unknown until the missing observation
is collected. A declaration never fills in a missing observation.

For a missing upload or device signer, `ref` identifies the empty
observation. For a mismatch it points to the observation and the policy
certificate for that role. These references contain field names only.
Use the continuity finding's `ref` to identify the records to check. For example,
`current.device.signer / candidate.lineage.from` points to the installed
fingerprint and the recorded start. A reversed pair is reported separately
from an unrelated pair. Obtain the record for this exact device cohort and
verify the direction before recording confirmation. If an upload fingerprint
matches only the app signing policy or vice versa, check the source of the
record. DriftDock never substitutes the other certificate or swaps roles.

If the highest used Play code is already 2100000000, no larger code
fits the limit. Recheck the reported history and variant. A missing
proposed code still leaves that check unknown.

### Web inventories

| Field | Meaning |
| --- | --- |
| `origin` | Canonical HTTPS origin or `null`. An origin conflict blocks and suppresses the cross-site delta. |
| `complete` | Boolean. A partial web inventory always leaves the overall file comparison unknown unless a blocker takes precedence. |
| `files` | Array of objects containing `path`, `sha256` and `representation`. |
| `missing` | Optional array of paths confirmed absent even if the inventory is partial. |

Use literal, case-sensitive paths such as `/index.html`. Up to 512 characters,
with slash-separated segments made of ASCII letters, digits and `._~-`.
No empty, dot or parent segments. Resolve rewrites and routes before recording
the corresponding file paths. The audit has no HTTP, redirect or routing model.

The digest covers either original file bytes (`raw`) or an exact gzip stream
(`gzip`). A null digest or representation is unknown. A raw/gzip pair at a
common path is unknown even if both strings match. Gzip metadata can change
a digest without changing decompressed content. Use the exact uploaded bytes
for a Hosting REST deployment comparison and confirm the representation of
any exported listing. Finish pagination and check version and file status.

Same-path hash differences and one-sided paths are informational unless a
required path disappears. Adding and removing build names does not establish
feature loss. The report counts observed changes, including on partial lists.
It makes no assertion that equal bytes imply equal behavior.

### Server inventories and dependency rules

Supply `complete` (boolean) and `operations` (array of objects with `id`
and `status`). Each case-sensitive ID starts with an ASCII letter, then up
to 95 ASCII letters, digits or `._-`. Use stable contract IDs including
version and region where relevant. `orders.v1` and `orders.v2` are distinct.
A listed name alone is insufficient to claim payload compatibility.

| Observation | Required contract outcome |
| --- | --- |
| `compatible` | Pass on the supplied compatibility assessment. |
| `incompatible` or `missing` | Block even when the list is partial. |
| `unknown` | Unknown, including in a complete list. |
| Omitted from a complete list | Block. Completeness asserts exhaustive scope. |
| Omitted from a partial list | Unknown. If all required operations are positively covered, a partial list alone does not block. |

Apply the same presence rules to required paths. Check **current** inventories
against the legacy arrays to establish the baseline. Check **candidate**
inventories against the union of legacy and policy arrays. An overlap is
checked once per side and uses the legacy reference. A known baseline break
blocks even if the candidate repairs it, so the team can reconcile the
discrepancy. Optional operations are informational. There is no inference
of compatibility from matching names or identical hosting hashes.

For an explicitly `unknown` operation, the report points to the contract
and to the matching `operations[i].status` in the inventory. These indexes
can differ. For a required operation omitted from a complete inventory,
check the referenced `server.complete` declaration and the inventory scope.

### Shared-origin handoff

Use three fields in `candidate.handoff`. Each accepts `confirmed`, `failed`
or `unknown`. Failures block. All three confirmations are required even if
no common path has changed. Store supporting test records outside this file.

| Field | Evidence to collect for the candidate |
| --- | --- |
| `older_clients` | Run a supported older installed shell through the required API flows on the candidate site. |
| `cache` | Exercise an already controlled tab, refresh, worker activation and recovery from stale assets. |
| `rollback` | Rehearse returning to a compatible web and backend combination with clients still active. |

### Local inspection

Each item in `candidate.artifacts` has a `role` (`upload` or `device`),
`path` relative to the manifest directory and `sha256` of the exact local
bytes. One item per role. Use separate paths, unique ignoring case. Identical
digests paired with conflicting single signers block. No archive is unpacked.

This example uses three ASCII bytes, `abc`, without a trailing newline.
Place the array in the candidate object of a private manifest.

```json
[
  {
    "role": "upload",
    "path": "fixture.bin",
    "sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
  }
]
```

```sh
python -m driftdock private/release.json --inspect
```

A matching digest establishes agreement with the supplied digest only.
It cannot bind a package ID or signer to the file. An uninspected listed
artifact is unknown. Requesting inspection without artifacts or failing
to read a file makes the audit invalid. Use only reviewed inputs and
dedicated directories containing intended audit files.

If two distinct declared file digests match the observed files in reverse,
both mismatches still block. Verify both file selections and the original
records. DriftDock never reassigns the files.

Inspection records file identity, size, modification time and link count,
plus status-change time on POSIX. It checks the manifest again before
returning a result. With `--inspect`, it records all artifact paths before
hashing the first file and checks them again before returning. These checks
can miss changes between observations and changes after the final lookup.

## Input limits

- At most 256 KiB for the manifest, 16 levels of containers, 16384 JSON values
  including containers and 128 MiB per artifact. At most 512 items per
  inventory array and 64 entries per dependency array.
- The CLI accepts a relative manifest path below the working directory,
  including native separators on Windows. Artifact paths always use `/`.
  Each path has at most 240 ASCII characters and each segment has at most
  80. Use letters, digits, underscores, hyphens and interior periods.
  Absolute paths, leading or trailing periods, device names, empty segments,
  symlinks, reparse points, hard links and nonregular files are rejected.
- Use a trusted, stationary directory. Do not race the audit with a build,
  swap directories under it or use an untrusted mount. File identity and
  size guards do not provide a filesystem sandbox against concurrent writers.
- Duplicate identities within a list and conflicting presence/absence
  declarations are invalid. Input validation finishes before artifact reads.

## Output v1

Stdout is one UTF-8 JSON object or one HTML document. Use the process exit
code and JSON `status`. Invalid inputs (2) have no checks and a redacted
`error.code`, sometimes with `error.field`. CLI syntax errors instead print
usage to stderr and exit 2. For valid input, block (1) takes precedence
over unknown (2), which takes precedence over pass (0). Info is neutral.

For an incomplete or failed write to stdout, the CLI exits with code 2
and attempts to warn on stderr. An error writing the report may leave a
prefix or even an apparently complete document. Discard the output on any
write error, invalid document or mismatch between the process exit code and
the reported code. Keep stderr separate. A successful write cannot confirm
that another program saved the report.

- `report_schema`, `version`, `status`, `exit_code`, `scope`, `counts`
  and `checks` are always present.
- Each check has `id`, `title`, `status`, `evidence` and `reason`. Findings
  that need attention include `action`. Optional `ref` locates an input slot
  or the first affected hash pair. IDs and references use **zero-based**
  indexes. Human titles number items from one. Keep dependency order stable
  if comparing reports over time.
- When origins agree, `web_delta` counts `same`, `changed`, `current_only`,
  `candidate_only`, `mixed` (different representations) and `incomplete`
  (missing hash evidence). These counts can overlap. A known raw/gzip pair
  with a missing digest counts once in both `mixed` and `incomplete`. It
  contributes to neither `same` nor `changed`. A missing representation
  alone cannot establish a mixture. A one-sided path can also be incomplete.
  The first gap follows candidate file order, checking both sides of each
  pair, then current-only files in their original order. The hash finding
  reports the path count for each observed problem in JSON and HTML.
  If both problems occur, `ref` still marks the first one. The action
  identifies the first example of the other problem, even when it affects
  the same path. Recheck after correcting the observations. Use the numeric
  `web_delta` fields for automation, as diagnostic text can change.
- When `mixed` or `incomplete` is nonzero, `web_delta.uncompared`
  counts common paths that could not be compared. Count each such path
  once, even if both causes apply. One-sided gaps do not increase this count.
- If an artifact path is invalid or inspection fails, `error.field` locates
  its input slot, for example `candidate.artifacts[1].path`. The path itself
  is withheld. For `invalid_path`, check the relative path and use ordinary
  files outside linked directories. A managed checkout may create hard links.
  Extract a trusted copy in a fresh directory if necessary.
- If a previously recorded input changes or its path cannot be rechecked,
  `error.code` can be `evidence_unstable`. Follow `error.action` and rerun
  the whole audit with stable copies. No partial checks or web delta are
  issued. A hard link present from the outset still yields `invalid_path`.
- The CLI emits neither timestamps nor scores. Repeating a run with the same
  valid input, runtime, software version, flags and stable inspected files
  gives the same output. Keep the original manifest separately for traceability.
