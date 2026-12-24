# DriftDock

**Can an older Android shell still use the site after this release?**

DriftDock is an offline continuity audit for small Android teams sharing a
live web origin. Give it one JSON file with your release policy, current
observations and candidate observations. It checks the Play upload, the
installed app's update path, web files, server operations and shared-origin
handoff. Each finding explains its evidence and any unresolved action.

A typical failure is easy to miss. Both Android certificates match their
respective policies. The new app calls `orders.v2`, but an installed Trusted
Web Activity (TWA) still calls `orders.v1`. Removing that operation breaks
the older client even on a release intended for a Play testing track.

## Try it in one minute

Use Python 3.10+ from a fresh checkout or extracted archive. Run the commands
from the directory containing this README. No package installation, SDK,
API key or network connection is needed.

```sh
python -m driftdock examples/green.json
python -m driftdock examples/red.json --format html > review.html
python -m driftdock examples/unknown.json
```

Open `review.html` locally. The second and third commands intentionally
return nonzero codes. Run them individually if your shell stops on errors.
Use `python3` if that is your Python 3 launcher. For byte-preserving UTF-8
redirection on Windows, use PowerShell 7.4+ or Command Prompt.

| Synthetic input | Exit | What to look for |
| --- | ---: | --- |
| [green.json](examples/green.json) | 0 | Both client contracts are satisfied. A renamed optional bundle is informational. |
| [red.json](examples/red.json) | 1 | `server.candidate.legacy.0` points to `current.legacy.operations[0]`. The older operation is explicitly missing. |
| [unknown.json](examples/unknown.json) | 2 | A partial operation list, a raw/gzip comparison and two unconfirmed handoff steps leave four gaps. |

All three use **the same Android metadata**. The red example differs from
green by a single operation status. The fixtures use synthetic declarations
and illustrative hashes for `example.invalid`.

![The red report shows matching Android metadata and a blocking older-client operation](docs/report.png)

## Use your own evidence

1. Start with a local copy of the green example inside an ignored `private/`
   directory. Replace every example value. Choose one Android variant, one
   installed device cohort and one shared HTTPS origin per audit.
2. Set the policy from trusted records. Record the highest Play code across
   tracks, the installed APK and the union of dependencies of supported
   older clients. Keep versioned operation IDs distinct.
3. Collect the upload and distribution metadata separately. Mark each
   inventory complete only after checking its scope and pagination. Use
   `null` or `unknown` where the [v1 contract](docs/input.md) permits gaps.
4. Exercise an older shell, a browser under the previous service worker and
   a rollback. Record the outcomes for this exact candidate. A general
   confirmation cannot override a missing dependency.
5. Run the audit. Use the zero-based references in the report to locate
   observations privately. Keep original evidence and credentials out of Git.

```sh
python -m driftdock private/release.json > result.json
python -m driftdock private/release.json --format html > review.html
```

For optional local **byte** checks, see the [inspection example](docs/input.md#local-inspection).
An artifact listed without `--inspect` stays unknown. No file path in the
JSON can trigger a read without that flag.

## Read a decision

| Status | Exit | Meaning |
| --- | ---: | --- |
| `pass` | 0 | Configured comparisons agree with the supplied evidence. |
| `block` | 1 | At least one blocking mismatch. Other gaps remain visible. |
| `unknown` | 2 | Critical evidence is incomplete and no blocker was established. |
| `invalid` | 2 | Input, path or read failure. No audit findings are published. |

JSON is the default. Reports are deterministic and omit input values such
as labels, package IDs, URLs, certificate hashes and local file names.
HTML is a single static file with local navigation and no scripts, external
assets or telemetry. Review reports before sharing, as they reveal findings
and counts.

**Evidence boundary.** Matching fingerprints do not authenticate signatures
or establish key lineage. Tool results and handoff confirmations are supplied
by the operator. Local inspection computes SHA-256 over bytes. DriftDock does
not parse Android binaries, invoke signing tools, query services, deploy files,
predict store approval or certify production readiness.

## Development

```sh
python -B -W error -m unittest discover -s tests -v
python -B -m driftdock examples/green.json
```

Use a writable checkout with ordinary, single-link files. If your workspace
creates hard links, extract a clean source archive. Tests use synthetic files
and include real subprocess calls. Platform-specific link and FIFO cases
run where supported. [CI](.github/workflows/ci.yml) runs tests and the green CLI
example on Linux, macOS and Windows. It has no publishing step.

- [Input, decision rules and output contract](docs/input.md)
- [Comparison with focused tools and official sources](docs/positioning.md)
- [Maintenance and contribution guide](CONTRIBUTING.md)

## License

[MIT](LICENSE) draft, pending confirmation of the copyright holder before
publication. DriftDock is a working title. Name and trademark availability
have not been established.
