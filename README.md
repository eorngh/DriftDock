# DriftDock

DriftDock is a local release check for Android apps that share a website
and backend with older installations.

The motivation is simple: passing the Android upload checks is not enough.
For example, a new app might call `orders.v2` while an older Trusted Web
Activity (TWA) still needs `orders.v1`. If the backend removes v1, the older
app can break even though the new app has the right package ID, version and
signing fingerprints.

DriftDock brings those checks together in one local report. It is a small
Python CLI, built to work offline without dependencies or API keys.

## Getting started

You'll need Python 3.10 or newer. Clone or extract the repository, then run
these commands from its root:

```sh
git clone https://github.com/eorngh/DriftDock.git
cd DriftDock
python -m driftdock examples/green.json
```

Try the failing example to see a report in the browser:

```sh
python -m driftdock examples/red.json --format html > review.html
```

Open `review.html` locally. The failing example exits with code 1 on purpose.

![DriftDock report showing a missing operation required by an older Android client](docs/report.png)

The examples all use the same Android metadata and fictional site. Only
the release evidence changes.

| Example | Exit code | What you'll see |
| --- | ---: | --- |
| [green.json](examples/green.json) | 0 | The supplied evidence agrees with the release policy. |
| [red.json](examples/red.json) | 1 | The old app still needs a server operation that the candidate removes. |
| [unknown.json](examples/unknown.json) | 2 | There isn't enough evidence to make a decision. |

Run the examples separately if your shell stops on nonzero exit codes. On
Windows, use PowerShell 7.4+ or Command Prompt for UTF-8 output redirection.
Use `python3` if that's your Python launcher.

## What it checks

- **Android:** package ID, upload and installed APK certificate fingerprints,
  version codes, and evidence of signing-key rotation when needed.
- **Web:** shared HTTPS origin, required file paths, and comparable file hashes.
- **Backend:** operations needed by both the new release and older clients.
- **Handoff:** recorded results of older-client, cache and rollback tests.

## Auditing your own release

Start with a copy of [the green example](examples/green.json). Save it as
`private/release.json` and replace the example values with observations from
your release. The `private/` folder is ignored by Git.

Use one Android variant, one installed-device cohort and one HTTPS origin
per audit. Record the highest Play version code across all tracks, keep the
upload certificate separate from the distributed APK certificate, and list
the files and operations your older clients actually need. Mark inventories
complete only when you've checked the full scope. If evidence is missing,
leave it unknown rather than guessing.

Before releasing, test an older installed app, a page controlled by the
previous service worker, and your rollback. Record the actual results.

```sh
python -m driftdock private/release.json
python -m driftdock private/release.json --format html > review.html
```

Optional local file hashing is available with `--inspect`. See the
[input guide](docs/input.md#local-inspection) before enabling it. DriftDock
does not read artifact paths from the manifest unless you pass that flag.

## Reading the result

| Status | Exit code | What to do |
| --- | ---: | --- |
| `pass` | 0 | The configured checks agree with the evidence. |
| `block` | 1 | Investigate a confirmed mismatch before releasing. |
| `unknown` | 2 | Collect the missing evidence. |
| `invalid` | 2 | Fix the manifest or local file access; no findings are published. |

JSON is the default output. The HTML report is a standalone document with
no scripts or external assets. Both formats omit the supplied package IDs,
URLs, certificate hashes and local file names. Review a report before
sharing it, and keep original evidence and credentials out of Git.

DriftDock is an evidence checker, not a signing or deployment tool. It
doesn't inspect APK or AAB signatures, query Play or Firebase, deploy a
site, or run the older-client tests for you. Local inspection checks file
bytes only. A passing report means the evidence you supplied satisfies
the configured checks; it isn't a guarantee of production readiness.

## Development

```sh
python -B -W error -m unittest discover -s tests -v
python -B -m driftdock examples/green.json
```

The tests use synthetic fixtures and the Python standard library. Use a
writable checkout without hard-linked files; extract a clean archive if
your workspace creates them. [CI](.github/workflows/ci.yml) runs on Linux,
macOS and Windows.

- [Manifest and report format](docs/input.md)
- [Platform behavior and companion tools](docs/positioning.md)
- [Contributing](CONTRIBUTING.md)

## License

See the [MIT license](LICENSE). Copyright-holder attribution is pending
confirmation. DriftDock is a working name and has not been checked for
trademark availability.
