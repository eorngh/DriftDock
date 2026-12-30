"""Run with python -m driftdock from a trusted checkout."""

import argparse
import io
import json
import os
import sys

from . import __version__
from .audit import audit
from .html import render


class Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse normally echoes untrusted values, including paths and secrets.
        self.print_usage(sys.stderr)
        self.exit(2, "Invalid arguments. See --help.\n")


def _write_bytes(stream, payload: bytes, *, direct: bool) -> None:
    # Avoid a second attempt to flush a broken CLI pipe at interpreter shutdown.
    # A redirected stream owned by a caller keeps its own buffering semantics.
    if direct and isinstance(stream, io.BufferedWriter):
        stream.flush()
        stream = stream.raw
    remaining = memoryview(payload)
    while remaining:
        written = stream.write(remaining)
        if not written or written < 0:
            raise OSError("No output progress")
        remaining = remaining[written:]
    stream.flush()


def write_report(payload: bytes) -> None:
    _write_bytes(sys.stdout.buffer, payload, direct=sys.stdout is sys.__stdout__)


def _warn_incomplete() -> None:
    # Never append a diagnostic to a partial report. The same consumer may
    # have closed both pipes, so a failed warning must not change the exit.
    warning = "Incomplete report. Discard any output and retry."
    stream = sys.stderr
    if stream is None:
        return
    try:
        if stream is sys.__stderr__:
            _write_bytes(stream.buffer, (warning + os.linesep).encode("ascii"), direct=True)
        else:
            stream.write(warning + "\n")
    except (OSError, ValueError):
        pass


def main(argv=None):
    # argparse may query terminal capabilities before the first report write.
    if sys.stdout is None or getattr(sys.stdout, "closed", False):
        _warn_incomplete()
        return 2
    parser = Parser(prog="driftdock", allow_abbrev=False,
                    description="Audit Android, shared web and server continuity offline.")
    parser.add_argument("manifest", help="relative path below the working directory to v1 JSON")
    parser.add_argument("--format", choices=("json", "html"), default="json",
                        help="UTF-8 output on stdout (default JSON)")
    parser.add_argument("--inspect", action="store_true",
                        help="hash the listed local artifacts under the manifest directory")
    parser.add_argument("--version", action="version", version="DriftDock " + __version__)
    args = parser.parse_args(argv)
    data = audit(args.manifest, args.inspect)
    output = (render(data) if args.format == "html" else
              json.dumps(data, sort_keys=True, ensure_ascii=True, indent=2))
    try:
        write_report((output + "\n").encode("utf-8"))
    except (OSError, ValueError):
        _warn_incomplete()
        return 2
    return data["exit_code"]


if __name__ == "__main__":
    raise SystemExit(main())
