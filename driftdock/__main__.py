"""Run with python -m driftdock from a trusted checkout."""

import argparse
import json
import sys

from . import __version__
from .audit import audit
from .html import render


class Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse normally echoes untrusted values, including paths and secrets.
        self.print_usage(sys.stderr)
        self.exit(2, "Invalid arguments. See --help.\n")


def main(argv=None):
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
    sys.stdout.buffer.write((output + "\n").encode("utf-8"))
    return data["exit_code"]


if __name__ == "__main__":
    raise SystemExit(main())
