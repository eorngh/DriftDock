"""Delivery failures keep exit 2 even if the diagnostic cannot be delivered."""

from contextlib import redirect_stderr, redirect_stdout
import io
import os
import subprocess
import sys
import unittest

from driftdock.__main__ import main


class FailingStream:
    def __init__(self):
        self.buffer = self
        self.prefix = b""

    def write(self, data):
        if not self.prefix and not isinstance(data, str):
            self.prefix = bytes(data[:37])
            return len(self.prefix)
        raise PermissionError("untrusted diagnostic")


class OutputChannels(unittest.TestCase):
    def test_closed_report_stream_gives_a_redacted_retry_hint(self):
        closed = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
        closed.close()
        for fmt in ("json", "html"):
            for out in (closed, None):
                with self.subTest(fmt=fmt, stream=type(out).__name__):
                    with redirect_stdout(out), redirect_stderr(io.StringIO()) as err:
                        code = main(["examples/green.json", "--format", fmt])
                    self.assertEqual(code, 2)
                    self.assertEqual(err.getvalue(), "Incomplete report. Discard any output and retry.\n")

    def test_warning_channel_is_optional_after_partial_report(self):
        closed = io.StringIO()
        closed.close()
        for fmt in ("json", "html"):
            for warning in (closed, None, FailingStream()):
                with self.subTest(fmt=fmt, warning=type(warning).__name__):
                    out = FailingStream()
                    with redirect_stdout(out), redirect_stderr(warning):
                        code = main(["examples/red.json", "--format", fmt])
                    self.assertEqual(code, 2)
                    self.assertEqual(len(out.prefix), 37)
                    self.assertNotIn(b"untrusted", out.prefix)

    def test_closed_report_and_diagnostic_pipes_keep_the_failure_code(self):
        for fmt in ("json", "html"):
            with self.subTest(fmt=fmt):
                reader, writer = os.pipe()
                os.close(reader)
                with os.fdopen(writer, "wb") as sink:
                    proc = subprocess.run(
                        [sys.executable, "-B", "-m", "driftdock", "examples/green.json", "--format", fmt],
                        stdout=sink, stderr=sink, timeout=20,
                    )
                self.assertEqual(proc.returncode, 2)
