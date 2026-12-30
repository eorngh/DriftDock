"""The CLI verdict is usable only after the complete report has been delivered."""

from contextlib import redirect_stderr, redirect_stdout
import io
import os
import subprocess
import sys
import unittest

from driftdock.__main__ import main


class Sink:
    def __init__(self, mode):
        self.mode = mode
        self.buffer = self
        self.data = bytearray()

    def write(self, block):
        if self.mode == "none":
            return None
        if self.mode == "zero":
            return 0
        if self.mode == "interrupt" and self.data:
            raise BrokenPipeError("untrusted-marker")
        part = block[:701]
        self.data.extend(part)
        return len(part)

    def flush(self):
        if self.mode == "flush":
            raise OSError("untrusted-marker")


class ReportDelivery(unittest.TestCase):
    def emit(self, fmt, mode, name="green"):
        out = Sink(mode)
        with redirect_stdout(out), redirect_stderr(io.StringIO()) as err:
            code = main([f"examples/{name}.json", "--format", fmt])
        return code, bytes(out.data), err.getvalue()

    def test_short_writes_complete_the_exact_report(self):
        for fmt in ("json", "html"):
            for name, expected in (("green", 0), ("red", 1), ("unknown", 2)):
                with self.subTest(fmt=fmt, name=name):
                    with io.TextIOWrapper(io.BytesIO(), encoding="utf-8") as all_bytes, redirect_stdout(all_bytes):
                        self.assertEqual(main([f"examples/{name}.json", "--format", fmt]), expected)
                        all_bytes.flush()
                        complete = all_bytes.buffer.getvalue()
                    code, body, err = self.emit(fmt, "short", name)
                    self.assertEqual((code, err), (expected, ""))
                    self.assertEqual(body, complete)

    def test_stalled_interrupted_or_unflushed_report_cannot_signal_success(self):
        for fmt in ("json", "html"):
            for mode in ("none", "zero", "interrupt", "flush"):
                with self.subTest(fmt=fmt, mode=mode):
                    code, body, err = self.emit(fmt, mode)
                    self.assertEqual(code, 2)
                    self.assertEqual(err, "Incomplete report. Discard any output and retry.\n")
                    self.assertNotIn(b"untrusted-marker", body)
                    if mode == "interrupt":
                        self.assertEqual(len(body), 701)
                    elif mode != "flush":
                        self.assertFalse(body)

    def test_closed_output_pipe_never_looks_like_a_blocking_check(self):
        for fmt in ("json", "html"):
            with self.subTest(fmt=fmt):
                reader, writer = os.pipe()
                os.close(reader)
                with os.fdopen(writer, "wb") as sink:
                    process = subprocess.run(
                        [sys.executable, "-B", "-m", "driftdock", "examples/red.json", "--format", fmt],
                        stdout=sink, stderr=subprocess.PIPE, timeout=20,
                    )
                self.assertEqual(process.returncode, 2)
                self.assertEqual(process.stderr.splitlines(), [b"Incomplete report. Discard any output and retry."])
