"""Exercise the input boundary without borrowing files from outside the test tree."""

import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from driftdock import reader


class ReaderTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(dir=".")
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).name
        self.path = Path(self.base) / "audit" / "input.json"
        self.path.parent.mkdir()
        self.path.write_bytes(b'{"example":"OK"}')
        self.manifest = self.path.as_posix()

    def invalid(self, code, fn, *args):
        with self.assertRaises(reader.Invalid) as caught:
            fn(*args)
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(str(caught.exception), code)

    def test_read_utf8_and_exact_bytes_in_chunks(self):
        self.path.write_bytes('{"label":"☁"}'.encode())
        self.assertEqual(reader.load_manifest(str(self.path)), {"label": "☁"})
        payload = b"test\r\n\x1a\0\xff" * 17000
        location = self.path.parent / "files" / "sample.app"
        location.parent.mkdir()
        location.write_bytes(payload)
        self.assertEqual(reader.artifact_sha256(self.manifest, "files/sample.app"),
                         hashlib.sha256(payload).hexdigest())

    def test_unsafe_components_fail_before_filesystem_access(self):
        paths = ["", "/", ".", "..", "../x", "a/../x", "./a", "a//b", "a/", "a/./b",
                 "\\\\server\\file", "/root", "C:relative", "D:/app", "alt:stream",
                 "AUX", "CoN.log", "lpt9.dat", "com0", "nul/a", "file.", "x. ",
                 "a\0b", "a\tb", "a/🦆", "X~1.exe", "a" * 81, "x/" * 120 + "a"]
        if os.name != "nt":
            paths.append("part\\file")
        with patch.object(reader, "_leaf", side_effect=AssertionError("path used")):
            for path in paths:
                with self.subTest(path=path):
                    self.invalid("invalid_path", reader.load_manifest, path)
                    self.invalid("invalid_path", reader.artifact_sha256, self.manifest, path)
            self.invalid("invalid_path", reader.artifact_sha256, self.manifest, "a\\b")

    def test_missing_files_are_redacted(self):
        self.invalid("manifest_unreadable", reader.load_manifest, self.base + "/private")
        self.invalid("artifact_unreadable", reader.artifact_sha256, self.manifest, "private")

    def test_reject_links_and_directories_before_read(self):
        (self.path.parent / "alias").hardlink_to(self.path)
        with patch("os.read", side_effect=AssertionError("unsafe read")):
            self.invalid("invalid_path", reader.load_manifest, self.manifest)
            self.invalid("invalid_path", reader.artifact_sha256, self.manifest, "alias")
            self.invalid("invalid_path", reader.load_manifest, self.base)

    def test_symlink_file_and_directory(self):
        # Both the designated root and its sibling are synthetic.
        sibling = Path(self.base) / "sibling"
        sibling.mkdir()
        target = sibling / "outside"
        target.write_bytes(b"{}")
        link = self.path.parent / "link"
        branch = self.path.parent / "branch"
        try:
            link.symlink_to(target.absolute())
            branch.symlink_to(sibling.absolute(), target_is_directory=True)
        except OSError as exc:
            if os.name == "nt" and exc.winerror == 1314:
                self.skipTest("This Windows account lacks symlink creation privilege")
            raise
        with patch("os.read", side_effect=AssertionError("followed a symlink")):
            for path in (link, branch / "outside"):
                self.invalid("invalid_path", reader.load_manifest, path.as_posix())
                relative = path.relative_to(self.path.parent).as_posix()
                self.invalid("invalid_path", reader.artifact_sha256, self.manifest, relative)

    @unittest.skipUnless(os.name == "nt", "Windows junction")
    def test_windows_junction_parent(self):
        import _winapi

        sibling = Path(self.base) / "sibling"
        sibling.mkdir()
        (sibling / "outside").write_bytes(b"{}")
        branch = self.path.parent / "branch"
        _winapi.CreateJunction(str(sibling.absolute()), str(branch.absolute()))
        with patch("os.read", side_effect=AssertionError("followed a junction")):
            self.invalid("invalid_path", reader.load_manifest, (branch / "outside").as_posix())
            self.invalid("invalid_path", reader.artifact_sha256, self.manifest, "branch/outside")

    @unittest.skipUnless(hasattr(os, "mkfifo"), "POSIX named pipe")
    def test_pipe_rejected_before_open(self):
        pipe = Path(self.base) / "pipe"
        os.mkfifo(pipe)
        with patch("os.read", side_effect=AssertionError("read a pipe")):
            self.invalid("invalid_path", reader.load_manifest, pipe.as_posix())

    def test_byte_limits(self):
        self.path.write_bytes(b"{}" + b" " * (reader.MAX_MANIFEST - 2))
        self.assertEqual(reader.load_manifest(self.manifest), {})
        with self.path.open("ab") as stream:
            stream.write(b"\n")
        with patch("os.read", side_effect=AssertionError("oversized read")):
            self.invalid("input_limit", reader.load_manifest, self.manifest)
            with patch.object(reader, "MAX_ARTIFACT", 1024):
                self.invalid("input_limit", reader.artifact_sha256, self.manifest, self.path.name)

    def test_changed_underlying_handle_rejected_before_first_read(self):
        sibling = self.path.parent / "other"
        sibling.write_bytes(b"{}")
        with patch("os.fstat", return_value=sibling.stat()), \
                patch("os.read", side_effect=AssertionError("changed file")):
            self.invalid("invalid_path", reader.load_manifest, self.manifest)

    def test_corrupt_json_and_ambiguous_values(self):
        for raw in (b"", b"[]", b"null", b"{}[]", b'{"a":1,}', b'{"s":"\xff"}',
                    br'{"s":"\ud800"}', br'{"\udfff": 1}', br'{"a":1,"\u0061":2}',
                    b'{"a":[{"b":1,"b":2}]}', b'{"a":NaN}', b'{"a":1e999}',
                    b'{"a":-Infinity}', b'{"a":Infinity}'):
            with self.subTest(raw=raw):
                self.path.write_bytes(raw)
                self.invalid("invalid_json", reader.load_manifest, self.manifest)

    def test_structural_limits(self):
        for raw in (b'{"a":' + b"[" * 16 + b"]" * 16 + b"}",
                    b'{"a":' + b"[" * 6000 + b"]" * 6000 + b"}",
                    b'{"a":[' + b"0," * 16383 + b"0]}",
                    b'{"a":9223372036854775808}', b'{"a":' + b"1" * 5000 + b"}"):
            self.path.write_bytes(raw)
            self.invalid("input_limit", reader.load_manifest, self.manifest)

    def test_depth_limit_ignores_quoted_delimiters(self):
        item = '\\\"{{[[' * 20
        for _ in range(reader.MAX_DEPTH - 1):
            item = [item]
        root = {"a": item}
        self.path.write_bytes(json.dumps(root).encode())
        self.assertEqual(reader.load_manifest(self.manifest), root)
        self.path.write_bytes(json.dumps({"a": root}).encode())
        with patch("json.loads", side_effect=AssertionError("too deeply nested")):
            self.invalid("input_limit", reader.load_manifest, self.manifest)
