"""Optional inspection is explicit, scoped and separate from signer metadata."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from driftdock.audit import audit
from driftdock.reader import artifact_sha256


class Inspection(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=".")
        self.addCleanup(tmp.cleanup)
        folder = Path(Path(tmp.name).name)
        self.manifest = folder / "release.json"
        self.data = json.loads(Path("examples/green.json").read_bytes())
        self.file = folder / "synthetic.bin"
        self.file.write_bytes(b"demo bytes only")
        self.item = {"role": "upload", "path": self.file.name,
                     "sha256": hashlib.sha256(self.file.read_bytes()).hexdigest()}
        self.items = self.data["candidate"]["artifacts"] = [self.item]

    def check(self, status, inspect=True):
        self.manifest.write_text(json.dumps(self.data), encoding="utf-8")
        result = audit(self.manifest.as_posix(), inspect)
        self.assertEqual(result["status"], status, result)
        return result

    def test_hash_matched_and_changed_bytes_via_cli(self):
        result = self.check("pass")
        rows = {r["id"]: r for r in result["checks"]}
        self.assertIn("Local byte", rows["files.upload"]["evidence"])
        self.assertIn("Manual", rows["play.signer"]["evidence"])
        for code in (0, 1):
            process = subprocess.run(
                [sys.executable, "-B", "-m", "driftdock", self.manifest.as_posix(), "--inspect"],
                timeout=15, capture_output=True,
            )
            self.assertEqual(process.returncode, code, process.stderr)
            self.assertEqual(json.loads(process.stdout)["exit_code"], code)
            self.file.write_bytes(b"changed")

    def test_no_implicit_or_empty_inspection(self):
        with patch("driftdock.audit.artifact_sha256", side_effect=AssertionError("read")):
            self.check("unknown", inspect=False)
        self.items.clear()
        self.assertEqual(self.check("invalid")["error"]["code"], "no_artifacts")

    def test_missing_file_and_unsafe_path(self):
        self.item["path"] = "absent.bin"
        self.assertEqual(self.check("invalid")["error"]["code"], "artifact_unreadable")
        for bad in ("../file", "dir/./file", "dir\\file", "/tmp/file", "X:/file", "aux"):
            self.item["path"] = bad
            self.assertEqual(self.check("invalid", inspect=False)["error"]["code"], "invalid_path")

    def test_all_identities_validated_before_any_read(self):
        for override in ({"role": "device", "path": self.file.name.upper()},
                         {"role": "upload", "path": "other.bin"},
                         {"role": "device", "path": "../other.bin"}):
            with patch("driftdock.audit.artifact_sha256", side_effect=AssertionError("read")):
                self.items.append({**self.item, **override})
                self.check("invalid")
                self.items.pop()

    def test_crossed_digests_locate_the_other_role_without_accepting_it(self):
        other = self.file.with_name("second.bin")
        other.write_bytes(b"second sample")
        self.items.append(dict(role="device", path=other.name, sha256=self.item["sha256"]))
        self.item["sha256"] = hashlib.sha256(other.read_bytes()).hexdigest()
        with patch("driftdock.audit.artifact_sha256", wraps=artifact_sha256) as read:
            result = self.check("block")
        self.assertEqual([c.args[1] for c in read.call_args_list], [self.file.name, other.name])
        rows = {r["id"]: r for r in result["checks"]}
        self.assertEqual(result["counts"]["block"], 2)
        for i, item in enumerate(self.items):
            row = rows["files." + item["role"]]
            self.assertEqual(row["status"], "block")
            self.assertIn(f"candidate.artifacts[{i}].path", row["ref"])
            self.assertIn(f"candidate.artifacts[{1-i}].sha256", row["reason"])
            self.assertIn(self.items[1-i]["role"], row["reason"])
            self.assertNotIn(item["sha256"], str(result))

    def test_crossed_digests_require_two_observed_matches(self):
        other = self.file.with_name("second.bin")
        other.write_bytes(b"unrelated")
        self.items.append(dict(role="device", path=other.name, sha256=self.item["sha256"]))
        self.item["sha256"] = hashlib.sha256(b"expected").hexdigest()
        self.assertNotIn("reverse match", str(self.check("block")))
        with patch("driftdock.audit.artifact_sha256", side_effect=AssertionError("read")):
            self.assertNotIn("reverse match", str(self.check("unknown", inspect=False)))

    def test_identical_bytes_conflicting_signer_declarations(self):
        other = self.file.with_name("second.bin")
        other.write_bytes(self.file.read_bytes())
        self.items.append({**self.item, "path": other.name, "role": "device"})
        result = self.check("block")
        self.assertEqual([r["id"] for r in result["checks"] if r["status"] == "block"],
                         ["files.identity"])
        self.data["candidate"]["upload"]["signer"] = self.data["policy"]["app_cert"]
        self.data["policy"]["upload_cert"] = self.data["policy"]["app_cert"]
        self.check("pass")
