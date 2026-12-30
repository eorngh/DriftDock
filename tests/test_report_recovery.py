"""Exercise synthetic input mistakes and the fields shown to the operator."""

from hashlib import sha256
import json
from pathlib import Path
import tempfile
import unittest

from driftdock.audit import audit
from driftdock.html import render


class ReportRecovery(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(dir=".")
        self.addCleanup(directory.cleanup)
        self.folder = Path(Path(directory.name).name)
        self.path = self.folder / "case.json"
        self.body = json.loads(Path("examples/green.json").read_bytes())
        self.candidate = self.body["candidate"]
        self.sample = self.folder / "synthetic-marker.bin"
        self.sample.write_bytes(b"sample")
        self.first = dict(role="upload", path=self.sample.name, sha256=sha256(b"sample").hexdigest())
        self.second = dict(role="device", path="other-marker.bin", sha256=sha256(b"other").hexdigest())
        (self.folder / self.second["path"]).write_bytes(b"other")

    def run_case(self, status, inspect=False):
        self.path.write_bytes(json.dumps(self.body).encode())
        data = audit(self.path.as_posix(), inspect)
        self.assertEqual(data["status"], status)
        self.assertEqual(data["exit_code"], {"pass": 0, "block": 1, "unknown": 2, "invalid": 2}[status])
        page = render(data)
        for hidden in (self.folder.name, self.sample.name, self.second["path"], self.first["sha256"]):
            self.assertNotIn(hidden, json.dumps(data) + page)
        return data, page

    def invalid(self, code, field, inspect=False):
        data, page = self.run_case("invalid", inspect)
        self.assertEqual(data["checks"], [])
        self.assertEqual(data["error"], {"code": code, "field": field})
        self.assertIn(field, page)
        return page

    def test_file_in_parent_position_is_an_invalid_path_on_both_platforms(self):
        child = self.sample.name + "/child"
        record = audit((self.folder / child).as_posix())
        self.assertEqual(record["error"], {"code": "invalid_path"})
        self.candidate["artifacts"] = [self.first, dict(self.second, path=child)]
        page = self.invalid("invalid_path", "candidate.artifacts[1].path", True)
        self.assertIn("directory", page)
        self.candidate["artifacts"][1]["path"] = "absent/child"
        self.invalid("artifact_unreadable", "candidate.artifacts[1].path", True)

    def test_same_endpoints_are_distinct_from_a_malformed_rotation_object(self):
        self.candidate["lineage"] = None
        missing = self.invalid("invalid_schema", "candidate.lineage")
        fingerprint = self.body["policy"]["app_cert"]
        self.candidate["lineage"] = {"from": fingerprint, "to": fingerprint.upper(), "verified": True}
        duplicate = self.invalid("duplicate_identity", "candidate.lineage.to")
        self.assertIn("object", missing)
        self.assertIn("different", duplicate)
        self.assertNotEqual(duplicate, missing)
        self.assertNotIn(fingerprint, duplicate)

    def test_verification_is_boolean_and_requires_external_confirmation(self):
        self.body["current"]["device"]["signer"] = "da" * 32
        rotation = self.candidate["lineage"] = {"from": "da" * 32, "to": self.body["policy"]["app_cert"]}
        for code in ("missing_field", "invalid_schema"):
            page = self.invalid(code, "candidate.lineage.verified")
            self.assertIn("boolean", page)
            self.assertIn("external", page)
            rotation["verified"] = "false"
        rotation["verified"] = False
        self.run_case("unknown")
        rotation["verified"] = True
        self.run_case("pass")

    def test_absent_signer_is_distinct_from_unknown_and_policy_is_required(self):
        del self.candidate["upload"]["signer"]
        page = self.invalid("missing_field", "candidate.upload.signer")
        self.assertIn("null", page)
        self.candidate["upload"]["signer"] = None
        self.run_case("unknown")
        del self.body["policy"]["upload_cert"]
        policy = self.invalid("missing_field", "policy.upload_cert")
        self.assertNotIn("use null", policy.lower())

    def test_index_follows_the_artifact_even_after_reordering(self):
        items = self.candidate["artifacts"] = [dict(self.second, sha256="cf" * 32), self.first]
        for index in (0, 1):
            for inspect, status in ((True, "block"), (False, "unknown")):
                data, page = self.run_case(status, inspect)
                row = next(r for r in data["checks"] if r["id"] == "files.device")
                slot = f"candidate.artifacts[{index}].path"
                self.assertIn(slot, row.get("ref", ""))
                self.assertIn(row["ref"], page)
                if inspect:
                    self.assertIn(f"candidate.artifacts[{index}].sha256", row["ref"])
            items.reverse()

    def test_identity_conflict_shows_both_digest_slots(self):
        (self.folder / self.second["path"]).write_bytes(b"sample")
        self.candidate["artifacts"] = [self.first, dict(self.second, sha256=self.first["sha256"])]
        data, page = self.run_case("block", True)
        issue = next(r for r in data["checks"] if r["id"] == "files.identity")
        for i in range(2):
            self.assertIn(f"candidate.artifacts[{i}].sha256", issue.get("ref", ""))
        self.assertIn(issue["ref"], page)

    def test_artifact_guidance_distinguishes_format_and_duplicate_paths(self):
        self.candidate["artifacts"] = [self.first, dict(self.second, sha256="bad")]
        page = self.invalid("invalid_schema", "candidate.artifacts[1].sha256", True)
        self.assertIn("64 hexadecimal", page)
        self.assertIn("file bytes", page)
        self.candidate["artifacts"][1] = dict(self.second, path=self.first["path"].upper())
        page = self.invalid("duplicate_identity", "candidate.artifacts[1].path", True)
        self.assertIn("case", page)
