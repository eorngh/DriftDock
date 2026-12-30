"""A missing signer cannot hide a conflict at the other end of a rotation."""

import json
from pathlib import Path
import tempfile
import unittest

from driftdock.audit import audit
from driftdock.html import render


FIXTURE = "tests/fixtures/partial-lineage.fixture"


class PartialLineage(unittest.TestCase):
    def setUp(self):
        # A managed checkout may hard-link fixtures. Audit fresh regular files.
        folder = tempfile.TemporaryDirectory(dir=".")
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name).name + "/release.json"
        self.doc = json.loads(Path(FIXTURE).read_bytes())
        self.old = self.doc["current"]["device"]
        self.new = self.doc["candidate"]["device"]
        self.rotation = self.doc["candidate"]["lineage"]

    def check(self, status, device):
        Path(self.path).write_bytes(json.dumps(self.doc).encode())
        result = audit(self.path)
        self.assertEqual(result["status"], status)
        self.assertEqual(result["exit_code"], {"block": 1, "unknown": 2, "pass": 0}[status])
        rows = {r["id"]: r for r in result["checks"]}
        self.assertEqual(rows["play.signer"]["status"], "pass")
        self.assertEqual(rows["device.signer"]["status"], device)
        self.assertEqual(rows["device.lineage"]["status"], status)
        return result, rows["device.lineage"]

    def check_diagnostic(self, device, ref, missing):
        result, row = self.check("block", device)
        self.assertEqual(row["ref"], ref)
        self.assertIn(missing, row["action"])
        html = render(result)
        for key in ("ref", "reason", "action"):
            self.assertIn(row[key], html)
        observed = self.old["signer"] or self.new["signer"]
        for value in (observed, self.rotation["from"], self.rotation["to"]):
            self.assertNotIn(value, json.dumps(result) + html)

    def test_candidate_conflict_is_actionable_in_both_formats(self):
        for verified in (True, False):
            self.rotation["verified"] = verified
            self.check_diagnostic("pass", "candidate.device.signer / candidate.lineage.to",
                                  "installed APK")

    def test_installed_conflict_is_actionable_in_both_formats(self):
        self.old["signer"], self.new["signer"] = "f1" * 32, None
        for verified in (True, False):
            self.rotation["verified"] = verified
            self.check_diagnostic("unknown", "current.device.signer / candidate.lineage.from",
                                  "candidate APK")

    def test_partial_consistency_never_proves_a_rotation(self):
        self.rotation["to"] = self.new["signer"].upper()
        for verified in (True, False):
            self.rotation["verified"] = verified
            self.new["signer"] = self.doc["policy"]["app_cert"]
            self.check("unknown", "pass")
            self.new["signer"] = None
            self.old["signer"] = self.rotation["from"].upper()
            self.check("unknown", "unknown")
            self.old["signer"] = None
            self.check("unknown", "unknown")

    def test_reconcile_then_collect_both_fingerprints_and_verification(self):
        self.rotation["to"] = self.new["signer"]
        self.rotation["verified"] = False
        self.check("unknown", "pass")
        self.old["signer"] = self.rotation["from"]
        self.check("unknown", "pass")
        self.rotation["verified"] = True
        self.check("pass", "pass")
