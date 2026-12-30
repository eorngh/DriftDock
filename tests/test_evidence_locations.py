"""Keep the two signer roles and independent web evidence gaps actionable."""

import json
from pathlib import Path
import tempfile
import unittest

from driftdock.audit import audit
from driftdock.html import render


class EvidenceLocations(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=".")
        self.addCleanup(temp.cleanup)
        self.path = Path(Path(temp.name).name) / "case.json"
        self.data = json.loads(Path("examples/green.json").read_bytes())
        self.old = self.data["current"]["web"]["files"]
        self.new = self.data["candidate"]["web"]["files"]

    def inspect_row(self, key, status):
        self.path.write_bytes(json.dumps(self.data).encode("ascii"))
        report = audit(self.path.as_posix())
        self.assertEqual(report["status"], status)
        self.assertEqual(report["exit_code"], {"block": 1, "unknown": 2}[status])
        row = next(r for r in report["checks"] if r["id"] == key)
        self.assertEqual(row["status"], status)
        page = render(report)
        for value in ("/index.html", "/legacy.json", "/assets/", "ca" * 32,
                      self.data["policy"]["upload_cert"], self.data["policy"]["app_cert"]):
            self.assertNotIn(value, json.dumps(report) + page)
        for field in ("reason", "action", "ref"):
            self.assertIn(field, row)
            self.assertIn(row[field], page)
        return row, report["web_delta"], page

    def test_missing_signer_locates_the_empty_observation_only(self):
        for role, check in (("upload", "play.signer"), ("device", "device.signer")):
            with self.subTest(role=role):
                binary = self.data["candidate"][role]
                saved = binary["signer"]
                binary["signer"] = None
                try:
                    row, _, _ = self.inspect_row(check, "unknown")
                    self.assertEqual(row["ref"], f"candidate.{role}.signer")
                    self.assertIn("missing", row["reason"])
                finally:
                    binary["signer"] = saved

    def test_unrelated_signer_locates_only_its_own_policy(self):
        for role, check, policy in (("upload", "play.signer", "upload_cert"),
                                    ("device", "device.signer", "app_cert")):
            with self.subTest(role=role):
                binary = self.data["candidate"][role]
                saved = binary["signer"]
                binary["signer"] = "ca" * 32
                try:
                    row, _, _ = self.inspect_row(check, "block")
                    self.assertEqual(row["ref"], f"candidate.{role}.signer / policy.{policy}")
                    self.assertNotIn("matches policy.", row["reason"])
                finally:
                    binary["signer"] = saved

    def test_html_distinguishes_different_counts_at_the_same_first_gap(self):
        del self.old[2:]
        del self.new[2:]
        self.new[0]["representation"] = "gzip"
        self.new[1]["sha256"] = None
        pages = set()
        for mixed, incomplete in ((1, 1), (2, 1), (2, 2)):
            if mixed == 2:
                self.new[1]["representation"] = "gzip"
            if incomplete == 2:
                self.old[0]["sha256"] = None
            row, delta, page = self.inspect_row("web.hashes", "unknown")
            self.assertEqual((delta["mixed"], delta["incomplete"]), (mixed, incomplete))
            self.assertEqual((delta["changed"], delta["same"]), (0, 0))
            self.assertEqual(row["ref"], "current.web.files[0] / candidate.web.files[0]")
            self.assertIn(f"on {mixed} path", row["reason"])
            self.assertRegex(row["reason"], rf"\b{incomplete} paths? lacks?\b")
            self.assertIn("both", row["reason"])
            pages.add(page)
        self.assertEqual(len(pages), 3)

    def test_both_causes_located_even_if_candidate_order_changes(self):
        self.new[0]["representation"] = "gzip"
        self.new[1]["sha256"] = None
        self.old.reverse()
        row, _, _ = self.inspect_row("web.hashes", "unknown")
        self.assertEqual(row["ref"], "current.web.files[2] / candidate.web.files[0]")
        self.assertIn("candidate.web.files[1].sha256", row["action"])
        self.new.reverse()
        row, _, _ = self.inspect_row("web.hashes", "unknown")
        self.assertEqual(row["ref"], "candidate.web.files[1].sha256")
        self.assertIn("current.web.files[2] / candidate.web.files[2]", row["action"])

    def test_mixed_pair_can_itself_lack_evidence(self):
        self.new[0]["representation"] = "gzip"
        self.old[0]["sha256"] = None
        row, delta, _ = self.inspect_row("web.hashes", "unknown")
        self.assertEqual((delta["mixed"], delta["incomplete"]), (1, 1))
        self.assertIn("current.web.files[0].sha256", row["action"])

    def test_one_sided_and_shared_gaps_keep_separate_indexes(self):
        self.new[1]["representation"] = "gzip"
        self.old[2]["representation"] = None
        row, _, _ = self.inspect_row("web.hashes", "unknown")
        self.assertIn("current.web.files[2].representation", row["action"])
        self.new[2]["sha256"] = None
        self.new.reverse()
        row, delta, _ = self.inspect_row("web.hashes", "unknown")
        self.assertEqual((delta["mixed"], delta["incomplete"]), (1, 2))
        self.assertEqual(row["ref"], "candidate.web.files[0].sha256")
        self.assertIn("current.web.files[1] / candidate.web.files[1]", row["action"])
