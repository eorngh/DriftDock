"""Check the facts behind redacted diagnostics using disposable synthetic inputs."""

from itertools import permutations, product
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from driftdock.audit import audit
from driftdock.html import render


class Guidance(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(dir=".")
        self.addCleanup(folder.cleanup)
        self.path = Path(Path(folder.name).name) / "review.json"
        self.doc = json.loads(Path("examples/green.json").read_bytes())
        self.policy = self.doc["policy"]
        self.old = self.doc["current"]
        self.new = self.doc["candidate"]

    def result(self, expected, inspect=False):
        self.path.write_bytes(json.dumps(self.doc).encode())
        result = audit(self.path.as_posix(), inspect=inspect)
        self.assertEqual(result["status"], expected)
        self.assertEqual(result["exit_code"], {"pass": 0, "block": 1, "unknown": 2, "invalid": 2}[expected])
        if expected == "invalid":
            self.assertEqual(result["checks"], [])
        return result

    def finding(self, key, expected):
        result = self.result(expected)
        row = next(r for r in result["checks"] if r["id"] == key)
        self.assertEqual(row["status"], expected)
        self.assertIn("ref", row, f"Missing input reference on {key}")
        self.assertIn(row["ref"], render(result))
        return row

    def test_play_code_exhausted_history_never_recommends_an_increase(self):
        self.old["highest_play_code"] = 2_100_000_000
        for code in (43, 2_100_000_000, 2_100_000_001, None):
            with self.subTest(code=code):
                self.new["upload"]["version_code"] = code
                self.new["device"]["version_code"] = code
                row = self.finding("play.version", "unknown" if code is None else "block")
                self.assertIn("no higher code", row["action"].lower())
                self.assertEqual(row["ref"], "current.highest_play_code")
                self.assertNotIn("assign a higher code", row["action"])

    def test_play_code_above_limit_points_to_the_upload(self):
        self.new["upload"]["version_code"] = 2_100_000_001
        self.new["device"]["version_code"] = 2_100_000_001
        for history in (None, 2_099_999_999):
            with self.subTest(history=history):
                self.old["highest_play_code"] = history
                row = self.finding("play.version", "block")
                self.assertEqual(row["ref"], "candidate.upload.version_code")
                self.assertIn("highest used", row["action"])
                self.assertIn("at most 2,100,000,000", row["action"])
                self.assertNotIn("assign a higher code", row["action"])

    def test_wrong_certificate_role_does_not_substitute_the_matching_fingerprint(self):
        self.new["upload"]["signer"] = self.policy["app_cert"].upper()
        self.new["device"]["signer"] = self.policy["upload_cert"].upper()
        for key, source, target, other in (
            ("play.signer", "upload", "upload_cert", "app_cert"),
            ("device.signer", "device", "app_cert", "upload_cert"),
        ):
            row = self.finding(key, "block")
            self.assertEqual(row["ref"], f"candidate.{source}.signer / policy.{target}")
            self.assertIn(f"policy.{other}", row["reason"])
        self.new["device"]["signer"] = self.policy["app_cert"]
        self.policy["upload_cert"] = self.policy["app_cert"]
        self.result("pass")

    def test_missing_fingerprint_locates_only_the_unobserved_side(self):
        known = self.policy["app_cert"]
        for old, new, ref in ((None, known, "current.device.signer"),
                              (known, None, "candidate.device.signer"),
                              (None, None, "current.device.signer / candidate.device.signer")):
            self.old["device"]["signer"], self.new["device"]["signer"] = old, new
            self.assertEqual(self.finding("device.lineage", "unknown")["ref"], ref)

    def test_observed_rotation_locates_conflicts_and_missing_verification(self):
        a, b, c = "ab" * 32, self.policy["app_cert"], "cd" * 32
        self.old["device"]["signer"] = a
        self.assertEqual(self.finding("device.lineage", "unknown")["ref"], "candidate.lineage")
        for start, end, ref in (
            (c, b, "current.device.signer / candidate.lineage.from"),
            (a, c, "candidate.device.signer / candidate.lineage.to"),
            (b, a, "candidate.lineage.from / candidate.lineage.to"),
            (c, a, "candidate.lineage.from / candidate.lineage.to"),
        ):
            self.new["lineage"] = {"from": start.upper(), "to": end, "verified": True}
            row = self.finding("device.lineage", "block")
            self.assertEqual(row["ref"], ref)
            self.assertEqual("reversed" in row["reason"].lower(), (start, end) == (b, a))
        self.new["lineage"] = {"from": a, "to": b, "verified": False}
        self.assertEqual(self.finding("device.lineage", "unknown")["ref"], "candidate.lineage.verified")
        self.new["lineage"]["verified"] = True
        self.result("pass")

    def test_invalid_fingerprint_hint_preserves_closed_schema(self):
        value = ":".join(["CE"] * 32)
        self.new["upload"]["signer"] = value
        result = self.result("invalid")
        self.assertEqual(result["error"], {"code": "invalid_schema", "field": "candidate.upload.signer"})
        self.assertIn("64 hexadecimal", render(result))
        self.assertNotIn(value, json.dumps(result) + render(result))

    def test_all_directed_transitions_keep_their_verdict_and_signer_roles(self):
        # Three fictional certificates, each signer optionally absent. No fitted data.
        certs = ("ab" * 32, "bc" * 32, "de" * 32)
        self.policy["app_cert"] = certs[1]
        observed = (*certs, None)
        transitions = [None] + [(a, b, ok) for a, b in permutations(certs, 2) for ok in (False, True)]
        for i, (old, new, edge) in enumerate(product(observed, observed, transitions)):
            with self.subTest(case=i):
                self.old["device"]["signer"] = old
                self.new["device"]["signer"] = new
                if edge is None:
                    self.new.pop("lineage", None)
                    continuity = "pass" if old and old == new else "unknown"
                else:
                    start, end, confirmed = edge
                    self.new["lineage"] = {"from": start.upper(), "to": end, "verified": confirmed}
                    if old not in (None, start) or new not in (None, end):
                        continuity = "block"
                    elif None in (old, new) or not confirmed:
                        continuity = "unknown"
                    else:
                        continuity = "pass"
                apk = "unknown" if new is None else ("pass" if new == certs[1] else "block")
                expected = next(s for s in ("block", "unknown", "pass") if s in (apk, continuity))
                report = self.result(expected)
                rows = {r["id"]: r for r in report["checks"]}
                self.assertEqual(rows["play.signer"]["status"], "pass")
                self.assertEqual(rows["device.signer"]["status"], apk)
                self.assertEqual(rows["device.lineage"]["status"], continuity)
                if continuity != "pass":
                    self.assertTrue(rows["device.lineage"]["ref"])

    def test_hash_coverage_and_representation_are_independent(self):
        # A common path, 36 combinations of known and unknown evidence.
        self.old["legacy"]["paths"] = []
        for side in (self.old, self.new):
            side["web"]["files"] = side["web"]["files"][:1]
        for left, right, a, b in product(("raw", "gzip", None), ("raw", "gzip", None),
                                         ("ff" * 32, None), ("FF" * 32, None)):
            with self.subTest(left=left, right=right, missing=(a is None, b is None)):
                self.old["web"]["files"][0].update(representation=left, sha256=a)
                self.new["web"]["files"][0].update(representation=right, sha256=b)
                mixed = {left, right} == {"raw", "gzip"}
                gap = None in (a, b, left, right)
                result = self.result("unknown" if mixed or gap else "pass")
                counts = result["web_delta"]
                self.assertEqual(counts["incomplete"], int(gap))
                self.assertEqual(counts["mixed"], int(mixed))
                self.assertEqual(counts["same"], int(not (mixed or gap)))
                self.assertEqual(counts["changed"], 0)

    def test_first_gap_checks_both_versions_in_candidate_order(self):
        self.old["web"]["files"][0]["sha256"] = None
        self.new["web"]["files"][1]["sha256"] = None
        self.old["web"]["files"].reverse()
        self.assertEqual(self.finding("web.hashes", "unknown")["ref"], "current.web.files[2].sha256")
        self.new["web"]["files"][0]["representation"] = "gzip"
        row = self.finding("web.hashes", "unknown")
        self.assertEqual(row["ref"], "current.web.files[2] / candidate.web.files[0]")
        self.assertIn("gzip", row["reason"])
        self.assertIn("lack", row["reason"])

    def test_invalid_artifact_path_is_located_without_reading_any_file(self):
        self.new["artifacts"] = [
            {"role": "device", "path": "sample.bin", "sha256": "1a" * 32},
            {"role": "upload", "path": "../synthetic-marker.bin", "sha256": "ab" * 32},
        ]
        with patch("driftdock.audit.artifact_sha256", side_effect=AssertionError("unexpected read")):
            result = self.result("invalid", inspect=True)
        self.assertEqual(result["error"], {"code": "invalid_path", "field": "candidate.artifacts[1].path"})
        self.assertNotIn("synthetic-marker", render(result) + json.dumps(result))
        self.assertIn("junction", render(result))

    def test_one_sided_gaps_do_not_imply_a_mixed_pair(self):
        self.old["web"]["files"][2]["representation"] = None
        self.assertEqual(self.finding("web.hashes", "unknown")["ref"],
                         "current.web.files[2].representation")
        self.new["web"]["files"][2]["sha256"] = None
        self.assertEqual(self.finding("web.hashes", "unknown")["ref"],
                         "candidate.web.files[2].sha256")
        delta = self.result("unknown")["web_delta"]
        self.assertEqual((delta["mixed"], delta["incomplete"]), (0, 2))

    def test_unreadable_artifact_has_a_redacted_location(self):
        self.new["artifacts"] = [{"role": "device", "path": "absent-marker.bin", "sha256": "aa" * 32}]
        self.result("unknown")
        result = self.result("invalid", inspect=True)
        self.assertEqual(result["error"], {"code": "artifact_unreadable", "field": "candidate.artifacts[0].path"})
        self.assertNotIn("absent-marker", render(result) + json.dumps(result))
