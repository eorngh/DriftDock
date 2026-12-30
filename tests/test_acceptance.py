"""End-to-end checks using only the public CLI and a synthetic release."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
EXIT = {"pass": 0, "block": 1, "unknown": 2, "invalid": 2}


class ReleaseAcceptance(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(dir=".")
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name).resolve().relative_to(ROOT) / "release.json"
        self.data = json.loads((ROOT / "examples/green.json").read_text(encoding="utf-8"))
        self.current = self.data["current"]
        self.next = self.data["candidate"]
        self.policy = self.data["policy"]

    def invoke(self, expected, *args, raw=None):
        content = json.dumps(self.data, ensure_ascii=False) if raw is None else raw
        (ROOT / self.path).write_text(content, encoding="utf-8")
        process = subprocess.run(
            [sys.executable, "-B", "-m", "driftdock", self.path.as_posix(), *args],
            cwd=ROOT, capture_output=True, timeout=20,
        )
        stdout = process.stdout.decode("utf-8")
        stderr = process.stderr.decode("utf-8")
        self.assertEqual(process.returncode, EXIT[expected], stderr or stdout)
        self.assertNotIn("Traceback", stderr)
        self.assertNotIn(self.path.parent.name, stdout + stderr)
        for hidden in ("private-marker", "private_key", "sensitive-path"):
            self.assertNotIn(hidden, stdout + stderr)
        return stdout

    def report(self, expected, *args, raw=None):
        report = json.loads(self.invoke(expected, *args, raw=raw))
        self.assertEqual(report["status"], expected, report)
        if expected == "invalid":
            self.assertEqual(report["checks"], [])
            self.assertNotIn("web_delta", report)
            return report["error"]
        return {check["id"]: check for check in report["checks"]}

    def test_documented_examples(self):
        for name, expected in (("green", "pass"), ("red", "block"), ("unknown", "unknown")):
            with self.subTest(example=name):
                self.report(expected, raw=(ROOT / f"examples/{name}.json").read_text(encoding="utf-8"))

    def test_uploaded_with_distribution_key(self):
        self.next["upload"]["signer"] = self.policy["app_cert"]
        checks = self.report("block")
        self.assertEqual(checks["play.signer"]["status"], "block")
        self.assertEqual(checks["device.signer"]["status"], "pass")

    def test_rotated_device_signer_requires_explicit_lineage(self):
        old = self.current["device"]["signer"]
        new = "a1" * 32
        self.assertNotEqual(old.lower(), new)
        self.next["device"]["signer"] = self.policy["app_cert"] = new
        self.next.pop("lineage", None)
        checks = self.report("unknown")
        self.assertEqual(checks["device.lineage"]["status"], "unknown")
        self.assertEqual(checks["play.signer"]["status"], "pass")
        self.next["lineage"] = {"from": old, "to": new, "verified": True}
        self.report("pass")

    def test_play_rejects_reuse_and_decrease_while_device_allows_equality(self):
        self.next["device"]["version_code"] = self.current["device"]["version_code"]
        for delta in (0, -1):
            with self.subTest(delta=delta):
                self.next["upload"]["version_code"] = self.current["highest_play_code"] + delta
                checks = self.report("block")
                self.assertEqual(checks["play.version"]["status"], "block")
                self.assertEqual(checks["device.version"]["status"], "pass")

    def test_matching_manual_metadata_keeps_its_evidence_label(self):
        for record in (self.current["device"], self.next["upload"], self.next["device"]):
            record["source"] = "manual"
        checks = self.report("pass")
        for key in ("play.signer", "device.signer"):
            self.assertIn("manual", str(checks[key]["evidence"]).lower())

    def test_server_inventory_distinguishes_gaps_from_known_failures(self):
        server = self.next["server"]
        required = self.policy["required_operations"][0]
        ops = server["operations"]
        ops.append({"id": "preview.v1", "status": "missing"})
        self.report("pass")
        ops[:] = [op for op in ops if op["id"] != required]
        server["complete"] = False
        self.report("unknown")
        for status in ("missing", "incompatible"):
            with self.subTest(status=status):
                ops.append({"id": required, "status": status})
                self.report("block")
                ops.pop()

    def test_identical_hex_in_different_representations_is_inconclusive(self):
        path = self.policy["required_paths"][0]
        before, after = (
            next(f for f in r["web"]["files"] if f["path"] == path)
            for r in (self.current, self.next)
        )
        before["representation"] = "gzip"
        after.update(representation="raw", sha256=before["sha256"])
        self.report("unknown")

    def test_new_bundle_name_does_not_remove_a_required_feature(self):
        for release, suffix in ((self.current, "1111"), (self.next, "2222")):
            release["web"]["files"].append({
                "path": f"/bundle-{suffix}.js", "sha256": "ac" * 32, "representation": "raw",
            })
        self.report("pass")

    def test_shared_origin_handoff_needs_all_three_confirmations(self):
        self.next["web"]["files"][0]["sha256"] = "fa" * 32
        self.report("pass")
        handoff = self.next["handoff"]
        for key in ("older_clients", "cache", "rollback"):
            with self.subTest(missing=key):
                del handoff[key]
                self.report("unknown")
                handoff[key] = "confirmed"
        handoff["rollback"] = "failed"
        self.report("block")

    def test_legacy_only_path_still_matters_on_shared_origin(self):
        path = self.current["legacy"]["paths"][0]
        self.assertNotIn(path, self.policy["required_paths"])
        web = self.next["web"]
        web["files"] = [f for f in web["files"] if f["path"] != path]
        web["missing"].append(path)
        self.report("block")

    def test_duplicate_keys_and_duplicate_file_identity_are_invalid(self):
        raw = '{"schema":1,' + json.dumps(self.data)[1:]
        self.assertEqual(self.report("invalid", raw=raw), {"code": "invalid_json"})
        files = self.next["web"]["files"]
        files.append(dict(files[0]))
        self.assertEqual(self.report("invalid"), {
            "code": "duplicate_identity", "field": f"candidate.web.files[{len(files) - 1}].path"
        })

    def test_traversal_rejected_without_echoing_path(self):
        self.next["artifacts"] = [
            {"role": "upload", "path": "../sensitive-path.aab", "sha256": "ac" * 32}
        ]
        self.assertEqual(self.report("invalid", "--inspect"), {
            "code": "invalid_path", "field": "candidate.artifacts[0].path"
        })

    def test_public_reports_are_deterministic_and_omit_untrusted_labels(self):
        self.data["label"] = '테스트 <img src=x onerror="alert(123)">private-marker'
        for fmt in ("json", "html"):
            with self.subTest(fmt=fmt):
                first = self.invoke("pass", "--format", fmt)
                self.assertEqual(first, self.invoke("pass", "--format", fmt))
                self.assertNotIn("<img src=x", first)
                if fmt == "html":
                    self.assertIn("<html", first.lower())
                else:
                    self.assertEqual(json.loads(first)["status"], "pass")

    def test_unknown_credentials_never_reflected_in_validation_output(self):
        self.data["private_key"] = "synthetic-private-marker"
        self.assertEqual(self.report("invalid"), {"code": "unexpected_field", "field": "$"})
