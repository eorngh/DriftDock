"""Synthetic encoding, size, report-state and platform regression cases."""

import json
import os
from pathlib import Path
import tempfile
import unittest

from driftdock.audit import audit
from driftdock.html import render
from driftdock.reader import MAX_MANIFEST
from driftdock.result import Check, report


class ReportBoundaries(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir="tests")
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name).resolve().relative_to(Path.cwd()) / "check.json"
        self.seed = json.loads(Path("examples/green.json").read_bytes())

    def evaluate(self, body):
        self.path.write_bytes(body)
        data = audit(self.path.as_posix())
        html = render(data)
        self.assertIn(f"Exit {data['exit_code']}", html)
        self.assertTrue(html.endswith("</html>"))
        return data, html

    def test_printable_label_limit_is_in_code_points(self):
        reference, _ = self.evaluate(json.dumps(self.seed).encode())
        self.seed["label"] = "한🚀" * 60
        actual, html = self.evaluate(json.dumps(self.seed, ensure_ascii=False).encode())
        self.assertEqual(actual, reference)
        self.assertNotIn("한🚀", html)
        self.seed["label"] += "x"
        invalid, _ = self.evaluate(json.dumps(self.seed).encode())
        self.assertEqual(invalid["error"], {"field": "label", "code": "invalid_schema"})

    def test_unicode_profile_is_stable_across_literals_and_escapes(self):
        for cp in (0x1C89, 0x1FAE9, 0x2EBF0, 0xA0, 0xE000, 0x200D):
            for escaped in (True, False):
                with self.subTest(cp=cp, escaped=escaped):
                    self.seed["label"] = chr(cp) + "private-marker"
                    data, page = self.evaluate(json.dumps(self.seed, ensure_ascii=escaped).encode())
                    self.assertEqual(data["error"], {"field": "label", "code": "invalid_schema"})
                    self.assertEqual(data["checks"], [])
                    self.assertEqual(data["exit_code"], 2)
                    self.assertIn("optional label", page)
                    self.assertNotIn("private-marker", page + json.dumps(data))

    def test_omitted_empty_and_printable_labels_agree(self):
        self.seed.pop("label")
        reference = self.evaluate(json.dumps(self.seed).encode())
        for label in ("", " ", "Harbor", "항구", "e\u0301", "🚀"):
            self.seed["label"] = label
            for escaped in (False, True):
                pair = self.evaluate(json.dumps(self.seed, ensure_ascii=escaped).encode())
                self.assertEqual(pair, reference)

    def test_invalid_encoding_never_publishes_checks(self):
        valid = json.dumps(self.seed)
        for body in (valid.encode("utf-16"), valid.encode("utf-8-sig"), valid.encode() + b"\0",
                     b'{"label":"\xed\x95', b'{"label":"\\ud800"}', b'{"\\udc00":1}'):
            data, page = self.evaluate(body)
            self.assertEqual(data["status"], "invalid")
            self.assertEqual(data["error"]["code"], "invalid_json")
            self.assertEqual(data["checks"], [])
            self.assertNotIn("<nav", page)

    def test_byte_limit_includes_trailing_whitespace(self):
        exact = json.dumps(self.seed).encode().ljust(MAX_MANIFEST, b" ")
        self.assertEqual(self.evaluate(exact)[0]["status"], "pass")
        self.assertEqual(self.evaluate(exact + b"\n")[0]["error"]["code"], "input_limit")

    def test_error_discards_earlier_checks_counts_and_delta(self):
        for status in ("pass", "unknown", "block", "info"):
            row = Check("play.example", "Title", status, "Synthetic", "partial-marker")
            data = report([row], error={"code": "artifact_unreadable"}, delta={"changed": 1})
            self.assertEqual(data["status"], "invalid")
            self.assertEqual(data["exit_code"], 2)
            self.assertEqual(data["checks"], [])
            self.assertEqual(data["counts"], {"block": 0, "unknown": 0, "info": 0, "pass": 0})
            self.assertNotIn("web_delta", data)
            self.assertNotIn("partial-marker", json.dumps(data) + render(data))

    def test_error_does_not_consume_abandoned_checks(self):
        def abandoned():
            self.fail("Invalid input must not evaluate a partial result")
            yield
        self.assertEqual(report(abandoned(), error={"code": "invalid_json"})["checks"], [])

    def test_large_report_carries_every_block_and_unknown(self):
        for side in ("current", "candidate"):
            self.seed[side]["web"].update(files=[], complete=side == "current")
            self.seed[side]["server"].update(operations=[], complete=side == "current")
        for key, prefix in (("paths", "/"), ("operations", "")):
            self.seed["current"]["legacy"][key] = [f"{prefix}old{i}" for i in range(64)]
            self.seed["policy"]["required_" + key] = [f"{prefix}new{i}" for i in range(64)]
        data, page = self.evaluate(json.dumps(self.seed).encode())
        self.assertEqual(data["status"], "block")
        self.assertEqual(data["counts"]["block"], 128)
        self.assertEqual(data["counts"]["unknown"], 257)
        self.assertEqual(len(data["checks"]), 401)
        self.assertEqual(page.count('<div class="row">'), 401)
        self.assertEqual(page.count('<article class="issue '), 385)
        self.assertIn("server.candidate.policy.63", page)

    def test_manifest_and_artifact_separator_rules_are_separate(self):
        self.path.write_bytes(json.dumps(self.seed).encode())
        other = self.path.as_posix().replace("/", "\\")
        result = audit(other)
        if os.name == "nt":
            self.assertEqual(result["status"], "pass")
        else:
            self.assertEqual(result["error"]["code"], "invalid_path")
        self.seed["candidate"]["artifacts"] = [
            {"role": "device", "path": "nested\\data.bin", "sha256": "00" * 32}
        ]
        record, _ = self.evaluate(json.dumps(self.seed).encode())
        self.assertEqual(record["error"], {"field": "candidate.artifacts[0].path", "code": "invalid_path"})
