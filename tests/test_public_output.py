"""Report privacy, HTML escaping and offline operation."""

from contextlib import redirect_stderr, redirect_stdout
import hashlib
from html import escape
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from driftdock.__main__ import main
from driftdock.audit import audit
from driftdock.html import render
from driftdock.result import Check, report


class PublicOutput(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir="tests")
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name).resolve().relative_to(Path.cwd()) / "private-input.json"
        for name in ("socket", "create_connection", "getaddrinfo", "gethostbyname", "gethostbyname_ex"):
            guard = patch("socket." + name, side_effect=AssertionError("Unexpected network access"))
            blocked = guard.start()
            self.addCleanup(guard.stop)
            self.addCleanup(blocked.assert_not_called)

    def outputs(self, status, *args):
        expected = {"pass": 0, "block": 1, "unknown": 2, "invalid": 2}[status]
        results = []
        for fmt in ("json", "html"):
            out = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
            with redirect_stdout(out), redirect_stderr(io.StringIO()) as err:
                code = main([self.path.as_posix(), "--format", fmt, *args])
                self.assertEqual(code, expected)
                self.assertEqual(err.getvalue(), "")
                results.append(out.buffer.getvalue().decode("utf-8"))
        raw, page = results
        result = json.loads(raw)
        self.assertEqual(result["exit_code"], expected)
        self.assertEqual(result["status"], status)
        self.assertIn("<html", page)
        self.assertNotRegex(page, r"(?i)<(?:script|link|iframe|object|embed)\b|\s(?:src\w*|on\w+)\s*=")
        self.assertNotRegex(page, r"""(?i)href\s*=(?!["']#)|@import|url\((?!#)""")
        self.assertNotIn(self.path.parent.name, raw + page)
        self.assertNotIn(self.path.name, raw + page)
        return raw + page

    def test_renderer_escapes_each_finding_field(self):
        fields = {name: f"""play.{name}<script>"'&</script>"""
                  for name in ("title", "reason", "evidence", "action", "ref", "id")}
        page = render(report([Check(status="block", **fields)]))
        for value in fields.values():
            self.assertIn(escape(value), page)
            self.assertNotIn(value, page)
        self.assertNotIn("<script>", page)

    def test_offline_reports_omit_identifiers_even_with_local_inspection(self):
        payload = b"synthetic-content-marker"
        artifact = self.path.with_name("unpublished.aab")
        artifact.write_bytes(payload)
        digest = hashlib.sha256(payload).hexdigest()
        for name, status in (("green", "pass"), ("red", "block"), ("unknown", "unknown")):
            with self.subTest(example=name):
                data = json.loads(Path(f"examples/{name}.json").read_text(encoding="utf-8"))
                data["label"] = "credential-marker=synthetic-value"
                data["candidate"]["artifacts"] = [
                    {"role": "upload", "path": artifact.name, "sha256": digest}
                ]
                self.path.write_text(json.dumps(data), encoding="utf-8")
                result = audit(self.path.as_posix(), inspect=True)
                self.assertEqual(result["status"], status)
                statuses = {row["id"]: row["status"] for row in result["checks"]}
                self.assertEqual(statuses["files.upload"], "pass")
                output = self.outputs(status, "--inspect")
                if name == "green":
                    del data["candidate"]["artifacts"]
                    self.path.write_text(json.dumps(data), encoding="utf-8")
                    output += self.outputs("pass")
                policy = data["policy"]
                hidden = [policy["package"], policy["origin"], policy["upload_cert"], policy["app_cert"],
                          "credential-marker", "synthetic-value", artifact.name, digest, payload.decode()]
                for side in ("current", "candidate"):
                    hidden.extend(op["id"] for op in data[side]["server"]["operations"])
                    for item in data[side]["web"]["files"]:
                        hidden.extend((item["path"], item["sha256"]))
                for value in hidden:
                    self.assertNotIn(value, output)

    def test_invalid_and_malformed_manifests_hide_unknown_fields(self):
        data = json.loads(Path("examples/green.json").read_text(encoding="utf-8"))
        data["candidate"]["api_token"] = "synthetic-value"
        for content in (json.dumps(data), json.dumps(data)[:-1]):
            self.path.write_text(content, encoding="utf-8")
            output = self.outputs("invalid")
            self.assertNotIn("api_token", output)
            self.assertNotIn("synthetic-value", output)

    def test_argument_errors_hide_untrusted_values(self):
        for args in (["--format", "synthetic-value"], ["--api_token=synthetic-value"]):
            with redirect_stderr(io.StringIO()) as err, redirect_stdout(io.StringIO()) as out:
                with self.assertRaises(SystemExit) as raised:
                    main([self.path.as_posix(), *args])
            self.assertEqual(raised.exception.code, 2)
            self.assertEqual(out.getvalue(), "")
            for token in (self.path.name, "api_token", "synthetic-value"):
                self.assertNotIn(token, err.getvalue())
