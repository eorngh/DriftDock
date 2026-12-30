"""Combined signer and digest failures at the JSON and HTML CLI boundary."""

from contextlib import redirect_stdout
from hashlib import sha256
from html.parser import HTMLParser
import io
import json
from pathlib import Path
import tempfile
import unittest

from driftdock.__main__ import main


class ReviewCards(HTMLParser):
    """Read the visible check identifiers and input references on each warning."""

    def __init__(self):
        super().__init__()
        self.cards = []
        self.active = None
        self.in_code = False

    def handle_starttag(self, tag, attrs):
        if tag == "article":
            self.active = []
            self.cards.append(self.active)
        if tag == "code":
            self.in_code = True

    def handle_endtag(self, tag):
        if tag == "article":
            self.active = None
        if tag == "code":
            self.in_code = False

    def handle_data(self, value):
        if self.active is not None and self.in_code:
            self.active.append(value)


class CombinedEvidence(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(dir=".")
        self.addCleanup(folder.cleanup)
        self.path = Path(Path(folder.name).name) / "sample.json"
        self.doc = json.loads(Path("examples/green.json").read_bytes())
        self.new = self.doc["candidate"]
        file = self.path.with_name("synthetic-marker.dat")
        file.write_bytes(b"observed")
        self.expected = sha256(b"expected").hexdigest()
        self.new["artifacts"] = [dict(role="device", path=file.name, sha256=self.expected)]

    def reports(self, status, inspect=True):
        self.path.write_bytes(json.dumps(self.doc).encode())
        output = {}
        for fmt in ("json", "html"):
            args = [self.path.as_posix(), "--format", fmt]
            if inspect:
                args.append("--inspect")
            with io.TextIOWrapper(io.BytesIO(), encoding="utf-8") as target, redirect_stdout(target):
                code = main(args)
                self.assertEqual(code, {"block": 1, "unknown": 2, "invalid": 2}[status])
                output[fmt] = target.buffer.getvalue().decode()
        data, page = json.loads(output["json"]), output["html"]
        self.assertEqual((data["status"], data["exit_code"]), (status, code))
        self.assertIn(f"Exit {code}", page)
        for value in output.values():
            for marker in ("synthetic-marker", self.expected, self.doc["policy"]["app_cert"]):
                self.assertNotIn(marker, value)
        return data, page

    def test_shared_field_does_not_hide_the_check_identity(self):
        self.new["device"]["signer"] = None
        data, page = self.reports("block")
        self.assertEqual(data["counts"]["block"], 1)
        self.assertEqual(data["counts"]["unknown"], 2)
        cards = ReviewCards()
        cards.feed(page)
        cards.close()
        self.assertEqual(cards.cards, [
            ["files.device", "candidate.artifacts[0].path / candidate.artifacts[0].sha256"],
            ["device.signer", "candidate.device.signer"],
            ["device.lineage", "candidate.device.signer"],
        ])

    def test_known_conflict_takes_precedence_over_uninspected_bytes(self):
        self.new["upload"]["signer"] = self.doc["policy"]["app_cert"]
        data, page = self.reports("block", inspect=False)
        issues = {r["id"]: r["status"] for r in data["checks"] if r["status"] in ("block", "unknown")}
        self.assertEqual(issues, {"play.signer": "block", "files.device": "unknown"})
        self.assertIn("take priority", page)
        self.new["upload"]["signer"] = None
        data, page = self.reports("unknown", inspect=False)
        self.assertEqual(data["counts"]["unknown"], 2)
        self.assertNotIn("take priority", page)

    def test_overlapping_hash_gaps_count_distinct_common_paths(self):
        self.new["upload"]["signer"] = "ca" * 32
        pages = set()
        for count in (3, 4):
            paths = ["/index.html", "/legacy.json", "/a.js", "/b.js"][:count]
            for side in ("current", "candidate"):
                files = []
                for i, path in enumerate(paths):
                    mixed = side == "candidate" and i in (0, 2)
                    gap = side == "candidate" and i in (1, count - 1)
                    files.append(dict(path=path, representation="gzip" if mixed else "raw",
                                      sha256=None if gap else "dc" * 32))
                self.doc[side]["web"]["files"] = files
            data, page = self.reports("block")
            delta = data["web_delta"]
            self.assertEqual((delta["mixed"], delta["incomplete"]), (2, 2))
            self.assertEqual(delta.get("uncompared"), count)
            self.assertEqual(delta["changed"] + delta["same"], 0)
            self.assertIn(f"{count} shared paths could not be compared", page)
            pages.add(page)
        self.assertEqual(len(pages), 2)

    def test_one_sided_gap_is_not_an_uncompared_shared_path(self):
        self.new["web"]["files"][2]["sha256"] = None
        data, page = self.reports("unknown", inspect=False)
        delta = data["web_delta"]
        self.assertEqual(delta["incomplete"], 1)
        self.assertEqual(delta.get("uncompared"), 0)
        self.assertIn("Only one-sided paths lack hash evidence", page)

    def test_bad_input_with_a_signer_conflict_publishes_no_partial_result(self):
        self.new["upload"]["signer"] = "ca" * 32
        del self.new["artifacts"][0]["sha256"]
        data, page = self.reports("invalid")
        self.assertEqual(data["error"], {"code": "missing_field", "field": "candidate.artifacts[0].sha256"})
        self.assertEqual(data["checks"], [])
        self.assertNotIn("web_delta", data)
        self.assertNotIn("play.signer", page)
        self.assertIn("64 hexadecimal", page)
        self.assertIn("No check results", page)
