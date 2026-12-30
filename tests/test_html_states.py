"""Offline HTML states. The public CLI always issues checks for valid manifests."""
from html import escape
from html.parser import HTMLParser
import unittest

from driftdock.html import render
from driftdock.result import Check, report


class Outline(HTMLParser):
    def __init__(self, text):
        super().__init__()
        self.headings = []
        self.links = []
        self.ids = []
        self.feed(text)
        self.close()

    def handle_starttag(self, tag, attrs):
        props = dict(attrs)
        if tag in ("h1", "h2", "h3"):
            self.headings.append(tag)
        if tag == "a":
            self.links.append(props["href"])
        if "id" in props:
            self.ids.append(props["id"])


class HTMLStates(unittest.TestCase):
    def test_empty_output_is_explicit_and_has_no_dead_navigation(self):
        data = report()
        page = render(data)
        self.assertEqual((data["status"], data["exit_code"]), ("unknown", 2))
        self.assertIn("No checks were run.", page)
        self.assertNotIn("0 unknown", page)
        self.assertNotIn("<nav", page)
        self.assertNotIn("Evidence by surface", page)
        self.assertEqual(Outline(page).headings, ["h1", "h2"])

    def test_info_on_its_own_does_not_imply_pass(self):
        data = report([Check("web.delta", "Observed", "info", "Inventory", "One file.")])
        page = render(data)
        self.assertEqual(data["status"], "unknown")
        self.assertIn("Only informational observations", page)
        self.assertIn("web.delta", page)
        self.assertNotIn("0 unknown", page)
        outline = Outline(page)
        self.assertEqual(outline.links, ["#web", "#top"])
        for href in outline.links:
            self.assertIn(href[1:], outline.ids)

    def test_error_card_keeps_machine_code_and_location(self):
        for error in ({"code": "invalid_json"}, {"code": "missing_field", "field": "$.schema"},
                      {"code": "invalid_schema", "field": "candidate.upload.signer"}):
            with self.subTest(error=error):
                page = render(report(error=error))
                self.assertEqual(Outline(page).headings, ["h1", "h2"])
                self.assertIn("<code>" + error["code"] + "</code>", page)
                self.assertIn("<code>" + error.get("field", "$") + "</code>", page)
                self.assertIn("No check results", page)
                self.assertNotIn("<nav", page)
                self.assertNotIn("Review first", page)

    def test_invalid_strings_are_escaped(self):
        value = """<img src=x>"'&"""
        page = render(report(error={"code": value, "field": value}))
        self.assertNotIn(value, page)
        self.assertGreaterEqual(page.count(escape(value)), 2)
        self.assertNotIn("<img", page)

    def test_no_artifacts_shows_the_option_and_expected_list(self):
        page = render(report(error={"code": "no_artifacts"}))
        self.assertIn("--inspect", page)
        self.assertIn("candidate.artifacts", page)

    def test_zero_comparisons_are_explained_only_with_a_delta(self):
        rows = [Check("web.hashes", "Hash coverage", "pass", "Inventory", "Comparable.")]
        note = "No shared file hashes were compared"
        self.assertIn(note, render(report(rows, delta={"same": 0, "changed": 0})))
        for delta in (None, {"same": 1, "changed": 0}, {"same": 0, "changed": 1}):
            self.assertNotIn(note, render(report(rows, delta=delta)))

    def test_empty_operation_contract_is_distinct_from_unobserved(self):
        optional = Check("server.optional", "Other", "info", "Inventory", "Optional.")
        missing = Check("server.candidate.legacy.0", "Older", "unknown", "Partial", "Unknown.")
        note = "No required operations were declared"
        self.assertIn(note, render(report([optional])))
        self.assertNotIn(note, render(report([missing, optional])))

    def test_decorative_arrows_stay_out_of_the_navigation_name(self):
        page = render(report([Check("web.origin", "Origin", "pass", "Inventory", "Matching.")]))
        self.assertIn('<em aria-hidden="true">↘</em>', page)
        self.assertIn('aria-label="Back to top"', page)
