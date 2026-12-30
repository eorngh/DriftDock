"""A contract index and an observation index refer to different input lists."""

import json
from pathlib import Path
import unittest

from driftdock.html import render
from driftdock.result import report
from driftdock.shared import required


class ServerEvidence(unittest.TestCase):
    def setUp(self):
        self.data = json.loads(Path("examples/green.json").read_bytes())
        self.old = self.data["current"]
        self.new = self.data["candidate"]
        self.policy = self.data["policy"]

    def row(self, key):
        result = report(required(self.policy, self.old, self.new))
        found = [r for r in result["checks"] if r["id"] == "server." + key]
        self.assertEqual(len(found), 1)
        row = found[0]
        page = render(result)
        for field in ("reason", "ref", "action"):
            self.assertIn(row[field], page)
        for op in self.old["legacy"]["operations"] + self.policy["required_operations"]:
            self.assertNotIn(op, page + json.dumps(result))
        return row

    def test_listed_unknown_uses_inventory_position_in_both_coverage_states(self):
        server = self.new["server"]
        server["operations"][1]["status"] = "unknown"
        for complete in (True, False):
            server["complete"] = complete
            with self.subTest(complete=complete):
                row = self.row("candidate.legacy.0")
                self.assertEqual(row["status"], "unknown")
                self.assertEqual(row["ref"], "current.legacy.operations[0] / "
                                 "candidate.server.operations[1].status")
                self.assertIn("marked unknown", row["reason"])
                self.assertNotIn("incomplete list", row["reason"])
                self.assertIn("Test the listed operation", row["action"])

    def test_inventory_index_zero_and_reordered_policy_are_independent(self):
        self.policy["required_operations"].insert(0, "extra.v1")
        self.new["server"]["operations"][0]["status"] = "unknown"
        row = self.row("candidate.policy.1")
        self.assertEqual(row["ref"], "policy.required_operations[1] / "
                         "candidate.server.operations[0].status")

    def test_complete_omission_and_explicit_missing_remain_blockers(self):
        server = self.new["server"]
        server["operations"][1]["status"] = "missing"
        explicit = self.row("candidate.legacy.0")
        server["operations"].pop(1)
        omission = self.row("candidate.legacy.0")
        self.assertEqual((explicit["status"], omission["status"]), ("block", "block"))
        self.assertNotEqual(explicit["reason"], omission["reason"])
        self.assertEqual(omission["ref"], "current.legacy.operations[0] / candidate.server.complete")
        self.assertIn("marked complete", omission["reason"])
        self.assertIn("scope and completeness", omission["action"])

    def test_unlisted_partial_inventory_has_no_invented_observation(self):
        self.new["server"].update(complete=False, operations=[])
        row = self.row("candidate.policy.0")
        self.assertEqual(row["status"], "unknown")
        self.assertEqual(row["ref"], "policy.required_operations[0]")
        self.assertIn("cannot prove absence", row["reason"])

    def test_current_and_candidate_lookup_stays_separate_for_a_shared_contract(self):
        self.policy["required_operations"].append(self.old["legacy"]["operations"][0])
        entries = self.old["server"]["operations"]
        entries.reverse()
        entries[1]["status"] = "unknown"
        self.new["server"]["operations"].pop(1)
        old = self.row("current.legacy.0")
        new = self.row("candidate.legacy.0")
        self.assertEqual(old["ref"], "current.legacy.operations[0] / "
                         "current.server.operations[1].status")
        self.assertEqual(new["ref"], "current.legacy.operations[0] / candidate.server.complete")
        self.assertEqual((old["status"], new["status"]), ("unknown", "block"))
