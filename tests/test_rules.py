"""Policy edges and uncertainty propagation for v1."""

import json
from pathlib import Path
import unittest
from unittest.mock import patch

from driftdock.audit import audit


class Rules(unittest.TestCase):
    def setUp(self):
        self.data = json.loads(Path("examples/green.json").read_text(encoding="utf-8"))
        self.policy = self.data["policy"]
        self.now, self.new = self.data["current"], self.data["candidate"]

    def run_case(self, status, **expected):
        with patch("driftdock.audit.load_manifest", return_value=self.data):
            result = audit("input.json")
        self.assertEqual(result["status"], status, result)
        rows = {r["id"]: r for r in result["checks"]}
        self.assertEqual(len(rows), len(result["checks"]))
        for key, value in expected.items():
            self.assertEqual(rows[key]["status"], value, key)
        for row in rows.values():
            if row["status"] in ("block", "unknown"):
                self.assertTrue(row["action"])
        return result

    def test_package_mismatch_on_each_binary(self):
        for record in (self.now["device"], self.new["upload"], self.new["device"]):
            with self.subTest(record=record):
                record["package"] = "invalid.example.other"
                self.run_case("block")
                record["package"] = None
                self.run_case("unknown")
                record["package"] = self.policy["package"]

    def test_null_metadata_cannot_silently_match(self):
        self.now["device"]["signer"] = self.new["device"]["signer"] = None
        self.now["highest_play_code"] = self.new["upload"]["version_code"] = None
        self.run_case("unknown", **{"device.signer": "unknown", "play.version": "unknown",
                                    "device.lineage": "unknown", "device.release": "unknown"})

    def test_equal_device_code_can_pass_if_play_history_allows_it(self):
        self.now["device"]["version_code"] = self.new["device"]["version_code"]
        self.run_case("pass", **{"device.version": "pass", "play.version": "pass"})
        self.now["device"]["version_code"] += 1
        self.run_case("block", **{"device.version": "block", "play.version": "pass"})

    def test_different_apk_and_upload_versions(self):
        self.new["device"]["version_code"] += 1
        self.run_case("block", **{"device.release": "block", "play.version": "pass"})

    def test_play_limit(self):
        for item in ("upload", "device"):
            self.new[item]["version_code"] = 2_100_000_000
        self.run_case("pass")
        self.new["upload"]["version_code"] += 1
        self.run_case("block", **{"play.version": "block"})

    def test_rotation_is_directional_and_does_not_override_policy(self):
        old = self.now["device"]["signer"]
        new = self.policy["app_cert"] = self.new["device"]["signer"] = "bc" * 32
        self.new["lineage"] = {"from": old, "to": new.upper(), "verified": False}
        self.run_case("unknown", **{"device.lineage": "unknown"})
        self.new["lineage"] = {"from": new, "to": old, "verified": True}
        self.run_case("block", **{"device.lineage": "block"})
        self.new["lineage"] = {"from": old, "to": new, "verified": True}
        self.policy["app_cert"] = old
        self.run_case("block", **{"device.signer": "block", "device.lineage": "pass"})

    def test_same_key_for_both_roles_is_allowed(self):
        self.policy["upload_cert"] = self.new["upload"]["signer"] = self.policy["app_cert"].upper()
        self.new["upload"]["source"] = "external_tool"
        rows = self.run_case("pass")["checks"]
        evidence = next(item["evidence"] for item in rows if item["id"] == "play.signer")
        self.assertIn("supplied", evidence)

    def test_wrong_origin_suppresses_cross_origin_delta(self):
        self.new["web"]["origin"] = "https://stage.example.invalid"
        report = self.run_case("block", **{"web.origin": "block"})
        self.assertNotIn("web_delta", report)
        self.new["web"]["origin"] = None
        self.run_case("unknown", **{"web.origin": "unknown"})

    def test_hash_gap_reference_respects_each_manifest_order(self):
        before, after = self.now["web"]["files"], self.new["web"]["files"]
        before.reverse()
        after[0]["representation"] = "gzip"
        after[1]["sha256"] = None
        result = self.run_case("unknown")
        hashes = next(r for r in result["checks"] if r["id"] == "web.hashes")
        self.assertEqual(hashes["ref"], "current.web.files[2] / candidate.web.files[0]")
        self.assertEqual(result["web_delta"]["mixed"], 1)
        self.assertEqual(result["web_delta"]["incomplete"], 1)

    def test_gzip_pair_counts_digest_change_without_claiming_feature_loss(self):
        for web in (self.now["web"], self.new["web"]):
            web["files"][0]["representation"] = "gzip"
        delta = self.run_case("pass")["web_delta"]
        self.assertEqual(delta, dict(same=1, changed=1, current_only=1, candidate_only=1,
                                     incomplete=0, mixed=0))

    def test_missing_path_requires_positive_evidence_or_complete_inventory(self):
        web = self.new["web"]
        path = web["files"].pop(0)["path"]
        web["complete"] = False
        key = "web.candidate.policy.0"
        self.run_case("unknown", **{key: "unknown"})
        web["missing"].append(path)
        self.run_case("block", **{key: "block", "web.coverage": "unknown"})
        web["missing"].clear()
        web["complete"] = True
        self.run_case("block", **{key: "block"})

    def test_server_partial_without_a_required_gap(self):
        self.new["server"]["complete"] = False
        self.run_case("pass")
        self.new["server"]["operations"][0]["status"] = "unknown"
        self.run_case("unknown")

    def test_current_and_candidate_contracts_are_unioned_once(self):
        self.policy["required_operations"].append(self.now["legacy"]["operations"][0])
        self.new["server"]["operations"].pop()
        result = self.run_case("block")
        self.assertEqual(result["counts"]["block"], 1)
        self.assertEqual(result["counts"]["unknown"], 0)

    def test_current_inventory_gap_and_candidate_block_both_survive(self):
        self.now["server"].update(complete=False, operations=[])
        self.new["server"]["operations"][1]["status"] = "incompatible"
        self.run_case("block", **{"server.current.legacy.0": "unknown",
                                  "server.candidate.legacy.0": "block"})

    def test_unchanged_web_still_requires_handoff(self):
        self.new["web"] = self.now["web"]
        del self.new["handoff"]
        result = self.run_case("unknown")
        self.assertEqual(result["counts"]["unknown"], 3)

    def test_boolean_integer_confusion_and_unknown_enums(self):
        for obj, key, bad in (
            (self.data, "schema", True), (self.now, "highest_play_code", False),
            (self.new["upload"], "version_code", 43.0), (self.now["server"], "complete", 1),
            (self.new["web"]["files"][0], "representation", "zip"),
            (self.new["handoff"], "cache", "yes"), (self.new["device"], "source", "verified"),
            (self.new["device"], "signer", []), (self.policy, "origin", "https://example.invalid/"),
            (self.data, "label", "a" * 121), (self.new, "handoff", []),
        ):
            with self.subTest(key=key):
                good, obj[key] = obj[key], bad
                self.run_case("invalid")
                obj[key] = good

    def test_reject_ambiguous_identities(self):
        for items in (self.policy["required_paths"], self.now["legacy"]["operations"],
                      self.new["server"]["operations"], self.now["web"]["files"]):
            items.append(items[0])
            self.assertEqual(self.run_case("invalid")["error"]["code"], "duplicate_identity")
            items.pop()
        self.new["web"]["missing"].append(self.policy["required_paths"][0])
        self.run_case("invalid")

    def test_invalid_web_paths_and_collection_bounds(self):
        for path in ("/a/../b", "/a//b", "/%2e", "/a?x", "/./x"):
            self.policy["required_paths"] = [path]
            self.run_case("invalid")
        self.policy["required_paths"] = [f"/{i}" for i in range(65)]
        self.run_case("invalid")
