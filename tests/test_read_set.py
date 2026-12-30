"""Deterministic, synthetic observations at the read and final decision boundaries."""

import hashlib
import json
import os
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

from driftdock import audit
from driftdock.html import render


def different(info, key):
    fields = ("st_dev", "st_ino", "st_size", "st_mode", "st_nlink", "st_mtime_ns", "st_ctime_ns")
    values = {field: getattr(info, field) for field in fields}
    values[key] += 1
    return SimpleNamespace(**values)


class ReadSetTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=".")
        self.addCleanup(tmp.cleanup)
        self.root = Path(Path(tmp.name).name)
        self.manifest = self.root / "batch.json"
        doc = json.loads(Path("examples/green.json").read_bytes())
        items = doc["candidate"]["artifacts"] = []
        self.files = []
        for role in ("upload", "device"):
            payload = role.encode() * 12000
            file = self.root / (role + ".bin")
            file.write_bytes(payload)
            self.files.append(file)
            items.append(dict(role=role, path=file.name, sha256=hashlib.sha256(payload).hexdigest()))
        self.manifest.write_bytes(json.dumps(doc).encode())

    def run_audit(self, inspect=True):
        return audit.audit(self.manifest.as_posix(), inspect=inspect)

    def unstable(self, data, index=None):
        self.assertEqual((data["status"], data["exit_code"]), ("invalid", 2))
        self.assertEqual(data["checks"], [])
        self.assertFalse(any(data["counts"].values()))
        self.assertNotIn("web_delta", data)
        error = data["error"]
        self.assertEqual(error["code"], "evidence_unstable")
        field = None if index is None else f"candidate.artifacts[{index}].path"
        self.assertEqual(error.get("field"), field)
        page = render(data)
        self.assertIn(error["code"], page)
        self.assertIn(error["action"], page)
        self.assertIn("rerun the full audit", error["action"])
        self.assertIn(field or "Manifest root", page)
        for value in (self.root.name, "upload.bin", "device.bin", "batch.json"):
            self.assertNotIn(value, page + json.dumps(data))

    def test_stable_multiblock_files_are_hashed_once_each(self):
        with patch.object(audit, "artifact_sha256", wraps=audit.artifact_sha256) as digest:
            self.assertEqual(self.run_audit()["status"], "pass")
            self.assertEqual([c.args[1] for c in digest.call_args_list], [p.name for p in self.files])

    def test_change_between_hashes_disables_stale_pass_and_fresh_check_blocks(self):
        original = audit.artifact_sha256

        def append_before_second(path, name, **kwargs):
            if name == self.files[1].name:
                with self.files[0].open("ab") as out:
                    out.write(b"changed")
            return original(path, name, **kwargs)

        with patch.object(audit, "artifact_sha256", append_before_second):
            self.unstable(self.run_audit(), 0)
        self.assertEqual(self.run_audit()["status"], "block")

    def test_second_file_changed_before_its_read(self):
        original = audit.artifact_sha256

        def update_second(path, name, **kwargs):
            result = original(path, name, **kwargs)
            if name == self.files[0].name:
                with self.files[1].open("ab") as out:
                    out.write(b"changed")
            return result

        with patch.object(audit, "artifact_sha256", update_second):
            self.unstable(self.run_audit(), 1)

    def test_manifest_changed_even_without_inspection(self):
        original = audit.validate

        def after_parse(doc):
            original(doc)
            with self.manifest.open("ab") as out:
                out.write(b" ")

        with patch.object(audit, "validate", after_parse):
            self.unstable(self.run_audit(False))
        self.assertEqual(self.run_audit(False)["status"], "unknown")

    def test_recheck_uses_the_path_and_fails_closed_on_lost_access(self):
        real_stat = os.stat
        original = audit.artifact_sha256
        for change in ("st_ino", "st_mtime_ns", "st_nlink", "unreadable"):
            with self.subTest(change=change):
                finished = False

                def digest(path, name, **kwargs):
                    nonlocal finished
                    result = original(path, name, **kwargs)
                    finished = name == self.files[-1].name
                    return result

                def stat(name, *args, **kwargs):
                    info = real_stat(name, *args, **kwargs)
                    if finished and Path(name).name == self.files[-1].name:
                        if change == "unreadable":
                            raise PermissionError("private")
                        return different(info, change)
                    return info

                with patch.object(audit, "artifact_sha256", digest), patch("os.stat", stat):
                    self.unstable(self.run_audit(), 1)

    def test_pinned_path_lost_before_hash_matches_final_recheck(self):
        real_stat = os.stat
        original = audit.artifact_sha256
        for change in ("linked", "absent", "oversized"):
            for slot in (0, 1):
                with self.subTest(change=change, slot=slot):
                    first_done = False

                    def digest(path, name, **kwargs):
                        nonlocal first_done
                        result = original(path, name, **kwargs)
                        first_done = True
                        return result

                    def stat(name, *args, **kwargs):
                        info = real_stat(name, *args, **kwargs)
                        if not first_done or Path(name).name != self.files[slot].name:
                            return info
                        if change == "absent":
                            raise FileNotFoundError("private")
                        if change == "oversized":
                            oversized = different(info, "st_size")
                            oversized.st_size = 2**30
                            return oversized
                        return different(info, "st_nlink")

                    with patch.object(audit, "artifact_sha256", digest), patch("os.stat", stat):
                        self.unstable(self.run_audit(), slot)

    def test_open_or_final_handle_change(self):
        real_fstat = os.fstat
        target = self.files[0].stat()
        for phase in ("open", "after"):
            with self.subTest(phase=phase):
                seen = 0

                def fstat(fd):
                    nonlocal seen
                    info = real_fstat(fd)
                    if os.path.samestat(info, target):
                        seen += 1
                        if seen == (1 if phase == "open" else 2):
                            return different(info, "st_mtime_ns")
                    return info

                with patch("os.fstat", fstat):
                    self.unstable(self.run_audit(), 0)

    def test_no_inspect_touches_only_the_manifest(self):
        real_stat = os.stat

        def guard(name, *args, **kwargs):
            if isinstance(name, str) and name.endswith(".bin"):
                self.fail("unexpected artifact metadata read")
            return real_stat(name, *args, **kwargs)

        with patch("os.stat", guard):
            self.assertEqual(self.run_audit(False)["status"], "unknown")
