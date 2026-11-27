"""Unit tests for the offline dependency cache and the Pre-Build
Dependency Gate (no real downloads: fetch subprocesses are NOT invoked;
only the gate, recording, and verification logic are tested here)."""
import json
import os
import unittest

from sandcastle import depcache
from tests.helpers import make_workdir


class GateTests(unittest.TestCase):
    def test_gate_requires_approval(self):
        with self.assertRaises(depcache.GateError):
            depcache._gate(None)
        with self.assertRaises(depcache.GateError):
            depcache._gate("")
        with self.assertRaises(depcache.GateError):
            depcache._gate("   ")
        # a real approver passes the gate without error
        depcache._gate("the mission owner")


class CacheRecordTests(unittest.TestCase):
    def setUp(self):
        self.workdir = make_workdir()
        self.cache = os.path.join(self.workdir, ".sandcastle", "cache")
        os.makedirs(self.cache, exist_ok=True)
        with open(os.path.join(self.cache, "tinydemo-0.0.1-py3-none-any.whl"),
                  "wb") as fh:
            fh.write(b"pretend wheel bytes")

    def test_sha256_file_is_stable(self):
        digest = depcache.sha256_file(
            os.path.join(self.cache, "tinydemo-0.0.1-py3-none-any.whl"))
        self.assertEqual(len(digest), 64)
        self.assertEqual(digest, depcache.sha256_file(
            os.path.join(self.cache, "tinydemo-0.0.1-py3-none-any.whl")))

    def test_record_writes_manifest_and_scrutiny(self):
        manifest = depcache._record(self.cache, "pip", ["tinydemo"],
                                    "the mission owner")
        self.assertEqual(manifest["approved_by"], "the mission owner")
        self.assertEqual(len(manifest["entries"]), 1)
        entry = manifest["entries"][0]
        self.assertEqual(entry["file"], "tinydemo-0.0.1-py3-none-any.whl")
        self.assertEqual(entry["sha256"], depcache.sha256_file(
            os.path.join(self.cache, "tinydemo-0.0.1-py3-none-any.whl")))
        self.assertEqual(entry["requested_pkgs"], ["tinydemo"])

        with open(os.path.join(self.cache, depcache.SCRUTINY)) as fh:
            scrutiny = json.load(fh)
        self.assertEqual(len(scrutiny), 1)
        self.assertEqual(scrutiny[0]["approved_by"], "the mission owner")
        self.assertEqual(scrutiny[0]["status"], "pending URL review")

    def test_record_is_idempotent(self):
        depcache._record(self.cache, "pip", ["tinydemo"], "the mission owner")
        manifest = depcache._record(self.cache, "pip", ["tinydemo"],
                                   "the mission owner")
        self.assertEqual(len(manifest["entries"]), 1)

    def test_verify_detects_tampering(self):
        depcache._record(self.cache, "pip", ["tinydemo"], "the mission owner")
        self.assertEqual(depcache.verify(self.cache), [])
        with open(os.path.join(self.cache,
                               "tinydemo-0.0.1-py3-none-any.whl"), "ab") as fh:
            fh.write(b"tampered")
        problems = depcache.verify(self.cache)
        self.assertEqual(len(problems), 1)
        self.assertIn("hash mismatch", problems[0])

    def test_verify_detects_missing_artifact(self):
        depcache._record(self.cache, "pip", ["tinydemo"], "the mission owner")
        os.remove(os.path.join(self.cache,
                               "tinydemo-0.0.1-py3-none-any.whl"))
        problems = depcache.verify(self.cache)
        self.assertEqual(len(problems), 1)
        self.assertIn("missing", problems[0])

    def test_verify_without_manifest(self):
        problems = depcache.verify(self.cache)
        self.assertEqual(len(problems), 1)
        self.assertIn("no manifest", problems[0])


if __name__ == "__main__":
    unittest.main()
