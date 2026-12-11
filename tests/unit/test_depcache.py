"""Unit tests for the offline dependency cache and the Pre-Build
Dependency Gate (no real downloads: fetch subprocesses are NOT invoked;
only the gate, recording, and verification logic are tested here)."""
import json
import os
import unittest
from unittest import mock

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

    def test_verify_flags_unexpected_files(self):
        # League review M16: an artifact dropped into the cache WITHOUT
        # going through the gate must fail verify-cache
        depcache._record(self.cache, "pip", ["tinydemo"], "the mission owner")
        self.assertEqual(depcache.verify(self.cache), [])
        with open(os.path.join(self.cache, "evil-9.9-py3-none-any.whl"),
                  "wb") as fh:
            fh.write(b"poison")
        problems = depcache.verify(self.cache)
        self.assertTrue(any("unexpected file not in manifest" in p
                            and "evil-9.9" in p for p in problems))

    def test_verify_flags_non_regular_entries(self):
        depcache._record(self.cache, "pip", ["tinydemo"], "the mission owner")
        try:  # symlink needs privilege on Windows; a directory is also non-regular
            os.symlink(os.path.join(self.cache, "tinydemo-0.0.1-py3-none-any.whl"),
                       os.path.join(self.cache, "alias.whl"))
        except OSError:
            os.makedirs(os.path.join(self.cache, "alias.whl"))
        problems = depcache.verify(self.cache)
        self.assertTrue(any("unexpected non-regular file" in p
                            and "alias.whl" in p for p in problems))


class PackageNameValidationTests(unittest.TestCase):
    """League review H4: package strings reach the pip/npm argv, where
    options are parsed anywhere — only plain registry names are allowed."""

    def setUp(self):
        self.workdir = make_workdir()
        self.cache = os.path.join(self.workdir, ".sandcastle", "cache")
        os.makedirs(self.cache, exist_ok=True)

    def test_pip_accepts_plain_names_extras_and_pins(self):
        depcache.validate_package_names(
            "pip", ["six", "requests", "numpy==1.26.4", "pkg[extra]"])

    def test_pip_rejects_options_urls_and_metacharacters(self):
        for bad in ("--index-url=http://evil/simple", "-r /etc/passwd",
                    "git+https://x/y.git", "six --extra-index-url=http://x",
                    "a b", "", "six;ls", "pkg@1.0", "pkg>=1.0"):
            with self.assertRaises(depcache.DownloadError, msg=bad):
                depcache.validate_package_names("pip", [bad])

    def test_npm_accepts_names_scopes_and_versions(self):
        depcache.validate_package_names(
            "npm", ["lodash", "@scope/pkg", "pkg@1.2.3", "@scope/pkg@2.0.0"])

    def test_npm_rejects_options_urls_and_metacharacters(self):
        for bad in ("--registry=http://evil", "https://x/y.tgz",
                    "git+ssh://x/y.git", "a b", "pkg&&ls"):
            with self.assertRaises(depcache.DownloadError, msg=bad):
                depcache.validate_package_names("npm", [bad])

    def test_fetch_pip_rejects_hostile_name_before_any_subprocess(self):
        with mock.patch("subprocess.run") as run_mock:
            with self.assertRaises(depcache.DownloadError):
                depcache.fetch_pip(["--index-url=http://evil/simple"],
                                   self.cache, "the mission owner")
        run_mock.assert_not_called()

    def test_fetch_pip_pins_the_default_index(self):
        with mock.patch("subprocess.run") as run_mock:
            run_mock.return_value = mock.Mock(returncode=1)
            with self.assertRaises(depcache.DownloadError):
                depcache.fetch_pip(["six"], self.cache, "the mission owner")
        argv = run_mock.call_args[0][0]
        i = argv.index("--index-url")
        self.assertEqual(argv[i + 1], depcache.DEFAULT_PIP_INDEX)
        self.assertEqual(argv[-1], "six")

    def test_npm_missing_is_a_download_error_not_a_gate_denial(self):
        with mock.patch("shutil.which", return_value=None):
            with self.assertRaises(depcache.DownloadError):
                depcache.fetch_npm(["lodash"], self.cache, "the mission owner")


if __name__ == "__main__":
    unittest.main()
