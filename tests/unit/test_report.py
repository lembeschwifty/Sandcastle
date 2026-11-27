"""Unit tests for report aggregation and rendering."""
import os
import unittest

from sandcastle import report
from tests.helpers import make_workdir


class ReportTests(unittest.TestCase):
    def test_read_entries_missing_file_is_empty(self):
        workdir = make_workdir()
        self.assertEqual(report.read_entries(workdir), [])

    def test_read_entries_skips_malformed_lines(self):
        workdir = make_workdir()
        path = os.path.join(workdir, report.REPORT_FILENAME)
        with open(path, "w") as fh:
            fh.write('{"kind": "socket-create", "detail": "AF_INET (IPv4)", '
                     '"origin": "/work/t.py"}\n')
            fh.write("this is not json\n")
            fh.write('{"kind": "connect", "detail": "93.184.216.34:80", '
                     '"origin": "/work/t.py"}\n')
        entries = report.read_entries(workdir)
        self.assertEqual(len(entries), 2)

    def test_aggregate_counts_kinds_and_origins(self):
        entries = [
            {"kind": "socket-create", "detail": "AF_INET (IPv4)",
             "origin": "/work/a.py"},
            {"kind": "socket-create", "detail": "AF_INET6 (IPv6)",
             "origin": "/work/b.py"},
            {"kind": "connect", "detail": "127.0.0.1:80",
             "origin": "/work/a.py"},
        ]
        summary = report.aggregate(entries)
        self.assertEqual(summary["count"], 3)
        self.assertEqual(summary["by_kind"]["socket-create"], 2)
        self.assertEqual(summary["by_kind"]["connect"], 1)
        self.assertEqual(summary["by_origin"]["/work/a.py"], 2)
        self.assertIn("AF_INET6 (IPv6)", summary["targets"])

    def test_render_empty_report(self):
        text = report.render(report.aggregate([]))
        self.assertIn("no network attempts", text)
        self.assertIn("air-gapped", text)

    def test_render_full_report_names_origin_and_advice(self):
        entries = [
            {"kind": "socket-create", "detail": "AF_INET (IPv4)",
             "origin": "/work/t.py"},
        ]
        text = report.render(report.aggregate(entries))
        self.assertIn("1 network attempt(s) blocked and reported", text)
        self.assertIn("socket-create: 1", text)
        self.assertIn("AF_INET (IPv4)", text)
        self.assertIn("/work/t.py", text)
        self.assertIn("pre-fetch", text)
        self.assertIn("allowlist", text)


if __name__ == "__main__":
    unittest.main()
