import unittest
from pathlib import Path
from defusedxml.common import DTDForbidden
from directory_events import read_export, group_map, directory, ADMIN_SID


class Replay(unittest.TestCase):
    def setUp(self):
        self.raw = Path("events.xml").read_bytes()
        self.groups = group_map(directory())

    def run_data(self, raw):
        return read_export(raw, self.groups)

    def test_directory(self):
        self.assertEqual(self.groups[ADMIN_SID], "Domain Admins")

    def test_incidents(self):
        result = self.run_data(self.raw)
        self.assertEqual(
            [a["severity"] for a in result["alerts"]], ["medium", "high", "high"]
        )
        self.assertEqual(result["alerts"][2]["evidence"], ["lab-dc:7"])

    def test_unknown(self):
        self.assertEqual(
            self.run_data(self.raw)["manual_review"][0]["record"], "lab-dc:9"
        )

    def test_benign(self):
        self.assertFalse(
            any(
                "lab-dc:8" in a["evidence"] or "lab-dc:10" in a["evidence"]
                for a in self.run_data(self.raw)["alerts"]
            )
        )

    def test_xml(self):
        with self.assertRaises(DTDForbidden):
            self.run_data(b"<!DOCTYPE Events>" + self.raw)

    def test_host(self):
        self.assertEqual(
            len(self.run_data(self.raw.replace(b"lab-dc", b"other", 1))["alerts"]), 1
        )

    def test_domain(self):
        self.assertEqual(
            len(self.run_data(self.raw.replace(b"EXAMPLE", b"OTHER", 1))["alerts"]), 1
        )

    def test_duplicate(self):
        with self.assertRaises(ValueError):
            self.run_data(
                self.raw.replace(b">2</EventRecordID>", b">1</EventRecordID>")
            )

    def test_limit(self):
        with self.assertRaises(ValueError):
            self.run_data(b"x" * 1000001)
