"""CLI, file loading, CSV export and SNS publishing, without touching AWS."""

import csv
import gzip
import io
import json
import sys
import tempfile
import types
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from cloud_security_monitor import monitor
from cloud_security_monitor.detections import Finding
from cloud_security_monitor.sns import build_sns_message, publish_findings

SAMPLE = Path("samples/cloudtrail_sample.json")
CREATE_USER = {
    "eventTime": "2026-09-22T11:45:00Z",
    "eventSource": "iam.amazonaws.com",
    "eventName": "CreateUser",
    "userIdentity": {"userName": "admin"},
    "requestParameters": {"userName": "new-user"},
}


class LoadingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name, content):
        path = self.dir / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def test_reads_gzipped_logs(self):
        path = self.dir / "log.json.gz"
        with gzip.open(path, "wt", encoding="utf-8") as file:
            json.dump({"Records": [CREATE_USER]}, file)
        self.assertEqual(monitor.load_cloudtrail_records(path), [CREATE_USER])

    def test_scans_a_directory_recursively(self):
        self.write("a.json", json.dumps({"Records": [CREATE_USER]}))
        self.write("nested/b.json", json.dumps({"Records": [CREATE_USER]}))
        self.write("notes.txt", "not a log")
        self.assertEqual(len(monitor.scan(self.dir)), 2)

    def test_missing_file_logs_an_error_and_returns_nothing(self):
        with self.assertLogs("cloud_security_monitor", "ERROR"):
            self.assertEqual(monitor.load_cloudtrail_records(self.dir / "absent.json"), [])

    def test_invalid_json_logs_an_error_and_returns_nothing(self):
        path = self.write("bad.json", "{not json")
        with self.assertLogs("cloud_security_monitor", "ERROR") as logs:
            self.assertEqual(monitor.load_cloudtrail_records(path), [])
        self.assertIn("not valid JSON", logs.output[0])

    def test_unreadable_file_logs_an_error_and_returns_nothing(self):
        # A directory named like a log raises IsADirectoryError, an OSError.
        path = self.dir / "dir.json"
        path.mkdir()
        with self.assertLogs("cloud_security_monitor", "ERROR") as logs:
            self.assertEqual(monitor.load_cloudtrail_records(path), [])
        self.assertIn("Could not read", logs.output[0])

    def test_file_without_records_list_is_skipped(self):
        for payload in ([], {"Records": {}}, {"other": 1}):
            with self.subTest(payload=payload):
                path = self.write("odd.json", json.dumps(payload))
                with self.assertLogs("cloud_security_monitor", "WARNING"):
                    self.assertEqual(monitor.load_cloudtrail_records(path), [])

    def test_non_object_records_are_dropped_with_a_warning(self):
        path = self.write("mixed.json", json.dumps({"Records": [CREATE_USER, "x", 3]}))
        with self.assertLogs("cloud_security_monitor", "WARNING") as logs:
            self.assertEqual(monitor.load_cloudtrail_records(path), [CREATE_USER])
        self.assertIn("Skipped 2", logs.output[0])

    def test_nonexistent_input_path_yields_no_findings(self):
        with self.assertLogs("cloud_security_monitor", "WARNING") as logs:
            self.assertEqual(monitor.scan(self.dir / "nowhere"), [])
        self.assertTrue(any("not a file or directory" in line for line in logs.output))

    def test_empty_directory_yields_no_findings(self):
        with self.assertLogs("cloud_security_monitor", "WARNING"):
            self.assertEqual(monitor.scan(self.dir), [])


class OutputTests(unittest.TestCase):
    def test_empty_table_still_has_headers(self):
        table = monitor.format_table([])
        self.assertEqual(table.splitlines()[0], "| Time | Event | User | Flag |")
        self.assertEqual(len(table.splitlines()), 2)

    def test_short_time_keeps_non_iso_values(self):
        self.assertEqual(monitor.short_time("2026-09-22T10:42:00Z"), "10:42:00")
        self.assertEqual(monitor.short_time("Unknown"), "Unknown")

    def test_csv_has_one_row_per_finding_with_every_field(self):
        findings = monitor.scan(SAMPLE)
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "findings.csv"
            monitor.write_csv(findings, out)
            with out.open(encoding="utf-8", newline="") as file:
                rows = list(csv.DictReader(file))
        self.assertEqual(len(rows), len(findings))
        self.assertEqual(rows[0]["event"], findings[0].event)
        self.assertEqual(rows[0]["reason"], findings[0].reason)


class CliTests(unittest.TestCase):
    def run_main(self, *args):
        out = io.StringIO()
        with mock.patch.object(sys, "argv", ["monitor", *args]), redirect_stdout(out):
            code = monitor.main()
        return code, out.getvalue()

    def test_prints_the_findings_table(self):
        code, out = self.run_main("--input", str(SAMPLE))
        self.assertEqual(code, 0)
        self.assertIn("Security group changed", out)

    def test_writes_csv_when_asked(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "f.csv"
            self.run_main("--input", str(SAMPLE), "--csv", str(out_path), "--verbose")
            self.assertTrue(out_path.read_text(encoding="utf-8").startswith("time,event"))

    def test_publishes_to_sns_when_a_topic_is_given(self):
        with mock.patch.object(monitor, "publish_findings", return_value="msg-1") as publish:
            self.run_main("--input", str(SAMPLE), "--sns-topic-arn", "arn:aws:sns:us-east-1:1:t", "--aws-region", "us-east-1")
        topic, findings, region = publish.call_args.args
        self.assertEqual((topic, len(findings), region), ("arn:aws:sns:us-east-1:1:t", 6, "us-east-1"))


class SnsTests(unittest.TestCase):
    def finding(self):
        return Finding("t", "IAM user created", "admin", "Review", "iam.amazonaws.com", "CreateUser", "new-user", "r")

    def test_no_findings_message(self):
        self.assertEqual(build_sns_message([]), "Cloud security monitor completed with no findings.")

    def fake_boto3(self):
        client = mock.Mock()
        client.publish.return_value = {"MessageId": "abc-123"}
        module = types.SimpleNamespace(client=mock.Mock(return_value=client))
        return module, client

    def test_publish_sends_the_message_and_returns_its_id(self):
        boto3, client = self.fake_boto3()
        with mock.patch.dict(sys.modules, {"boto3": boto3}):
            message_id = publish_findings("arn:topic", [self.finding()], "us-east-1")
        self.assertEqual(message_id, "abc-123")
        boto3.client.assert_called_once_with(service_name="sns", region_name="us-east-1")
        sent = client.publish.call_args.kwargs
        self.assertEqual(sent["TopicArn"], "arn:topic")
        self.assertIn("IAM user created", sent["Message"])

    def test_publish_without_region_uses_the_default(self):
        boto3, _ = self.fake_boto3()
        with mock.patch.dict(sys.modules, {"boto3": boto3}):
            publish_findings("arn:topic", [])
        boto3.client.assert_called_once_with(service_name="sns")

    def test_publish_without_boto3_explains_the_fix(self):
        with mock.patch.dict(sys.modules, {"boto3": None}):
            with self.assertRaisesRegex(RuntimeError, "requires boto3"):
                publish_findings("arn:topic", [])


if __name__ == "__main__":
    unittest.main()
