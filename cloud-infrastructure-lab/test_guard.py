import unittest
import json
from pathlib import Path
from guard import baseline, check, exercise


class ChangeGate(unittest.TestCase):
    def setUp(self):
        self.stack = baseline()
        self.r = self.stack["Resources"]

    def test_snapshot(self):
        self.assertEqual([], check(json.loads(Path("network.json").read_text())))

    def test_recovery(self):
        self.assertEqual(len(exercise()["simulated_change"]), 4)
        self.assertEqual(exercise()["after_restoring_baseline"], [])

    def test_add_route(self):
        self.r["More"] = self.r["PublicRoute"]
        self.assertTrue(check(self.stack))

    def test_iam_lists(self):
        self.r["AppRole"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"][
            0
        ]["Action"] = ["s3:*"]
        self.assertTrue(check(self.stack))

    def test_gateway_policy(self):
        del self.r["S3Gateway"]["Properties"]["PolicyDocument"]
        self.assertTrue(check(self.stack))

    def test_private_ip(self):
        self.r["Private0"]["Properties"]["MapPublicIpOnLaunch"] = 0
        self.assertTrue(check(self.stack))

    def test_missing(self):
        self.assertTrue(check({}))

    def test_transform(self):
        self.stack["Transform"] = "Other"
        self.assertTrue(check(self.stack))
