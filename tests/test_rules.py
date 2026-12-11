"""Rule-engine tests: every event in every rule set, plus the edges between rules."""

import unittest

from cloud_security_monitor import detections
from cloud_security_monitor.detections import detect_event, extract_resource, extract_user

# (event sets, required eventSource, finding label). Driven from the module's own data,
# so adding an event name to a set is covered without writing a new test.
RULES = [
    (detections.IAM_USER_CREATION_EVENTS, "iam.amazonaws.com", "IAM user created"),
    (detections.IAM_POLICY_CHANGE_EVENTS, "iam.amazonaws.com", "IAM permission changed"),
    (detections.SECURITY_GROUP_CHANGE_EVENTS, "ec2.amazonaws.com", "Security group changed"),
    (detections.ACCESS_KEY_CHANGE_EVENTS, "iam.amazonaws.com", "Access key changed"),
    (detections.ADMINISTRATIVE_ACTION_EVENTS, "cloudtrail.amazonaws.com", "CloudTrail admin action"),
]


def record(event_name, source, **extra):
    return {
        "eventTime": "2026-09-22T10:00:00Z",
        "eventSource": source,
        "eventName": event_name,
        "userIdentity": {"userName": "analyst"},
        **extra,
    }


class EveryRuleFiresTests(unittest.TestCase):
    def test_every_listed_event_maps_to_its_rule(self):
        for events, source, label in RULES:
            for event_name in sorted(events):
                with self.subTest(event=event_name):
                    finding = detect_event(record(event_name, source))
                    self.assertIsNotNone(finding)
                    self.assertEqual(finding.event, label)
                    self.assertEqual(finding.event_name, event_name)
                    self.assertEqual(finding.flag, detections.REVIEW_FLAG)
                    self.assertTrue(finding.reason)

    def test_rule_sets_do_not_overlap(self):
        # Overlap would make one rule silently shadow another because checks run in order.
        seen = {}
        for events, source, label in RULES:
            for event_name in events:
                key = (source, event_name)
                self.assertNotIn(key, seen, f"{event_name} is in both {seen.get(key)} and {label}")
                seen[key] = label

    def test_right_event_from_the_wrong_service_is_ignored(self):
        for events, source, label in RULES:
            event_name = sorted(events)[0]
            with self.subTest(event=event_name):
                self.assertIsNone(detect_event(record(event_name, "s3.amazonaws.com")))


class FailedAuthenticationTests(unittest.TestCase):
    def test_every_listed_error_code_is_a_failure(self):
        for code in sorted(detections.FAILED_AUTH_ERROR_CODES):
            with self.subTest(code=code):
                finding = detect_event(record("DescribeInstances", "ec2.amazonaws.com", errorCode=code))
                self.assertEqual(finding.event, "Login or API failure")

    def test_unlisted_access_denied_variant_is_a_failure(self):
        finding = detect_event(record("GetObject", "s3.amazonaws.com", errorCode="AccessDeniedForBucket"))
        self.assertEqual(finding.event, "Login or API failure")

    def test_other_error_codes_are_not_failures(self):
        self.assertIsNone(detect_event(record("GetObject", "s3.amazonaws.com", errorCode="NoSuchKey")))

    def test_successful_console_login_is_ignored(self):
        login = record("ConsoleLogin", "signin.amazonaws.com", responseElements={"ConsoleLogin": "Success"})
        self.assertIsNone(detect_event(login))

    def test_null_response_elements_are_tolerated(self):
        self.assertIsNone(detect_event(record("ConsoleLogin", "signin.amazonaws.com", responseElements=None)))

    def test_denied_change_is_reported_as_a_failure_not_a_change(self):
        # Failure is checked first: a denied CreateUser created nothing.
        denied = record("CreateUser", "iam.amazonaws.com", errorCode="AccessDenied")
        self.assertEqual(detect_event(denied).event, "Login or API failure")


class MalformedRecordTests(unittest.TestCase):
    def test_empty_record_is_ignored(self):
        self.assertIsNone(detect_event({}))

    def test_missing_fields_become_unknown(self):
        finding = detect_event({"eventSource": "iam.amazonaws.com", "eventName": "CreateUser"})
        self.assertEqual((finding.time, finding.user, finding.resource), ("Unknown", "Unknown", "Unknown"))


class ExtractUserTests(unittest.TestCase):
    def test_prefers_user_name(self):
        self.assertEqual(extract_user({"userIdentity": {"userName": "a", "arn": "arn:x/b"}}), "a")

    def test_falls_back_to_last_arn_segment(self):
        arn = "arn:aws:sts::111122223333:assumed-role/Admin/session-1"
        self.assertEqual(extract_user({"userIdentity": {"arn": arn}}), "session-1")

    def test_falls_back_to_principal_id(self):
        self.assertEqual(extract_user({"userIdentity": {"principalId": "AIDAEXAMPLE"}}), "AIDAEXAMPLE")

    def test_unknown_without_identity(self):
        self.assertEqual(extract_user({"userIdentity": None}), "Unknown")


class ExtractResourceTests(unittest.TestCase):
    def test_prefers_resource_name(self):
        rec = {"resources": [{"resourceName": "sg-1", "ARN": "arn:x"}]}
        self.assertEqual(extract_resource(rec), "sg-1")

    def test_falls_back_to_resource_arn(self):
        self.assertEqual(extract_resource({"resources": [{"ARN": "arn:x"}]}), "arn:x")

    def test_non_object_resource_falls_through_to_parameters(self):
        rec = {"resources": ["sg-1"], "requestParameters": {"groupId": "sg-2"}}
        self.assertEqual(extract_resource(rec), "sg-2")

    def test_uses_first_present_request_parameter_in_priority_order(self):
        rec = {"requestParameters": {"trailName": "main", "roleName": "Admin"}}
        self.assertEqual(extract_resource(rec), "Admin")

    def test_unknown_without_resources_or_parameters(self):
        self.assertEqual(extract_resource({"requestParameters": None}), "Unknown")


if __name__ == "__main__":
    unittest.main()
