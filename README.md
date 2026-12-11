# Cloud Security Monitor

[![CI](https://github.com/mrofail33/cloud-security-monitor/actions/workflows/ci.yml/badge.svg)](https://github.com/mrofail33/cloud-security-monitor/actions/workflows/ci.yml)

## What it is

A Python command-line monitor for exported AWS CloudTrail logs. It flags six kinds of event for a person to review:

| Rule | Fires on |
| --- | --- |
| Login or API failure | Failed console sign-ins, and any call denied with an auth error code |
| IAM user created | `CreateUser` |
| IAM permission changed | 17 policy, group and role events, such as `AttachUserPolicy` |
| Security group changed | 8 security-group and rule events |
| Access key changed | Access keys created, deleted or updated |
| CloudTrail admin action | Trails created, updated, deleted, started or stopped |

The event names for each rule are plain sets in [`detections.py`](cloud_security_monitor/detections.py). Adding an event to a rule is a one-line change, and the tests pick it up automatically. Rule scope and evidence: [detection matrix](docs/detection-matrix.md).

```mermaid
flowchart LR
    A[Lab AWS account] --> D[CloudTrail]
    D --> E[S3 log bucket]
    E --> F[Exported JSON / JSON.GZ]
    F --> G[cloud_security_monitor]
    G --> H[Review table]
    G --> I[Optional CSV]
    G --> J[Optional SNS summary]
```

## Sample output

Run against [`samples/cloudtrail_sample.json`](samples/cloudtrail_sample.json): seven records, six flagged, and one routine `ListBuckets` call ignored.

```text
INFO: Scanning 1 CloudTrail file(s).
| Time     | Event                   | User      | Flag   |
| -------- | ----------------------- | --------- | ------ |
| 10:42:00 | Login or API failure    | test-user | Review |
| 11:03:00 | IAM permission changed  | admin     | Review |
| 11:30:00 | Security group changed  | admin     | Review |
| 11:45:00 | IAM user created        | admin     | Review |
| 12:05:00 | Access key changed      | admin     | Review |
| 12:15:00 | CloudTrail admin action | admin     | Review |
INFO: Found 6 event(s) flagged for review.
```

## Run

Python 3.10 or later. The scanner has no runtime dependencies.

```bash
python -m cloud_security_monitor.monitor --input samples/cloudtrail_sample.json
python -m cloud_security_monitor.monitor --input path/to/logs/ --csv findings.csv
```

`--input` takes a JSON file, a `.json.gz` file, or a folder (searched recursively). Unreadable or malformed files are logged and skipped, not fatal. To send a summary to SNS, install `boto3`, configure AWS credentials, and add `--sns-topic-arn` (and optionally `--aws-region`). See the [lab runbook](docs/aws-lab-runbook.md).

## Test

```bash
python -m unittest discover -s tests
```

45 tests. Every event name in every rule set is run through the matcher. The rule sets are checked for overlap, since checks run in order and an overlap would let one rule hide another. The edge cases covered are wrong-service events, denied changes, malformed records, missing identities, `.gz` and folder input, bad JSON, and CSV output. SNS publishing is tested with `boto3` mocked, so no AWS account is needed.

CI fails if branch coverage drops below 90% (currently 99%):

```bash
pip install coverage
coverage run --branch --source=cloud_security_monitor -m unittest discover -s tests
coverage report -m --fail-under=90
```

## Limitations

- Rule-based matching on event names and error codes only. No baselines, thresholds or anomaly detection, so a burst of 50 failed logins produces 50 identical rows.
- Reads exported files after the fact. It is not real-time and does not read from S3 or CloudTrail directly.
- The included sample is hand-written. It has not been validated against a live account's full event volume (see `docs/benchmark-results/`).
- It flags events for review and takes no action. It is not a SIEM or a remediation tool.
- Use only logs you are authorized to inspect, and redact account IDs and keys before sharing output.

## Next

- Group repeated findings (same rule, user and resource within a time window) into one row with a count.
- Read directly from an S3 log prefix with a date range, instead of from exported files.
- Add rules for root-account use and for disabling MFA or GuardDuty.

## License

MIT. See [LICENSE](LICENSE).
