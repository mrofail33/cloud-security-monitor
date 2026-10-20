# Cloud Security Monitor

[![CI](https://github.com/mrofail33/cloud-security-monitor/actions/workflows/ci.yml/badge.svg)](https://github.com/mrofail33/cloud-security-monitor/actions/workflows/ci.yml)

A Python command-line monitor for reviewing exported CloudTrail-format logs. It flags predefined authentication failures, IAM changes, security-group changes, access-key activity, and CloudTrail administration events.

## Run with sample data

```bash
python -m cloud_security_monitor.monitor --input samples/cloudtrail_sample.json
python -m cloud_security_monitor.monitor --input samples/cloudtrail_sample.json --csv findings.csv
python -m unittest discover -s tests
```

The local scanner has no required runtime dependencies. It accepts JSON, compressed JSON logs, or a folder of logs. Optional SNS notifications require AWS dependencies, credentials, and a configured topic; see the source and [lab runbook](docs/aws-lab-runbook.md).

## Detection evidence

The archived sample benchmark scans seven records and identifies six expected events using six rule groups, with no misses or false positives **within that sample**. See `docs/benchmark-results/`. No live AWS event validation is established by that result.

Tests cover local detection behavior; CI runs the test suite. See the [detection matrix](docs/detection-matrix.md) for rule scope.

## Limitations

This is a rule-based log parsing lab. It is not a production SIEM, real-time anomaly detector, or automated remediation system. Use only logs you are authorized to inspect, and redact sensitive identifiers before publishing sample evidence.
