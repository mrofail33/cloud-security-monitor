# Network change review for AWS

[22-resource stack](network.json) · [Simulated incident](change-report.json) · [Test results](verification.txt)

A reviewer needs to know when an infrastructure change modifies data access or removes logging. This offline lab checks a versioned CloudFormation stack against a Python baseline, then returns a nonzero exit code if review is required. The baseline extends the earlier 18-resource network in lab.py.

## Reproduce the review

From this directory with Python 3.12 in a fresh virtual environment run

    pip install -r requirements-review.txt
    sh verify.sh
    python guard.py

The first command installs cfn-lint and Bandit. The shell gate runs tests, lint, snapshot review and static analysis. Run python guard.py network.json to check a single file. To reproduce the regression, the no-argument command replaces the app role action, enables a public IP, removes the TLS bucket policy and removes rejected-flow logging in memory. Four resources require review. Restoring the baseline clears all four.

## Why these changes matter

Two isolated subnets share a route table with an S3 gateway endpoint scoped to the task role and app log prefix. A separate service role delivers rejected VPC traffic to a log group with 14-day retention. No applications or secrets are provisioned.

A failed gate requires a reviewer to inspect the template diff, confirm the business reason, and test the fix on a copy. Protect changes to the baseline and verification code separately in a real pipeline. Exact comparison will flag harmless changes and cannot establish that the baseline itself is safe. Input is a trusted local JSON file. The stack has passed local validation only. AWS deployment, log delivery and billing have not been exercised. Storage is retained on stack removal. AI-assisted project.
