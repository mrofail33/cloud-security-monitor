# Windows Security event triage with a mock Active Directory

[Incident worksheet](TRIAGE.md) · [Synthetic export](events.xml) · [Machine-readable evidence](incidents.json)

A directory group ID gives more context than an account name alone. This Python exercise reads Windows Security XML, rejects duplicate fields and conflicting record IDs, normalizes time zones, and resolves group SIDs through a local ldap3 mock using the AD 2012 R2 schema. It correlates logons by domain, user and computer. No external directory or credentials are needed.

## Run in a fresh Python 3.12 environment

    pip install -r requirements-review.txt
    python directory_events.py
    python -m unittest discover -v

Ten unique records produce three alerts plus one unresolved group for human review. See TRIAGE.md for the evidence that would be needed before closing a case. The test suite includes a benign group, separation of users by host and domain, an oversized export and prohibited XML declarations. The older lab.py JSON examples still run independently.

This is an AI-assisted offline exercise with invented data. No workplace, production SIEM or live domain controller was queried.
