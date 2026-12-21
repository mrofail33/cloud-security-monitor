# Windows event correlation lab

AI-assisted portfolio extension, isolated from the original application.

## Architecture and scope

Synthetic event records -> per-account/host five-minute correlation -> incident evidence. Includes 4625 failures, 4624 success and privileged membership changes. Investigate the evidence, confirm authorized changes with an administrator, and record case disposition. No live domain controller, AD setup, EDR or SIEM connection. The privileged-group flag is pre-enriched; live ingestion must resolve group SIDs. Use only authorized logs.

## Reproduce locally

Python 3.11+ in an isolated environment. No third-party packages needed. 

```sh
python lab.py
python -m unittest -v
```

See the checked-in results and test results for the local run. No live services were created.

## Interview exercise

Run the tests, explain each data flow and failure case, then modify a rule or metric, add a test and explain the limitations before representing the project as a demonstrated skill.
