# AWS infrastructure and policy lab

AI-assisted portfolio extension, isolated from the original application.

## Architecture and scope

CloudFormation JSON generator -> local policy checks -> template.json. The template defines a two-AZ VPC, isolated private routes, encrypted versioned S3 storage, and a narrowly scoped ECS task role. No compute, NAT, load balancer or live deployment is included. Checks are narrow regression rules, not a complete security audit. Validate with CloudFormation tooling and a change set in a sandbox before any AWS deployment. The retained bucket would need manual cleanup.

## Reproduce locally

Python 3.11+ in an isolated environment. No third-party packages needed. 

```sh
python lab.py template.json
python -m unittest -v
```

See the checked-in results and test results for the local run. No live services were created.

## Interview exercise

Run the tests, explain each data flow and failure case, then modify a rule or metric, add a test and explain the limitations before representing the project as a demonstrated skill.
