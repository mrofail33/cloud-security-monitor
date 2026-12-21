"""Offline change gate for this stack. Use only reviewed templates as baselines."""

import argparse
import copy
import json
from pathlib import Path
from lab import template


def baseline():
    t = template()
    t["Description"] = "Two-AZ network with restricted S3 access and VPC flow logging"
    r = t["Resources"]
    r["S3Gateway"] = dict(
        Type="AWS::EC2::VPCEndpoint",
        Properties={
            "ServiceName": {"Fn::Sub": "com.amazonaws.${AWS::Region}.s3"},
            "VpcEndpointType": "Gateway",
            "VpcId": {"Ref": "Vpc"},
            "RouteTableIds": [{"Ref": "PrivateRouteTable"}],
            "PolicyDocument": {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": "*",
                        "Action": "s3:PutObject",
                        "Resource": {"Fn::Sub": "${Logs.Arn}/app/*"},
                        "Condition": {
                            "ArnEquals": {
                                "aws:PrincipalArn": {"Fn::GetAtt": ["AppRole", "Arn"]}
                            }
                        },
                    }
                ],
            },
        },
    )
    r["FlowGroup"] = dict(
        Type="AWS::Logs::LogGroup", Properties={"RetentionInDays": 14}
    )
    r["FlowRole"] = dict(
        Type="AWS::IAM::Role",
        Properties={
            "AssumeRolePolicyDocument": {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": "sts:AssumeRole",
                        "Principal": {"Service": "vpc-flow-logs.amazonaws.com"},
                        "Condition": {
                            "StringEquals": {
                                "aws:SourceAccount": {"Ref": "AWS::AccountId"}
                            },
                            "ArnLike": {
                                "aws:SourceArn": {
                                    "Fn::Sub": "arn:${AWS::Partition}:ec2:${AWS::Region}:${AWS::AccountId}:vpc-flow-log/*"
                                }
                            },
                        },
                    }
                ],
            },
            "Policies": [
                {
                    "PolicyName": "FlowDelivery",
                    "PolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Action": [
                                    "logs:CreateLogStream",
                                    "logs:PutLogEvents",
                                    "logs:DescribeLogStreams",
                                ],
                                "Resource": {"Fn::GetAtt": ["FlowGroup", "Arn"]},
                            }
                        ],
                    },
                }
            ],
        },
    )
    r["RejectedTraffic"] = dict(
        Type="AWS::EC2::FlowLog",
        Properties={
            "ResourceType": "VPC",
            "ResourceId": {"Ref": "Vpc"},
            "TrafficType": "REJECT",
            "LogGroupName": {"Ref": "FlowGroup"},
            "DeliverLogsPermissionArn": {"Fn::GetAtt": ["FlowRole", "Arn"]},
        },
    )
    return t


def check(candidate):
    expected = baseline()
    if not isinstance(candidate, dict) or not isinstance(
        candidate.get("Resources"), dict
    ):
        return ["invalid Resources"]
    errors = []
    for key in sorted(set(expected) | set(candidate)):
        if key not in ("Description", "Resources") and candidate.get(
            key
        ) != expected.get(key):
            errors.append("Review top-level change: " + key)
    for name in sorted(set(expected["Resources"]) | set(candidate["Resources"])):
        old = expected["Resources"].get(name)
        new = candidate["Resources"].get(name)
        # Exact, type-sensitive comparison; a changed policy requires human review.
        if old is None or json.dumps(old, sort_keys=True) != json.dumps(
            new, sort_keys=True
        ):
            errors.append("Review resource: " + name)
    return errors


def exercise():
    bad = copy.deepcopy(baseline())
    r = bad["Resources"]
    r["AppRole"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"][0][
        "Action"
    ] = ["s3:*"]
    r["Private0"]["Properties"]["MapPublicIpOnLaunch"] = True
    del r["LogPolicy"]
    del r["RejectedTraffic"]
    return {
        "simulated_change": check(bad),
        "after_restoring_baseline": check(baseline()),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("file", nargs="?")
    args = parser.parse_args()
    if args.file:
        issues = check(json.loads(Path(args.file).read_text()))
        print(json.dumps(issues, indent=2))
        raise SystemExit(int(bool(issues)))
    print(json.dumps(exercise(), indent=2))
