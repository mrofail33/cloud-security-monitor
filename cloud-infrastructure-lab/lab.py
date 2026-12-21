"""Generate and validate a deliberately non-deployed AWS infrastructure template."""
import json
import sys
from pathlib import Path

def template():
    def ref(name): return {"Ref": name}
    def resource(kind, **properties): return {"Type": "AWS::"+kind, "Properties": properties}
    r = {
        "Vpc": resource("EC2::VPC", CidrBlock="10.40.0.0/16", EnableDnsSupport=True, EnableDnsHostnames=True),
        "Internet": resource("EC2::InternetGateway"),
        "Attachment": resource("EC2::VPCGatewayAttachment", VpcId=ref("Vpc"), InternetGatewayId=ref("Internet")),
        "PublicRouteTable": resource("EC2::RouteTable", VpcId=ref("Vpc")),
        "PublicRoute": {**resource("EC2::Route", RouteTableId=ref("PublicRouteTable"), DestinationCidrBlock="0.0.0.0/0", GatewayId=ref("Internet")), "DependsOn":"Attachment"},
        "PrivateRouteTable": resource("EC2::RouteTable", VpcId=ref("Vpc")),
        "AppSecurity": resource("EC2::SecurityGroup", GroupDescription="Application: no inbound public access", VpcId=ref("Vpc"), SecurityGroupEgress=[{"IpProtocol":"tcp","FromPort":443,"ToPort":443,"CidrIp":"0.0.0.0/0"}]),
        "Logs": {**resource("S3::Bucket", BucketEncryption={"ServerSideEncryptionConfiguration":[{"ServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}, VersioningConfiguration={"Status":"Enabled"}, PublicAccessBlockConfiguration=dict.fromkeys(["BlockPublicAcls","IgnorePublicAcls","BlockPublicPolicy","RestrictPublicBuckets"],True)), "DeletionPolicy":"Retain","UpdateReplacePolicy":"Retain"},
        "LogPolicy": resource("S3::BucketPolicy", Bucket=ref("Logs"), PolicyDocument={"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:*","Resource":[{"Fn::GetAtt":["Logs","Arn"]},{"Fn::Sub":"${Logs.Arn}/*"}],"Condition":{"Bool":{"aws:SecureTransport":"false"}}}]}),
        "AppRole": resource("IAM::Role", AssumeRolePolicyDocument={"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ecs-tasks.amazonaws.com"},"Action":"sts:AssumeRole"}]}, Policies=[{"PolicyName":"WriteAppLogs","PolicyDocument":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:PutObject","Resource":{"Fn::Sub":"${Logs.Arn}/app/*"}}]}}]),
    }
    for i in range(2):
        for tier,start in [("Public",0),("Private",10)]:
            name=f"{tier}{i}"
            r[name]=resource("EC2::Subnet",VpcId=ref("Vpc"), CidrBlock=f"10.40.{start+i}.0/24", AvailabilityZone={"Fn::Select":[i,{"Fn::GetAZs":""}]},MapPublicIpOnLaunch=False)
            r[name+"Route"]=resource("EC2::SubnetRouteTableAssociation",SubnetId=ref(name),RouteTableId=ref(tier+"RouteTable"))
    return {"AWSTemplateFormatVersion":"2010-09-09","Description":"Two-AZ network and encrypted log storage lab; no compute deployed","Resources":r}

def findings(t):
    r=t["Resources"]; errors=[]
    for name,item in r.items():
        p=item["Properties"]; kind=item["Type"]
        if kind=="AWS::EC2::Subnet" and name.startswith("Private") and p.get("MapPublicIpOnLaunch") is not False: errors.append(name+": private public IP")
        if kind=="AWS::EC2::SubnetRouteTableAssociation" and name.startswith("Private") and p["RouteTableId"]!={"Ref":"PrivateRouteTable"}: errors.append(name+": wrong route table")
        if kind=="AWS::EC2::Route" and p["RouteTableId"]=={"Ref":"PrivateRouteTable"}: errors.append(name+": unexpected private route")
        if kind=="AWS::EC2::SecurityGroup" and any(x.get("CidrIp")=="0.0.0.0/0" or x.get("CidrIpv6")=="::/0" for x in p.get("SecurityGroupIngress",[])): errors.append(name+": public ingress")
        if kind=="AWS::S3::Bucket":
            if not all(p.get("PublicAccessBlockConfiguration",{}).get(x) is True for x in ["BlockPublicAcls","IgnorePublicAcls","BlockPublicPolicy","RestrictPublicBuckets"]): errors.append(name+": public bucket")
            if not p.get("BucketEncryption"): errors.append(name+": missing encryption")
            if p.get("VersioningConfiguration",{}).get("Status")!="Enabled": errors.append(name+": missing versioning")
        if kind=="AWS::IAM::Role":
            for policy in p["Policies"]:
                for s in policy["PolicyDocument"]["Statement"]:
                    if s["Effect"]=="Allow" and (s["Action"] in ("*","s3:*") or s["Resource"]=="*"): errors.append(name+": broad IAM permission")
    return errors

if __name__=="__main__":
    path=Path(sys.argv[1]) if len(sys.argv)>1 else None
    t=template()
    if findings(t): raise SystemExit(findings(t))
    if path: path.write_text(json.dumps(t,indent=2)+"\n")
    print(f"{len(t['Resources'])} resources; {len(findings(t))} findings from targeted local checks")
