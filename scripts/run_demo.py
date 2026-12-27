#!/usr/bin/env python3
"""Timed demo for the CSPM project (synthetic data only).

Creates the five bank-scenario misconfigurations, measures how long each takes to
be fixed automatically, and writes a results table to scripts/out/.
"""
import argparse
import json
import os
import statistics
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

import boto3
from boto3.dynamodb.conditions import Key
from botocore.exceptions import ClientError

REGION = "ap-southeast-2"
OBJECT_KEY = "exports/demo_contacts_fake.csv"
FAKE_CSV = (
    b"Id,FirstName,LastName,FakeIBAN\n"
    b"003FAKE00000001,Aoife,Murphy,IE00FAKE00000000000001\n"
    b"003FAKE00000002,Conor,Kelly,IE00FAKE00000000000002\n"
)
POLL_SECONDS = 5

s3 = boto3.client("s3", region_name=REGION)
s3_res = boto3.resource("s3", region_name=REGION)
ec2 = boto3.client("ec2", region_name=REGION)
audit = boto3.resource("dynamodb", region_name=REGION).Table("cspm-audit-log")
lam = boto3.client("lambda", region_name=REGION)
ACCOUNT = boto3.client("sts").get_caller_identity()["Account"]

CONTROLS = [
    ("C1", "Public bucket", "cspm-s3-public_read"),
    ("C2", "KMS encryption", "cspm-s3-encryption"),
    ("C3", "TLS-only access", "cspm-s3-ssl_only"),
    ("C4", "Versioning", "cspm-s3-versioning"),
    ("C5", "World-open SSH", "cspm-restricted-ssh"),
]


def parse_ts(ts):
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


# ---------- creating the misconfigurations ----------
def make_bucket(bucket):
    s3.create_bucket(
        Bucket=bucket,
        CreateBucketConfiguration={"LocationConstraint": REGION},
    )
    s3.put_bucket_tagging(
        Bucket=bucket,
        Tagging={"TagSet": [{"Key": "data-classification", "Value": "customer-pii"}]},
    )
    s3.delete_public_access_block(Bucket=bucket)
    s3.put_object(Bucket=bucket, Key=OBJECT_KEY, Body=FAKE_CSV)
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "PublicRead",
                "Effect": "Allow",
                "Principal": "*",
                "Action": "s3:GetObject",
                "Resource": f"arn:aws:s3:::{bucket}/*",
            }
        ],
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))


def make_security_group(name):
    vpc = ec2.describe_vpcs(Filters=[{"Name": "isDefault", "Values": ["true"]}])["Vpcs"][0]["VpcId"]
    subnet = ec2.describe_subnets(Filters=[{"Name": "vpc-id", "Values": [vpc]}])["Subnets"][0]["SubnetId"]
    sg = ec2.create_security_group(
        GroupName=name,
        Description="Demo ETL group with SSH open to the world",
        VpcId=vpc,
        TagSpecifications=[
            {
                "ResourceType": "security-group",
                "Tags": [{"Key": "data-classification", "Value": "customer-pii"}],
            }
        ],
    )["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=sg,
        IpPermissions=[
            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
        ],
    )
    eni = ec2.create_network_interface(
        SubnetId=subnet, Groups=[sg], Description="demo ENI so the group counts as in use"
    )["NetworkInterface"]["NetworkInterfaceId"]
    return sg, eni


# ---------- checking whether each one has been fixed ----------
def http_status(bucket):
    url = f"https://{bucket}.s3.{REGION}.amazonaws.com/{OBJECT_KEY}"
    try:
        with urllib.request.urlopen(url, timeout=10) as resp:
            return resp.status
    except urllib.error.HTTPError as err:
        return err.code
    except Exception:
        return None


def public_block_on(bucket):
    try:
        cfg = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
    except ClientError:
        return False
    return all(cfg.values())


def kms_on(bucket):
    try:
        rule = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"][0]
        return rule["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"] == "aws:kms"
    except ClientError:
        return False


def tls_only(bucket):
    try:
        policy = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    except ClientError:
        return False
    return any(st.get("Sid") == "DenyInsecureTransport" for st in policy.get("Statement", []))


def versioning_on(bucket):
    return s3.get_bucket_versioning(Bucket=bucket).get("Status") == "Enabled"


def ssh_closed(sg_id):
    perms = ec2.describe_security_groups(GroupIds=[sg_id])["SecurityGroups"][0]["IpPermissions"]
    for perm in perms:
        if any(r.get("CidrIp") == "0.0.0.0/0" for r in perm.get("IpRanges", [])):
            return False
    return True


def confirm_exposed(bucket, wait=30):
    end = time.time() + wait
    while time.time() < end:
        if http_status(bucket) == 200:
            return True
        time.sleep(3)
    return False


# ---------- reading the audit log ----------
def audit_row(resource_id, rule):
    items = audit.query(KeyConditionExpression=Key("resource_id").eq(resource_id))["Items"]
    rows = [i for i in items if i.get("rule") == rule]
    rows.sort(key=lambda i: i["detected_at"])
    return rows[0] if rows else None


# ---------- cleanup ----------
def cleanup(bucket, sg, eni):
    try:
        b = s3_res.Bucket(bucket)
        b.object_versions.delete()
        b.delete()
    except ClientError as err:
        print(f"  cleanup warning (bucket): {err}")
    if eni:
        try:
            ec2.delete_network_interface(NetworkInterfaceId=eni)
        except ClientError as err:
            print(f"  cleanup warning (eni): {err}")
    if sg:
        for _ in range(10):
            try:
                ec2.delete_security_group(GroupId=sg)
                break
            except ClientError:
                time.sleep(3)
        else:
            print(f"  cleanup warning: could not delete security group {sg}")


# ---------- one round ----------
def run_round(n, timeout):
    stamp = int(time.time())
    bucket = f"sf-kyc-demo-{ACCOUNT}-{n}-{stamp}"
    sg = eni = None
    results = {}
    try:
        print(f"[round {n}] creating misconfigurations...")
        make_bucket(bucket)
        t0_bucket = time.time()
        sg, eni = make_security_group(f"sf-etl-demo-{n}-{stamp}")
        t0_sg = time.time()

        exposed = confirm_exposed(bucket)
        print(f"[round {n}] public download confirmed: {exposed}")

        checks = {
            "C1": (lambda: http_status(bucket) in (403, 404)) if exposed else (lambda: public_block_on(bucket)),
            "C2": lambda: kms_on(bucket),
            "C3": lambda: tls_only(bucket),
            "C4": lambda: versioning_on(bucket),
            "C5": lambda: ssh_closed(sg),
        }
        t0 = {"C1": t0_bucket, "C2": t0_bucket, "C3": t0_bucket, "C4": t0_bucket, "C5": t0_sg}

        fixed = {}
        deadline = time.time() + timeout
        while time.time() < deadline and len(fixed) < len(checks):
            for cid, check in checks.items():
                if cid in fixed:
                    continue
                try:
                    if check():
                        fixed[cid] = time.time()
                        print(f"[round {n}] {cid} fixed after {fixed[cid] - t0[cid]:.0f}s")
                except ClientError:
                    pass
            if len(fixed) < len(checks):
                time.sleep(POLL_SECONDS)

        time.sleep(8)  # let the audit log rows land

        for cid, name, rule in CONTROLS:
            rid = sg if cid == "C5" else bucket
            row = audit_row(rid, rule)
            detect = fix = None
            if row:
                detect = parse_ts(row.get("event_time") or row["detected_at"].split("#")[0]).timestamp() - t0[cid]
                if "seconds_to_fix" in row:
                    fix = float(row["seconds_to_fix"])
            results[cid] = {
                "total": (fixed[cid] - t0[cid]) if cid in fixed else None,
                "detect": detect,
                "fix": fix,
            }
        return results
    finally:
        print(f"[round {n}] cleaning up...")
        cleanup(bucket, sg, eni)


# ---------- reporting ----------
def med(values):
    values = [v for v in values if v is not None]
    return statistics.median(values) if values else None


def fmt(v):
    return "-" if v is None else str(round(v))


def report(all_rounds):
    lines = [
        f"Measured over {len(all_rounds)} rounds with fresh resources each time (synthetic data, region {REGION}).",
        "",
        "| Control | Misconfiguration | Config detects (s, median) | Lambda fixes (s, median) | End to end (s, median) | End to end (s, range) |",
        "|---|---|---|---|---|---|",
    ]
    summary = {}
    for cid, name, _rule in CONTROLS:
        totals = [r[cid]["total"] for r in all_rounds]
        detects = [r[cid]["detect"] for r in all_rounds]
        fixes = [r[cid]["fix"] for r in all_rounds]
        valid = [t for t in totals if t is not None]
        rng = f"{round(min(valid))}-{round(max(valid))}" if valid else "-"
        lines.append(
            f"| {cid} | {name} | {fmt(med(detects))} | {fmt(med(fixes))} | {fmt(med(totals))} | {rng} |"
        )
        summary[cid] = {"detect": med(detects), "fix": med(fixes), "total": med(totals), "raw": totals}
    return "\n".join(lines), summary


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--timeout", type=int, default=900)
    parser.add_argument("--yes", action="store_true")
    args = parser.parse_args()

    try:
        lam.get_function(FunctionName="cspm-remediator")
    except ClientError:
        sys.exit("cspm-remediator Lambda not found. Deploy terraform/remediation first.")

    print("This creates a PUBLIC bucket holding synthetic data and a security group open")
    print("to the internet, for a few minutes per round. Everything is deleted afterwards.")
    if not args.yes and input("Type yes to continue: ").strip().lower() != "yes":
        sys.exit("Cancelled.")

    all_rounds = []
    for n in range(1, args.rounds + 1):
        all_rounds.append(run_round(n, args.timeout))

    table, summary = report(all_rounds)
    print()
    print(table)

    out_dir = os.path.join(os.path.dirname(__file__), "out")
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "demo_results.md"), "w") as f:
        f.write(table + "\n")
    with open(os.path.join(out_dir, "demo_results.json"), "w") as f:
        json.dump(summary, f, indent=2)
    print("\nWrote scripts/out/demo_results.md and demo_results.json")


if __name__ == "__main__":
    main()
