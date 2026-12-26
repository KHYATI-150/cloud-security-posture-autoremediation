import os
from datetime import datetime, timezone
from decimal import Decimal

import boto3
from botocore.exceptions import ClientError

s3 = boto3.client("s3")
ec2 = boto3.client("ec2")
table = boto3.resource("dynamodb").Table(os.environ["TABLE_NAME"])

TAG_KEY = "data-classification"
TAG_VALUE = "customer-pii"


def _parse(ts):
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


# ---------- S3 ----------
def is_customer_data_bucket(bucket):
    try:
        tags = s3.get_bucket_tagging(Bucket=bucket)["TagSet"]
    except ClientError:
        return False
    return any(t["Key"] == TAG_KEY and t["Value"] == TAG_VALUE for t in tags)


def fix_public_read(bucket):
    if not is_customer_data_bucket(bucket):
        return None
    s3.put_public_access_block(
        Bucket=bucket,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    return "Enabled S3 Block Public Access (all four settings)"


# ---------- Security groups ----------
def fix_open_ssh(sg_id):
    groups = ec2.describe_security_groups(GroupIds=[sg_id])["SecurityGroups"]
    if not groups:
        return None
    sg = groups[0]
    tags = {t["Key"]: t["Value"] for t in sg.get("Tags", [])}
    if tags.get(TAG_KEY) != TAG_VALUE:
        return None

    revoked = []
    for perm in sg["IpPermissions"]:
        proto = perm.get("IpProtocol")
        from_port, to_port = perm.get("FromPort"), perm.get("ToPort")
        covers_ssh = proto == "-1" or (
            proto == "tcp" and from_port is not None and from_port <= 22 <= to_port
        )
        if not covers_ssh:
            continue
        ipv4 = [r for r in perm.get("IpRanges", []) if r.get("CidrIp") == "0.0.0.0/0"]
        ipv6 = [r for r in perm.get("Ipv6Ranges", []) if r.get("CidrIpv6") == "::/0"]
        if not ipv4 and not ipv6:
            continue
        revoke = {"IpProtocol": proto, "IpRanges": ipv4, "Ipv6Ranges": ipv6}
        if proto != "-1":
            revoke["FromPort"] = from_port
            revoke["ToPort"] = to_port
        ec2.revoke_security_group_ingress(GroupId=sg_id, IpPermissions=[revoke])
        revoked.append(f"{proto} {from_port}-{to_port} from the internet")

    if not revoked:
        return None
    return "Revoked world-open ingress: " + "; ".join(revoked)


# Day 10 adds encryption, TLS and versioning.
REMEDIATIONS = {
    "cspm-s3-public_read": fix_public_read,
    "cspm-restricted-ssh": fix_open_ssh,
}


def handler(event, context):
    detail = event["detail"]
    rule = detail["configRuleName"]
    resource = detail["resourceId"]
    detected_at = event["time"]

    fix = REMEDIATIONS.get(rule)
    if fix is None:
        print(f"No remediation for {rule} yet; leaving {resource} as detected")
        return {"status": "no_remediation"}

    action = fix(resource)
    if action is None:
        print(f"Skipped {resource}: guard rails not met or nothing to fix")
        return {"status": "skipped"}

    fixed_at = datetime.now(timezone.utc)
    seconds = Decimal(str(round((fixed_at - _parse(detected_at)).total_seconds(), 1)))

    table.update_item(
        Key={"resource_id": resource, "detected_at": detected_at},
        UpdateExpression=(
            "SET #s = :s, fixed_at = :f, #a = :a, seconds_to_fix = :t, "
            "#r = :r, resource_type = :rt"
        ),
        ExpressionAttributeNames={"#s": "status", "#a": "action", "#r": "rule"},
        ExpressionAttributeValues={
            ":s": "REMEDIATED",
            ":f": fixed_at.isoformat(),
            ":a": action,
            ":t": seconds,
            ":r": rule,
            ":rt": detail["resourceType"],
        },
    )
    print(f"Remediated {resource} ({rule}) in {seconds}s: {action}")
    return {"status": "remediated", "seconds_to_fix": float(seconds)}
