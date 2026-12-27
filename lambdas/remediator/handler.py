import json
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

CONTROLS = {
    "cspm-s3-public_read": ("C1", "Public bucket"),
    "cspm-s3-encryption": ("C2", "KMS encryption"),
    "cspm-s3-ssl_only": ("C3", "TLS-only access"),
    "cspm-s3-versioning": ("C4", "Versioning"),
    "cspm-restricted-ssh": ("C5", "World-open SSH"),
}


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


def fix_encryption(bucket):
    if not is_customer_data_bucket(bucket):
        return None
    s3.put_bucket_encryption(
        Bucket=bucket,
        ServerSideEncryptionConfiguration={
            "Rules": [
                {
                    "ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"},
                    "BucketKeyEnabled": True,
                }
            ]
        },
    )
    return "Set default encryption to SSE-KMS (AWS-managed key); existing objects keep old encryption"


def fix_versioning(bucket):
    if not is_customer_data_bucket(bucket):
        return None
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    return "Enabled bucket versioning"


def _is_public_allow(statement):
    if statement.get("Effect") != "Allow" or "Condition" in statement:
        return False
    principal = statement.get("Principal")
    if principal == "*":
        return True
    return isinstance(principal, dict) and principal.get("AWS") in ("*", ["*"])


def fix_ssl_only(bucket):
    if not is_customer_data_bucket(bucket):
        return None
    try:
        policy = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    except ClientError as err:
        if err.response["Error"]["Code"] != "NoSuchBucketPolicy":
            raise
        policy = {"Version": "2012-10-17", "Statement": []}

    statements = policy.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]

    kept = [st for st in statements if not _is_public_allow(st)]
    removed = len(statements) - len(kept)

    if not any(st.get("Sid") == "DenyInsecureTransport" for st in kept):
        kept.append(
            {
                "Sid": "DenyInsecureTransport",
                "Effect": "Deny",
                "Principal": "*",
                "Action": "s3:*",
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
                "Condition": {"Bool": {"aws:SecureTransport": "false"}},
            }
        )

    policy["Statement"] = kept
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))
    return f"Added deny-HTTP policy statement; removed {removed} public-allow statement(s)"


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


REMEDIATIONS = {
    "cspm-s3-public_read": fix_public_read,
    "cspm-s3-encryption": fix_encryption,
    "cspm-s3-ssl_only": fix_ssl_only,
    "cspm-s3-versioning": fix_versioning,
    "cspm-restricted-ssh": fix_open_ssh,
}


def handler(event, context):
    detail = event["detail"]
    rule = detail["configRuleName"]
    resource = detail["resourceId"]
    detected_at = event["time"]

    fix = REMEDIATIONS.get(rule)
    if fix is None:
        print(f"No remediation for {rule}; leaving {resource} as detected")
        return {"status": "no_remediation"}

    action = fix(resource)
    if action is None:
        print(f"Skipped {resource}: guard rails not met or nothing to fix")
        return {"status": "skipped"}

    fixed_at = datetime.now(timezone.utc)
    seconds = Decimal(str(round((fixed_at - _parse(detected_at)).total_seconds(), 1)))
    control_id, control_name = CONTROLS.get(rule, ("", ""))

    table.update_item(
        Key={"resource_id": resource, "detected_at": f"{detected_at}#{rule}"},
        UpdateExpression=(
            "SET #s = :s, fixed_at = :f, #a = :a, seconds_to_fix = :t, "
            "#r = :r, resource_type = :rt, control_id = :ci, control_name = :cn, event_time = :et"
        ),
        ExpressionAttributeNames={"#s": "status", "#a": "action", "#r": "rule"},
        ExpressionAttributeValues={
            ":s": "REMEDIATED",
            ":f": fixed_at.isoformat(),
            ":a": action,
            ":t": seconds,
            ":r": rule,
            ":rt": detail["resourceType"],
            ":ci": control_id,
            ":cn": control_name,
            ":et": detected_at,
        },
    )
    print(f"Remediated {resource} ({rule}) in {seconds}s: {action}")
    return {"status": "remediated", "seconds_to_fix": float(seconds)}
