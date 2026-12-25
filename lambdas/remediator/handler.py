import os
from datetime import datetime, timezone
from decimal import Decimal

import boto3
from botocore.exceptions import ClientError

s3 = boto3.client("s3")
table = boto3.resource("dynamodb").Table(os.environ["TABLE_NAME"])

TAG_KEY = "data-classification"
TAG_VALUE = "customer-pii"


def _parse(ts):
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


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


# Day 9 adds the security group fix; Day 10 adds encryption, TLS and versioning.
REMEDIATIONS = {
    "cspm-s3-public_read": fix_public_read,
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
        print(f"Skipped {resource}: not tagged as customer data")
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
