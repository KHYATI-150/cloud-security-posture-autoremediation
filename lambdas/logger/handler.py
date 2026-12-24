import os
import boto3

table = boto3.resource("dynamodb").Table(os.environ["TABLE_NAME"])


def handler(event, context):
    detail = event["detail"]
    item = {
        "resource_id": detail["resourceId"],
        "detected_at": event["time"],
        "rule": detail["configRuleName"],
        "resource_type": detail["resourceType"],
        "status": "DETECTED",
    }
    table.put_item(Item=item)
    print("Logged detection:", item)
    return item
