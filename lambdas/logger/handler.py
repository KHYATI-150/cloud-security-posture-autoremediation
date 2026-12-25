import os
import boto3

table = boto3.resource("dynamodb").Table(os.environ["TABLE_NAME"])


def handler(event, context):
    detail = event["detail"]
    table.update_item(
        Key={"resource_id": detail["resourceId"], "detected_at": event["time"]},
        UpdateExpression="SET #r = :r, #t = :t, #s = if_not_exists(#s, :d)",
        ExpressionAttributeNames={"#r": "rule", "#t": "resource_type", "#s": "status"},
        ExpressionAttributeValues={
            ":r": detail["configRuleName"],
            ":t": detail["resourceType"],
            ":d": "DETECTED",
        },
    )
    print("Logged detection:", detail["resourceId"], detail["configRuleName"])
    return {"logged": detail["resourceId"]}
