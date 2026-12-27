import os
import boto3

table = boto3.resource("dynamodb").Table(os.environ["TABLE_NAME"])


def handler(event, context):
    detail = event["detail"]
    rule = detail["configRuleName"]
    table.update_item(
        Key={
            "resource_id": detail["resourceId"],
            "detected_at": f"{event['time']}#{rule}",
        },
        UpdateExpression="SET #r = :r, #t = :t, event_time = :e, #s = if_not_exists(#s, :d)",
        ExpressionAttributeNames={"#r": "rule", "#t": "resource_type", "#s": "status"},
        ExpressionAttributeValues={
            ":r": rule,
            ":t": detail["resourceType"],
            ":e": event["time"],
            ":d": "DETECTED",
        },
    )
    print("Logged detection:", detail["resourceId"], rule)
    return {"logged": detail["resourceId"]}
