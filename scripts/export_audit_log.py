"""Exports the DynamoDB audit log to CSV as a compliance evidence pack."""
import csv
import os

import boto3

table = boto3.resource("dynamodb").Table("cspm-audit-log")

items, kwargs = [], {}
while True:
    page = table.scan(**kwargs)
    items += page["Items"]
    if "LastEvaluatedKey" not in page:
        break
    kwargs["ExclusiveStartKey"] = page["LastEvaluatedKey"]

for i in items:
    i["detected_at"] = i.get("event_time") or i.get("detected_at", "").split("#")[0]
items.sort(key=lambda i: i.get("detected_at", ""))
columns = ["detected_at", "control_id", "control_name", "rule", "resource_id",
           "status", "seconds_to_fix", "fixed_at", "action"]

out_dir = os.path.join(os.path.dirname(__file__), "out")
os.makedirs(out_dir, exist_ok=True)
path = os.path.join(out_dir, "audit_log_evidence.csv")

with open(path, "w", newline="") as f:
    writer = csv.DictWriter(f, fieldnames=columns, extrasaction="ignore")
    writer.writeheader()
    writer.writerows(items)

print(f"Wrote {len(items)} rows to {path}")
