# Controls in scope

**Success metric:** mean time to remediate (detection to fixed), measured for each demo attack.

| # | Misconfiguration | Detected by | Auto-fix | Proof |
|---|---|---|---|---|
| 1 | Public S3 bucket | Config rule s3-bucket-public-read-prohibited, Security Hub | Lambda enables Block Public Access | Bucket policy and settings before/after, fix time |
| 2 | Security group open to 0.0.0.0/0 on port 22 | Config rule restricted-ssh | Lambda revokes the ingress rule | Rule list before/after, fix time |
| 3 | Unencrypted EBS volume | Config rule encrypted-volumes | Tag and alert via SNS | Finding in audit table |
| 4 | GuardDuty high-severity finding | GuardDuty via EventBridge | SNS alert and audit log entry | Sample finding in audit table |

## Preventive guardrails (SCPs)
- Deny disabling CloudTrail, GuardDuty and Config
- Deny removing S3 Block Public Access

## Pipeline
GitHub Actions authenticates with OIDC (no access keys) and runs Checkov on terraform/ to block risky changes.
