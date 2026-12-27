# Cloud Security Posture and Auto-Remediation: project report

## The problem
A retail bank exports customer and KYC data from Salesforce to S3 for analytics. Many teams create those buckets, and reviews are periodic, so one misconfigured bucket (public, unencrypted, reachable over HTTP) can stay exposed for weeks. That is a reportable breach under GDPR and an ICT-risk issue under DORA. This project models that situation with synthetic data in a single AWS account.

## What I built
- **Prevent:** an IAM permissions boundary stops even admin roles from disabling CloudTrail, GuardDuty, Config or Security Hub. The equivalent SCP is kept as code for multi-account use.
- **Detect:** CloudTrail and five AWS Config rules, scoped to buckets tagged as customer data.
- **Respond:** EventBridge triggers a Lambda that fixes each issue (public access, KMS encryption, TLS-only policy, versioning, world-open SSH) and writes an audit log with a control ID, timings and the action taken. Fixers only act on tagged resources, and their IAM permissions are limited to the project's naming prefix.
- **Ship safely:** GitHub Actions authenticates to AWS with OIDC (no stored keys) using a read-only role. Checkov scans the Terraform, `terraform plan` runs on every pull request, and a ruleset blocks merging when Checkov fails.

## Results
Three timed rounds, fresh resources each time, five misconfigurations per round:

RESULTS_TABLE_PLACEHOLDER

All five misconfigurations were fixed in every round. The fix itself takes about 5 seconds. Most of the roughly 90 to 100 seconds end to end is AWS Config's evaluation delay.

## Decisions and trade-offs
- **Permissions boundary instead of SCPs.** The account sits under an organization whose management account I cannot access, so I could not attach SCPs. The boundary enforces the same rules here.
- **Config rules scoped by tag, recording limited to two resource types.** This matches the scenario and keeps cost near zero.
- **Encryption rule changed to require KMS.** New S3 buckets are encrypted by default, so the original "is encrypted" rule could never fail; requiring KMS gives the control something real to check.
- **Fixers guard themselves.** Tag check in code, name-prefix and tag conditions in IAM, and the permissions boundary on the role.
- **GuardDuty and Security Hub not deployed.** An organization policy on the Free plan account denies them, so the pipeline runs on Config events instead.

## Problems I hit and fixed
- **GitHub changed its OIDC subject format** for repositories created after July 2026, which broke the role's trust policy. I pinned the immutable owner and repository IDs.
- **The audit log silently dropped records.** Rules firing in the same second overwrote each other because they shared a key. The demo exposed it, and the sort key is now event time plus rule name.
- **One fixer could not write to a bucket policy that still had a public statement.** The TLS fixer is now the only writer of that policy and removes public-allow statements.

## Limitations and next steps
- Detection latency is Config's evaluation delay. Triggering the same fixers from CloudTrail API-call events could cut it to seconds; I have not measured this.
- Failed fixes need a dead-letter queue and an alarm.
- The encryption fix changes the default for new objects only; a re-encryption job would cover existing ones.
- Single account and single region; a real deployment would use an organization-wide setup.

## Cost
Approximate total cost of building and testing: $COST_PLACEHOLDER. Resources can be torn down with `terraform destroy` in reverse stack order.
