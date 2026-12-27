# Cloud Security Posture and Auto-Remediation on AWS

Detects and automatically fixes misconfigurations on S3 buckets that hold customer data, for a retail-bank scenario, and keeps an audit trail of every fix.

**Status:** Day 13 of 15, in progress.

## Scenario
A retail bank runs customer relationships in Salesforce Financial Services Cloud and exports customer and KYC data to S3 for analytics. Many teams create these buckets, and reviews are periodic, so one misconfigured bucket can stay exposed for weeks. That is a reportable breach under GDPR and an ICT-risk issue under DORA.

This project is modelled on that situation. It does not use a real Salesforce org or any real customer data; all data is synthetic.

## What it does
- Preventive guardrails: an IAM permissions boundary that stops even admin roles disabling CloudTrail, GuardDuty, Config or Security Hub. The equivalent SCP is kept as code for multi-account use.
- Detection: CloudTrail and AWS Config rules.
- Auto-remediation: EventBridge triggers a Lambda that fixes each issue and writes an audit log.
- Pipeline (planned): GitHub Actions with OIDC (no long-lived keys) running Checkov to block risky Terraform.
- Demo: creates the misconfigurations on purpose, shows detection and the fix, and measures time to remediate (see Results).

## Architecture
![Architecture](docs/architecture.png)

Details: [docs/architecture.md](docs/architecture.md)

## Controls
Buckets tagged `data-classification=customer-pii` must meet these controls.

| # | Misconfiguration | Detected by | Auto-fix |
|---|---|---|---|
| 1 | Public bucket | Config rule | Enable Block Public Access |
| 2 | Not KMS-encrypted | Config rule | Switch default encryption to SSE-KMS |
| 3 | Non-TLS access allowed | Config rule | Add deny-HTTP bucket policy |
| 4 | Versioning off | Config rule | Enable versioning |
| 5 | SSH open to the internet | Config rule | Revoke the rule |

Full table with compliance mapping (approximate): [docs/controls.md](docs/controls.md)

## Progress
- [x] Day 1: scope, controls, architecture
- [x] Day 2: Terraform baseline and remote state
- [x] Day 3: guardrails (permissions boundary, SCP as code)
- [x] Day 4: CloudTrail and AWS Config with tag-scoped rules
- [x] Day 5: GuardDuty and Security Hub attempted; blocked by Free plan organization policy, documented as a design extension
- [x] Day 6: findings pipeline (EventBridge, SNS email alerts, DynamoDB audit log)
- [x] Day 7: vulnerable lab (public KYC export bucket with synthetic data, open SSH group)
- [x] Day 8: remediator Lambda, public S3 fix with tag and name-prefix guard rails
- [x] Day 9: security group fixer (revokes only world-open SSH, tag-guarded in code and IAM)
- [ ] Day 10: remaining remediations (KMS encryption, TLS, versioning)
- [x] Day 11: GitHub Actions OIDC role (no stored keys, read-only, restricted to this repo)
- [ ] Day 12: Checkov and terraform plan gating
- [x] Day 13: timed demo attack and measurements
- [ ] Days 14-15: report, polish, teardown

## Design decisions
- **The pipeline role is read-only and keyless.** GitHub Actions authenticates with OIDC, and the role can be assumed only by this repo's main branch or pull requests. It can run `terraform plan` and security scans but cannot change infrastructure. Applying stays a human step; a production setup would add a separate apply role behind an approval gate.
- **The SSH fixer removes only world-open rules.** It leaves rules scoped to specific IP ranges alone. In production, SSH would be replaced with AWS Systems Manager Session Manager so closing port 22 cannot lock anyone out.
- **GuardDuty and Security Hub not deployed.** An organization policy on the Free plan account explicitly denies both services. The findings pipeline runs directly on AWS Config compliance-change events instead, which also gives a faster, easier-to-measure detection path. In a paid or multi-account setup, they would feed the same EventBridge pipeline.
- **Permissions boundary instead of SCPs.** This runs in a single Free plan account, and SCPs can only be attached from an organization's management account. A boundary enforces the same rules here. The SCP is saved in `terraform/guardrails/scps/` as the multi-account design.
- **Tag-scoped Config rules.** Only buckets tagged as customer data are evaluated, which matches the scenario and keeps cost down.
- **Selective recording.** Config records only S3 buckets and security groups, not every resource type, to limit cost.
- **Not everything is auto-fixed.** Where a fix could break a workload, the plan is to alert and log instead.

## Repo layout
- `terraform/bootstrap/` : remote state bucket
- `terraform/guardrails/` : permissions boundary and SCP policy
- `terraform/detection/` : CloudTrail, Config, GuardDuty, Security Hub
- `terraform/remediation/` : EventBridge and Lambda (in progress)
- `vulnerable-lab/` : deliberately insecure resources for the demo
- `lambdas/` : remediation functions
- `scripts/` : demo attack and timing scripts

## Deploy
Requires Terraform 1.10 or later and AWS CLI credentials.

    cd terraform/bootstrap && terraform init && terraform apply
    cp terraform/backend.hcl.example terraform/backend.hcl   # then set your bucket name
    cd terraform/guardrails && terraform init -backend-config=../backend.hcl && terraform apply
    cd terraform/detection && terraform init -backend-config=../backend.hcl && terraform apply

## Results
Measured over 3 rounds with fresh resources each time (synthetic data, region ap-southeast-2).

| Control | Misconfiguration | Config detects (s, median) | Lambda fixes (s, median) | End to end (s, median) | End to end (s, range) |
|---|---|---|---|---|---|
| C1 | Public bucket | 88 | 4 | 100 | 91-100 |
| C2 | KMS encryption | 87 | 5 | 101 | 92-108 |
| C3 | TLS-only access | 87 | 5 | 93 | 92-108 |
| C4 | Versioning | 86 | 5 | 93 | 92-102 |
| C5 | World-open SSH | 78 | 5 | 90 | 90-105 |

![Demo run](docs/day13-demo-results.png)

How to read this: *Config detects* is AWS Config's evaluation delay, *Lambda fixes* is the time from detection to remediation, and *End to end* runs from creating the misconfiguration to proving it is fixed (for the public bucket, the file goes from downloadable to blocked from the open internet).

**Takeaway:** the fix itself takes about 5 seconds; most of the roughly 90 to 100 seconds end to end is AWS Config's evaluation delay.

## Limitations and next steps
- **Detection latency is Config's evaluation delay.** Triggering the same fixers from EventBridge on CloudTrail API-call events (for example a bucket policy change) should cut detection to seconds; I have not measured this yet.
- **Failed fixes are not retried indefinitely.** A dead-letter queue and an alarm would alert someone if a fix fails.
- **The encryption fix applies to new objects only.** A re-encryption job would cover existing objects.
- **GuardDuty and Security Hub were not available** on the Free plan account; they would feed the same pipeline.
- **The audit log key is `(resource, event time#rule)`.** An earlier version used event time alone, and rules firing in the same second overwrote each other; the demo caught this.

## Cost and teardown
Runs on an AWS Free plan account. Config records only two resource types, and log buckets expire after 30 days. To tear down, run `terraform destroy` in each stack in reverse order (remediation, detection, guardrails), and the bootstrap state bucket last.

## Evidence
### Guardrail proof
An admin role carrying the permissions boundary is allowed normal actions but denied attempts to disable security tooling.

![Guardrail simulation](docs/day3-guardrail-proof.png)

### Pipeline proof
GitHub Actions assumes an AWS role through OIDC (no stored keys), and a write attempt is denied.

![OIDC run](docs/day11-oidc-run.png)
