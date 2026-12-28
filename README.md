# Catching cloud mistakes before they become data breaches

I built this to answer one question: if a bank copies customer data from Salesforce into AWS, how quickly can a risky mistake be noticed and fixed without a person having to spot it?

In my tests, about a minute and a half. The fix itself takes around five seconds.

> This is a learning project modelled on a bank's situation. It uses synthetic data, one AWS account, and no real Salesforce connection.

## The problem, in plain words

Picture a bank whose data team copies customer records out of Salesforce into S3 buckets so analysts can work with them. Several teams create these buckets, and someone reviews them every so often. One bucket left open to the internet, or one skipped encryption setting, can sit unnoticed for weeks. Under GDPR and DORA that is a serious problem, and "reviewed every so often" is the weak link.

This project closes that gap. It checks continuously, fixes the common mistakes automatically, and keeps a record of everything it did.

## What it catches and fixes

These checks apply to anything tagged `data-classification=customer-pii`.

| What goes wrong | What the system does |
|---|---|
| A bucket is open to the internet | Switches on Block Public Access |
| Customer data isn't encrypted with KMS | Changes the bucket's default encryption to KMS |
| The bucket allows plain HTTP | Adds a policy that denies HTTP |
| Versioning is off | Turns it on |
| A server's SSH port is open to the whole world | Removes just that rule and leaves the rest alone |

## How it works

```mermaid
flowchart LR
  subgraph GH["GitHub"]
    PR["Pull request"] --> GATE["Checkov scan + terraform plan"]
  end
  GATE -- "keyless login, read-only role" --> AWS
  subgraph AWS["AWS account"]
    BAD["Customer-data bucket / ETL security group"] --> CFG["AWS Config rules"]
    CT["CloudTrail"] --- CFG
    CFG -- "non-compliant" --> EB["EventBridge"]
    EB --> FIX["Remediation Lambda"]
    EB --> LOGGER["Logger Lambda"]
    EB --> SNS["Email alert"]
    FIX -- "fixes the problem" --> BAD
    FIX --> DDB[("Audit log")]
    LOGGER --> DDB
    BOUND["Permissions boundary"] -. "limits what the Lambda roles can do" .-> FIX
  end
```

1. **AWS Config** keeps checking the tagged buckets and security groups against five rules.
2. When something breaks a rule, **EventBridge** sends the event to three places: an email alert, a logger, and the remediation Lambda.
3. The **remediation Lambda** fixes the problem, but only if the resource carries the customer-data tag, and its IAM permissions only cover resources whose names start with `sf-`.
4. Every detection and every fix goes into an **audit log** with the control, the time taken and what was changed.
5. Before any of this code reaches AWS, a **pull request** has to pass Checkov (which scans the Terraform for risky settings) and a `terraform plan`. The pipeline logs in to AWS without stored keys, using a read-only role.

## What I measured

I ran the demo three times with fresh resources each time. It creates all five mistakes at once and times how long each takes to be fixed. All five were fixed in every round.

| Mistake | AWS Config notices (s) | Fix applied (s) | Total (s, median) | Total (s, range) |
|---|---|---|---|---|
| Public bucket | 88 | 4 | 100 | 91-100 |
| KMS encryption missing | 87 | 5 | 101 | 92-108 |
| HTTP allowed | 87 | 5 | 93 | 92-108 |
| Versioning off | 86 | 5 | 93 | 92-102 |
| SSH open to the world | 78 | 5 | 90 | 90-105 |

Medians across three rounds. "Total" runs from creating the mistake to proving it is fixed; for the public bucket, the file goes from downloadable to blocked from the open internet.

The takeaway: my code is the fast part. Almost all of the time is AWS Config taking a minute or so to notice a change.

## Proof

### Admins can't switch off the security tools
An admin role carrying the permissions boundary can do normal work but is denied when it tries to stop CloudTrail, Config or GuardDuty.

![Admins can't switch off the security tools](docs/day3-guardrail-proof.png)


## Decisions worth explaining

- **The fixer protects itself.** It only touches tagged resources, its IAM policy only covers the `sf-` prefix, and its role carries a permissions boundary. An automatic fixer that can change anything is a risk of its own.
- **A permissions boundary instead of SCPs.** SCPs can only be attached from an organization's management account, which I can't access. The boundary enforces the same rule here: even an admin role can't switch off CloudTrail, Config or GuardDuty. The equivalent SCP is saved in `terraform/guardrails/scps/` for a multi-account setup.
- **The encryption rule requires KMS.** New S3 buckets are encrypted by default with S3-managed keys, so a plain "is it encrypted?" rule can never fail. Requiring KMS gives the check something real to catch.
- **No keys in CI.** GitHub Actions proves its identity to AWS through OIDC and gets short-lived credentials. GitHub changed the format of that identity token for repositories created after July 2026, which broke my first trust policy; I fixed it by pinning the numeric owner and repository IDs.
- **GuardDuty and Security Hub aren't deployed.** An organization policy on my Free plan account blocks both, so everything runs on Config events instead. They would feed the same pipeline on a paid account.
- **The demo caught a bug in my own audit log.** Two rules firing in the same second wrote to the same record and overwrote each other. The log now keys each record by event time plus rule name.

## What I'd improve next

- **Detection speed.** Triggering the same fixers from CloudTrail events (for example, a bucket policy change) should cut detection to seconds. I haven't measured it yet.
- **Failed fixes.** If a fix fails, nobody finds out. A dead-letter queue and an alarm would change that.
- **Existing files.** The encryption fix changes the default for new files only. A re-encryption job would cover what's already stored.
- **Scale.** This is one account in one region. A real deployment would use an organization-wide setup.

## Run it yourself

You'll need Terraform 1.10 or later, Python 3 with boto3, and AWS credentials. The state stack goes first, then the others:

```bash
cd terraform/bootstrap && terraform init && terraform apply
cp terraform/backend.hcl.example terraform/backend.hcl   # then put your state bucket name in it
cd ../guardrails && terraform init -backend-config=../backend.hcl && terraform apply
cd ../detection && terraform init -backend-config=../backend.hcl && terraform apply
cd ../remediation && terraform init -backend-config=../backend.hcl && terraform apply -var="alert_email=you@example.com"
cd ../.. && python3 scripts/run_demo.py --rounds 3
```

The demo creates a public bucket holding synthetic data and a security group open to the internet for a few minutes per round, then deletes everything it made.

## What's in the repo

- `terraform/bootstrap/` holds the remote state bucket.
- `terraform/guardrails/` holds the permissions boundary and the SCP policy.
- `terraform/detection/` holds CloudTrail and the Config rules.
- `terraform/remediation/` holds EventBridge, the Lambdas, the alerts and the audit table.
- `terraform/pipeline/` holds the keyless CI role.
- `lambdas/` holds the logger and the remediator.
- `scripts/` holds the data generator, the timed demo and the audit-log export.
- `vulnerable-lab/` holds deliberately insecure resources for manual testing; it is never scanned by Checkov.

## More detail

- [Project report](docs/REPORT.md)
- [Informal mapping to ISO 27001 Annex A, GDPR, DORA and PCI DSS](docs/iso27001-mapping.md)
- [Controls](docs/controls.md)
- [Architecture notes](docs/architecture.md)


## Cost and cleanup

I built and tested this on an AWS Free plan account using credits. Config records only two resource types, and the log bucket expires its files after 30 days. The detection and remediation stacks are destroyed when I'm not using them (`terraform destroy` in each stack folder, in reverse order), so the "run it yourself" steps above bring them back.

Because they are destroyed, the `plan` jobs in CI show those two stacks as resources to create. That is expected.

## Built by

Khyati Saxena, [LinkedIn](https://www.linkedin.com/in/khyati-saxena-482b6b210/)
