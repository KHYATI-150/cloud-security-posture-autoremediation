# Cloud Security Posture and Auto-Remediation

Cloud misconfigurations such as public S3 buckets, open security groups and unencrypted storage are a leading cause of breaches, and manual reviews miss them. This project detects them automatically and fixes them within seconds.

**Status:** in progress (Day 1 of 15)

## What it does
- Guardrails with AWS Organizations SCPs
- GuardDuty, Security Hub and AWS Config feeding one findings pipeline
- EventBridge and Lambda auto-remediation with a DynamoDB audit log
- GitHub Actions with OIDC (no long-lived keys) running Checkov to block risky Terraform
- Demo attack: deliberately create misconfigurations, show detection and fix, report time to remediate

## Architecture
![Architecture](docs/architecture.png)

See [docs/architecture.md](docs/architecture.md)

## Controls
See [docs/controls.md](docs/controls.md)

## Repo layout
- terraform/ : infrastructure, split by stack
- vulnerable-lab/ : deliberately insecure resources for the demo
- lambdas/ : remediation functions
- scripts/ : demo attack and timing scripts

## Cost and teardown
Runs on an AWS Free plan account. Teardown instructions will be added at the end of the project.

## Guardrails
Preventive guardrails stop even admin roles from disabling security tooling.
- `terraform/guardrails/` : IAM permissions boundary applied to project roles
- `terraform/guardrails/scps/` : the equivalent Service Control Policy. In a multi-account production setup this is attached from the management account; this project runs in a single Free plan account, so the boundary enforces the same rules.
